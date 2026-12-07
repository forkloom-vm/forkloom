#!/usr/bin/env bash
# Static musl `mke2fs` for `MaterializeBlock` (R-012 design §4.2).
#
# agentd runs this binary inside the materialize worker: an empty read-only root with no
# /etc, /lib or /proc, so it must be statically linked. Ubuntu ships only a dynamic
# e2fsprogs, hence this script.
#
# Produces:
#   <OUT_DIR>/mke2fs              (static x86_64 ELF, stripped)
#   <OUT_DIR>/manifest.json       (upstream tarball URL + SHA-256, configure flags, toolchain)
#   <OUT_DIR>/NOTICE.e2fsprogs    (upstream NOTICE; mke2fs is GPL-2.0)
#   <OUT_DIR>/SHA256SUMS
#
# Pass the printed `mke2fs` SHA-256 to agentd as `--mkfs-ext4-sha256`.
#
# Usage:
#   ./build-mke2fs.sh
#   E2FSPROGS_TARBALL=/path/to/e2fsprogs-1.47.4.tar.xz ./build-mke2fs.sh

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

E2FSPROGS_VERSION="1.47.4"
# From the signed sha256sums.asc next to the tarball on kernel.org.
E2FSPROGS_SHA256="fd5bf388cbdbe006a3d3b318d983b2948382440acc85a87f1e7d108653e8db0b"
E2FSPROGS_URL="https://cdn.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v${E2FSPROGS_VERSION}/e2fsprogs-${E2FSPROGS_VERSION}.tar.xz"
E2FSPROGS_TARBALL="${E2FSPROGS_TARBALL:-}"
WORK_DIR="${WORK_DIR:-${SCRIPT_DIR}/.build-mke2fs}"
OUT_DIR="${OUT_DIR:-${SCRIPT_DIR}/dist/mke2fs}"
JOBS="${JOBS:-$(nproc 2>/dev/null || echo 4)}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
export LC_ALL="C"

check_native_linux_path() {
  case "$2" in
    /mnt/[a-zA-Z]/*|/mnt/[a-zA-Z])
      echo "ERROR: Refusing to use WSL 9p mount for $1 ($2)." >&2
      exit 1
      ;;
  esac
}
check_native_linux_path "SCRIPT_DIR" "${SCRIPT_DIR}"
check_native_linux_path "WORK_DIR" "${WORK_DIR}"
check_native_linux_path "OUT_DIR" "${OUT_DIR}"

for tool in musl-gcc make tar xz sha256sum awk strip file; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${tool}' not found (Ubuntu: apt-get install musl-tools build-essential)." >&2
    exit 1
  fi
done

mkdir -p "${WORK_DIR}" "${OUT_DIR}"

if [[ -z "${E2FSPROGS_TARBALL}" ]]; then
  E2FSPROGS_TARBALL="${WORK_DIR}/e2fsprogs-${E2FSPROGS_VERSION}.tar.xz"
  if [[ ! -f "${E2FSPROGS_TARBALL}" ]]; then
    echo "[1/4] Downloading ${E2FSPROGS_URL} ..."
    curl -fsSL --retry 3 -o "${E2FSPROGS_TARBALL}.tmp" "${E2FSPROGS_URL}"
    mv "${E2FSPROGS_TARBALL}.tmp" "${E2FSPROGS_TARBALL}"
  fi
fi
ACTUAL="$(sha256sum "${E2FSPROGS_TARBALL}" | awk '{print $1}')"
if [[ "${ACTUAL}" != "${E2FSPROGS_SHA256}" ]]; then
  echo "ERROR: e2fsprogs tarball SHA-256 mismatch: expected ${E2FSPROGS_SHA256}, got ${ACTUAL}" >&2
  exit 1
fi
echo "[1/4] Verified e2fsprogs ${E2FSPROGS_VERSION} tarball SHA-256."

SRC_DIR="${WORK_DIR}/e2fsprogs-${E2FSPROGS_VERSION}"
rm -rf "${SRC_DIR}" "${WORK_DIR}/kheaders"
tar -xJf "${E2FSPROGS_TARBALL}" -C "${WORK_DIR}"

# musl-gcc searches only musl's headers; e2fsprogs also needs the kernel uapi headers.
# Expose just those three trees, not the whole glibc /usr/include.
KH="${WORK_DIR}/kheaders"
mkdir -p "${KH}"
ln -s /usr/include/linux "${KH}/linux"
ln -s /usr/include/asm-generic "${KH}/asm-generic"
ln -s "/usr/include/$(gcc -print-multiarch)/asm" "${KH}/asm"

CONFIGURE_FLAGS=(
  --disable-nls --disable-elf-shlibs --disable-bsd-shlibs --disable-fuse2fs
  --disable-defrag --disable-imager --disable-uuidd --disable-debugfs
  --disable-e2initrd-helper --disable-tdb --without-libarchive
  --enable-libuuid --enable-libblkid
)
echo "[2/4] Configuring with musl-gcc ..."
(
  cd "${SRC_DIR}"
  CC=musl-gcc CFLAGS="-O2 -idirafter ${KH}" LDFLAGS="-static" \
    ./configure "${CONFIGURE_FLAGS[@]}" >/dev/null
)

echo "[3/4] Building mke2fs with -j${JOBS} ..."
make -C "${SRC_DIR}" -j"${JOBS}" libs >/dev/null
make -C "${SRC_DIR}/misc" -j"${JOBS}" mke2fs >/dev/null

BIN="${OUT_DIR}/mke2fs"
cp "${SRC_DIR}/misc/mke2fs" "${BIN}"
strip --strip-all "${BIN}"
chmod 0555 "${BIN}"
if ! file "${BIN}" | grep -q "statically linked"; then
  echo "ERROR: ${BIN} is not statically linked:" >&2
  file "${BIN}" >&2
  exit 1
fi
cp "${SRC_DIR}/NOTICE" "${OUT_DIR}/NOTICE.e2fsprogs"

echo "[4/4] Writing manifest ..."
BIN_SHA256="$(sha256sum "${BIN}" | awk '{print $1}')"
cat > "${OUT_DIR}/manifest.json" <<EOF
{
  "schema_version": 1,
  "artifact": "mke2fs",
  "license": "GPL-2.0 (see NOTICE.e2fsprogs)",
  "e2fsprogs_version": "${E2FSPROGS_VERSION}",
  "upstream_tarball_url": "${E2FSPROGS_URL}",
  "upstream_tarball_sha256": "${E2FSPROGS_SHA256}",
  "configure_flags": "${CONFIGURE_FLAGS[*]}",
  "cc": "$(musl-gcc --version | head -n1 | sed 's/"/\\"/g')",
  "mke2fs_sha256": "${BIN_SHA256}"
}
EOF
(
  cd "${OUT_DIR}"
  sha256sum mke2fs manifest.json NOTICE.e2fsprogs > SHA256SUMS
)
echo "Done. mke2fs SHA-256 (pass as --mkfs-ext4-sha256): ${BIN_SHA256}"
