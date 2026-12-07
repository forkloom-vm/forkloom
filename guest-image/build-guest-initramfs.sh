#!/usr/bin/env bash
# Initramfs for Firecracker worlds (R-012 design §4.4): `aos-guest` itself is `/init`.
#
# Contents, nothing else:
#   /dev            directory (devtmpfs is mounted here to reach the root device)
#   /dev/console    character device 5:1, so the kernel opens fds 0..=2 for PID 1
#   /dev/null       character device 1:3: with the serial console off the kernel cannot open
#                   /dev/console, PID 1 starts with fds 0..=2 closed, and Rust's runtime fills
#                   them from /dev/null before main (it aborts when it cannot)
#   /newroot        directory (the world's ext4 disk is mounted here, then moved to /)
#   /init           the static aos-guest binary, run as `/init -- --root-device /dev/vda ...`
#
# The newc archive is written byte by byte (no root needed for the device node, no timestamps
# or inode numbers from the build machine), then compressed with zstd (CONFIG_RD_ZSTD=y).
#
# Produces:
#   <OUT_DIR>/aos-guest-initramfs.cpio.zst
#   <OUT_DIR>/manifest.json
#   <OUT_DIR>/SHA256SUMS
#
# Usage:
#   AOS_GUEST_BIN=../target/x86_64-unknown-linux-musl/release/aos-guest ./build-guest-initramfs.sh

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
AOS_GUEST_BIN="${AOS_GUEST_BIN:-${SCRIPT_DIR}/../target/x86_64-unknown-linux-musl/release/aos-guest}"
OUT_DIR="${OUT_DIR:-${SCRIPT_DIR}/dist/initramfs}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1735689600}"
ZSTD_LEVEL="${ZSTD_LEVEL:-19}"
export LC_ALL="C"

case "${OUT_DIR}" in
  /mnt/[a-zA-Z]/*|/mnt/[a-zA-Z])
    echo "ERROR: Refusing to use WSL 9p mount for OUT_DIR (${OUT_DIR})." >&2
    exit 1
    ;;
esac
for tool in zstd sha256sum stat file awk; do
  if ! command -v "${tool}" >/dev/null 2>&1; then
    echo "ERROR: required tool '${tool}' not found in PATH." >&2
    exit 1
  fi
done
if [[ ! -f "${AOS_GUEST_BIN}" ]]; then
  echo "ERROR: aos-guest binary not found at ${AOS_GUEST_BIN}." >&2
  echo "Build it: cargo build --release --target x86_64-unknown-linux-musl -p aos-guest --bin aos-guest" >&2
  exit 1
fi
if ! file "${AOS_GUEST_BIN}" | grep -Eq "statically linked|static-pie linked"; then
  echo "ERROR: ${AOS_GUEST_BIN} must be statically linked (x86_64-unknown-linux-musl)." >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
CPIO="$(mktemp "${OUT_DIR}/.cpio.XXXXXX")"
trap 'rm -f "${CPIO}"' EXIT

INO=1
pad4() {
  local n=$(( (4 - $1 % 4) % 4 ))
  if (( n > 0 )); then head -c "${n}" /dev/zero >> "${CPIO}"; fi
}
# entry NAME MODE NLINK RDEV_MAJOR RDEV_MINOR [DATA_FILE]
entry() {
  local name="$1" mode="$2" nlink="$3" rmaj="$4" rmin="$5" data="${6:-}"
  local size=0
  if [[ -n "${data}" ]]; then size="$(stat -c %s "${data}")"; fi
  local namesize=$(( ${#name} + 1 ))
  printf '070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X' \
    "${INO}" "${mode}" 0 0 "${nlink}" "${SOURCE_DATE_EPOCH}" "${size}" 0 0 "${rmaj}" "${rmin}" "${namesize}" 0 \
    >> "${CPIO}"
  printf '%s\0' "${name}" >> "${CPIO}"
  pad4 $(( 110 + namesize ))
  if [[ -n "${data}" ]]; then
    cat "${data}" >> "${CPIO}"
    pad4 "${size}"
  fi
  INO=$(( INO + 1 ))
}

entry "dev"         $(( 0040755 )) 2 0 0
entry "dev/console" $(( 0020600 )) 1 5 1
entry "dev/null"    $(( 0020666 )) 1 1 3
entry "newroot"     $(( 0040755 )) 2 0 0
entry "init"        $(( 0100755 )) 1 0 0 "${AOS_GUEST_BIN}"
INO=0
entry "TRAILER!!!"  0 1 0 0

ARCHIVE="${OUT_DIR}/aos-guest-initramfs.cpio.zst"
zstd -"${ZSTD_LEVEL}" -q -f -o "${ARCHIVE}" "${CPIO}"

AOS_GUEST_SHA256="$(sha256sum "${AOS_GUEST_BIN}" | awk '{print $1}')"
ARCHIVE_SHA256="$(sha256sum "${ARCHIVE}" | awk '{print $1}')"
cat > "${OUT_DIR}/manifest.json" <<EOF
{
  "schema_version": 1,
  "artifact": "aos-guest-initramfs.cpio.zst",
  "arch": "x86_64",
  "entries": ["dev/", "dev/console (c 5:1)", "dev/null (c 1:3)", "newroot/", "init (aos-guest)"],
  "aos_guest_sha256": "${AOS_GUEST_SHA256}",
  "archive_sha256": "${ARCHIVE_SHA256}",
  "license": "Apache-2.0",
  "reproducibility": {
    "source_date_epoch": ${SOURCE_DATE_EPOCH},
    "zstd_level": ${ZSTD_LEVEL}
  }
}
EOF
(
  cd "${OUT_DIR}"
  sha256sum aos-guest-initramfs.cpio.zst manifest.json > SHA256SUMS
)
echo "Done. initramfs SHA-256 (pin as the guest initrd digest): ${ARCHIVE_SHA256}"
