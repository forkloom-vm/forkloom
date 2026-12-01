//! OCI image import (R-007; design in `R-007-r2-request.md` §2 and `R-007-design-final.md`).
//!
//! The image arrives as an OCI layout tar spooled to a private file. [`plan_oci_import`] runs
//! every check that needs no pool object: archive index, JSON and digest verification,
//! manifest selection, and pass 1, which reads each layer once to build the merged tree
//! without writing anything. [`crate::TreeStore::import_oci`] then runs pass 2 into a fresh
//! subvolume, writing only what survived the merge through the existing create-only
//! primitives, so no in-tree overwrite or delete is ever needed.

mod layout;
mod path;
mod tarstream;
mod tree;

use std::cell::Cell;
use std::fmt;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::sync::atomic::{AtomicBool, Ordering};

use flate2::bufread::MultiGzDecoder;
use sha2::{Digest, Sha256};

use crate::error::{Result, StoreError};
use layout::{Image, LayerRef, SliceReader, hex_of, invalid};
use path::{check_symlink_target, normalize_entry, normalize_link_target, split_parent};
use tarstream::{Kind, TarEntry, TarLimits};
use tree::{EntryRef, MergeTree, Meta, Scan, ScanKind, TreeLimits, TreePlan, whiteout_kind};

/// Default cap on bytes coming out of the layer decompressors, per pass (8 GiB).
pub const DEFAULT_MAX_OCI_UNPACKED_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Limits for one OCI import (r2 §2.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciImportOptions {
    /// Layers in the selected manifest; a blob referenced twice counts twice.
    pub max_layers: usize,
    /// Size of `oci-layout`, `index.json`, an index, a manifest or a config.
    pub max_json_bytes: u64,
    /// Descriptors in one index.
    pub max_index_manifests: usize,
    /// Headers in the outer archive.
    pub max_archive_entries: u64,
    /// Bytes out of the layer decompressors, per pass, padding and trailing bytes included.
    pub max_unpacked_bytes: u64,
    /// Layer tar headers read per pass, every kind included.
    pub max_scanned_entries: u64,
    /// Live merge-tree nodes; separately, entries in one layer's scan list.
    pub max_tree_nodes: usize,
    /// Path-name bytes held by the merge tree plus the current scan list.
    pub max_name_bytes: u64,
    /// One `x`, `L` or `K` extension header.
    pub max_ext_header_bytes: u64,
    /// One regular file.
    pub max_file_bytes: u64,
}

impl Default for OciImportOptions {
    fn default() -> Self {
        Self {
            max_layers: 128,
            max_json_bytes: 4 * 1024 * 1024,
            max_index_manifests: 64,
            max_archive_entries: 4096,
            max_unpacked_bytes: DEFAULT_MAX_OCI_UNPACKED_BYTES,
            max_scanned_entries: 1_000_000,
            max_tree_nodes: 500_000,
            max_name_bytes: 64 * 1024 * 1024,
            max_ext_header_bytes: 64 * 1024,
            max_file_bytes: crate::safe_tar::DEFAULT_MAX_IMPORT_FILE_BYTES,
        }
    }
}

/// Target platform, as `os/architecture[/variant]` in OCI terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciPlatform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

impl OciPlatform {
    /// `linux/<host architecture>` with Rust architecture names mapped to OCI ones (F8.1).
    #[must_use]
    pub fn host() -> Self {
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            other => other,
        };
        Self {
            os: "linux".to_owned(),
            architecture: architecture.to_owned(),
            variant: None,
        }
    }

    /// Parse `os/arch` or `os/arch/variant`.
    pub fn parse(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('/').collect();
        let ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        match parts.as_slice() {
            [os, arch] if ok(os) && ok(arch) => Ok(Self {
                os: (*os).to_owned(),
                architecture: (*arch).to_owned(),
                variant: None,
            }),
            [os, arch, variant] if ok(os) && ok(arch) && ok(variant) => Ok(Self {
                os: (*os).to_owned(),
                architecture: (*arch).to_owned(),
                variant: Some((*variant).to_owned()),
            }),
            _ => Err(invalid(format!("platform {s:?} is not os/arch[/variant]"))),
        }
    }
}

impl fmt::Display for OciPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(v) = &self.variant {
            write!(f, "/{v}")?;
        }
        Ok(())
    }
}

/// Most entries in each of `env`, `entrypoint` and `cmd` (R-009 design-final §六).
pub const MAX_IMAGE_CONFIG_ITEMS: usize = 4096;
/// Longest single string in an [`OciImageConfig`].
pub const MAX_IMAGE_CONFIG_STRING_BYTES: usize = 64 * 1024;
/// All strings of an [`OciImageConfig`] together. Well under tonic's 4 MiB message limit.
pub const MAX_IMAGE_CONFIG_BYTES: usize = 1024 * 1024;

/// Run settings from the image config. Forkloom does not apply them; clients do.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OciImageConfig {
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub working_dir: String,
    pub user: String,
}

impl OciImageConfig {
    /// Enforce the item, string and total size limits, and refuse NUL bytes.
    pub fn check_limits(&self) -> std::result::Result<(), String> {
        let mut total = 0usize;
        for (name, list) in [("Env", &self.env), ("Entrypoint", &self.entrypoint), ("Cmd", &self.cmd)] {
            if list.len() > MAX_IMAGE_CONFIG_ITEMS {
                return Err(format!("image config {name} has more than {MAX_IMAGE_CONFIG_ITEMS} entries"));
            }
        }
        let strings = self
            .env
            .iter()
            .chain(&self.entrypoint)
            .chain(&self.cmd)
            .chain([&self.working_dir, &self.user]);
        for s in strings {
            if s.len() > MAX_IMAGE_CONFIG_STRING_BYTES {
                return Err(format!("an image config string is longer than {MAX_IMAGE_CONFIG_STRING_BYTES} bytes"));
            }
            if s.contains('\0') {
                return Err("an image config string contains NUL".to_owned());
            }
            total += s.len();
        }
        if total > MAX_IMAGE_CONFIG_BYTES {
            return Err(format!("image config strings exceed {MAX_IMAGE_CONFIG_BYTES} bytes"));
        }
        Ok(())
    }
}

/// `sha256:` followed by 64 lowercase hex digits, byte for byte.
#[must_use]
pub fn is_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// What pass 1 tells the caller about an image, without the merge tree.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OciPlanSummary {
    pub manifest_digest: String,
    pub config_digest: String,
    pub image_config: OciImageConfig,
    pub skipped_special_entries: u64,
}

impl OciPlanSummary {
    /// Check a summary that came from outside this process (the unpack worker).
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !is_sha256_digest(&self.manifest_digest) || !is_sha256_digest(&self.config_digest) {
            return Err("digest is not sha256:<64 lowercase hex>".to_owned());
        }
        self.image_config.check_limits()
    }
}

/// Everything pass 1 established, ready for pass 2.
#[derive(Debug)]
pub struct OciPlan {
    image: Image,
    tree: MergeTree,
    plan: TreePlan,
    skipped_special_entries: u64,
}

impl OciPlan {
    /// Digest of the selected manifest (`sha256:<hex>`).
    #[must_use]
    pub fn manifest_digest(&self) -> &str {
        &self.image.manifest_digest
    }

    /// Digest of the image config (`sha256:<hex>`).
    #[must_use]
    pub fn config_digest(&self) -> &str {
        &self.image.config_digest
    }

    /// Run settings from the image config.
    #[must_use]
    pub fn image_config(&self) -> &OciImageConfig {
        &self.image.config
    }

    /// Device and FIFO entries left out.
    #[must_use]
    pub fn skipped_special_entries(&self) -> u64 {
        self.skipped_special_entries
    }

    /// Live paths in the merged rootfs, the root included.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.tree.live_nodes()
    }

    /// Digests, run settings and skip count, for the caller of the unpack worker.
    #[must_use]
    pub fn summary(&self) -> OciPlanSummary {
        OciPlanSummary {
            manifest_digest: self.image.manifest_digest.clone(),
            config_digest: self.image.config_digest.clone(),
            image_config: self.image.config.clone(),
            skipped_special_entries: self.skipped_special_entries,
        }
    }
}

/// Shared cap on decompressed bytes for one pass.
struct Budget {
    left: Cell<u64>,
    exceeded: Cell<bool>,
}

impl Budget {
    fn new(bytes: u64) -> Self {
        Self {
            left: Cell::new(bytes),
            exceeded: Cell::new(false),
        }
    }
}

struct Limited<'b, R> {
    inner: R,
    budget: &'b Budget,
}

impl<R: Read> Read for Limited<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let left = self.budget.left.get();
        if n as u64 > left {
            self.budget.exceeded.set(true);
            return Err(io::Error::other("decompressed layer bytes exceed the limit"));
        }
        self.budget.left.set(left - n as u64);
        Ok(n)
    }
}

struct Hashing<R> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

enum Decoded<'a> {
    Plain(BufReader<SliceReader<'a>>),
    Gzip(MultiGzDecoder<BufReader<SliceReader<'a>>>),
}

impl Read for Decoded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(r) => r.read(buf),
            Self::Gzip(r) => r.read(buf),
        }
    }
}

impl Decoded<'_> {
    /// After EOF: no compressed bytes may be left over, buffered or not (F8.4).
    fn finish(self, ctx: &str) -> Result<()> {
        let reader = match self {
            Self::Plain(r) => r,
            Self::Gzip(r) => r.into_inner(),
        };
        if !reader.buffer().is_empty() || reader.get_ref().remaining() != 0 {
            return Err(invalid(format!("{ctx}: bytes after the end of the compressed stream")));
        }
        Ok(())
    }
}

fn cancelled(cancel: &AtomicBool) -> bool {
    cancel.load(Ordering::Relaxed)
}

/// Check a layer blob's sha256 before anything decompresses it.
fn verify_compressed(file: &File, layer: &LayerRef, cancel: &AtomicBool, ctx: &str) -> Result<()> {
    let mut reader = SliceReader::new(file, layer.blob);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        if cancelled(cancel) {
            return Err(StoreError::Cancelled);
        }
        let n = reader
            .read(&mut buf)
            .map_err(|e| StoreError::io(format!("{ctx}: reading blob"), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hex_of(&hasher.finalize()) != layer.compressed_digest {
        return Err(invalid(format!("{ctx}: blob digest mismatch")));
    }
    Ok(())
}

/// Decompress one layer and feed its entries to `f`, then check its diff_id.
#[allow(clippy::too_many_arguments)]
fn stream_layer(
    file: &File,
    layer: &LayerRef,
    ctx: &str,
    budget: &Budget,
    scanned: &mut u64,
    opts: &OciImportOptions,
    cancel: &AtomicBool,
    mut f: impl FnMut(&TarEntry, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let compressed = BufReader::new(SliceReader::new(file, layer.blob));
    let decoded = if layer.gzip {
        Decoded::Gzip(MultiGzDecoder::new(compressed))
    } else {
        Decoded::Plain(compressed)
    };
    let reader = Hashing {
        inner: Limited {
            inner: decoded,
            budget,
        },
        hasher: Sha256::new(),
    };
    let limits = TarLimits {
        max_entries: opts.max_scanned_entries,
        max_ext_bytes: opts.max_ext_header_bytes,
    };
    let over_budget = || {
        budget.exceeded.get().then(|| {
            invalid(format!(
                "decompressed layers exceed {} bytes",
                opts.max_unpacked_bytes
            ))
        })
    };
    let mut reader = tarstream::for_each_entry(reader, limits, scanned, ctx, |e, data| {
        if cancelled(cancel) {
            return Err(StoreError::Cancelled);
        }
        f(e, data)
    })
    .map_err(|e| over_budget().unwrap_or(e))?;
    // Hash and count everything up to the end of the stream, not only the tar entries.
    tarstream::drain(&mut reader, &|| cancelled(cancel)).map_err(|e| {
        if let Some(limit) = over_budget() {
            limit
        } else if cancelled(cancel) {
            StoreError::Cancelled
        } else {
            invalid(format!("{ctx}: reading layer: {e}"))
        }
    })?;
    let Hashing { inner, hasher } = reader;
    inner.inner.finish(ctx)?;
    if hex_of(&hasher.finalize()) != layer.diff_id {
        return Err(invalid(format!("{ctx}: diff_id mismatch")));
    }
    Ok(())
}

fn meta_of(e: &TarEntry, ctx: &str) -> Result<Meta> {
    let limit = u64::from(u16::MAX) + 1;
    if e.uid >= limit || e.gid >= limit {
        return Err(tarstream::reject(
            ctx,
            format!("{:?}: owner {}:{} is outside 0..65536", e.path, e.uid, e.gid),
        ));
    }
    Ok(Meta {
        uid: e.uid as u32,
        gid: e.gid as u32,
        mode: e.mode & 0o7777,
    })
}

/// Reduce a layer entry to its merge-tree scan record and the string bytes it holds.
fn to_scan(e: &TarEntry, opts: &OciImportOptions, ctx: &str) -> Result<(Scan, usize)> {
    let (path, kind, meta) = match e.kind {
        Kind::Dir => (normalize_entry(&e.path, true, false, ctx)?, ScanKind::Dir, meta_of(e, ctx)?),
        Kind::Regular => {
            let path = normalize_entry(&e.path, false, true, ctx)?;
            match whiteout_kind(split_parent(&path).1, ctx)? {
                Some(opaque) => {
                    if e.size != 0 {
                        return Err(tarstream::reject(ctx, format!("whiteout {path:?} is not empty")));
                    }
                    let kind = if opaque { ScanKind::Opaque } else { ScanKind::Whiteout };
                    (path, kind, Meta::DEFAULT_DIR)
                }
                None => {
                    if e.size > opts.max_file_bytes {
                        return Err(tarstream::reject(
                            ctx,
                            format!("{path:?} is larger than {} bytes", opts.max_file_bytes),
                        ));
                    }
                    (path, ScanKind::File, meta_of(e, ctx)?)
                }
            }
        }
        Kind::Symlink => {
            check_symlink_target(e.link.as_deref().unwrap_or_default(), ctx)?;
            (normalize_entry(&e.path, false, false, ctx)?, ScanKind::Symlink, meta_of(e, ctx)?)
        }
        Kind::Hardlink => {
            let target = normalize_link_target(e.link.as_deref().unwrap_or_default(), ctx)?;
            let path = normalize_entry(&e.path, false, false, ctx)?;
            (path, ScanKind::Hardlink(target.into()), Meta::DEFAULT_DIR)
        }
        Kind::Char | Kind::Block | Kind::Fifo => {
            (normalize_entry(&e.path, false, false, ctx)?, ScanKind::Special, Meta::DEFAULT_DIR)
        }
    };
    let bytes = path.len()
        + match &kind {
            ScanKind::Hardlink(t) => t.len(),
            _ => 0,
        };
    if e.kind != Kind::Dir && path.is_empty() {
        return Err(tarstream::reject(ctx, "only a directory may name the root"));
    }
    Ok((
        Scan {
            entry: e.index,
            path: path.into(),
            kind,
            meta,
        },
        bytes,
    ))
}

/// Verify the image and run pass 1. Creates nothing on disk.
pub fn plan_oci_import(
    archive: &File,
    opts: &OciImportOptions,
    platform: &OciPlatform,
    cancel: &AtomicBool,
) -> Result<OciPlan> {
    let image = layout::load_image(archive, opts, platform)?;
    let mut tree = MergeTree::new(TreeLimits {
        max_nodes: opts.max_tree_nodes,
        max_slots: opts.max_tree_nodes.saturating_mul(2),
        max_name_bytes: opts.max_name_bytes,
    });
    let budget = Budget::new(opts.max_unpacked_bytes);
    let mut scanned = 0u64;
    let mut skipped = 0u64;
    for (i, layer) in image.layers.iter().enumerate() {
        let index = u16::try_from(i).map_err(|_| invalid("too many layers"))?;
        let ctx = format!("layer {i}");
        verify_compressed(archive, layer, cancel, &ctx)?;
        let mut scan = Vec::new();
        stream_layer(archive, layer, &ctx, &budget, &mut scanned, opts, cancel, |e, _data| {
            let (s, bytes) = to_scan(e, opts, &ctx)?;
            tree.charge_scan(bytes)?;
            scan.push(s);
            Ok(())
        })?;
        skipped += tree.apply_layer(index, &scan, &ctx)?;
    }
    let plan = tree.plan();
    Ok(OciPlan {
        image,
        tree,
        plan,
        skipped_special_entries: skipped,
    })
}

/// Pass 2: write the planned rootfs into the empty directory `dest`.
///
/// Directories first (mode `0700` while filling), then each layer's surviving files and
/// symlinks in stream order, then directory owners and modes from the deepest up (F4).
#[cfg(target_os = "linux")]
pub(crate) fn write_plan(
    plan: &OciPlan,
    archive: &File,
    dest: &std::path::Path,
    opts: &OciImportOptions,
    cancel: &AtomicBool,
) -> Result<()> {
    let root = crate::openat2::linux_impl::open_root_dir(dest)
        .map_err(|e| StoreError::io_or_enospc(format!("opening {:?}", dest.display().to_string()), e))?;
    write_plan_into(plan, archive, &root, opts, cancel)
}

/// Pass 2 into the empty directory `root`, an open directory fd (not `O_PATH`). This is what
/// the unpack worker runs on the target mount it is handed.
#[cfg(target_os = "linux")]
pub fn write_plan_into(
    plan: &OciPlan,
    archive: &File,
    root: &std::os::fd::OwnedFd,
    opts: &OciImportOptions,
    cancel: &AtomicBool,
) -> Result<()> {
    use crate::openat2::linux_impl as fs;

    let io_err = |what: &str, rel: &str, e: io::Error| StoreError::io_or_enospc(format!("{what} {rel:?}"), e);
    let tree = &plan.tree;
    let layout = &plan.plan;

    for &id in &layout.dirs {
        if cancelled(cancel) {
            return Err(StoreError::Cancelled);
        }
        let rel = tree.rel_path(id);
        let (parent, leaf) = split_parent(&rel);
        let parent_fd = fs::open_dir_in_root(root, parent).map_err(|e| io_err("opening", parent, e))?;
        fs::mkdir_in_dir(&parent_fd, leaf, 0o700).map_err(|e| io_err("mkdir", &rel, e))?;
    }

    let budget = Budget::new(opts.max_unpacked_bytes);
    let mut scanned = 0u64;
    for (i, layer) in plan.image.layers.iter().enumerate() {
        let index = u16::try_from(i).map_err(|_| invalid("too many layers"))?;
        let ctx = format!("layer {i}");
        stream_layer(archive, layer, &ctx, &budget, &mut scanned, opts, cancel, |e, data| {
            let key = EntryRef {
                layer: index,
                entry: e.index,
            };
            if let Some(nodes) = layout.files.get(&key) {
                if e.kind != Kind::Regular {
                    return Err(invalid(format!("{ctx}: entry {} changed between passes", e.index)));
                }
                let first = nodes[0];
                let rel = tree.rel_path(first);
                let meta = tree.meta(first);
                let mut file = fs::create_file_in_root(root, &rel).map_err(|e| io_err("creating", &rel, e))?;
                let written = io::copy(&mut data.take(e.size), &mut file).map_err(|e| io_err("writing", &rel, e))?;
                if written != e.size {
                    return Err(invalid(format!("{ctx}: {rel:?} is truncated")));
                }
                // Link the rest of the group while the file is still ours and 0600, then set the
                // owner and mode once on the shared inode (R-009-C4).
                let src: Vec<&str> = rel.split('/').collect();
                for &other in &nodes[1..] {
                    let dst = tree.rel_path(other);
                    let dst_comps: Vec<&str> = dst.split('/').collect();
                    fs::create_hardlink_in_root(root, &src, &dst_comps).map_err(|e| io_err("linking", &dst, e))?;
                }
                fs::fchown_fd(&file, meta.uid, meta.gid).map_err(|e| io_err("chown", &rel, e))?;
                fs::fchmod_exact(&file, meta.mode & 0o777).map_err(|e| io_err("chmod", &rel, e))?;
                drop(file);
            } else if let Some(&node) = layout.symlinks.get(&key) {
                let target = e.link.as_deref().unwrap_or_default();
                if e.kind != Kind::Symlink {
                    return Err(invalid(format!("{ctx}: entry {} changed between passes", e.index)));
                }
                check_symlink_target(target, &ctx)?;
                let rel = tree.rel_path(node);
                let (parent, leaf) = split_parent(&rel);
                let parent_fd = fs::open_dir_in_root(root, parent).map_err(|e| io_err("opening", parent, e))?;
                fs::create_symlink_in_dir(&parent_fd, leaf, target).map_err(|e| io_err("symlink", &rel, e))?;
                let meta = tree.meta(node);
                fs::fchownat_nofollow(&parent_fd, leaf, meta.uid, meta.gid).map_err(|e| io_err("chown", &rel, e))?;
            }
            Ok(())
        })?;
    }

    for &id in layout.dirs.iter().rev() {
        if cancelled(cancel) {
            return Err(StoreError::Cancelled);
        }
        let rel = tree.rel_path(id);
        let fd = fs::open_dir_in_root(root, &rel).map_err(|e| io_err("opening", &rel, e))?;
        let meta = tree.meta(id);
        fs::fchown_fd(&fd, meta.uid, meta.gid).map_err(|e| io_err("chown", &rel, e))?;
        fs::fchmod_exact(&fd, meta.mode & 0o1777).map_err(|e| io_err("chmod", &rel, e))?;
    }
    let meta = tree.meta(tree::ROOT);
    fs::fchown_fd(root, meta.uid, meta.gid).map_err(|e| io_err("chown", "/", e))?;
    fs::fchmod_exact(root, meta.mode & 0o1777).map_err(|e| io_err("chmod", "/", e))?;
    Ok(())
}

#[cfg(test)]
mod tests;
