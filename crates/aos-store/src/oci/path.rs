//! Path rules for OCI layer entries (r2 §2.3, §2.5; design-final F8.3).
//!
//! POSIX only: no case folding or Unicode normalization. `.git` and backslashes are allowed,
//! unlike `PatchPathValidator`, which `ImportTar` keeps using.

use crate::error::Result;
use crate::oci::tarstream::reject;

/// Longest relative path accepted. Below `PATH_MAX` so host code that prefixes the pool path
/// still fits.
pub(crate) const MAX_PATH_BYTES: usize = 3072;
/// Longest single component (`NAME_MAX`).
pub(crate) const MAX_COMPONENT_BYTES: usize = 255;
/// Deepest path accepted. Bounds per-entry path walks and recursive host walkers.
pub(crate) const MAX_PATH_DEPTH: usize = 256;

/// Prefix marking a whiteout.
pub(crate) const WHITEOUT_PREFIX: &str = ".wh.";
/// Opaque-directory marker.
pub(crate) const OPAQUE_MARKER: &str = ".wh..wh..opq";

/// Normalize an entry path: strip leading `./`, and one trailing `/` on directories. Returns
/// `""` for the root, which only a directory may name. `.wh.` may start only the last
/// component, and only when `whiteout_leaf` is set.
pub(crate) fn normalize_entry(raw: &str, is_dir: bool, whiteout_leaf: bool, ctx: &str) -> Result<String> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(reject(ctx, format!("empty path or one with NUL: {raw:?}")));
    }
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    if s == "." {
        s = "";
    }
    if s.starts_with('/') {
        return Err(reject(ctx, format!("absolute path {raw:?}")));
    }
    if let Some(rest) = s.strip_suffix('/') {
        if !is_dir {
            return Err(reject(ctx, format!("non-directory path {raw:?} ends in '/'")));
        }
        s = rest;
    }
    if s.is_empty() {
        if is_dir {
            return Ok(String::new());
        }
        return Err(reject(ctx, format!("non-directory entry {raw:?} names the root")));
    }
    check_relative(s, whiteout_leaf, ctx)?;
    Ok(s.to_owned())
}

/// Normalize a hardlink target: like an entry path, but a single leading `/` is also allowed
/// (targets are relative to the archive root) and the root itself is not a valid target.
pub(crate) fn normalize_link_target(raw: &str, ctx: &str) -> Result<String> {
    let mut s = raw;
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    let s = s.strip_prefix('/').unwrap_or(s);
    if s.is_empty() || s.ends_with('/') || s.contains('\0') {
        return Err(reject(ctx, format!("invalid hardlink target {raw:?}")));
    }
    check_relative(s, false, ctx)?;
    Ok(s.to_owned())
}

/// Check a symlink target: any UTF-8 string without NUL of at most 4095 bytes.
pub(crate) fn check_symlink_target(target: &str, ctx: &str) -> Result<()> {
    if target.is_empty() || target.contains('\0') || target.len() > 4095 {
        return Err(reject(ctx, format!("invalid symlink target {target:?}")));
    }
    Ok(())
}

fn check_relative(s: &str, whiteout_leaf: bool, ctx: &str) -> Result<()> {
    if s.len() > MAX_PATH_BYTES {
        return Err(reject(ctx, format!("path longer than {MAX_PATH_BYTES} bytes")));
    }
    let comps: Vec<&str> = s.split('/').collect();
    if comps.len() > MAX_PATH_DEPTH {
        return Err(reject(ctx, format!("path deeper than {MAX_PATH_DEPTH} components")));
    }
    let last = comps.len() - 1;
    for (i, c) in comps.iter().enumerate() {
        if c.is_empty() || *c == "." || *c == ".." {
            return Err(reject(ctx, format!("path {s:?} has an empty, '.' or '..' component")));
        }
        if c.len() > MAX_COMPONENT_BYTES {
            return Err(reject(ctx, format!("path component longer than {MAX_COMPONENT_BYTES} bytes")));
        }
        if c.starts_with(WHITEOUT_PREFIX) && !(whiteout_leaf && i == last) {
            return Err(reject(ctx, format!("{s:?}: '.wh.' may only start a whiteout's own name")));
        }
    }
    Ok(())
}

/// Split a normalized path into its parent (`""` for top level) and last component.
pub(crate) fn split_parent(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

/// Components of a normalized path (`""` has none).
pub(crate) fn components(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty())
}
