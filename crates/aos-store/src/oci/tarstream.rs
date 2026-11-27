//! Raw tar reading for OCI layers and the outer image archive.
//!
//! The `tar` crate's default iterator reads PAX (`x`) and GNU long-name (`L`/`K`) headers into
//! memory without a size limit and silently falls back to the USTAR fields when a PAX value is
//! malformed. Entries are therefore read with `raw(true)` and extension headers are handled
//! here, under a size cap and a strict state machine (design-final F2).

use std::io::{self, Read};

use tar::{Archive, EntryType};

use crate::error::{Result, StoreError};

/// Entry types an OCI tar may carry once extension headers are folded in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Regular,
    Dir,
    Symlink,
    Hardlink,
    Char,
    Block,
    Fifo,
}

/// One real (non-extension) tar entry with its extension headers applied.
#[derive(Debug, Clone)]
pub(crate) struct TarEntry {
    /// Position among the real entries of this stream, starting at 0.
    pub index: u32,
    pub kind: Kind,
    /// Raw path as stored (not yet normalized).
    pub path: String,
    /// Link target of a symlink or hardlink.
    pub link: Option<String>,
    pub size: u64,
    pub uid: u64,
    pub gid: u64,
    pub mode: u32,
    /// Offset of the entry's data within the stream.
    pub data_offset: u64,
}

/// Limits applied while reading one tar stream.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TarLimits {
    /// Cap on headers read, extension headers included, shared across streams of one pass.
    pub max_entries: u64,
    /// Cap on the size of one `x`, `L` or `K` header.
    pub max_ext_bytes: u64,
}

#[derive(Debug, Default)]
struct Pax {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    uid: Option<u64>,
    gid: Option<u64>,
}

#[derive(Debug, Default)]
struct Pending {
    pax: Option<Pax>,
    long_name: Option<String>,
    long_link: Option<String>,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.pax.is_none() && self.long_name.is_none() && self.long_link.is_none()
    }
}

pub(crate) fn reject(ctx: &str, reason: impl Into<String>) -> StoreError {
    StoreError::UnsafeTarEntry {
        path: ctx.to_owned(),
        reason: reason.into(),
    }
}

/// Read every real entry of the tar stream `reader`, calling `f` with the entry and a reader
/// over its data, then return `reader` positioned after the end-of-archive marker.
///
/// `scanned` counts headers across calls so one cap covers all layers of a pass.
pub(crate) fn for_each_entry<R: Read>(
    reader: R,
    limits: TarLimits,
    scanned: &mut u64,
    ctx: &str,
    mut f: impl FnMut(&TarEntry, &mut dyn Read) -> Result<()>,
) -> Result<R> {
    let mut archive = Archive::new(reader);
    {
        let entries = archive
            .entries()
            .map_err(|e| reject(ctx, format!("reading tar: {e}")))?
            .raw(true);
        let mut pending = Pending::default();
        let mut index: u32 = 0;
        for item in entries {
            let mut entry = item.map_err(|e| reject(ctx, format!("malformed tar entry: {e}")))?;
            *scanned += 1;
            if *scanned > limits.max_entries {
                return Err(reject(
                    ctx,
                    format!("more than {} tar headers", limits.max_entries),
                ));
            }
            let header = entry.header().clone();
            let etype = header.entry_type();
            let size = header
                .entry_size()
                .map_err(|e| reject(ctx, format!("invalid size field: {e}")))?;

            if matches!(
                etype,
                EntryType::XHeader | EntryType::GNULongName | EntryType::GNULongLink
            ) {
                if size > limits.max_ext_bytes {
                    return Err(reject(
                        ctx,
                        format!(
                            "extension header of {size} bytes exceeds {}",
                            limits.max_ext_bytes
                        ),
                    ));
                }
                let mut buf = Vec::with_capacity(size as usize);
                (&mut entry)
                    .take(size)
                    .read_to_end(&mut buf)
                    .map_err(|e| reject(ctx, format!("reading extension header: {e}")))?;
                if buf.len() as u64 != size {
                    return Err(reject(ctx, "truncated extension header"));
                }
                match etype {
                    EntryType::XHeader => {
                        if pending.pax.is_some() {
                            return Err(reject(ctx, "two PAX headers for one entry"));
                        }
                        pending.pax = Some(parse_pax(&buf, ctx)?);
                    }
                    EntryType::GNULongName => {
                        if pending.long_name.is_some() {
                            return Err(reject(ctx, "two GNU long names for one entry"));
                        }
                        pending.long_name = Some(gnu_long_value(&buf, ctx)?);
                    }
                    _ => {
                        if pending.long_link.is_some() {
                            return Err(reject(ctx, "two GNU long link names for one entry"));
                        }
                        pending.long_link = Some(gnu_long_value(&buf, ctx)?);
                    }
                }
                continue;
            }

            let kind = match etype {
                EntryType::Regular => Kind::Regular,
                EntryType::Directory => Kind::Dir,
                EntryType::Symlink => Kind::Symlink,
                EntryType::Link => Kind::Hardlink,
                EntryType::Char => Kind::Char,
                EntryType::Block => Kind::Block,
                EntryType::Fifo => Kind::Fifo,
                EntryType::XGlobalHeader => {
                    return Err(reject(ctx, "PAX global headers are not accepted"));
                }
                EntryType::GNUSparse => {
                    return Err(reject(ctx, "GNU sparse entries are not accepted"));
                }
                other => {
                    return Err(reject(ctx, format!("unsupported tar entry type {other:?}")));
                }
            };

            let ext = std::mem::take(&mut pending);
            let pax = ext.pax.unwrap_or_default();
            if pax.path.is_some() && ext.long_name.is_some() {
                return Err(reject(ctx, "entry has both a PAX path and a GNU long name"));
            }
            if pax.linkpath.is_some() && ext.long_link.is_some() {
                return Err(reject(ctx, "entry has both a PAX linkpath and a GNU long link"));
            }
            let path = match pax.path.or(ext.long_name) {
                Some(p) => p,
                None => utf8(&header.path_bytes(), ctx, "path")?,
            };
            let ext_link = pax.linkpath.or(ext.long_link);
            let link = if matches!(kind, Kind::Symlink | Kind::Hardlink) {
                let target = match ext_link {
                    Some(l) => l,
                    None => match header.link_name_bytes() {
                        Some(b) => utf8(&b, ctx, "link name")?,
                        None => String::new(),
                    },
                };
                if target.is_empty() {
                    return Err(reject(ctx, format!("link {path:?} has no target")));
                }
                Some(target)
            } else {
                if ext_link.is_some() {
                    return Err(reject(ctx, format!("{path:?} is not a link but has a link name")));
                }
                None
            };
            if let Some(pax_size) = pax.size
                && pax_size != size
            {
                return Err(reject(
                    ctx,
                    format!("{path:?}: PAX size {pax_size} differs from header size {size}"),
                ));
            }
            if kind != Kind::Regular && size != 0 {
                return Err(reject(ctx, format!("{path:?}: non-regular entry carries {size} data bytes")));
            }
            let uid = match pax.uid {
                Some(v) => v,
                None => header
                    .uid()
                    .map_err(|e| reject(ctx, format!("{path:?}: invalid uid field: {e}")))?,
            };
            let gid = match pax.gid {
                Some(v) => v,
                None => header
                    .gid()
                    .map_err(|e| reject(ctx, format!("{path:?}: invalid gid field: {e}")))?,
            };
            let mode = header
                .mode()
                .map_err(|e| reject(ctx, format!("{path:?}: invalid mode field: {e}")))?;
            let te = TarEntry {
                index,
                kind,
                path,
                link,
                size,
                uid,
                gid,
                mode,
                data_offset: entry.raw_file_position(),
            };
            index = index
                .checked_add(1)
                .ok_or_else(|| reject(ctx, "too many entries"))?;
            f(&te, &mut entry)?;
        }
        if !pending.is_empty() {
            return Err(reject(ctx, "extension header at the end of the archive describes no entry"));
        }
    }
    Ok(archive.into_inner())
}

fn utf8(bytes: &[u8], ctx: &str, what: &str) -> Result<String> {
    String::from_utf8(bytes.to_vec()).map_err(|_| reject(ctx, format!("non-UTF-8 {what}")))
}

/// GNU `L`/`K` payloads end in one NUL by convention; strip at most one.
fn gnu_long_value(buf: &[u8], ctx: &str) -> Result<String> {
    let bytes = buf.strip_suffix(b"\0").unwrap_or(buf);
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(reject(ctx, "empty GNU long name or one with an inner NUL"));
    }
    utf8(bytes, ctx, "GNU long name")
}

/// Parse PAX records `"<len> <key>=<value>\n"` by their length prefix, never by newlines.
fn parse_pax(buf: &[u8], ctx: &str) -> Result<Pax> {
    let mut pax = Pax::default();
    let mut pos = 0usize;
    while pos < buf.len() {
        let rest = &buf[pos..];
        let sp = rest
            .iter()
            .take(21)
            .position(|&b| b == b' ')
            .filter(|&i| i > 0)
            .ok_or_else(|| reject(ctx, "malformed PAX record length"))?;
        let digits = &rest[..sp];
        if !digits.iter().all(u8::is_ascii_digit) {
            return Err(reject(ctx, "malformed PAX record length"));
        }
        let len: usize = std::str::from_utf8(digits)
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| reject(ctx, "malformed PAX record length"))?;
        if len <= sp + 2 || len > rest.len() {
            return Err(reject(ctx, "PAX record length out of range"));
        }
        let record = &rest[..len];
        if record[len - 1] != b'\n' {
            return Err(reject(ctx, "PAX record does not end in a newline"));
        }
        let kv = &record[sp + 1..len - 1];
        let eq = kv
            .iter()
            .position(|&b| b == b'=')
            .ok_or_else(|| reject(ctx, "PAX record without '='"))?;
        let key = std::str::from_utf8(&kv[..eq])
            .ok()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| reject(ctx, "invalid PAX key"))?;
        let value = &kv[eq + 1..];
        if key.starts_with("GNU.sparse.") {
            return Err(reject(ctx, "PAX GNU.sparse records are not accepted"));
        }
        match key {
            "path" => set_once(&mut pax.path, pax_string(value, ctx, key)?, ctx, key)?,
            "linkpath" => set_once(&mut pax.linkpath, pax_string(value, ctx, key)?, ctx, key)?,
            "size" => set_once(&mut pax.size, pax_number(value, ctx, key)?, ctx, key)?,
            "uid" => set_once(&mut pax.uid, pax_number(value, ctx, key)?, ctx, key)?,
            "gid" => set_once(&mut pax.gid, pax_number(value, ctx, key)?, ctx, key)?,
            _ => {}
        }
        pos += len;
    }
    Ok(pax)
}

fn set_once<T>(slot: &mut Option<T>, value: T, ctx: &str, key: &str) -> Result<()> {
    if slot.is_some() {
        return Err(reject(ctx, format!("PAX key {key:?} given twice")));
    }
    *slot = Some(value);
    Ok(())
}

fn pax_string(value: &[u8], ctx: &str, key: &str) -> Result<String> {
    if value.is_empty() || value.contains(&0) {
        return Err(reject(ctx, format!("PAX {key} is empty or contains NUL")));
    }
    utf8(value, ctx, key)
}

fn pax_number(value: &[u8], ctx: &str, key: &str) -> Result<u64> {
    if value.is_empty() || value.len() > 20 || !value.iter().all(u8::is_ascii_digit) {
        return Err(reject(ctx, format!("PAX {key} is not a decimal number")));
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| reject(ctx, format!("PAX {key} is out of range")))
}

/// Read `reader` to its end, discarding the bytes, checking `cancelled` between chunks.
pub(crate) fn drain(reader: &mut impl Read, cancelled: &dyn Fn() -> bool) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if cancelled() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        if reader.read(&mut buf)? == 0 {
            return Ok(());
        }
    }
}
