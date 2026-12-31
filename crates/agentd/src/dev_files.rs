//! The file operations of [`crate::backend::InMemorySandboxBackend`], on the directory that is its
//! world. For tests and development, on any system: such a world has no links, and nobody else
//! writes to it.

use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use aos_guest::{DirEntry, FileChunk, FileKind, Listing};
use aos_sandbox::{FileOp, FileReply};

use crate::backend::extract_ustar_safely;
use crate::error::BackendError;

fn failed(path: &str, e: &io::Error) -> BackendError {
    match e.kind() {
        io::ErrorKind::NotFound => BackendError::FileNotFound(path.to_owned()),
        io::ErrorKind::PermissionDenied
        | io::ErrorKind::NotADirectory
        | io::ErrorKind::IsADirectory => BackendError::FileRefused(format!("{path}: {e}")),
        _ => BackendError::Internal(format!("{path}: {e}")),
    }
}

/// Where `path` of the world at `root` is.
fn resolve(root: &Path, path: &str) -> Result<PathBuf, BackendError> {
    let mut at = root.to_path_buf();
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        // On Windows a part can be more than a name.
        if part == ".." || part.contains(['\\', ':']) {
            return Err(BackendError::FileRefused(format!(
                "{path}: not in a world of the development backend"
            )));
        }
        at.push(part);
    }
    Ok(at)
}

fn mode(meta: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    return std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o7777;
    #[cfg(not(unix))]
    if meta.is_dir() { 0o755 } else { 0o644 }
}

pub(crate) fn run(root: &Path, op: FileOp<'_>) -> Result<FileReply, BackendError> {
    match op {
        FileOp::Read {
            path,
            offset,
            length,
        } => read(root, &path, offset, length),
        FileOp::List {
            path,
            after,
            max_entries,
        } => list(root, &path, &after, max_entries),
        FileOp::Write {
            path,
            mode,
            create_parents,
            data,
        } => {
            let to = resolve(root, &path)?;
            if create_parents && let Some(dir) = to.parent() {
                fs::create_dir_all(dir).map_err(|e| failed(&path, &e))?;
            }
            let old = match fs::symlink_metadata(&to) {
                Ok(m) if !m.is_file() => {
                    return Err(BackendError::FileRefused(format!(
                        "{path}: not a regular file"
                    )));
                }
                Ok(m) => Some(self::mode(&m)),
                Err(_) => None,
            };
            let mode = if mode == 0 {
                old.unwrap_or(0o644)
            } else {
                mode
            };
            static UPLOADS: AtomicU64 = AtomicU64::new(0);
            let nth = UPLOADS.fetch_add(1, Ordering::Relaxed);
            let temp = to.with_file_name(format!(".aos-upload-{nth}.tmp"));
            let written = fs::File::create(&temp).and_then(|mut f| {
                let n = io::copy(data, &mut f)?;
                #[cfg(unix)]
                f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(mode))?;
                drop(f);
                fs::rename(&temp, &to)?;
                Ok(n)
            });
            let _ = mode;
            written.map(FileReply::Written).map_err(|e| {
                let _ = fs::remove_file(&temp);
                failed(&path, &e)
            })
        }
        FileOp::Unpack {
            directory,
            create_parents,
            data,
        } => {
            let to = resolve(root, &directory)?;
            if create_parents {
                fs::create_dir_all(&to).map_err(|e| failed(&directory, &e))?;
            }
            fs::read_dir(&to).map_err(|e| failed(&directory, &e))?;
            let mut tar = Vec::new();
            data.read_to_end(&mut tar)
                .map_err(|e| BackendError::Internal(e.to_string()))?;
            extract_ustar_safely(&to, &tar).map(FileReply::Unpacked)
        }
    }
}

fn read(root: &Path, path: &str, offset: u64, length: usize) -> Result<FileReply, BackendError> {
    let fail = |e| failed(path, &e);
    let at = resolve(root, path)?;
    let meta = fs::symlink_metadata(&at).map_err(fail)?;
    if !meta.is_file() {
        return Err(BackendError::FileRefused(format!(
            "{path}: not a regular file"
        )));
    }
    let mut file = fs::File::open(&at).map_err(fail)?;
    file.seek(SeekFrom::Start(offset)).map_err(fail)?;
    let mut data = Vec::new();
    file.take(length as u64)
        .read_to_end(&mut data)
        .map_err(fail)?;
    let changed = meta.modified().ok();
    let changed = changed.and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    Ok(FileReply::Read(FileChunk {
        eof: data.len() < length,
        data,
        size: meta.len(),
        mode: mode(&meta),
        ctime_ns: changed.map_or(0, |d| d.as_nanos() as i64),
    }))
}

fn list(root: &Path, path: &str, after: &[u8], max: usize) -> Result<FileReply, BackendError> {
    let fail = |e| failed(path, &e);
    let mut entries = Vec::new();
    for entry in fs::read_dir(resolve(root, path)?).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let name = entry.file_name().into_encoded_bytes();
        if name.as_slice() <= after {
            continue;
        }
        let meta = entry.metadata().map_err(fail)?;
        entries.push(DirEntry {
            name: aos_guest::BytesPayload(name),
            kind: if meta.is_dir() {
                FileKind::Directory
            } else {
                FileKind::File
            },
            size: meta.len(),
            mode: mode(&meta),
        });
    }
    entries.sort_by(|a, b| a.name.0.cmp(&b.name.0));
    let has_more = entries.len() > max;
    entries.truncate(max);
    Ok(FileReply::List(Listing { entries, has_more }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes `path` while it is being read.
    struct Meanwhile<'a>(&'a Path, bool);

    impl Read for Meanwhile<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if std::mem::replace(&mut self.1, true) {
                return Ok(0);
            }
            write(self.0, "/b", &mut &b"second"[..]);
            buf[..5].copy_from_slice(b"first");
            Ok(5)
        }
    }

    fn write(root: &Path, path: &str, data: &mut (dyn Read + Send)) {
        let op = FileOp::Write {
            path: path.to_owned(),
            mode: 0,
            create_parents: false,
            data,
        };
        run(root, op).unwrap();
    }

    #[test]
    fn two_writes_in_a_directory_do_not_mix() {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), "/a", &mut Meanwhile(root.path(), false));
        let read = |name| fs::read(root.path().join(name)).unwrap();
        assert_eq!((read("a"), read("b")), (b"first".into(), b"second".into()));
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
    }
}
