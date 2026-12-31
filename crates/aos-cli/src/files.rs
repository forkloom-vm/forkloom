//! `aos world read | write | ls | unpack`: files in and out of a running World.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, anyhow};
use aos_cli::client::format_status;
use aos_cli::proto::world_service_client::WorldServiceClient;
use aos_cli::proto::{
    FencingToken, FileKind, IdempotencyKey, ListDirectoryRequest, ReadFileRequest,
    ReadFileResponse, UnpackTarHeader, UnpackTarRequest, WriteFileHeader, WriteFileRequest,
    unpack_tar_request, write_file_request,
};
use clap::{Args, Subcommand};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

/// What `ls` shows at most. The World says what is in it, and need not come to an end.
const MAX_ENTRIES: usize = 100_000;
const CHUNK: usize = 256 * 1024;

#[derive(Args, Debug)]
pub struct Upload {
    world_id: String,
    /// Absolute path in the World.
    path: String,
    #[arg(long)]
    fence: u64,
    /// The file to send; standard input if there is none.
    #[arg(long, value_name = "FILE")]
    from: Option<PathBuf>,
    /// Make the missing directories of the path.
    #[arg(long, default_value_t = false)]
    create_parents: bool,
    #[arg(long)]
    request_id: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum FilesCmd {
    /// Write a file of a running World to standard output.
    Read {
        world_id: String,
        /// Absolute path in the World.
        path: String,
    },
    /// Write a file into a running World, in place of the one that is there.
    Write {
        #[command(flatten)]
        upload: Upload,
        /// Permissions, in octal; without them those of the file that is replaced, or 644.
        #[arg(long, value_parser = parse_mode)]
        mode: Option<u32>,
    },
    /// List a directory of a running World.
    Ls {
        world_id: String,
        /// Absolute path in the World.
        path: String,
    },
    /// Unpack a tar, which is not compressed, into a directory of a running World.
    Unpack {
        #[command(flatten)]
        upload: Upload,
    },
}

fn parse_mode(s: &str) -> Result<u32, String> {
    match u32::from_str_radix(s, 8) {
        Ok(m @ 1..=0o777) => Ok(m),
        _ => Err("it must be from 1 to 777, in octal".into()),
    }
}

fn failed(s: tonic::Status) -> anyhow::Error {
    anyhow!("{}", format_status(&s))
}

/// Send `from`, and `end` if that was all of it.
async fn feed<T>(
    from: Option<PathBuf>,
    to: mpsc::Sender<T>,
    to_msg: impl Fn(Vec<u8>) -> T,
    end: T,
) -> Result<()> {
    let mut file: Box<dyn AsyncRead + Unpin> = match &from {
        Some(p) => Box::new(
            tokio::fs::File::open(p)
                .await
                .with_context(|| format!("open {}", p.display()))?,
        ),
        None => Box::new(tokio::io::stdin()),
    };
    loop {
        let mut piece = Vec::with_capacity(CHUNK);
        let mut part = (&mut file).take(CHUNK as u64);
        let n = part.read_to_end(&mut piece).await;
        let whole = n.context("reading what is to be sent")? == 0;
        // If nobody takes it, agentd has refused the rest, and says why.
        if whole {
            let _ = to.send(end).await;
            return Ok(());
        }
        if to.send(to_msg(piece)).await.is_err() {
            return Ok(());
        }
    }
}

/// `text` without what would steer a terminal.
pub fn printable(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// What `aos world read` has of a file.
#[derive(Default)]
struct SoFar {
    len: u64,
    /// Size and `ctime_ns` of the first piece.
    first: Option<(u64, i64)>,
}

impl SoFar {
    /// Whether `piece` can be the next one.
    fn add(&mut self, piece: &ReadFileResponse) -> bool {
        self.len += piece.data.len() as u64;
        let is_first = self.first.is_none();
        let now = (piece.size, piece.ctime_ns);
        let first = *self.first.get_or_insert(now);
        // Files of /sys, for example, do not know their size: one piece needs no check.
        if is_first && piece.eof {
            return true;
        }
        // One without data that is not the end would be asked for again and again.
        now == first
            && self.len <= first.0
            && (self.len == first.0 || !piece.eof)
            && (piece.eof || !piece.data.is_empty())
    }
}

pub async fn run(channel: Channel, owner: &str, json: bool, cmd: FilesCmd) -> Result<ExitCode> {
    let mut c = WorldServiceClient::new(channel);
    let owner = owner.to_owned();
    let key = |owner: &str, id: Option<String>| {
        id.map(|request_id| IdempotencyKey {
            owner: owner.to_owned(),
            request_id,
        })
    };
    let print = |v: serde_json::Value| -> Result<()> {
        println!("{}", serde_json::to_string_pretty(&v)?);
        Ok(())
    };
    match cmd {
        FilesCmd::Read { world_id, path } => {
            let mut so_far = SoFar::default();
            loop {
                let req = ReadFileRequest {
                    world_id: world_id.clone(),
                    owner: owner.clone(),
                    path: path.clone(),
                    offset: so_far.len,
                    length: 0,
                };
                let r = c.read_file(req).await.map_err(failed)?.into_inner();
                if !so_far.add(&r) {
                    return Err(anyhow!("{path} changed while it was read; read it again"));
                }
                std::io::stdout().write_all(&r.data)?;
                if r.eof {
                    break;
                }
            }
            std::io::stdout().flush()?;
        }
        FilesCmd::Write { upload, mode } => {
            let header = WriteFileHeader {
                world_id: upload.world_id,
                idempotency_key: key(&owner, upload.request_id),
                owner,
                fencing_token: Some(FencingToken {
                    value: upload.fence,
                }),
                path: upload.path.clone(),
                mode: mode.unwrap_or(0),
                create_parents: upload.create_parents,
            };
            use write_file_request::Chunk;
            let msg = |c| WriteFileRequest { chunk: Some(c) };
            let (tx, rx) = mpsc::channel(2);
            let all = tokio_stream::once(msg(Chunk::Header(header))).chain(ReceiverStream::new(rx));
            let (r, ()) = tokio::try_join!(
                async { c.write_file(all).await.map_err(failed) },
                feed(
                    upload.from,
                    tx,
                    |d| msg(Chunk::Data(d)),
                    msg(Chunk::End(true))
                )
            )?;
            let n = r.into_inner().bytes_written;
            if json {
                print(json!({ "bytes_written": n }))?;
            } else {
                println!("wrote {} ({n} bytes)", upload.path);
            }
        }
        FilesCmd::Unpack { upload } => {
            let header = UnpackTarHeader {
                world_id: upload.world_id,
                idempotency_key: key(&owner, upload.request_id),
                owner,
                fencing_token: Some(FencingToken {
                    value: upload.fence,
                }),
                directory: upload.path.clone(),
                create_parents: upload.create_parents,
            };
            use unpack_tar_request::Chunk;
            let msg = |c| UnpackTarRequest { chunk: Some(c) };
            let (tx, rx) = mpsc::channel(2);
            let all = tokio_stream::once(msg(Chunk::Header(header))).chain(ReceiverStream::new(rx));
            let (r, ()) = tokio::try_join!(
                async { c.unpack_tar(all).await.map_err(failed) },
                feed(
                    upload.from,
                    tx,
                    |d| msg(Chunk::Data(d)),
                    msg(Chunk::End(true))
                )
            )?;
            let r = r.into_inner();
            if json {
                print(json!({ "entries": r.entries, "bytes": r.bytes }))?;
            } else {
                println!(
                    "unpacked {} entries into {} ({} bytes)",
                    r.entries, upload.path, r.bytes
                );
            }
        }
        FilesCmd::Ls { world_id, path } => {
            let mut all = Vec::new();
            let mut after = Vec::new();
            loop {
                let req = ListDirectoryRequest {
                    world_id: world_id.clone(),
                    owner: owner.clone(),
                    path: path.clone(),
                    after,
                    max_entries: 0,
                };
                let r = c.list_directory(req).await.map_err(failed)?.into_inner();
                all.extend(r.entries);
                after = r.next;
                if after.is_empty() {
                    break;
                }
                if all.len() >= MAX_ENTRIES {
                    return Err(anyhow!("{path} has more than {MAX_ENTRIES} entries"));
                }
            }
            let kind = |k| match k {
                FileKind::File => "file",
                FileKind::Directory => "directory",
                FileKind::Symlink => "symlink",
                FileKind::Other => "other",
                FileKind::Unspecified => "gone",
            };
            if json {
                let entry = |e: aos_cli::proto::DirectoryEntry| {
                    json!({
                        "kind": kind(e.kind()),
                        "name": e.name,
                        "not_utf8": e.not_utf8,
                        "size": e.size,
                        "mode": e.mode,
                    })
                };
                return print(all.into_iter().map(entry).collect()).map(|()| ExitCode::SUCCESS);
            }
            let mut out = std::io::stdout().lock();
            for e in all {
                writeln!(
                    out,
                    "{:9} {:04o} {:>12} {}",
                    kind(e.kind()),
                    e.mode,
                    e.size,
                    printable(&e.name)
                )?;
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_error_does_not_look_like_the_end() {
        // A directory can be opened on some systems, but not read.
        for from in ["/no/such/file", "."] {
            let (tx, mut rx) = mpsc::channel(1);
            feed(Some(from.into()), tx, Some, None).await.unwrap_err();
            assert_eq!(rx.recv().await, None);
        }
        let (tx, mut rx) = mpsc::channel(1);
        let this = concat!(env!("CARGO_MANIFEST_DIR"), "/src/files.rs");
        let sent = feed(Some(this.into()), tx, Some, None);
        let read = async {
            assert_eq!(
                rx.recv().await.unwrap().unwrap(),
                include_bytes!("files.rs")
            );
            assert_eq!(rx.recv().await, Some(None));
        };
        tokio::join!(sent, read).0.unwrap();
        assert_eq!(rx.recv().await, None);
    }

    #[test]
    fn pieces_that_do_not_fit_together_are_refused() {
        let piece = |len: usize, size, ctime_ns, eof| ReadFileResponse {
            data: vec![0; len],
            size,
            mode: 0o644,
            ctime_ns,
            eof,
        };
        let read = |pieces: &[ReadFileResponse]| {
            let mut so_far = SoFar::default();
            pieces.iter().all(|p| so_far.add(p))
        };
        assert!(read(&[piece(5, 7, 1, false), piece(2, 7, 1, true)]));
        assert!(read(&[piece(0, 4096, 1, true)]));
        for bad in [
            piece(2, 8, 1, true),
            piece(2, 7, 2, true),
            piece(3, 7, 1, true),
            piece(1, 7, 1, true),
            piece(0, 7, 1, false),
        ] {
            assert!(!read(&[piece(5, 7, 1, false), bad.clone()]), "{bad:?}");
        }
        assert!(!read(&[piece(0, 7, 1, false)]));
    }

    #[test]
    fn names_do_not_steer_the_terminal() {
        assert_eq!(printable("a\u{1b}[2J\nb\u{e9}"), "a\\u{1b}[2J\\nb\u{e9}");
        assert_eq!(
            [parse_mode("644"), parse_mode("0755")],
            [Ok(0o644), Ok(0o755)]
        );
        assert!(
            ["", "0", "8", "1000", "-1"]
                .iter()
                .all(|m| parse_mode(m).is_err())
        );
    }
}
