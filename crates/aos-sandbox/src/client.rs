//! Host-side framed v1 RPC client talking to `aos-guest` over any `Read` + `Write` stream.
//!
//! Used by `NamespaceDriver` over an inherited `AF_UNIX` `socketpair` (and reusable
//! by Phase 2 `FirecrackerDriver` over `virtio-vsock` UDS).

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aos_guest::protocol::{DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_STREAM_CHUNK_BYTES};
use aos_guest::{
    BytesPayload, CodecError, ErrorCode, FileChunk, FrameCodec, GuestRequest, GuestResponse,
    Listing, MAX_FILE_CHUNK_BYTES, PROTOCOL_VERSION, RESEED_ENTROPY_LEN, RequestEnvelope,
    ResponseEnvelope, Unpacked,
};

use crate::config::{
    ExecOutputChunk, ExecReply, ExecRequest, FreezeOptions, FreezeReply, InspectRequest, PingReply,
    ReseedReply,
};
use crate::error::SandboxError;

/// Longest reply without output: a few numbers, or an error that names a program.
const MAX_PLAIN_REPLY_BYTES: usize = 64 * 1024;
/// Values in a reply. An `ExecResult` has about twenty.
const MAX_REPLY_VALUES: usize = 256;
/// `PATH_MAX`. No longer name can be executed, and the guest would repeat it in its error.
const MAX_PROGRAM_BYTES: usize = 4096;

/// What one entry of a `Listing` takes at most: its name in Base64, and the rest; its values.
const MAX_ENTRY_BYTES: usize = 512;
const MAX_ENTRY_VALUES: usize = 16;
const NAME_MAX: usize = 255;

/// Something to do with the files of a World. What is written is read from `data` to its end;
/// if that fails, the World is told, and gives the operation up.
pub enum FileOp<'a> {
    Read {
        path: String,
        offset: u64,
        /// `1..=`[`MAX_FILE_CHUNK_BYTES`]
        length: usize,
    },
    List {
        path: String,
        after: Vec<u8>,
        /// `1..=`[`aos_guest::MAX_LIST_ENTRIES`]
        max_entries: usize,
    },
    Write {
        path: String,
        mode: u32,
        create_parents: bool,
        data: &'a mut (dyn Read + Send),
    },
    Unpack {
        directory: String,
        create_parents: bool,
        data: &'a mut (dyn Read + Send),
    },
}

/// The outcome of a [`FileOp`] of the same kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileReply {
    Read(FileChunk),
    List(Listing),
    /// Bytes written.
    Written(u64),
    Unpacked(Unpacked),
}

/// What the guest was sent last during an upload.
enum Sent {
    /// The request, or a piece.
    More,
    End,
    /// `Abort`, for this reason.
    Abort(SandboxError),
}

/// Longest reply to an `Exec`: its output in Base64 (four pieces, each with padding).
fn max_exec_reply(req: &ExecRequest) -> usize {
    let out = req.max_output_bytes.unwrap_or(DEFAULT_MAX_OUTPUT_BYTES);
    let chunk = req.stream_chunk_bytes.unwrap_or(DEFAULT_STREAM_CHUNK_BYTES);
    let chunk = if req.stream { chunk } else { 0 };
    let raw = out.saturating_mul(2).max(chunk);
    (raw / 3 + 4)
        .saturating_mul(4)
        .saturating_add(MAX_PLAIN_REPLY_BYTES)
}

/// At least as many as there are values in the JSON text `json`.
fn count_values(json: &[u8]) -> usize {
    let (mut n, mut in_string, mut escaped) = (1, false, false);
    for b in json {
        match b {
            _ if escaped => escaped = false,
            b'\\' if in_string => escaped = true,
            b'"' => in_string = !in_string,
            b',' | b':' | b'[' | b'{' if !in_string => n += 1,
            _ => {}
        }
    }
    n
}

/// The error for a reply that is none to `what`: the guest's own, or a violation.
fn unexpected(what: &str, reply: GuestResponse) -> SandboxError {
    match reply {
        GuestResponse::Error { code, message } => SandboxError::GuestError { code, message },
        other => {
            SandboxError::ProtocolViolation(format!("unexpected response during {what}: {other:?}"))
        }
    }
}

fn check_listing(l: &Listing, after: &[u8], max: usize) -> Result<(), SandboxError> {
    let bad = |why: &str| Err(SandboxError::ProtocolViolation(format!("a listing {why}")));
    if l.entries.len() > max || (l.has_more && l.entries.len() < max) {
        return bad("of a wrong length");
    }
    let mut last = after;
    for e in &l.entries {
        let name = e.name.as_slice();
        if name.is_empty() || name.len() > NAME_MAX || name.iter().any(|b| matches!(b, 0 | b'/')) {
            return bad("with a name that is none");
        }
        if name <= last || name == b"." || name == b".." {
            return bad("with names out of order, or not of entries");
        }
        last = name;
    }
    Ok(())
}

/// Synchronous host-to-guest RPC client speaking `aos-guest` protocol v1.
pub struct GuestRpcClient<R, W> {
    reader: R,
    writer: W,
    codec: FrameCodec,
    next_req_id: u64,
}

impl<R: Read, W: Write> GuestRpcClient<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self::with_codec(reader, writer, FrameCodec::default())
    }

    pub fn with_codec(reader: R, writer: W, codec: FrameCodec) -> Self {
        Self {
            reader,
            writer,
            codec,
            next_req_id: 1,
        }
    }

    fn alloc_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.saturating_add(1);
        id
    }

    fn send_request(&mut self, req_id: u64, payload: GuestRequest) -> Result<(), SandboxError> {
        let env = RequestEnvelope::new(req_id, payload);
        self.codec.write_frame(&mut self.writer, &env)?;
        Ok(())
    }

    /// The reply to anything but `Inspect`. The guest may be anybody's program: what its reply
    /// takes to read is bounded by what was asked for.
    fn read_response(
        &mut self,
        expected_req_id: u64,
        max_bytes: usize,
    ) -> Result<GuestResponse, SandboxError> {
        self.read_response_of(expected_req_id, max_bytes, MAX_REPLY_VALUES)
    }

    fn read_response_of(
        &mut self,
        expected_req_id: u64,
        max_bytes: usize,
        max_values: usize,
    ) -> Result<GuestResponse, SandboxError> {
        let codec = FrameCodec::new(max_bytes.min(self.codec.max_frame_bytes()));
        let payload = codec.read_payload(&mut self.reader)?;
        // A tagged enum is parsed into a tree of all its values first, each far larger than the
        // two bytes it may be in the text.
        if payload.as_deref().map_or(0, count_values) > max_values {
            return Err(SandboxError::ProtocolViolation(format!(
                "a guest reply of more than {max_values} values"
            )));
        }
        let env = payload.map(|p| serde_json::from_slice(&p).map_err(CodecError::from));
        Self::check(env.transpose()?, expected_req_id)
    }

    fn check(
        env: Option<ResponseEnvelope>,
        expected_req_id: u64,
    ) -> Result<GuestResponse, SandboxError> {
        let Some(env) = env else {
            // A transport error, not something the guest said (R-015-C1).
            return Err(SandboxError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "guest transport closed unexpectedly before terminal response",
            )));
        };
        if env.protocol_version != PROTOCOL_VERSION {
            return Err(SandboxError::ProtocolViolation(format!(
                "unexpected guest protocol_version {}, expected {PROTOCOL_VERSION}",
                env.protocol_version
            )));
        }
        if env.req_id != expected_req_id {
            return Err(SandboxError::ProtocolViolation(format!(
                "mismatched response req_id {}, expected {expected_req_id}",
                env.req_id
            )));
        }
        Ok(env.payload)
    }

    /// Send `Ping` and verify matching `Pong`.
    pub fn ping(&mut self, nonce: u64) -> Result<PingReply, SandboxError> {
        let req_id = self.alloc_req_id();
        self.send_request(req_id, GuestRequest::Ping { nonce })?;
        match self.read_response(req_id, MAX_PLAIN_REPLY_BYTES)? {
            GuestResponse::Pong {
                nonce: got_nonce,
                state,
                uptime_ms,
                pid,
                epoch_generation,
                features,
            } => {
                if got_nonce != nonce {
                    return Err(SandboxError::ProtocolViolation(format!(
                        "pong nonce mismatch: expected {nonce}, got {got_nonce}"
                    )));
                }
                Ok(PingReply {
                    nonce: got_nonce,
                    state,
                    uptime_ms,
                    pid,
                    epoch_generation,
                    features,
                })
            }
            GuestResponse::Error { code, message } => {
                Err(SandboxError::GuestError { code, message })
            }
            other => Err(SandboxError::ProtocolViolation(format!(
                "expected Pong, got {other:?}"
            ))),
        }
    }

    /// Send `Inspect` (R-020 design §五 4) and return its `req_id`; read its replies with
    /// [`Self::read_inspect_frame`].
    pub fn send_inspect(&mut self, req: InspectRequest) -> Result<u64, SandboxError> {
        let req_id = self.alloc_req_id();
        self.send_request(
            req_id,
            GuestRequest::Inspect {
                max_changes: req.max_changes,
                max_bytes: req.max_bytes,
                max_base_entries: req.max_base_entries,
                chunk_bytes: req.chunk_bytes,
            },
        )?;
        Ok(req_id)
    }

    /// Read the next reply to the `Inspect` sent as `req_id`, unchecked beyond its envelope:
    /// the caller enforces the frame order and every limit (R-020 design §六 2). A guest
    /// `Error` is returned as [`SandboxError::GuestError`].
    pub fn read_inspect_frame(&mut self, req_id: u64) -> Result<GuestResponse, SandboxError> {
        let env = self.codec.read_frame(&mut self.reader)?;
        match Self::check(env, req_id)? {
            GuestResponse::Error { code, message } => {
                Err(SandboxError::GuestError { code, message })
            }
            other => Ok(other),
        }
    }

    /// Execute a command inside the sandbox, streaming any `OutputChunk` frames
    /// to `on_chunk` until the terminal `ExecResult` arrives.
    pub fn exec_streaming<F>(
        &mut self,
        req: ExecRequest,
        mut on_chunk: F,
    ) -> Result<ExecReply, SandboxError>
    where
        F: FnMut(ExecOutputChunk),
    {
        if let Some(program) = req.argv.first()
            && program.len() > MAX_PROGRAM_BYTES
        {
            return Err(SandboxError::GuestError {
                code: ErrorCode::ExecFailed,
                message: format!("the program's name is longer than {MAX_PROGRAM_BYTES} bytes"),
            });
        }
        let max_reply = max_exec_reply(&req);
        let req_id = self.alloc_req_id();
        let expected_exec_id = req.exec_id.clone();

        self.send_request(
            req_id,
            GuestRequest::Exec {
                exec_id: req.exec_id,
                argv: req.argv,
                env: req.env,
                cwd: req.cwd,
                timeout_ms: req.timeout.map(|d| d.as_millis() as u64),
                max_output_bytes: req.max_output_bytes,
                stream_chunk_bytes: req.stream_chunk_bytes,
                stream: req.stream,
                detached: req.detached,
            },
        )?;

        loop {
            match self.read_response(req_id, max_reply)? {
                GuestResponse::OutputChunk {
                    exec_id,
                    stream,
                    seq,
                    data,
                } => {
                    if exec_id != expected_exec_id {
                        return Err(SandboxError::ProtocolViolation(format!(
                            "OutputChunk exec_id mismatch: expected '{expected_exec_id}', got '{exec_id}'"
                        )));
                    }
                    on_chunk(ExecOutputChunk {
                        exec_id,
                        stream,
                        seq,
                        data: data.into_vec(),
                    });
                }
                GuestResponse::ExecResult {
                    exec_id,
                    exit_code,
                    signal,
                    timed_out,
                    cgroup_killed,
                    duration_ms,
                    stdout,
                    stderr,
                } => {
                    if exec_id != expected_exec_id {
                        return Err(SandboxError::ProtocolViolation(format!(
                            "ExecResult exec_id mismatch: expected '{expected_exec_id}', got '{exec_id}'"
                        )));
                    }
                    return Ok(ExecReply {
                        exec_id,
                        exit_code,
                        signal,
                        timed_out,
                        cgroup_killed,
                        duration_ms,
                        stdout,
                        stderr,
                    });
                }
                GuestResponse::Error { code, message } => {
                    return Err(SandboxError::GuestError { code, message });
                }
                other => {
                    return Err(SandboxError::ProtocolViolation(format!(
                        "unexpected response during Exec: {other:?}"
                    )));
                }
            }
        }
    }

    /// Execute a command without live chunk callbacks.
    pub fn exec(&mut self, mut req: ExecRequest) -> Result<ExecReply, SandboxError> {
        req.stream = false;
        self.exec_streaming(req, |_| {})
    }

    /// Run `op`. `new_round` is called before each request that the guest is to answer. An upload
    /// that goes on after `until` is given up. The guest is held to R-049 design D4: any other
    /// answer than those allowed is a [`SandboxError::ProtocolViolation`].
    pub fn file_op(
        &mut self,
        op: FileOp<'_>,
        until: (Instant, Duration),
        new_round: &mut dyn FnMut(),
    ) -> Result<FileReply, SandboxError> {
        match op {
            FileOp::Read {
                path,
                offset,
                length,
            } => {
                let req = GuestRequest::ReadFile {
                    path,
                    offset,
                    length,
                };
                new_round();
                let req_id = self.alloc_req_id();
                self.send_request(req_id, req)?;
                let max = (length / 3 + 1) * 4 + MAX_PLAIN_REPLY_BYTES;
                match self.read_response(req_id, max)? {
                    GuestResponse::FileChunk {
                        data,
                        size,
                        mode,
                        ctime_ns,
                        eof,
                    } if data.len() == length || (data.len() < length && eof) => {
                        Ok(FileReply::Read(FileChunk {
                            data: data.into_vec(),
                            size,
                            mode,
                            ctime_ns,
                            eof,
                        }))
                    }
                    other => Err(unexpected("ReadFile", other)),
                }
            }
            FileOp::List {
                path,
                after,
                max_entries,
            } => {
                let req = GuestRequest::ListDirectory {
                    path,
                    after: BytesPayload::from(after.as_slice()),
                    max_entries,
                };
                new_round();
                let req_id = self.alloc_req_id();
                self.send_request(req_id, req)?;
                let bytes = max_entries * MAX_ENTRY_BYTES + MAX_PLAIN_REPLY_BYTES;
                let values = max_entries * MAX_ENTRY_VALUES + MAX_REPLY_VALUES;
                match self.read_response_of(req_id, bytes, values)? {
                    GuestResponse::Listing { entries, has_more } => {
                        let listing = Listing { entries, has_more };
                        check_listing(&listing, &after, max_entries)?;
                        Ok(FileReply::List(listing))
                    }
                    other => Err(unexpected("ListDirectory", other)),
                }
            }
            FileOp::Write {
                path,
                mode,
                create_parents,
                data,
            } => {
                let req = GuestRequest::WriteFile {
                    path,
                    mode,
                    create_parents,
                };
                match self.upload(req, data, until, new_round)? {
                    (GuestResponse::Written { bytes }, sent) if bytes == sent => {
                        Ok(FileReply::Written(bytes))
                    }
                    (other, _) => Err(unexpected("WriteFile", other)),
                }
            }
            FileOp::Unpack {
                directory,
                create_parents,
                data,
            } => {
                let req = GuestRequest::UnpackTar {
                    directory,
                    create_parents,
                };
                match self.upload(req, data, until, new_round)? {
                    (GuestResponse::Unpacked { entries, bytes }, _) => {
                        Ok(FileReply::Unpacked(Unpacked { entries, bytes }))
                    }
                    (other, _) => Err(unexpected("UnpackTar", other)),
                }
            }
        }
    }

    /// Send `req` and as much of `data` as the guest asks for. Returns its last word, which is
    /// neither `Need` nor an error and came after all of `data`, and the bytes sent.
    fn upload(
        &mut self,
        req: GuestRequest,
        data: &mut (dyn Read + Send),
        (until, limit): (Instant, Duration),
        new_round: &mut dyn FnMut(),
    ) -> Result<(GuestResponse, u64), SandboxError> {
        let req_id = self.alloc_req_id();
        let (mut sent, mut last) = (0, Sent::More);
        new_round();
        self.send_request(req_id, req)?;
        loop {
            let reply = self.read_response(req_id, MAX_PLAIN_REPLY_BYTES)?;
            match (reply, last) {
                (GuestResponse::Error { .. }, Sent::Abort(why)) => return Err(why),
                (GuestResponse::Need, Sent::More) => {
                    let (next, now) = if Instant::now() >= until {
                        let why = SandboxError::UploadTooSlow(limit);
                        (GuestRequest::Abort, Sent::Abort(why))
                    } else {
                        let mut piece = Vec::with_capacity(MAX_FILE_CHUNK_BYTES);
                        let most = MAX_FILE_CHUNK_BYTES as u64;
                        match data.take(most).read_to_end(&mut piece) {
                            Err(e) => {
                                let why = SandboxError::UploadFailed(e.to_string());
                                (GuestRequest::Abort, Sent::Abort(why))
                            }
                            Ok(0) => (GuestRequest::End, Sent::End),
                            Ok(n) => {
                                sent += n as u64;
                                let data = BytesPayload::new(piece);
                                (GuestRequest::Data { data }, Sent::More)
                            }
                        }
                    };
                    last = now;
                    new_round();
                    self.send_request(req_id, next)?;
                }
                (
                    r @ (GuestResponse::Written { .. } | GuestResponse::Unpacked { .. }),
                    Sent::End,
                ) => {
                    return Ok((r, sent));
                }
                (other, _) => return Err(unexpected("an upload", other)),
            }
        }
    }

    /// Request `FreezeAndSync` from `aos-guest`.
    pub fn freeze_and_sync(&mut self, opts: FreezeOptions) -> Result<FreezeReply, SandboxError> {
        let req_id = self.alloc_req_id();
        self.send_request(
            req_id,
            GuestRequest::FreezeAndSync {
                pre_freeze_hook: opts.pre_freeze_hook,
                freeze_timeout_ms: opts.freeze_timeout.map(|d| d.as_millis() as u64),
                sync_paths: opts.sync_paths,
                perform_syncfs: opts.perform_syncfs,
            },
        )?;
        match self.read_response(req_id, MAX_PLAIN_REPLY_BYTES)? {
            GuestResponse::FrozenAck {
                disk_clean,
                frozen_elapsed_ms,
                syncfs_elapsed_ms,
                synced_paths,
            } => Ok(FreezeReply {
                disk_clean,
                frozen_elapsed_ms,
                syncfs_elapsed_ms,
                synced_paths,
            }),
            GuestResponse::Error { code, message } => {
                Err(SandboxError::GuestError { code, message })
            }
            other => Err(SandboxError::ProtocolViolation(format!(
                "expected FrozenAck, got {other:?}"
            ))),
        }
    }

    /// Send `PostForkReseed`: `entropy` from the host, the guest clock set to `wall_time`,
    /// external TCP connections killed iff `kill_external_tcp`, then the workload thawed.
    pub fn post_fork_reseed(
        &mut self,
        entropy: [u8; RESEED_ENTROPY_LEN],
        wall_time: SystemTime,
        kill_external_tcp: bool,
        world_id: Option<String>,
    ) -> Result<ReseedReply, SandboxError> {
        let since = wall_time
            .duration_since(UNIX_EPOCH)
            .map_err(|_| SandboxError::InvalidConfig("the host clock is before 1970".to_owned()))?;
        let req_id = self.alloc_req_id();
        self.send_request(
            req_id,
            GuestRequest::PostForkReseed {
                entropy: BytesPayload::new(entropy.to_vec()),
                wall_time_secs: i64::try_from(since.as_secs()).unwrap_or(i64::MAX),
                wall_time_nanos: since.subsec_nanos(),
                kill_external_tcp,
                unfreeze_timeout_ms: None,
                world_id,
            },
        )?;
        match self.read_response(req_id, MAX_PLAIN_REPLY_BYTES)? {
            GuestResponse::ReseedAck {
                crng_reseeded,
                clock_synced,
                killed_tcp_sockets,
                unfrozen,
                epoch_generation,
                ..
            } => Ok(ReseedReply {
                crng_reseeded,
                clock_synced,
                killed_tcp_sockets,
                unfrozen,
                epoch_generation,
            }),
            GuestResponse::Error { code, message } => {
                Err(SandboxError::GuestError { code, message })
            }
            other => Err(SandboxError::ProtocolViolation(format!(
                "expected ReseedAck, got {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    /// A client whose guest answers every request with `resp`; returns what it would send.
    fn exchange(
        resp: GuestResponse,
        f: impl FnOnce(&mut GuestRpcClient<&[u8], &mut Vec<u8>>) -> Result<ReseedReply, SandboxError>,
    ) -> (Result<ReseedReply, SandboxError>, GuestRequest) {
        let codec = FrameCodec::default();
        let mut guest_out = Vec::new();
        codec
            .write_frame(&mut guest_out, &ResponseEnvelope::new(1, resp))
            .unwrap();
        let mut sent = Vec::new();
        let r = {
            let mut c = GuestRpcClient::new(guest_out.as_slice(), &mut sent);
            f(&mut c)
        };
        let req: RequestEnvelope = codec.read_frame(&mut sent.as_slice()).unwrap().unwrap();
        (r, req.payload)
    }

    fn ack(unfrozen: bool) -> GuestResponse {
        GuestResponse::ReseedAck {
            entropy_injected_bytes: RESEED_ENTROPY_LEN,
            crng_reseeded: true,
            clock_synced: true,
            killed_tcp_sockets: 2,
            preserved_loopback_sockets: 1,
            unfrozen,
            epoch_generation: 7,
        }
    }

    /// What the client makes of `frame` when it is the reply to an `Exec` for `max` bytes.
    fn exec_reply(frame: &[u8], max: usize) -> Result<ExecReply, SandboxError> {
        let mut wire = u32::try_from(frame.len()).unwrap().to_be_bytes().to_vec();
        wire.extend_from_slice(frame);
        let mut req = ExecRequest::new("e", vec!["true".into()]);
        req.max_output_bytes = Some(max);
        GuestRpcClient::new(wire.as_slice(), Vec::new()).exec(req)
    }

    /// A guest that keeps to what it was asked for never runs into the limits.
    #[test]
    fn the_longest_replies_fit() {
        for max in [0, 1, 2, 3, 256 * 1024, 1024 * 1024] {
            let out = |byte: u8| aos_guest::BoundedOutput {
                head: BytesPayload::new(vec![byte; max - max / 2]),
                tail: BytesPayload::new(vec![byte; max / 2]),
                total_bytes: u64::MAX,
                omitted_bytes: u64::MAX,
                truncated: true,
            };
            let reply = GuestResponse::ExecResult {
                exec_id: "e".into(),
                exit_code: Some(i32::MIN),
                signal: Some(i32::MIN),
                timed_out: true,
                cgroup_killed: true,
                duration_ms: u64::MAX,
                stdout: out(0xff),
                stderr: out(0),
            };
            let frame = serde_json::to_vec(&ResponseEnvelope::new(1, reply)).unwrap();
            let r = exec_reply(&frame, max).unwrap();
            assert_eq!(r.stdout.head.len() + r.stdout.tail.len(), max);
        }
        let reply = GuestResponse::Error {
            code: ErrorCode::ExecFailed,
            message: format!("spawn '{}' failed", "\u{1}".repeat(MAX_PROGRAM_BYTES)),
        };
        let frame = serde_json::to_vec(&ResponseEnvelope::new(1, reply)).unwrap();
        let r = exec_reply(&frame, 0);
        assert!(matches!(r, Err(SandboxError::GuestError { .. })), "{r:?}");
    }

    #[test]
    fn a_reply_longer_than_was_asked_for_is_refused_unread() {
        // Only the length: whoever read on would find the end of the stream instead.
        let wire = |len: u32| len.to_be_bytes().to_vec();
        let exec = |len: u32, stream: bool| {
            let mut req = ExecRequest::new("e", vec!["true".into()]);
            req.max_output_bytes = Some(1024);
            req.stream_chunk_bytes = Some(32 * 1024);
            req.stream = stream;
            GuestRpcClient::new(wire(len).as_slice(), Vec::new()).exec_streaming(req, |_| {})
        };
        let too_large = |r: Result<ExecReply, SandboxError>| {
            matches!(
                r,
                Err(SandboxError::Codec(CodecError::FrameTooLarge { .. }))
            )
        };
        assert!(!too_large(exec(64 * 1024, false)));
        assert!(too_large(exec(80 * 1024, false)));
        assert!(!too_large(exec(80 * 1024, true)), "a chunk of the stream");
        assert!(too_large(exec(4 * 1024 * 1024, true)));
        let w = wire(100 * 1024);
        let r = GuestRpcClient::new(w.as_slice(), Vec::new()).ping(1);
        assert!(
            matches!(
                r,
                Err(SandboxError::Codec(CodecError::FrameTooLarge { .. }))
            ),
            "{r:?}"
        );
    }

    /// serde keeps every value of a tagged message until it knows the type, 32 bytes for a zero.
    #[test]
    fn a_reply_of_many_small_values_is_refused_before_it_is_parsed() {
        let frame = |inner: &str| {
            format!(
                r#"{{"req_id":1,"protocol_version":1,"payload":{{"x":{inner},"type":"error","code":"internal","message":"m"}}}}"#
            )
        };
        let ok = exec_reply(frame(r#""[{,,,,\",[[[""#).as_bytes(), 0);
        assert!(matches!(ok, Err(SandboxError::GuestError { .. })), "{ok:?}");
        for part in ["0,", "[],", "{},", r#""","#] {
            let many = part.repeat(MAX_REPLY_VALUES);
            let inner = format!("[{}]", many.trim_end_matches(','));
            let r = exec_reply(frame(&inner).as_bytes(), 0);
            assert!(
                matches!(r, Err(SandboxError::ProtocolViolation(_))),
                "{r:?}"
            );
        }
    }

    #[test]
    fn a_program_name_longer_than_a_path_is_not_sent() {
        let mut sent = Vec::new();
        let req = ExecRequest::new("e", vec!["x".repeat(MAX_PROGRAM_BYTES + 1)]);
        let r = GuestRpcClient::new([].as_slice(), &mut sent).exec(req);
        assert!(matches!(r, Err(SandboxError::GuestError { .. })), "{r:?}");
        assert!(sent.is_empty());
    }

    #[test]
    fn post_fork_reseed_sends_entropy_clock_and_world_and_reads_the_ack() {
        // A multiple of 100 ns: Windows keeps SystemTime in 100 ns units.
        let at = UNIX_EPOCH + Duration::new(1_700_000_000, 1_200);
        let (r, req) = exchange(ack(true), |c| {
            c.post_fork_reseed([9; RESEED_ENTROPY_LEN], at, true, Some("w-1".into()))
        });
        assert_eq!(
            r.unwrap(),
            ReseedReply {
                crng_reseeded: true,
                clock_synced: true,
                killed_tcp_sockets: 2,
                unfrozen: true,
                epoch_generation: 7,
            }
        );
        let GuestRequest::PostForkReseed {
            entropy,
            wall_time_secs,
            wall_time_nanos,
            kill_external_tcp,
            unfreeze_timeout_ms,
            world_id,
        } = req
        else {
            panic!("sent {req:?}");
        };
        assert_eq!(entropy.as_slice(), &[9; RESEED_ENTROPY_LEN]);
        assert_eq!((wall_time_secs, wall_time_nanos), (1_700_000_000, 1_200));
        assert!(kill_external_tcp);
        assert_eq!(unfreeze_timeout_ms, None);
        assert_eq!(world_id.as_deref(), Some("w-1"));
    }

    #[test]
    fn post_fork_reseed_passes_on_a_still_frozen_ack_and_errors() {
        let (r, _) = exchange(ack(false), |c| {
            c.post_fork_reseed([0; RESEED_ENTROPY_LEN], SystemTime::now(), false, None)
        });
        assert!(
            !r.unwrap().unfrozen,
            "the caller decides what a frozen ack means"
        );
        let (r, _) = exchange(
            GuestResponse::Error {
                code: ErrorCode::InvalidStateTransition,
                message: "not frozen".into(),
            },
            |c| c.post_fork_reseed([0; RESEED_ENTROPY_LEN], SystemTime::now(), false, None),
        );
        assert!(matches!(r, Err(SandboxError::GuestError { .. })), "{r:?}");
        let (r, _) = exchange(
            GuestResponse::Pong {
                nonce: 1,
                state: aos_guest::AgentState::Ready,
                uptime_ms: 0,
                pid: 1,
                epoch_generation: 0,
                features: 0,
            },
            |c| c.post_fork_reseed([0; RESEED_ENTROPY_LEN], SystemTime::now(), false, None),
        );
        assert!(
            matches!(r, Err(SandboxError::ProtocolViolation(_))),
            "{r:?}"
        );
    }
}
