//! Files in and out of a running world (R-049 design, part A).
//!
//! An upload is received whole before it waits for the world, so a client that is slow to send
//! keeps nobody else from it. Once it is received it is carried out, like an `Exec`, whether or not
//! the client is still there.

use aos_guest::{FileKind as GuestFileKind, MAX_FILE_CHUNK_BYTES, MAX_LIST_ENTRIES};
use aos_sandbox::{FileOp, FileReply};
use aos_store::is_enospc;
use tokio_stream::Stream;

use super::limits::{MAX_UPLOAD_IN_MEMORY, remember};
use super::*;
use crate::backend::ImportInput;
use crate::proto::{DirectoryEntry, FileKind, UnpackTarHeader, WriteFileHeader};

/// How often an upload looks whether its world is still there.
const CANCEL_POLL: Duration = Duration::from_millis(100);
/// `PATH_MAX`, without the NUL.
const MAX_PATH_BYTES: usize = 4095;
const MAX_NAME_BYTES: usize = 255;

fn invalid(msg: impl Into<String>) -> Status {
    simple_status(Code::InvalidArgument, ErrorCode::InvalidArgument, msg, "")
}

fn check_path(field: &str, path: &str) -> Result<(), Status> {
    if !path.starts_with('/') {
        return Err(invalid(format!("{field} must be absolute")));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(invalid(format!(
            "{field} is longer than {MAX_PATH_BYTES} bytes"
        )));
    }
    if path.contains('\0') {
        return Err(invalid(format!("{field} contains a NUL")));
    }
    Ok(())
}

/// Making directories on the way to `a/../b` would leave `a` behind.
fn check_parents(field: &str, path: &str, create_parents: bool) -> Result<(), Status> {
    if create_parents && path.split('/').any(|p| p == "..") {
        return Err(invalid(format!(
            "{field} must not have \"..\" with create_parents"
        )));
    }
    Ok(())
}

/// `asked` of at most `max`, which 0 asks for too.
fn up_to(field: &str, asked: u32, max: usize) -> Result<usize, Status> {
    match asked as usize {
        0 => Ok(max),
        n if n <= max => Ok(n),
        _ => Err(invalid(format!("{field} must not exceed {max}"))),
    }
}

/// The backend answered with another kind of reply.
fn mixed_up() -> Status {
    Status::internal("the sandbox backend mixed up its replies")
}

/// What follows the header of an upload.
enum Piece {
    Data(Vec<u8>),
    End,
}

/// An upload whose header was looked at.
struct Upload {
    rpc: &'static str,
    world: WorldId,
    owner: String,
    token: MetaFencingToken,
    idem: Option<MetaIdempotencyKey>,
    path: String,
    /// Of `WriteFile`.
    mode: u32,
    create_parents: bool,
}

impl Upload {
    fn op<'a>(&self, data: &'a mut (dyn std::io::Read + Send)) -> FileOp<'a> {
        let (path, create_parents) = (self.path.clone(), self.create_parents);
        if self.rpc == WRITE_FILE {
            FileOp::Write {
                path,
                mode: self.mode,
                create_parents,
                data,
            }
        } else {
            FileOp::Unpack {
                directory: path,
                create_parents,
                data,
            }
        }
    }

    fn digest(&self, contents: &Received) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        hash_str(&mut h, self.rpc);
        hash_str(&mut h, &self.world.to_string());
        hash_str(&mut h, &self.owner);
        hash_str(&mut h, &self.path);
        h.update(&self.mode.to_le_bytes());
        h.update(&[u8::from(self.create_parents)]);
        h.update(&contents.input.len().to_le_bytes());
        h.update(contents.hasher.finalize().as_bytes());
        *h.finalize().as_bytes()
    }
}

const WRITE_FILE: &str = "WriteFile";
const UNPACK_TAR: &str = "UnpackTar";

/// The contents of an upload, as far as they came.
struct Received {
    input: ImportInput,
    hasher: blake3::Hasher,
    /// Of the uploads on disk, if it is one.
    _slot: Option<Slot>,
}

impl AgentdService {
    /// To be asked when it is the turn of a request that was let in with `token`.
    pub(super) fn admission(
        &self,
        world: WorldId,
        owner: String,
        token: MetaFencingToken,
    ) -> Admission {
        let inner = self.inner.clone();
        Admission::new(move || {
            let meta = inner.meta.lock().unwrap();
            meta.check_world_holder(world, &owner, token)
                .map_err(|e| BackendError::NotAdmitted(Box::new(map_meta_error(e))))
        })
    }

    /// Run an operation that changes nothing, for which the world need not be held.
    async fn look(
        &self,
        world: WorldId,
        owner: &str,
        op: FileOp<'static>,
    ) -> Result<FileReply, Status> {
        let running = {
            let meta = self.inner.meta.lock().unwrap();
            Self::check_not_lost(&meta, world, false)?;
            meta.check_world_access(world, owner)
                .map_err(map_meta_error)?;
            WorldOp::begin(&self.inner, world)
        };
        let svc = self.clone();
        tokio::task::spawn_blocking(move || {
            let _running = running;
            let sandbox = &svc.inner.sandbox;
            sandbox.files(world, op, &Admission::always())
        })
        .await
        .map_err(|e| Status::internal(format!("file task failed: {e}")))?
        .map_err(Into::into)
    }

    pub(super) async fn read_world_file(
        &self,
        mut req: ReadFileRequest,
    ) -> Result<Response<ReadFileResponse>, Status> {
        self.own(&mut req.owner)?;
        let world = parse_world_id(&req.world_id)?;
        check_path("path", &req.path)?;
        if i64::try_from(req.offset).is_err() {
            return Err(invalid("offset is larger than a file can be"));
        }
        let op = FileOp::Read {
            path: req.path,
            offset: req.offset,
            length: up_to("length", req.length, MAX_FILE_CHUNK_BYTES)?,
        };
        match self.look(world, &req.owner, op).await? {
            FileReply::Read(chunk) => Ok(Response::new(ReadFileResponse {
                data: chunk.data,
                size: chunk.size,
                mode: chunk.mode,
                ctime_ns: chunk.ctime_ns,
                eof: chunk.eof,
            })),
            _ => Err(mixed_up()),
        }
    }

    pub(super) async fn list_world_directory(
        &self,
        mut req: ListDirectoryRequest,
    ) -> Result<Response<ListDirectoryResponse>, Status> {
        self.own(&mut req.owner)?;
        let world = parse_world_id(&req.world_id)?;
        check_path("path", &req.path)?;
        if req.after.len() > MAX_NAME_BYTES {
            return Err(invalid("after is longer than a name can be"));
        }
        let op = FileOp::List {
            path: req.path,
            after: req.after,
            max_entries: up_to("max_entries", req.max_entries, MAX_LIST_ENTRIES)?,
        };
        let FileReply::List(list) = self.look(world, &req.owner, op).await? else {
            return Err(mixed_up());
        };
        // The bytes of the name, not what is shown for it: that sorts elsewhere.
        let next = match list.entries.last() {
            Some(last) if list.has_more => last.name.0.clone(),
            _ => Vec::new(),
        };
        let entry = |e: aos_guest::DirEntry| {
            let (name, not_utf8) = match String::from_utf8(e.name.0) {
                Ok(name) => (name, false),
                Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
            };
            let kind = match e.kind {
                GuestFileKind::File => FileKind::File,
                GuestFileKind::Directory => FileKind::Directory,
                GuestFileKind::Symlink => FileKind::Symlink,
                GuestFileKind::Other => FileKind::Other,
                GuestFileKind::Gone => FileKind::Unspecified,
            };
            DirectoryEntry {
                name,
                not_utf8,
                kind: kind as i32,
                size: e.size,
                mode: e.mode,
            }
        };
        Ok(Response::new(ListDirectoryResponse {
            entries: list.entries.into_iter().map(entry).collect(),
            next,
        }))
    }

    pub(super) async fn write_world_file(
        &self,
        mut stream: Streaming<WriteFileRequest>,
    ) -> Result<Response<WriteFileResponse>, Status> {
        use crate::proto::write_file_request::Chunk;

        let first = stream.next().await.transpose()?;
        let Some(Chunk::Header(header)) = first.and_then(|m| m.chunk) else {
            return Err(invalid("the first WriteFile message must be the header"));
        };
        let WriteFileHeader {
            world_id,
            mut owner,
            fencing_token,
            path,
            mode,
            create_parents,
            mut idempotency_key,
        } = header;
        self.own(&mut owner)?;
        self.own_key(&mut idempotency_key)?;
        check_path("path", &path)?;
        check_parents("path", &path, create_parents)?;
        if matches!(path.rsplit('/').next(), None | Some("" | "." | "..")) {
            return Err(invalid("path must end with the name of a file"));
        }
        if mode > 0o777 {
            return Err(invalid("mode must not exceed 0777"));
        }
        let upload = Upload {
            rpc: WRITE_FILE,
            world: parse_world_id(&world_id)?,
            owner,
            token: parse_fence(fencing_token)?,
            idem: parse_idem(idempotency_key),
            path,
            mode,
            create_parents,
        };
        let data = stream.map(|m| match m?.chunk {
            Some(Chunk::Data(data)) => Ok(Piece::Data(data)),
            Some(Chunk::End(true)) => Ok(Piece::End),
            Some(Chunk::Header(_)) => Err(invalid("duplicate WriteFile header")),
            Some(Chunk::End(false)) | None => Err(invalid("a WriteFile message without contents")),
        });
        match self.upload(upload, data).await? {
            Reply::Written(r) => Ok(Response::new(r)),
            _ => Err(mixed_up()),
        }
    }

    pub(super) async fn unpack_into_world(
        &self,
        mut stream: Streaming<UnpackTarRequest>,
    ) -> Result<Response<UnpackTarResponse>, Status> {
        use crate::proto::unpack_tar_request::Chunk;

        let first = stream.next().await.transpose()?;
        let Some(Chunk::Header(header)) = first.and_then(|m| m.chunk) else {
            return Err(invalid("the first UnpackTar message must be the header"));
        };
        let UnpackTarHeader {
            world_id,
            mut owner,
            fencing_token,
            directory,
            create_parents,
            mut idempotency_key,
        } = header;
        self.own(&mut owner)?;
        self.own_key(&mut idempotency_key)?;
        check_path("directory", &directory)?;
        check_parents("directory", &directory, create_parents)?;
        let upload = Upload {
            rpc: UNPACK_TAR,
            world: parse_world_id(&world_id)?,
            owner,
            token: parse_fence(fencing_token)?,
            idem: parse_idem(idempotency_key),
            path: directory,
            mode: 0,
            create_parents,
        };
        let data = stream.map(|m| match m?.chunk {
            Some(Chunk::Data(data)) => Ok(Piece::Data(data)),
            Some(Chunk::End(true)) => Ok(Piece::End),
            Some(Chunk::Header(_)) => Err(invalid("duplicate UnpackTar header")),
            Some(Chunk::End(false)) | None => Err(invalid("a UnpackTar message without contents")),
        });
        match self.upload(upload, data).await? {
            Reply::Unpacked(r) => Ok(Response::new(r)),
            _ => Err(mixed_up()),
        }
    }

    async fn upload(
        &self,
        upload: Upload,
        data: impl Stream<Item = Result<Piece, Status>> + Unpin,
    ) -> Result<Reply, Status> {
        let world = upload.world;
        let running = {
            let meta = self.inner.meta.lock().unwrap();
            Self::check_not_lost(&meta, world, upload.idem.is_some())?;
            meta.check_world_mutation(world, &upload.owner, upload.token)
                .map_err(map_meta_error)?;
            WorldOp::begin(&self.inner, world)
        };
        let received = self.receive_upload(upload.rpc, world, data).await?;

        let svc = self.clone();
        tokio::spawn(async move {
            let _running = running;
            svc.carry_out(upload, received).await
        })
        .await
        .map_err(|e| Status::internal(format!("upload task failed: {e}")))?
    }

    /// Take in the contents of an upload, unless its world ends first.
    async fn receive_upload(
        &self,
        rpc: &'static str,
        world: WorldId,
        mut data: impl Stream<Item = Result<Piece, Status>> + Unpin,
    ) -> Result<Received, Status> {
        let gone = || Status::from(BackendError::WorldNotRunning(world));
        let ended = {
            let live = self.inner.live_worlds.lock().unwrap();
            live.get(&world).ok_or_else(gone)?.cancel.clone()
        };
        let mut received = Received {
            input: ImportInput::Memory(Vec::new()),
            hasher: blake3::Hasher::new(),
            _slot: None,
        };
        let mut whole = false;
        self.receive_import(async {
            loop {
                if ended.load(Ordering::Relaxed) {
                    return Err(gone());
                }
                let Ok(next) = tokio::time::timeout(CANCEL_POLL, data.next()).await else {
                    continue;
                };
                match next.transpose()? {
                    Some(_) if whole => {
                        return Err(invalid("something follows the end of the upload"));
                    }
                    Some(Piece::Data(data)) => self.keep(rpc, &mut received, data).await?,
                    Some(Piece::End) => whole = true,
                    None if whole => return Ok(()),
                    // Not only a client that forgot it. That the stream came to its end says
                    // nothing: Node ends it before it cancels a call.
                    None => return Err(invalid(format!("{rpc} without `end`: it was cut off"))),
                }
            }
        })
        .await?;
        if let ImportInput::Memory(v) = &mut received.input {
            v.shrink_to_fit();
        }
        Ok(received)
    }

    /// Add `piece` to what was received. Little stays in memory, so that a pool that is almost full
    /// does not keep small files from the worlds.
    async fn keep(
        &self,
        rpc: &'static str,
        received: &mut Received,
        piece: Vec<u8>,
    ) -> Result<(), Status> {
        let len = received.input.len().saturating_add(piece.len() as u64);
        let max = self.inner.max_import_bytes as u64;
        if len > max {
            return Err(limits::exhausted(format!(
                "{rpc} stream exceeds max_import_bytes ({max})"
            )));
        }
        let fail = move |e: std::io::Error| {
            if is_enospc(&e) {
                limits::exhausted(format!("no space left for the {rpc} stream: {e}"))
            } else {
                Status::internal(format!("collecting the {rpc} stream: {e}"))
            }
        };
        received.hasher.update(&piece);
        if len <= MAX_UPLOAD_IN_MEMORY {
            return received.input.append(&piece).map_err(fail);
        }
        let to_disk = received.input.len() <= MAX_UPLOAD_IN_MEMORY;
        if to_disk && let Caller::Bound(owner) = &self.caller {
            let slot = self.inner.owner_upload_slots.take(owner);
            received._slot = Some(slot.map_err(limits::exhausted)?);
        }
        let tree = self.inner.tree.clone();
        let mut input = std::mem::replace(&mut received.input, ImportInput::Memory(Vec::new()));
        received.input = tokio::task::spawn_blocking(move || {
            tree.room(Floor::Reserve)?;
            if to_disk {
                let mut on_disk = tree.new_tar_input(true)?;
                if let ImportInput::Memory(so_far) = &input {
                    on_disk.append(so_far).map_err(fail)?;
                }
                input = on_disk;
            }
            input.append(&piece).map_err(fail)?;
            Ok::<_, Status>(input)
        })
        .await
        .map_err(|e| Status::internal(format!("{rpc} task failed: {e}")))??;
        Ok(())
    }

    /// Hand a received upload to its world.
    async fn carry_out(&self, upload: Upload, mut received: Received) -> Result<Reply, Status> {
        let world = upload.world;
        let digest = upload.digest(&received);
        let _idem = self.lock_idem(upload.idem.as_ref()).await;
        if let Some(key) = &upload.idem
            && let Some(reply) = self.answered(upload.rpc, world, &upload.owner, key, digest)?
        {
            return Ok(reply);
        }
        let admission = self.admission(world, upload.owner.clone(), upload.token);
        let inner = self.inner.clone();
        let (reply, upload) = tokio::task::spawn_blocking(move || {
            let mut data = received.input.reader().map_err(|e| {
                Status::internal(format!("reading back the {} stream: {e}", upload.rpc))
            })?;
            let op = upload.op(&mut *data);
            let reply = inner.sandbox.files(world, op, &admission)?;
            Ok::<_, Status>((reply, upload))
        })
        .await
        .map_err(|e| Status::internal(format!("upload task failed: {e}")))??;
        let reply = match reply {
            FileReply::Written(bytes_written) => {
                Reply::Written(WriteFileResponse { bytes_written })
            }
            FileReply::Unpacked(u) => Reply::Unpacked(UnpackTarResponse {
                entries: u.entries,
                bytes: u.bytes,
            }),
            _ => return Err(mixed_up()),
        };
        if let Some(key) = &upload.idem {
            let bounded = self.bound().is_some();
            remember(&self.inner, world, key, digest, reply.clone(), bounded);
        }
        Ok(reply)
    }
}
