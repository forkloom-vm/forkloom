//! What one owner may make `agentd` hold on to (R-036 design §3.6).
//!
//! Requests through the admin socket have none of these limits and use up none of them.

use std::collections::VecDeque;

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::*;
use crate::backend::PatchLimits;

/// Requests of one owner in progress, streams included.
pub const MAX_REQUESTS_PER_OWNER: usize = 64;
/// Requests of all owners together.
pub const MAX_REQUESTS: usize = 192;
/// `ImportOci`s of one owner at a time.
pub const MAX_OCI_IMPORTS_PER_OWNER: usize = 1;
/// `ImportOci`s of all owners together.
pub const MAX_OCI_IMPORTS: usize = 2;
/// Longest upload to a file or directory of a world that stays in memory.
pub const MAX_UPLOAD_IN_MEMORY: u64 = 512 * 1024;
/// Longer ones of one owner at a time, which are in the pool until the world has them.
pub const MAX_SPOOLED_UPLOADS_PER_OWNER: usize = 2;
/// Those of all owners together.
pub const MAX_SPOOLED_UPLOADS: usize = 32;
/// How long an owner may take to send an import.
pub const IMPORT_RECEIVE_DEADLINE: Duration = Duration::from_secs(600);
/// Running worlds of one owner, unless `agentd` is told otherwise.
pub const DEFAULT_MAX_WORLDS_PER_OWNER: usize = 16;
/// One request message of an owner.
pub const MAX_REQUEST_MESSAGE_BYTES: usize = 1024 * 1024;
/// Most that an owner's `Exec` may ask to retain of each output stream.
pub const MAX_EXEC_OUTPUT_BYTES: usize = 256 * 1024;
/// Output kept to answer a repeated `Exec`, per owner and for all of them.
pub const MAX_CACHED_OUTPUT_PER_OWNER: usize = 16 * 1024 * 1024;
/// See [`MAX_CACHED_OUTPUT_PER_OWNER`].
pub const MAX_CACHED_OUTPUT: usize = 64 * 1024 * 1024;
/// `Exec`s with a request id remembered until their world ends, per owner and for all of them.
pub const MAX_CACHED_EXECS_PER_OWNER: usize = 8192;
/// See [`MAX_CACHED_EXECS_PER_OWNER`].
pub const MAX_CACHED_EXECS: usize = 65536;
/// Digests of requests with a request id, per owner.
pub const MAX_DIGESTS_PER_OWNER: usize = 4096;

/// Frames of one owner in any state, checked before a new one is made.
pub const MAX_FRAMES_PER_OWNER: usize = 4096;
/// Pins and timelines of one owner. Each is a hold that comes back with its frame.
pub const MAX_PINS_PER_OWNER: usize = 1024;
/// See [`MAX_PINS_PER_OWNER`].
pub const MAX_TIMELINES_PER_OWNER: usize = 1024;
/// The frames of one `ListFrames` reply.
pub const MAX_LIST_BYTES: usize = 1024 * 1024;
/// Contents of the changed files, and the rendered diff, of one `ExportPatch`.
pub const MAX_PATCH_BYTES: usize = 64 * 1024 * 1024;
/// Entries of each of the two trees it compares.
pub const MAX_PATCH_TREE_ENTRIES: u64 = 300_000;
/// Bytes of their paths, per tree.
pub const MAX_PATCH_TREE_PATH_BYTES: u64 = 32 * 1024 * 1024;

/// The right to be the one `ExportPatch` or `ExportChanges` of an owner. It goes with the reply, as an extension,
/// to whoever sends that.
#[derive(Debug, Clone)]
pub(crate) struct ExportPermit(#[allow(dead_code)] Arc<OwnedSemaphorePermit>);

impl ExportPermit {
    pub(crate) fn new(permit: OwnedSemaphorePermit) -> Self {
        Self(Arc::new(permit))
    }
}

/// A request, an import or a world of an owner. Whatever goes on for a request after its handler
/// is gone holds a clone.
#[derive(Debug)]
pub(crate) struct Slot {
    _own: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

/// The place of a world among those of `owner`.
#[derive(Debug, Clone)]
pub(super) struct WorldSlot {
    pub(super) owner: Arc<str>,
    pub(super) slot: Arc<Slot>,
}

/// An import in progress.
#[allow(dead_code)]
pub(super) enum ImportPermit {
    Admin(OwnedSemaphorePermit),
    Owner(Slot),
}

/// What the owners share, and one of them never gets all of.
#[derive(Debug)]
pub(super) struct Slots {
    what: &'static str,
    max: usize,
    max_per_owner: usize,
    total: Arc<Semaphore>,
    /// An owner that is removed and comes back finds what it left running still counted.
    owners: Mutex<HashMap<Arc<str>, Arc<Semaphore>>>,
}

impl Slots {
    pub(super) fn new(what: &'static str, max_per_owner: usize, max: usize) -> Self {
        Self {
            what,
            max,
            max_per_owner,
            total: Arc::new(Semaphore::new(max)),
            owners: Mutex::default(),
        }
    }

    fn of(&self, owner: &Arc<str>) -> Arc<Semaphore> {
        let mut owners = self.owners.lock().unwrap();
        let new = || Arc::new(Semaphore::new(self.max_per_owner));
        owners.entry(owner.clone()).or_insert_with(new).clone()
    }

    pub(super) fn take(&self, owner: &Arc<str>) -> Result<Slot, String> {
        let (what, max, each) = (self.what, self.max, self.max_per_owner);
        let own = self
            .of(owner)
            .try_acquire_owned()
            .map_err(|_| format!("owner {owner:?} has {each} {what}"))?;
        let total = self.total.clone().try_acquire_owned();
        Ok(Slot {
            _own: own,
            _total: total.map_err(|_| format!("all owners together have {max} {what}"))?,
        })
    }

    /// Wait for a slot. Only as many requests of an owner as may have one stand in the line of all
    /// owners; its others wait behind them.
    pub(super) async fn wait(&self, owner: &Arc<str>) -> Slot {
        let open = "the semaphores are never closed";
        Slot {
            _own: self.of(owner).acquire_owned().await.expect(open),
            _total: self.total.clone().acquire_owned().await.expect(open),
        }
    }
}

pub(super) fn exhausted(why: impl Into<String>) -> Status {
    simple_status(
        Code::ResourceExhausted,
        ErrorCode::ResourceExhausted,
        why,
        "",
    )
}

/// To be waited for at the end of the stream of an import: tonic reports a request that was cancelled
/// as one that has ended. The handler of such a request is dropped as soon as it waits for anything.
/// This does not notice a client that uses Node, which ends the stream before it cancels the call, so
/// what came must show by itself that it is whole: a tar by the mark at its end, an OCI image by its
/// digests. `WriteFile` and `UnpackTar` have `end`.
pub(super) async fn not_cancelled() {
    tokio::task::yield_now().await;
}

impl AgentdService {
    /// The service for one request of an owner, which counts until the last clone is gone.
    pub(crate) fn admit(&self) -> Result<Self, Status> {
        let mut svc = self.clone();
        if let Caller::Bound(owner) = &self.caller {
            svc.slot = Some(Arc::new(self.inner.slots.take(owner).map_err(exhausted)?));
        }
        Ok(svc)
    }

    pub(crate) fn slot(&self) -> Option<Arc<Slot>> {
        self.slot.clone()
    }

    /// The right to run one more import: one of `admins`, or of the owners' `slots`.
    pub(super) fn import_permit(
        &self,
        admins: &Arc<Semaphore>,
        slots: &Slots,
        busy: &str,
    ) -> Result<ImportPermit, Status> {
        match &self.caller {
            Caller::Admin => admins.clone().try_acquire_owned().map(ImportPermit::Admin),
            Caller::Bound(owner) => {
                return slots
                    .take(owner)
                    .map(ImportPermit::Owner)
                    .map_err(exhausted);
            }
        }
        .map_err(|_| exhausted(busy))
    }

    /// Run `receive`, which takes in the stream of an import or upload. An owner must be done in
    /// time: it holds a permit of all owners. What is slow after that has a limit of its own.
    pub(super) async fn receive_import(
        &self,
        receive: impl Future<Output = Result<(), Status>>,
    ) -> Result<(), Status> {
        if self.bound().is_none() {
            return receive.await;
        }
        let limit = self.inner.owner_import_deadline;
        match tokio::time::timeout(limit, receive).await {
            Ok(r) => r,
            Err(_) => Err(BackendError::DeadlineExceeded(format!(
                "the data was not sent within {} s",
                limit.as_secs()
            ))
            .into()),
        }
    }

    /// `None` for the admin, who needs no permit.
    pub(super) fn export_permit(&self) -> Result<Option<ExportPermit>, Status> {
        if self.bound().is_none() {
            return Ok(None);
        }
        let permit = self.inner.owner_export_permits.clone().try_acquire_owned();
        let permit =
            permit.map_err(|_| exhausted("another ExportPatch or ExportChanges is in progress"))?;
        Ok(Some(ExportPermit::new(permit)))
    }

    pub(super) fn patch_limits(&self) -> PatchLimits {
        let mut options = self.inner.tree.patch_options();
        if self.bound().is_none() {
            return PatchLimits {
                options,
                max_diff_bytes: usize::MAX,
            };
        }
        options.max_patch_bytes = options.max_patch_bytes.min(MAX_PATCH_BYTES as u64);
        options.max_tree_entries = options.max_tree_entries.min(MAX_PATCH_TREE_ENTRIES);
        options.max_tree_path_bytes = options.max_tree_path_bytes.min(MAX_PATCH_TREE_PATH_BYTES);
        PatchLimits {
            options,
            max_diff_bytes: MAX_PATCH_BYTES,
        }
    }

    /// Whether this key was used before, so that the request makes nothing new.
    pub(super) fn is_replay(
        &self,
        meta: &MetaEngine,
        idem: Option<&MetaIdempotencyKey>,
    ) -> Result<bool, Status> {
        idem.map_or(Ok(false), |k| meta.knows_request(k).map_err(map_meta_error))
    }

    /// The frames there are before T1, by which a new one is told from a replayed one; refused if
    /// an owner has no room for what the request makes.
    pub(super) fn frames_before(
        &self,
        meta: &MetaEngine,
        owner: &str,
        idem: Option<&MetaIdempotencyKey>,
        pin: Option<&MetaPinSpec>,
        timeline: Option<&TimelineTarget>,
    ) -> Result<HashSet<FrameId>, Status> {
        let mut ids = HashSet::new();
        let mut own = 0;
        meta.frames_where(|f| {
            ids.insert(f.frame_id);
            own += usize::from(f.state.owner() == Some(owner));
            false
        })
        .map_err(map_meta_error)?;
        if self.bound().is_some() && !self.is_replay(meta, idem)? {
            if own >= MAX_FRAMES_PER_OWNER {
                return Err(exhausted(format!(
                    "owner {owner:?} has {own} frames; delete some first"
                )));
            }
            if pin.is_some() {
                self.room_for_new_pin(meta, owner)?;
            }
            if let Some(t) = timeline {
                self.room_for_timeline(meta, owner, &t.timeline)?;
            }
        }
        Ok(ids)
    }

    fn room_for_new_pin(&self, meta: &MetaEngine, owner: &str) -> Result<(), Status> {
        let n = meta.pin_count(owner);
        if self.bound().is_some() && n >= MAX_PINS_PER_OWNER {
            return Err(exhausted(format!("owner {owner:?} has {n} pins")));
        }
        Ok(())
    }

    /// Room for `pin` on `frame`, unless it is there and only gets a new lease.
    pub(super) fn room_for_pin(
        &self,
        meta: &MetaEngine,
        frame: FrameId,
        pin: &MetaPinSpec,
    ) -> Result<(), Status> {
        let room = self.room_for_new_pin(meta, &pin.owner);
        if room.is_ok() {
            return Ok(());
        }
        let is_it = |h: &Hold| matches!(h, Hold::Pin { pin_id, owner, .. } if *pin_id == pin.pin_id && *owner == pin.owner);
        if meta.holds(frame).map_err(map_meta_error)?.iter().any(is_it) {
            return Ok(());
        }
        room
    }

    pub(super) fn room_for_timeline(
        &self,
        meta: &MetaEngine,
        owner: &str,
        name: &str,
    ) -> Result<(), Status> {
        if self.bound().is_none()
            || meta
                .timeline(owner, name)
                .map_err(map_meta_error)?
                .is_some()
        {
            return Ok(());
        }
        let n = meta.timeline_count(owner).map_err(map_meta_error)?;
        if n >= MAX_TIMELINES_PER_OWNER {
            return Err(exhausted(format!("owner {owner:?} has {n} timelines")));
        }
        Ok(())
    }
}

/// `out` as a guest that keeps to `max` bytes sends it. The guest's word is not taken for it.
pub(super) fn clamp_output(out: &mut proto::BoundedOutput, max: usize) {
    let kept = |o: &proto::BoundedOutput| o.head.len() + o.tail.len();
    let before = kept(out);
    if before <= max {
        return;
    }
    let tail = (max / 2).min(out.tail.len());
    out.tail.drain(..out.tail.len() - tail);
    out.head.truncate(max - tail);
    out.head.shrink_to_fit();
    out.tail.shrink_to_fit();
    out.truncated = true;
    out.omitted_bytes = out
        .omitted_bytes
        .saturating_add((before - kept(out)) as u64);
}

/// Owner and request id, which can be 190 bytes long, in the tables that hold many of them.
type KeyHash = [u8; 32];

fn key_hash(key: &MetaIdempotencyKey) -> KeyHash {
    let mut h = blake3::Hasher::new();
    hash_str(&mut h, &key.owner);
    hash_str(&mut h, &key.request_id);
    *h.finalize().as_bytes()
}

type ExecKey = (WorldId, KeyHash);

/// What a request that changed a world is answered with when it comes again.
#[derive(Debug, Clone)]
pub(super) enum Reply {
    Exec(ExecResult),
    Written(WriteFileResponse),
    Unpacked(UnpackTarResponse),
}

#[derive(Debug, Clone)]
pub(super) struct CachedExec {
    pub(super) request_digest: [u8; 32],
    /// `None` once its output had to make room: the command ran, and must not run again.
    pub(super) result: Option<Reply>,
    /// Whose limits it counts against; `None` if it came through the admin socket.
    owner: Option<Arc<str>>,
}

/// Results of `Exec`s, and of writes to files, with a request id, for the life of their world
/// (ARCHITECTURE_V2 §7.2).
#[derive(Debug, Default)]
pub(super) struct ExecCache {
    entries: HashMap<ExecKey, CachedExec>,
    /// Entries made through owners' sockets.
    owners: HashMap<Arc<str>, Usage>,
    count: usize,
    bytes: usize,
}

#[derive(Debug, Default)]
struct Usage {
    count: usize,
    bytes: usize,
    /// Entries that still have output, oldest first.
    with_output: VecDeque<ExecKey>,
}

fn output_bytes(r: &Reply) -> usize {
    let Reply::Exec(r) = r else {
        return 0;
    };
    [&r.stdout, &r.stderr]
        .into_iter()
        .flatten()
        .map(|o| o.head.len() + o.tail.len())
        .sum()
}

impl ExecCache {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn get(&self, world: WorldId, key: &MetaIdempotencyKey) -> Option<&CachedExec> {
        self.entries.get(&(world, key_hash(key)))
    }

    /// Whether `owner` may start another `Exec` that has to be remembered. Those already running
    /// are not counted, so the limit may be passed by [`MAX_REQUESTS_PER_OWNER`].
    pub(super) fn room_for(&self, owner: &str) -> Result<(), String> {
        let own = self.owners.get(owner).map_or(0, |u| u.count);
        if own >= MAX_CACHED_EXECS_PER_OWNER {
            return Err(format!(
                "{own} Exec request ids of owner {owner:?} are remembered; end a world to free them"
            ));
        }
        if self.count >= MAX_CACHED_EXECS {
            return Err(format!(
                "{} Exec request ids of all owners are remembered",
                self.count
            ));
        }
        Ok(())
    }

    pub(super) fn insert(
        &mut self,
        world: WorldId,
        key: &MetaIdempotencyKey,
        request_digest: [u8; 32],
        result: Reply,
        bounded: bool,
    ) {
        let bytes = output_bytes(&result);
        let owner: Option<Arc<str>> = bounded.then(|| key.owner.as_str().into());
        let key = (world, key_hash(key));
        self.forget(&key);
        self.entries.insert(
            key,
            CachedExec {
                request_digest,
                result: Some(result),
                owner: owner.clone(),
            },
        );
        let Some(owner) = owner else { return };
        let usage = self.owners.entry(owner.clone()).or_default();
        usage.count += 1;
        self.count += 1;
        if bytes == 0 {
            return;
        }
        usage.bytes += bytes;
        self.bytes += bytes;
        usage.with_output.push_back(key);
        while self.owners[&owner].bytes > MAX_CACHED_OUTPUT_PER_OWNER {
            self.drop_oldest_output(&owner);
        }
        while self.bytes > MAX_CACHED_OUTPUT {
            // Not the one who came last pays, but the one who holds most.
            let most = self.owners.iter().max_by_key(|(_, u)| u.bytes);
            let most = most.expect("somebody holds the bytes").0.clone();
            self.drop_oldest_output(&most);
        }
    }

    fn drop_oldest_output(&mut self, owner: &str) {
        let usage = self.owners.get_mut(owner).expect("has output");
        let key = usage.with_output.pop_front().expect("has output");
        let entry = self.entries.get_mut(&key).expect("queued entries exist");
        let freed = entry.result.take().as_ref().map_or(0, output_bytes);
        usage.bytes -= freed;
        self.bytes -= freed;
    }

    fn forget(&mut self, key: &ExecKey) {
        let Some(old) = self.entries.remove(key) else {
            return;
        };
        if let Some(owner) = &old.owner {
            let freed = old.result.as_ref().map_or(0, output_bytes);
            let usage = self.owners.get_mut(owner).expect("counted");
            usage.count -= 1;
            usage.bytes -= freed;
            usage.with_output.retain(|k| k != key);
            self.count -= 1;
            self.bytes -= freed;
        }
    }

    pub(super) fn forget_world(&mut self, world: WorldId) {
        for u in self.owners.values_mut() {
            u.with_output.retain(|k| k.0 != world);
        }
        let (owners, count, bytes) = (&mut self.owners, &mut self.count, &mut self.bytes);
        self.entries.retain(|key, e| {
            if key.0 != world {
                return true;
            }
            if let Some(owner) = &e.owner {
                let freed = e.result.as_ref().map_or(0, output_bytes);
                let usage = owners.get_mut(owner).expect("counted");
                usage.count -= 1;
                usage.bytes -= freed;
                *count -= 1;
                *bytes -= freed;
            }
            false
        });
        self.owners.retain(|_, u| u.count > 0);
    }
}

/// Digests of whole requests by owner and request id. They only make a conflict show earlier:
/// after a restart, or once one was evicted, the records of `aos-meta` decide alone.
#[derive(Debug, Default)]
pub(super) struct IdemDigests {
    map: HashMap<KeyHash, (&'static str, [u8; 32])>,
    /// Request ids stored through owners' sockets, oldest first.
    order: HashMap<String, VecDeque<KeyHash>>,
}

impl IdemDigests {
    pub(super) fn get(&self, key: &MetaIdempotencyKey) -> Option<&(&'static str, [u8; 32])> {
        self.map.get(&key_hash(key))
    }

    pub(super) fn insert(
        &mut self,
        key: &MetaIdempotencyKey,
        op: &'static str,
        digest: [u8; 32],
        bounded: bool,
    ) {
        let id = key_hash(key);
        let new = self.map.insert(id, (op, digest)).is_none();
        if !(new && bounded) {
            return;
        }
        let order = self.order.entry(key.owner.clone()).or_default();
        order.push_back(id);
        if order.len() > MAX_DIGESTS_PER_OWNER
            && let Some(oldest) = order.pop_front()
        {
            self.map.remove(&oldest);
        }
    }

    pub(super) fn remove(&mut self, key: &MetaIdempotencyKey) {
        let gone = key_hash(key);
        self.map.remove(&gone);
        if let Some(order) = self.order.get_mut(&key.owner) {
            order.retain(|id| *id != gone);
        }
    }
}

/// The lock of one idempotency key, held.
pub(super) struct IdemGuard {
    _held: OwnedMutexGuard<()>,
    /// Dropped after the lock.
    _ticket: IdemTicket,
}

/// Holding or waiting for the lock of a key. The last one takes the lock out of the table.
struct IdemTicket {
    inner: Arc<AgentdInner>,
    key: IdemKey,
    lock: Arc<AsyncMutex<()>>,
}

impl Drop for IdemTicket {
    fn drop(&mut self) {
        let mut locks = self
            .inner
            .idem_locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // The table's and this one's. Another ticket is only made under the table's lock.
        if Arc::strong_count(&self.lock) == 2 {
            locks.remove(&self.key);
        }
    }
}

/// Keep what a request was answered with, as long as its world is there.
pub(super) fn remember(
    inner: &AgentdInner,
    world: WorldId,
    key: &MetaIdempotencyKey,
    digest: [u8; 32],
    reply: Reply,
    bounded: bool,
) {
    // Checked under the cache lock: teardown drops the world from `live_worlds` before it clears
    // the world's cache entries.
    let mut cache = inner.exec_cache.lock().unwrap();
    if inner.live_worlds.lock().unwrap().contains_key(&world) {
        cache.insert(world, key, digest, reply, bounded);
    }
}

impl AgentdService {
    /// What the request `key` was answered with before, if it was this one (`digest`, of the RPC
    /// `rpc`). Under the lock of [`Self::lock_idem`].
    pub(super) fn answered(
        &self,
        rpc: &str,
        world: WorldId,
        owner: &str,
        key: &MetaIdempotencyKey,
        digest: [u8; 32],
    ) -> Result<Option<Reply>, Status> {
        if key.owner != owner {
            return Err(simple_status(
                Code::PermissionDenied,
                ErrorCode::OwnerMismatch,
                format!("idempotency key owner does not match {rpc} owner"),
                world.to_string(),
            ));
        }
        let id = &key.request_id;
        let cache = self.inner.exec_cache.lock().unwrap();
        let Some(cached) = cache.get(world, key) else {
            if self.bound().is_some() {
                cache.room_for(&key.owner).map_err(exhausted)?;
            }
            return Ok(None);
        };
        if cached.request_digest != digest {
            return Err(simple_status(
                Code::AlreadyExists,
                ErrorCode::IdempotencyConflict,
                format!("{rpc} request_id {id:?} reused with different payload"),
                id.clone(),
            ));
        }
        match &cached.result {
            Some(reply) => Ok(Some(reply.clone())),
            None => Err(simple_status(
                Code::FailedPrecondition,
                ErrorCode::OutcomeUnknown,
                format!(
                    "{rpc} request_id {id:?} ran, but its result is no longer kept; it will not \
                     run again"
                ),
                id.clone(),
            )),
        }
    }

    pub(super) async fn lock_idem(&self, idem: Option<&MetaIdempotencyKey>) -> Option<IdemGuard> {
        let k = idem?;
        let key = (k.owner.clone(), k.request_id.clone());
        let lock = {
            let mut locks = self.inner.idem_locks.lock().unwrap();
            locks.entry(key.clone()).or_default().clone()
        };
        let ticket = IdemTicket {
            inner: self.inner.clone(),
            key,
            lock: lock.clone(),
        };
        Some(IdemGuard {
            _held: lock.lock_owned().await,
            _ticket: ticket,
        })
    }

    /// Idempotency locks in the table (for tests).
    #[doc(hidden)]
    #[must_use]
    pub fn idem_lock_count(&self) -> usize {
        self.inner.idem_locks.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(owner: &str, i: usize) -> MetaIdempotencyKey {
        MetaIdempotencyKey {
            owner: owner.into(),
            request_id: format!("r{i}"),
        }
    }

    fn result(bytes: usize) -> Reply {
        Reply::Exec(ExecResult {
            stdout: Some(proto::BoundedOutput {
                head: vec![b'x'; bytes],
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    /// The counters say what the entries hold.
    fn check(c: &ExecCache) {
        let bounded = || c.entries.iter().filter(|(_, e)| e.owner.is_some());
        let size = |e: &CachedExec| e.result.as_ref().map_or(0, output_bytes);
        assert_eq!(c.count, bounded().count());
        assert_eq!(c.bytes, bounded().map(|(_, e)| size(e)).sum::<usize>());
        for (o, u) in &c.owners {
            let own = || bounded().filter(|(_, e)| e.owner.as_ref() == Some(o));
            assert_eq!(u.count, own().count(), "{o}");
            assert_eq!(u.bytes, own().map(|(_, e)| size(e)).sum::<usize>(), "{o}");
            assert_eq!(
                u.with_output.len(),
                own().filter(|(_, e)| size(e) > 0).count(),
                "{o}"
            );
        }
    }

    #[test]
    fn cached_output_gives_way_oldest_first_and_from_whoever_holds_most() {
        const OUT: usize = 512 * 1024;
        let fits = MAX_CACHED_OUTPUT_PER_OWNER / OUT;
        let (w, w2) = (WorldId::random(), WorldId::random());
        let kept = |c: &ExecCache, w, o, i| c.get(w, &key(o, i)).unwrap().result.is_some();

        let mut c = ExecCache::default();
        c.insert(
            w,
            &key("admin", 0),
            [0; 32],
            result(4 * MAX_CACHED_OUTPUT_PER_OWNER),
            false,
        );
        for i in 0..=fits {
            c.insert(w, &key("a", i), [0; 32], result(OUT), true);
            check(&c);
        }
        assert!(!kept(&c, w, "a", 0) && kept(&c, w, "a", 1));
        assert!(kept(&c, w, "admin", 0));

        for o in ["b", "c"] {
            for i in 0..fits {
                c.insert(w2, &key(o, i), [0; 32], result(OUT), true);
            }
        }
        c.insert(w2, &key("small", 0), [0; 32], result(OUT), true);
        for i in 0..fits {
            c.insert(w2, &key("d", i), [0; 32], result(OUT), true);
        }
        check(&c);
        assert_eq!(c.bytes, MAX_CACHED_OUTPUT);
        assert!(kept(&c, w2, "small", 0), "the smallest user paid");

        c.forget_world(w2);
        check(&c);
        assert_eq!((c.count, c.owners.len()), (fits + 1, 1));
        c.forget_world(w);
        assert_eq!((c.len(), c.count, c.bytes), (0, 0, 0));
    }

    #[test]
    fn remembered_execs_are_counted() {
        let mut c = ExecCache::default();
        let w = WorldId::random();
        for i in 0..MAX_CACHED_EXECS_PER_OWNER {
            c.room_for("a").unwrap();
            c.insert(w, &key("a", i), [0; 32], result(0), true);
        }
        c.room_for("a").unwrap_err();
        c.room_for("b").unwrap();
        for o in 0..MAX_CACHED_EXECS / MAX_CACHED_EXECS_PER_OWNER - 1 {
            for i in 0..MAX_CACHED_EXECS_PER_OWNER {
                c.insert(w, &key(&format!("o{o}"), i), [0; 32], result(0), true);
            }
        }
        c.room_for("b").unwrap_err();
        c.forget_world(w);
        c.room_for("a").unwrap();
    }

    #[test]
    fn digests_push_out_the_oldest_of_their_own_owner() {
        let mut d = IdemDigests::default();
        d.insert(&key("b", 0), "op", [0; 32], true);
        d.insert(&key("a", 9999), "op", [0; 32], false);
        for i in 0..=MAX_DIGESTS_PER_OWNER {
            d.insert(&key("a", i), "op", [0; 32], true);
            d.insert(&key("a", i), "op", [0; 32], true);
        }
        assert!(d.get(&key("a", 0)).is_none() && d.get(&key("a", 1)).is_some());
        assert!(d.get(&key("b", 0)).is_some() && d.get(&key("a", 9999)).is_some());
        d.remove(&key("a", 1));
        assert_eq!(d.order["a"].len(), MAX_DIGESTS_PER_OWNER - 1);
    }

    #[test]
    fn output_is_cut_to_what_was_asked_for() {
        let out = |h: usize, t: usize| proto::BoundedOutput {
            head: vec![b'h'; h],
            tail: [vec![b'-'; t.saturating_sub(1)], vec![b'E'; t.min(1)]].concat(),
            total_bytes: (h + t) as u64,
            ..Default::default()
        };
        for (h, t, max) in [
            (10, 0, 4),
            (0, 10, 4),
            (10, 10, 5),
            (3, 2, 5),
            (1, 9, 4),
            (5, 5, 0),
        ] {
            let mut o = out(h, t);
            clamp_output(&mut o, max);
            assert!(o.head.len() + o.tail.len() <= max, "{h} {t} {max}");
            assert_eq!(o.truncated, h + t > max);
            let kept = (o.head.len() + o.tail.len()) as u64;
            assert_eq!(o.omitted_bytes + kept, o.total_bytes, "{h} {t} {max}");
            if t > 0 && max > 1 {
                assert_eq!(o.tail.last(), Some(&b'E'), "the end is kept");
            }
        }
    }

    /// While somebody waits for a key, everybody who comes later waits for the same lock.
    #[tokio::test]
    async fn a_lock_stays_in_the_table_while_somebody_waits_for_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = aos_meta::MetaConfig::new(dir.path().join("meta"), dir.path().join("pool"));
        cfg.allow_same_fs_for_testing = true;
        std::fs::create_dir(dir.path().join("tmpfs")).unwrap();
        let (meta, _) = MetaEngine::open_and_recover(
            cfg,
            aos_types::BootId::parse("33333333-3333-4333-8333-333333333333").unwrap(),
            Box::new(aos_meta::FsArtifactBackend::new(dir.path().join("tmpfs"))),
            Arc::new(aos_meta::SystemClock),
        )
        .unwrap();
        let svc = AgentdService::new(
            meta,
            Arc::new(crate::backend::LocalDevTreeBackend::new(
                dir.path().join("worlds"),
            )),
            Arc::new(crate::backend::InMemorySandboxBackend::new()),
        );
        let key = MetaIdempotencyKey {
            owner: "a".into(),
            request_id: "r".into(),
        };
        let first = svc.lock_idem(Some(&key)).await;
        let mut second = Box::pin(svc.lock_idem(Some(&key)));
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut second)
                .await
                .is_err()
        );
        drop(first);
        let second = second.await;
        let mut third = Box::pin(svc.lock_idem(Some(&key)));
        let early = tokio::time::timeout(Duration::from_millis(20), &mut third).await;
        assert!(early.is_err(), "two holders of one key");
        // One who gives up waiting takes nothing away either.
        drop(third);
        assert_eq!(svc.idem_lock_count(), 1);
        drop(second);
        assert_eq!(svc.idem_lock_count(), 0);
    }

    #[tokio::test]
    async fn no_owner_stands_in_line_twice() {
        let slots = Slots::new("lists", 1, 1);
        let (a, b): (Arc<str>, Arc<str>) = ("a".into(), "b".into());
        let first = slots.wait(&a).await;
        let mut second = Box::pin(slots.wait(&a));
        let mut other = Box::pin(slots.wait(&b));
        tokio::select! {
            biased;
            _ = &mut second => panic!("two at a time"),
            _ = &mut other => panic!("two at a time"),
            () = std::future::ready(()) => {}
        }
        drop(first);
        tokio::select! {
            biased;
            _ = &mut second => panic!("the other owner came first"),
            _ = &mut other => {}
        }
        second.await;
    }
}
