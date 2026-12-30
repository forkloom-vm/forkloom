//! What `agentd` does with the layers of a pool without Btrfs (R-046 design). Only the store and
//! `aos-unpack` know what is in them.

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aos_sandbox::linux_sys::syncfs_dir_nofollow;
use aos_sandbox::unpack_worker::WorkerJob;
use aos_store::layered::{Layered, MAX_LAYERS, UPPER_DIR};
use aos_store::{StagedTree, StoreError, TreeStore};
use aos_types::PersistProof;
use tokio::sync::watch;

use crate::backend::{MergeResult, TreeCapture, map_store_error};
use crate::error::BackendError;
use crate::space::{Booking, PoolSpace};
use crate::unpack::{LayerWorker, UnpackSettings};

/// How often who waits for their turn looks whether it is still wanted.
const POLL: Duration = Duration::from_millis(100);

/// Copying the layers of worlds, which are frozen meanwhile: a few at a time, and one of each
/// owner. The others wait in line.
#[derive(Debug)]
pub struct Copies {
    settings: UnpackSettings,
    max: usize,
    line: Mutex<Line>,
    moved: Condvar,
}

#[derive(Debug, Default)]
struct Line {
    next: u64,
    /// Who waits for whom, first come first.
    waiting: VecDeque<(u64, String)>,
    /// The owners whose worlds are being copied.
    copying: Vec<String>,
}

/// The right to make one copy.
#[derive(Debug)]
struct Turn {
    of: Arc<Copies>,
    owner: String,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut line = self.of.lock();
        if let Some(i) = line.copying.iter().position(|o| *o == self.owner) {
            line.copying.swap_remove(i);
        }
        self.of.moved.notify_all();
    }
}

impl Copies {
    /// `max` at a time, each by a worker as `settings` say. Their `timeout` is how long a world may
    /// be frozen.
    #[must_use]
    pub fn new(settings: UnpackSettings, max: usize) -> Self {
        Self {
            settings,
            max,
            line: Mutex::default(),
            moved: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for a turn. Owners whose world is being copied let others pass.
    fn turn(self: &Arc<Self>, owner: &str, cancel: &AtomicBool) -> Result<Turn, BackendError> {
        let mut line = self.lock();
        let me = line.next;
        line.next += 1;
        line.waiting.push_back((me, owner.to_owned()));
        loop {
            let cancelled = cancel.load(Ordering::Relaxed);
            let first = (line.waiting.iter()).find(|(_, o)| !line.copying.contains(o));
            let mine = line.copying.len() < self.max && first.is_some_and(|(n, _)| *n == me);
            if cancelled || mine {
                line.waiting.retain(|(n, _)| *n != me);
                self.moved.notify_all();
            }
            if cancelled {
                return Err(map_store_error(StoreError::Cancelled));
            }
            if mine {
                line.copying.push(owner.to_owned());
                let (of, owner) = (self.clone(), owner.to_owned());
                return Ok(Turn { of, owner });
            }
            let waited = self.moved.wait_timeout(line, POLL);
            line = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Make the frame object `target_name` of `owner`'s world at `world`.
    pub(crate) fn capture<'a>(
        self: &'a Arc<Self>,
        store: &'a TreeStore,
        space: &'a Arc<PoolSpace>,
        world: &'a Path,
        target_name: &'a str,
        owner: &'a str,
        cancel: &'a AtomicBool,
    ) -> impl TreeCapture + 'a {
        LayerCapture {
            copies: self,
            store,
            space,
            world,
            target_name,
            owner,
            cancel,
            booked: None,
            ready: None,
            staged: None,
        }
    }
}

struct LayerCapture<'a> {
    copies: &'a Arc<Copies>,
    store: &'a TreeStore,
    space: &'a Arc<PoolSpace>,
    world: &'a Path,
    target_name: &'a str,
    owner: &'a str,
    cancel: &'a AtomicBool,
    /// Room for as much as the world uses, if that is known. XFS may take less.
    booked: Option<Booking>,
    /// What the copy needs; the worker goes before the turn does, and both before `staged`.
    ready: Option<(LayerWorker<'a>, Turn)>,
    staged: Option<StagedTree>,
}

impl TreeCapture for LayerCapture<'_> {
    fn prepare(&mut self) -> Result<(), BackendError> {
        let turn = self.copies.turn(self.owner, self.cancel)?;
        if let Some(disk) = self.store.world_disk(self.world).map_err(map_store_error)? {
            self.booked = Some(self.space.book(disk.used)?);
        }
        let worker = LayerWorker::start(&self.copies.settings, WorkerJob::Copy, self.cancel)?;
        self.ready = Some((worker, turn));
        let staged = self.store.stage_checkpoint(self.world, self.target_name);
        self.staged = Some(staged.map_err(map_store_error)?);
        // The less there is to write back, the shorter the freeze.
        syncfs_dir_nofollow(self.store.pool_root())
            .map_err(|e| BackendError::Internal(format!("syncfs of the pool: {e}")))
    }

    /// The worker reads what the world wrote whether it is on disk or not.
    fn needs_sync(&self) -> bool {
        false
    }

    fn copy(&mut self) -> Result<(), BackendError> {
        let (Some((worker, _)), Some(staged)) = (&mut self.ready, &self.staged) else {
            return Err(BackendError::Internal("the copy was not prepared".into()));
        };
        let within = self.copies.settings.timeout;
        let copied = worker.copy(
            self.space,
            &self.world.join(UPPER_DIR),
            staged.path(),
            within,
        );
        if let Err(BackendError::DeadlineExceeded(_)) = copied {
            let done = worker.done();
            return Err(BackendError::DeadlineExceeded(format!(
                "copying what this world changed took longer than {} s, for which it was frozen; it \
                 runs on. {} files and {} MiB were copied. What helps: a pool on XFS, where files \
                 are shared instead of copied; a longer --checkpoint-freeze-max-seconds of agentd; \
                 fewer changes, for example `pip --no-cache-dir`",
                within.as_secs(),
                done.entries,
                done.bytes >> 20
            )));
        }
        // Nobody waits here for a worker that failed, as the world does not thaw before this
        // returns: one that waits for the disk does not end when it is killed.
        copied?;
        self.ready = None;
        // `DestroyWorld` sets this before it kills and thaws the world.
        if self.cancel.load(Ordering::Relaxed) {
            return Err(map_store_error(StoreError::Cancelled));
        }
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<PersistProof, BackendError> {
        let staged = (self.staged)
            .ok_or_else(|| BackendError::Internal("the copy was not prepared".into()))?;
        let sealed = staged.seal().map_err(map_store_error)?;
        // On disk now.
        drop(self.booked);
        Ok(sealed.into_parts().1)
    }
}

/// How long merging the layers of one frame may take.
pub const MERGE_TIMEOUT: Duration = Duration::from_secs(600);

/// Merging the layers of frames that have as many as a frame can have (R-046 design, D9): one at a
/// time, as it reads and writes everything a frame has. The owners take turns, so none has to wait
/// for all that another one has asked for.
#[derive(Debug)]
pub struct Merges {
    settings: UnpackSettings,
    state: Mutex<MergeState>,
}

#[derive(Debug, Default)]
struct MergeState {
    running: Option<Merge>,
    waiting: VecDeque<Merge>,
}

#[derive(Debug, Clone)]
struct Merge {
    store: TreeStore,
    space: Arc<PoolSpace>,
    frame: PathBuf,
    owner: String,
    result: Arc<watch::Sender<Option<Result<(), BackendError>>>>,
}

impl Merges {
    /// Each by a worker as `settings` say.
    #[must_use]
    pub fn new(settings: UnpackSettings) -> Self {
        let state = Mutex::default();
        Self { settings, state }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MergeState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Merge the layers of `owner`'s frame at `frame`, unless it has fewer than it could have. Once
    /// begun, a merge goes on if nobody waits for it any more; whoever asks for the frame meanwhile
    /// gets the same result.
    pub(crate) fn merge(
        self: &Arc<Self>,
        store: &TreeStore,
        space: &Arc<PoolSpace>,
        frame: &Path,
        owner: &str,
    ) -> Result<Option<MergeResult>, BackendError> {
        let mut state = self.lock();
        // With the lock held: one that ended just now must not begin again.
        let layers = store
            .open_subvolume(frame)
            .and_then(|f| store.frame_layers(&f));
        match layers {
            // Deleted just now. Whoever wants it will be told.
            Err(StoreError::NotFound { .. }) => return Ok(None),
            layers if layers.as_ref().is_ok_and(|l| l.names().len() < MAX_LAYERS) => {
                return Ok(None);
            }
            layers => drop(layers.map_err(map_store_error)?),
        }
        let mut all = state.running.iter().chain(&state.waiting);
        if let Some(same) = all.find(|m| m.frame == frame) {
            return Ok(Some(same.result.subscribe()));
        }
        let (result, ended) = watch::channel(None);
        state.waiting.push_back(Merge {
            store: store.clone(),
            space: space.clone(),
            frame: frame.to_owned(),
            owner: owner.to_owned(),
            result: Arc::new(result),
        });
        self.start_next(&mut state);
        Ok(Some(ended))
    }

    fn start_next(self: &Arc<Self>, state: &mut MergeState) {
        if state.running.is_some() {
            return;
        }
        state.waiting.retain(|m| m.result.receiver_count() > 0);
        let Some(next) = state.waiting.pop_front() else {
            return;
        };
        state.running = Some(next.clone());

        /// Makes way for the next one, however this one ends.
        struct Running(Arc<Merges>);
        impl Drop for Running {
            fn drop(&mut self) {
                let mut state = self.0.lock();
                let owner = state.running.take().map(|m| m.owner);
                // Whoever asked while this one ran, the other owners are next.
                let (same, mut others): (VecDeque<_>, VecDeque<_>) =
                    (state.waiting.drain(..)).partition(|m| Some(&m.owner) == owner.as_ref());
                others.extend(same);
                state.waiting = others;
                self.0.start_next(&mut state);
            }
        }
        let merges = self.clone();
        let run = move || {
            let running = Running(merges);
            let result = next.run(&running.0.settings);
            next.result.send_replace(Some(result));
        };
        let thread = std::thread::Builder::new().name("merge".to_owned());
        if let Err(e) = thread.spawn(run) {
            eprintln!("agentd: warning: starting a thread to merge layers: {e}");
            // Nothing would start the others, so they fail too.
            *state = MergeState::default();
        }
    }
}

impl Merge {
    fn run(&self, settings: &UnpackSettings) -> Result<(), BackendError> {
        let frame = self.store.open_subvolume(&self.frame);
        let held = frame.and_then(|f| Ok((self.store.frame_layers(&f)?, f)));
        let (layers, frame) = match held {
            // Deleted while this waited. Whoever wants it will be told.
            Err(StoreError::NotFound { .. }) => return Ok(()),
            held => held.map_err(map_store_error)?,
        };
        // The end of this process ends the worker too.
        let never = AtomicBool::new(false);
        let mut worker = LayerWorker::start_merge(settings, &layers, &never)?;
        let staged = self.store.stage_merge(&frame, layers);
        let staged = staged.map_err(map_store_error)?;
        let merged = worker.merge(&self.space, staged.path());
        // Nothing can write any more.
        drop(worker);
        merged.map_err(|e| match e {
            BackendError::DeadlineExceeded(_) => BackendError::DeadlineExceeded(format!(
                "this frame has {MAX_LAYERS} layers, one for each checkpoint that it is based on, \
                 and merging them into one took longer than {} s. The frame is unchanged; use an \
                 earlier one, or a new import of what this one contains",
                settings.timeout.as_secs()
            )),
            e => e,
        })?;
        staged.seal().map_err(map_store_error)
    }
}

/// How long until what could not be deleted is tried again.
const TRASH_RETRY: Duration = Duration::from_secs(60);

/// Empty the pool's `trash/` for as long as this process runs, one entry at a time.
pub fn delete_in_background(
    layered: Arc<Layered>,
    settings: UnpackSettings,
) -> std::io::Result<()> {
    let run = move || {
        let mut retry_at = HashMap::new();
        let mut seen = layered.wait_for_trash(0, Duration::ZERO);
        loop {
            empty_trash(&layered, &settings, &mut retry_at);
            // That may have made space for what could not get there.
            layered.trash_waiting();
            seen = layered.wait_for_trash(seen, TRASH_RETRY);
        }
    };
    std::thread::Builder::new()
        .name("trash".to_owned())
        .spawn(run)
        .map(drop)
}

/// Delete what is in `trash/`, except what failed and is to be tried later. That is logged once.
fn empty_trash(
    layered: &Layered,
    settings: &UnpackSettings,
    retry_at: &mut HashMap<PathBuf, Instant>,
) {
    let entries = match layered.trashed() {
        Ok(entries) => entries,
        Err(e) => return eprintln!("agentd: warning: {e}"),
    };
    retry_at.retain(|path, _| entries.contains(path));
    for path in entries {
        if retry_at.get(&path).is_some_and(|at| Instant::now() < *at) {
            continue;
        }
        if let Err(e) = delete(layered, settings, &path)
            && retry_at
                .insert(path.clone(), Instant::now() + TRASH_RETRY)
                .is_none()
        {
            let path = path.display();
            eprintln!("agentd: warning: {path} still takes up space (will retry): {e}");
        }
    }
}

fn delete(layered: &Layered, settings: &UnpackSettings, path: &Path) -> Result<(), BackendError> {
    if layered.delete_empty(path).map_err(map_store_error)? {
        return Ok(());
    }
    // The end of this process ends the worker too.
    let never = AtomicBool::new(false);
    let mut worker = LayerWorker::start(settings, WorkerJob::Delete, &never)?;
    worker.delete(path)?;
    drop(worker);
    match layered.delete_empty(path).map_err(map_store_error)? {
        true => Ok(()),
        false => Err(BackendError::Internal(
            "the worker left something behind".to_owned(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use aos_sandbox::unpack_worker::UnpackWorkerConfig;

    use super::*;

    fn copies(max: usize) -> Arc<Copies> {
        let worker = UnpackWorkerConfig {
            worker_bin: PathBuf::new(),
            cgroup_root: PathBuf::new(),
            epoch: 1,
            memory_max: 0,
            memory_total: None,
            spawn_timeout: Duration::ZERO,
        };
        let timeout = Duration::ZERO;
        Arc::new(Copies::new(UnpackSettings { worker, timeout }, max))
    }

    /// Waits for a turn as `owner`, and is in line already.
    fn wait(
        of: &Arc<Copies>,
        owner: &str,
        name: &'static str,
        out: &mpsc::Sender<(&'static str, Result<Turn, BackendError>)>,
    ) -> Arc<AtomicBool> {
        let before = of.lock().next;
        let cancel = Arc::new(AtomicBool::new(false));
        let (of2, owner, out, cancel2) =
            (of.clone(), owner.to_owned(), out.clone(), cancel.clone());
        std::thread::spawn(move || out.send((name, of2.turn(&owner, &cancel2))));
        while of.lock().next == before {
            std::thread::yield_now();
        }
        cancel
    }

    #[test]
    fn turns_go_round_by_order_and_owner() {
        let of = copies(2);
        let go = AtomicBool::new(false);
        let a1 = of.turn("a", &go).unwrap();
        let (tx, rx) = mpsc::channel();
        let next = || rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let nobody = || rx.recv_timeout(Duration::from_millis(300)).unwrap_err();
        wait(&of, "a", "a2", &tx);
        nobody();
        // Passes the one who may not have the free place.
        wait(&of, "b", "b1", &tx);
        let (name, b1) = next();
        assert_eq!(name, "b1");
        let given_up = wait(&of, "c", "c1", &tx);
        wait(&of, "d", "d1", &tx);
        nobody();
        given_up.store(true, Ordering::Relaxed);
        let (name, c1) = next();
        assert!(name == "c1" && c1.is_err());
        // First come, first served.
        drop(a1);
        let (name, a2) = next();
        assert!(name == "a2" && a2.is_ok());
        nobody();
        drop(b1);
        let (name, d1) = next();
        assert!(name == "d1" && d1.is_ok());
        drop((a2, d1));
        let line = of.lock();
        assert!(line.waiting.is_empty() && line.copying.is_empty());
    }
}
