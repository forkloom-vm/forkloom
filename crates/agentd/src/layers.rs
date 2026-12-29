//! What `agentd` does with the layers of a pool without Btrfs (R-046 design). Only the store and
//! `aos-unpack` know what is in them.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use aos_sandbox::unpack_worker::WorkerJob;
use aos_store::layered::Layered;

use crate::backend::map_store_error;
use crate::error::BackendError;
use crate::unpack::{LayerWorker, UnpackSettings};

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
    let worker = LayerWorker::start(settings, WorkerJob::Delete, &never)?;
    let tree = worker.target(path)?;
    worker.run(vec![tree])?;
    match layered.delete_empty(path).map_err(map_store_error)? {
        true => Ok(()),
        false => Err(BackendError::Internal(
            "the worker left something behind".to_owned(),
        )),
    }
}
