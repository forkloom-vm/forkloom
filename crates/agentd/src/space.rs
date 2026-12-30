//! How full the pool may get (R-046 design, D8). Part of it is a reserve, so that worlds can be
//! checkpointed and deleted when there is no space for new ones.

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use aos_store::TreeStore;

use crate::error::BackendError;

/// Percent of the pool that new worlds and frames leave alone.
pub const DEFAULT_RESERVE_PERCENT: u8 = 10;

/// What has to be left of the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Floor {
    /// All of the reserve, by new worlds and whatever is imported.
    Reserve,
    /// The last quarter of it, by checkpoints: what they save may exist nowhere else.
    Quarter,
}

/// See `SystemService.GetPoolStatus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolStatus {
    /// Bytes of the pool.
    pub total: u64,
    /// Those that are free.
    pub free: u64,
    /// Those that new worlds have to leave free.
    pub reserve: u64,
    /// Whether there is room for a new world.
    pub accepts_worlds: bool,
}

/// The space of a pool.
#[derive(Debug)]
pub struct PoolSpace {
    pool: PathBuf,
    reserve_percent: u8,
    /// Bytes that the checkpoints in progress may still take up.
    booked: Mutex<u64>,
}

/// What `statvfs` says; bytes, and files where the file system has a number of them.
#[derive(Debug, Clone, Copy, Default)]
struct Stat {
    total: u64,
    free: u64,
    files: u64,
    free_files: u64,
}

impl Stat {
    #[cfg(target_os = "linux")]
    fn of(pool: &std::path::Path) -> io::Result<Self> {
        let st = nix::sys::statvfs::statvfs(pool)?;
        Ok(Self {
            total: st.blocks() * st.fragment_size(),
            free: st.blocks_available() * st.fragment_size(),
            files: st.files(),
            free_files: st.files_available(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn of(_: &std::path::Path) -> io::Result<Self> {
        Ok(Self::default())
    }
}

impl PoolSpace {
    pub(crate) fn new(pool: PathBuf, reserve_percent: u8) -> Arc<Self> {
        Arc::new(Self {
            pool,
            reserve_percent,
            booked: Mutex::default(),
        })
    }

    fn stat(&self) -> Result<Stat, BackendError> {
        Stat::of(&self.pool)
            .map_err(|e| BackendError::Internal(format!("statvfs of the pool: {e}")))
    }

    /// The part of `all` that has to stay free.
    fn part(&self, all: u64, floor: Floor) -> u64 {
        let of = if floor == Floor::Quarter { 400 } else { 100 };
        (u128::from(all) * u128::from(self.reserve_percent) / of) as u64
    }

    /// Whether `st` leaves what it has to with `more` bytes taken up.
    fn fits(&self, st: &Stat, floor: Floor, more: u64) -> Result<(), BackendError> {
        let keep = self.part(st.total, floor);
        let full = |what: String| {
            Err(BackendError::ResourceExhausted(format!(
                "the pool is full: {what}. Delete frames or worlds, or make it larger"
            )))
        };
        if st.free < keep.saturating_add(more) {
            let [free, keep, more] = [st.free, keep, more].map(|n| n >> 20);
            return full(match more {
                0 => format!("{free} MiB are free, and {keep} MiB have to stay free"),
                _ => format!(
                    "{free} MiB are free, {keep} MiB have to stay free, and the checkpoints in \
                     progress may take up {more} MiB"
                ),
            });
        }
        // Btrfs says 0 of 0.
        let keep = self.part(st.files, floor);
        if st.free_files < keep {
            let free = st.free_files;
            return full(format!(
                "{free} more files fit, and {keep} have to stay free"
            ));
        }
        Ok(())
    }

    /// `ResourceExhausted` if less than `floor` is left.
    pub(crate) fn check(&self, floor: Floor) -> Result<(), BackendError> {
        self.fits(&self.stat()?, floor, 0)
    }

    /// Room for a checkpoint that may take up `bytes`, next to what the others may.
    pub(crate) fn book(self: &Arc<Self>, bytes: u64) -> Result<Booking, BackendError> {
        let mut booked = self.booked.lock().unwrap_or_else(PoisonError::into_inner);
        let all = booked.saturating_add(bytes);
        self.fits(&self.stat()?, Floor::Quarter, all)?;
        *booked = all;
        let of = self.clone();
        Ok(Booking { of, bytes })
    }

    pub(crate) fn status(&self) -> Result<PoolStatus, BackendError> {
        let st = self.stat()?;
        Ok(PoolStatus {
            total: st.total,
            free: st.free,
            reserve: self.part(st.total, Floor::Reserve),
            accepts_worlds: self.fits(&st, Floor::Reserve, 0).is_ok(),
        })
    }
}

/// Room for one checkpoint, until its files are on disk and count by themselves.
#[derive(Debug)]
pub(crate) struct Booking {
    of: Arc<PoolSpace>,
    bytes: u64,
}

impl Drop for Booking {
    fn drop(&mut self) {
        *(self.of.booked.lock()).unwrap_or_else(PoisonError::into_inner) -= self.bytes;
    }
}

/// Whether a pool of layers has hardly any space left, or files, of which ext4 has a fixed number:
/// not even what `agentd` tries out when it starts may work then.
#[must_use]
pub fn pool_is_full(store: &TreeStore) -> bool {
    store.layered().is_some()
        && Stat::of(store.pool_root()).is_ok_and(|st| {
            st.free < (st.total / 20).min(256 << 20) || (st.files > 0 && st.free_files < 1000)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    #[test]
    fn a_quarter_of_the_reserve_is_for_nobody() {
        let space = PoolSpace::new(PathBuf::new(), 10);
        let fits = |free, free_files, floor, more| {
            let st = Stat {
                total: 100 * GIB,
                free,
                files: 1000,
                free_files,
            };
            space.fits(&st, floor, more).is_ok()
        };
        use Floor::{Quarter, Reserve};
        assert!(fits(10 * GIB, 100, Reserve, 0));
        assert!(!fits(10 * GIB - 1, 100, Reserve, 0));
        assert!(!fits(10 * GIB, 99, Reserve, 0));
        assert!(fits(10 * GIB - 1, 99, Quarter, 0));
        assert!(fits(10 * GIB, 25, Quarter, 7 * GIB + GIB / 2));
        assert!(!fits(10 * GIB, 25, Quarter, 7 * GIB + GIB / 2 + 1));
        assert!(!fits(10 * GIB, 24, Quarter, 0));
        assert!(!fits(10 * GIB, 100, Quarter, u64::MAX));
        // A file system without a number of files.
        let btrfs = Stat {
            total: GIB,
            free: GIB,
            ..Stat::default()
        };
        assert!(space.fits(&btrfs, Reserve, 0).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn checkpoints_together_get_no_more_than_there_is() {
        let space = PoolSpace::new(std::env::temp_dir(), 1);
        let st = space.stat().unwrap();
        // Something else may write there meanwhile.
        let most = st.free - space.part(st.total, Floor::Quarter);
        let one = space.book(most / 2).unwrap();
        let e = space.book(most / 4 * 3).unwrap_err();
        assert!(matches!(e, BackendError::ResourceExhausted(_)), "{e}");
        let two = space.book(most / 4).unwrap();
        drop((one, two));
        assert_eq!(*space.booked.lock().unwrap(), 0);
        space.book(most / 4 * 3).unwrap();
    }
}
