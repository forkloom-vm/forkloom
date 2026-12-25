//! How many of the connections `agentd` has made for a gateway still exist (R-042 design, D6).
//!
//! The kernel charges their memory to `agentd`. What is set aside for that is enough for
//! [`MAX_CONNECTS`] of each kind, and a gateway keeps to it by itself. One that has been broken into
//! would not, and says nothing true about what it has closed. So the kernel is asked: every
//! connection is put into an epoll instance before it is handed over. That does not hold it open, and
//! it is gone from there when the last file descriptor for it is, whatever state TCP is in.
//!
//! The last one is usually the gateway's. But when `agentd` starts another World while it holds a
//! copy itself, the first process of that World has one too until it runs `aos-guest`, and it waits
//! for its own gateway before that, for seconds perhaps. So a connection may be counted that the
//! gateway has closed, and one more than there are places for is no reason to end a gateway.

use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aos_gw::control::MAX_CONNECTS;
use aos_sandbox::linux_sys::{epoll_add, epoll_create};

/// The connections of one gateway for routes of one kind.
pub(super) struct Held {
    epoll: OwnedFd,
    count: Mutex<Count>,
}

#[derive(Default)]
struct Count {
    /// Handed over since the kernel was last asked, and those that it knew then.
    made: usize,
    /// Places given out for connections that are still being made.
    making: usize,
}

impl Held {
    pub(super) fn new() -> io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            epoll: epoll_create()?,
            count: Mutex::default(),
        }))
    }

    /// A place for one more connection, if there is one.
    pub(super) fn place(self: &Arc<Self>) -> Option<Place> {
        let mut count = self.count();
        if count.made + count.making >= MAX_CONNECTS {
            count.made = self.ask().ok()?;
        }
        if count.made + count.making >= MAX_CONNECTS {
            return None;
        }
        count.making += 1;
        Some(Place {
            of: Arc::clone(self),
            used: false,
        })
    }

    /// How many of them exist.
    fn ask(&self) -> io::Result<usize> {
        let info = fs::read_to_string(format!("/proc/self/fdinfo/{}", self.epoll.as_raw_fd()))?;
        Ok(info.lines().filter(|l| l.starts_with("tfd:")).count())
    }

    fn count(&self) -> MutexGuard<'_, Count> {
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A place for a connection that is being made. Without one the place is free again.
pub(super) struct Place {
    of: Arc<Held>,
    used: bool,
}

impl Place {
    /// Count `connection` from now on, for as long as it exists. On an error it must not be handed
    /// over.
    pub(super) fn take(mut self, connection: &OwnedFd) -> io::Result<()> {
        let mut count = self.of.count();
        epoll_add(self.of.epoll.as_raw_fd(), connection.as_raw_fd())?;
        count.made += 1;
        count.making -= 1;
        drop(count);
        self.used = true;
        Ok(())
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if !self.used {
            self.of.count().making -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};

    use super::*;

    #[test]
    fn what_exists_is_counted_and_a_place_that_is_not_used_comes_back() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || OwnedFd::from(TcpStream::connect(l.local_addr().unwrap()).unwrap());
        let held = Held::new().unwrap();
        let mut all = Vec::new();
        for i in 0..MAX_CONNECTS {
            // Others are given back unused before, or could not be used.
            let mut places: Vec<_> = (i..MAX_CONNECTS).map(|_| held.place().unwrap()).collect();
            assert!(held.place().is_none());
            let file = fs::File::open("/dev/null").unwrap();
            // The kernel has no epoll for such a file.
            assert!(places.pop().unwrap().take(&file.into()).is_err());
            let place = places.pop().or_else(|| held.place()).unwrap();
            let s = connect();
            place.take(&s).unwrap();
            all.push(s);
        }
        assert!(held.place().is_none());
        assert_eq!(held.ask().unwrap(), MAX_CONNECTS);

        // Over for both sides, which does not matter as long as somebody has it.
        let copy = all[0].try_clone().unwrap();
        let mut peers: Vec<_> = (0..MAX_CONNECTS).map(|_| l.accept().unwrap().0).collect();
        peers.clear();
        TcpStream::from(all[0].try_clone().unwrap())
            .shutdown(std::net::Shutdown::Both)
            .unwrap();
        assert!(held.place().is_none());
        all.remove(0);
        assert!(held.place().is_none());
        drop(copy);
        let place = held.place().unwrap();
        assert!(held.place().is_none());
        drop(place);
        all.truncate(10);
        let places: Vec<_> = std::iter::from_fn(|| held.place()).collect();
        assert_eq!(places.len(), MAX_CONNECTS - 10);
    }
}
