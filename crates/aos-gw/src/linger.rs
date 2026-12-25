//! Closing the connections of a World's programs.
//!
//! Closing one discards whatever the client has not taken yet (`SO_LINGER` of zero, set by whoever
//! made the listener), so that nothing of a World outlives it in the kernel. A connection that has
//! ended well must therefore not be closed before its client has everything.

use std::collections::VecDeque;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::{Instant, sleep};

use crate::upstream::Io;

/// How often to ask whether the other side has confirmed everything.
pub(crate) const CONFIRM_POLL: Duration = Duration::from_millis(20);

/// Connections that are over, but whose last bytes may still be on their way.
pub(crate) struct Lingering {
    max: usize,
    longest: Duration,
    all: Mutex<Waiting>,
}

#[derive(Default)]
struct Waiting {
    last_id: u64,
    /// Oldest first.
    clients: VecDeque<(u64, Box<dyn Io>)>,
}

impl Lingering {
    /// At most `max` wait at a time, and none longer than `longest`.
    pub(crate) fn new(max: usize, longest: Duration) -> Self {
        Self {
            max,
            longest,
            all: Mutex::default(),
        }
    }

    /// Close `client`, to which everything has been written and the end as well, once it has taken
    /// that and has ended its own side. The oldest one makes room for others; if it has read
    /// everything and only keeps its end open, it loses nothing.
    pub(crate) async fn close(&self, client: Box<dyn Io>) {
        if !client.unconfirmed() {
            return;
        }
        let me = {
            let mut all = self.lock();
            if all.clients.len() >= self.max {
                all.clients.retain(|(_, c)| c.unconfirmed());
            }
            if all.clients.len() >= self.max {
                all.clients.pop_front();
            }
            all.last_id += 1;
            let me = all.last_id;
            all.clients.push_back((me, client));
            me
        };
        let until = Instant::now() + self.longest;
        loop {
            sleep(CONFIRM_POLL).await;
            let mut all = self.lock();
            let Some(i) = all.clients.iter().position(|(id, _)| *id == me) else {
                return;
            };
            if Instant::now() >= until || !all.clients[i].1.unconfirmed() {
                all.clients.remove(i);
                return;
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Waiting> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
