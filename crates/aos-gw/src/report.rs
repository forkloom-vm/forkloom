//! Audit events of one gateway on their way to `agentd`: one queue, one rate and one set of
//! counters for everything the gateway serves.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use tokio::sync::mpsc;

use crate::audit::{EventDetail, EventKind, GatewayEvent};
use crate::guard::TokenBucket;
use crate::policy::ProxyLimits;

/// Reasons for refusing something that are counted instead of recorded one by one.
const SUMMED_UP: [EventDetail; 6] = [
    EventDetail::Connections,
    EventDetail::RateLimited,
    EventDetail::QueueFull,
    EventDetail::AuditUnavailable,
    EventDetail::Malformed,
    EventDetail::Draining,
];
const KINDS: [EventKind; 4] = [
    EventKind::Http,
    EventKind::Tls,
    EventKind::Tcp,
    EventKind::Dns,
];

/// Where the servers of one gateway report. The queue ends when the last of them has ended, so
/// nothing else may keep one of these.
pub struct Reporter {
    queue: mpsc::Sender<GatewayEvent>,
    bucket: Mutex<TokenBucket>,
    /// Events since the last summary, by index in [`KINDS`] and [`SUMMED_UP`].
    refused: [[AtomicU64; SUMMED_UP.len()]; KINDS.len()],
}

impl Reporter {
    /// Send to `queue`, no more events than `limits` allow requests.
    #[must_use]
    pub fn new(queue: mpsc::Sender<GatewayEvent>, limits: &ProxyLimits) -> Self {
        Self {
            queue,
            bucket: Mutex::new(TokenBucket::new(
                limits.requests_per_second,
                limits.request_burst,
            )),
            refused: Default::default(),
        }
    }

    /// Whether another event is within the rate.
    pub(crate) fn admit(&self) -> bool {
        self.bucket
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// A place in the queue, if there is one.
    pub(crate) fn reserve(&self) -> Option<mpsc::OwnedPermit<GatewayEvent>> {
        self.queue.clone().try_reserve_owned().ok()
    }

    /// Record something that was refused, or count it when there are too many.
    pub(crate) fn refused(&self, event: GatewayEvent) {
        if !self.admit() {
            return self.count(event.kind, EventDetail::RateLimited);
        }
        match self.reserve() {
            Some(place) => drop(place.send(event)),
            None => self.count(event.kind, EventDetail::QueueFull),
        }
    }

    pub(crate) fn count(&self, kind: EventKind, why: EventDetail) {
        let kind = KINDS.iter().position(|k| *k == kind);
        let why = SUMMED_UP.iter().position(|d| *d == why);
        if let (Some(k), Some(w)) = (kind, why) {
            self.refused[k][w].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) async fn send_summaries(&self) {
        for (kind, counts) in KINDS.iter().zip(&self.refused) {
            for (why, n) in SUMMED_UP.iter().zip(counts) {
                if n.load(Ordering::Relaxed) == 0 {
                    continue;
                }
                let Ok(place) = self.queue.reserve().await else {
                    return;
                };
                // Another server of this gateway may have been faster.
                match n.swap(0, Ordering::Relaxed) {
                    0 => {}
                    n => place.send(GatewayEvent::summary(*kind, *why, n)),
                }
            }
        }
    }
}
