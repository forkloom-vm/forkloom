//! Storing what one gateway reports: in batches, on blocking threads, within a quota (R-023
//! design, section 6). Without an audit log there is no egress, so every way this can fail ends
//! the world's gateway.

use std::sync::Arc;

use aos_gw::AuditRecord;
use aos_gw::control::MAX_EVENTS;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::gateway::Session;

/// `Audit` frames waiting to be written. When they are all taken, the gateway is not read any
/// more and has to wait, but no other world's does.
pub(super) const QUEUE: usize = 4;

/// Write everything that arrives until the sender is gone.
pub(super) async fn store(session: Arc<Session>, mut records: mpsc::Receiver<Vec<AuditRecord>>) {
    let limits = session.egress.settings.limits;
    let (mut batch, mut due) = (Vec::new(), Instant::now());
    let (mut bytes, mut broken, mut open) = (0, false, true);
    while open {
        tokio::select! {
            r = records.recv() => match r {
                Some(r) => {
                    if batch.is_empty() {
                        due = Instant::now() + limits.flush_after;
                    }
                    batch.extend(r);
                }
                None => open = false,
            },
            () = tokio::time::sleep_until(due), if !batch.is_empty() => {}
        }
        let full = batch.len() >= MAX_EVENTS || Instant::now() >= due;
        if batch.is_empty() || (open && !full) {
            continue;
        }
        let now = std::mem::take(&mut batch);
        // Once a write has failed the chain may be broken: discard the rest, but keep reading,
        // so that nobody waits for this task.
        if broken {
            continue;
        }
        let (audit, world) = (Arc::clone(&session.egress.audit), session.world);
        let written = tokio::task::spawn_blocking(move || audit.append_segment(world, &now)).await;
        match written {
            Ok(Ok(receipt)) => bytes += receipt.bytes,
            Ok(Err(e)) => {
                broken = true;
                session.fail(&format!("its audit log cannot be written: {e}"));
            }
            Err(_) => {
                broken = true;
                session.fail("its audit log cannot be written");
            }
        }
        if bytes >= limits.quota {
            session.fail("its audit log is full");
        } else if bytes >= limits.drain_at {
            session.drain("its audit log is almost full");
        }
    }
}
