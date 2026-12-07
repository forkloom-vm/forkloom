//! Test-only fault injection and call tracing for the pool's delete paths (R-012 design §4.3:
//! "fails first: a full pool and an R3 rollback of a `Preparing` `DiskImage` frame, the parent
//! directory `fsync`ed after the delete, checked through an injection point").
//!
//! State is per thread, so tests running in parallel do not see each other's faults.

use std::cell::{Cell, RefCell};

thread_local! {
    static ENOSPC_UNLINKS: Cell<u32> = const { Cell::new(0) };
    static TRACE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Make the next `n` file-object unlinks on this thread fail with `ENOSPC`.
pub(crate) fn fail_unlinks_with_enospc(n: u32) {
    ENOSPC_UNLINKS.with(|c| c.set(n));
}

/// Consume one injected `ENOSPC`, if any is pending.
pub(crate) fn take_enospc() -> bool {
    ENOSPC_UNLINKS.with(|c| {
        let n = c.get();
        if n > 0 {
            c.set(n - 1);
        }
        n > 0
    })
}

/// Append one event to this thread's trace.
pub(crate) fn record(event: impl Into<String>) {
    TRACE.with(|t| t.borrow_mut().push(event.into()));
}

/// Take (and clear) this thread's trace.
pub(crate) fn take_trace() -> Vec<String> {
    TRACE.with(|t| std::mem::take(&mut *t.borrow_mut()))
}
