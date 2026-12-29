//! Test-only fault injection and call tracing for the pool's delete paths (R-012 design §4.3:
//! "fails first: a full pool and an R3 rollback of a `Preparing` `DiskImage` frame, the parent
//! directory `fsync`ed after the delete, checked through an injection point").
//!
//! State is per thread, so tests running in parallel do not see each other's faults.

use std::cell::{Cell, RefCell};

thread_local! {
    static ENOSPC_UNLINKS: Cell<u32> = const { Cell::new(0) };
    static TRACE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    static ON_STEP: RefCell<Option<Box<dyn FnMut()>>> = const { RefCell::new(None) };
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

/// Call `f` on this thread after every change that a pool of layers makes on disk.
pub(crate) fn on_step(f: Option<Box<dyn FnMut()>>) {
    ON_STEP.with(|s| *s.borrow_mut() = f);
}

/// Something on disk has changed.
pub(crate) fn step() {
    ON_STEP.with(|s| {
        if let Some(f) = &mut *s.borrow_mut() {
            f();
        }
    });
}

/// Append one event to this thread's trace.
pub(crate) fn record(event: impl Into<String>) {
    TRACE.with(|t| t.borrow_mut().push(event.into()));
}

/// Take (and clear) this thread's trace.
pub(crate) fn take_trace() -> Vec<String> {
    TRACE.with(|t| std::mem::take(&mut *t.borrow_mut()))
}
