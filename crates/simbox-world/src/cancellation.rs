//! Cooperative cancellation for synchronous host operations.
use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

thread_local! {
    static CANCELLATION: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Scope cancellation to the current synchronous request, including all
/// replay probes. Other sessions and standalone commands remain independent.
pub fn with_cancellation<T>(flag: Arc<AtomicBool>, run: impl FnOnce() -> T) -> T {
    scope(Some(flag), run)
}

/// Capture the calling request before starting a scoped worker.
pub(crate) fn current() -> Option<Arc<AtomicBool>> {
    CANCELLATION.with_borrow(Clone::clone)
}

/// Pass None only for mandatory cleanup with its own deadline, or when
/// propagating a standalone caller's scope to a worker.
pub(crate) fn scope<T>(flag: Option<Arc<AtomicBool>>, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<AtomicBool>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CANCELLATION.replace(self.0.take());
        }
    }
    let _restore = Restore(CANCELLATION.replace(flag));
    run()
}

pub fn is_cancelled() -> bool {
    CANCELLATION.with_borrow(|flag| flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)))
}
