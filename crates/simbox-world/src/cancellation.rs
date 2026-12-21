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
    struct Restore(Option<Arc<AtomicBool>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CANCELLATION.replace(self.0.take());
        }
    }
    let _restore = Restore(CANCELLATION.replace(Some(flag)));
    run()
}

pub fn is_cancelled() -> bool {
    CANCELLATION.with_borrow(|flag| flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)))
}
