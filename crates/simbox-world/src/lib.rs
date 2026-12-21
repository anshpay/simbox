#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod cancellation;
mod cassette;
pub mod clock;
pub mod cow;
pub mod crash;
pub mod drivers;
pub mod fault_proxy;
mod faults;
mod manifest;
pub mod multi;
mod open_files;
pub mod qemu_rr;
pub mod world;

pub use clock::VirtualClock;
pub use cow::{CopyMode, CopyStats, CopyStrategy};
pub use crash::{CrashPlan, CrashPrefix};
pub use fault_proxy::{Cassette, Event, Fault, FaultControl, FaultProxy, Fired, TimelineEvent};
pub use simbox_kernel::{EvidenceTier, receipt::VerificationReceipt as EvidenceReceipt};
pub use world::{WorldFork, WorldSnapshot, WorldStore};

fn invalid(message: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}
