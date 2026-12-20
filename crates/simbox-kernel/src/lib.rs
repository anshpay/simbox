//! Policy decisions, validated data and lease journaling for the Simbox runtime.
//! Hardware attestation, file provisioning and clocks belong to adapters.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod grant;
pub mod lease;
pub mod manifest;
pub mod provenance;
pub mod receipt;
pub mod types;

pub use types::{
    EvidenceTier, MonotonicGen, RunId, SafeRelPath, SafeSegment, Sha256Digest, WorldId,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;

#[cfg(any(test, kani))]
#[path = "../proofs/refinement_harness.rs"]
mod refinement_harness;
