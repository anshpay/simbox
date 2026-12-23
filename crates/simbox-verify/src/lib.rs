#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Verification of quiescent local directory snapshots. No VM or daemon required.
pub mod bisect;
mod config;
pub mod diff;
pub mod equiv;
mod http;
mod json;
pub mod oracle;
pub mod recording;
mod runner;
pub mod shrink;
pub mod spec;
mod sqlite;
mod world;

pub use json::parse_json;
pub use simbox_world::cancellation::with_cancellation;
pub use world::{file_sha256, read_json, world_sha256};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Driver(#[from] simbox_world::drivers::DriverError),
    #[error("{0}")]
    Invalid(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot {0}: {1}")]
    World(&'static str, #[source] std::io::Error),
    #[error("SQLite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("command failed: {0}")]
    Command(String),
}

pub type Result<T> = std::result::Result<T, Error>;
fn invalid(message: impl Into<String>) -> Error {
    Error::Invalid(message.into())
}

/// Reject parent traversal before resolving a tool input or history entry.
pub fn check_path(path: &std::path::Path) -> Result<()> {
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(invalid("use a path without parent components"));
    }
    Ok(())
}

pub mod session;
