//! Recorded movement and the request to play it into a device's virtual sensors.

use std::{
    thread,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};

use super::{DeviceIdentity, DeviceSelector, DriverError, DriverErrorCode, DriverResult};

const CANCELLATION_CHECK: Duration = Duration::from_millis(100);

/// Whose units and sign convention the readings follow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Android,
    Ios,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sensor {
    Accelerometer,
    Gyroscope,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Reading {
    /// Time since the start of the movement.
    pub at: Duration,
    pub sensor: Sensor,
    /// x, y, z
    pub value: [f64; 3],
}

impl Reading {
    pub fn is_in_range(&self) -> bool {
        // False for NaN too.
        self.value
            .iter()
            .all(|axis| axis.abs() <= Motion::MAX_VALUE)
    }
}

/// Readings that can be played, in playback order, whatever order the sensors
/// delivered them in.
#[derive(Clone, Debug)]
pub struct Motion {
    platform: Platform,
    readings: Vec<Reading>,
}

impl Motion {
    pub const MAX_LENGTH: Duration = Duration::from_secs(600);
    pub const MAX_VALUE: f64 = 1e6;

    pub fn new(platform: Platform, mut readings: Vec<Reading>) -> DriverResult<Self> {
        readings.sort_by_key(|reading| reading.at);
        let problem = match readings.last() {
            None => "there are no sensor readings",
            Some(last) if last.at > Self::MAX_LENGTH => "it is longer than 10 minutes",
            _ if !readings.iter().all(Reading::is_in_range) => {
                "a sensor value is outside -1000000 to 1000000"
            }
            _ => return Ok(Self { platform, readings }),
        };
        Err(DriverError::new(DriverErrorCode::InvalidInput, problem))
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub(super) fn length(&self) -> Duration {
        self.readings
            .last()
            .map_or(Duration::ZERO, |reading| reading.at)
    }

    /// The two systems measure in different units and with opposite signs.
    pub(super) fn require(&self, platform: Platform) -> DriverResult<()> {
        if self.platform == platform {
            return Ok(());
        }
        Err(DriverError::new(
            DriverErrorCode::CapabilityUnsupported,
            "the recording comes from the other kind of phone",
        ))
    }

    pub fn readings(&self) -> &[Reading] {
        &self.readings
    }
}

#[derive(Clone, Debug)]
pub struct PlayRequest {
    pub selector: DeviceSelector,
    pub motion: Motion,
    /// Time to reach the device. The movement itself comes on top.
    pub timeout: Duration,
}

impl PlayRequest {
    pub(super) fn deadline(&self) -> DriverResult<Instant> {
        Instant::now().checked_add(self.timeout).ok_or_else(|| {
            DriverError::new(DriverErrorCode::InvalidInput, "the time limit is too long")
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlayOutcome {
    pub identity: DeviceIdentity,
    pub readings: usize,
    pub duration_ms: u64,
    /// How far behind the recorded timing the latest reading was sent.
    /// Absent when the device keeps the time itself.
    pub worst_delay_ms: Option<u64>,
    /// What an app does not read as it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

pub(super) fn sleep_until(due: Instant) -> DriverResult<()> {
    loop {
        if crate::cancellation::is_cancelled() {
            return Err(DriverError::new(
                DriverErrorCode::CommandFailed,
                "playback was stopped early",
            ));
        }
        let left = due.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        thread::sleep(left.min(CANCELLATION_CHECK));
    }
}
