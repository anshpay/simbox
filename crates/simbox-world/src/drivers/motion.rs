//! Recorded movement and the request to play it into a device's virtual sensors.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::{DeviceIdentity, DeviceSelector, DriverError, DriverErrorCode, DriverResult};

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

    /// The two systems measure in different units and with opposite signs.
    pub fn require_android(&self) -> DriverResult<()> {
        if self.platform == Platform::Android {
            return Ok(());
        }
        let mut error = DriverError::new(
            DriverErrorCode::CapabilityUnsupported,
            "this is an iPhone recording, and Simbox can only play movement into an Android emulator so far",
        );
        error.hint = Some("Record the movement on an Android phone instead.".into());
        Err(error)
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlayOutcome {
    pub identity: DeviceIdentity,
    pub readings: usize,
    pub duration_ms: u64,
    /// How far behind the recorded timing the latest reading was sent.
    pub worst_delay_ms: u64,
}
