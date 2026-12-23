//! Recorded movement for a device's virtual sensors.

use std::time::Duration;

use serde::Deserialize;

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

/// Readings in playback order, whatever order the sensors delivered them in.
#[derive(Clone, Debug)]
pub struct Motion {
    platform: Platform,
    readings: Vec<Reading>,
}

impl Motion {
    pub fn new(platform: Platform, mut readings: Vec<Reading>) -> Self {
        readings.sort_by_key(|reading| reading.at);
        Self { platform, readings }
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn readings(&self) -> &[Reading] {
        &self.readings
    }

    pub fn length(&self) -> Duration {
        self.readings.last().map_or(Duration::ZERO, |last| last.at)
    }
}
