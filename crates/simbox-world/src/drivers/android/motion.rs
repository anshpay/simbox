//! Plays recorded movement through the emulator console's `sensor` commands.
//!
//! Written from Google's emulator console reference and the emulator's
//! published source. `sensor set` holds a value until the virtual phone is
//! moved or another value is set, so the earlier values are always put back.

use serde_json::json;

use super::*;

const REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const CANCELLATION_CHECK: Duration = Duration::from_millis(100);
/// Android's slowest standard sensor rate. An app must be able to see the last reading.
const HOLD_LAST_READING: Duration = Duration::from_millis(200);
const MAX_DELAY: Duration = Duration::from_secs(5);

const SENSOR_HINT: &str = "Turn the sensor on in the emulator's settings (hw.accelerometer or hw.gyroscope in config.ini), restart it and try again.";
const ROTATE_HINT: &str = "Rotate the virtual phone in the emulator to clear the recorded values.";

fn console_name(sensor: Sensor) -> &'static str {
    match sensor {
        Sensor::Accelerometer => "acceleration",
        Sensor::Gyroscope => "gyroscope",
    }
}

struct SensorConsole<'a> {
    console: BufReader<TcpStream>,
    device: &'a ResolvedEmulator,
    /// Sensors that no longer hold their own value.
    moved: Vec<Sensor>,
}

impl SensorConsole<'_> {
    fn send(&mut self, line: &str, deadline: Instant) -> DriverResult<Vec<String>> {
        AndroidDriver::console_command(
            &mut self.console,
            self.device,
            line,
            deadline,
            DriverErrorCode::CommandFailed,
        )
    }

    /// Returns the value as the emulator writes it, rounded to six digits.
    fn get(&mut self, sensor: Sensor, deadline: Instant) -> DriverResult<String> {
        let name = console_name(sensor);
        let lines = self
            .send(
                &format!("sensor get {name}"),
                deadline.min(Instant::now() + REPLY_TIMEOUT),
            )
            .map_err(|mut error| {
                if error.code == DriverErrorCode::CommandFailed {
                    error.hint = Some(SENSOR_HINT.into());
                }
                error
            })?;
        lines
            .iter()
            .find_map(|line| line.strip_prefix(name)?.trim_start().strip_prefix('='))
            .map(str::trim)
            .filter(|value| {
                let axes: Result<Vec<f32>, _> = value.split(':').map(str::parse).collect();
                axes.is_ok_and(|axes| axes.len() == 3 && axes.iter().all(|axis| axis.is_finite()))
            })
            .map(str::to_owned)
            .ok_or_else(|| {
                err(
                    DriverErrorCode::CommandFailed,
                    format!("the emulator did not report a usable {name} value"),
                    None,
                )
            })
    }

    fn set(&mut self, sensor: Sensor, value: &str) -> DriverResult<()> {
        let deadline = Instant::now() + REPLY_TIMEOUT;
        self.send(&format!("sensor set {} {value}", console_name(sensor)), deadline)
            .map(drop)
            .map_err(|mut error| {
                if error.requires_reconciliation() {
                    error.hint = Some(format!(
                        "The virtual phone may still hold a recorded value. Rotate it to clear that, because Quick Boot can save it. Then stop the emulator and run: simbox driver reconcile --identity '{}'",
                        json!(self.device.identity())
                    ));
                }
                error
            })
    }

    /// Sends every reading on the recorded clock and returns the worst delay.
    /// A late reading is sent at once rather than dropped.
    fn play(&mut self, motion: &Motion) -> DriverResult<Duration> {
        let start = Instant::now();
        let mut worst = Duration::ZERO;
        for (sent, reading) in motion.readings().iter().enumerate() {
            wait_until(start + reading.at).map_err(|mut error| {
                error.message = format!(
                    "{} after {sent} of {} readings",
                    error.message,
                    motion.readings().len()
                );
                error
            })?;
            worst = worst.max(start.elapsed().saturating_sub(reading.at));
            if worst > MAX_DELAY {
                return Err(err(
                    DriverErrorCode::Timeout,
                    format!(
                        "the emulator fell more than {} s behind the recording",
                        MAX_DELAY.as_secs()
                    ),
                    Some("Close other heavy programs and try again."),
                ));
            }
            // The emulator stores 32-bit values.
            let [x, y, z] = reading.value.map(|axis| axis as f32);
            self.set(reading.sensor, &format!("{x}:{y}:{z}"))?;
            if !self.moved.contains(&reading.sensor) {
                self.moved.push(reading.sensor);
            }
        }
        wait_until(Instant::now() + HOLD_LAST_READING)?;
        Ok(worst)
    }

    /// Setting a sensor pins it, so one that was never moved is left alone.
    fn put_back(&mut self, earlier: &[(Sensor, String)]) -> DriverResult<()> {
        let mut result = Ok(());
        for (sensor, value) in earlier {
            if !self.moved.contains(sensor) {
                continue;
            }
            match self.set(*sensor, value) {
                Err(error) if error.requires_reconciliation() => return Err(error),
                // The emulator refused this one. The other can still go back.
                refused @ Err(_) => result = refused,
                Ok(()) => {}
            }
        }
        result
    }
}

fn wait_until(due: Instant) -> DriverResult<()> {
    loop {
        if crate::cancellation::is_cancelled() {
            return Err(err(
                DriverErrorCode::CommandFailed,
                "playback was stopped early",
                None,
            ));
        }
        let left = due.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        thread::sleep(left.min(CANCELLATION_CHECK));
    }
}

impl AndroidDriver {
    pub(super) fn play_motion(&self, req: &PlayRequest) -> DriverResult<PlayOutcome> {
        let deadline = Instant::now().checked_add(req.timeout).ok_or_else(|| {
            err(
                DriverErrorCode::InvalidInput,
                "the time limit is too long",
                None,
            )
        })?;
        let sensors = [Sensor::Accelerometer, Sensor::Gyroscope]
            .into_iter()
            .filter(|sensor| req.motion.readings().iter().any(|r| r.sensor == *sensor));
        let prepare = || {
            req.motion.require_android()?;
            let adb = self.require_adb()?;
            let device = self.resolve_running_device(&adb, &req.selector, deadline)?;
            let console = self.bind_console(&adb, &device, deadline)?;
            Ok((device, console))
        };
        let (device, console) = prepare().map_err(Self::before_effect)?;
        let mut console = SensorConsole {
            console,
            device: &device,
            moved: Vec::new(),
        };
        let earlier = sensors
            .map(|sensor| Ok((sensor, console.get(sensor, deadline)?)))
            .collect::<DriverResult<Vec<_>>>()
            .map_err(Self::before_effect)?;

        let start = Instant::now();
        let played = console.play(&req.motion);
        let duration = start.elapsed();
        let played = match played {
            // The next answer could belong to either command, so send nothing more.
            Err(error) if error.requires_reconciliation() => return Err(error),
            played => played,
        };
        match (played, console.put_back(&earlier)) {
            (Ok(worst_delay), Ok(())) => Ok(PlayOutcome {
                identity: device.identity(),
                readings: req.motion.readings().len(),
                duration_ms: duration.as_millis() as u64,
                worst_delay_ms: worst_delay.as_millis() as u64,
            }),
            (Err(mut error), Ok(())) => {
                error.message += ", the sensors have their earlier values";
                Err(error)
            }
            (played, Err(mut error)) => {
                let cause = played.err().map_or(String::new(), |e| e.message + ", and ");
                error.message = format!(
                    "{cause}the earlier sensor values could not be put back: {}",
                    error.message
                );
                error.hint.get_or_insert_with(|| ROTATE_HINT.into());
                Err(error)
            }
        }
    }
}
