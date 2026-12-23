//! Plays recorded movement through `x86sim motion`.
//!
//! Written from x86Sim's published source and its docs/protocols/MOTION.md.
//! Apps follow the recording on their own clock once it is handed over, so
//! Simbox only waits for the end and puts back what the phone held before.

use std::fmt::Write as _;

use super::*;
use crate::{cancellation, drivers::motion::sleep_until};

const MOTION_DIR: [&str; 2] = ["data", "x86sim-motion"];
const MAX_STATE_BYTES: u64 = 64 * 1024;
const MAX_BOOT_ENV_BYTES: u64 = 256 * 1024;
const MAX_FEATURES_BYTES: u64 = 64 * 1024;
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
/// Apps look for a new recording every 100 ms and leave the last reading the
/// moment it is over, so both ends are held for longer than that.
const HOLD: Duration = Duration::from_millis(200);

/// An app read π/180 of the rad/s that x86Sim documents and Simbox sends. Not
/// scaled here: that could break `CMDeviceMotion`, which was not looked at.
const SLOW_GYROSCOPE: &str = "Turning speed (raw gyroscope) reads about 57 times too low in apps. Seen with a made-up tilt on x86Sim 0.18.0; device motion was not tested";

fn turns(motion: &Motion) -> bool {
    motion.readings().iter().any(|reading| {
        reading.sensor == Sensor::Gyroscope && reading.value.iter().any(|axis| *axis != 0.0)
    })
}

/// What `x86sim motion` last wrote for the apps to read.
#[derive(Deserialize)]
struct State {
    mode: String,
    /// Set by hand.
    sample: Option<Held>,
    /// A recording: its own file, never used twice.
    file: Option<String>,
}

#[derive(Deserialize)]
struct Features {
    #[serde(default)]
    features: BTreeMap<String, bool>,
}

/// The attitude is w, x, y, z.
#[derive(Deserialize)]
struct Held {
    q: [f64; 4],
    ua: [f64; 3],
    rr: [f64; 3],
    mf: [f64; 3],
}

impl Held {
    fn arguments(&self) -> Vec<String> {
        let [w, x, y, z] = self.q;
        let list = |name: &str, values: &[f64]| {
            let values: Vec<_> = values.iter().map(f64::to_string).collect();
            format!("--{name}={}", values.join(","))
        };
        vec![
            "set".into(),
            list("quaternion", &[x, y, z, w]),
            list("user-acceleration", &self.ua),
            list("rotation-rate", &self.rr),
            list("magnetic-field", &self.mf),
        ]
    }

    /// x86Sim scales the attitude to length 1 again, which can change its last digits.
    fn is_same(&self, other: &Self) -> bool {
        let values = |held: &Self| [&held.q[..], &held.ua, &held.rr, &held.mf].concat();
        values(self)
            .iter()
            .zip(values(other))
            .all(|(a, b)| (a - b).abs() < 1e-9)
    }
}

fn failed(message: impl Into<String>, hint: String) -> DriverError {
    let mut error = DriverError::new(DriverErrorCode::CommandFailed, message);
    error.hint = Some(hint);
    error
}

fn read_optional(dir: &File, name: &str, limit: u64) -> io::Result<Option<Vec<u8>>> {
    match read_anchored_file(dir, OsStr::new(name), limit) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        read => read.map(Some),
    }
}

/// `sim.env` holds the environment of the current start.
fn started_with_sensors(device: &File) -> io::Result<bool> {
    let env = read_optional(device, "sim.env", MAX_BOOT_ENV_BYTES)?.unwrap_or_default();
    Ok(env
        .split(|byte| *byte == b'\n')
        .any(|line| line.starts_with(b"X86SIM_MOTION_DYLIB=")))
}

/// The owner's choice for the next start. `motion play` and `motion set` turn
/// it on by themselves, so neither may run while it is off.
fn sensors_wanted(device: &File) -> io::Result<bool> {
    let Some(features) = read_optional(device, "features.json", MAX_FEATURES_BYTES)? else {
        return Ok(false);
    };
    let features: Features = serde_json::from_slice(&features)?;
    Ok(features.features.get("motion") == Some(&true))
}

/// x86Sim writes `sim.env` anew at every start.
fn current_start(device: &File) -> io::Result<impl PartialEq + use<>> {
    let env = rfs::statat(device, "sim.env", AtFlags::SYMLINK_NOFOLLOW)?;
    Ok((env.st_ino, env.st_mtime, env.st_mtime_nsec))
}

fn motion_dir(device: &File) -> io::Result<File> {
    MOTION_DIR
        .iter()
        .try_fold(device.try_clone()?, |dir, name| {
            cow::subdir(&dir, OsStr::new(name))
        })
}

fn state(device: &File) -> io::Result<Option<State>> {
    let dir = match motion_dir(device) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        opened => opened?,
    };
    let Some(bytes) = read_optional(&dir, "state", MAX_STATE_BYTES)? else {
        return Ok(None);
    };
    Ok(Some(serde_json::from_slice(&bytes)?))
}

/// The file of the recording the phone holds.
fn held_recording(device: &File) -> io::Result<Option<String>> {
    Ok(state(device)?
        .filter(|state| state.mode == "play")
        .and_then(|state| state.file))
}

type Track = Vec<(Duration, [f64; 3])>;

fn track(motion: &Motion, sensor: Sensor) -> DriverResult<Track> {
    let track: Track = motion
        .readings()
        .iter()
        .filter(|reading| reading.sensor == sensor)
        .map(|reading| (reading.at, reading.value))
        .collect();
    if track.is_empty() {
        // x86Sim would make up the other one.
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            "an iPhone recording needs both accelerometer and gyroscope readings",
        ));
    }
    if track.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        // One moment can hold one value, so the other would be lost.
        return Err(DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("the recording has two {sensor:?} readings at the same time").to_lowercase(),
        ));
    }
    Ok(track)
}

/// A straight line between the readings on either side. The first and last
/// readings hold beyond the ends.
fn value_at(track: &Track, at: Duration) -> [f64; 3] {
    let next = track.partition_point(|(time, _)| *time <= at);
    let before = next.checked_sub(1).and_then(|last| track.get(last));
    match (before, track.get(next)) {
        (Some((from, a)), Some((to, b))) => {
            let share = (at - *from).as_secs_f64() / (*to - *from).as_secs_f64();
            std::array::from_fn(|axis| a[axis] + (b[axis] - a[axis]) * share)
        }
        (Some((_, value)), None) | (None, Some((_, value))) => *value,
        (None, None) => [0.0; 3],
    }
}

/// Seconds, then x, y, z of the accelerometer and of the gyroscope.
type Row = [f64; 7];

/// One recording as handed to x86Sim.
struct Table(Vec<Row>);

impl Table {
    /// x86Sim wants both sensors in every row and draws straight lines between
    /// rows. Filling the gaps on those same lines leaves each recorded reading,
    /// and everything between two of them, as it was.
    ///
    /// `mark` is a moment within the hold at the start. The row added there
    /// changes nothing an app sees, but tells this playback from any other.
    fn new(motion: &Motion, mark: Duration) -> DriverResult<Self> {
        let accelerometer = track(motion, Sensor::Accelerometer)?;
        let gyroscope = track(motion, Sensor::Gyroscope)?;
        let mut times: Vec<_> = motion.readings().iter().map(|r| r.at).collect();
        times.dedup();
        let rows = [Duration::ZERO, mark]
            .map(|shown| (shown, Duration::ZERO))
            .into_iter()
            .chain(times.iter().map(|at| (*at + HOLD, *at)))
            .chain([(motion.length() + HOLD * 2, motion.length())])
            .map(|(shown, at)| {
                let [ax, ay, az] = value_at(&accelerometer, at);
                let [gx, gy, gz] = value_at(&gyroscope, at);
                [shown.as_secs_f64(), ax, ay, az, gx, gy, gz]
            });
        Ok(Self(rows.collect()))
    }

    fn csv(&self) -> String {
        let mut csv = String::from(
            "t,acceleration_x,acceleration_y,acceleration_z,rotation_rate_x,rotation_rate_y,rotation_rate_z\n",
        );
        for [seconds, values @ ..] in &self.0 {
            let _ = write!(csv, "{seconds}");
            for value in values {
                let _ = write!(csv, ",{value}");
            }
            csv.push('\n');
        }
        csv
    }

    /// Whether the phone's copy is this whole recording. x86Sim keeps 17 little-endian
    /// doubles a row: the time, attitude (4), user acceleration (3), rotation rate (3),
    /// magnetic field (3) and accelerometer (3). It works out the others itself.
    fn is_whole_in(&self, device: &File, file: &str) -> io::Result<bool> {
        const ROW: usize = 17 * size_of::<f64>();
        let file = SafeSegment::new(file).map_err(|_| invalid_io("not a file name"))?;
        let size = self.0.len() * ROW;
        let bytes =
            read_anchored_file(&motion_dir(device)?, OsStr::new(file.as_str()), size as u64)?;
        let (doubles, _) = bytes.as_chunks::<8>();
        let copy = doubles.chunks(17).map(|row| {
            [0, 14, 15, 16, 8, 9, 10].map(|at| row.get(at).map(|bytes| f64::from_le_bytes(*bytes)))
        });
        Ok(bytes.len() == size && copy.eq(self.0.iter().map(|row| row.map(Some))))
    }
}

/// For an error after which no x86sim process is left and the phone's state is known.
fn settled(mut error: DriverError) -> DriverError {
    error.ownership_unconfirmed = false;
    if error.code == DriverErrorCode::UnconfirmedEffect {
        error.code = DriverErrorCode::CommandFailed;
    }
    error
}

impl X86SimDriver {
    /// Names the phone by its folder. A name can change or be shared, and
    /// `booted` means any running phone.
    fn motion(
        &self,
        binary: &Path,
        phone: &str,
        arguments: Vec<String>,
        input: String,
        timeout: Duration,
    ) -> DriverResult<()> {
        let mut args = vec!["--phone".into(), phone.to_owned(), "motion".into()];
        args.extend(arguments);
        let out = self.run_x86sim_with_input(binary, args, input.into_bytes(), timeout)?;
        if out.status_code != Some(0) {
            return Err(DriverError::new(
                DriverErrorCode::CommandFailed,
                format!("x86sim motion failed: {}", truncate_stderr(&out.stderr)),
            ));
        }
        Ok(())
    }

    pub(super) fn play_motion(&self, req: &PlayRequest) -> DriverResult<PlayOutcome> {
        let deadline = req.deadline()?;
        req.motion.require(Platform::Ios)?;
        let mark = rand::random_range(1..HOLD.as_nanos() as u64);
        let recording = Table::new(&req.motion, Duration::from_nanos(mark))?;
        let binary = self.require_binary()?;
        let inventory = self.query_inventory(&binary, Self::remaining(deadline)?)?;
        let freeze_scan = scan_freeze_journal_locked(&self.freeze_dir(), deadline)?;
        let phone = self.resolve_target_device(&inventory, &req.selector, &freeze_scan)?;
        let folder = phone.phone_arg()?;
        let entry = if is_appimage(&binary) { " x86sim" } else { "" };
        let unpack = if self.unpacks_appimage.load(Ordering::Relaxed) {
            "APPIMAGE_EXTRACT_AND_RUN=1 "
        } else {
            ""
        };
        let command = format!("{unpack}{}{entry} --phone '{folder}'", binary.display());
        let unusable = |now: &str, next: &str| {
            failed(
                format!("{} is {now}", phone.device_name),
                format!("Run this and try again: {command} {next}"),
            )
        };
        if phone.state != "running" {
            return Err(unusable("not running", "start"));
        }
        // Watches and TVs have no motion support in x86Sim.
        if !phone
            .runtime
            .as_deref()
            .is_some_and(|os| os.starts_with("iOS "))
        {
            return Err(DriverError::new(
                DriverErrorCode::CapabilityUnsupported,
                format!(
                    "{} runs {}, and only iPhone and iPad simulators can play movement",
                    phone.device_name,
                    phone.runtime.as_deref().unwrap_or("an unknown system")
                ),
            ));
        }
        let device = open_phone_dir(&self.devices_root(), &phone.device_dir)?;
        let start = current_start(&device)?;
        if !started_with_sensors(&device)? || !sensors_wanted(&device)? {
            return Err(failed(
                format!("the motion sensors of {} are off", phone.device_name),
                format!(
                    "Turn them on (needs x86Sim 0.18 or later), restart it and try again:\n{command} motion set faceup\n{command} restart"
                ),
            ));
        }
        let stop = format!("Clear it and try again: {command} motion stop");
        let earlier = match state(&device) {
            Ok(None) => None,
            Ok(Some(State {
                mode,
                sample: Some(held),
                ..
            })) if mode == "set" => Some(held),
            Ok(Some(State { mode, .. })) if mode == "play" => {
                return Err(failed(
                    format!("{} still holds another recording", phone.device_name),
                    stop,
                ));
            }
            Ok(Some(_)) | Err(_) => {
                return Err(failed(
                    format!("cannot read what {} holds now", phone.device_name),
                    stop,
                ));
            }
        };
        let taken_over = || {
            failed(
                format!(
                    "something else changed what {} holds during playback, so its sensors were left as they are",
                    phone.device_name
                ),
                "Close whatever else controls this phone's movement and try again.".into(),
            )
        };
        let clear = format!("To clear the recording: {command} motion stop");
        // Keeps the doubts of an earlier error.
        let unreadable = |earlier: Option<DriverError>, reason: io::Error| {
            let mut error = earlier.unwrap_or_else(|| {
                DriverError::new(
                    DriverErrorCode::CommandFailed,
                    "the playback cannot be confirmed",
                )
            });
            let _ = write!(
                error.message,
                ", and what {} holds now cannot be read: {reason}",
                phone.device_name
            );
            error.hint = Some(clear.clone());
            error
        };
        // x86sim finds the phone by its path, where another one can appear at any time.
        let same_phone = || {
            confirm_phone(&self.devices_root(), &phone.device_dir, &phone.uuid)?;
            let now = open_phone_dir(&self.devices_root(), &phone.device_dir)?.metadata()?;
            let then = device.metadata()?;
            if (now.dev(), now.ino()) == (then.dev(), then.ino()) {
                return Ok(());
            }
            Err(DriverError::new(
                DriverErrorCode::IdentityMismatch,
                format!("another phone is now at '{folder}'"),
            ))
        };

        same_phone()?;
        let started = Instant::now();
        let handed_over = self.motion(
            &binary,
            &folder,
            vec!["play".into(), "/dev/stdin".into()],
            recording.csv(),
            Self::remaining(deadline)?,
        );
        // Also after an error or Ctrl-C: x86sim may have acted before it was stopped.
        let ours = match held_recording(&device) {
            Ok(Some(file)) if recording.is_whole_in(&device, &file).unwrap_or(false) => file,
            Ok(held) => {
                return Err(match handed_over {
                    Ok(()) => taken_over(),
                    Err(error) if held.is_none() => settled(error),
                    // It may be this one, cut short.
                    Err(error) => error,
                });
            }
            Err(reason) => return Err(unreadable(handed_over.err(), reason)),
        };
        let played = handed_over
            .and_then(|()| sleep_until(Instant::now() + req.motion.length() + HOLD * 2))
            .and_then(|()| {
                let running = self
                    .query_inventory(&binary, COMMAND_TIMEOUT)?
                    .iter()
                    .any(|row| {
                        row.uuid().is_ok_and(|uuid| *uuid == phone.uuid) && row.state == "running"
                    });
                if running && current_start(&device).is_ok_and(|now| now == start) {
                    return Ok(());
                }
                Err(failed(
                    format!(
                        "{} stopped, paused or restarted during playback",
                        phone.device_name
                    ),
                    "Start or resume it and try again.".into(),
                ))
            });
        let duration = started.elapsed();

        if let Err(error) = same_phone() {
            return Err(failed(
                format!(
                    "{} was moved or replaced during playback and may still hold the recording: {}",
                    phone.device_name, error.message
                ),
                "Move it back, then clear the recording with x86sim motion stop.".into(),
            ));
        }
        match held_recording(&device) {
            Ok(Some(file)) if file == ours => {}
            Ok(_) => return Err(taken_over()),
            Err(reason) => return Err(unreadable(played.err(), reason)),
        }
        let played = played.and_then(|()| {
            if recording.is_whole_in(&device, &ours).unwrap_or(false) {
                return Ok(());
            }
            Err(failed(
                format!("{} lost the recording during playback", phone.device_name),
                "Try again.".into(),
            ))
        });

        // Putting a position back would undo the owner's choice to turn the sensors off.
        let (target, unwanted) = if sensors_wanted(&device).unwrap_or(false) {
            (earlier, None)
        } else {
            (None, earlier)
        };
        let put_back = cancellation::scope(None, || {
            let arguments = target
                .as_ref()
                .map_or_else(|| vec!["stop".into()], Held::arguments);
            self.motion(&binary, &folder, arguments, String::new(), COMMAND_TIMEOUT)
        });
        let slow = turns(&req.motion).then_some(SLOW_GYROSCOPE);
        let cause = match (&played, slow) {
            (Err(error), _) => format!("{}, and ", error.message),
            // The app has seen the recording, so its reader needs the warning too.
            (Ok(()), Some(slow)) => format!("The recording was played. {slow}. Afterwards, "),
            (Ok(()), None) => String::new(),
        };
        if let Err(mut error) = put_back {
            error.message = format!(
                "{cause}the earlier sensor values could not be put back: {}",
                error.message
            );
            // It may have worked before it failed or was stopped.
            match (state(&device), &target) {
                (Ok(None), None) => {}
                (
                    Ok(Some(State {
                        sample: Some(now), ..
                    })),
                    Some(target),
                ) if now.is_same(target) => {}
                (Ok(Some(State { file, .. })), _) if file.as_ref() == Some(&ours) => {
                    let mut error = settled(error);
                    error.hint = Some(clear);
                    return Err(error);
                }
                (Ok(_), _) => {
                    let mut error = taken_over();
                    error.message.insert_str(0, &cause);
                    return Err(error);
                }
                (Err(reason), _) => return Err(unreadable(Some(error), reason)),
            }
        }
        if let Some(position) = unwanted {
            return Err(failed(
                format!(
                    "{cause}the position set earlier was not put back, because the motion sensors of {} are no longer on for its next start",
                    phone.device_name
                ),
                format!(
                    "The phone now lies face up. This puts the position back and turns the sensors on again: {command} motion {}",
                    position.arguments().join(" ")
                ),
            ));
        }
        match played {
            Ok(()) => Ok(PlayOutcome {
                identity: phone.identity,
                readings: req.motion.readings().len(),
                duration_ms: duration.as_millis() as u64,
                worst_delay_ms: None,
                warning: slow.map(Into::into),
            }),
            Err(error) => {
                let mut error = settled(error);
                error.message += ", the sensors have their earlier values";
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(ms: u64, sensor: Sensor, x: f64) -> Reading {
        Reading {
            at: Duration::from_millis(ms),
            sensor,
            value: [x, 0.0, -1.0],
        }
    }

    #[test]
    fn only_a_recording_that_turns_gets_the_gyroscope_warning() {
        let turning = |gyroscope| {
            let still = Reading {
                value: gyroscope,
                ..reading(0, Sensor::Gyroscope, 0.0)
            };
            let readings = vec![reading(0, Sensor::Accelerometer, 1.0), still];
            turns(&Motion::new(Platform::Ios, readings).unwrap())
        };
        assert!(!turning([0.0, -0.0, 0.0]));
        assert!(turning([0.0, 0.0, -0.01]));
    }

    #[test]
    fn both_sensors_keep_their_own_line_in_one_table() {
        use Sensor::{Accelerometer as A, Gyroscope as G};
        let motion = Motion::new(
            Platform::Ios,
            vec![
                reading(0, A, 1.0),
                reading(100, A, 3.0),
                reading(25, G, 8.0),
                reading(75, G, 4.0),
                reading(100, G, 4.5),
            ],
        )
        .unwrap();
        let table = Table::new(&motion, Duration::from_millis(7)).unwrap();
        let shown: Vec<_> = table.0.iter().map(|row| (row[0], row[1], row[4])).collect();
        assert_eq!(
            shown,
            [
                (0.0, 1.0, 8.0),
                (0.007, 1.0, 8.0),
                (0.2, 1.0, 8.0),
                (0.225, 1.5, 8.0),
                (0.275, 2.5, 4.0),
                (0.3, 3.0, 4.5),
                (0.5, 3.0, 4.5),
            ]
        );
    }

    #[test]
    fn a_reading_that_cannot_be_kept_is_refused() {
        use Sensor::{Accelerometer as A, Gyroscope as G};
        let missing = vec![reading(0, G, 1.0)];
        let twice = vec![reading(0, A, 1.0), reading(0, G, 1.0), reading(0, A, 2.0)];
        for (readings, expected) in [
            (missing, "needs both"),
            (twice, "two accelerometer readings at the same time"),
        ] {
            let motion = Motion::new(Platform::Ios, readings).unwrap();
            let error = Table::new(&motion, HOLD / 2).err().unwrap();
            assert_eq!(error.code, DriverErrorCode::InvalidInput);
            assert!(error.message.contains(expected), "{error}");
        }
    }

    #[test]
    fn an_endless_or_android_playback_is_refused() {
        use DriverErrorCode::{CapabilityUnsupported, InvalidInput};
        let driver = X86SimDriver::with_config(X86SimConfig::default_host());
        for (platform, timeout, code, expected) in [
            (Platform::Ios, Duration::MAX, InvalidInput, "time limit"),
            (
                Platform::Android,
                Duration::ZERO,
                CapabilityUnsupported,
                "other kind",
            ),
        ] {
            let request = PlayRequest {
                selector: DeviceSelector {
                    name: "phone".parse().unwrap(),
                    expected_identity: None,
                },
                motion: Motion::new(platform, vec![reading(0, Sensor::Gyroscope, 1.0)]).unwrap(),
                timeout,
            };
            let error = driver.play_motion(&request).unwrap_err();
            assert_eq!(error.code, code);
            assert!(error.message.contains(expected), "{error}");
        }
    }
}
