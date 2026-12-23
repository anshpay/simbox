#![cfg(test)]

//! Plays a recording through the real x86Sim driver into a stand-in `x86sim`.
use serde_json::{Value, json};
use simbox_verify::{
    session::drivers::{Drivers, Outcome},
    with_cancellation,
};
use simbox_world::{
    CopyMode,
    drivers::{x86sim::*, *},
};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

const APPIMAGE: &str = "x86sim.AppImage";
const BOOTED_WITHOUT_MOTION: &str =
    "HOME=/phone\nSIMULATOR_UDID=11111111-0000-4000-8000-000000000000\n";
const MOTION: &str = "X86SIM_MOTION_DYLIB=/motion.dylib\n";
const STATE: &str = "data/x86sim-motion/state";
const RECORDING: &str = "data/x86sim-motion/play-7-1.bin";
const FEATURES: &str = "features.json";
const MOTION_ON: &str = r#"{"features":{"motion":true}}"#;
const MOTION_OFF: &str = r#"{"features":{"motion":false}}"#;

type Interruption = Box<dyn Fn(&X86Sim) + Send + Sync>;

struct X86Sim {
    /// The host cannot open an AppImage without unpacking it.
    program: &'static str,
    phones: Mutex<Value>,
    phone: PathBuf,
    /// The motion commands received, and what the last recording contained.
    motion: Mutex<(Vec<String>, String)>,
    /// What happens once a recording has been handed over.
    during: Interruption,
    /// What happens just before the driver checks the phone at the end.
    at_end: Interruption,
    /// The motion command that fails.
    broken: &'static str,
    /// The motion command that does its work but is then stopped for taking too long.
    slow: &'static str,
}

impl ToolRunner for X86Sim {
    fn which(&self, _: &str) -> Option<PathBuf> {
        None
    }

    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        let mut args: Vec<_> = spec.args.iter().map(String::as_str).collect();
        if self.program == APPIMAGE {
            assert_eq!(args.remove(0), "x86sim");
            if !spec.env_overrides.contains_key("APPIMAGE_EXTRACT_AND_RUN") {
                return Ok(CommandOutput {
                    status_code: Some(127),
                    stdout: b"Cannot mount AppImage, please check your FUSE setup.\n".into(),
                    stderr: vec![],
                    stdout_truncated: false,
                    stderr_truncated: false,
                });
            }
        }
        let stdout = match args.as_slice() {
            ["check", "--no-aot", "--json"] => json!({"schema":1,"ready":true,"checks":[]}),
            ["runtime", "list", "--json"] => json!({"schema":1,"runtimes":[
                {"name":"iOS 27.2","build":"24A","platform":"ios","downloaded":true}
            ]}),
            ["gpu", ..] => json!({}),
            ["device", "list", "--json"] => {
                if !self.motion.lock().unwrap().0.is_empty() {
                    (self.at_end)(self);
                }
                json!({"schema":1,"phones":*self.phones.lock().unwrap()})
            }
            ["--phone", phone, "motion", rest @ ..] => {
                assert_eq!(Path::new(phone), self.phone);
                // A real process, so standard input and Ctrl-C behave as they will with x86sim.
                let (program, args) = match rest {
                    ["play", file] => ("cat", vec![(*file).into()]),
                    _ => ("true", vec![]),
                };
                let mut out = DefaultToolRunner.run(&CommandSpec {
                    program: program.into(),
                    args,
                    ..spec.clone()
                })?;
                self.motion.lock().unwrap().0.push(rest.join(" "));
                if rest[0] == self.broken {
                    out.status_code = Some(1);
                    out.stderr = b"it broke".to_vec();
                    return Ok(out);
                }
                match rest[0] {
                    "play" => {
                        let recording = String::from_utf8(out.stdout.clone()).unwrap();
                        let rows = as_x86sim_keeps(&recording);
                        fs::write(self.phone.join(RECORDING), &rows).unwrap();
                        self.motion.lock().unwrap().1 = recording;
                        self.holds(&json!({"mode":"play","file":"play-7-1.bin","start":1.0,
                            "rate":1.0,"loop":false,"samples":rows.len() / 136,"duration":0.5}));
                        (self.during)(self);
                    }
                    "stop" => fs::remove_file(self.phone.join(STATE))
                        .or_else(|error| {
                            // As x86sim: nothing to clear is fine.
                            (error.kind() == io::ErrorKind::NotFound)
                                .then_some(())
                                .ok_or(error)
                        })
                        .unwrap(),
                    _ => {
                        self.holds(&set_by_hand());
                        fs::write(self.phone.join(FEATURES), MOTION_ON).unwrap();
                    }
                }
                if rest[0] == self.slow {
                    let mut error = DriverError::new(DriverErrorCode::Timeout, "too slow");
                    error.ownership_unconfirmed = true;
                    return Err(error);
                }
                return Ok(out);
            }
            _ => panic!("unexpected x86sim command {args:?}"),
        };
        Ok(CommandOutput {
            status_code: Some(0),
            stdout: stdout.to_string().into(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
}

impl X86Sim {
    fn holds(&self, state: &Value) {
        fs::write(self.phone.join(STATE), state.to_string()).unwrap();
    }

    fn held(&self) -> Option<Value> {
        let state = fs::read(self.phone.join(STATE)).ok()?;
        Some(serde_json::from_slice(&state).unwrap_or(Value::Null))
    }
}

/// The file x86sim makes of a recording. It works out the attitude, user
/// acceleration and magnetic field, which are left at 0 here.
fn as_x86sim_keeps(recording: &str) -> Vec<u8> {
    let row = |line: &str| {
        let cells: Vec<f64> = line.split(',').map(|cell| cell.parse().unwrap()).collect();
        let mut row = [0.0; 17];
        row[0] = cells[0];
        row[8..11].copy_from_slice(&cells[4..]);
        row[14..].copy_from_slice(&cells[1..4]);
        row
    };
    recording
        .lines()
        .skip(1)
        .flat_map(row)
        .flat_map(f64::to_le_bytes)
        .collect()
}

/// As x86sim writes it: the attitude is w, x, y, z here but x, y, z, w on the command line.
fn set_by_hand() -> Value {
    json!({"mode":"set","since":1.0,"sample":{
        "q":[0.5,0.5,-0.5,0.5],"ua":[0.0,0.25,0.0],"rr":[1.0,0.0,0.0],
        "mf":[20.0,0.0,-40.0],"acc":[0.0,0.0,-1.0]
    }})
}

const SET_BY_HAND: &str = "set --quaternion=0.5,-0.5,0.5,0.5 --user-acceleration=0,0.25,0 \
     --rotation-rate=1,0,0 --magnetic-field=20,0,-40";

struct Played {
    result: DriverResult<Outcome>,
    /// The motion commands x86sim received.
    commands: Vec<String>,
    /// The recording it read.
    recording: String,
    /// What the phone holds afterwards.
    held: Option<Value>,
}

struct Phone {
    tmp: tempfile::TempDir,
    root: PathBuf,
    x86sim: X86Sim,
}

impl Phone {
    fn new(os: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        fs::create_dir(root.join("proc")).unwrap();
        let folder = |name: &str| root.join(format!("var/device-a64-{name}"));
        let phone = folder("phone");
        fs::create_dir_all(phone.join("data/x86sim-motion")).unwrap();
        fs::write(phone.join(FEATURES), MOTION_ON).unwrap();
        let device = |name: &str, digit: &str, state: &str, os: &str| {
            let folder = folder(name);
            let env = BOOTED_WITHOUT_MOTION.replace("11111111", &digit.repeat(8));
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join("sim.env"), env + MOTION).unwrap();
            json!({
                "id": folder.file_name().unwrap().to_str(),
                "name": name,
                "path": folder,
                "state": state,
                "os": os,
            })
        };
        let phones = json!([
            device("phone", "1", "running", os),
            device("spare", "2", "off", os),
            device("watch", "3", "running", "watchOS 27.2")
        ]);
        Self {
            tmp,
            root,
            x86sim: X86Sim {
                program: "x86sim-bin",
                phones: Mutex::new(phones),
                phone,
                motion: Mutex::default(),
                during: Box::new(|_| {}),
                at_end: Box::new(|_| {}),
                broken: "",
                slow: "",
            },
        }
    }

    fn play(self) -> Played {
        self.play_on(None)
    }

    fn play_on(self, wanted: Option<&str>) -> Played {
        self.play_and_keep(wanted).0
    }

    /// Keeps the files too, to look at them afterwards.
    fn play_and_keep(self, wanted: Option<&str>) -> (Played, tempfile::TempDir) {
        let x86sim = Arc::new(self.x86sim);
        let root: &Path = &self.root;
        let driver = X86SimDriver::with_config(X86SimConfig {
            runner: x86sim.clone(),
            simbox_home: root.into(),
            x86sim_data_dir: root.into(),
            proc_root: root.join("proc"),
            x86sim_binary: Some(root.join(x86sim.program)),
            host_os: "linux".into(),
            host_arch: "x86_64".into(),
            ..X86SimConfig::default_host()
        });
        let result = Drivers::new(
            DriverRegistry::from_drivers(vec![Box::new(driver)]).unwrap(),
            Some(root.into()),
            CopyMode::ForceCopy,
        )
        .play(movement(), wanted)
        .map(|result| result.outcome);
        let (commands, recording) = x86sim.motion.lock().unwrap().clone();
        let played = Played {
            result,
            commands,
            recording,
            held: x86sim.held(),
        };
        (played, self.tmp)
    }
}

fn movement() -> Motion {
    let reading = |ms, sensor, value| Reading {
        at: Duration::from_millis(ms),
        sensor,
        value,
    };
    Motion::new(
        Platform::Ios,
        vec![
            reading(0, Sensor::Accelerometer, [0.0, 0.0, -1.0]),
            reading(100, Sensor::Accelerometer, [0.5, 0.0, -0.5]),
            reading(50, Sensor::Gyroscope, [0.0, 2.0, 0.0]),
        ],
    )
    .unwrap()
}

#[test]
fn an_iphone_gets_the_whole_recording_and_then_its_earlier_state() {
    let played = Phone::new("iOS 27.2").play();
    let Outcome::Play(outcome) = played.result.unwrap() else {
        panic!("not a playback")
    };
    assert_eq!(played.commands, ["play /dev/stdin", "stop"]);
    let mut recording: Vec<_> = played.recording.lines().collect();
    // At a time of its own, to tell this playback from others.
    let mark = recording.remove(2);
    let (at, values) = mark.split_once(',').unwrap();
    assert!((0.0..0.2).contains(&at.parse::<f64>().unwrap()), "{at}");
    assert_eq!(values, "0,0,-1,0,2,0");
    assert_eq!(
        recording,
        [
            "t,acceleration_x,acceleration_y,acceleration_z,rotation_rate_x,rotation_rate_y,rotation_rate_z",
            "0,0,0,-1,0,2,0",
            "0.2,0,0,-1,0,2,0",
            "0.25,0.25,0,-0.75,0,2,0",
            "0.3,0.5,0,-0.5,0,2,0",
            "0.5,0.5,0,-0.5,0,2,0",
        ]
    );
    assert_eq!(played.held, None);
    assert_eq!(outcome.readings, 3);
    assert!(outcome.duration_ms >= 500);
    assert_eq!(outcome.worst_delay_ms, None);
    // An app reads the turn too small, so "played" alone would mislead.
    let shown = serde_json::to_value(&outcome).unwrap();
    let warning = shown["warning"].as_str().unwrap();
    assert!(warning.contains("57 times too low"), "{warning}");
    let again = Phone::new("iOS 27.2").play();
    assert_ne!(again.recording, played.recording);
}

#[test]
fn a_host_without_fuse_still_hands_over_the_whole_recording() {
    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.program = APPIMAGE;
    let played = phone.play();
    played.result.unwrap();
    assert_eq!(played.commands, ["play /dev/stdin", "stop"]);
    assert_eq!(played.held, None);
}

#[test]
fn the_suggested_command_starts_x86sim_as_the_driver_did() {
    let plain = Phone::new("iOS 27.2");
    let mut without_fuse = Phone::new("iOS 27.2");
    without_fuse.x86sim.program = APPIMAGE;
    for (phone, before, after) in [
        (plain, "", ""),
        (without_fuse, "APPIMAGE_EXTRACT_AND_RUN=1 ", " x86sim"),
    ] {
        let program = phone.root.join(phone.x86sim.program);
        let folder = phone.x86sim.phone.clone();
        phone
            .x86sim
            .holds(&json!({"mode":"play","file":"play-8-2.bin"}));
        let error = phone.play().result.unwrap_err();
        assert_eq!(
            error.hint.unwrap(),
            format!(
                "Clear it and try again: {before}{}{after} --phone '{}' motion stop",
                program.display(),
                folder.display()
            )
        );
    }
}

#[test]
fn a_paused_iphone_does_not_compete_with_the_running_one() {
    let phone = Phone::new("iOS 27.2");
    {
        let mut phones = phone.x86sim.phones.lock().unwrap();
        phones[1]["state"] = "running".into();
        phones[1]["paused"] = true.into();
    }
    let played = phone.play();
    played.result.unwrap();
    assert_eq!(played.commands, ["play /dev/stdin", "stop"]);
}

#[test]
fn a_position_set_by_hand_is_put_back() {
    let phone = Phone::new("iOS 27.2");
    phone.x86sim.holds(&set_by_hand());
    let played = phone.play();
    played.result.unwrap();
    assert_eq!(played.commands, ["play /dev/stdin", SET_BY_HAND]);
}

#[test]
fn putting_a_position_back_does_not_undo_the_owners_choice() {
    let switch_off = || -> Interruption {
        Box::new(|x86sim| fs::write(x86sim.phone.join(FEATURES), MOTION_OFF).unwrap())
    };
    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.holds(&set_by_hand());
    phone.x86sim.during = switch_off();
    let features = phone.x86sim.phone.join(FEATURES);
    let (played, _tmp) = phone.play_and_keep(None);
    let error = played.result.unwrap_err();
    assert!(error.message.contains("was not put back"), "{error}");
    assert!(error.hint.unwrap().ends_with(SET_BY_HAND));
    assert_eq!(played.commands, ["play /dev/stdin", "stop"]);
    assert_eq!(played.held, None);
    assert_eq!(fs::read_to_string(features).unwrap(), MOTION_OFF);

    // Without an earlier position there is nothing to lose.
    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.during = switch_off();
    phone.play().result.unwrap();
}

#[test]
fn ctrl_c_still_puts_the_earlier_state_back() {
    let stop = Arc::new(AtomicBool::new(false));
    let mut phone = Phone::new("iOS 27.2");
    let pressed = stop.clone();
    phone.x86sim.during = Box::new(move |_| pressed.store(true, Ordering::SeqCst));
    let played = with_cancellation(stop, || phone.play());
    let error = played.result.unwrap_err();
    assert_eq!(played.commands, ["play /dev/stdin", "stop"]);
    assert_eq!(played.held, None);
    assert!(error.message.contains("stopped early"), "{error}");
    assert!(!error.requires_reconciliation(), "{error}");
}

#[test]
fn movement_from_someone_else_is_not_undone_or_called_a_playback() {
    let recording = |samples| json!({"mode":"play","file":"play-8-2.bin","samples":samples});
    let theirs = [
        // As long as this one.
        Some(recording(6)),
        Some(recording(900)),
        Some(set_by_hand()),
        None,
    ];
    for theirs in theirs {
        for later in [false, true] {
            let mut phone = Phone::new("iOS 27.2");
            let state = theirs.clone();
            phone.x86sim.during = Box::new(move |x86sim| {
                // The same movement, played a moment apart.
                let mut rows = fs::read(x86sim.phone.join(RECORDING)).unwrap();
                rows[136..144].copy_from_slice(&0.3_f64.to_le_bytes());
                fs::write(x86sim.phone.join("data/x86sim-motion/play-8-2.bin"), rows).unwrap();
                match &state {
                    Some(state) => x86sim.holds(state),
                    None => fs::remove_file(x86sim.phone.join(STATE)).unwrap(),
                }
            });
            if later {
                std::mem::swap(&mut phone.x86sim.during, &mut phone.x86sim.at_end);
            }
            let played = phone.play();
            let error = played.result.unwrap_err();
            assert!(
                error
                    .message
                    .contains("something else changed what phone holds"),
                "{error}"
            );
            assert_eq!(played.commands, ["play /dev/stdin"]);
            assert_eq!(played.held, theirs);
        }
    }
}

#[test]
fn a_phone_put_in_its_place_is_left_alone() {
    let stop = Arc::new(AtomicBool::new(false));
    for ctrl_c in [false, true] {
        for same_uuid in [false, true] {
            let mut phone = Phone::new("iOS 27.2");
            let pressed = stop.clone();
            phone.x86sim.during = Box::new(move |x86sim| {
                let env = fs::read_to_string(x86sim.phone.join("sim.env")).unwrap();
                fs::rename(&x86sim.phone, x86sim.phone.with_extension("aside")).unwrap();
                fs::create_dir_all(x86sim.phone.join("data/x86sim-motion")).unwrap();
                let env = if same_uuid {
                    env
                } else {
                    env.replace("11111111", "44444444")
                };
                fs::write(x86sim.phone.join("sim.env"), env).unwrap();
                x86sim.holds(&set_by_hand());
                pressed.store(ctrl_c, Ordering::SeqCst);
            });
            let played = with_cancellation(stop.clone(), || phone.play());
            stop.store(false, Ordering::SeqCst);
            let error = played.result.unwrap_err();
            assert!(error.message.contains("moved or replaced"), "{error}");
            assert_eq!(played.commands, ["play /dev/stdin"]);
            assert_eq!(played.held, Some(set_by_hand()));
        }
    }
}

#[test]
fn a_recording_that_did_not_stay_whole_was_not_played() {
    let lose: fn(&X86Sim) = |x86sim| fs::remove_file(x86sim.phone.join(RECORDING)).unwrap();
    let cut_short: fn(&X86Sim) = |x86sim| {
        let rows = fs::read(x86sim.phone.join(RECORDING)).unwrap();
        fs::write(x86sim.phone.join(RECORDING), &rows[..rows.len() - 136]).unwrap();
    };
    for damage in [lose, cut_short] {
        // Without the file nothing shows whose recording it is.
        let mut phone = Phone::new("iOS 27.2");
        phone.x86sim.during = Box::new(damage);
        let played = phone.play();
        let error = played.result.unwrap_err();
        assert!(error.message.contains("something else changed"), "{error}");
        assert_eq!(played.commands, ["play /dev/stdin"]);

        let mut phone = Phone::new("iOS 27.2");
        phone.x86sim.at_end = Box::new(damage);
        let played = phone.play();
        let error = played.result.unwrap_err();
        assert!(error.message.contains("lost the recording"), "{error}");
        assert_eq!(played.held, None);
    }
}

#[test]
fn a_command_stopped_for_taking_too_long_may_still_have_worked() {
    // Whether the recording arrived stays unknown.
    for (file, expected) in [(STATE, "cannot be read"), (RECORDING, "too slow")] {
        let mut phone = Phone::new("iOS 27.2");
        phone.x86sim.slow = "play";
        phone.x86sim.during =
            Box::new(move |x86sim| fs::write(x86sim.phone.join(file), "{").unwrap());
        let played = phone.play();
        let error = played.result.unwrap_err();
        assert!(error.message.contains(expected), "{error}");
        assert!(error.requires_reconciliation(), "{error:?}");
        assert_eq!(played.commands, ["play /dev/stdin"]);
    }

    // It did arrive, so it is cleared again.
    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.slow = "play";
    let played = phone.play();
    let error = played.result.unwrap_err();
    assert!(error.message.contains("their earlier values"), "{error}");
    assert!(!error.requires_reconciliation(), "{error:?}");
    assert_eq!(played.held, None);

    for (slow, earlier) in [("stop", None), ("set", Some(set_by_hand()))] {
        let mut phone = Phone::new("iOS 27.2");
        phone.x86sim.slow = slow;
        if let Some(earlier) = &earlier {
            phone.x86sim.holds(earlier);
        }
        let played = phone.play();
        played.result.unwrap();
        assert_eq!(played.held, earlier);
    }

    // The phone holds a position, but not the one that was to be put back.
    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.slow = "set";
    let mut earlier = set_by_hand();
    earlier["sample"]["rr"][0] = 2.0.into();
    phone.x86sim.holds(&earlier);
    let error = phone.play().result.unwrap_err();
    assert!(error.message.contains("something else changed"), "{error}");
    assert!(error.message.contains("57 times too low"), "{error}");
}

#[test]
fn a_phone_that_stops_pauses_or_restarts_midway_did_not_play_it() {
    let restart: Interruption = Box::new(|x86sim| {
        let env = x86sim.phone.join("sim.env");
        fs::remove_file(&env).unwrap();
        fs::write(env, BOOTED_WITHOUT_MOTION.to_owned() + MOTION).unwrap();
    });
    let stop: Interruption =
        Box::new(|x86sim| x86sim.phones.lock().unwrap()[0]["state"] = "off".into());
    let pause: Interruption =
        Box::new(|x86sim| x86sim.phones.lock().unwrap()[0]["paused"] = true.into());
    for during in [restart, stop, pause] {
        let mut phone = Phone::new("iOS 27.2");
        phone.x86sim.during = during;
        let played = phone.play();
        let error = played.result.unwrap_err();
        assert!(
            error.message.contains("stopped, paused or restarted"),
            "{error}"
        );
        assert_eq!(played.held, None);
    }
}

#[test]
fn a_failure_says_whether_the_phone_still_holds_the_recording() {
    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.broken = "stop";
    let folder = phone.x86sim.phone.clone();
    let played = phone.play();
    let error = played.result.unwrap_err();
    assert!(error.message.contains("could not be put back"), "{error:?}");
    // It was played, so an app has read the turn too small.
    assert!(error.message.contains("57 times too low"), "{error}");
    let clear = format!("--phone '{}' motion stop", folder.display());
    assert!(error.hint.unwrap().ends_with(&clear));
    assert_eq!(played.held.unwrap()["mode"], "play");

    let mut phone = Phone::new("iOS 27.2");
    phone.x86sim.broken = "play";
    let played = phone.play();
    let error = played.result.unwrap_err();
    assert_eq!(error.message, "x86sim motion failed: it broke");
    assert_eq!(played.commands, ["play /dev/stdin"]);
}

#[test]
fn a_phone_that_cannot_feel_the_movement_is_left_alone() {
    let started_without = Phone::new("iOS 27.2");
    fs::write(
        started_without.x86sim.phone.join("sim.env"),
        BOOTED_WITHOUT_MOTION,
    )
    .unwrap();
    let off_next_time = Phone::new("iOS 27.2");
    fs::write(off_next_time.x86sim.phone.join(FEATURES), MOTION_OFF).unwrap();
    let playing = Phone::new("iOS 27.2");
    playing
        .x86sim
        .holds(&json!({"mode":"play","file":"recording.bin"}));
    let paused = Phone::new("iOS 27.2");
    paused.x86sim.phones.lock().unwrap()[0]["paused"] = true.into();
    let only_a_watch_runs = Phone::new("iOS 27.2");
    only_a_watch_runs.x86sim.phones.lock().unwrap()[0]["state"] = "off".into();
    for (phone, wanted, expected) in [
        (only_a_watch_runs, None, "only iPhone and iPad"),
        (paused, None, "phone is paused"),
        (started_without, None, "motion sensors of phone are off"),
        (off_next_time, None, "motion sensors of phone are off"),
        (playing, None, "another recording"),
        (
            Phone::new("iOS 27.2"),
            Some("watch"),
            "only iPhone and iPad",
        ),
    ] {
        let played = phone.play_on(wanted);
        let error = played.result.unwrap_err();
        assert!(error.message.contains(expected), "{error}");
        assert!(played.commands.is_empty(), "{:?}", played.commands);
    }
}
