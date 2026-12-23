#![cfg(test)]

//! Plays the example recording through the real Android driver into a stand-in emulator console.
use nix::sys::{
    pthread::{pthread_kill, pthread_self},
    signal::Signal,
};
use serde_json::Value;
use simbox_verify::{
    recording::{Recording, Step},
    session::drivers::{Drivers, Operation, Outcome},
    with_cancellation,
};
use simbox_world::{
    CopyMode,
    drivers::{android::*, *},
};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    mem,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const EARLIER: [(&str, &str); 2] = [
    ("acceleration", "2.23517e-07:9.77631:0.812348"),
    ("gyroscope", "0:0:0"),
];

/// Lists one running emulator for each name. An empty name is one still starting.
struct Adb {
    port: u16,
    has_emulator: bool,
    running: Vec<&'static str>,
}

impl Adb {
    fn serials(&self) -> impl Iterator<Item = (String, &str)> {
        (self.port..)
            .map(|port| format!("emulator-{port}"))
            .zip(self.running.iter().copied())
    }
}

impl ToolRunner for Adb {
    fn which(&self, name: &str) -> Option<PathBuf> {
        (name == "adb" || self.has_emulator).then(|| name.into())
    }

    fn run(&self, spec: &CommandSpec) -> DriverResult<CommandOutput> {
        let args: Vec<_> = spec.args.iter().map(String::as_str).collect();
        let stdout = match args.as_slice() {
            ["-accel-check"] => "accel:\n0\nKVM is installed and usable.\naccel\n".into(),
            ["-list-avds"] => "Pixel\n".into(),
            ["devices", "-l"] => self
                .serials()
                .zip(1..)
                .map(|((serial, _), id)| format!("{serial} device transport_id:{id}\n"))
                .collect(),
            ["-s", serial, "emu", "avd", "name"] => self
                .serials()
                .find(|(running, _)| running == serial)
                .map(|(_, name)| format!("{name}\nOK\n"))
                .unwrap(),
            _ => "1\n".into(),
        };
        Ok(CommandOutput {
            status_code: Some(0),
            stdout: stdout.into(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
        })
    }
}

struct Phone {
    root: tempfile::TempDir,
    has_emulator: bool,
    /// Whether `ANDROID_HOME` is set.
    has_sdk: bool,
    /// Whether `adb` is set to use another computer.
    has_remote_adb: bool,
    console: TcpListener,
}

impl Phone {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let image = "system-images/android-35/google_apis/x86_64";
        let files = root.path().join(image);
        fs::create_dir_all(&files).unwrap();
        for file in ["kernel-ranchu", "ramdisk.img", "system.img"] {
            fs::write(files.join(file), "image").unwrap();
        }
        let avd = root.path().join("Pixel.avd");
        fs::create_dir(&avd).unwrap();
        let config = format!("abi.type=x86_64\nimage.sysdir.1={image}/\n");
        fs::write(avd.join("config.ini"), config).unwrap();
        let console = TcpListener::bind("127.0.0.1:0").unwrap();
        Self {
            root,
            has_emulator: true,
            has_sdk: true,
            has_remote_adb: false,
            console,
        }
    }

    fn driver(&self, running: &[&'static str]) -> AndroidDriver {
        let root = self.root.path();
        let adb = Adb {
            port: self.console.local_addr().unwrap().port(),
            has_emulator: self.has_emulator,
            running: running.to_vec(),
        };
        AndroidDriver::with_config(
            "android".parse().unwrap(),
            Arc::new(adb),
            AndroidDriverConfig {
                host_os: "linux".into(),
                host_arch: "x86_64".into(),
                sdk_roots: Some(self.has_sdk.then(|| root.into()).into_iter().collect()),
                avd_home_dirs: Some(vec![root.into()]),
                simbox_home: Some(root.into()),
                console_auth_token_paths: Some(vec![]),
                kvm_override: Some(true),
                gpu_override: Some(None),
                assume_remote_adb: self.has_remote_adb,
                ..Default::default()
            },
        )
    }

    fn drivers(&self, running: &[&'static str]) -> Drivers {
        let driver = Box::new(self.driver(running));
        Drivers::new(
            DriverRegistry::from_drivers(vec![driver]).unwrap(),
            Some(self.root.path().into()),
            CopyMode::ForceCopy,
        )
    }

    fn run(&self, running: &[&'static str], wanted: Option<&str>) -> DriverResult<Outcome> {
        self.drivers(running)
            .play(tilt(), wanted)
            .map(|result| result.outcome)
    }

    fn operate(
        &self,
        running: &[&'static str],
        identity: &DeviceIdentity,
        operation: Operation,
    ) -> DriverResult<Outcome> {
        self.drivers(running)
            .run(identity.clone(), &PolicyConfig::default(), operation)
            .map(|result| result.outcome)
    }

    /// Plays the example and returns the sensor commands the console received.
    /// `answer` can replace the reply to a command, or hang up by returning `None`.
    fn play(
        &self,
        running: &[&'static str],
        wanted: Option<&str>,
        answer: impl FnMut(&str) -> Option<String> + Send,
    ) -> (DriverResult<Outcome>, Vec<String>) {
        thread::scope(|scope| {
            let console = scope.spawn(|| serve(&self.console, answer));
            let last_call = LastCall(self.console.local_addr().unwrap());
            let result = self.run(running, wanted);
            drop(last_call);
            (result, console.join().unwrap())
        })
    }
}

/// Ends `serve` even when playing panics, so a failing test cannot hang.
struct LastCall(SocketAddr);

impl Drop for LastCall {
    fn drop(&mut self) {
        let _ = TcpStream::connect(self.0);
    }
}

/// Serves one connection after another until one closes without asking anything.
fn serve(console: &TcpListener, mut answer: impl FnMut(&str) -> Option<String>) -> Vec<String> {
    let mut sent = Vec::new();
    loop {
        let (mut stream, _) = console.accept().unwrap();
        let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
        let mut reply = Some("OK\n".to_owned());
        let mut silent = true;
        loop {
            // The silent caller may already be gone.
            let _ = match &reply {
                Some(text) => stream.write_all(text.as_bytes()),
                // Keep listening, so a command sent after the hang-up is seen.
                None => stream.shutdown(Shutdown::Write),
            };
            let Some(Ok(line)) = lines.next() else { break };
            silent = false;
            reply = if line == "avd name" {
                Some("Pixel\nOK\n".into())
            } else {
                sent.push(line.clone());
                answer(&line)
            };
        }
        if silent {
            return sent;
        }
    }
}

fn healthy(line: &str) -> Option<String> {
    let earlier = EARLIER
        .iter()
        .find(|(name, _)| line.strip_prefix("sensor get ") == Some(name));
    Some(earlier.map_or("OK\n".into(), |(name, value)| {
        format!("{name} = {value}\nOK\n")
    }))
}

fn put_back() -> [String; 2] {
    EARLIER.map(|(name, value)| format!("sensor set {name} {value}"))
}

fn tilt() -> Motion {
    let recording = Recording::load(&example()).unwrap();
    recording.into_motion(Step::Tilt).unwrap()
}

fn example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/motion/made-up-tilt.jsonl")
}

#[test]
fn every_recorded_reading_reaches_the_phone_and_the_earlier_values_return() {
    let phone = Phone::new();
    let started = Instant::now();
    let mut arrived = Vec::new();
    let (result, sent) = phone.play(&["Pixel"], None, |line| {
        arrived.push(started.elapsed());
        healthy(line)
    });
    let Outcome::Play(played) = result.unwrap() else {
        panic!("not a playback")
    };
    let shown = serde_json::to_value(&played).unwrap();
    assert!(shown.get("warning").is_none(), "{shown}");

    let recorded: Vec<Value> = fs::read_to_string(example())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .filter(|row: &Value| row["type"] == "sample")
        .collect();
    assert_eq!(
        sent[..2],
        ["sensor get acceleration", "sensor get gyroscope"]
    );
    assert_eq!(sent.len(), recorded.len() + 4);
    for ((line, arrived), row) in sent.iter().zip(arrived).skip(2).zip(&recorded) {
        let due = Duration::from_nanos(row["t"].as_u64().unwrap());
        assert!(arrived >= due, "{line} came after {arrived:?}, not {due:?}");
        let name = match row["sensor"].as_str().unwrap() {
            "accelerometer" => "acceleration",
            other => other,
        };
        let axes = line.strip_prefix(&format!("sensor set {name} ")).unwrap();
        let axes: Vec<f32> = axes.split(':').map(|axis| axis.parse().unwrap()).collect();
        let wanted: Vec<f32> = serde_json::from_value(row["v"].clone()).unwrap();
        assert_eq!(axes, wanted, "{line}");
    }
    assert_eq!(sent[sent.len() - 2..], put_back());
    assert_eq!(played.readings, recorded.len());
    assert!(played.duration_ms >= 3000);
}

#[test]
fn a_running_phone_needs_only_adb() {
    for has_emulator in [true, false] {
        let phone = Phone {
            has_emulator,
            has_sdk: false,
            ..Phone::new()
        };
        phone.play(&["Pixel"], None, healthy).0.unwrap();
    }
}

#[test]
fn with_no_running_phone_the_error_says_why() {
    let phone = Phone {
        has_sdk: false,
        ..Phone::new()
    };
    let error = phone.run(&[], None).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::MissingCapability);
    for reason in ["Set ANDROID_HOME", "No Android emulator is running."] {
        assert!(error.message.contains(reason), "{error}");
    }

    let phone = Phone {
        has_emulator: false,
        ..phone
    };
    let error = phone.run(&[], None).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::MissingTool);
    assert!(error.message.contains("'emulator'"), "{error}");
}

#[test]
fn ctrl_c_puts_back_only_what_moved_and_frees_the_phone() {
    let phone = Phone::new();
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, stop.clone()).unwrap();
    let player = pthread_self();
    let mut interrupted = false;
    let (result, sent) = with_cancellation(stop.clone(), || {
        phone.play(&["Pixel"], None, |line| {
            // Interrupt while Simbox is waiting for this very reply.
            if line.starts_with("sensor set") && !interrupted {
                interrupted = true;
                pthread_kill(player, Signal::SIGINT).unwrap();
                while !stop.load(Ordering::SeqCst) {
                    thread::yield_now();
                }
            }
            healthy(line)
        })
    });
    let error = result.unwrap_err();
    assert!(!error.requires_reconciliation(), "{error}");
    assert!(
        error.message.contains("stopped early after 1 of 302"),
        "{error}"
    );
    assert_eq!(sent[3..], put_back()[..1]);

    phone.play(&["Pixel"], None, healthy).0.unwrap();
}

#[test]
fn a_refused_sensor_is_never_moved() {
    let (result, sent) = Phone::new().play(&["Pixel"], None, |line| match line {
        "sensor get gyroscope" => Some("KO: 'gyroscope' sensor is disabled.\n".into()),
        _ => healthy(line),
    });
    let error = result.unwrap_err();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert!(error.message.contains("is disabled"), "{error}");
    assert!(error.hint.unwrap().contains("hw.gyroscope"));
}

#[test]
fn an_unusable_earlier_value_stops_playback_before_anything_moves() {
    let phone = Phone::new();
    for value in ["nan:0:0", "0:inf:0", "1:2", "1:2:3:4", "1:x:2", ""] {
        let (result, sent) = phone.play(&["Pixel"], None, |line| match line {
            "sensor get gyroscope" => Some(format!("gyroscope = {value}\nOK\n")),
            _ => healthy(line),
        });
        let error = result.expect_err(value);
        assert_eq!(sent.len(), 2, "{value:?} {sent:?}");
        assert!(
            error.message.contains("usable gyroscope value"),
            "{value:?} {error}"
        );
    }
}

#[test]
fn a_reading_refused_midway_still_puts_back_what_moved() {
    let mut readings = 0;
    let (result, sent) = Phone::new().play(&["Pixel"], None, |line| {
        readings += usize::from(line.starts_with("sensor set"));
        if readings == 2 {
            readings += 1;
            return Some("KO: refused\n".into());
        }
        healthy(line)
    });
    let error = result.unwrap_err();
    assert_eq!(sent[4..], put_back()[..1]);
    assert!(error.message.contains("KO: refused"), "{error}");
    assert!(
        error.message.contains("have their earlier values"),
        "{error}"
    );
}

#[test]
fn one_sensor_refusing_its_earlier_value_does_not_strand_the_other() {
    let (result, sent) = Phone::new().play(&["Pixel"], None, |line| {
        if line == put_back()[0] {
            return Some("KO: refused\n".into());
        }
        healthy(line)
    });
    let error = result.unwrap_err();
    assert_eq!(sent[sent.len() - 2..], put_back());
    assert!(error.message.contains("could not be put back"), "{error}");
    assert!(error.hint.unwrap().contains("Rotate"));
}

#[test]
fn a_lost_console_is_reported_as_unconfirmed() {
    let phone = Phone::new();
    let (result, sent) = phone.play(&["Pixel"], None, |line| match line {
        line if line.starts_with("sensor set") => None,
        line => healthy(line),
    });
    let error = result.unwrap_err();
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert!(error.requires_reconciliation(), "{error}");
    let hint = error.hint.unwrap();
    assert!(
        hint.contains("simbox driver reconcile --identity"),
        "{hint}"
    );

    // Until then the phone stays off limits.
    let (again, sent) = phone.play(&["Pixel"], None, healthy);
    assert!(again.is_err() && sent.is_empty(), "{again:?} {sent:?}");
}

#[test]
fn a_lost_console_can_be_recovered_without_the_tools_to_start_a_phone() {
    for has_emulator in [true, false] {
        let mut phone = Phone {
            has_emulator,
            has_sdk: false,
            ..Phone::new()
        };
        let (lost, _) = phone.play(&["Pixel"], None, |line| match line {
            line if line.starts_with("sensor set") => None,
            line => healthy(line),
        });
        let hint = lost.unwrap_err().hint.unwrap();
        let identity = hint.split('\'').nth(1).unwrap();
        let identity = serde_json::from_str(identity).unwrap();
        let reconcile =
            |phone: &Phone, running: &[_]| phone.operate(running, &identity, Operation::Reconcile);

        // It may still hold a recorded value while it runs, or while nobody can tell.
        assert!(reconcile(&phone, &["Pixel"]).is_err());
        assert!(reconcile(&phone, &[""]).is_err());
        phone.has_remote_adb = true;
        assert!(reconcile(&phone, &[]).is_err());
        phone.has_remote_adb = false;
        // Its console still answers, so this adb server just does not know it.
        assert!(reconcile(&phone, &[]).is_err());
        let address = phone.console.local_addr().unwrap();
        let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
        drop(mem::replace(&mut phone.console, elsewhere));
        reconcile(&phone, &[]).unwrap();
        phone.console = TcpListener::bind(address).unwrap();
        phone.play(&["Pixel"], None, healthy).0.unwrap();
    }
}

#[test]
fn another_computers_adb_cannot_vouch_for_a_phone_here() {
    for has_emulator in [true, false] {
        let phone = Phone {
            has_emulator,
            has_remote_adb: true,
            ..Phone::new()
        };
        let (result, sent) = phone.play(&["Pixel"], None, healthy);
        let error = result.unwrap_err();
        assert_eq!(error.code, DriverErrorCode::CapabilityUnsupported);
        assert!(error.hint.unwrap().contains("ADB_SERVER_SOCKET"));
        assert!(sent.is_empty(), "{sent:?}");

        let deadline = Instant::now() + Duration::from_secs(10);
        let report = phone.driver(&["Pixel"]).probe(deadline);
        assert!(!report.node.ready && report.node.supported_steps.is_empty());
        let warnings = report.warnings.join(" ");
        assert!(warnings.contains("another computer"), "{warnings}");
    }
}

#[test]
fn no_caller_can_play_what_the_phone_cannot_follow() {
    let reading = |at, axis| Reading {
        at,
        sensor: Sensor::Accelerometer,
        value: [0., axis, 0.],
    };
    let start = Duration::ZERO;
    let bad = [
        vec![],
        vec![reading(start, 0.), reading(Duration::MAX, 0.)],
        vec![reading(start, f64::NAN)],
        vec![reading(start, f64::INFINITY)],
        vec![reading(start, 1e7)],
    ];
    for readings in bad {
        let error = Motion::new(Platform::Android, readings).unwrap_err();
        assert_eq!(error.code, DriverErrorCode::InvalidInput);
    }

    let phone = Phone::new();
    let identity = DeviceIdentity::Android {
        avd_name: "Pixel".parse().unwrap(),
        serial: format!("emulator-{}", phone.console.local_addr().unwrap().port()),
        transport_id: Some("1".into()),
    };
    let play = |platform| {
        let motion = Motion::new(platform, vec![reading(start, 1.)]).unwrap();
        thread::scope(|scope| {
            let console = scope.spawn(|| serve(&phone.console, healthy));
            let last_call = LastCall(phone.console.local_addr().unwrap());
            let result = phone.operate(&["Pixel"], &identity, Operation::Play(motion));
            drop(last_call);
            (result, console.join().unwrap())
        })
    };
    let (refused, sent) = play(Platform::Ios);
    assert_eq!(
        refused.unwrap_err().code,
        DriverErrorCode::CapabilityUnsupported
    );
    assert!(sent.is_empty(), "{sent:?}");
    play(Platform::Android).0.unwrap();

    let forever = PlayRequest {
        selector: DeviceSelector {
            name: "Pixel".parse().unwrap(),
            expected_identity: Some(identity.clone()),
        },
        motion: tilt(),
        timeout: Duration::MAX,
    };
    let error = phone.driver(&["Pixel"]).play(&forever).unwrap_err();
    assert_eq!(error.code, DriverErrorCode::InvalidInput);
}

#[test]
fn nothing_is_sent_after_an_answer_is_lost_midway() {
    let mut last = None;
    let mut moved = Vec::new();
    let (result, sent) = Phone::new().play(&["Pixel"], None, |line| {
        let Some(setting) = line.strip_prefix("sensor set ") else {
            return healthy(line);
        };
        let sensor = setting.split(' ').next().unwrap().to_owned();
        if !moved.contains(&sensor) {
            moved.push(sensor);
        } else if moved.len() == EARLIER.len() {
            // Both sensors hold recorded values, so both would need putting back.
            last.get_or_insert(line.to_owned());
            return None;
        }
        healthy(line)
    });
    assert!(result.unwrap_err().requires_reconciliation());
    assert_eq!(sent.last(), last.as_ref());
}

#[test]
fn several_running_phones_need_a_choice() {
    let phone = Phone::new();
    let running = ["Pixel", "Tablet", ""];
    let error = phone.play(&running, None, healthy).0.unwrap_err();
    assert_eq!(error.code, DriverErrorCode::IdentityAmbiguous);
    assert!(error.hint.unwrap().contains("Pixel, Tablet."));
    let (result, sent) = phone.play(&running, Some("Watch"), healthy);
    assert_eq!(result.unwrap_err().code, DriverErrorCode::DeviceNotFound);
    assert!(sent.is_empty());
    phone.play(&running, Some("Pixel"), healthy).0.unwrap();

    // The one that is still starting could be the one that was meant.
    let (result, sent) = phone.play(&["Pixel", ""], None, healthy);
    assert_eq!(result.unwrap_err().code, DriverErrorCode::IdentityAmbiguous);
    assert!(sent.is_empty(), "{sent:?}");
}
