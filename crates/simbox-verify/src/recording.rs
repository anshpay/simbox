//! Reads the movement in a parity recording (`examples/parity-probe/FORMAT.md`, format 1).
//!
//! Playback needs only the movement. Facts and lifecycle events must be well formed, but
//! whether their names and results mean anything is left to `parity.py`.
use crate::{Error, Result, invalid};
use serde::{Deserialize, Deserializer, Serialize, de::IgnoredAny};
use simbox_world::drivers::{Motion, Platform, Reading, Sensor};
use std::{collections::BTreeSet, path::Path, time::Duration};

const MAX_LINE: usize = 4096;
const MAX_READINGS: usize = 50_000;
const MAX_LIFECYCLE_EVENTS: usize = 50;
const MAX_TEXT: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Phone,
    Simulator,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Still,
    Tilt,
    Walk,
}

#[derive(Debug)]
pub struct Recording {
    platform: Platform,
    pub source: Source,
    pub model: String,
    steps: Vec<(Step, Vec<Reading>)>,
}

/// Declared in the order the records must appear.
#[derive(Clone, Copy, PartialEq, PartialOrd, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Start,
    Fact,
    Lifecycle,
    Motion,
    Sample,
    MotionEnd,
    End,
}

// Each line is decoded twice: serde_json's arbitrary precision numbers do
// not survive the buffering behind serde's tagged enums.
#[derive(Deserialize)]
struct Tag {
    #[serde(rename = "type")]
    kind: Kind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    format: u32,
    platform: Platform,
    source: Source,
    build: String,
    recording: String,
    model: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fact {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    name: String,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lifecycle {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    event: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MotionStart {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    step: Step,
    #[serde(deserialize_with = "required")]
    accelerometer: Option<String>,
    #[serde(deserialize_with = "required")]
    gyroscope: Option<String>,
}

/// Accepts `null` but, unlike a plain `Option`, not a missing field.
fn required<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<Option<String>, D::Error> {
    Option::deserialize(input)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    sensor: Sensor,
    t: u64,
    v: [f64; 3],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MotionEnd {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    samples: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct End {
    #[serde(rename = "type")]
    _kind: IgnoredAny,
    records: usize,
}

impl Recording {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::world::read(path)?;
        Self::parse(&bytes).map_err(|e| invalid(format!("{}: {e}", path.display())))
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .ok()
            .filter(|text| text.is_ascii())
            .ok_or_else(|| invalid("a recording holds only ASCII text"))?;
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| invalid("the recording was cut short, its last line is incomplete"))?;
        let mut lines = body.split('\n').enumerate();
        let (index, line) = lines.next().unwrap_or_default();
        let mut reader = Reader::start(line).map_err(|e| at_line(index, &e))?;
        for (index, line) in lines {
            reader.line(index, line).map_err(|e| at_line(index, &e))?;
        }
        if reader.last != Kind::End {
            return Err(invalid("the recording was cut short, it has no end record"));
        }
        Ok(reader.recording)
    }

    pub fn into_motion(self, step: Step) -> Result<Motion> {
        let recorded: Vec<_> = self.steps.iter().map(|(step, _)| name(*step)).collect();
        let missing = match recorded.as_slice() {
            [] => "this recording has no movement in it".into(),
            steps => format!(
                "this recording has no {} step, it has: {}",
                name(step),
                steps.join(", ")
            ),
        };
        let (_, readings) = self
            .steps
            .into_iter()
            .find(|(recorded, _)| *recorded == step)
            .ok_or_else(|| invalid(missing))?;
        Motion::new(self.platform, readings).map_err(|error| {
            invalid(format!(
                "the {} step cannot be played: {}",
                name(step),
                error.message
            ))
        })
    }
}

/// The error can quote the file, which must not add lines of its own.
fn at_line(index: usize, error: &Error) -> Error {
    let error = error.to_string().replace('\n', "\\n");
    invalid(format!("line {}: {error}", index + 1))
}

fn check_text(text: &str) -> Result<()> {
    if text.is_empty() || text.chars().count() > MAX_TEXT || !text.chars().all(is_printable) {
        return Err(invalid("a text value is empty, too long or not printable"));
    }
    Ok(())
}

/// Asks about one character at a time, because Rust versions differ on accents within a text.
fn is_printable(c: char) -> bool {
    match c {
        '"' | '\'' | '\\' => true,
        // Accents that join the letter before them. U+034F is among them but shows nothing.
        '\u{300}'..='\u{36f}' => c != '\u{34f}',
        _ => c.escape_debug().eq([c]),
    }
}

fn check_id(id: &str, digits: usize) -> Result<()> {
    if id.len() != digits || !id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid("an id is not in the expected form"));
    }
    Ok(())
}

fn name(step: Step) -> &'static str {
    match step {
        Step::Still => "still",
        Step::Tilt => "tilt",
        Step::Walk => "walk",
    }
}

fn kind(line: &str) -> Result<Kind> {
    if line.len() > MAX_LINE {
        return Err(invalid("the line is longer than 4096 bytes"));
    }
    Ok(serde_json::from_str::<Tag>(line)?.kind)
}

struct Reader {
    recording: Recording,
    last: Kind,
    facts: BTreeSet<String>,
    lifecycle_events: usize,
    /// Sensors the current step may have readings from.
    sensors: Vec<Sensor>,
}

impl Reader {
    fn start(line: &str) -> Result<Self> {
        if kind(line)? != Kind::Start {
            return Err(invalid("a recording begins with a start record"));
        }
        let start: Start = serde_json::from_str(line)?;
        if start.format != 1 {
            return Err(invalid(format!(
                "this Simbox reads recording format 1, not {}",
                start.format
            )));
        }
        check_id(&start.build, 64)?;
        check_id(&start.recording, 32)?;
        check_text(&start.model)?;
        Ok(Self {
            recording: Recording {
                platform: start.platform,
                source: start.source,
                model: start.model,
                steps: Vec::new(),
            },
            last: Kind::Start,
            facts: BTreeSet::new(),
            lifecycle_events: 0,
            sensors: Vec::new(),
        })
    }

    fn line(&mut self, index: usize, line: &str) -> Result<()> {
        let kind = kind(line)?;
        let in_step = matches!(self.last, Kind::Motion | Kind::Sample);
        let allowed = match kind {
            Kind::Start => false,
            Kind::Sample | Kind::MotionEnd => in_step,
            Kind::Motion => !in_step && self.last != Kind::End,
            _ => !in_step && self.last != Kind::End && self.last <= kind,
        };
        if !allowed {
            return Err(invalid("this record is out of order"));
        }
        self.last = kind;
        match kind {
            Kind::Motion => self.motion(serde_json::from_str(line)?),
            Kind::Sample => self.sample(&serde_json::from_str(line)?),
            Kind::MotionEnd => {
                let end: MotionEnd = serde_json::from_str(line)?;
                let readings = self.recording.steps.last().map_or(&[][..], |step| &step.1);
                if readings
                    .iter()
                    .map(|r| r.at)
                    .min()
                    .is_some_and(|at| !at.is_zero())
                {
                    return Err(invalid("the first reading of a step must be at time 0"));
                }
                counted("the step", "readings", end.samples, readings.len())
            }
            Kind::End => {
                let end: End = serde_json::from_str(line)?;
                counted("the recording", "lines", end.records, index + 1)
            }
            Kind::Fact => {
                let fact: Fact = serde_json::from_str(line)?;
                check_text(&fact.name)?;
                check_text(&fact.value)?;
                if !self.facts.insert(fact.name.clone()) {
                    return Err(invalid(format!("the {} fact is recorded twice", fact.name)));
                }
                Ok(())
            }
            Kind::Lifecycle => {
                let lifecycle: Lifecycle = serde_json::from_str(line)?;
                self.lifecycle_events += 1;
                if self.lifecycle_events > MAX_LIFECYCLE_EVENTS {
                    return Err(invalid("there are more than 50 lifecycle events"));
                }
                check_text(&lifecycle.event)
            }
            // Refused above.
            Kind::Start => Ok(()),
        }
    }

    fn motion(&mut self, motion: MotionStart) -> Result<()> {
        if self.recording.steps.iter().any(|s| s.0 == motion.step) {
            return Err(invalid(format!(
                "the {} step is recorded twice",
                name(motion.step)
            )));
        }
        let acceleration = match self.recording.platform {
            Platform::Android => "m/s2",
            Platform::Ios => "g",
        };
        self.sensors.clear();
        for (sensor, unit, expected) in [
            (Sensor::Accelerometer, motion.accelerometer, acceleration),
            (Sensor::Gyroscope, motion.gyroscope, "rad/s"),
        ] {
            match unit {
                None => {}
                Some(unit) if unit == expected => self.sensors.push(sensor),
                Some(unit) => {
                    return Err(invalid(format!("expected {expected}, not {unit}")));
                }
            }
        }
        self.recording.steps.push((motion.step, Vec::new()));
        Ok(())
    }

    fn sample(&mut self, sample: &Sample) -> Result<()> {
        if !self.sensors.contains(&sample.sensor) {
            return Err(invalid("a reading from a sensor this step does not have"));
        }
        let reading = Reading {
            at: Duration::from_nanos(sample.t),
            sensor: sample.sensor,
            value: sample.v,
        };
        if !reading.is_in_range() {
            return Err(invalid("a sensor value is outside -1000000 to 1000000"));
        }
        if let Some((_, readings)) = self.recording.steps.last_mut() {
            if readings.len() == MAX_READINGS {
                return Err(invalid("the step has more than 50000 readings"));
            }
            readings.push(reading);
        }
        Ok(())
    }
}

fn counted(what: &str, unit: &str, claimed: usize, read: usize) -> Result<()> {
    if claimed == read {
        return Ok(());
    }
    Err(invalid(format!(
        "{what} should have {claimed} {unit} but has {read}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{"type":"start","format":1,"platform":"android","source":"phone","build":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","recording":"cccccccccccccccccccccccccccccccc","model":"Example Phone"}
{"type":"fact","name":"os_version","value":"16 (API 36)"}
{"type":"lifecycle","event":"pause"}
{"type":"motion","step":"tilt","accelerometer":"m/s2","gyroscope":"rad/s"}
{"type":"sample","sensor":"accelerometer","t":0,"v":[0.12,-3e-2,9.81]}
{"type":"sample","sensor":"accelerometer","t":20000000,"v":[0,0,9.8]}
{"type":"sample","sensor":"gyroscope","t":10000000,"v":[1,2,3]}
{"type":"motion_end","samples":3}
{"type":"motion","step":"still","accelerometer":null,"gyroscope":"rad/s"}
{"type":"motion_end","samples":0}
{"type":"end","records":11}
"#;

    #[test]
    fn both_sensors_share_one_clock() -> Result<()> {
        let motion = Recording::parse(GOOD.as_bytes())?.into_motion(Step::Tilt)?;
        let order: Vec<_> = motion
            .readings()
            .iter()
            .map(|r| (r.at.as_millis(), r.sensor, r.value))
            .collect();
        assert_eq!(
            order,
            [
                (0, Sensor::Accelerometer, [0.12, -0.03, 9.81]),
                (10, Sensor::Gyroscope, [1., 2., 3.]),
                (20, Sensor::Accelerometer, [0., 0., 9.8]),
            ]
        );
        Ok(())
    }

    #[test]
    fn damaged_or_foreign_recordings_are_refused() {
        let sample = r#""sensor":"gyroscope","t":10000000,"v":[1,2,3]"#;
        for (from, to, expected) in [
            ("\"format\":1", "\"format\":2", "format 1, not 2"),
            ("{\"type\":\"end\",\"records\":11}\n", "", "cut short"),
            ("\"records\":11}\n", "\"records\":11}", "cut short"),
            ("\"records\":11", "\"records\":10", "line 11"),
            ("\"samples\":3", "\"samples\":4", "but has 3"),
            ("Example", "Ex\u{e4}mple", "ASCII"),
            ("bbb", "b", "id is not"),
            ("ccc", "ccC", "id is not"),
            ("Example Phone", "", "text value"),
            ("Example Phone", "a\\nb", "text value"),
            ("Example Phone", "a\\u200bb", "text value"),
            ("Example Phone", "a\\u034fb", "text value"),
            (
                "{\"type\":\"lifecycle\",\"event\":\"pause\"}",
                "{\"type\":\"fact\",\"name\":\"os_version\",\"value\":\"15\"}",
                "os_version fact is recorded twice",
            ),
            ("\"name\":\"os_version\",", "", "missing field"),
            ("16 (API 36)", "", "text value"),
            ("\"event\":\"pause\"", "\"event\":7", "line 3"),
            ("m/s2", "g", "expected m/s2"),
            ("m/s2", "g\\nerror: x", "not g\\nerror"),
            ("\"step\":\"still\"", "\"step\":\"tilt\"", "twice"),
            ("\"accelerometer\":null,", "", "missing field"),
            (
                "\"rad/s\"}\n{\"type\":\"sample\"",
                "null}\n{\"type\":\"sample\"",
                "does not have",
            ),
            (
                "{\"type\":\"motion_end\",\"samples\":3}\n",
                "",
                "out of order",
            ),
            (
                sample,
                r#""sensor":"gyroscope","t":-1,"v":[1,2,3]"#,
                "line 7",
            ),
            (
                sample,
                r#""sensor":"gyroscope","t":1,"v":[1,2,2e6]"#,
                "outside",
            ),
            (sample, r#""sensor":"gyroscope","t":1,"v":[1,2]"#, "line 7"),
            ("\"t\":0", "\"t\":5", "at time 0"),
            (
                sample,
                r#""sensor":"gyroscope","t":1,"t":2,"v":[1,2,3]"#,
                "duplicate",
            ),
            (
                sample,
                r#""sensor":"gyroscope","t":1,"v":[1,2,3],"w":0"#,
                "unknown field",
            ),
        ] {
            let bad = GOOD.replacen(from, to, 1);
            assert_ne!(bad, GOOD, "{from}");
            let error = Recording::parse(bad.as_bytes()).map(|_| ()).unwrap_err();
            assert!(error.to_string().contains(expected), "{to}: {error}");
        }
    }

    #[test]
    fn a_text_value_and_the_lifecycle_have_a_limit() {
        let long = |length| GOOD.replacen("Example Phone", &"x".repeat(length), 1);
        assert!(Recording::parse(long(200).as_bytes()).is_ok());
        assert!(Recording::parse(long(201).as_bytes()).is_err());

        let marks = GOOD.replacen("Example Phone", r#"\u0301e\u0301 \u65e5 \"5'\\"#, 1);
        assert!(Recording::parse(marks.as_bytes()).is_ok());

        let event = "{\"type\":\"lifecycle\",\"event\":\"pause\"}\n";
        let events = |count: usize| {
            GOOD.replacen(event, &event.repeat(count), 1).replacen(
                "\"records\":11",
                &format!("\"records\":{}", 10 + count),
                1,
            )
        };
        assert!(Recording::parse(events(50).as_bytes()).is_ok());
        let error = Recording::parse(events(51).as_bytes())
            .map(|_| ())
            .unwrap_err();
        assert!(error.to_string().contains("more than 50"), "{error}");
    }

    #[test]
    fn a_step_that_cannot_be_played_says_why() {
        for (step, from, to, expected) in [
            (Step::Walk, "", "", "it has: tilt, still"),
            (Step::Still, "", "", "no sensor readings"),
            (
                Step::Tilt,
                "\"t\":20000000",
                "\"t\":601000000000",
                "longer than 10 minutes",
            ),
        ] {
            let text = GOOD.replacen(from, to, 1);
            let error = Recording::parse(text.as_bytes())
                .and_then(|r| r.into_motion(step))
                .map(|_| ())
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
