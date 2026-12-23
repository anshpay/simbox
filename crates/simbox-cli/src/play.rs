use super::Report;
use serde_json::json;
use signal_hook::consts::{SIGINT, SIGTERM};
use simbox_verify::{
    Result,
    recording::{Recording, Source, Step},
    session::drivers::{Drivers, Outcome, PlayOutcome},
    with_cancellation,
};
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

pub(super) fn play(path: &Path, step: Step, device: Option<&str>) -> Result<Report> {
    let recording = Recording::load(path)?;
    let origin = origin(recording.source, &recording.model);
    let about = json!({"source": recording.source, "model": recording.model, "step": step});
    let motion = recording.into_motion(step)?;

    // Stopping must still put the sensors back and release the device.
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, stop.clone())?;
    }
    let result = with_cancellation(stop, || Drivers::local().play(motion, device))?;
    let shown = match &result.outcome {
        Outcome::Play(played) => summary(played, &origin),
        _ => String::new(),
    };
    let mut data = serde_json::to_value(&result)?;
    data["recording"] = about;
    Report::new(true, data, shown)
}

fn summary(played: &PlayOutcome, origin: &str) -> String {
    let late = played
        .worst_delay_ms
        .map_or(String::new(), |ms| format!(", at most {ms} ms late"));
    let warning = played
        .warning
        .as_ref()
        .map_or(String::new(), |warning| format!(". {warning}"));
    format!(
        "Played {} readings in {:.1} s on {}{late}. {origin}{warning}",
        played.readings,
        played.duration_ms as f64 / 1000.0,
        played.identity.selector().name,
    )
}

fn origin(source: Source, model: &str) -> String {
    match source {
        Source::Phone => format!("Recorded on a real {model}"),
        Source::Simulator => format!("Not from a real phone: {model}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_phones_recording_is_called_real() {
        assert_eq!(origin(Source::Phone, "Pixel"), "Recorded on a real Pixel");
        assert_eq!(
            origin(Source::Simulator, "Pixel"),
            "Not from a real phone: Pixel"
        );
    }

    #[test]
    fn a_warning_is_part_of_the_result() {
        let mut played = json!({
            "identity": {"kind": "x86_sim", "device_name": "iphone",
                "uuid": "11111111-1111-4111-8111-111111111111", "device_dir": "/phone"},
            "readings": 3, "duration_ms": 500, "worst_delay_ms": null,
        });
        let shown = |played: &serde_json::Value| {
            summary(&serde_json::from_value(played.clone()).unwrap(), "Made up")
        };
        assert_eq!(
            shown(&played),
            "Played 3 readings in 0.5 s on iphone. Made up"
        );
        played["warning"] = "Turning is slow".into();
        assert_eq!(
            shown(&played),
            "Played 3 readings in 0.5 s on iphone. Made up. Turning is slow"
        );
    }
}
