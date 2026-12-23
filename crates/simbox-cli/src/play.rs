use super::Report;
use serde_json::json;
use signal_hook::consts::{SIGINT, SIGTERM};
use simbox_verify::{
    Result,
    recording::{Recording, Source, Step},
    session::drivers::{Drivers, Outcome},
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
    let summary = match &result.outcome {
        Outcome::Play(played) => {
            let late = played
                .worst_delay_ms
                .map_or(String::new(), |ms| format!(", at most {ms} ms late"));
            format!(
                "Played {} readings in {:.1} s on {}{late}. {origin}",
                played.readings,
                played.duration_ms as f64 / 1000.0,
                played.identity.selector().name,
            )
        }
        _ => String::new(),
    };
    let mut data = serde_json::to_value(&result)?;
    data["recording"] = about;
    Report::new(true, data, summary)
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
}
