use super::Report;
use clap::Subcommand;
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use simbox_verify::{
    Result, parse_json,
    session::drivers::{
        BackendKind, DeviceIdentity, DriverError, DriverErrorCode, Drivers, Operation,
        PartialRestore, PolicyConfig, Sha256Digest, StepKind,
    },
};

fn keyword<T: DeserializeOwned>(s: &str) -> std::result::Result<T, String> {
    serde_json::from_value(Value::String(s.into())).map_err(|e| e.to_string())
}

fn object<T: DeserializeOwned>(s: &str) -> std::result::Result<T, String> {
    parse_json(s.as_bytes())
        .and_then(|v| Ok(serde_json::from_value(v)?))
        .map_err(|e| e.to_string())
}

fn empty_policy() -> Value {
    json!({})
}

#[derive(Subcommand, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Driver {
    /// Probe all local drivers, including offline capabilities and licensing notices.
    #[serde(skip)]
    Probe,
    /// Check admission for a step without executing it.
    Route {
        #[arg(value_parser = keyword::<StepKind>)]
        step: StepKind,
        /// Restrict admission to android, linux-x86sim or mac-native.
        #[arg(long, value_parser = keyword::<BackendKind>)]
        backend: Option<BackendKind>,
        /// JSON object with deny and require_apple_hardware_for step arrays.
        #[arg(long, default_value = "{}", value_parser = object::<Value>)]
        #[serde(default = "empty_policy")]
        policy: Value,
    },
    /// List exact identities for android, linux-x86sim or mac-native.
    Devices {
        #[arg(value_parser = keyword::<BackendKind>)]
        backend: BackendKind,
    },
    /// Capture a quiescent app container or Android Quick Boot checkpoint.
    Capture {
        /// Complete identity JSON from driver devices.
        #[arg(long, value_parser = object::<DeviceIdentity>)]
        identity: DeviceIdentity,
        #[arg(long)]
        bundle_id: String,
        #[arg(long, default_value_t = 0)]
        #[serde(default)]
        epoch_ms: i64,
        #[arg(long)]
        device_snapshot_tag: Option<String>,
        #[arg(long, default_value = "{}", value_parser = object::<Value>)]
        #[serde(default = "empty_policy")]
        policy: Value,
    },
    /// Restore a verified snapshot to an explicitly identified device.
    Restore {
        /// Complete identity JSON from driver devices.
        #[arg(long, value_parser = object::<DeviceIdentity>)]
        identity: DeviceIdentity,
        #[arg(long)]
        bundle_id: String,
        #[arg(long)]
        snapshot_digest: Sha256Digest,
        #[arg(long)]
        #[serde(default)]
        strict_permissions: bool,
        #[arg(long, default_value = "{}", value_parser = object::<Value>)]
        #[serde(default = "empty_policy")]
        policy: Value,
    },
    /// Stop the exact running device. Never delete it.
    Teardown {
        /// Complete identity JSON from driver devices.
        #[arg(long, value_parser = object::<DeviceIdentity>)]
        identity: DeviceIdentity,
        #[arg(long, default_value = "{}", value_parser = object::<Value>)]
        #[serde(default = "empty_policy")]
        policy: Value,
    },
    /// Clear a recovering lease after the driver confirms all effects have cleared.
    Reconcile {
        /// Original identity JSON from the interrupted operation.
        #[arg(long, value_parser = object::<DeviceIdentity>)]
        identity: DeviceIdentity,
    },
}

fn policy(value: Value) -> Result<PolicyConfig> {
    serde_json::from_value(value).map_err(|e| {
        DriverError::new(
            DriverErrorCode::InvalidInput,
            format!("invalid driver policy: {e}"),
        )
        .into()
    })
}

impl Driver {
    pub(super) fn execute(self) -> Result<Report> {
        let drivers = Drivers::local();
        let (identity, rules, operation) = match self {
            Self::Probe => {
                return Report::new(
                    true,
                    json!({"drivers":drivers.probe()}),
                    "Local driver capabilities",
                );
            }
            Self::Route {
                step,
                backend,
                policy: rules,
            } => {
                let report = drivers.route(step, backend, &policy(rules)?)?;
                return Report::new(
                    true,
                    json!({"step":step, "driver":report}),
                    format!("Admitted {step:?} on {}", report.node.id),
                );
            }
            Self::Devices { backend } => {
                let inventory = drivers.devices(backend)?;
                return Report::new(
                    true,
                    &inventory,
                    format!(
                        "{} devices on {}",
                        inventory.devices.len(),
                        inventory.driver.node.id
                    ),
                );
            }
            Self::Capture {
                identity,
                bundle_id,
                epoch_ms,
                device_snapshot_tag,
                policy,
            } => (
                identity,
                policy,
                Operation::Capture {
                    bundle_id,
                    epoch_ms,
                    device_snapshot_tag,
                },
            ),
            Self::Restore {
                identity,
                bundle_id,
                snapshot_digest,
                strict_permissions,
                policy,
            } => (
                identity,
                policy,
                Operation::Restore {
                    bundle_id,
                    snapshot_digest,
                    strict_permissions,
                },
            ),
            Self::Teardown { identity, policy } => (identity, policy, Operation::Teardown),
            Self::Reconcile { identity } => (identity, empty_policy(), Operation::Reconcile),
        };
        let result = drivers.run(identity, &policy(rules)?, operation)?;
        Report::new(
            true,
            &result,
            format!("Device operation completed on {}", result.driver.node.id),
        )
    }
}

pub(super) fn failure(error: &DriverError) -> (u8, Value) {
    let exit = if error.requires_reconciliation() {
        1
    } else {
        2
    };
    let mut payload = json!({
        "ok":false, "type":"driver", "code":error.code, "error":error.message,
        "hint":error.hint, "ownership_unconfirmed":error.ownership_unconfirmed
    });
    if let Some(partial) = error
        .source
        .as_deref()
        .and_then(|e| e.downcast_ref::<PartialRestore>())
    {
        payload["details"] = json!(partial);
    }
    (exit, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unconfirmed_privacy_failure_preserves_the_committed_services() -> Result<()> {
        let mut e = DriverError::new(DriverErrorCode::CommandFailed, "partial restore");
        let mut partial = PartialRestore {
            container_committed: true,
            identity: serde_json::from_value(json!({
                "kind":"core_simulator","device_name":"Phone",
                "udid":"11111111-2222-4333-8444-555555555555"
            }))?,
            permissions: Default::default(),
            warnings: vec!["non-transactional".into()],
        };
        partial
            .permissions
            .applied
            .insert("photos".into(), "grant".into());
        partial
            .permissions
            .failed
            .insert("camera".into(), "refused".into());
        e.ownership_unconfirmed = true;
        e.source = Some(Box::new(partial));
        let (status, payload) = failure(&e);
        assert_eq!(status, 1);
        assert_eq!(payload["ownership_unconfirmed"], true);
        assert_eq!(payload["details"]["container_committed"], true);
        assert_eq!(
            payload["details"]["permissions"]["applied"]["photos"],
            "grant"
        );
        assert_eq!(
            payload["details"]["permissions"]["failed"]["camera"],
            "refused"
        );
        assert_eq!(
            failure(&DriverError::new(
                DriverErrorCode::UnconfirmedEffect,
                "lost reply"
            ))
            .0,
            1
        );
        Ok(())
    }
}
