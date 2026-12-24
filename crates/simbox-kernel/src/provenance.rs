//! Admission uses probed capabilities. Operators may tighten the mandatory floor.
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::SafeSegment;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "kebab-case")]
pub enum BackendKind {
    #[serde(rename = "linux-x86sim")]
    LinuxX86Sim,
    LinuxKvmVm,
    MacNative,
    PhysicalIos,
    Android,
    ExternalInterop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "kebab-case")]
pub enum HardwareProvenance {
    AppleHardware,
    LinuxEmulated,
    LinuxKvm,
    PhysicalDevice,
    AndroidHost,
    ExternalProvider,
}

impl BackendKind {
    fn provenance(self) -> HardwareProvenance {
        use HardwareProvenance::*;
        match self {
            Self::LinuxX86Sim => LinuxEmulated,
            Self::LinuxKvmVm => LinuxKvm,
            Self::MacNative => AppleHardware,
            Self::PhysicalIos => PhysicalDevice,
            Self::Android => AndroidHost,
            Self::ExternalInterop => ExternalProvider,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "kebab-case")]
pub enum StepKind {
    Preflight,
    DevRun,
    Build,
    Test,
    #[serde(rename = "xctest")]
    XcTest,
    KmpLink,
    XcodeAsset,
    Sign,
    Archive,
    Release,
    Verify,
    Sweep,
    Boot,
}

impl StepKind {
    pub const fn requires_apple(self) -> bool {
        matches!(
            self,
            Self::Sign | Self::Archive | Self::Release | Self::KmpLink | Self::XcodeAsset
        )
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub require_apple_hardware_for: Vec<StepKind>,
    pub deny: Vec<StepKind>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCapabilities {
    pub id: SafeSegment,
    pub backend: BackendKind,
    pub provenance: HardwareProvenance,
    pub ready: bool,
    pub supported_steps: Vec<StepKind>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RouteError {
    #[error("policy forbids this step")]
    Denied,
    #[error("no ready, compatible node meets the provenance requirement")]
    Unavailable,
}

/// The caller orders candidates by preference and supplies verified inventory.
/// Never infer provenance from a user-selected backend alone.
pub fn route_step<'a>(
    step: StepKind,
    policy: &PolicyConfig,
    nodes: &'a [NodeCapabilities],
) -> Result<&'a NodeCapabilities, RouteError> {
    if policy.deny.contains(&step) {
        return Err(RouteError::Denied);
    }
    let restricted = step.requires_apple() || policy.require_apple_hardware_for.contains(&step);
    nodes
        .iter()
        .find(|node| {
            node.ready
                && node.supported_steps.contains(&step)
                && node.provenance == node.backend.provenance()
                && (!restricted
                    || matches!(
                        node.provenance,
                        HardwareProvenance::AppleHardware | HardwareProvenance::PhysicalDevice
                    ))
        })
        .ok_or(RouteError::Unavailable)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn candidate(id: &str) -> NodeCapabilities {
        NodeCapabilities {
            id: SafeSegment::new(id).unwrap(),
            backend: kani::any(),
            provenance: kani::any(),
            ready: kani::any(),
            supported_steps: vec![kani::any()],
        }
    }

    // Independent of the production backend lookup and requires_apple().
    // Check the exact pair even when both claims are Apple-qualified.
    fn eligible(node: &NodeCapabilities, step: StepKind, extra: bool) -> bool {
        use BackendKind::*;
        use HardwareProvenance::*;
        use StepKind::*;
        let restricted = extra || matches!(step, Sign | Archive | Release | KmpLink | XcodeAsset);
        let permitted = match (node.backend, node.provenance) {
            (MacNative, AppleHardware) | (PhysicalIos, PhysicalDevice) => true,
            (LinuxX86Sim, LinuxEmulated)
            | (LinuxKvmVm, LinuxKvm)
            | (Android, AndroidHost)
            | (ExternalInterop, ExternalProvider) => !restricted,
            _ => false,
        };
        permitted && node.ready && node.supported_steps[0] == step
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn overrides_preserve_provenance() {
        let step = kani::any();
        let extra = kani::any();
        let denied = kani::any();
        let policy = PolicyConfig {
            require_apple_hardware_for: if extra { vec![step] } else { vec![] },
            deny: if denied { vec![step] } else { vec![] },
        };
        let nodes = [candidate("a"), candidate("b")];
        let expected = if denied {
            Err(RouteError::Denied)
        } else if eligible(&nodes[0], step, extra) {
            Ok(&nodes[0])
        } else if eligible(&nodes[1], step, extra) {
            Ok(&nodes[1])
        } else {
            Err(RouteError::Unavailable)
        };
        let actual = route_step(step, &policy, &nodes);
        assert!(match (actual, expected) {
            (Ok(found), Ok(wanted)) => std::ptr::eq(found, wanted),
            (Err(found), Err(wanted)) => found == wanted,
            _ => false,
        });
    }
}
