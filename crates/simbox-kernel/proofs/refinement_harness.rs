//! One-candidate production routing and two abstract Quint obligations.
//! Lease checks live alongside the private journal and grant constructors.
use crate::SafeSegment;
use crate::provenance::{
    BackendKind, HardwareProvenance, NodeCapabilities, PolicyConfig, StepKind, route_step,
};
use crate::types::ValidationError;

#[derive(Clone, Copy, Debug)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
struct Query {
    step: StepKind,
    backend: BackendKind,
    source: HardwareProvenance,
    ready: bool,
    supported: bool,
    denied: bool,
    extra: bool,
}

fn admitted(q: Query) -> Result<bool, ValidationError> {
    let policy = PolicyConfig {
        deny: if q.denied { vec![q.step] } else { vec![] },
        require_apple_hardware_for: if q.extra { vec![q.step] } else { vec![] },
    };
    let node = NodeCapabilities {
        id: SafeSegment::new("n")?,
        backend: q.backend,
        provenance: q.source,
        ready: q.ready,
        supported_steps: if q.supported { vec![q.step] } else { vec![] },
    };
    Ok(route_step(q.step, &policy, &[node]).is_ok())
}

// policy_provenance.qnt::route, expressed as the permitted sources for each
// step class. Keep this independent of requires_apple() and backend.provenance().
fn check_policy(q: Query, actual: bool) {
    use BackendKind::*;
    use HardwareProvenance::*;
    use StepKind::*;
    let attested = matches!(
        (q.source, q.backend),
        (AppleHardware, MacNative | MacTartVm)
            | (PhysicalDevice, PhysicalIos)
            | (LinuxEmulated, LinuxX86Sim)
            | (LinuxKvm, LinuxKvmVm)
            | (AndroidHost, Android)
            | (ExternalProvider, ExternalInterop)
    );
    let permitted = match q.source {
        AppleHardware | PhysicalDevice => true,
        _ => {
            !q.extra
                && matches!(
                    q.step,
                    Preflight | DevRun | Build | Test | XcTest | Verify | Sweep | Boot
                )
        }
    };
    let expected = q.ready && q.supported && attested && !q.denied && permitted;
    assert_eq!(actual, expected, "policy admission mismatch for {q:?}");
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn kani_policy_refinement() {
    let q = kani::any();
    let decision = admitted(q);
    assert!(decision.is_ok());
    if let Ok(actual) = decision {
        check_policy(q, actual);
    }
}

#[test]
fn route_step_matches_quint() -> Result<(), ValidationError> {
    use BackendKind::*;
    use HardwareProvenance::*;
    use StepKind::*;
    for step in [
        Preflight, DevRun, Build, Test, XcTest, KmpLink, XcodeAsset, Sign, Archive, Release,
        Verify, Sweep, Boot,
    ] {
        for backend in [
            LinuxX86Sim,
            LinuxKvmVm,
            MacNative,
            MacTartVm,
            PhysicalIos,
            Android,
            ExternalInterop,
        ] {
            for source in [
                AppleHardware,
                LinuxEmulated,
                LinuxKvm,
                PhysicalDevice,
                AndroidHost,
                ExternalProvider,
            ] {
                for bits in 0..16 {
                    let q = Query {
                        step,
                        backend,
                        source,
                        ready: bits & 1 != 0,
                        supported: bits & 2 != 0,
                        denied: bits & 4 != 0,
                        extra: bits & 8 != 0,
                    };
                    check_policy(q, admitted(q)?);
                }
            }
        }
    }
    Ok(())
}

#[test]
#[should_panic(expected = "policy admission mismatch")]
fn mutation_control_detects_ignored_denial() {
    let q = Query {
        step: StepKind::Sign,
        backend: BackendKind::MacNative,
        source: HardwareProvenance::AppleHardware,
        ready: true,
        supported: true,
        denied: true,
        extra: false,
    };
    if let Ok(mutant) = admitted(Query { denied: false, ..q }) {
        check_policy(q, mutant);
    }
}

// Abstract only. Decode the Quint child key to check injectivity across
// different parents as well as siblings. Widen before any arithmetic.
fn check_address(parent: u16, bit: bool) {
    let key = 2 * u32::from(parent) + u32::from(bit) + 1;
    assert!(key > u32::from(parent));
    assert_eq!((key - 1) / 2, u32::from(parent));
    assert_eq!((key - 1) % 2, u32::from(bit));
}

#[cfg(kani)]
#[kani::proof]
fn kani_world_refinement() {
    check_address(kani::any(), kani::any());
}

#[test]
fn abstract_addresses_round_trip() {
    for parent in 0..=u16::MAX {
        for bit in [false, true] {
            check_address(parent, bit);
        }
    }
}

// Abstract only. The proxy in simbox-world handles transport. The durable
// operation ledger in fault_proxy.qnt belongs to the cooperating service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Mode {
    Deliver,
    DropAfterCommit,
    Offline,
    Reconnect,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
enum Status {
    New,
    Uncertain(bool),
    Confirmed(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Row {
    status: Status,
    commits: u8,
}

fn check_delivery(online: bool, statuses: [Status; 2], id: bool, payload: bool, mode: Mode) {
    use Mode::*;
    use Status::*;
    let before = statuses.map(|status| Row {
        status,
        commits: u8::from(status != New),
    });
    let i = usize::from(id);
    let mut after = before;
    let mut connected = online;
    match mode {
        Offline => connected = false,
        Reconnect => connected = true,
        _ if !online => {}
        _ => match before[i].status {
            New => {
                after[i].commits += 1;
                after[i].status = if mode == DropAfterCommit {
                    Uncertain(payload)
                } else {
                    Confirmed(payload)
                };
            }
            Uncertain(p) if p == payload => after[i].status = Confirmed(p),
            _ => {}
        },
    }

    // Check frame conditions, exact first-commit outcome and reconciliation
    // from the model invariant, without a second delivery implementation.
    assert_eq!(connected, mode == Reconnect || (online && mode != Offline));
    assert_eq!(after[1 - i], before[1 - i]);
    let old = before[i];
    let new = after[i];
    assert!(old.commits <= new.commits && new.commits <= 1);
    let sent = online && matches!(mode, Deliver | DropAfterCommit);
    if !sent || (old.status != New && old.status != Uncertain(payload)) {
        assert_eq!(new, old);
    } else {
        assert_eq!(new.commits, 1);
        if old.commits == 0 && mode == DropAfterCommit {
            assert_eq!(new.status, Uncertain(payload));
        } else {
            assert_eq!(new.status, Confirmed(payload));
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_fault_proxy_refinement() {
    check_delivery(
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    );
}

#[test]
fn abstract_delivery_preserves_ledger() {
    use Mode::*;
    use Status::*;
    let statuses = [
        New,
        Uncertain(false),
        Uncertain(true),
        Confirmed(false),
        Confirmed(true),
    ];
    for online in [false, true] {
        for first in statuses {
            for second in statuses {
                for mode in [Deliver, DropAfterCommit, Offline, Reconnect] {
                    for id in [false, true] {
                        for payload in [false, true] {
                            check_delivery(online, [first, second], id, payload, mode);
                        }
                    }
                }
            }
        }
    }
}
