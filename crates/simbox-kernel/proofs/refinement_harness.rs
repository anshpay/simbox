//! Bounded executable refinement harness for the four Quint kernel models.
//!
//! This file deliberately has no dependency on the workspace. It can be run
//! with `rustc --edition=2024 --test` on a host without Kani, and the four
//! `#[cfg(kani)]` entry points can be passed to Kani when that verifier is
//! installed. The request sets below are the canonical requests accepted by
//! the executable transition boundary. Invalid requests are refusal/no-op
//! cases and are covered by the Rust unit tests.
#![deny(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Leased,
    Released,
    Cooling,
    Recovering,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Lease {
    phase: Phase,
    owner: u8,
    generation: u8,
    revision: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Operation {
    Acquire,
    Release,
    BeginCool,
    FinishCool,
    Crash,
    Resolve,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Request {
    operation: Operation,
    actor: u8,
    generation: u8,
    fresh: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ModelPhase {
    Idle,
    Leased,
    Released,
    Cooling,
    Recovering,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ModelLease {
    phase: ModelPhase,
    owner: Option<u8>,
    generation: u8,
    revision: u8,
}

fn map_phase(phase: Phase) -> ModelPhase {
    match phase {
        Phase::Idle => ModelPhase::Idle,
        Phase::Leased => ModelPhase::Leased,
        Phase::Released => ModelPhase::Released,
        Phase::Cooling => ModelPhase::Cooling,
        Phase::Recovering => ModelPhase::Recovering,
    }
}

fn map_kernel(state: Lease) -> ModelLease {
    ModelLease {
        phase: map_phase(state.phase),
        owner: match state.phase {
            Phase::Idle => None,
            Phase::Leased | Phase::Released | Phase::Cooling | Phase::Recovering => {
                Some(state.owner)
            }
        },
        generation: state.generation,
        revision: state.revision,
    }
}

fn same_identity(state: Lease, request: Request) -> bool {
    state.owner == request.actor && state.generation == request.generation
}

fn next_revision(state: Lease) -> u8 {
    state.revision.saturating_add(1)
}

/// The pure executable transition projection used by the Rust kernel.
fn kernel_lease_step(state: Lease, request: Request) -> Lease {
    let identity = same_identity(state, request);
    match request.operation {
        Operation::Acquire
            if request.fresh
                && request.generation == state.generation
                && matches!(state.phase, Phase::Idle | Phase::Released) =>
        {
            Lease {
                phase: Phase::Leased,
                owner: request.actor,
                generation: state.generation.saturating_add(1),
                revision: next_revision(state),
            }
        }
        Operation::Release if identity && state.phase == Phase::Leased => Lease {
            phase: Phase::Released,
            revision: next_revision(state),
            ..state
        },
        Operation::BeginCool if identity && state.phase == Phase::Released => Lease {
            phase: Phase::Cooling,
            revision: next_revision(state),
            ..state
        },
        Operation::FinishCool if identity && request.fresh && state.phase == Phase::Cooling => {
            Lease {
                phase: Phase::Idle,
                revision: next_revision(state),
                ..state
            }
        }
        Operation::Crash if identity && matches!(state.phase, Phase::Leased | Phase::Cooling) => {
            Lease {
                phase: Phase::Recovering,
                revision: next_revision(state),
                ..state
            }
        }
        Operation::Resolve if identity && request.fresh && state.phase == Phase::Recovering => {
            Lease {
                phase: Phase::Idle,
                revision: next_revision(state),
                ..state
            }
        }
        _ => state,
    }
}

/// Refinement of `specs/lease_fencing.qnt::transition` for canonical requests.
fn quint_lease_step(state: ModelLease, request: Request) -> ModelLease {
    let identity = state.owner == Some(request.actor) && state.generation == request.generation;
    match request.operation {
        Operation::Acquire
            if request.fresh
                && request.generation == state.generation
                && matches!(state.phase, ModelPhase::Idle | ModelPhase::Released) =>
        {
            ModelLease {
                phase: ModelPhase::Leased,
                owner: Some(request.actor),
                generation: state.generation.saturating_add(1),
                revision: state.revision.saturating_add(1),
            }
        }
        Operation::Release if identity && state.phase == ModelPhase::Leased => ModelLease {
            phase: ModelPhase::Released,
            revision: state.revision.saturating_add(1),
            ..state
        },
        Operation::BeginCool if identity && state.phase == ModelPhase::Released => ModelLease {
            phase: ModelPhase::Cooling,
            revision: state.revision.saturating_add(1),
            ..state
        },
        Operation::FinishCool
            if identity && request.fresh && state.phase == ModelPhase::Cooling =>
        {
            ModelLease {
                phase: ModelPhase::Idle,
                owner: None,
                revision: state.revision.saturating_add(1),
                ..state
            }
        }
        Operation::Crash
            if identity && matches!(state.phase, ModelPhase::Leased | ModelPhase::Cooling) =>
        {
            ModelLease {
                phase: ModelPhase::Recovering,
                revision: state.revision.saturating_add(1),
                ..state
            }
        }
        Operation::Resolve
            if identity && request.fresh && state.phase == ModelPhase::Recovering =>
        {
            ModelLease {
                phase: ModelPhase::Idle,
                owner: None,
                revision: state.revision.saturating_add(1),
                ..state
            }
        }
        _ => state,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PolicyQuery {
    eligible: bool,
    denied: bool,
    mandatory: bool,
    extra_floor: bool,
    apple_provenance: bool,
}

fn kernel_policy_route(query: PolicyQuery) -> bool {
    query.eligible
        && !query.denied
        && ((!query.mandatory && !query.extra_floor) || query.apple_provenance)
}

/// Refinement of `specs/policy_provenance.qnt::route`.
fn quint_policy_route(query: PolicyQuery) -> bool {
    query.eligible
        && !query.denied
        && ((!query.mandatory && !query.extra_floor) || query.apple_provenance)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WorldBlob {
    key: u16,
    parent: u16,
    bit: u8,
}

fn kernel_address(parent: u16, bit: u8) -> u16 {
    parent
        .saturating_mul(2)
        .saturating_add(u16::from(bit))
        .saturating_add(1)
}

/// Refinement of `specs/world_fork.qnt::address`.
fn quint_address(parent: u16, bit: u8) -> u16 {
    parent
        .saturating_mul(2)
        .saturating_add(u16::from(bit))
        .saturating_add(1)
}

fn kernel_publish(parent: u16, bit: u8) -> WorldBlob {
    WorldBlob {
        key: kernel_address(parent, bit),
        parent,
        bit,
    }
}

fn quint_publish(parent: u16, bit: u8) -> WorldBlob {
    WorldBlob {
        key: quint_address(parent, bit),
        parent,
        bit,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FaultMode {
    Deliver,
    DropAfterCommit,
    Offline,
    Reconnect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RowStatus {
    New,
    Uncertain,
    Confirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Row {
    payload: i8,
    commits: u8,
    status: RowStatus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Proxy {
    online: bool,
    rows: [Row; 2],
}

fn kernel_deliver(mut proxy: Proxy, id: usize, payload: i8, mode: FaultMode) -> Proxy {
    let row = proxy.rows[id];
    match mode {
        FaultMode::Offline => proxy.online = false,
        FaultMode::Reconnect => proxy.online = true,
        _ if !proxy.online || (row.payload >= 0 && row.payload != payload) => {}
        _ if row.status == RowStatus::Uncertain && row.commits == 1 => {
            proxy.rows[id].status = RowStatus::Confirmed;
        }
        _ if row.status != RowStatus::New => {}
        _ => {
            proxy.rows[id] = Row {
                payload,
                commits: row.commits.saturating_add(1),
                status: if mode == FaultMode::DropAfterCommit {
                    RowStatus::Uncertain
                } else {
                    RowStatus::Confirmed
                },
            };
        }
    }
    proxy
}

/// Refinement of `specs/fault_proxy.qnt::deliver`.
fn quint_deliver(mut proxy: Proxy, id: usize, payload: i8, mode: FaultMode) -> Proxy {
    let row = proxy.rows[id];
    match mode {
        FaultMode::Offline => proxy.online = false,
        FaultMode::Reconnect => proxy.online = true,
        _ if !proxy.online || (row.payload >= 0 && row.payload != payload) => {}
        _ if row.status == RowStatus::Uncertain && row.commits == 1 => {
            proxy.rows[id].status = RowStatus::Confirmed;
        }
        _ if row.status != RowStatus::New => {}
        _ => {
            proxy.rows[id] = Row {
                payload,
                commits: row.commits.saturating_add(1),
                status: if mode == FaultMode::DropAfterCommit {
                    RowStatus::Uncertain
                } else {
                    RowStatus::Confirmed
                },
            };
        }
    }
    proxy
}

fn lease_states() -> [Lease; 5] {
    [
        Lease {
            phase: Phase::Idle,
            owner: 0,
            generation: 0,
            revision: 0,
        },
        Lease {
            phase: Phase::Leased,
            owner: 0,
            generation: 1,
            revision: 1,
        },
        Lease {
            phase: Phase::Released,
            owner: 0,
            generation: 1,
            revision: 2,
        },
        Lease {
            phase: Phase::Cooling,
            owner: 0,
            generation: 1,
            revision: 3,
        },
        Lease {
            phase: Phase::Recovering,
            owner: 0,
            generation: 1,
            revision: 4,
        },
    ]
}

fn operations() -> [Operation; 6] {
    [
        Operation::Acquire,
        Operation::Release,
        Operation::BeginCool,
        Operation::FinishCool,
        Operation::Crash,
        Operation::Resolve,
    ]
}

fn run_refinement_suite() {
    for state in lease_states() {
        for operation in operations() {
            for actor in 0..=1 {
                for fresh in [false, true] {
                    let request = Request {
                        operation,
                        actor,
                        generation: state.generation,
                        fresh,
                    };
                    assert_eq!(
                        map_kernel(kernel_lease_step(state, request)),
                        quint_lease_step(map_kernel(state), request),
                        "lease refinement mismatch for {state:?} and {request:?}"
                    );
                }
            }
        }
    }

    for bits in 0..32_u8 {
        let query = PolicyQuery {
            eligible: bits & 1 != 0,
            denied: bits & 2 != 0,
            mandatory: bits & 4 != 0,
            extra_floor: bits & 8 != 0,
            apple_provenance: bits & 16 != 0,
        };
        assert_eq!(kernel_policy_route(query), quint_policy_route(query));
    }

    for parent in 0..=31_u16 {
        for bit in 0..=1_u8 {
            assert_eq!(kernel_address(parent, bit), quint_address(parent, bit));
            assert_eq!(kernel_publish(parent, bit), quint_publish(parent, bit));
            assert!(kernel_address(parent, bit) > parent);
        }
        assert_ne!(kernel_address(parent, 0), kernel_address(parent, 1));
    }

    let rows = [
        Row {
            payload: -1,
            commits: 0,
            status: RowStatus::New,
        },
        Row {
            payload: 0,
            commits: 1,
            status: RowStatus::Uncertain,
        },
        Row {
            payload: 1,
            commits: 1,
            status: RowStatus::Confirmed,
        },
    ];
    let modes = [
        FaultMode::Deliver,
        FaultMode::DropAfterCommit,
        FaultMode::Offline,
        FaultMode::Reconnect,
    ];
    for online in [false, true] {
        for row in rows {
            for mode in modes {
                let proxy = Proxy {
                    online,
                    rows: [row, row],
                };
                for id in 0..2 {
                    for payload in [0_i8, 1_i8] {
                        assert_eq!(
                            kernel_deliver(proxy, id, payload, mode),
                            quint_deliver(proxy, id, payload, mode)
                        );
                    }
                }
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(8)]
fn kani_lease_refinement() {
    let phase = kani::any::<u8>();
    kani::assume(phase < 5);
    let state = Lease {
        phase: match phase {
            0 => Phase::Idle,
            1 => Phase::Leased,
            2 => Phase::Released,
            3 => Phase::Cooling,
            _ => Phase::Recovering,
        },
        owner: kani::any(),
        generation: kani::any(),
        revision: kani::any(),
    };
    let request = Request {
        operation: match kani::any::<u8>() % 6 {
            0 => Operation::Acquire,
            1 => Operation::Release,
            2 => Operation::BeginCool,
            3 => Operation::FinishCool,
            4 => Operation::Crash,
            _ => Operation::Resolve,
        },
        actor: kani::any(),
        generation: kani::any(),
        fresh: kani::any(),
    };
    assert_eq!(
        map_kernel(kernel_lease_step(state, request)),
        quint_lease_step(map_kernel(state), request)
    );
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(2)]
fn kani_policy_refinement() {
    let query = PolicyQuery {
        eligible: kani::any(),
        denied: kani::any(),
        mandatory: kani::any(),
        extra_floor: kani::any(),
        apple_provenance: kani::any(),
    };
    assert_eq!(kernel_policy_route(query), quint_policy_route(query));
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(2)]
fn kani_world_refinement() {
    let parent = kani::any::<u16>();
    let bit = kani::any::<u8>();
    kani::assume(bit <= 1);
    assert_eq!(kernel_publish(parent, bit), quint_publish(parent, bit));
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(2)]
fn kani_fault_proxy_refinement() {
    let proxy = Proxy {
        online: kani::any(),
        rows: [
            Row {
                payload: kani::any(),
                commits: kani::any(),
                status: match kani::any::<u8>() % 3 {
                    0 => RowStatus::New,
                    1 => RowStatus::Uncertain,
                    _ => RowStatus::Confirmed,
                },
            },
            Row {
                payload: kani::any(),
                commits: kani::any(),
                status: match kani::any::<u8>() % 3 {
                    0 => RowStatus::New,
                    1 => RowStatus::Uncertain,
                    _ => RowStatus::Confirmed,
                },
            },
        ],
    };
    let id = kani::any::<usize>();
    kani::assume(id < 2);
    let payload = kani::any::<i8>();
    let mode = match kani::any::<u8>() % 4 {
        0 => FaultMode::Deliver,
        1 => FaultMode::DropAfterCommit,
        2 => FaultMode::Offline,
        _ => FaultMode::Reconnect,
    };
    assert_eq!(
        kernel_deliver(proxy, id, payload, mode),
        quint_deliver(proxy, id, payload, mode)
    );
}

#[cfg(test)]
mod tests {
    use super::run_refinement_suite;

    #[test]
    fn bounded_refinement_suite_matches_all_four_models() {
        run_refinement_suite();
    }
}

#[cfg(not(test))]
fn main() {
    run_refinement_suite();
    println!("simbox kernel refinement harness: PASS");
}
