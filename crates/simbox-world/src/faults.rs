//! Synchronous, seed-driven decisions shared by real transports and simulation.
use std::{
    collections::VecDeque,
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use http_body_util::Full;
use hyper::{Request, Response, body::Bytes};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use simbox_kernel::Sha256Digest;
use tokio::sync::watch;

use crate::{
    VirtualClock,
    cassette::{Cassette, Recorder},
    fault_proxy::BODY_LIMIT,
    invalid,
};

const HISTORY: usize = 4096;
const RULES: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Fault {
    Offline,
    Reconnect,
    Delay {
        min_ms: u64,
        max_ms: u64,
    },
    DropAfterCommit {
        path_prefix: String,
        method: String,
        count: u32,
    },
    StatusOverride {
        path_prefix: String,
        status: u16,
        body: String,
    },
    DropRate {
        probability: f64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fired {
    Offline,
    Reconnect,
    Delay(u64),
    DropRate,
    DropAfterCommit,
    StatusOverride(u16),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    Request {
        method: String,
        path: String,
    },
    Fault(Fired),
    Response {
        status: u16,
        bytes: usize,
        replay: bool,
    },
    TcpClosed {
        sent: u64,
        received: u64,
    },
    RecordingFull,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub cursor: u64,
    pub request_id: u64,
    pub unix_ms: i64,
    pub event: Event,
}

#[derive(Clone)]
pub struct FaultControl {
    inner: Arc<Mutex<State>>,
    pub(crate) partition: watch::Sender<u64>,
    replay_order: watch::Sender<VecDeque<u64>>,
}

/// At most one place per active HTTP connection. Dropping a cancelled or
/// failed upload withdraws its own place without advancing the cassette.
pub(crate) struct ReplayTurn {
    id: u64,
    queue: watch::Sender<VecDeque<u64>>,
}

impl ReplayTurn {
    pub async fn wait(&self) -> io::Result<()> {
        self.queue
            .subscribe()
            .wait_for(|waiting| waiting.front() == Some(&self.id))
            .await
            .map_err(io::Error::other)?;
        Ok(())
    }
}

impl Drop for ReplayTurn {
    fn drop(&mut self) {
        self.queue
            .send_modify(|waiting| waiting.retain(|&id| id != self.id));
    }
}

struct State {
    clock: VirtualClock,
    rng: ChaCha8Rng,
    next_id: u64,
    cursor: u64,
    history: VecDeque<TimelineEvent>,
    offline: bool,
    delay: Option<(u64, u64)>,
    probability: f64,
    rules: Vec<Fault>,
    mode: Mode,
}

pub(crate) enum Mode {
    Tcp,
    Http,
    Recording(Recorder),
    Replay(Cassette, usize),
}

pub(crate) enum Action {
    Close,
    Override(u16, String),
    Forward,
    Replay(ReplayTurn),
}

pub(crate) struct Decision {
    pub id: u64,
    pub delay: u64,
    pub action: Action,
}

impl State {
    fn log(&mut self, request_id: u64, event: Event) {
        self.cursor += 1;
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(TimelineEvent {
            cursor: self.cursor,
            request_id,
            unix_ms: self.clock.now(),
            event,
        });
    }

    fn clear(&mut self) {
        self.offline = false;
        self.rules.clear();
        self.probability = 0.0;
        self.delay = None;
    }
}

impl FaultControl {
    pub(crate) fn new(seed: u64, clock: VirtualClock, mode: Mode) -> Self {
        Self {
            inner: Arc::new(Mutex::new(State {
                clock,
                rng: ChaCha8Rng::seed_from_u64(seed),
                next_id: 0,
                cursor: 0,
                history: VecDeque::new(),
                offline: false,
                delay: None,
                probability: 0.,
                rules: Vec::new(),
                mode,
            })),
            partition: watch::channel(0).0,
            replay_order: watch::channel(VecDeque::new()).0,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Network rules replace their prior setting. HTTP rules run in arm order.
    pub fn arm(&self, fault: Fault) -> io::Result<()> {
        let mut s = self.state();
        match &fault {
            Fault::Offline => {
                s.offline = true;
                s.log(0, Event::Fault(Fired::Offline));
                self.partition
                    .send_modify(|generation| *generation = generation.wrapping_add(1));
            }
            Fault::Reconnect => {
                s.offline = false;
                s.log(0, Event::Fault(Fired::Reconnect));
            }
            Fault::Delay { min_ms, max_ms } if min_ms <= max_ms && *max_ms <= 30_000 => {
                s.delay = Some((*min_ms, *max_ms));
            }
            Fault::DropRate { probability } if (0.0..=1.0).contains(probability) => {
                s.probability = *probability;
            }
            Fault::DropAfterCommit {
                path_prefix,
                method,
                count,
            } if *count > 0
                && method.len() <= 32
                && hyper::Method::from_bytes(method.as_bytes()).is_ok()
                && valid_prefix(path_prefix)
                && matches!(s.mode, Mode::Http | Mode::Recording(_))
                && s.rules.len() < RULES =>
            {
                s.rules.push(fault);
            }
            Fault::StatusOverride {
                path_prefix,
                status,
                body,
            } if valid_prefix(path_prefix)
                && (200..=599).contains(status)
                && body.len() <= BODY_LIMIT
                && !matches!(s.mode, Mode::Tcp)
                && s.rules.len() < RULES =>
            {
                s.rules.push(fault);
            }
            _ => return Err(invalid("invalid or unsupported fault or too many rules")),
        }
        Ok(())
    }

    pub fn clear(&self) {
        self.state().clear();
    }

    /// A gap before the first returned cursor indicates evicted history.
    pub fn events_after(&self, cursor: u64) -> Vec<TimelineEvent> {
        self.state()
            .history
            .iter()
            .filter(|e| e.cursor > cursor)
            .cloned()
            .collect()
    }

    pub fn timeline_digest(&self) -> io::Result<String> {
        let bytes = serde_json::to_vec(&self.events_after(0))?;
        Ok(Sha256Digest::of(&bytes).to_string())
    }

    pub fn start_recording(&self) -> io::Result<()> {
        let mut s = self.state();
        if !matches!(s.mode, Mode::Http) {
            return Err(invalid("expected live HTTP mode"));
        }
        s.mode = Mode::Recording(Recorder::default());
        Ok(())
    }

    pub fn cassette(&self) -> io::Result<Cassette> {
        match &self.state().mode {
            Mode::Recording(recorder) => recorder.finish(),
            _ => Err(invalid("recording is not active")),
        }
    }

    pub(crate) fn begin(&self, method: &str, path: &str) -> Decision {
        let mut s = self.state();
        s.next_id += 1;
        let id = s.next_id;
        s.log(
            id,
            Event::Request {
                method: method.chars().take(32).collect(),
                path: crate::cassette::safe_path(path)
                    .chars()
                    .take(1024)
                    .collect(),
            },
        );
        let probability = s.probability;
        if s.offline || s.rng.random_bool(probability) {
            let reason = if s.offline {
                Fired::Offline
            } else {
                Fired::DropRate
            };
            s.log(id, Event::Fault(reason));
            return Decision {
                id,
                delay: 0,
                action: Action::Close,
            };
        }
        let mut delay = 0;
        if let Some((min, max)) = s.delay {
            delay = s.rng.random_range(min..=max);
            s.log(id, Event::Fault(Fired::Delay(delay)));
        }
        let override_response = s.rules.iter().find_map(|rule| match rule {
            Fault::StatusOverride {
                path_prefix,
                status,
                body,
            } if path.starts_with(path_prefix) => Some((*status, body.clone())),
            _ => None,
        });
        let action = if let Some((status, body)) = override_response {
            s.log(id, Event::Fault(Fired::StatusOverride(status)));
            Action::Override(status, body)
        } else if matches!(s.mode, Mode::Replay(..)) {
            // Register under the same lock as request ID allocation, even
            // when connections are served on different runtime threads.
            self.replay_order
                .send_modify(|waiting| waiting.push_back(id));
            Action::Replay(ReplayTurn {
                id,
                queue: self.replay_order.clone(),
            })
        } else {
            Action::Forward
        };
        Decision { id, delay, action }
    }

    pub(crate) fn replay(&self, request: &Request<Bytes>) -> io::Result<Response<Full<Bytes>>> {
        if let Mode::Replay(cassette, index) = &mut self.state().mode {
            let res = cassette.replay(*index, request)?;
            *index += 1;
            Ok(res)
        } else {
            Err(invalid("expected replay mode"))
        }
    }

    pub(crate) fn log(&self, id: u64, event: Event) {
        self.state().log(id, event);
    }

    /// Only a complete upstream response consumes a commit-drop rule.
    pub(crate) fn received(
        &self,
        id: u64,
        request: &Request<Bytes>,
        response: &Response<Bytes>,
        upstream: bool,
    ) -> bool {
        let mut s = self.state();
        if let Mode::Recording(recorder) = &mut s.mode
            && !recorder.record(id, request, response)
        {
            s.log(id, Event::RecordingFull);
        }
        s.log(
            id,
            Event::Response {
                status: response.status().as_u16(),
                bytes: response.body().len(),
                replay: false,
            },
        );
        if !upstream || !response.status().is_success() {
            return false;
        }
        for i in 0..s.rules.len() {
            if let Fault::DropAfterCommit {
                path_prefix,
                method,
                count,
            } = &mut s.rules[i]
                && request.uri().path().starts_with(path_prefix.as_str())
                && request.method().as_str() == method
            {
                *count -= 1;
                if *count == 0 {
                    s.rules.remove(i);
                }
                s.log(id, Event::Fault(Fired::DropAfterCommit));
                return true;
            }
        }
        false
    }
}

fn valid_prefix(prefix: &str) -> bool {
    prefix.starts_with('/') && prefix.len() <= 4096 && !prefix.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn only_successful_upstream_responses_consume_commit_drops() {
        let control = FaultControl::new(1, VirtualClock::new(0), Mode::Http);
        control
            .arm(Fault::DropAfterCommit {
                method: "POST".into(),
                path_prefix: "/".into(),
                count: 1,
            })
            .unwrap();
        let request = Request::post("/").body(Bytes::new()).unwrap();
        for (id, status) in [302, 404, 503, 201, 204].into_iter().enumerate() {
            let response = Response::builder()
                .status(status)
                .body(Bytes::new())
                .unwrap();
            assert_eq!(
                control.received(id as u64, &request, &response, true),
                status == 201
            );
        }
    }

    fn schedule(seed: u64) -> (Vec<u8>, String) {
        let clock = VirtualClock::new(10);
        let control = FaultControl::new(seed, clock.clone(), Mode::Http);
        control
            .arm(Fault::Delay {
                min_ms: 1,
                max_ms: 30,
            })
            .unwrap();
        control.arm(Fault::DropRate { probability: 0.25 }).unwrap();
        control
            .arm(Fault::StatusOverride {
                path_prefix: "/reject".into(),
                status: 503,
                body: String::new(),
            })
            .unwrap();
        control
            .arm(Fault::DropAfterCommit {
                path_prefix: "/ok".into(),
                method: "POST".into(),
                count: 3,
            })
            .unwrap();
        let request = Request::post("/ok").body(Bytes::new()).unwrap();
        let response = Response::new(Bytes::new());
        for i in 0..24 {
            if i == 8 {
                control.arm(Fault::Offline).unwrap();
            }
            if i == 10 {
                control.arm(Fault::Reconnect).unwrap();
            }
            let action = control.begin("POST", if i % 3 == 0 { "/reject" } else { "/ok" });
            clock.advance(std::time::Duration::from_millis(action.delay));
            match action.action {
                Action::Forward => {
                    control.received(action.id, &request, &response, true);
                }
                Action::Override(status, _) => control.log(
                    action.id,
                    Event::Response {
                        status,
                        bytes: 0,
                        replay: false,
                    },
                ),
                Action::Close => (),
                Action::Replay(_) => unreachable!(),
            }
            clock.tick();
        }
        let bytes = serde_json::to_vec(&control.events_after(0)).unwrap();
        (bytes, control.timeline_digest().unwrap())
    }

    #[test]
    fn randomized_128_seeds_reproduce_every_event_and_digest() {
        let mut rng = ChaCha8Rng::seed_from_u64(0xface_feed_f00d);
        let mut distinct = HashSet::new();
        for _ in 0..128 {
            let seed = rng.random();
            let run = schedule(seed);
            assert_eq!(run, schedule(seed), "seed {seed}");
            distinct.insert(run.1);
        }
        assert_eq!(distinct.len(), 128);
    }

    #[test]
    fn rule_capacity_rejects_one_more_and_recovers_after_consumption() {
        let h = FaultControl::new(91, VirtualClock::new(0), Mode::Http);
        let rule = Fault::DropAfterCommit {
            path_prefix: "/pay".into(),
            method: "POST".into(),
            count: 1,
        };
        for _ in 0..RULES {
            h.arm(rule.clone()).unwrap();
        }
        assert!(h.arm(rule.clone()).is_err());
        let req = Request::post("/pay").body(Bytes::new()).unwrap();
        let res = Response::new(Bytes::new());
        assert!(h.received(h.begin("POST", "/pay").id, &req, &res, true));
        h.arm(rule.clone()).unwrap();
        assert!(h.arm(rule).is_err());
        for _ in 0..RULES {
            assert!(h.received(h.begin("POST", "/pay").id, &req, &res, true));
        }
        assert!(!h.received(h.begin("POST", "/pay").id, &req, &res, true));
    }

    #[test]
    fn cursor_eviction_and_invalid_rules() {
        let h = FaultControl::new(42, VirtualClock::new(0), Mode::Tcp);
        assert!(
            h.arm(Fault::DropRate {
                probability: f64::NAN
            })
            .is_err()
        );
        assert!(
            h.arm(Fault::Delay {
                min_ms: 10,
                max_ms: 9
            })
            .is_err()
        );
        for _ in 0..HISTORY + 10 {
            h.begin("TCP", "/");
        }
        let events = h.events_after(0);
        assert_eq!(events.len(), HISTORY);
        assert_eq!(events[0].cursor, 11);
        assert_eq!(h.events_after(HISTORY as u64).len(), 10);
    }
}
