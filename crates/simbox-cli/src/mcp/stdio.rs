//! Keep session effects and writes serialized while still reading cancellations.
mod transport;
use super::{Client, MAX_LINE, envelope, error};
use serde_json::Value;
use std::{
    io::{self, BufRead, BufReader, Read},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel},
    },
    thread,
    time::{Duration, Instant},
};
use transport::Stream;

const TICK: Duration = Duration::from_millis(20);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Default)]
struct Shutdown {
    stopped: AtomicBool,
    active: Mutex<Weak<AtomicBool>>,
}

impl Shutdown {
    fn stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    fn abort(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(flag) = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .upgrade()
        {
            flag.store(true, Ordering::Relaxed);
        }
    }

    fn begin(&self, flag: &Arc<AtomicBool>) -> bool {
        // Publish the flag before testing shutdown. A concurrent failure
        // either observes the active request or prevents its dispatch.
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = Arc::downgrade(flag);
        !self.stopped() && !flag.load(Ordering::Relaxed)
    }
}

fn read_frame(input: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<usize> {
    line.clear();
    let n = input.by_ref().take(MAX_LINE + 2).read_until(b'\n', line)?;
    // Count only content bytes. Preserve the wire count so blank frames
    // are distinguishable from EOF, including an empty CRLF frame.
    if line.ends_with(b"\n") {
        line.pop();
        if line.ends_with(b"\r") {
            line.pop();
        }
    } else if n as u64 > MAX_LINE {
        // skip_until consumes the reader's existing chunks without appending
        // any part of the oversized tail to our request buffer.
        input.skip_until(b'\n')?;
    }
    Ok(n)
}

enum Message {
    Request(Value, Arc<AtomicBool>),
    Error(Value),
}

#[derive(Default)]
struct Pending(Vec<(Value, Weak<AtomicBool>)>);

impl Pending {
    fn next(
        &mut self,
        input: &mut impl BufRead,
        line: &mut Vec<u8>,
    ) -> io::Result<Option<Message>> {
        while read_frame(input, line)? != 0 {
            if let Some(message) = self.decode(line) {
                return Ok(Some(message));
            }
        }
        Ok(None)
    }

    fn decode(&mut self, line: &[u8]) -> Option<Message> {
        if line.len() as u64 > MAX_LINE {
            return Some(Message::Error(error(
                &Value::Null,
                -32600,
                "Request exceeds 1 MiB",
            )));
        }
        if std::str::from_utf8(line).is_ok_and(|s| s.trim().is_empty()) {
            return None;
        }
        let req = match simbox_verify::parse_json(line) {
            Ok(req) => req,
            Err(simbox_verify::Error::Invalid(message)) => {
                return Some(Message::Error(error(&Value::Null, -32600, &message)));
            }
            Err(_) => return Some(Message::Error(error(&Value::Null, -32700, "Parse error"))),
        };
        self.0.retain(|(_, flag)| flag.strong_count() > 0);
        if req["jsonrpc"] == "2.0"
            && req["method"] == "notifications/cancelled"
            && req.get("id").is_none()
        {
            let target = &req["params"]["requestId"];
            for (id, flag) in &self.0 {
                if id == target
                    && let Some(flag) = flag.upgrade()
                {
                    flag.store(true, Ordering::Relaxed);
                }
            }
            return None;
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let id = &req["id"];
        if req["method"] == "tools/call"
            && (id.is_string() || id.is_i64() || id.is_u64())
            && matches!(
                req["params"]["name"].as_str(),
                Some(
                    "simbox_equiv"
                        | "simbox_shrink"
                        | "simbox_verify"
                        | "simbox_bisect"
                        | "simbox_discover"
                        | "driver_route"
                        | "driver_devices"
                        | "driver_capture"
                        | "driver_restore"
                        | "driver_teardown"
                        | "driver_reconcile"
                )
            )
        {
            self.0.push((id.clone(), Arc::downgrade(&cancelled)));
        }
        Some(Message::Request(req, cancelled))
    }
}

struct Reply {
    value: Value,
    written: Option<SyncSender<()>>,
}

fn write_replies(
    output: &Stream<io::Stdout>,
    rx: Receiver<Reply>,
    shutdown: &Shutdown,
) -> io::Result<()> {
    while !shutdown.stopped() {
        match rx.recv_timeout(TICK) {
            Ok(reply) => {
                output.reply(&reply.value)?;
                if let Some(ack) = reply.written {
                    let _ = ack.try_send(());
                }
            }
            Err(RecvTimeoutError::Timeout) => output.check()?,
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

fn read_requests(
    tx: SyncSender<Message>,
    replies: SyncSender<Reply>,
    shutdown: &Shutdown,
    mut pending: Pending,
    input: &mut impl BufRead,
    mut line: Vec<u8>,
) -> io::Result<()> {
    while let Some(message) = pending.next(input, &mut line)? {
        if shutdown.stopped() {
            break;
        }
        let value = match tx.try_send(message) {
            Ok(()) => continue,
            Err(TrySendError::Disconnected(_)) => break,
            Err(TrySendError::Full(Message::Error(reply))) => reply,
            Err(TrySendError::Full(Message::Request(req, _))) => match envelope(&req) {
                Err(invalid) => invalid,
                Ok(_) if req.get("id").is_none() => continue,
                Ok(_) => error(&req["id"], -32000, "MCP request queue full"),
            },
        };
        // A large ID can fill the stdout pipe. Never wait for output here.
        if replies
            .try_send(Reply {
                value,
                written: None,
            })
            .is_err()
        {
            return Err(io::Error::other("MCP reply queue unavailable"));
        }
    }
    Ok(())
}

// Only the executor waits for delivery. Do not dispatch another mutation
// until the writer has confirmed the preceding reply in full.
fn deliver(replies: &SyncSender<Reply>, value: Value, shutdown: &Shutdown) -> io::Result<()> {
    let deadline = Instant::now() + WRITE_TIMEOUT;
    let (written, ack) = sync_channel(1);
    let mut reply = Reply {
        value,
        written: Some(written),
    };
    while !shutdown.stopped() {
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match replies.try_send(reply) {
            Ok(()) => {
                return ack
                    .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                    .map_err(|err| match err {
                        RecvTimeoutError::Timeout => io::ErrorKind::TimedOut.into(),
                        RecvTimeoutError::Disconnected => io::ErrorKind::BrokenPipe.into(),
                    });
            }
            Err(TrySendError::Disconnected(_)) => break,
            Err(TrySendError::Full(unsent)) => reply = unsent,
        }
        thread::sleep(TICK);
    }
    Err(io::ErrorKind::ConnectionAborted.into())
}

fn handle(client: &mut Client, message: Message, shutdown: &Shutdown) -> Option<Value> {
    match message {
        Message::Error(reply) => Some(reply),
        Message::Request(req, cancelled) => {
            if !shutdown.begin(&cancelled) {
                return None;
            }
            let reply = simbox_verify::with_cancellation(cancelled.clone(), || client.respond(req));
            // MCP cancellations have no response, even if the tool finished
            // while its cancellation was being delivered.
            reply.filter(|_| !cancelled.load(Ordering::Relaxed))
        }
    }
}

pub fn serve() -> io::Result<()> {
    let shutdown = Arc::new(Shutdown::default());
    // stdin and stdout can share a file description. Keep both guards here
    // so input EOF cannot restore blocking mode under the writer. Drop them
    // in reverse order only after both scoped threads have finished.
    let mut input = BufReader::new(Stream::new(io::stdin(), shutdown.clone())?);
    let output = Stream::new(io::stdout(), shutdown.clone())?;
    // Monitor stdout from startup, including while the client holds stdin
    // open before the first tool call or sends an incomplete frame.
    thread::scope(|scope| {
        let (replies, outgoing) = sync_channel(4);
        let writer = thread::Builder::new().spawn_scoped(scope, || {
            write_replies(&output, outgoing, &shutdown).inspect_err(|_| shutdown.abort())
        })?;
        let result =
            session(&mut input, &output, &replies, &shutdown).inspect_err(|_| shutdown.abort());
        drop(replies);
        let write = writer
            .join()
            .map_err(|_| io::Error::other("MCP output thread failed"))?;
        result.and(write)
    })
}

fn session(
    input: &mut (impl BufRead + Send),
    output: &Stream<io::Stdout>,
    replies: &SyncSender<Reply>,
    shutdown: &Shutdown,
) -> io::Result<()> {
    let mut client = Client::default();
    let mut pending = Pending::default();
    let mut line = Vec::with_capacity(MAX_LINE as usize + 2);
    // Handshake and discovery of tool schemas cannot launch commands. Do
    // not charge them against admission when clients pipeline their startup.
    let first = loop {
        let Some(message) = pending.next(input, &mut line)? else {
            return Ok(());
        };
        if client.ready
            && matches!(&message, Message::Request(req, _) if req["method"] == "tools/call")
        {
            break message;
        }
        if let Some(reply) = handle(&mut client, message, shutdown) {
            deliver(replies, reply, shutdown)?;
        }
    };

    // Transfer the first request's flag with the reader before executing it.
    let (tx, rx) = sync_channel(4);
    thread::scope(|scope| {
        let admission = replies.clone();
        let reader = thread::Builder::new().spawn_scoped(scope, || {
            read_requests(tx, admission, shutdown, pending, input, line)
                .inspect_err(|_| shutdown.abort())
        })?;
        let execute = || {
            for message in std::iter::once(first).chain(rx) {
                if shutdown.stopped() {
                    break;
                }
                output.check()?;
                if let Some(reply) = handle(&mut client, message, shutdown) {
                    deliver(replies, reply, shutdown)?;
                }
            }
            Ok(())
        };
        let result = execute().inspect_err(|_| shutdown.abort());
        let read = reader
            .join()
            .map_err(|_| io::Error::other("MCP input thread failed"))?;
        read.and(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_storage_is_bounded_through_newline_or_eof() -> io::Result<()> {
        for tail in [b"".as_slice(), b"\nnext\n"] {
            let mut input =
                BufReader::with_capacity(3571, io::repeat(b'x').take(50 * MAX_LINE).chain(tail));
            let mut line = Vec::with_capacity(MAX_LINE as usize + 2);
            let capacity = line.capacity();
            assert_eq!(read_frame(&mut input, &mut line)? as u64, MAX_LINE + 2);
            assert_eq!(line.capacity(), capacity);
            read_frame(&mut input, &mut line)?;
            assert_eq!(
                line,
                if tail.is_empty() {
                    b"".as_slice()
                } else {
                    b"next"
                }
            );
        }
        Ok(())
    }

    #[test]
    fn request_limit_counts_content_bytes_for_lf_crlf_and_eof() -> io::Result<()> {
        for delimiter in [b"".as_slice(), b"\n", b"\r\n"] {
            for len in [MAX_LINE, MAX_LINE + 1] {
                let mut frame = br#"{"jsonrpc":"2.0","method":"ping","id":1}"#.to_vec();
                frame.resize(len as usize, b' ');
                frame.extend_from_slice(delimiter);
                if !delimiter.is_empty() {
                    frame.extend_from_slice(b"next\n");
                }
                let mut input = frame.as_slice();
                let mut line = Vec::new();
                assert_ne!(read_frame(&mut input, &mut line)?, 0);
                let message = Pending::default().decode(&line);
                if len == MAX_LINE {
                    assert!(matches!(message, Some(Message::Request(req, _)) if req["id"] == 1));
                } else {
                    assert!(
                        matches!(message, Some(Message::Error(reply)) if reply["error"]["code"] == -32600)
                    );
                }
                read_frame(&mut input, &mut line)?;
                assert_eq!(
                    line,
                    if delimiter.is_empty() {
                        b"".as_slice()
                    } else {
                        b"next"
                    }
                );
            }
        }
        Ok(())
    }

    #[test]
    fn cancellation_matches_only_live_typed_ids_and_valid_notifications() {
        let mut pending = Pending::default();
        let Some(Message::Request(_, flag)) = pending.decode(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"simbox_equiv"}}"#,
        ) else {
            panic!("missing request")
        };
        pending.decode(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"1"}}"#,
        );
        pending.decode(br#"{"jsonrpc":"2.0","id":2,"method":"notifications/cancelled","params":{"requestId":1}}"#);
        assert!(!flag.load(Ordering::Relaxed));
        pending.decode(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        );
        assert!(flag.load(Ordering::Relaxed));
        drop(flag);
        pending.decode(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        );
        assert!(pending.0.is_empty());
    }
}
