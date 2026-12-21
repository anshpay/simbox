//! Keep session effects and writes serialized while still reading cancellations.
use super::{Client, MAX_LINE, error};
use serde_json::Value;
use std::{
    io::{self, BufRead, Read, Write},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc::{SyncSender, TrySendError, sync_channel},
    },
    thread,
};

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
    fn next(&mut self, line: &mut Vec<u8>) -> io::Result<Option<Message>> {
        let mut input = io::stdin().lock();
        while read_frame(&mut input, line)? != 0 {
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

fn write_reply(reply: &Value) -> io::Result<()> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, reply)?;
    output.write_all(b"\n")?;
    output.flush()
}

fn read_requests(
    tx: SyncSender<Message>,
    replies: SyncSender<Value>,
    aborted: Arc<AtomicBool>,
    mut pending: Pending,
    mut line: Vec<u8>,
) -> io::Result<()> {
    while let Some(message) = pending.next(&mut line)? {
        let reply = match tx.try_send(message) {
            Ok(()) => continue,
            Err(TrySendError::Disconnected(_)) => break,
            Err(TrySendError::Full(Message::Error(reply))) => reply,
            Err(TrySendError::Full(Message::Request(req, _))) => {
                // Never respond to a notification. Cancellation has already
                // been dispatched by decode, independently of admission.
                let Some(id) = req.get("id") else { continue };
                error(id, -32000, "MCP request queue full")
            }
        };
        // Even one long ID can fill the stdout pipe. Never wait for output
        // here. If both queues fill, abort the session and its pending work
        // instead of accumulating unbounded replies or losing cancellations.
        if replies.try_send(reply).is_err() {
            aborted.store(true, Ordering::Release);
            for (_, flag) in &pending.0 {
                if let Some(flag) = flag.upgrade() {
                    flag.store(true, Ordering::Relaxed);
                }
            }
            return Err(io::Error::other("MCP reply queue unavailable"));
        }
    }
    Ok(())
}

fn handle(client: &mut Client, message: Message) -> Option<Value> {
    match message {
        Message::Error(reply) => Some(reply),
        Message::Request(req, cancelled) => {
            if cancelled.load(Ordering::Relaxed) {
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
    let mut client = Client::default();
    let mut pending = Pending::default();
    let mut line = Vec::with_capacity(MAX_LINE as usize + 2);
    // Handshake and discovery of tool schemas cannot launch commands. Do
    // not charge them against admission when clients pipeline their startup.
    let first = loop {
        let Some(message) = pending.next(&mut line)? else {
            return Ok(());
        };
        if client.ready
            && matches!(&message, Message::Request(req, _) if req["method"] == "tools/call")
        {
            break message;
        }
        if let Some(reply) = handle(&mut client, message) {
            write_reply(&reply)?;
        }
    };

    // Transfer the first request's flag with the reader before executing it.
    let (tx, rx) = sync_channel(4);
    let (replies, output) = sync_channel(4);
    let writer = thread::Builder::new().spawn(move || {
        for reply in output {
            write_reply(&reply)?;
        }
        Ok::<_, io::Error>(())
    })?;
    let admission = replies.clone();
    let aborted = Arc::new(AtomicBool::new(false));
    let abort = aborted.clone();
    let reader =
        thread::Builder::new().spawn(move || read_requests(tx, admission, abort, pending, line))?;
    for message in std::iter::once(first).chain(rx) {
        if aborted.load(Ordering::Acquire) {
            break;
        }
        if let Some(reply) = handle(&mut client, message)
            && replies.send(reply).is_err()
        {
            break;
        }
    }
    drop(replies);
    writer
        .join()
        .map_err(|_| io::Error::other("MCP output thread failed"))??;
    reader
        .join()
        .map_err(|_| io::Error::other("MCP input thread failed"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufReader;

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
