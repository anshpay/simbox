//! The reader and writer must both be able to leave a stalled pipe on shutdown.
use super::{Shutdown, TICK, WRITE_TIMEOUT};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{FileType, OFlags, fcntl_getfl, fcntl_setfl, fstat},
    io::Errno,
};
use serde_json::Value;
use std::{
    io::{self, BufWriter, Read, Stdin, Stdout, Write},
    os::fd::AsFd,
    sync::Arc,
    time::Instant,
};

pub(super) struct Stream<F: AsFd> {
    fd: F,
    flags: OFlags,
    pipe: bool,
    shutdown: Arc<Shutdown>,
}

impl<F: AsFd> Stream<F> {
    pub(super) fn new(fd: F, shutdown: Arc<Shutdown>) -> io::Result<Self> {
        let kind = FileType::from_raw_mode(fstat(&fd)?.st_mode);
        let flags = fcntl_getfl(&fd)?;
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)?;
        Ok(Self {
            fd,
            flags,
            pipe: kind.is_fifo() || kind.is_socket(),
            shutdown,
        })
    }

    fn wait(&self, events: PollFlags, timeout: Timespec) -> io::Result<PollFlags> {
        let mut fds = [PollFd::new(&self.fd, events)];
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) => Ok(fds[0].revents()),
            Err(Errno::INTR) => Ok(PollFlags::empty()),
            Err(e) => Err(e.into()),
        }
    }
}

impl<F: AsFd> Drop for Stream<F> {
    fn drop(&mut self) {
        let _ = fcntl_setfl(&self.fd, self.flags);
    }
}

const POLL_TIMEOUT: Timespec = Timespec {
    tv_sec: 0,
    tv_nsec: TICK.as_nanos() as _,
};

impl Read for Stream<Stdin> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while !self.shutdown.stopped() {
            match rustix::io::read(&self.fd, &mut *buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    self.wait(PollFlags::IN, POLL_TIMEOUT)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(0)
    }
}

impl Stream<Stdout> {
    // Detect a disconnected peer even during a long command with no output.
    pub(super) fn check(&self) -> io::Result<()> {
        // Darwin needs a write filter to report a disconnected reader.
        // A full pipe is still connected, so only terminal flags are errors.
        if self.pipe
            && self
                .wait(PollFlags::OUT, Timespec::default())?
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
        {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }

    pub(super) fn reply(&self, reply: &Value) -> io::Result<()> {
        // Bypass stdout's global line buffer. It could retain a partial frame
        // and try to flush it again at process exit after a timeout.
        let mut writer = BufWriter::new(Frame {
            output: self,
            deadline: Instant::now() + WRITE_TIMEOUT,
        });
        serde_json::to_writer(&mut writer, reply)?;
        writer.write_all(b"\n")?;
        writer.flush()
    }
}

struct Frame<'a> {
    output: &'a Stream<Stdout>,
    deadline: Instant,
}

impl Write for Frame<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        while !self.output.shutdown.stopped() {
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MCP stdout deadline exceeded",
                ));
            }
            match rustix::io::write(&self.output.fd, buf) {
                Ok(n) => return Ok(n),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) => {
                    self.output.wait(PollFlags::OUT, POLL_TIMEOUT)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::ErrorKind::ConnectionAborted.into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
