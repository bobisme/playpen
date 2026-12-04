//! Supervisor-owned, best-effort lifecycle notifications on a caller's pipe.
//!
//! The pipe is nonblocking, so the supervisor never waits for the reader
//! while the command runs. A record the pipe cannot take now waits in a
//! queue, oldest first, and goes out as the reader makes room: the
//! supervisor's event loop polls the pipe for room while records wait
//! ([`EventPipe::backlog`], [`EventPipe::flush`]). Every write is of whole
//! records and at most `PIPE_BUF` bytes, so it is atomic: a record is never
//! split, and a reader never sees part of one.
//!
//! The stream is closed, with the records still queued lost, when the queue
//! would pass [`QUEUE_LIMIT`] bytes, when a write fails other than for a full
//! pipe (the reader has gone), and after the `terminal` record, which waits
//! at most [`DRAIN_LIMIT`] for the reader to take what is left.
use std::cell::{Cell, Ref, RefCell};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{ErrorKind, Write as _};
use std::os::fd::{AsFd as _, FromRawFd as _, RawFd};
use std::os::unix::fs::FileTypeExt as _;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use serde_json::{Value, json};

use crate::report::Report;

/// The most bytes of records that wait for the reader. A run makes at most
/// 4096 `denied` records (four drop record sets of 1024) and a few
/// lifecycle records, each under 256 bytes; all of them fit, so a reader
/// that is slow, or stops for a while, loses nothing while the command runs.
pub(super) const QUEUE_LIMIT: usize = 1 << 20;

/// How long the `terminal` record waits for the reader to take the records
/// still queued. A reader that takes nothing for this long after the run
/// gets the end of the stream (EOF) without them, and playpen exits.
pub(super) const DRAIN_LIMIT: Duration = Duration::from_secs(5);

/// The open stream: the pipe and the records it has not taken yet.
struct Stream {
    file: File,
    queue: VecDeque<String>,
    /// Bytes in `queue`.
    queued: usize,
}

impl Stream {
    /// Writes queued records, oldest first, as many whole ones in each write
    /// as fit in `PIPE_BUF`, until the queue is empty or the pipe is full.
    /// False when the stream must close: the write failed, or was short.
    fn flush(&mut self) -> bool {
        let mut batch = Vec::with_capacity(libc::PIPE_BUF);
        while !self.queue.is_empty() {
            batch.clear();
            let mut records = 0;
            for r in &self.queue {
                if batch.len() + r.len() > libc::PIPE_BUF {
                    break;
                }
                batch.extend_from_slice(r.as_bytes());
                records += 1;
            }
            // A nonblocking write of at most PIPE_BUF bytes to a pipe takes
            // all of them or fails with EAGAIN; a short count is not
            // expected, and the stream is closed rather than split a record.
            match self.file.write(&batch) {
                Ok(n) if n == batch.len() => {
                    for r in self.queue.drain(..records) {
                        self.queued -= r.len();
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return true,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Ok(_) | Err(_) => return false,
            }
        }
        true
    }
}

pub(super) struct EventPipe {
    stream: RefCell<Option<Stream>>,
    sequence: Cell<u32>,
    /// [`QUEUE_LIMIT`]; smaller in tests.
    limit: usize,
}

impl EventPipe {
    pub(super) fn open(fd: Option<RawFd>) -> Result<Self, String> {
        let stream = fd.map(Self::take_writer).transpose()?.map(|file| Stream {
            file,
            queue: VecDeque::new(),
            queued: 0,
        });
        Ok(Self {
            stream: RefCell::new(stream),
            sequence: Cell::new(0),
            limit: QUEUE_LIMIT,
        })
    }

    fn take_writer(fd: RawFd) -> Result<File, String> {
        // SAFETY: F_GETFD checks an integer without dereferencing memory.
        if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
            return Err("--events-fd requires an inherited writable pipe above stderr".into());
        }
        // SAFETY: the single-threaded CLI takes ownership of the validated,
        // caller-supplied descriptor before opening report or helper files.
        let file = unsafe { File::from_raw_fd(fd) };
        let flags =
            OFlag::from_bits_retain(fcntl(&file, FcntlArg::F_GETFL).map_err(|e| e.to_string())?);
        if !file
            .metadata()
            .map_err(|e| e.to_string())?
            .file_type()
            .is_fifo()
            || flags & OFlag::O_ACCMODE != OFlag::O_WRONLY
        {
            return Err(format!(
                "--events-fd requires the write end of a pipe; to write the records to a file, give it a pipe to cat: {fd}> >(cat > events.jsonl)"
            ));
        }
        fcntl(&file, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC)).map_err(|e| e.to_string())?;
        fcntl(&file, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).map_err(|e| e.to_string())?;
        Ok(file)
    }

    pub(super) fn close(&self) {
        self.stream.borrow_mut().take();
    }

    /// The pipe, while records wait for room in it: the event loop polls it
    /// for `POLLOUT` and then calls [`EventPipe::flush`].
    pub(super) fn backlog(&self) -> Option<Ref<'_, File>> {
        Ref::filter_map(self.stream.borrow(), |s| {
            s.as_ref().filter(|s| !s.queue.is_empty()).map(|s| &s.file)
        })
        .ok()
    }

    /// Writes what the pipe takes of the queued records; never waits.
    pub(super) fn flush(&self) {
        let mut slot = self.stream.borrow_mut();
        if slot.as_mut().is_some_and(|s| !s.flush()) {
            slot.take();
        }
    }

    pub(super) fn send(&self, event: &str, details: &Value) {
        let mut slot = self.stream.borrow_mut();
        let Some(stream) = slot.as_mut() else { return };
        let seq = self.sequence.get() + 1;
        self.sequence.set(seq);
        let mut record = json!({"version":1,"seq":seq,"event":event,"details":details}).to_string();
        record.push('\n');
        // All fields are internal enums, small integers, or (`denied`) a parsed
        // address and a protocol name, so a record is far below PIPE_BUF.
        // One that is not, or one past the queue's limit, ends the stream:
        // the reader sees the records before it and then EOF, with no
        // `terminal` record.
        if record.len() > libc::PIPE_BUF || stream.queued + record.len() > self.limit {
            slot.take();
            return;
        }
        stream.queued += record.len();
        stream.queue.push_back(record);
        if !stream.flush() {
            slot.take();
        }
    }

    /// Sends the `terminal` record, waits at most [`DRAIN_LIMIT`] for the
    /// reader to take every queued record, and closes the stream.
    pub(super) fn terminal(&self, r: &Report) {
        self.send(
            "terminal",
            &json!({"outcome":r.outcome,"startup_evidence":r.startup_evidence,
            "child_exit":r.exit_code,"signal":r.signal,"wrapper_exit":r.playpen_exit_status,
            "drop_assertion":r.drop_assertion}),
        );
        self.drain(DRAIN_LIMIT);
    }

    /// Writes the queued records as the reader makes room, until none is
    /// left or `limit` has passed, and closes the stream.
    fn drain(&self, limit: Duration) {
        let deadline = Instant::now() + limit;
        let mut slot = self.stream.borrow_mut();
        while let Some(stream) = slot.as_mut() {
            if !stream.flush() || stream.queue.is_empty() {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let ms = u16::try_from(left.as_millis().clamp(1, 10_000)).unwrap_or(10_000);
            let mut fds = [PollFd::new(stream.file.as_fd(), PollFlags::POLLOUT)];
            match poll(&mut fds, PollTimeout::from(ms)) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(_) => break,
            }
        }
        slot.take();
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::{AsRawFd as _, IntoRawFd as _};

    use nix::unistd::pipe2;

    use super::*;

    /// A pipe of one page whose write end an [`EventPipe`] owns; the
    /// caller gets the read end.
    fn pipe_pair(limit: usize) -> (EventPipe, File) {
        let (r, w) = pipe2(OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("pipe: {e}"));
        // SAFETY: F_SETPIPE_SZ takes an integer and touches no memory of ours.
        let size = unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETPIPE_SZ, 4096) };
        assert_eq!(size, 4096, "{}", std::io::Error::last_os_error());
        let mut pipe =
            EventPipe::open(Some(w.into_raw_fd())).unwrap_or_else(|e| panic!("open: {e}"));
        pipe.limit = limit;
        (pipe, File::from(r))
    }

    fn records(data: &str) -> Vec<Value> {
        data.lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l:?}")))
            .collect()
    }

    /// The longest `denied` record a run can make: an IPv4-mapped IPv6
    /// address, the longest protocol name nftables gives a drop set
    /// entry, the largest port and packet count and a sequence number past
    /// 4096.
    fn longest_denied(pipe: &EventPipe) -> usize {
        pipe.sequence.set(9_999);
        let details = json!({"address": "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
            "protocol": "ipv6-icmp", "port": 65535, "packets": u64::MAX,
            "record": "destination"});
        let before = pipe.stream.borrow().as_ref().map_or(0, |s| s.queued);
        pipe.send("denied", &details);
        pipe.stream.borrow().as_ref().map_or(0, |s| s.queued) - before
    }

    /// Every record a run can make fits in the queue: 4096 `denied` records
    /// of the longest kind and the lifecycle records.
    #[test]
    fn the_queue_holds_every_record_of_a_run() {
        let (pipe, _r) = pipe_pair(usize::MAX);
        // Fill the pipe so that the record stays queued and is measured.
        for _ in 0..64 {
            pipe.send("filler", &json!("x".repeat(3000)));
        }
        let denied = longest_denied(&pipe);
        assert!(denied > 100 && denied < 256, "{denied}");
        // validated, starting, one stopping and terminal: each under 256.
        assert!(4096 * denied + 4 * 256 <= QUEUE_LIMIT, "{denied}");
    }

    /// A reader that falls behind gets every record, in order, once it
    /// reads again, and the stream ends after `terminal`.
    #[test]
    fn a_reader_that_falls_behind_gets_every_record() {
        let (pipe, mut r) = pipe_pair(QUEUE_LIMIT);
        for i in 0..200 {
            pipe.send("denied", &json!({"n": i}));
        }
        assert!(pipe.backlog().is_some(), "200 records fill a 4 KiB pipe");
        let reader = std::thread::spawn(move || {
            let mut data = String::new();
            r.read_to_string(&mut data).map(|_| data)
        });
        pipe.send("terminal", &Value::Null);
        pipe.drain(DRAIN_LIMIT);
        assert!(pipe.backlog().is_none());
        let data = reader
            .join()
            .unwrap_or_else(|_| panic!("reader"))
            .unwrap_or_else(|e| panic!("{e}"));
        let got = records(&data);
        assert_eq!(got.len(), 201);
        for (i, rec) in got.iter().enumerate() {
            assert_eq!(rec["seq"], i + 1);
        }
        assert_eq!(got[200]["event"], "terminal");
    }

    /// Past the queue's limit the stream ends at once: a reader that then
    /// reads gets the records the pipe took, whole and without a gap, then
    /// EOF, and no `terminal`, although it reads before the end.
    #[test]
    fn an_overflow_ends_the_stream_after_whole_records() {
        let (pipe, mut r) = pipe_pair(2048);
        for i in 0..200 {
            pipe.send("denied", &json!({"n": i}));
        }
        let reader = std::thread::spawn(move || {
            let mut data = String::new();
            r.read_to_string(&mut data).map(|_| data)
        });
        pipe.send("terminal", &Value::Null);
        pipe.drain(DRAIN_LIMIT);
        let data = reader
            .join()
            .unwrap_or_else(|_| panic!("reader"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(data.ends_with('\n'), "{data:?}");
        let got = records(&data);
        assert!(!got.is_empty() && got.len() < 200, "{} records", got.len());
        for (i, rec) in got.iter().enumerate() {
            assert_eq!(rec["seq"], i + 1);
            assert_eq!(rec["event"], "denied");
        }
    }

    /// A reader that takes nothing holds `terminal` for [`DRAIN_LIMIT`]
    /// at most; the stream then ends.
    #[test]
    fn a_stuck_reader_holds_the_end_for_the_drain_limit_at_most() {
        let (pipe, mut r) = pipe_pair(QUEUE_LIMIT);
        for i in 0..200 {
            pipe.send("denied", &json!({"n": i}));
        }
        let start = Instant::now();
        pipe.drain(Duration::from_millis(300));
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(300) && took < Duration::from_secs(3),
            "{took:?}"
        );
        assert!(pipe.stream.borrow().is_none());
        let mut data = String::new();
        r.read_to_string(&mut data)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            data.ends_with('\n') && !data.contains("terminal"),
            "{data:?}"
        );
    }
}
