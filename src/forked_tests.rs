//! Helpers for unit tests that fork (bn-3lv9).
//!
//! The lib test binary runs tests on several threads, and libtest's own
//! thread takes std's stdout lock to report each result. A forked child
//! has one thread, and a lock that another thread held at the fork is
//! never released in it. So the child of a test may make system calls and
//! nothing else: no `print!`, no std stdout or stderr, no panic, no
//! environment lookup, no `Command`. Where a child must run code that
//! allocates or may lock, [`run_alone`] runs its test in a process of its
//! own, where no other test runs. A parent waits with [`wait_bounded`], so
//! a child that does not end fails its test instead of hanging the suite.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;

/// Gives back the `flock` `f` holds, then closes `f`, for a test that
/// needs the lock free afterwards. A `flock` belongs to the open file
/// description, which a child forked by another test thread shares until
/// its `exec` closes it; closing `f` alone would leave the lock with that
/// child for as long (bn-kmq3). `LOCK_UN` releases it whoever holds a copy.
pub fn unlock(f: std::fs::File) {
    f.unlock().unwrap_or_else(|e| panic!("unlock: {e}"));
    drop(f);
}

/// Waits for `child` for at most `limit`, then kills and reaps it.
pub fn wait_bounded(child: Pid, limit: Duration) -> Result<WaitStatus, String> {
    let end = Instant::now() + limit;
    loop {
        match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(status) => return Ok(status),
            Err(e) => return Err(format!("waitpid: {e}")),
        }
        if Instant::now() >= end {
            let _ = kill(child, Signal::SIGKILL);
            let _ = waitpid(child, None);
            return Err(format!("the child did not end within {limit:?}; killed"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// std's stdout and stderr locks, held on a thread of their own until this
/// is dropped: what libtest's thread may hold at a fork while it reports
/// another test.
pub struct StdLocks {
    release: Option<mpsc::Sender<()>>,
    holder: Option<std::thread::JoinHandle<()>>,
}

impl StdLocks {
    /// Returns once both locks are held.
    pub fn hold() -> Self {
        let (held_tx, held_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let holder = std::thread::spawn(move || {
            let out = std::io::stdout().lock();
            let err = std::io::stderr().lock();
            let _ = held_tx.send(());
            let _ = release_rx.recv();
            drop((out, err));
        });
        held_rx
            .recv()
            .unwrap_or_else(|e| panic!("the lock holder: {e}"));
        Self {
            release: Some(release),
            holder: Some(holder),
        }
    }
}

impl Drop for StdLocks {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(h) = self.holder.take() {
            let _ = h.join();
        }
    }
}

/// A line formatted into a stack buffer, for a forked child to write with
/// one `write(2)`: formatting numbers and strings into it allocates
/// nothing. What does not fit is cut off.
pub struct StackLine<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackLine<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> std::fmt::Write for StackLine<N> {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = N - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        if n < s.len() {
            Err(std::fmt::Error)
        } else {
            Ok(())
        }
    }
}

/// Runs the ignored test `name` (its full path) alone, in a new process of
/// this test binary with one test thread, for at most `limit`, and returns
/// its stdout and stderr. Panics when it fails or does not end in time.
pub fn run_alone(name: &str, limit: Duration) -> String {
    run_alone_under(&[], name, limit)
}

/// [`run_alone`], with the test binary run by the command `under` (its
/// program and arguments, the binary's path and arguments after them):
/// `unshare -Urm` for a test that needs a user and mount namespace of its
/// own, which a process with other threads cannot make for itself.
pub fn run_alone_under(under: &[&str], name: &str, limit: Duration) -> String {
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let (program, before) = under
        .split_first()
        .map_or((exe.as_os_str(), &[][..]), |(p, rest)| {
            (std::ffi::OsStr::new(p), rest)
        });
    let mut child = std::process::Command::new(program)
        .args(before)
        .args((!under.is_empty()).then_some(exe.as_os_str()))
        .args([
            "--exact",
            name,
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run the test binary: {e}"));
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let end = Instant::now() + limit;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let text = format!(
        "{}\n{}",
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default()
    );
    let Some(status) = status else {
        panic!("{name} did not end within {limit:?}; killed\n{text}");
    };
    assert!(status.success(), "{name}: {status}\n{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
    text
}

/// Reads `r` to its end on a thread of its own.
fn drain<R: std::io::Read + Send + 'static>(r: Option<R>) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut r) = r {
            let _ = r.read_to_end(&mut bytes);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;

    #[test]
    fn a_stack_line_cuts_what_does_not_fit() {
        let mut line = StackLine::<8>::new();
        assert!(writeln!(line, "{}", 1234).is_ok());
        assert_eq!(line.bytes(), b"1234\n");
        let more = "abcdef";
        assert!(write!(line, "{more}").is_err());
        assert_eq!(line.bytes(), b"1234\nabc");
    }

    /// A child that takes a lock held at the fork never ends; the bound
    /// turns that into an error instead of a hung suite.
    #[test]
    fn a_child_stuck_on_the_stdout_lock_fails_within_the_bound() {
        use std::io::Write as _;
        let locks = StdLocks::hold();
        // SAFETY: the child blocks on the lock and is killed; it never
        // returns to test code.
        let status = match unsafe { nix::unistd::fork() } {
            Ok(nix::unistd::ForkResult::Child) => {
                let _ = std::io::stdout().flush();
                // SAFETY: ends the child without unwinding.
                unsafe { libc::_exit(0) }
            }
            Ok(nix::unistd::ForkResult::Parent { child }) => {
                wait_bounded(child, Duration::from_millis(500))
            }
            Err(e) => Err(format!("fork: {e}")),
        };
        drop(locks);
        let err = status.err().unwrap_or_default();
        assert!(err.contains("did not end within"), "{err}");
    }
}
