//! Work that can wait without a bound, done in a child process that can be
//! left behind (bn-ydp6).
//!
//! A `stat` or a `read` on a filesystem that has stopped answering holds
//! whoever asks, and SIGKILL may not end that wait. So playpen gives such
//! work to a forked copy of itself, which says over a pipe what it found.
//! playpen never waits for the pipe or for the child but to a deadline of
//! its own, and then kills the child and goes on.
//!
//! The child holds only the descriptors its work needs and works in `/`, so
//! one that SIGKILL cannot end keeps nothing else open, nor the caller's
//! directory busy. It does stay in playpen's cgroup, so the run's scope
//! lasts until it ends. It is sent SIGKILL when playpen ends. It has a session of its own: Ctrl-Z and Ctrl-C at the
//! terminal are playpen's to take, and must not look like a stall.

use std::os::fd::{AsRawFd as _, OwnedFd, RawFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::signal::{SigSet, SigmaskHow, Signal, kill, killpg, sigprocmask};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, getpid, pipe2, read, setsid, write};

use crate::sandbox::{die_with_parent, fork_checked, reap_within, thread_count};

/// The child, and what it has said so far.
#[derive(Debug)]
pub struct Child {
    pid: Pid,
    pipe: OwnedFd,
    got: Vec<u8>,
    ended: bool,
    reaped: bool,
}

impl Child {
    /// Forks a child that runs `work`, which gets the pipe's writing end
    /// and returns the exit status, 0 when it is done. Of the descriptors
    /// open here the child has that end and those of `keep`.
    ///
    /// # Errors
    /// When it cannot be started, or this process has another thread.
    pub fn start(keep: &[RawFd], work: impl FnOnce(&OwnedFd) -> i32) -> Result<Self, String> {
        // The child runs ordinary Rust code, which allocates. After a fork
        // that is sound only when no other thread could have held the
        // allocator's lock, or any other, at that moment. The hostile
        // launcher starts no thread; checked here every time, so a change
        // that starts one ends in a refusal and not in a child that hangs.
        // It also keeps PR_SET_PDEATHSIG, which follows the thread that
        // forked, to the life of this process.
        match thread_count()? {
            1 => {}
            n => return Err(format!("playpen has {n} threads and may not fork")),
        }
        // The pipe is made for this child alone, so what comes through it
        // cannot be another's.
        let (pipe, theirs) = pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
        fcntl(&pipe, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).map_err(|e| format!("fcntl: {e}"))?;
        let parent = getpid();
        match fork_checked()? {
            ForkResult::Child => {
                // A panic must not unwind into the launcher's own code.
                let code = catch_unwind(AssertUnwindSafe(|| {
                    set_up(keep, &theirs, parent).map_or_else(|code| code, |()| work(&theirs))
                }))
                .unwrap_or(101);
                // SAFETY: ends the forked child without running the parent's
                // destructors.
                unsafe { libc::_exit(code) }
            }
            ForkResult::Parent { child } => Ok(Self {
                pid: child,
                pipe,
                got: Vec::new(),
                ended: false,
                reaped: false,
            }),
        }
    }

    /// The pipe to wait on; `None` once it has ended and only the exit
    /// status is due.
    #[must_use]
    pub fn pipe(&self) -> Option<&OwnedFd> {
        (!self.ended).then_some(&self.pipe)
    }

    /// Everything it has said so far.
    #[must_use]
    pub fn said(&self) -> &[u8] {
        &self.got
    }

    /// Whether it has closed the pipe: it says nothing more.
    #[must_use]
    pub const fn ended(&self) -> bool {
        self.ended
    }

    /// Takes what is there, without waiting.
    ///
    /// # Errors
    /// When it has said more than `max` bytes, or the pipe cannot be read.
    pub fn take(&mut self, max: usize) -> Result<(), String> {
        let mut chunk = [0u8; 4096];
        while !self.ended {
            match read(&self.pipe, &mut chunk) {
                Ok(0) => self.ended = true,
                Ok(n) if self.got.len() + n <= max => self.got.extend_from_slice(&chunk[..n]),
                Ok(_) => return Err("its answer is too long".into()),
                Err(Errno::EINTR) => {}
                Err(Errno::EAGAIN) => break,
                Err(e) => return Err(format!("its pipe: {e}")),
            }
        }
        Ok(())
    }

    /// How it ended, without waiting: `None` while it lives, an error for
    /// anything but exit status 0.
    pub fn status(&mut self) -> Option<Result<(), String>> {
        #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
        let status = match waitpid(self.pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(Errno::EINTR) => return None,
            Ok(status) => status,
            Err(e) => return Some(Err(format!("it cannot be waited for: {e}"))),
        };
        self.reaped = true;
        Some(match status {
            WaitStatus::Exited(_, 0) => Ok(()),
            WaitStatus::Exited(_, code) => Err(format!("it exited with status {code}")),
            WaitStatus::Signaled(_, signal, _) => Err(format!("it was killed by {signal}")),
            status => Err(format!("it ended as {status:?}")),
        })
    }

    /// Kills it; the caller reaps it with [`Child::reap`].
    pub fn kill(&self) {
        if !self.reaped {
            let _ = kill(self.pid, Signal::SIGKILL);
        }
    }

    /// Kills it and reaps it, within `wait`.
    ///
    /// # Errors
    /// It had not ended by then and was left: its PID, and what it waits
    /// in.
    pub fn reap(self, wait: Duration) -> Result<(), String> {
        self.kill();
        if self.reaped {
            return Ok(());
        }
        reap_within(self.pid, wait)
    }

    /// [`Child::reap`] for a child that starts programs: they are in its
    /// session, and so in its process group, and are killed with it.
    ///
    /// # Errors
    /// It, or one of them, had not ended within `wait` and was left.
    pub fn reap_all(self, wait: Duration) -> Result<(), String> {
        let until = Instant::now() + wait;
        let group = self.pid;
        // Both: it may not have made its session yet. And the group again
        // once it is gone: it may have been starting one.
        let _ = killpg(group, Signal::SIGKILL);
        let own = self.reap(wait);
        while killpg(group, Signal::SIGKILL) != Err(Errno::ESRCH) {
            if Instant::now() >= until {
                own?;
                return Err(format!(
                    "a program it started (process group {group}) had not ended {} ms after SIGKILL",
                    wait.as_millis()
                ));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        own
    }
}

/// Writes all of `bytes` to the pipe; whether it could.
#[must_use]
pub fn send(out: &OwnedFd, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match write(out, bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(Errno::EINTR) => {}
            Err(_) => return false,
        }
    }
    true
}

/// The child's first steps; the exit status when one fails.
fn set_up(keep: &[RawFd], out: &OwnedFd, parent: Pid) -> Result<(), i32> {
    if setsid().is_err() || die_with_parent(parent).is_err() {
        return Err(102);
    }
    std::env::set_current_dir("/").map_err(|_| 104)?;
    // The launcher blocks the stop signals for its signalfd.
    let _ = sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None);
    let mut keep = keep.to_vec();
    keep.push(out.as_raw_fd());
    close_others(keep).map_err(|_| 103)
}

/// Closes every descriptor but those of `keep`, and puts `/dev/null` on the
/// standard ones that were closed.
fn close_others(mut keep: Vec<RawFd>) -> Result<(), Errno> {
    keep.sort_unstable();
    keep.dedup();
    let close = |from: u32, to: u32| {
        if from > to {
            return Ok(());
        }
        // SAFETY: only a forked child calls this, which ends with _exit: no
        // owner of a descriptor closed here uses or closes it again.
        let r = unsafe { libc::syscall(libc::SYS_close_range, from, to, 0) };
        Errno::result(r).map(drop)
    };
    let mut from = 0;
    for fd in keep {
        let fd = u32::try_from(fd).map_err(|_| Errno::EBADF)?;
        if fd > from {
            close(from, fd - 1)?;
        }
        from = fd + 1;
    }
    close(from, u32::MAX)?;
    loop {
        // SAFETY: open(2) of a constant path; the descriptor stays open
        // until _exit.
        let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        Errno::result(fd)?;
        if fd > 2 {
            // SAFETY: the descriptor just opened, which nothing else knows.
            unsafe { libc::close(fd) };
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests;
