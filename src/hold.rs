//! The run's life held by the launcher, in the kernel (bn-2dm).
//!
//! Under `--profile native`, S creates I with `clone3` and
//! `CLONE_NEWPID | CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP |
//! CLONE_AUTOREAP` (Linux 7.1). The kernel kills I when the last copy of
//! that pidfd is closed, and because I is PID 1 of its own PID namespace,
//! everything in the namespace with it. S sends the pidfd to P over a Unix
//! socket and closes its own, so P alone holds the run: when P ends, for
//! any reason, the run ends. On a kernel without these flags S falls back
//! to the chain of parent-death signals and says so, and the report names
//! which the run had ([`LauncherDeath`]).
//!
//! The combination is strict (plan §14.4): the kernel refuses it without
//! `CLONE_AUTOREAP`, with an exit signal, or, unprivileged, without
//! `CLONE_NNP`. An auto-reaped child cannot be waited for with `waitpid`,
//! so S waits on a second pidfd of its own, opened with `pidfd_open`, which
//! carries no autokill.

use std::io::IoSlice;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Instant;

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sys::socket::{
    AddressFamily, ControlMessage, ControlMessageOwned, MsgFlags, SockFlag, SockType, recvmsg,
    sendmsg, socketpair,
};
use nix::unistd::Pid;

/// `CLONE_PIDFD`.
const CLONE_PIDFD: u64 = 0x0000_1000;
/// `CLONE_NEWPID`.
const CLONE_NEWPID: u64 = 0x2000_0000;
/// `CLONE_AUTOREAP` (Linux 7.1).
const CLONE_AUTOREAP: u64 = 1 << 34;
/// `CLONE_NNP` (Linux 7.1).
const CLONE_NNP: u64 = 1 << 35;
/// `CLONE_PIDFD_AUTOKILL` (Linux 7.1).
const CLONE_PIDFD_AUTOKILL: u64 = 1 << 36;

/// A child that dies when the pidfd its creator holds is closed: with
/// the creator, from the moment it exists.
pub const HELD_FLAGS: u64 = CLONE_PIDFD | CLONE_PIDFD_AUTOKILL | CLONE_NNP | CLONE_AUTOREAP;

/// The flags I is created with: held, and PID 1 of a new PID namespace.
pub const INIT_FLAGS: u64 = CLONE_NEWPID | HELD_FLAGS;

/// What ends the run when the launcher dies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherDeath {
    /// The kernel: P holds I's autokill pidfd.
    Kernel,
    /// The chain of parent-death signals, and I ending when P's pipe
    /// closes: this kernel has no autokill pidfd.
    Signals,
}

impl LauncherDeath {
    /// The name in the report.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Kernel => "pidfd_autokill",
            Self::Signals => "parent_death_signals",
        }
    }
}

/// The socket pair S sends the pidfd over: P's end first.
///
/// # Errors
/// When the pair cannot be made.
pub fn pair() -> Result<(OwnedFd, OwnedFd), String> {
    socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .map_err(|e| format!("cannot make the socket that holds the run: {e}"))
}

/// `struct clone_args` up to `cgroup` (`CLONE_ARGS_SIZE_VER2`).
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// What [`clone_init`] made.
pub enum Cloned {
    /// In the new process, PID 1 of its namespace.
    Child,
    /// In S: the child and its autokill pidfd.
    Parent { child: Pid, pidfd: OwnedFd },
}

/// Creates I with [`INIT_FLAGS`]. `Ok(None)` when this kernel does not
/// know the flags (`EINVAL`, `E2BIG`, `ENOSYS`), for the fallback.
///
/// Like `fork`, it must be called with one thread only.
///
/// # Errors
/// Any other refusal.
pub fn clone_init() -> Result<Option<Cloned>, String> {
    clone_held(INIT_FLAGS)
}

/// Creates a child with `flags` ([`HELD_FLAGS`], with or without a new PID
/// namespace), as [`clone_init`] does.
///
/// # Errors
/// Any refusal but an unknown flag.
pub fn clone_held(flags: u64) -> Result<Option<Cloned>, String> {
    let mut pidfd: RawFd = -1;
    let args = CloneArgs {
        flags,
        pidfd: (&raw mut pidfd) as u64,
        ..CloneArgs::default()
    };
    // SAFETY: clone3 without CLONE_VM and with no stack is fork-like: the
    // child gets a copy of this single-threaded process. `args` and `pidfd`
    // outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const args,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    match r {
        0 => Ok(Some(Cloned::Child)),
        r if r > 0 => {
            let child = Pid::from_raw(i32::try_from(r).map_err(|e| format!("clone3: {e}"))?);
            // SAFETY: CLONE_PIDFD put a new descriptor there for this process.
            let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
            Ok(Some(Cloned::Parent { child, pidfd }))
        }
        _ => match Errno::last() {
            Errno::EINVAL | Errno::E2BIG | Errno::ENOSYS => Ok(None),
            e => Err(format!(
                "cannot create a process with an autokill pidfd: {e}"
            )),
        },
    }
}

/// The byte S sends with the pidfd.
const KERNEL: u8 = b'k';
/// The byte S sends without one, on the fallback.
const SIGNALS: u8 = b's';

/// S to P: the autokill pidfd, or none on the fallback.
///
/// # Errors
/// When the message cannot be sent.
pub fn send(sock: &OwnedFd, pidfd: Option<&OwnedFd>) -> Result<(), String> {
    let fds = pidfd.map(AsRawFd::as_raw_fd);
    let fds: Vec<RawFd> = fds.into_iter().collect();
    let byte = [if pidfd.is_some() { KERNEL } else { SIGNALS }];
    let iov = [IoSlice::new(&byte)];
    let cmsgs = [ControlMessage::ScmRights(&fds)];
    let cmsgs: &[ControlMessage<'_>] = if fds.is_empty() { &[] } else { &cmsgs };
    // A bounded retry: a filter that answers EINTR every time must not
    // keep S, and the pidfd it holds, here (review cr-3dz31h).
    let mut last = Errno::EINTR;
    for _ in 0..RETRIES {
        match sendmsg::<()>(sock.as_raw_fd(), &iov, cmsgs, MsgFlags::empty(), None) {
            Ok(_) => return Ok(()),
            Err(Errno::EINTR) => last = Errno::EINTR,
            Err(e) => return Err(format!("cannot hand the run to playpen: {e}")),
        }
    }
    Err(format!(
        "cannot hand the run to playpen: {last}, {RETRIES} times"
    ))
}

/// How often an interrupted call is tried again before it counts as failed.
const RETRIES: u32 = 100;

/// In P: waits until `deadline` for S's message. `Some(pidfd)` with the
/// kernel's hold, `None` on the fallback.
///
/// # Errors
/// S went away without saying, the time ran out, or the message is not one
/// S sends.
pub fn receive(sock: &OwnedFd, deadline: Instant) -> Result<Option<OwnedFd>, String> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("the sandbox's first process was not handed to playpen in time".into());
        }
        let ms = u16::try_from(left.as_millis()).unwrap_or(u16::MAX);
        let mut fds = [PollFd::new(sock.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(ms)) {
            Ok(0) | Err(Errno::EINTR) => {}
            Ok(_) => break,
            Err(e) => return Err(format!("poll: {e}")),
        }
    }
    let mut byte = [0u8; 1];
    let mut iov = [std::io::IoSliceMut::new(&mut byte)];
    let mut space = nix::cmsg_space!([RawFd; 1]);
    let msg = loop {
        match recvmsg::<()>(
            sock.as_raw_fd(),
            &mut iov,
            Some(&mut space),
            MsgFlags::MSG_CMSG_CLOEXEC,
        ) {
            Ok(m) => break m,
            // The same deadline as the wait: the socket holds I's pidfd.
            Err(Errno::EINTR) if Instant::now() < deadline => {}
            Err(e) => return Err(format!("cannot take the run from the sandbox: {e}")),
        }
    };
    let mut got: Vec<OwnedFd> = Vec::new();
    for c in msg.cmsgs().map_err(|e| format!("recvmsg: {e}"))? {
        if let ControlMessageOwned::ScmRights(fds) = c {
            // SAFETY: SCM_RIGHTS installed these descriptors for this process.
            got.extend(
                fds.into_iter()
                    .map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }),
            );
        }
    }
    let n = msg.bytes;
    match (n, byte[0], got.len()) {
        (1, KERNEL, 1) => Ok(got.pop()),
        (1, SIGNALS, 0) => Ok(None),
        (0, _, _) => Err("the sandbox ended before handing its first process to playpen".into()),
        _ => Err("the sandbox sent playpen something other than its first process".into()),
    }
}

/// In S, before the autokill pidfd is sent: a second pidfd for `child`,
/// without autokill, to wait on ([`wait_ended`]). `None` when it has ended
/// and been reaped already.
///
/// # Errors
/// Any other failure: S could not tell when I ends, so the run must not go
/// on (review cr-3dz31h).
pub fn watch(child: Pid) -> Result<Option<OwnedFd>, String> {
    // SAFETY: pidfd_open takes a PID and flags and returns a descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.as_raw(), 0) };
    if fd < 0 {
        return match Errno::last() {
            Errno::ESRCH => Ok(None),
            e => Err(format!("cannot watch the sandbox's first process: {e}")),
        };
    }
    let fd = RawFd::try_from(fd).map_err(|e| format!("pidfd_open: {e}"))?;
    // SAFETY: pidfd_open returned a new descriptor for this process.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

/// How long [`kill_and_wait`] waits for a killed process to end.
pub const KILL_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Sends SIGKILL to the process `pidfd` refers to. A process already gone
/// is not an error: a pidfd names one process, never a later one given its
/// PID.
///
/// With `refused`, the signal is not sent and taken as refused (a test's
/// stand-in for a seccomp filter that denies it).
///
/// # Errors
/// The signal was refused.
pub fn kill(pidfd: &OwnedFd, refused: bool) -> Result<(), String> {
    let sent = if refused {
        Err(Errno::EPERM)
    } else {
        // SAFETY: pidfd_send_signal takes a descriptor, a signal and no info.
        let r = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if r < 0 { Err(Errno::last()) } else { Ok(()) }
    };
    match sent {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(e) => Err(format!("cannot signal it: {e}")),
    }
}

/// Kills the process `pidfd` refers to and waits, up to `wait`, until it
/// has ended; for an auto-reaped child, whose PID may be reused as soon as
/// it ends.
///
/// With `refused`, the signal is not sent and taken as refused (a test's
/// stand-in for a seccomp filter that denies it).
///
/// # Errors
/// The signal was refused (other than for a process already gone), the
/// pidfd could not be polled, or the process had not ended in time: the
/// caller cannot count on it having ended (review cr-3dz31h).
pub fn kill_and_wait(
    pidfd: &OwnedFd,
    wait: std::time::Duration,
    refused: bool,
) -> Result<(), String> {
    kill(pidfd, refused)?;
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!(
                "it had not ended {} s after SIGKILL",
                wait.as_secs()
            ));
        }
        let ms = u16::try_from(left.as_millis()).unwrap_or(u16::MAX);
        let mut fds = [PollFd::new(pidfd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(ms)) {
            Err(Errno::EINTR) | Ok(0) => {}
            Ok(_)
                if fds[0]
                    .revents()
                    .is_some_and(|r| r.contains(PollFlags::POLLIN)) =>
            {
                return Ok(());
            }
            Ok(_) => return Err("its pidfd reported an error".to_owned()),
            Err(e) => return Err(format!("cannot wait for it: {e}")),
        }
    }
}

/// In S: waits until the process [`watch`] opened (auto-reaped, so not
/// `waitpid`) has ended.
pub fn wait_ended(fd: Option<OwnedFd>) {
    let Some(fd) = fd else {
        return;
    };
    loop {
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::NONE) {
            Err(Errno::EINTR) | Ok(0) => {}
            _ => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flags_are_the_kernel_headers() {
        // linux/sched.h of Linux 7.2.
        assert_eq!(CLONE_AUTOREAP, 0x4_0000_0000);
        assert_eq!(CLONE_NNP, 0x8_0000_0000);
        assert_eq!(CLONE_PIDFD_AUTOKILL, 0x10_0000_0000);
        assert_eq!(std::mem::size_of::<CloneArgs>(), 88);
    }

    fn alive(pid: i32) -> bool {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| s.rfind(')').map(|i| s[i + 2..].starts_with('Z')))
            .is_some_and(|zombie| !zombie)
    }

    fn children(pid: i32) -> Vec<i32> {
        std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|k| k.parse().ok())
            .collect()
    }

    /// Writes `pid` and a newline to `w` in one `write(2)`, allocating
    /// nothing: the holders below run it in a forked child of the
    /// multi-threaded test process (bn-3lv9).
    fn write_pid_line(w: &OwnedFd, pid: Pid) {
        use std::fmt::Write as _;
        let mut line = crate::forked_tests::StackLine::<16>::new();
        if writeln!(line, "{pid}").is_ok() {
            let _ = nix::unistd::write(w, line.bytes());
        }
    }

    /// The mechanism alone, without playpen's stages: a holder in a user
    /// namespace of its own creates PID 1 with [`clone_init`] and keeps the
    /// pidfd; PID 1 forks a child; both only sleep, with no parent-death
    /// signal and nothing watching a pipe. When the holder is killed, the
    /// kernel ends both.
    #[test]
    fn the_kernel_ends_pid_1_and_its_namespace_when_the_holder_dies() {
        // Close-on-exec, so a process another test starts meanwhile does
        // not keep the write end open (bn-3lv9).
        let (r, w) =
            nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: the child makes only system calls and leaves with _exit.
        let holder = match unsafe { nix::unistd::fork() }.unwrap_or_else(|e| panic!("{e}")) {
            nix::unistd::ForkResult::Child => {
                drop(r);
                let code = (|| {
                    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER).ok()?;
                    match clone_init().ok()? {
                        None => {
                            let _ = nix::unistd::write(&w, b"none\n");
                            Some(0)
                        }
                        Some(Cloned::Child) => {
                            // SAFETY: as above; both only sleep.
                            let _ = unsafe { nix::unistd::fork() };
                            loop {
                                // SAFETY: pause takes no arguments.
                                unsafe { libc::pause() };
                            }
                        }
                        Some(Cloned::Parent { child, pidfd }) => {
                            write_pid_line(&w, child);
                            let _keep = pidfd;
                            loop {
                                // SAFETY: as above.
                                unsafe { libc::pause() };
                            }
                        }
                    }
                })()
                .unwrap_or(3);
                // SAFETY: leaving the forked child without unwinding.
                unsafe { libc::_exit(code) }
            }
            nix::unistd::ForkResult::Parent { child } => child,
        };
        drop(w);
        // Up to the newline only: the holder and PID 1 keep the write end.
        let mut bytes = Vec::new();
        let mut byte = [0u8];
        while bytes.len() < 32 && nix::unistd::read(&r, &mut byte) == Ok(1) && byte[0] != b'\n' {
            bytes.push(byte[0]);
        }
        drop(r);
        let line = String::from_utf8_lossy(&bytes).into_owned();
        let kill_all = |pids: &[i32]| {
            for p in pids {
                let _ = nix::sys::signal::kill(Pid::from_raw(*p), nix::sys::signal::SIGKILL);
            }
        };
        let line = line.trim().to_owned();
        if line == "none" || line.is_empty() {
            kill_all(&[holder.as_raw()]);
            let _ = nix::sys::wait::waitpid(holder, None);
            assert_eq!(line, "none", "the holder could not create PID 1");
            eprintln!("this kernel has no autokill pidfd; nothing to test");
            return;
        }
        let init: i32 = line.parse().unwrap_or_else(|e| panic!("{line:?}: {e}"));
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let inner = loop {
            if let Some(k) = children(init).first() {
                break *k;
            }
            assert!(Instant::now() < deadline, "PID 1 never forked");
            std::thread::sleep(std::time::Duration::from_millis(10));
        };
        assert!(alive(init) && alive(inner));
        kill_all(&[holder.as_raw()]);
        let _ = nix::sys::wait::waitpid(holder, None);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        while (alive(init) || alive(inner)) && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let left = (alive(init), alive(inner));
        kill_all(&[init, inner]);
        assert_eq!(
            left,
            (false, false),
            "PID 1 or its child outlived the holder"
        );
    }

    /// What W relies on (review cr-3dz31h): a child created with
    /// [`HELD_FLAGS`], stopped and with no parent-death signal, ends when
    /// the holder is killed.
    #[test]
    fn a_held_child_ends_with_its_holder_even_when_stopped() {
        // Close-on-exec, so a process another test starts meanwhile does
        // not keep the write end open (bn-3lv9).
        let (r, w) =
            nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: the child makes only system calls and leaves with _exit.
        let holder = match unsafe { nix::unistd::fork() }.unwrap_or_else(|e| panic!("{e}")) {
            nix::unistd::ForkResult::Child => {
                drop(r);
                let code = match clone_held(HELD_FLAGS) {
                    Ok(Some(Cloned::Child)) => loop {
                        // SAFETY: pause takes no arguments.
                        unsafe { libc::pause() };
                    },
                    Ok(Some(Cloned::Parent { child, pidfd })) => {
                        write_pid_line(&w, child);
                        let _keep = pidfd;
                        loop {
                            // SAFETY: as above.
                            unsafe { libc::pause() };
                        }
                    }
                    Ok(None) => {
                        let _ = nix::unistd::write(&w, b"none\n");
                        0
                    }
                    Err(_) => 3,
                };
                // SAFETY: leaving the forked child without unwinding.
                unsafe { libc::_exit(code) }
            }
            nix::unistd::ForkResult::Parent { child } => child,
        };
        drop(w);
        let mut bytes = Vec::new();
        let mut byte = [0u8];
        while bytes.len() < 32 && nix::unistd::read(&r, &mut byte) == Ok(1) && byte[0] != b'\n' {
            bytes.push(byte[0]);
        }
        let line = String::from_utf8_lossy(&bytes).into_owned();
        let kill9 = |p: i32| {
            let _ = nix::sys::signal::kill(Pid::from_raw(p), nix::sys::signal::SIGKILL);
        };
        if line == "none" || line.is_empty() {
            kill9(holder.as_raw());
            let _ = nix::sys::wait::waitpid(holder, None);
            assert_eq!(line, "none", "the holder could not create the child");
            return;
        }
        let held: i32 = line.parse().unwrap_or_else(|e| panic!("{line:?}: {e}"));
        nix::sys::signal::kill(Pid::from_raw(held), nix::sys::signal::SIGSTOP)
            .unwrap_or_else(|e| panic!("{e}"));
        kill9(holder.as_raw());
        let _ = nix::sys::wait::waitpid(holder, None);
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        while alive(held) && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let left = alive(held);
        kill9(held);
        assert!(!left, "the stopped held child outlived its holder");
    }

    #[test]
    fn a_pidfd_crosses_the_socket_and_the_fallback_carries_none() {
        let (p, s) = pair().unwrap_or_else(|e| panic!("{e}"));
        let me = std::fs::File::open("/proc/self/stat").unwrap_or_else(|e| panic!("{e}"));
        let fd = OwnedFd::from(me);
        send(&s, Some(&fd)).unwrap_or_else(|e| panic!("{e}"));
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let got = receive(&p, deadline).unwrap_or_else(|e| panic!("{e}"));
        assert!(got.is_some());
        send(&s, None).unwrap_or_else(|e| panic!("{e}"));
        assert!(
            receive(&p, deadline)
                .unwrap_or_else(|e| panic!("{e}"))
                .is_none()
        );
        drop(s);
        let e = receive(&p, deadline).err().unwrap_or_default();
        assert!(e.contains("ended before"), "{e}");
    }
}
