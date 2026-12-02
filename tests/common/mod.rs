//! Helpers the integration tests share. A test file includes them with
//! `mod common;`.
//!
//! Each test file is its own crate and uses only part of this module.
#![allow(
    dead_code,
    reason = "every test crate includes the whole module and uses part of it"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::fs::File;
use std::io;
use std::ops::{Deref, DerefMut};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The variable that names the playpen executable the tests run.
pub const BIN_VAR: &str = "PLAYPEN_BIN";

/// The playpen executable the tests that use this run (bn-3mvx):
/// `PLAYPEN_BIN` when it is set, else the one cargo built. A set
/// `PLAYPEN_BIN` must be the absolute path of an executable file; any other
/// value fails the test that asks, and never falls back to cargo's.
pub fn bin() -> &'static str {
    static BIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        select_bin(std::env::var_os(BIN_VAR), env!("CARGO_BIN_EXE_playpen"))
            .unwrap_or_else(|e| panic!("{e}"))
    })
}

/// [`bin`]'s choice: `explicit` if given, else `default`.
pub fn select_bin(explicit: Option<std::ffi::OsString>, default: &str) -> Result<String, String> {
    select_named(BIN_VAR, explicit, default)
}

/// The same choice for an executable named by the variable `var`; its
/// messages name `var`.
pub fn select_named(
    var: &str,
    explicit: Option<std::ffi::OsString>,
    default: &str,
) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let Some(path) = explicit else {
        return Ok(default.to_owned());
    };
    let path = std::path::PathBuf::from(path);
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{var}={shown} is not an absolute path"));
    }
    let meta =
        std::fs::metadata(&path).map_err(|e| format!("{var}={shown} cannot be used: {e}"))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("{var}={shown} is not an executable file"));
    }
    path.into_os_string()
        .into_string()
        .map_err(|p| format!("{var}={} is not UTF-8", std::path::Path::new(&p).display()))
}

/// A child process that runs in a session of its own and is killed, with
/// everything it started on the host, and reaped when the guard is dropped.
///
/// A test that spawns a `playpen run` which does not end by itself holds one
/// of these, so a panic before the test's own kill does not leave the run
/// behind. The guard dereferences to the [`Child`].
///
/// Killing the child alone is not enough: the processes playpen starts on
/// the host stay in its session, but once the child is gone nothing else
/// stops them. The command inside the sandbox may make sessions of its own,
/// but only inside the sandbox's PID namespace, which ends with the
/// sandbox's init.
pub struct Guard {
    /// The child; `None` once [`Guard::wait_with_output`] consumed it.
    child: Option<Child>,
    /// The child's PID, which is also its session.
    sid: i32,
    /// The start time of the session leader, to tell it from a later
    /// process that got the same PID.
    started: Option<u64>,
}

impl Guard {
    /// Starts `command` as the leader of a new session.
    ///
    /// # Errors
    ///
    /// Whatever [`Command::spawn`] returns.
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        // SAFETY: setsid is async-signal-safe, and nothing else runs in the
        // closure.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn()?;
        let sid = i32::try_from(child.id()).map_err(io::Error::other)?;
        Ok(Self {
            started: start_time(sid),
            child: Some(child),
            sid,
        })
    }

    /// Takes charge of `child`, which is already the leader of a session
    /// of its own (as [`on_terminal`] makes it).
    ///
    /// # Errors
    ///
    /// When the child's PID does not fit a PID.
    pub fn adopt(child: Child) -> io::Result<Self> {
        let sid = i32::try_from(child.id()).map_err(io::Error::other)?;
        Ok(Self {
            started: start_time(sid),
            child: Some(child),
            sid,
        })
    }

    /// Waits for the child and collects its output, as
    /// [`Child::wait_with_output`] does, but keeps the guard, so that what
    /// the child left behind is still killed when the guard is dropped.
    ///
    /// # Errors
    ///
    /// Whatever [`Child::wait_with_output`] returns.
    ///
    /// # Panics
    ///
    /// When the output was already collected.
    pub fn wait_with_output(&mut self) -> io::Result<Output> {
        self.child
            .take()
            .expect("the output of the child was already collected")
            .wait_with_output()
    }
}

impl Deref for Guard {
    type Target = Child;

    fn deref(&self) -> &Child {
        self.child
            .as_ref()
            .expect("the output of the child was already collected")
    }
}

impl DerefMut for Guard {
    fn deref_mut(&mut self) -> &mut Child {
        self.child
            .as_mut()
            .expect("the output of the child was already collected")
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        // Unreaped, the leader keeps its PID, and so the session number,
        // from being reused while the session is emptied.
        if let Some(child) = &mut self.child {
            let _ = child.kill();
        }
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let left = self.left();
            if left.is_empty() {
                break;
            }
            if Instant::now() >= end {
                eprintln!("processes of the test's child are still there: {left:?}");
                break;
            }
            for pid in left {
                // SAFETY: kill takes plain integers; the PIDs are positive.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if let Some(child) = &mut self.child {
            let _ = child.wait();
        }
    }
}

impl Guard {
    /// The processes still in the child's session, and their descendants.
    fn left(&self) -> Vec<i32> {
        // A leader that is there with another start time is a process that
        // got the PID after the session ended.
        if std::fs::metadata(format!("/proc/{}", self.sid)).is_ok()
            && start_time(self.sid) != self.started
        {
            return Vec::new();
        }
        session_and_descendants(self.sid)
    }
}

/// The start time of process `pid` in clock ticks since boot, if it exists.
fn start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // After the name, field 3 (the state) is first; the start time is field 22.
    stat.rsplit_once(") ")?.1.split(' ').nth(19)?.parse().ok()
}

/// The processes in session `sid`, without its leader `sid`, and their
/// descendants. A process whose parent has died is still in the session;
/// one that made a session of its own is found by its parent.
fn session_and_descendants(sid: i32) -> Vec<i32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    // (pid, parent, session) of every process.
    let all: Vec<(i32, i32, i32)> = dir
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // After the name: state, parent, process group, session.
            let mut fields = stat.rsplit_once(") ")?.1.split(' ');
            let parent = fields.nth(1)?.parse().ok()?;
            let session = fields.nth(1)?.parse().ok()?;
            Some((pid, parent, session))
        })
        .collect();
    // Not by the leader's PID as a parent: once the leader is reaped, that
    // PID can belong to an unrelated process.
    let mut found: Vec<i32> = all
        .iter()
        .filter(|&&(pid, _, session)| session == sid && pid != sid)
        .map(|&(pid, _, _)| pid)
        .collect();
    loop {
        let more: Vec<i32> = all
            .iter()
            .filter(|&&(pid, parent, _)| {
                pid != sid && found.contains(&parent) && !found.contains(&pid)
            })
            .map(|&(pid, _, _)| pid)
            .collect();
        if more.is_empty() {
            return found;
        }
        found.extend(more);
    }
}

/// A child under a [`Guard`] whose first line of output was awaited, with
/// its standard error read in the background.
pub struct Started {
    pub guard: Guard,
    /// The first line of standard output, or `None` when none came in time.
    pub line: Option<String>,
    stderr: std::thread::JoinHandle<String>,
}

impl Started {
    /// Starts `command` under a [`Guard`] with its standard output and
    /// error piped and waits at most `limit` for its first line of output.
    ///
    /// # Panics
    ///
    /// When the command cannot start.
    pub fn first_line(command: &mut Command, limit: Duration) -> Self {
        use std::io::{BufRead as _, Read as _};
        let mut guard = Guard::spawn(
            command
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped()),
        )
        .unwrap_or_else(|e| panic!("cannot start {command:?}: {e}"));
        let stdout = guard.stdout.take().expect("stdout is piped");
        let mut err = guard.stderr.take().expect("stderr is piped");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = std::io::BufReader::new(stdout).read_line(&mut line);
            let _ = tx.send(line);
        });
        let stderr = std::thread::spawn(move || {
            let mut text = String::new();
            let _ = err.read_to_string(&mut text);
            text
        });
        let line = rx.recv_timeout(limit).ok();
        Self {
            guard,
            line,
            stderr,
        }
    }

    /// Kills the child and all it started on the host, and returns what it
    /// wrote to standard error.
    pub fn stop(self) -> String {
        drop(self.guard);
        self.stderr.join().unwrap_or_default()
    }
}

/// The host's processes whose command line holds `token`, by PID.
pub fn processes_with(token: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        if String::from_utf8_lossy(&cmdline).contains(token) {
            found.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    found
}

/// Waits up to two seconds for no host process to hold `token` in its
/// command line.
///
/// # Panics
///
/// When one is still there after that.
pub fn assert_none_left(token: &str) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let left = processes_with(token);
        if left.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "left of the run: {left:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether a `playpen cleanup` of `cache` (without `--quiet`) left nothing
/// of that cache: exit 0, or exit 1 where every line that says something is
/// left names the runs directory of another cache (bn-20mt). The slots are
/// shared by every run of the caller, so another test's killed run under
/// its own cache can make this cleanup unfinished for a moment.
///
/// # Errors
///
/// Why the cleanup did not finish with `cache`.
pub fn cleanup_done_here(out: &Output, cache: &std::path::Path) -> Result<(), String> {
    let code = out.status.code();
    if code == Some(0) {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&out.stderr);
    if code != Some(1) {
        return Err(format!("cleanup exited {code:?}: {said}"));
    }
    let own = cache.join("playpen/runs").display().to_string();
    let mut elsewhere = 0;
    for line in said.lines() {
        if line.contains("the runs directory of another cache") {
            if line.contains(&format!(" {own}, ")) {
                return Err(format!(
                    "cleanup named its own runs directory as another's: {said}"
                ));
            }
            elsewhere += 1;
        } else if [
            "cannot",
            "stays out of use",
            "not judged",
            "stopped removing",
        ]
        .iter()
        .any(|w| line.contains(w))
        {
            return Err(format!("cleanup left something in {own}: {said}"));
        }
    }
    if elsewhere == 0 {
        return Err(format!("cleanup exited 1 and named no other cache: {said}"));
    }
    eprintln!("cleanup of {own} was unfinished only for other caches: {said}");
    Ok(())
}

// ------------------------------------------------- pseudo-terminal

/// A new pseudo-terminal of 24 rows and 80 columns: (master, slave).
///
/// Both ends are opened close-on-exec in the same call that makes
/// them. Tests run in parallel threads, and a child another test
/// starts between an open and a later `FD_CLOEXEC` would keep this
/// terminal's master. A process that holds the master of its own
/// terminal never sees it hang up: that kept `playpen run` trees of
/// failed tests alive for days.
pub fn pty_pair() -> (File, OwnedFd) {
    // SAFETY: open takes a NUL-terminated path; the result is checked.
    let master = unsafe {
        libc::open(
            c"/dev/ptmx".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    assert!(
        master >= 0,
        "open /dev/ptmx: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the descriptor was just opened and is owned by nothing else.
    let master = unsafe { File::from_raw_fd(master) };
    // SAFETY: grantpt and unlockpt take a live master descriptor.
    let unlocked = unsafe {
        libc::grantpt(master.as_raw_fd()) == 0 && libc::unlockpt(master.as_raw_fd()) == 0
    };
    assert!(
        unlocked,
        "unlock the PTY: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: TIOCGPTPEER opens the slave of a live master with the
    // given flags and returns a new descriptor; the result is checked.
    let slave = unsafe {
        libc::ioctl(
            master.as_raw_fd(),
            libc::TIOCGPTPEER,
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    assert!(
        slave >= 0,
        "open the PTY slave: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: the descriptor was just opened and is owned by nothing else.
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    let size = libc::winsize {
        ws_row: 24,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads one winsize struct from a live local.
    let rc = unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) };
    assert_eq!(rc, 0, "TIOCSWINSZ failed");
    (master, slave)
}

/// Puts `cmd`'s standard input, output and error on the pseudo-terminal
/// `slave`, and makes it the controlling terminal of a new session with
/// the job-control signals at their defaults, as a terminal emulator
/// starts its shell.
pub fn on_terminal(cmd: &mut Command, slave: &OwnedFd) {
    let clone = |fd: &OwnedFd| Stdio::from(fd.try_clone().expect("duplicate PTY slave"));
    cmd.stdin(clone(slave))
        .stdout(clone(slave))
        .stderr(clone(slave));
    // SAFETY: setsid, ioctl and signal are async-signal-safe; the hook
    // makes the pseudo-terminal the shell's controlling terminal.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // As a terminal emulator starts its shell. A test binary
            // started as a background job of a script inherits SIGINT
            // and SIGQUIT ignored, and the shell would pass that on to
            // every command: Ctrl-C would then stop nothing.
            for sig in [
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTSTP,
                libc::SIGTTIN,
                libc::SIGTTOU,
            ] {
                if libc::signal(sig, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}
