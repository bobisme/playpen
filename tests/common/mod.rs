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

use std::io;
use std::ops::{Deref, DerefMut};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Output};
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
    use std::os::unix::fs::PermissionsExt as _;
    let Some(path) = explicit else {
        return Ok(default.to_owned());
    };
    let path = std::path::PathBuf::from(path);
    let shown = path.display();
    if !path.is_absolute() {
        return Err(format!("{BIN_VAR}={shown} is not an absolute path"));
    }
    let meta =
        std::fs::metadata(&path).map_err(|e| format!("{BIN_VAR}={shown} cannot be used: {e}"))?;
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("{BIN_VAR}={shown} is not an executable file"));
    }
    path.into_os_string().into_string().map_err(|p| {
        format!(
            "{BIN_VAR}={} is not UTF-8",
            std::path::Path::new(&p).display()
        )
    })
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
