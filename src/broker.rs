//! The pass broker (`--pass-broker`): hallpass reads and spends for the
//! command, done by a process on the host.
//!
//! A process that can write a ledger or its witness can roll them back (a
//! writable descriptor allows `ftruncate` and `pwrite`, `O_APPEND` can be
//! cleared with `F_SETFL`, an unprivileged user cannot make a file
//! append-only, `flock` is advisory, and writing the witness means writing
//! the state directory). So the command gets no descriptor or path with
//! write access to the pass, its ledger or the witness. It asks the broker
//! instead, over one Unix socket that is the only thing `--pass-broker`
//! exposes.
//!
//! The broker, B, is a child of P forked before the sandbox exists: it
//! stays in the host's namespaces, as the caller's uid, outside the PID
//! namespace the command can see. It holds the pass through the
//! directory P opened at start ([`crate::pass::PassDir`]) and the hallpass
//! state directory through a descriptor of its own ([`StateGuard`]), and
//! calls hallpass's library on those: the guest names no file. B has a
//! thread per connection, so a client that sends nothing or waits on a
//! lock holds only its own thread; P's supervision loop never waits on B.
//!
//! The protocol (`pass-broker-v1`) is one JSON object per line in each
//! direction; docs/spec.md lists every operation.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use hallpass::{
    Charge, Digest, Error as HpError, Hallpass, NamedTarget, Refusal, RefusalCode, SpendOutcome,
    SpendRequest, StateDir,
};
use nix::fcntl::OFlag;
use nix::sys::stat::Mode;
use nix::unistd::{ForkResult, Pid, getuid};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::pass::{PassDir, PassWatch, Recheck};

/// The protocol name, also the capability `playpen version` lists.
pub const PROTOCOL: &str = "pass-broker-v1";

/// The environment variable that holds the socket's path inside.
pub const ENV: &str = "PLAYPEN_PASS_BROKER";

/// The hallpass commit this build links: the commit the published crate
/// was built from (its `.cargo_vcs_info.json`), as `build.rs` reads it.
pub const HALLPASS_REVISION: &str = env!("PLAYPEN_HALLPASS_REVISION");

/// The operations of [`PROTOCOL`], as `hello` lists them.
pub const OPS: [&str; 8] = [
    "hello",
    "pass",
    "watch",
    "block-spend",
    "referenced-spend",
    "spend-batch",
    "receipt",
    "verified-ledger",
];

/// The longest request line, newline included.
pub const MAX_LINE: usize = 1 << 20;

/// How much more of a line past [`MAX_LINE`] is read, and for how long,
/// before its connection is closed ([`read_on`]).
const READ_ON_BYTES: usize = 1 << 20;
const READ_ON_FOR: Duration = Duration::from_secs(1);

/// Under `observed-native`, the longest ledger line the broker lets
/// hallpass write, newline included (bn-285i).
///
/// It is the bytes of a write the sensor captures whole
/// ([`crate::observer::collect::HELPER_CAP`]). The observer
/// judges a spend only from a line it captured whole, so the broker refuses
/// a spend whose line could be longer ([`line_bound`]), before hallpass is
/// called. A debit with one target and every field at hallpass 0.2.0's
/// limit fits (its line is measured in the tests); a debit with many
/// targets or a large batch may not.
pub const LEDGER_LINE_MAX: usize = crate::observer::collect::HELPER_CAP;

/// The longest time hallpass 0.2.0 writes in a ledger line (RFC 3339 in
/// UTC, nanoseconds), for [`line_bound`].
const TIME_MAX: &str = "9999-12-31T23:59:59.999999999Z";

/// The most bytes a destination's label takes in a ledger line, for
/// [`line_bound`]: hallpass takes at most 64 characters, and a character
/// takes at most 6 bytes in JSON (`\uXXXX`).
const LABEL_MAX_BYTES: usize = 64 * 6;

/// The most connections open at once.
pub const MAX_CONNECTIONS: usize = 64;

/// The lock wait when a request names none.
pub const DEFAULT_LOCK_TIMEOUT_MS: u64 = 10_000;

/// The longest lock wait a request may ask for.
pub const MAX_LOCK_TIMEOUT_MS: u64 = 60_000;

/// Events a watch connection may have queued before it is dropped.
const WATCH_QUEUE: usize = 64;

/// How old the last re-read that found the pass good may be, from its
/// start, for a spend to rely on it (bn-111o). Past it every spend is
/// refused (`pass-stale`) until a re-read answers. Two re-reads in a row
/// that take 2.5 s each stay within it.
const STALE_AFTER: Duration = Duration::from_secs(7);
const _: () = assert!(STALE_AFTER.as_secs() >= crate::pass::RECHECK_INTERVAL.as_secs() + 5);

/// How long a `stop`, or a spend on a stale re-read, waits for a new
/// re-read. One that answers takes milliseconds.
const ANSWER_WAIT: Duration = Duration::from_millis(500);

/// The socket's name in the broker's directory.
const SOCKET_NAME: &str = "pass-broker.sock";

/// Where the run's socket is inside the private root of `--profile
/// native` (bn-y5f): a directory of its own, bound read-only from the
/// host, so that the host-side socket's path is not there.
pub const NATIVE_DIR: &str = "/run/playpen";

/// The run's socket's path inside the private root.
#[must_use]
pub fn native_socket() -> PathBuf {
    Path::new(NATIVE_DIR).join(SOCKET_NAME)
}

/// The warning hallpass adds to an allowed spend that checked no target
/// (`hallpass spend` without `--to`), word for word.
const NO_TARGET_CHECKED: &str = "no destination was checked: this spend has no --to target, and the pass does not set require_target_v1. Supply --to for each debit. The owner can add require_target_v1 = true to the pass to refuse debits without a target";

/// The hallpass state directory, held open from the start of the run.
///
/// Every spend writes the witness through the descriptor, so renaming a
/// directory above it does not send the witness somewhere else; a path
/// that no longer leads to it refuses the broker's work instead.
#[derive(Debug)]
pub struct StateGuard {
    /// As hallpass names it from the environment (`XDG_STATE_HOME`, else
    /// `HOME`): `.../hallpass`.
    given: PathBuf,
    /// The same, with every link resolved: what the mount hides.
    canonical: PathBuf,
    /// The directory, opened `O_PATH`.
    fd: Arc<OwnedFd>,
}

impl StateGuard {
    /// The state directory hallpass would use in this environment.
    ///
    /// # Errors
    /// When neither `XDG_STATE_HOME` nor `HOME` is absolute.
    pub fn path_from_env() -> Result<PathBuf, String> {
        StateDir::from_env()
            .path()
            .map(Path::to_path_buf)
            .map_err(|e| format!("--pass-broker: {e}"))
    }

    /// Opens the state directory, creating it (mode 0700) when it is not
    /// there yet, as hallpass's first spend would.
    ///
    /// # Errors
    /// When there is none, it cannot be created or opened, is a link, or
    /// others can read or change it.
    pub fn open() -> Result<Self, String> {
        Self::open_at(Self::path_from_env()?)
    }

    /// As [`StateGuard::open`], for the directory `given`.
    fn open_at(given: PathBuf) -> Result<Self, String> {
        let shown = given.display();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&given)
            .map_err(|e| {
                format!("--pass-broker: cannot create the hallpass state directory {shown}: {e}")
            })?;
        let meta = std::fs::symlink_metadata(&given).map_err(|e| {
            format!("--pass-broker: cannot read the hallpass state directory {shown}: {e}")
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "--pass-broker: the hallpass state directory {shown} is a symbolic link or not a directory; hallpass refuses it, so the broker could not record a spend"
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "--pass-broker: the hallpass state directory {shown} has mode {:04o}, so other users can read or change the witnesses; run `chmod 700 {shown}`",
                meta.mode() & 0o7777
            ));
        }
        let canonical = std::fs::canonicalize(&given)
            .map_err(|e| format!("--pass-broker: cannot resolve {shown}: {e}"))?;
        let fd = nix::fcntl::open(
            &canonical,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("--pass-broker: cannot open {shown}: {e}"))?;
        Ok(Self {
            given,
            canonical,
            fd: Arc::new(fd),
        })
    }

    /// The directory as the environment names it.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.given
    }

    /// The directory with links resolved.
    #[must_use]
    pub fn canonical(&self) -> &Path {
        &self.canonical
    }

    /// The held directory as a path of this process.
    fn held_path(&self) -> String {
        format!("/proc/self/fd/{}", self.fd.as_raw_fd())
    }

    /// hallpass's handle on the held directory. The trailing `.` makes the
    /// path name the directory itself, not the `/proc` link to it.
    fn state_dir(&self) -> StateDir {
        StateDir::new(format!("{}/.", self.held_path()))
    }

    /// Why the path no longer leads to the held directory, or `None`.
    fn moved(&self) -> Option<String> {
        self.held().moved()
    }

    /// The state directory as a [`crate::pass::HeldDir`], for the
    /// supervisor's re-read: a moved state directory stops the run.
    #[must_use]
    pub fn held(&self) -> crate::pass::HeldDir {
        crate::pass::HeldDir {
            fd: Arc::clone(&self.fd),
            path: self.given.clone(),
            what: "the hallpass state directory",
            breaks: "host tools would no longer find the witness the broker writes",
        }
    }
}

/// The broker's socket, its private directory and the state directory,
/// made before the sandbox. Dropping it removes the socket and the
/// directory.
#[derive(Debug)]
pub struct Broker {
    /// The new 0700 directory that holds the socket.
    dir: PathBuf,
    /// The socket.
    socket: PathBuf,
    /// The listening socket.
    listener: UnixListener,
    /// The hallpass state directory.
    state: StateGuard,
    /// With `--profile native`: the run's own socket, bound into the
    /// private root at [`NATIVE_DIR`].
    run: Option<RunSocket>,
    /// Under `observed-native` (bn-285i): the broker is the run's
    /// registered helper. It refuses a spend whose ledger line could be
    /// longer than [`LEDGER_LINE_MAX`], or that the pass as it was at the
    /// run's start does not allow.
    observed: bool,
}

/// The socket of one native run (bn-y5f). The command's user ID is not the
/// caller's, so the host-side socket, which answers the caller only, is no
/// use to it. What keeps other runs and users from this one is where it
/// lies: a directory of its own inside the broker's 0700 one, which the
/// caller owns, so nothing of another user reaches it on the host, and
/// only this run's private root has it bound. The directory is 0711 and
/// the socket 0666 so that the command's ID can connect there. The peer
/// test, the run's command ID only, is a layer on top; it does not rely
/// on that ID being the run's alone (with `--identity caller` it is the
/// caller's) (review cr-8qh6um).
#[derive(Debug)]
struct RunSocket {
    dir: PathBuf,
    socket: PathBuf,
    listener: UnixListener,
}

impl Broker {
    /// Makes a new 0700 directory (in the runtime directory, else the
    /// temporary one) and a listening socket in it; with `native`, also
    /// the run's own socket ([`RunSocket`]); with `observed`, a broker
    /// under `observed-native` (bn-285i).
    ///
    /// # Errors
    /// When a directory or a socket cannot be made.
    pub fn create(state: StateGuard, native: bool, observed: bool) -> Result<Self, String> {
        let dir = crate::sandbox::private_dir().map_err(|e| format!("--pass-broker: {e}"))?;
        let socket = dir.join(SOCKET_NAME);
        let listener = match UnixListener::bind(&socket) {
            Ok(l) => l,
            Err(e) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(format!(
                    "--pass-broker: cannot listen on {}: {e}",
                    socket.display()
                ));
            }
        };
        let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600));
        let mut broker = Self {
            dir,
            socket,
            listener,
            state,
            run: None,
            observed,
        };
        if native {
            broker.run = Some(RunSocket::create(&broker.dir)?);
        }
        Ok(broker)
    }

    /// With `--profile native`: the host directory to bind at
    /// [`NATIVE_DIR`].
    #[must_use]
    pub fn run_dir(&self) -> Option<&Path> {
        self.run.as_ref().map(|r| r.dir.as_path())
    }

    /// The run's socket's host path, with `--profile native`.
    #[must_use]
    pub fn run_socket(&self) -> Option<&Path> {
        self.run.as_ref().map(|r| r.socket.as_path())
    }

    /// The socket's path as the command sees it: the run's own inside the
    /// private root with `--profile native`, else the host-side one.
    #[must_use]
    pub fn command_socket(&self) -> PathBuf {
        if self.run.is_some() {
            native_socket()
        } else {
            self.socket.clone()
        }
    }

    /// The socket's path.
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The hallpass state directory.
    #[must_use]
    pub const fn state(&self) -> &StateGuard {
        &self.state
    }

    /// The listening socket's descriptor number.
    #[must_use]
    pub fn listener_fd(&self) -> i32 {
        self.listener.as_raw_fd()
    }

    /// The listening sockets' descriptor numbers: the host-side one and the
    /// run's.
    #[must_use]
    pub fn listener_fds(&self) -> Vec<i32> {
        std::iter::once(self.listener.as_raw_fd())
            .chain(self.run.as_ref().map(|r| r.listener.as_raw_fd()))
            .collect()
    }
}

impl RunSocket {
    fn create(parent: &Path) -> Result<Self, String> {
        let dir = parent.join("run");
        std::fs::DirBuilder::new()
            .mode(0o711)
            .create(&dir)
            .map_err(|e| format!("--pass-broker: cannot make {}: {e}", dir.display()))?;
        // The mode is set after the umask.
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o711)).map_err(|e| {
            format!(
                "--pass-broker: cannot set the mode of {}: {e}",
                dir.display()
            )
        })?;
        let socket = dir.join(SOCKET_NAME);
        let listener = UnixListener::bind(&socket).map_err(|e| {
            let _ = std::fs::remove_dir(&dir);
            format!("--pass-broker: cannot listen on {}: {e}", socket.display())
        })?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).map_err(|e| {
            format!(
                "--pass-broker: cannot set the mode of {}: {e}",
                socket.display()
            )
        })?;
        Ok(Self {
            dir,
            socket,
            listener,
        })
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        if let Some(r) = &self.run {
            let _ = std::fs::remove_file(&r.socket);
            let _ = std::fs::remove_dir(&r.dir);
        }
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

/// What the broker did, as it reports it to P when it ends.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, Deserialize)]
pub struct Stats {
    /// Connections accepted from the caller's uid.
    pub connections: u64,
    /// Connections refused: another uid, or too many at once.
    pub refused_connections: u64,
    /// Request lines read.
    pub requests: u64,
    /// Spend requests that recorded a debit (batches count once).
    pub recorded: u64,
    /// Spend requests refused, by hallpass or by the broker.
    pub refused: u64,
    /// Requests answered with an error.
    pub errors: u64,
    /// Spend requests whose ledger line hallpass appended: those allowed,
    /// and those whose error says the line was recorded (bn-3bdr). Under
    /// `observed-native` the broker's end line gives this count.
    #[serde(default)]
    pub appended: u64,
    /// Under `observed-native`, why the broker's end line could not be
    /// written, if it could not (bn-3bdr): the run then reads incomplete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_line_error: Option<String>,
}

/// P's end of the broker.
#[derive(Debug)]
pub struct Link {
    /// B, until it was waited for.
    pid: Option<Pid>,
    /// To B: `stop REASON` lines; end of file ends B.
    control: Option<OwnedFd>,
    /// From B: its [`Stats`] as one line when it ends.
    stats: OwnedFd,
}

impl Link {
    /// Tells B that P is stopping the command, and why.
    pub fn stopping(&self, reason: &str) {
        if let Some(c) = &self.control {
            crate::sandbox::write_line(c, &format!("stop {reason}"));
        }
    }

    /// P's descriptors of the link, for a child of P to close.
    #[must_use]
    pub fn raw_fds(&self) -> Vec<i32> {
        self.control
            .iter()
            .map(std::os::fd::AsRawFd::as_raw_fd)
            .chain([self.stats.as_raw_fd()])
            .collect()
    }

    /// A pidfd of B, for the observer service to register it as the run's
    /// helper (bn-285i). B is P's child and is waited for only by P, so its
    /// PID names it until then.
    ///
    /// # Errors
    /// When B was waited for, or `pidfd_open` fails.
    pub fn pidfd(&self) -> std::io::Result<OwnedFd> {
        use std::os::fd::FromRawFd as _;
        let pid = self
            .pid
            .ok_or_else(|| std::io::Error::other("the broker has ended"))?;
        // SAFETY: pidfd_open takes a PID and flags and returns a new
        // descriptor or -1.
        let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), 0_u32) };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a new descriptor this process owns.
        Ok(unsafe { OwnedFd::from_raw_fd(i32::try_from(r).unwrap_or(-1)) })
    }

    /// Kills B and waits for it, up to [`crate::sandbox::REAP_WAIT`]: a B
    /// that `SIGKILL` does not end by then (in uninterruptible sleep, on a
    /// filesystem that does not answer) is left, and P goes on (bn-1wqu).
    ///
    /// # Errors
    /// B was left running: what it was doing, and what that means.
    fn kill(&mut self) -> Result<(), String> {
        let Some(pid) = self.pid.take() else {
            return Ok(());
        };
        let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL);
        crate::sandbox::reap_within(pid, crate::sandbox::REAP_WAIT).map_err(|why| {
            format!(
                "the pass broker did not end and was left running: {why}. Until it ends it \
                 holds the pass's ledger open, and under --profile observed-native the \
                 observer service keeps the run open (HELPER-LIVE in its status) and closes \
                 it once the broker has ended"
            )
        })
    }

    /// Ends B and returns what it did, or `None` when it did not say, and
    /// why B was left running when `SIGKILL` did not end it.
    #[must_use]
    pub fn finish(mut self) -> (Option<Stats>, Option<String>) {
        drop(self.control.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut line = Vec::new();
        let mut buf = [0u8; 4096];
        while !line.ends_with(b"\n") {
            let left = deadline.saturating_duration_since(Instant::now());
            let ms = u16::try_from(left.as_millis().clamp(1, 5000)).unwrap_or(5000);
            let mut fds = [nix::poll::PollFd::new(
                self.stats.as_fd(),
                nix::poll::PollFlags::POLLIN,
            )];
            match nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(ms)) {
                Ok(0) => break,
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(_) => break,
            }
            match nix::unistd::read(&self.stats, &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => line.extend_from_slice(&buf[..n]),
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        // B exits right after the line; one that does not is killed.
        let left = match self.pid {
            Some(pid) if crate::sandbox::reap_within(pid, Duration::from_secs(1)).is_ok() => {
                self.pid = None;
                None
            }
            _ => self.kill().err(),
        };
        (serde_json::from_slice(line.trim_ascii()).ok(), left)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Err(why) = self.kill() {
            sayln!("playpen: {why}");
        }
    }
}

/// Forks B for `plan`, when it has a broker.
///
/// # Errors
/// When the plan has a broker but no pass, or [`start`] fails.
pub fn start_for(plan: &crate::sandbox::Plan) -> Result<Option<Link>, String> {
    // The run's socket answers the command's ID: the workload's, or the
    // caller's with --identity caller.
    let command_uid = plan
        .workload
        .as_ref()
        .map_or_else(|| getuid().as_raw(), |w| w.uid);
    match (&plan.broker, &plan.watch) {
        (Some(b), Some(w)) => start(b, w, command_uid).map(Some),
        (Some(_), None) => Err("--pass-broker needs --pass".to_owned()),
        (None, _) => Ok(None),
    }
}

/// Forks B. P must be single-threaded; B serves until P closes the link.
///
/// # Errors
/// When a pipe or the fork fails.
pub fn start(broker: &Arc<Broker>, watch: &PassWatch, command_uid: u32) -> Result<Link, String> {
    let pipe = || nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"));
    let (control_r, control_w) = pipe()?;
    let (stats_r, stats_w) = pipe()?;
    let parent = nix::unistd::getpid();
    match crate::sandbox::fork_checked()? {
        ForkResult::Child => {
            drop(control_w);
            drop(stats_r);
            let code = serve(
                broker,
                watch.clone(),
                control_r,
                stats_w,
                parent,
                command_uid,
            );
            // SAFETY: _exit ends the process at once; nothing B inherited is
            // dropped or flushed.
            unsafe { libc::_exit(code) }
        }
        ForkResult::Parent { child } => Ok(Link {
            pid: Some(child),
            control: Some(control_w),
            stats: stats_r,
        }),
    }
}

/// B's setup, then its accept loop. Returns only when B cannot run.
fn serve(
    broker: &Arc<Broker>,
    watch: PassWatch,
    control: OwnedFd,
    stats: OwnedFd,
    parent: Pid,
    command_uid: u32,
) -> i32 {
    use nix::sys::signal::{SigHandler, SigSet, SigmaskHow, Signal, signal, sigprocmask};
    // A process group of its own: a Ctrl-C or Ctrl-Z at the terminal is
    // for the command and P, not for B, which P ends itself.
    let _ = nix::unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0));
    if crate::sandbox::die_with_parent(parent).is_err() {
        return 1;
    }
    for sig in [
        Signal::SIGINT,
        Signal::SIGQUIT,
        Signal::SIGHUP,
        Signal::SIGTERM,
        Signal::SIGUSR1,
        Signal::SIGUSR2,
        Signal::SIGPIPE,
        Signal::SIGTSTP,
        Signal::SIGTTIN,
        Signal::SIGTTOU,
    ] {
        // SAFETY: SIG_IGN installs no handler code.
        let _ = unsafe { signal(sig, SigHandler::SigIgn) };
    }
    let _ = sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None);
    let shown = watch.dir().file();
    let interval = watch.interval;
    let shared = Arc::new(Shared {
        broker: Arc::clone(broker),
        dir: watch.dir().clone(),
        shown,
        start: watch.start_pass().clone(),
        status: Mutex::new(Status::default()),
        turn: Condvar::new(),
        subscribers: Mutex::new(Vec::new()),
        counts: Counts::default(),
        active: AtomicUsize::new(0),
        recheck_ms: u64::try_from(interval.as_millis()).unwrap_or(u64::MAX),
    });
    let mut watch = watch;
    let first = Instant::now();
    shared.recheck(&mut watch);
    {
        let shared = Arc::clone(&shared);
        if std::thread::Builder::new()
            .name("watch".into())
            .spawn(move || watch_loop(&shared, &mut watch, first, interval))
            .is_err()
        {
            return 1;
        }
    }
    {
        let shared = Arc::clone(&shared);
        if std::thread::Builder::new()
            .name("control".into())
            .spawn(move || control_loop(&shared, &control, &stats))
            .is_err()
        {
            return 1;
        }
    }
    if let Some(run) = &broker.run {
        let shared = Arc::clone(&shared);
        let Ok(listener) = run.listener.try_clone() else {
            return 1;
        };
        if std::thread::Builder::new()
            .name("run-socket".into())
            .spawn(move || {
                for stream in listener.incoming().flatten() {
                    accept(&shared, stream, command_uid);
                }
            })
            .is_err()
        {
            return 1;
        }
    }
    for stream in broker.listener.incoming() {
        let Ok(stream) = stream else {
            continue;
        };
        accept(&shared, stream, getuid().as_raw());
    }
    1
}

/// Re-reads the pass every `interval`, from the start of one re-read to
/// the start of the next, and at once when one is asked for
/// ([`Shared::re_read_now`]). Only this thread re-reads once B serves, so a
/// re-read that stalls holds nothing another thread needs (bn-111o).
fn watch_loop(shared: &Shared, watch: &mut PassWatch, first: Instant, interval: Duration) {
    let mut next = first + interval;
    loop {
        let left = next.saturating_duration_since(Instant::now());
        let asked = shared
            .turn
            .wait_timeout_while(lock(&shared.status), left, |s| s.asked == s.answered)
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .asked;
        next = Instant::now() + interval;
        shared.recheck(watch);
        lock(&shared.status).answered = asked;
        shared.turn.notify_all();
    }
}

/// Now, on the clock [`STALE_AFTER`] is measured by: `CLOCK_BOOTTIME`,
/// which goes on while the host is suspended and while B is stopped.
fn boot_time() -> Duration {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the timespec it is given.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut t) };
    Duration::new(
        u64::try_from(t.tv_sec).unwrap_or(0),
        u32::try_from(t.tv_nsec).unwrap_or(0),
    )
}

/// Whether, at `now`, the last re-read that found the pass good began too
/// long ago to spend on; so is none at all.
fn stale(good: Option<Duration>, now: Duration) -> bool {
    good.is_none_or(|g| now.saturating_sub(g) > STALE_AFTER)
}

/// Reads P's `stop` lines; at end of file sends the stats and ends B. It
/// never reads the pass, so no stalled read delays it (bn-111o).
fn control_loop(shared: &Arc<Shared>, control: &OwnedFd, stats: &OwnedFd) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match nix::unistd::read(control, &mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => break,
        }
        while let Some(at) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=at).collect();
            let text = String::from_utf8_lossy(&line);
            if let Some(reason) = text.trim_end().strip_prefix("stop ") {
                shared.stopping(reason);
            }
        }
    }
    // Under observed-native, the end line (bn-3bdr): the ledger lines B
    // appended, written in the ledger's directory, which the service's
    // closure needs the sensor to have matched and compares with the run's
    // records of B's writes. A failure (no O_TMPFILE there, a directory B
    // cannot write, or the run's broker authority revoked) leaves the run
    // incomplete, or it was already violated; B says why, on its standard
    // error and in its stats (the report's `broker.activity`).
    // No spend reaches hallpass from here on, and every one that may have
    // is in `appended` (bn-3bdr; `Counts::end`).
    let mut counts = shared.counts.end();
    if shared.broker.observed
        && let Err(e) = shared.dir.probe(counts.appended)
    {
        let why = format!("the end line in the pass's directory: {e}");
        sayln!(
            "playpen: pass broker: could not write {why}; the observer reads its count from the failed write when the sensor captured it whole, and otherwise reads the run incomplete unless its broker was revoked"
        );
        counts.end_line_error = Some(why);
    }
    let line = serde_json::to_string(&counts).unwrap_or_default();
    crate::sandbox::write_line(stats, &line);
    // SAFETY: as in `start`: B ends here, dropping and flushing nothing.
    unsafe { libc::_exit(0) }
}

/// Counters behind [`Stats`].
#[derive(Default)]
struct Counts {
    connections: AtomicU64,
    refused_connections: AtomicU64,
    requests: AtomicU64,
    recorded: AtomicU64,
    refused: AtomicU64,
    errors: AtomicU64,
    /// Spends that may have appended a ledger line (bn-3bdr): each is
    /// added before hallpass is asked ([`Counts::spend_begins`]) and taken
    /// away once its reply says it appended none.
    appended: AtomicU64,
    /// Set as B ends ([`Counts::end`]): no spend begins after.
    ending: AtomicBool,
}

impl Counts {
    /// A spend is about to ask hallpass: counts it in `appended`, or says
    /// `false`, and counts nothing, when B is ending (bn-3bdr).
    ///
    /// The add comes before the read of `ending`, and [`Counts::end`] sets
    /// `ending` before it reads `appended`, all `SeqCst`: either this add
    /// precedes that read and the spend is in the count, or this read
    /// follows the set and the spend asks hallpass nothing. No append can
    /// follow the end line's count (review of 7c5b27c9). A spend in flight
    /// as B ends is counted though it may append nothing: a false
    /// `incomplete`, never a clean read of an unseen append.
    fn spend_begins(&self) -> bool {
        self.appended.fetch_add(1, Ordering::SeqCst);
        if self.ending.load(Ordering::SeqCst) {
            self.appended.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        true
    }

    /// A spend that began appended no line, by its reply ([`appended`]).
    fn spend_appended_nothing(&self) {
        self.appended.fetch_sub(1, Ordering::SeqCst);
    }

    /// B ends: no spend begins from now on; the stats, `appended` read
    /// after that.
    fn end(&self) -> Stats {
        self.ending.store(true, Ordering::SeqCst);
        self.snapshot()
    }
}

impl Counts {
    fn snapshot(&self) -> Stats {
        let get = |a: &AtomicU64| a.load(Ordering::SeqCst);
        Stats {
            connections: get(&self.connections),
            refused_connections: get(&self.refused_connections),
            requests: get(&self.requests),
            recorded: get(&self.recorded),
            refused: get(&self.refused),
            errors: get(&self.errors),
            appended: get(&self.appended),
            end_line_error: None,
        }
    }
}

fn bump(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

/// Why the broker refuses every spend from now on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Withdrawn {
    code: &'static str,
    message: String,
}

/// A re-read that found the pass good: when it began, and the digest of the
/// very bytes it judged. The two are set together, from one read, and only
/// by [`Shared::recheck`]: a spend is pinned to this digest and to no other
/// (bn-2ssq).
#[derive(Debug, Clone, Copy)]
struct Good {
    began: Duration,
    digest: Digest,
}

/// What the broker last saw of the pass.
#[derive(Debug, Default)]
struct Status {
    /// The digest of the last read, if it could be read; whatever was found
    /// of it, so it is only for showing.
    digest: Option<Digest>,
    /// The kind and digest of the last event sent, so a repeated finding is
    /// not sent again.
    last_event: Option<(&'static str, Option<Digest>)>,
    /// Set once: every later spend is refused with it. Only a `stopping`
    /// not yet announced gives way, to what the re-read then finds.
    withdrawn: Option<Withdrawn>,
    /// P is stopping the command.
    stopping: bool,
    /// The `stopping` event is out, or about to be.
    announced: bool,
    /// The last re-read's snapshot.
    last: Arc<Snapshot>,
    /// The last re-read that found the pass good ([`boot_time`]).
    good: Option<Good>,
    /// Re-reads asked for, and the count the last finished one began at.
    asked: u64,
    answered: u64,
}

/// What every thread of B shares.
struct Shared {
    broker: Arc<Broker>,
    dir: PassDir,
    /// The pass's path, as P verified it.
    shown: PathBuf,
    /// The pass as P verified it at start.
    start: hallpass::Pass,
    /// Held for moments only, never across a read of the pass.
    status: Mutex<Status>,
    /// Told when `asked` or `answered` of `status` changes.
    turn: Condvar,
    subscribers: Mutex<Vec<SyncSender<String>>>,
    counts: Counts,
    active: AtomicUsize,
    recheck_ms: u64,
}

/// A poisoned lock only means another thread panicked holding it; the
/// data is still what it last wrote.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One read of the pass, as `pass` and every watch event give it.
#[derive(Debug, Default)]
struct Snapshot {
    digest: Option<Digest>,
    pass_id: Option<String>,
    state: Option<&'static str>,
    window: Value,
    text: Option<String>,
    error: Option<Value>,
}

impl Snapshot {
    fn fields(&self) -> serde_json::Map<String, Value> {
        let mut m = serde_json::Map::new();
        m.insert("digest".into(), json!(self.digest.map(|d| d.to_string())));
        m.insert("pass_id".into(), json!(self.pass_id));
        m.insert("state".into(), json!(self.state));
        m.insert("window".into(), self.window.clone());
        m.insert("text".into(), json!(self.text));
        m.insert("error".into(), self.error.clone().unwrap_or(Value::Null));
        m
    }
}

impl Shared {
    /// Reads the pass through the held directory now.
    fn read(&self) -> (Snapshot, Option<hallpass::LoadedPass>) {
        let now = OffsetDateTime::now_utc();
        match self.dir.load_bytes(&self.shown) {
            Ok((loaded, bytes)) => {
                let state = loaded.pass.window_at(now);
                let snap = Snapshot {
                    digest: Some(loaded.digest),
                    pass_id: Some(loaded.pass.id.clone()),
                    state: Some(state.as_str()),
                    window: window_json(&loaded.pass, &state),
                    text: Some(String::from_utf8_lossy(&bytes).into_owned()),
                    error: None,
                };
                (snap, Some(loaded))
            }
            Err(e) => (
                Snapshot {
                    digest: None,
                    pass_id: None,
                    state: None,
                    window: Value::Null,
                    text: None,
                    error: Some(error_json("pass", &e)),
                },
                None,
            ),
        }
    }

    /// Re-reads the pass, judges it as P does, and sends an event for
    /// anything new. A finding that stops the run withdraws every later
    /// spend.
    fn recheck(&self, watch: &mut PassWatch) {
        let began = boot_time();
        let now = OffsetDateTime::now_utc();
        let (snap, loaded) = self.read();
        let snap = Arc::new(snap);
        let gone = self
            .dir
            .moved()
            .map(|why| ("moved", why))
            .or_else(|| self.broker.state.moved().map(|why| ("state-moved", why)));
        let (kind, message): (&'static str, Option<String>) = match (gone, &loaded) {
            (Some((kind, why)), _) => (kind, Some(why)),
            (None, Some(loaded)) => match watch.judge(&loaded.pass, loaded.digest, now) {
                Recheck::Unchanged => ("pass", None),
                Recheck::Edited(m) => ("pass", Some(m)),
                Recheck::Stop(m) => match snap.state {
                    Some(s @ ("revoked" | "expired" | "not-yet-valid")) => (s, Some(m)),
                    _ => ("narrowed", Some(m)),
                },
            },
            (None, None) => {
                let msg = snap
                    .error
                    .as_ref()
                    .and_then(|e| e["error"]["message"].as_str());
                (
                    "unreadable",
                    Some(format!(
                        "the pass can no longer be read ({})",
                        msg.unwrap_or("unknown error")
                    )),
                )
            }
        };
        let mut status = lock(&self.status);
        let first = status.last_event.is_none();
        status.digest = snap.digest;
        status.last = Arc::clone(&snap);
        if kind == "pass"
            && let Some(digest) = snap.digest
        {
            status.good = Some(Good { began, digest });
        }
        let key = (kind, snap.digest);
        if status.last_event == Some(key) {
            return;
        }
        status.last_event = Some(key);
        let open = status
            .withdrawn
            .as_ref()
            .is_none_or(|w| w.code == "stopping" && !status.announced);
        if kind != "pass" && open {
            status.withdrawn = Some(Withdrawn {
                code: match kind {
                    "moved" => "pass-moved",
                    "unreadable" => "pass-unreadable",
                    other => other,
                },
                message: message.clone().unwrap_or_default(),
            });
        }
        drop(status);
        // The first read at start is the baseline, not news.
        if !first {
            self.broadcast(kind, &snap, message.as_deref());
        }
    }

    /// Has the watch thread re-read the pass now, and waits up to
    /// [`ANSWER_WAIT`]: whether that re-read finished, its event sent.
    fn re_read_now(&self) -> bool {
        let want = {
            let mut status = lock(&self.status);
            status.asked += 1;
            status.asked
        };
        self.turn.notify_all();
        self.turn
            .wait_timeout_while(lock(&self.status), ANSWER_WAIT, |s| s.answered < want)
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .answered
            >= want
    }

    /// P is stopping the command. Spends end first, before anything that
    /// can wait (bn-111o). Then a re-read, so that when it answers its
    /// finding comes before the `stopping` event; one that does not is not
    /// waited for beyond [`ANSWER_WAIT`], and its finding comes after, if
    /// it ever does.
    fn stopping(&self, reason: &str) {
        {
            let mut status = lock(&self.status);
            status.stopping = true;
            if status.withdrawn.is_none() {
                status.withdrawn = Some(Withdrawn {
                    code: "stopping",
                    message: format!("playpen is stopping the command: {reason}"),
                });
            }
        }
        self.re_read_now();
        let snap = {
            let mut status = lock(&self.status);
            status.announced = true;
            Arc::clone(&status.last)
        };
        self.broadcast("stopping", &snap, Some(reason));
    }

    fn broadcast(&self, kind: &str, snap: &Snapshot, message: Option<&str>) {
        let mut event = snap.fields();
        event.insert("op".into(), json!("watch"));
        event.insert("event".into(), json!(kind));
        event.insert("message".into(), json!(message));
        event.insert(
            "at".into(),
            json!(crate::hallpass_local::stamp(OffsetDateTime::now_utc())),
        );
        let line = self.finish_reply(Value::Object(event)).to_string();
        lock(&self.subscribers).retain(|s| match s.try_send(line.clone()) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => false,
        });
    }

    /// Replaces the `/proc/self/fd` paths B reads through with the host
    /// paths P verified, in every string of `v`.
    fn finish_reply(&self, mut v: Value) -> Value {
        let pass_dir = self.dir.held_path();
        let state_held = self.broker.state.held_path();
        let pairs = [
            (
                format!("{state_held}/."),
                self.broker.state.given.display().to_string(),
            ),
            (state_held, self.broker.state.given.display().to_string()),
            (pass_dir, self.dir.path().display().to_string()),
        ];
        scrub(&mut v, &pairs);
        v
    }

    /// What is latched, and whether the last good re-read is stale.
    fn look(&self) -> (Option<Withdrawn>, bool) {
        Self::looked(&lock(&self.status))
    }

    fn looked(status: &Status) -> (Option<Withdrawn>, bool) {
        let good = status.good.map(|g| g.began);
        (status.withdrawn.clone(), stale(good, boot_time()))
    }

    /// The handover of a spend to hallpass: the handle to spend with and
    /// the digest to pin it to, or why not. Every spend goes through here,
    /// once its request is ready, and calls hallpass next.
    ///
    /// The look is under the lock [`Shared::stopping`] sets its refusal
    /// under, so each spend is either handed over before the stop, and then
    /// in progress when it arrives, or refused; whatever stalled or took
    /// its time since [`Shared::withdrawn`] (review of 21fa7bef). The lock
    /// is not held while hallpass spends: the stop would wait for that.
    ///
    /// The digest is that of the last re-read that found the pass good,
    /// taken under the same lock. hallpass reads the pass again under the
    /// ledger's lock and records nothing unless it has that digest, so an
    /// edit no re-read has judged is never spent under (bn-2ssq).
    fn hand_over(&self, timeout: Duration) -> Result<(Hallpass, Digest), Withdrawn> {
        let pass = hallpass_for(self, timeout);
        let (looked, good) = {
            let status = lock(&self.status);
            (Self::looked(&status), status.good)
        };
        match (judge(looked), good) {
            (Some(w), _) => Err(w),
            (None, Some(good)) => Ok((pass, good.digest)),
            (None, None) => Err(pass_stale()),
        }
    }

    /// Spends through `spend`, given a handle and the digest to pin every
    /// debit to ([`spend_judged`]). `timeout` is for both tries together.
    fn spend<O>(
        &self,
        timeout: Duration,
        client: Option<Digest>,
        spend: impl FnMut(&Hallpass, Digest) -> O,
        changed: impl Fn(&O) -> Option<Digest>,
    ) -> Result<O, Withdrawn> {
        let began = Instant::now();
        spend_judged(
            client,
            || self.hand_over(timeout.saturating_sub(began.elapsed())),
            || self.re_read_now(),
            spend,
            changed,
        )
    }

    /// The reason every spend is refused, if one is.
    ///
    /// A spend never relies on a re-read older than [`STALE_AFTER`]: it
    /// asks for a new one, and is refused when that does not answer at
    /// once. No other thread has to act for that, and nothing is latched:
    /// once a re-read finds the pass good, spends go on (bn-111o).
    fn withdrawn(&self) -> Option<Withdrawn> {
        refusal(
            || self.look(),
            || self.re_read_now(),
            || {
                let of = |code| move |message| Withdrawn { code, message };
                self.dir
                    .moved()
                    .map(of("pass-moved"))
                    .or_else(|| self.broker.state.moved().map(of("state-moved")))
            },
        )
    }
}

/// One spend, only ever under a pass that a re-read has judged (bn-2ssq).
///
/// `hand_over` gives the handle and the digest last judged good, or why no
/// spend is taken; `spend` tries it, pinned to that digest; `changed` says
/// which digest hallpass found when it refused for another one, having
/// recorded nothing. The edit is then judged by a re-read, which may refuse
/// this spend and all later ones, and the spend is tried once more, pinned
/// to what that re-read judged: never to what hallpass, or the client, saw.
///
/// `client` is the digest the client wants the pass to have. Unless it is
/// the judged one, hallpass is not asked: the client can have read an edit
/// that no re-read has judged yet.
///
/// One re-read and two tries at most. hallpass has returned, and holds no
/// lock, when the re-read is waited for ([`ANSWER_WAIT`]); the wait holds
/// only this connection, and one re-read answers all that asked before it
/// began.
fn spend_judged<H, O>(
    client: Option<Digest>,
    hand_over: impl Fn() -> Result<(H, Digest), Withdrawn>,
    re_read: impl Fn() -> bool,
    mut spend: impl FnMut(&H, Digest) -> O,
    changed: impl Fn(&O) -> Option<Digest>,
) -> Result<O, Withdrawn> {
    let mut last = false;
    loop {
        let (pass, judged) = hand_over()?;
        let found = match client {
            Some(wanted) if wanted != judged => None,
            _ => {
                let outcome = spend(&pass, judged);
                match changed(&outcome) {
                    None => return Ok(outcome),
                    found => found,
                }
            }
        };
        if last {
            return Err(pass_changed(&client.map_or_else(
                || "the pass changed again while this spend was tried".to_owned(),
                |wanted| {
                    format!(
                        "the pass does not have the digest the request gives (expected {wanted}, now {})",
                        found.unwrap_or(judged)
                    )
                },
            )));
        }
        last = true;
        // Judged meanwhile: nothing to wait for.
        if found.is_some() && Some(hand_over()?.1) == found {
            continue;
        }
        if !re_read() {
            // A stop may have come instead.
            hand_over()?;
            return Err(pass_changed(&format!(
                "the pass changed, and the re-read that judges the edit did not answer within {} ms",
                ANSWER_WAIT.as_millis()
            )));
        }
    }
}

/// The refusal of one spend whose pass is not the one last judged; the next
/// one may go on.
fn pass_changed(why: &str) -> Withdrawn {
    Withdrawn {
        code: RefusalCode::PassChanged.as_str(),
        message: why.to_owned(),
    }
}

/// The digest hallpass found, when it refused a spend because the pass does
/// not have the one the spend is pinned to.
fn changed_to(refusal: Option<&Refusal>, found: Digest) -> Option<Digest> {
    refusal
        .is_some_and(|r| r.code == RefusalCode::PassChanged)
        .then_some(found)
}

fn spend_changed_to(outcome: &Result<SpendOutcome, HpError>) -> Option<Digest> {
    let o = outcome.as_ref().ok()?;
    changed_to(o.refusal.as_ref(), o.digest)
}

/// [`Shared::withdrawn`], from `look` (what is latched, and whether the last
/// good re-read is stale), `re_read` and `moved`. `moved` reads the
/// filesystem and so can stall: `look` comes first, to refuse without it.
fn refusal(
    look: impl Fn() -> (Option<Withdrawn>, bool),
    re_read: impl FnOnce() -> bool,
    moved: impl FnOnce() -> Option<Withdrawn>,
) -> Option<Withdrawn> {
    let mut first = look();
    if first.0.is_none() && first.1 {
        re_read();
        first = look();
    }
    judge(first).or_else(moved)
}

/// The refusal for a [`Shared::look`], if any.
fn judge((latched, old): (Option<Withdrawn>, bool)) -> Option<Withdrawn> {
    latched.or_else(|| old.then(pass_stale))
}

fn pass_stale() -> Withdrawn {
    Withdrawn {
        code: "pass-stale",
        message: format!(
            "the last re-read that found the pass good began more than {} s ago, so the pass may have been revoked since; spends are refused until a new one finds it good",
            STALE_AFTER.as_secs()
        ),
    }
}

fn scrub(v: &mut Value, pairs: &[(String, String)]) {
    match v {
        Value::String(s) => {
            for (from, to) in pairs {
                if s.contains(from.as_str()) {
                    *s = s.replace(from.as_str(), to);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| scrub(x, pairs)),
        Value::Object(o) => o.values_mut().for_each(|x| scrub(x, pairs)),
        _ => {}
    }
}

/// Checks the peer and the connection limit, then serves the connection on
/// a thread of its own. `allowed` is the one user ID the socket answers:
/// the caller's on the host-side socket, the command's on a native run's.
fn accept(shared: &Arc<Shared>, mut stream: UnixStream, allowed: u32) {
    let refuse = |stream: &mut UnixStream, code: &str, message: &str| {
        bump(&shared.counts.refused_connections);
        let line = json!({
            "result": "error",
            "error": {"code": code, "recording": "not-recorded", "message": message},
            "warnings": [],
        });
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = writeln!(stream, "{line}");
    };
    let peer = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials);
    match peer {
        Ok(c) if c.uid() == allowed => {}
        Ok(c) => {
            refuse(
                &mut stream,
                "peer-refused",
                &format!(
                    "this pass broker socket serves only uid {allowed}, and this connection is from uid {}",
                    c.uid()
                ),
            );
            return;
        }
        Err(e) => {
            refuse(
                &mut stream,
                "peer-refused",
                &format!("the pass broker cannot tell who is connecting ({e})"),
            );
            return;
        }
    }
    if shared.active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
        shared.active.fetch_sub(1, Ordering::SeqCst);
        refuse(
            &mut stream,
            "too-many-connections",
            &format!(
                "the pass broker serves at most {MAX_CONNECTIONS} connections at once; close one and connect again"
            ),
        );
        return;
    }
    bump(&shared.counts.connections);
    let worker = Arc::clone(shared);
    let spawned = std::thread::Builder::new()
        .name("conn".into())
        .spawn(move || {
            connection(&worker, stream);
            worker.active.fetch_sub(1, Ordering::SeqCst);
        });
    if spawned.is_err() {
        shared.active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Reads request lines and answers each, until the client closes, sends a
/// line that is too long, or asks to watch.
fn connection(shared: &Arc<Shared>, stream: UnixStream) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(64 * 1024, read_half);
    let mut out = stream;
    loop {
        let mut line = Vec::new();
        let limit = u64::try_from(MAX_LINE).unwrap_or(u64::MAX);
        match reader.by_ref().take(limit).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if !line.ends_with(b"\n") && line.len() >= MAX_LINE {
            bump(&shared.counts.errors);
            let reply = protocol_error(
                None,
                None,
                "line-too-long",
                &format!(
                    "a request line is at most {MAX_LINE} bytes, newline included; the connection is closed"
                ),
            );
            let _ = writeln!(out, "{reply}");
            // The client sees the end of the replies now, whatever it does.
            let _ = out.shutdown(std::net::Shutdown::Write);
            read_on(&mut reader);
            return;
        }
        bump(&shared.counts.requests);
        let (reply, watch) = handle(shared, &line);
        let reply = shared.finish_reply(reply);
        if writeln!(out, "{reply}").is_err() {
            return;
        }
        if let Some(rx) = watch {
            serve_watch(&out, &rx);
            return;
        }
    }
}

/// Reads the rest of a line that is too long, and what the client has
/// already sent after it, and drops both. A socket closed with bytes unread
/// gives its client a connection reset after the reply, in place of the end
/// of file (bn-1s6n). At most [`READ_ON_BYTES`] more and [`READ_ON_FOR`] in
/// all, so a client that goes on sending, fast or slowly, does not keep its
/// place among [`MAX_CONNECTIONS`]. Past the line's end it waits for
/// nothing: a client that stays connected would keep its place too.
fn read_on(reader: &mut BufReader<UnixStream>) {
    let end = Instant::now() + READ_ON_FOR;
    let mut left = READ_ON_BYTES;
    let mut chunk = vec![0u8; reader.capacity()];
    while left > 0 {
        let wait = end.saturating_duration_since(Instant::now());
        if wait.is_zero() || reader.get_ref().set_read_timeout(Some(wait)).is_err() {
            return;
        }
        let most = left.min(chunk.len());
        // What the reader holds, then the socket itself: a fill of the
        // reader's buffer could pass the limit.
        let got = if reader.buffer().is_empty() {
            reader.get_mut().read(&mut chunk[..most])
        } else {
            reader.read(&mut chunk[..most])
        };
        let (n, line_ended) = match got {
            Ok(0) => return,
            Ok(n) => (n, chunk[..n].contains(&b'\n')),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        if line_ended && reader.get_ref().set_nonblocking(true).is_err() {
            return;
        }
        left = left.saturating_sub(n);
    }
}

/// Sends the events of one watch connection until it closes or B ends.
fn serve_watch(out: &UnixStream, rx: &Receiver<String>) {
    let mut out = out;
    let mut sink = [0u8; 4096];
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(line) => {
                if writeln!(out, "{line}").is_err() {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        // Anything the client sends now is ignored; end of file ends it.
        match nix::sys::socket::recv(
            out.as_raw_fd(),
            &mut sink,
            nix::sys::socket::MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(0) => return,
            Ok(_) | Err(nix::errno::Errno::EAGAIN | nix::errno::Errno::EINTR) => {}
            Err(_) => return,
        }
    }
}

/// A reply that refuses a request before any hallpass call.
fn protocol_error(op: Option<&str>, id: Option<&Value>, code: &str, message: &str) -> Value {
    let mut v = json!({
        "op": op,
        "command": op,
        "result": "error",
        "error": {
            "code": code,
            "recording": "not-recorded",
            "seq": null,
            "ledger": null,
            "message": message,
            "line": null,
            "last_line": null,
        },
        "problems": [],
        "warnings": [],
    });
    if let Some(id) = id {
        v["id"] = id.clone();
    }
    v
}

/// The fields every request may have.
#[derive(Deserialize)]
struct Head {
    op: Option<Value>,
    id: Option<Value>,
}

/// Whether the reply `reply` to `op` may have appended a ledger line, as
/// the end line's `appended` counts it (bn-3bdr; plan 14.33): a spend
/// allowed, or one that failed unless hallpass says it recorded nothing
/// (`recording` `not-recorded`). A line `recorded`, `uncertain` (a sync
/// or rollback that failed), or of unknown fate (`null`) counts: the count
/// fails closed. If such a line was not written, the run has fewer records
/// than appends and reads incomplete, never clean; if it was and the sensor
/// did not see the write, the same. A refused spend appends nothing.
fn appended(op: &str, reply: &Value) -> bool {
    is_spend(op)
        && match reply["result"].as_str() {
            Some("allowed") => true,
            Some("error") => reply["error"]["recording"] != "not-recorded",
            _ => false,
        }
}

/// The operations that may append a ledger line.
fn is_spend(op: &str) -> bool {
    matches!(op, "block-spend" | "referenced-spend" | "spend-batch")
}

/// The reply `reply` to `op`, its ID and warnings added, counted.
fn answered(shared: &Shared, op: &str, id: Option<&Value>, mut reply: Value) -> Value {
    reply["op"] = json!(op);
    if let Some(id) = id {
        reply["id"] = id.clone();
    }
    if reply.get("warnings").is_none() {
        reply["warnings"] = json!([]);
    }
    if is_spend(op) && !appended(op, &reply) {
        shared.counts.spend_appended_nothing();
    }
    match reply["result"].as_str() {
        Some("error") => bump(&shared.counts.errors),
        Some("refused") if is_spend(op) => bump(&shared.counts.refused),
        Some("allowed") => bump(&shared.counts.recorded),
        _ => {}
    }
    reply
}

/// Answers one request line; with `watch`, also the receiver of its events.
fn handle(shared: &Arc<Shared>, line: &[u8]) -> (Value, Option<Receiver<String>>) {
    let usage = |op: Option<&str>, id: Option<&Value>, message: String| {
        bump(&shared.counts.errors);
        protocol_error(op, id, "usage", &message)
    };
    let value: Value = match serde_json::from_slice(line) {
        Ok(v @ Value::Object(_)) => v,
        Ok(_) => {
            return (
                usage(
                    None,
                    None,
                    "a request is one JSON object on one line, such as {\"op\":\"hello\"}".into(),
                ),
                None,
            );
        }
        Err(e) => {
            return (
                usage(None, None, format!("the request is not valid JSON: {e}")),
                None,
            );
        }
    };
    let head: Head = serde_json::from_value(value.clone()).unwrap_or(Head { op: None, id: None });
    let id = head.id.as_ref();
    let Some(op) = head.op.as_ref().and_then(Value::as_str).map(str::to_owned) else {
        return (
            usage(
                None,
                id,
                format!(
                    "the request has no \"op\"; the operations are {}",
                    OPS.join(", ")
                ),
            ),
            None,
        );
    };
    let op = op.as_str();
    // bn-3bdr: a spend is in the end line's count before hallpass is
    // asked, and leaves it only once its reply says no line was appended
    // (`Counts::spend_begins`).
    let spend = is_spend(op);
    if spend && !shared.counts.spend_begins() {
        bump(&shared.counts.errors);
        let why = "the pass broker is ending; nothing was recorded";
        return (protocol_error(Some(op), id, "broker-ending", why), None);
    }
    let result: Result<(Value, Option<Receiver<String>>), String> = match op {
        "hello" => parse::<Bare>(&value).map(|_| (hello(shared), None)),
        "pass" => parse::<Bare>(&value).map(|_| (pass_reply(shared), None)),
        "watch" => parse::<Bare>(&value).map(|_| {
            let (tx, rx) = std::sync::mpsc::sync_channel(WATCH_QUEUE);
            lock(&shared.subscribers).push(tx);
            let mut reply = pass_reply(shared);
            reply["command"] = json!("watch");
            reply["event"] = json!("current");
            (reply, Some(rx))
        }),
        "block-spend" => parse::<BlockSpend>(&value).map(|r| (block_spend(shared, &r), None)),
        "referenced-spend" => {
            parse::<ReferencedSpend>(&value).map(|r| (referenced_spend(shared, &r), None))
        }
        "spend-batch" => parse::<SpendBatch>(&value).map(|r| (spend_batch(shared, &r), None)),
        "receipt" => parse::<ReceiptReq>(&value).map(|r| (receipt(shared, &r), None)),
        "verified-ledger" => {
            parse::<LedgerReq>(&value).map(|r| (verified_ledger(shared, &r), None))
        }
        other => {
            bump(&shared.counts.errors);
            return (
                protocol_error(
                    Some(other),
                    id,
                    "unknown-op",
                    &format!(
                        "{other:?} is not an operation of {PROTOCOL}; the operations are {}",
                        OPS.join(", ")
                    ),
                ),
                None,
            );
        }
    };
    match result {
        Ok((reply, watch)) => (answered(shared, op, id, reply), watch),
        Err(message) => {
            if spend {
                shared.counts.spend_appended_nothing();
            }
            (usage(Some(op), id, message), None)
        }
    }
}

/// Parses a request, refusing any field the operation does not take: the
/// guest cannot name a pass, a ledger or a state directory.
fn parse<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, String> {
    serde_json::from_value(value.clone()).map_err(|e| format!("{e}; nothing was recorded"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bare {
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    op: String,
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    id: Option<Value>,
}

/// `to`: one target or a list.
#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Targets {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}

impl Targets {
    fn list(&self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::One(t) => vec![t.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BlockSpend {
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    op: String,
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    id: Option<Value>,
    counter: String,
    n: Option<u64>,
    #[serde(default)]
    to: Targets,
    name: Option<String>,
    digest: Option<String>,
    #[serde(default)]
    duration: u32,
    note: Option<String>,
    #[serde(default)]
    dry_run: bool,
    lock_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChargeIn {
    counter: String,
    n: Option<u64>,
    amount: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReferencedSpend {
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    op: String,
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    id: Option<Value>,
    charges: Vec<ChargeIn>,
    #[serde(default)]
    to: Targets,
    name: Option<String>,
    digest: Option<String>,
    #[serde(default)]
    duration: u32,
    note: Option<String>,
    caller_ref: Option<String>,
    #[serde(default)]
    require_new_ref: bool,
    /// Deprecated, with no effect: hallpass 0.2.0 always records the
    /// checked targets. Still accepted so that older callers are not
    /// refused for sending it.
    #[serde(default)]
    #[expect(dead_code, reason = "accepted for older callers; has no effect")]
    record_target: bool,
    #[serde(default)]
    dry_run: bool,
    lock_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatchUnit {
    caller_ref: String,
    to: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpendBatch {
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    op: String,
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    id: Option<Value>,
    counter: String,
    units: Vec<BatchUnit>,
    digest: Option<String>,
    #[serde(default)]
    duration: u32,
    lock_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptReq {
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    op: String,
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    id: Option<Value>,
    caller_ref: String,
    lock_timeout_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LedgerReq {
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    op: String,
    #[expect(dead_code, reason = "read by `handle`; listed so that it is allowed")]
    id: Option<Value>,
    counter: Option<String>,
    tail: Option<usize>,
    since: Option<u64>,
    lock_timeout_ms: Option<u64>,
}

fn hello(shared: &Shared) -> Value {
    json!({
        "command": "hello",
        "result": "ok",
        "protocol": PROTOCOL,
        "playpen_version": env!("CARGO_PKG_VERSION"),
        "hallpass_revision": HALLPASS_REVISION,
        "capabilities": OPS,
        "file": shared.shown.display().to_string(),
        "state_directory": shared.broker.state.given.display().to_string(),
        "recheck_ms": shared.recheck_ms,
        "limits": {
            "max_line_bytes": MAX_LINE,
            "max_connections": MAX_CONNECTIONS,
            "default_lock_timeout_ms": DEFAULT_LOCK_TIMEOUT_MS,
            "max_lock_timeout_ms": MAX_LOCK_TIMEOUT_MS,
            "max_batch_units": hallpass::MAX_DEBIT_BATCH_UNITS,
            "max_targets": hallpass::MAX_TARGETS,
            "max_ledger_line_bytes": shared.broker.observed.then_some(LEDGER_LINE_MAX),
        },
    })
}

/// `pass`: a read now, and whether spends are withdrawn.
fn pass_reply(shared: &Shared) -> Value {
    let (snap, _) = shared.read();
    let withdrawn = shared.withdrawn();
    let stopping = lock(&shared.status).stopping;
    let mut reply = snap.fields();
    reply.insert("command".into(), json!("pass"));
    reply.insert(
        "result".into(),
        json!(if snap.error.is_some() { "error" } else { "ok" }),
    );
    reply.insert("file".into(), json!(shared.shown.display().to_string()));
    if let Some(e) = &snap.error {
        reply.insert("error".into(), e["error"].clone());
        reply.insert("problems".into(), e["problems"].clone());
    }
    reply.insert(
        "withdrawn".into(),
        withdrawn.map_or(
            Value::Null,
            |w| json!({"code": w.code, "message": w.message}),
        ),
    );
    reply.insert("stopping".into(), json!(stopping));
    Value::Object(reply)
}

/// The window as `hallpass status --format json` gives it.
fn window_json(pass: &hallpass::Pass, state: &hallpass::WindowState) -> Value {
    use hallpass::WindowState as W;
    let seconds = |d: &time::Duration| d.whole_seconds().max(0);
    let up = |d: &time::Duration| crate::hallpass_local::whole_seconds_up(*d);
    let (remaining, opens, ended, reason) = match state {
        W::Valid { remaining } => (Some(seconds(remaining)), None, None, None),
        W::NotYetValid { opens_in } => (None, Some(up(opens_in)), None, None),
        W::Expired { ended_ago } => (None, None, Some(seconds(ended_ago)), None),
        W::Revoked { reason } => (None, None, None, reason.clone()),
    };
    json!({
        "state": state.as_str(),
        "valid_from": crate::hallpass_local::stamp(pass.approval.valid_from),
        "valid_until": crate::hallpass_local::stamp(pass.approval.valid_until),
        "seconds_remaining": remaining,
        "seconds_until_open": opens,
        "seconds_since_end": ended,
        "revoked_reason": reason,
    })
}

/// What a failed hallpass call left in the ledger, as `hallpass` says it
/// in `error.recording`.
fn recording(op: &str, error: &HpError) -> Option<&'static str> {
    let writes = matches!(op, "block-spend" | "referenced-spend" | "spend-batch");
    match error {
        HpError::WitnessNotUpdated { .. } => Some("recorded"),
        HpError::AppendUncertain { .. } => Some("uncertain"),
        // A failed write cut back to the ledger's bytes before it: nothing
        // was recorded, as hallpass says it (bn-3bdr).
        HpError::LockTimeout { .. }
        | HpError::AppendRolledBack { .. }
        | HpError::Usage(_)
        | HpError::SharedDirectory { .. } => Some("not-recorded"),
        HpError::WitnessUnavailable { detail, .. }
            if !detail.contains("was recorded in the ledger") =>
        {
            Some("not-recorded")
        }
        _ if !writes => Some("not-recorded"),
        _ => None,
    }
}

/// An error reply in the shape of `hallpass --format json`.
fn error_json(op: &str, error: &HpError) -> Value {
    let problems: &[hallpass::Problem] = match error {
        HpError::Invalid { problems, .. } => problems,
        _ => &[],
    };
    // hallpass 0.2.0 keeps its read-only rewording of these messages
    // (`Error::read_only_message`) crate-private, and it rests on further
    // private text and quoting helpers, so every reply carries the error's
    // own message.
    let message = error.to_string();
    json!({
        "command": op,
        "result": "error",
        "error": {
            "code": error.code(),
            "recording": recording(op, error),
            "seq": match error { HpError::WitnessNotUpdated { seq, .. } => Some(*seq), _ => None },
            "ledger": match error {
                HpError::WitnessNotUpdated { path, .. } | HpError::AppendUncertain { path, .. } => {
                    Some(path.display().to_string())
                }
                _ => None,
            },
            "message": message,
            "line": match error { HpError::LedgerCorrupt { line, .. } => Some(*line), _ => None },
            "last_line": match error { HpError::LedgerCorrupt { last, .. } => Some(*last), _ => None },
        },
        "problems": problems,
        "warnings": [],
    })
}

/// A spend the broker refuses itself, in the shape of a refused
/// `hallpass spend` reply; `source` says it was the broker.
fn withdrawn_reply(shared: &Shared, op: &str, w: &Withdrawn) -> Value {
    let digest = lock(&shared.status).digest;
    json!({
        "command": if op == "spend-batch" { "spend-batch" } else { "spend" },
        "result": "refused",
        "source": "broker",
        "file": shared.shown.display().to_string(),
        "digest": digest.map(|d| d.to_string()),
        "seq": null,
        "charges": [],
        "units": [],
        "committed": 0,
        "refusal": {"code": w.code, "message": format!("{}. Nothing was recorded", w.message)},
        "warnings": [],
    })
}

fn lock_timeout(ms: Option<u64>) -> Result<Duration, String> {
    let ms = ms.unwrap_or(DEFAULT_LOCK_TIMEOUT_MS);
    if ms > MAX_LOCK_TIMEOUT_MS {
        return Err(format!(
            "lock_timeout_ms is at most {MAX_LOCK_TIMEOUT_MS}; nothing was recorded"
        ));
    }
    Ok(Duration::from_millis(ms))
}

fn parse_digest(text: Option<&str>) -> Result<Option<Digest>, HpError> {
    text.map(str::parse::<Digest>)
        .transpose()
        .map_err(|m| HpError::Usage(format!("digest: {m}; nothing was recorded")))
}

/// The targets, as `hallpass spend --to ... [--name]` parses them.
fn parse_targets(values: &[String], name: Option<&str>) -> Result<Vec<NamedTarget>, HpError> {
    if values.len() > hallpass::MAX_TARGETS {
        return Err(HpError::Usage(format!(
            "at most {} targets can be checked per question",
            hallpass::MAX_TARGETS
        )));
    }
    let mut targets = values
        .iter()
        .map(|v| {
            v.parse::<NamedTarget>()
                .map_err(|e| HpError::Usage(format!("to: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if let Some(name) = name {
        let [target] = targets.as_mut_slice() else {
            return Err(HpError::Usage(
                "name requires exactly one target in to; use ADDRESS:PORT/PROTO@NAME for per-target names"
                    .into(),
            ));
        };
        if target.name.is_some() {
            return Err(HpError::Usage("supply the name once per target".into()));
        }
        target.name = Some(name.parse().map_err(HpError::Usage)?);
    }
    Ok(targets)
}

fn targets_json(targets: &[NamedTarget], labels: &[String]) -> Value {
    json!(
        targets
            .iter()
            .enumerate()
            .map(|(i, t)| json!({
                "target": t.target.to_string(),
                "name": t.name.as_ref().map(hallpass::HostName::as_str),
                "label": labels.get(i),
            }))
            .collect::<Vec<_>>()
    )
}

fn refusal_json(r: &Refusal) -> Value {
    json!({"code": r.code.as_str(), "message": r.message})
}

fn receipt_json(r: &hallpass::DebitReceipt) -> Value {
    json!({
        "caller_ref": r.caller_ref,
        "targets": r.targets.iter().map(|t| json!({
            "target": t.target,
            "name": t.name,
            "label": t.label,
        })).collect::<Vec<_>>(),
    })
}

/// One charge of a spend reply, every key present.
fn charge_json(
    counter: &str,
    n: u64,
    total: Option<u64>,
    spent: u64,
    remaining: Option<u64>,
    projected: Option<u64>,
) -> Value {
    json!({
        "counter": counter,
        "n": n,
        "total": total,
        "spent": spent,
        "remaining": remaining,
        "projected_spent": projected,
    })
}

/// The decision behind one spend reply.
struct SpendReply<'a> {
    result: &'static str,
    file: &'a Path,
    digest: Digest,
    pass_id: &'a str,
    now: OffsetDateTime,
    charges: Vec<Value>,
    seq: Option<u64>,
    note: Option<&'a str>,
    targets: &'a [NamedTarget],
    labels: &'a [String],
    refused_target: Option<usize>,
    receipt: Option<&'a hallpass::DebitReceipt>,
    refusal: Option<&'a Refusal>,
    reference_evidence: Option<&'a hallpass::ReferenceEvidence>,
    warnings: &'a [String],
}

impl SpendReply<'_> {
    /// The reply of `hallpass spend --format json`, key for key.
    fn json(&self) -> Value {
        let only = match self.charges.as_slice() {
            [charge] => Some(charge),
            _ => None,
        };
        let pick = |k: &str| only.map_or(Value::Null, |c| c[k].clone());
        let first = self.targets.first();
        let mut warnings = self.warnings.to_vec();
        if self.refusal.is_none() && self.targets.is_empty() {
            warnings.push(NO_TARGET_CHECKED.to_owned());
        }
        json!({
            "command": "spend",
            "result": self.result,
            "file": self.file.display().to_string(),
            "digest": self.digest.to_string(),
            "pass_id": self.pass_id,
            "now": crate::hallpass_local::stamp(self.now),
            "test_clock": false,
            "charges": self.charges,
            "counter": pick("counter"),
            "n": pick("n"),
            "total": pick("total"),
            "spent": pick("spent"),
            "remaining": pick("remaining"),
            "projected_spent": pick("projected_spent"),
            "seq": self.seq,
            "note": self.note,
            "targets": targets_json(self.targets, self.labels),
            "refused_target": self.refused_target,
            "target": first.map(|t| t.target.to_string()),
            "name": first.and_then(|t| t.name.as_ref()).map(hallpass::HostName::as_str),
            "label": self.labels.first(),
            "receipt": self.receipt.map(receipt_json),
            "refusal": self.refusal.map(refusal_json),
            "reference_evidence": self.reference_evidence,
            "warnings": warnings,
        })
    }
}

/// A hallpass handle on the held pass, its witness in the held state
/// directory, waiting at most `timeout` for its locks. The clock is the
/// system clock, sampled by hallpass under the locks.
fn hallpass_for(shared: &Shared, timeout: Duration) -> Hallpass {
    Hallpass::open(shared.dir.through())
        .state_dir(shared.broker.state.state_dir())
        .lock_timeout(timeout)
}

/// The one-based index playpen's replies give for hallpass 0.2.0's
/// zero-based `refused_target` and `refused_unit`.
const fn one_based(index: usize) -> usize {
    index.saturating_add(1)
}

/// The reply to a spend, from its request's note and targets and
/// hallpass's outcome.
fn spend_json(
    shared: &Shared,
    note: Option<&str>,
    targets: &[NamedTarget],
    outcome: &SpendOutcome,
) -> Value {
    let result = match (&outcome.refusal, outcome.seq) {
        (Some(_), _) => "refused",
        (None, Some(_)) => "allowed",
        (None, None) => "would-allow",
    };
    SpendReply {
        result,
        file: &shared.shown,
        digest: outcome.digest,
        pass_id: &outcome.pass_id,
        now: outcome.now,
        charges: outcome
            .charges
            .iter()
            .map(|c| {
                charge_json(
                    &c.counter,
                    c.amount,
                    c.total,
                    c.spent,
                    c.remaining,
                    c.projected_spent,
                )
            })
            .collect(),
        seq: outcome.seq,
        note,
        targets,
        labels: &outcome.labels,
        refused_target: outcome.refused_target.map(one_based),
        receipt: outcome.receipt.as_ref(),
        refusal: outcome.refusal.as_ref(),
        reference_evidence: outcome.reference_evidence.as_ref(),
        warnings: &outcome.warnings,
    }
    .json()
}

/// `block-spend`: `hallpass spend --pass FILE --charge COUNTER=N`, one
/// charge. Without `to` hallpass writes a plain spend line; with `to` it
/// writes a `debit` line that records the checked targets, and the reply
/// carries that receipt (hallpass 0.2.0 always records checked targets).
fn block_spend(shared: &Shared, r: &BlockSpend) -> Value {
    const OP: &str = "block-spend";
    if let Some(w) = shared.withdrawn() {
        return withdrawn_reply(shared, OP, &w);
    }
    let timeout = match lock_timeout(r.lock_timeout_ms) {
        Ok(t) => t,
        Err(e) => return error_json(OP, &HpError::Usage(e)),
    };
    let inputs = parse_digest(r.digest.as_deref())
        .and_then(|d| parse_targets(&r.to.list(), r.name.as_deref()).map(|t| (d, t)));
    let (digest, targets) = match inputs {
        Ok(i) => i,
        Err(e) => return error_json(OP, &e),
    };
    let n = r.n.unwrap_or(1);
    let bound = if targets.is_empty() {
        line_bound(&plain_line(&r.counter, n, r.note.as_deref()))
    } else {
        line_bound(&debit_line(
            &[(r.counter.as_str(), n)],
            r.note.as_deref(),
            None,
            &targets,
        ))
    };
    if let Some(refused) = observed_refusal(shared, OP, bound, &[&targets]) {
        return refused;
    }
    let mut request = SpendRequest::new(Charge::new(r.counter.as_str(), n))
        .duration(time::Duration::seconds(i64::from(r.duration)));
    request.targets.clone_from(&targets);
    request.note.clone_from(&r.note);
    request.dry_run = r.dry_run;
    let spent = shared.spend(
        timeout,
        digest,
        |pass, judged| {
            request.digest = Some(judged);
            pass.spend(&request)
        },
        spend_changed_to,
    );
    match spent {
        Ok(Ok(outcome)) => spend_json(shared, r.note.as_deref(), &targets, &outcome),
        Ok(Err(e)) => error_json(OP, &e),
        Err(w) => withdrawn_reply(shared, OP, &w),
    }
}

/// `referenced-spend`: `hallpass spend --pass FILE --charge COUNTER=N ...
/// [--caller-ref REF]`, one debit. The checked targets are always
/// recorded; `record_target` is accepted for older callers and has no
/// effect (deprecated since hallpass 0.2.0, which removed the choice).
fn referenced_spend(shared: &Shared, r: &ReferencedSpend) -> Value {
    const OP: &str = "referenced-spend";
    if let Some(w) = shared.withdrawn() {
        return withdrawn_reply(shared, OP, &w);
    }
    let timeout = match lock_timeout(r.lock_timeout_ms) {
        Ok(t) => t,
        Err(e) => return error_json(OP, &HpError::Usage(e)),
    };
    let mut charges = Vec::new();
    for c in &r.charges {
        let amount = match (c.n, c.amount) {
            (Some(n), None) | (None, Some(n)) => n,
            (None, None) => 1,
            (Some(_), Some(_)) => {
                return error_json(
                    OP,
                    &HpError::Usage(
                        "a charge has n or amount, not both; nothing was recorded".into(),
                    ),
                );
            }
        };
        charges.push(Charge::new(c.counter.as_str(), amount));
    }
    let inputs = parse_digest(r.digest.as_deref())
        .and_then(|d| parse_targets(&r.to.list(), r.name.as_deref()).map(|t| (d, t)));
    let (digest, targets) = match inputs {
        Ok(i) => i,
        Err(e) => return error_json(OP, &e),
    };
    // hallpass 0.2.0 writes a plain spend line, with no receipt, for one
    // charge with no caller reference and no target, and its public API has
    // no way to ask for a debit instead. A referenced spend always records a
    // debit, so that shape is refused here and nothing is recorded.
    if charges.len() == 1 && r.caller_ref.is_none() && !r.require_new_ref && targets.is_empty() {
        return error_json(
            OP,
            &HpError::Usage(
                "a referenced-spend records a debit, which needs a caller_ref, a to target or more than one charge; give one, or use block-spend for one plain charge. Nothing was recorded".into(),
            ),
        );
    }
    // The charges are set as given, an empty list too: hallpass checks
    // them when the request is used and refuses with its own usage error.
    let listed: Vec<(&str, u64)> = charges
        .iter()
        .map(|c| (c.counter.as_str(), c.amount))
        .collect();
    let bound = line_bound(&debit_line(
        &listed,
        r.note.as_deref(),
        r.caller_ref.as_deref(),
        &targets,
    ));
    if let Some(refused) = observed_refusal(shared, OP, bound, &[&targets]) {
        return refused;
    }
    let mut request = SpendRequest::new(Charge::new("", 0))
        .duration(time::Duration::seconds(i64::from(r.duration)));
    request.charges = charges;
    request.targets.clone_from(&targets);
    request.note.clone_from(&r.note);
    request.caller_ref.clone_from(&r.caller_ref);
    request.require_new_ref = r.require_new_ref;
    request.dry_run = r.dry_run;
    let spent = shared.spend(
        timeout,
        digest,
        |pass, judged| {
            request.digest = Some(judged);
            pass.spend(&request)
        },
        spend_changed_to,
    );
    match spent {
        Ok(Ok(outcome)) => spend_json(shared, r.note.as_deref(), &targets, &outcome),
        Ok(Err(e)) => error_json(OP, &e),
        Err(w) => withdrawn_reply(shared, OP, &w),
    }
}

/// `spend-batch`: `Hallpass::spend_batch`, all or none, for 1 to 1024
/// one-unit debits with distinct caller references.
fn spend_batch(shared: &Shared, r: &SpendBatch) -> Value {
    const OP: &str = "spend-batch";
    if let Some(w) = shared.withdrawn() {
        return withdrawn_reply(shared, OP, &w);
    }
    let timeout = match lock_timeout(r.lock_timeout_ms) {
        Ok(t) => t,
        Err(e) => return error_json(OP, &HpError::Usage(e)),
    };
    let digest = match parse_digest(r.digest.as_deref()) {
        Ok(d) => d,
        Err(e) => return error_json(OP, &e),
    };
    let mut units = Vec::new();
    let mut unit_targets: Vec<Vec<NamedTarget>> = Vec::new();
    for (i, u) in r.units.iter().enumerate() {
        let target = match u.to.as_deref().map(str::parse::<NamedTarget>).transpose() {
            Ok(t) => t,
            Err(e) => {
                return error_json(
                    OP,
                    &HpError::Usage(format!("unit {}: to: {e}; nothing was recorded", i + 1)),
                );
            }
        };
        unit_targets.push(target.iter().cloned().collect());
        let mut unit = SpendRequest::new(Charge::new(r.counter.as_str(), 1))
            .caller_ref(u.caller_ref.as_str())
            .require_new_ref()
            .duration(time::Duration::seconds(i64::from(r.duration)));
        unit.targets.extend(target);
        units.push(unit);
    }
    let bound = line_bound(&batch_line(
        &r.counter,
        &r.units
            .iter()
            .zip(&unit_targets)
            .map(|(u, t)| (u.caller_ref.as_str(), t.as_slice()))
            .collect::<Vec<_>>(),
    ));
    let lists: Vec<&[NamedTarget]> = unit_targets.iter().map(Vec::as_slice).collect();
    if let Some(refused) = observed_refusal(shared, OP, bound, &lists) {
        return refused;
    }
    // One digest for the whole batch, which hallpass decides in one reading
    // of the pass: all of it is recorded, or none.
    let spent = shared.spend(
        timeout,
        digest,
        |pass, judged| {
            for unit in &mut units {
                unit.digest = Some(judged);
            }
            pass.spend_batch(&units)
        },
        |outcome| {
            let o = outcome.as_ref().ok()?;
            changed_to(o.refusal.as_ref(), o.digest)
        },
    );
    let outcome = match spent {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return error_json(OP, &e),
        Err(w) => return withdrawn_reply(shared, OP, &w),
    };
    // Every unit charges `counter` only, so the batch has one balance.
    let balance = outcome.charges.iter().find(|c| c.counter == r.counter);
    let spent = balance.map_or(0, |c| c.spent);
    let requested = u64::try_from(units.len()).unwrap_or(u64::MAX);
    let committed = u64::try_from(outcome.units.len()).unwrap_or(u64::MAX);
    let before = spent.saturating_sub(committed);
    json!({
        "command": "spend-batch",
        "result": if outcome.refusal.is_some() { "refused" } else { "allowed" },
        "file": shared.shown.display().to_string(),
        "digest": outcome.digest.to_string(),
        "pass_id": outcome.pass_id,
        "now": crate::hallpass_local::stamp(outcome.now),
        "test_clock": false,
        "counter": r.counter,
        "total": balance.and_then(|c| c.total),
        "spent_before": before,
        "spent": spent,
        "remaining": balance.and_then(|c| c.remaining),
        "requested": requested,
        "committed": committed,
        "projected_spent": before.checked_add(requested),
        "refused_unit": outcome.refused_unit.map(one_based),
        "refusal": outcome.refusal.as_ref().map(refusal_json),
        "reference_evidence": outcome.reference_evidence,
        "units": outcome.units.iter().map(|u| json!({
            "caller_ref": u.caller_ref,
            "seq": u.seq,
            "labels": u.labels,
            "receipt": receipt_json(&u.receipt),
        })).collect::<Vec<_>>(),
        "warnings": outcome.warnings,
    })
}

/// Under `observed-native` (bn-285i), the refusal of a spend whose ledger
/// line could be longer than [`LEDGER_LINE_MAX`] (`bound`, from
/// [`line_bound`]), or one of whose debits (`debits`, each its targets) the
/// pass as it was at the run's start does not allow: a target it does not
/// permit, or no target where it requires one. The observer judges the
/// broker's lines by that pass, and only lines it captured whole. `None`
/// otherwise, and always for a broker not under `observed-native`.
fn observed_refusal(
    shared: &Shared,
    op: &str,
    bound: usize,
    debits: &[&[NamedTarget]],
) -> Option<Value> {
    if !shared.broker.observed {
        return None;
    }
    let refuse = |code: &'static str, message: String| {
        Some(withdrawn_reply(shared, op, &Withdrawn { code, message }))
    };
    if bound > LEDGER_LINE_MAX {
        return refuse(
            "ledger-line-too-long",
            format!(
                "under observed-native the observer reads a ledger line whole only up to {LEDGER_LINE_MAX} bytes, and this spend's line could take {bound}; spend with fewer targets, a shorter note or reference, or fewer units"
            ),
        );
    }
    let start = &shared.start;
    let now = OffsetDateTime::now_utc();
    for targets in debits {
        if targets.is_empty() && start.require_target {
            return refuse(
                "outside-start-pass",
                "under observed-native the broker spends only as the pass allowed at the run's start, and it required a target for every debit".to_owned(),
            );
        }
        for t in *targets {
            if let hallpass::Decision::Refused(why) =
                start.permits_named(&t.target, t.name.as_ref(), now, time::Duration::ZERO)
            {
                return refuse(
                    "outside-start-pass",
                    format!(
                        "under observed-native the broker spends only as the pass allowed at the run's start, which refuses {}: {}",
                        t.target, why.message
                    ),
                );
            }
        }
    }
    None
}

/// The bytes a ledger line shaped as `line` takes at most, newline
/// included (bn-285i). `line` is the line hallpass 0.2.0 writes for the
/// request, with every field the request does not give at its largest: the
/// sequence number, the time, the digests, the labels, and `test_clock`.
/// The fields the request gives are as given, and JSON escapes them as
/// hallpass does (both use `serde_json`). The tests hold it at or above the
/// line hallpass writes.
fn line_bound(line: &Value) -> usize {
    serde_json::to_string(line).map_or(usize::MAX, |s| s.len() + 1)
}

/// A digest as a ledger line writes it, for [`line_bound`].
fn digest_text() -> String {
    Digest::of(b"").to_string()
}

/// The receipt of a debit, for [`line_bound`].
fn receipt_line(caller_ref: Option<&str>, targets: &[NamedTarget]) -> Value {
    json!({
        "caller_ref": caller_ref,
        "targets": targets
            .iter()
            .map(|t| json!({
                "target": t.target.to_string(),
                "name": t.name.as_ref().map(hallpass::HostName::as_str),
                "label": "x".repeat(LABEL_MAX_BYTES),
            }))
            .collect::<Vec<_>>(),
    })
}

/// A plain spend line (one charge, no target), for [`line_bound`].
fn plain_line(counter: &str, n: u64, note: Option<&str>) -> Value {
    json!({
        "seq": u64::MAX,
        "time": TIME_MAX,
        "counter": counter,
        "n": n,
        "digest": digest_text(),
        "note": note,
        "test_clock": true,
        "prev": digest_text(),
    })
}

/// A `debit` line, for [`line_bound`].
fn debit_line(
    charges: &[(&str, u64)],
    note: Option<&str>,
    caller_ref: Option<&str>,
    targets: &[NamedTarget],
) -> Value {
    json!({
        "seq": u64::MAX,
        "time": TIME_MAX,
        "event": "debit",
        "version": u32::MAX,
        "charges": charges.iter().map(|(c, n)| json!({"counter": c, "n": n})).collect::<Vec<_>>(),
        "digest": digest_text(),
        "note": note,
        "receipt": receipt_line(caller_ref, targets),
        "test_clock": true,
        "prev": digest_text(),
    })
}

/// A `debit-batch` line of one-unit charges of `counter`, for
/// [`line_bound`].
fn batch_line(counter: &str, units: &[(&str, &[NamedTarget])]) -> Value {
    json!({
        "seq": u64::MAX,
        "time": TIME_MAX,
        "event": "debit-batch",
        "version": u32::MAX,
        "units": units
            .iter()
            .map(|(r, t)| json!({
                "charges": [{"counter": counter, "n": 1}],
                "receipt": receipt_line(Some(r), t),
            }))
            .collect::<Vec<_>>(),
        "digest": digest_text(),
        "test_clock": true,
        "prev": digest_text(),
    })
}

/// Loads the pass through the held directory for a read-only operation.
fn load_for(shared: &Shared, op: &str) -> Result<hallpass::LoadedPass, Value> {
    if let Some(why) = shared.dir.moved() {
        return Err(protocol_error(Some(op), None, "pass-moved", &why));
    }
    if let Some(why) = shared.broker.state.moved() {
        return Err(protocol_error(Some(op), None, "state-moved", &why));
    }
    shared
        .dir
        .load(&shared.shown)
        .map_err(|e| error_json(op, &e))
}

/// `receipt`: `hallpass receipt FILE --caller-ref REF`.
fn receipt(shared: &Shared, r: &ReceiptReq) -> Value {
    const OP: &str = "receipt";
    let timeout = match lock_timeout(r.lock_timeout_ms) {
        Ok(t) => t,
        Err(e) => return error_json(OP, &HpError::Usage(e)),
    };
    let loaded = match load_for(shared, OP) {
        Ok(l) => l,
        Err(v) => return v,
    };
    let state = shared.broker.state.state_dir();
    match hallpass::with_lock_wait(Some(timeout), None, || {
        hallpass::evidence::lookup_receipt(&loaded, &state, &r.caller_ref)
    }) {
        Ok(report) => {
            let mut v = json!(report);
            v["command"] = json!("receipt");
            v["file"] = json!(shared.shown.display().to_string());
            v
        }
        Err(e) => error_json(OP, &e),
    }
}

/// `verified-ledger`: `hallpass ledger FILE --format json`, the whole chain
/// verified against the witness.
fn verified_ledger(shared: &Shared, r: &LedgerReq) -> Value {
    const OP: &str = "verified-ledger";
    if let Some(name) = r.counter.as_deref()
        && !crate::hallpass_local::is_counter_name(name)
    {
        return error_json(
            OP,
            &HpError::Usage(format!(
                "counter: `{name}` is not a counter name (lower-case letters, digits, `_` and `-`, starting with a letter)"
            )),
        );
    }
    let timeout = match lock_timeout(r.lock_timeout_ms) {
        Ok(t) => t,
        Err(e) => return error_json(OP, &HpError::Usage(e)),
    };
    let loaded = match load_for(shared, OP) {
        Ok(l) => l,
        Err(v) => return v,
    };
    let pass = hallpass_for(shared, timeout);
    let view = match pass.ledger() {
        Ok(v) => v,
        Err(e) => return error_json(OP, &e),
    };
    ledger_gate();
    // `Hallpass::ledger` loads the pass again and does not say which pass
    // it verified the ledger against. `Hallpass::status` loads it once and
    // verifies the ledger's summary against that one load. The reply is
    // built only when the pass read first, the pass of that status and the
    // ledger of both reads are the same; otherwise nothing is reported as
    // verified.
    let status = match pass.status() {
        Ok(s) => s,
        Err(e) => return error_json(OP, &e),
    };
    if let Some(why) = snapshot_mismatch(&loaded, &status, &view) {
        return protocol_error(Some(OP), None, why.0, &why.1);
    }
    ledger_json(shared, &loaded, &view, r)
}

/// Why the pass read first, the pass and ledger summary of `status`, and
/// the full ledger `view` are not one snapshot: a code and a message.
fn snapshot_mismatch(
    loaded: &hallpass::LoadedPass,
    status: &hallpass::Status,
    view: &hallpass::LedgerView,
) -> Option<(&'static str, String)> {
    if status.loaded.digest != loaded.digest {
        return Some((
            "pass-changed-while-read",
            format!(
                "the pass changed while its ledger was read (digest {} became {}), so no ledger is reported as verified against it; nothing was recorded. Ask again",
                loaded.digest, status.loaded.digest
            ),
        ));
    }
    let summary = &status.ledger;
    if summary.tip != view.tip || summary.tally != view.tally || summary.witness != view.witness {
        return Some((
            "ledger-changed-while-read",
            "the ledger changed while it was read (another spend was recorded), so no ledger is reported as verified; nothing was recorded. Ask again".to_owned(),
        ));
    }
    None
}

/// For the tests only: the broker stops between its two reads of the
/// ledger for `verified-ledger` until the test has changed the pass.
/// When the variable names a directory, the broker creates `reached` in
/// it and waits up to 30 s for `go`. It lets the test do no more than it
/// could do with the pass anyway (replace it), at a known moment.
const LEDGER_GATE: &str = "PLAYPEN_TEST_BROKER_LEDGER_GATE";

fn ledger_gate() {
    let Some(dir) = std::env::var_os(LEDGER_GATE).map(PathBuf::from) else {
        return;
    };
    let _ = std::fs::File::create(dir.join("reached"));
    let end = Instant::now() + Duration::from_secs(30);
    while !dir.join("go").exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one JSON reply that mirrors `hallpass ledger`, field for field"
)]
fn ledger_json(
    shared: &Shared,
    loaded: &hallpass::LoadedPass,
    view: &hallpass::LedgerView,
    r: &LedgerReq,
) -> Value {
    let counter = r.counter.as_deref();
    let wanted = |name: &str| counter.is_none_or(|c| c == name);
    let mut entries: Vec<&hallpass::LedgerEntry> =
        view.entries.iter().filter(|e| wanted(&e.counter)).collect();
    let mut debits: Vec<&hallpass::LedgerDebit> = view
        .debits
        .iter()
        .filter(|e| e.charges.iter().any(|c| wanted(&c.counter)))
        .collect();
    let mut adoptions: Vec<&hallpass::Adoption> = view.adoptions.iter().collect();
    let mut reconciliations: Vec<&hallpass::ReferenceReconciliation> =
        view.reconciliations.iter().collect();
    let shown = if r.tail.is_some() || r.since.is_some() {
        let mut seqs: Vec<u64> = entries
            .iter()
            .map(|e| e.seq)
            .chain(debits.iter().map(|e| e.seq))
            .chain(adoptions.iter().map(|a| a.seq))
            .chain(reconciliations.iter().map(|x| x.seq))
            .filter(|seq| r.since.is_none_or(|s| *seq >= s))
            .collect();
        seqs.sort_unstable();
        if let Some(n) = r.tail {
            seqs.drain(..seqs.len().saturating_sub(n));
        }
        let keep: std::collections::HashSet<u64> = seqs.iter().copied().collect();
        entries.retain(|e| keep.contains(&e.seq));
        debits.retain(|e| keep.contains(&e.seq));
        adoptions.retain(|a| keep.contains(&a.seq));
        reconciliations.retain(|x| keep.contains(&x.seq));
        json!({
            "from": seqs.first(),
            "to": seqs.last(),
            "of": view.entries.len() + view.debits.len() + view.adoptions.len() + view.reconciliations.len(),
        })
    } else {
        Value::Null
    };
    let mut events: Vec<(u64, Value)> = entries
        .iter()
        .map(|e| {
            (
                e.seq,
                json!({
                    "seq": e.seq,
                    "time": crate::hallpass_local::rfc3339(e.time),
                    "counter": e.counter,
                    "n": e.amount,
                    "digest": e.digest.to_string(),
                    "note": e.note,
                }),
            )
        })
        .chain(debits.iter().map(|e| {
            (
                e.seq,
                json!({
                    "seq": e.seq,
                    "time": crate::hallpass_local::rfc3339(e.time),
                    "event": "debit",
                    "version": 1,
                    "charges": e.charges,
                    "digest": e.digest.to_string(),
                    "note": e.note,
                    "receipt": e.receipt,
                }),
            )
        }))
        .collect();
    events.sort_by_key(|(seq, _)| *seq);
    let pass = &loaded.pass;
    let mut names: Vec<&str> = pass
        .ceilings
        .keys()
        .chain(view.tally.spent.keys())
        .map(String::as_str)
        .filter(|n| wanted(n))
        .collect();
    if let Some(c) = counter {
        names.push(c);
    }
    names.sort_unstable();
    names.dedup();
    let totals: BTreeMap<&str, (u64, Option<u64>)> = names
        .iter()
        .map(|n| (*n, (view.tally.spent(n), pass.ceilings.get(*n).copied())))
        .collect();
    json!({
        "command": "ledger",
        "result": "ok",
        "file": shared.shown.display().to_string(),
        "ledger": view.path.display().to_string(),
        "exists": view.exists,
        "pass_id": pass.id,
        "digest": loaded.digest.to_string(),
        "counter": counter,
        "shown": shown,
        "verified": true,
        "witness": view.witness.as_str(),
        "moved_from": view.moved_from,
        "entries": events.into_iter().map(|(_, e)| e).collect::<Vec<_>>(),
        "adoptions": adoptions.iter().map(|a| json!({
            "seq": a.seq,
            "time": crate::hallpass_local::rfc3339(a.time),
            "reason": a.reason,
            "digest": a.digest.to_string(),
            "carried": a.carried,
            "previous": a.previous.as_ref().map(|w| json!({"ledger": w.ledger, "seq": w.seq, "totals": w.totals, "updated": w.updated})),
            "may_have_lost_references": a.makes_references_inconclusive(),
        })).collect::<Vec<_>>(),
        "reference_reconciliations": reconciliations.iter().map(|x| json!({
            "seq": x.seq,
            "time": crate::hallpass_local::rfc3339(x.time),
            "adoption": x.adoption,
            "reason": x.reason,
            "digest": x.digest.to_string(),
            "references": x.references,
        })).collect::<Vec<_>>(),
        "unreconciled_adoption": view.unreconciled_adoption,
        "totals": totals.iter().map(|(name, (spent, total))| json!({
            "name": name,
            "spent": spent,
            "total": total,
            "remaining": total.map(|t| t.saturating_sub(*spent)),
            "over_ceiling": total.is_some_and(|t| *spent > t),
            "over_by": total.map(|t| spent.saturating_sub(t)),
        })).collect::<Vec<_>>(),
        "warnings": view.warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A new, empty directory for one test.
    fn tmpdir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("playpen-broker-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        dir
    }

    #[test]
    fn the_socket_is_alone_in_a_new_private_directory_removed_at_the_end() {
        let root = tmpdir("socket");
        let state = StateGuard::open_at(root.join("state").join("hallpass"))
            .unwrap_or_else(|e| panic!("{e}"));
        let meta = std::fs::metadata(state.path()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(meta.mode() & 0o777, 0o700);
        let broker = Broker::create(state, false, false).unwrap_or_else(|e| panic!("{e}"));
        let dir = broker
            .socket()
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        let meta = std::fs::metadata(&dir).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(meta.mode() & 0o777, 0o700, "{}", dir.display());
        assert_eq!(meta.uid(), getuid().as_raw());
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("{e}"))
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(SOCKET_NAME)]);
        let sock = std::fs::symlink_metadata(broker.socket()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sock.mode() & 0o777, 0o600);
        drop(broker);
        assert!(!dir.exists(), "{}", dir.display());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_state_directory_others_can_reach_or_a_link_is_refused() {
        let root = tmpdir("state");
        let open = std::fs::create_dir_all(root.join("open"));
        assert!(open.is_ok());
        let _ = std::fs::set_permissions(root.join("open"), std::fs::Permissions::from_mode(0o755));
        let e = StateGuard::open_at(root.join("open"))
            .err()
            .unwrap_or_default();
        assert!(e.contains("has mode 0755"), "{e}");
        let _ = std::os::unix::fs::symlink(root.join("open"), root.join("link"));
        let e = StateGuard::open_at(root.join("link"))
            .err()
            .unwrap_or_default();
        assert!(e.contains("symbolic link"), "{e}");
        let held = StateGuard::open_at(root.join("held")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(held.moved(), None);
        let _ = std::fs::rename(root.join("held"), root.join("held.moved"));
        assert!(held.moved().is_some_and(|m| m.contains("moved or removed")));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// bn-1s6n: requests queued behind the line are read too, more of them
    /// than the reader's buffer holds, so the client gets an end of file;
    /// and a client that stays connected is not waited for.
    #[test]
    fn requests_queued_behind_a_line_too_long_do_not_reset_the_connection() {
        use std::io::Write as _;
        let (mut client, ours) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
        // All of it is queued before the first read, or this fails.
        client
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("{e}"));
        client
            .write_all(b"the rest\n")
            .unwrap_or_else(|e| panic!("{e}"));
        for _ in 0..4 {
            let mut request = vec![b'x'; 32 * 1024];
            request.push(b'\n');
            client.write_all(&request).unwrap_or_else(|e| panic!("{e}"));
        }
        let mut reader = BufReader::with_capacity(64 * 1024, ours);
        let began = Instant::now();
        read_on(&mut reader);
        assert!(began.elapsed() < READ_ON_FOR / 2, "it waited");
        drop(reader);
        let got = client.read(&mut [0u8; 16]).map_err(|e| e.kind());
        assert_eq!(got, Ok(0));
    }

    /// bn-111o: the age that refuses, at its edges.
    #[test]
    fn a_re_read_is_stale_past_seven_seconds_and_when_there_is_none() {
        let at = Duration::from_millis;
        assert!(!stale(Some(at(1000)), at(1000)));
        assert!(!stale(Some(at(1000)), at(8000)));
        assert!(stale(Some(at(1000)), at(8001)));
        assert!(stale(None, at(0)));
        assert!(boot_time() > Duration::ZERO);
    }

    /// bn-111o: a spend refused already does not look at the directories,
    /// whose check can stall; a stale re-read is asked for again once.
    #[test]
    fn a_refused_spend_does_not_check_the_directories() {
        let code = |w: Option<Withdrawn>| w.map(|w| w.code);
        let stop = || Withdrawn {
            code: "stopping",
            message: String::new(),
        };
        let got = refusal(|| (Some(stop()), false), || true, || panic!("looked"));
        assert_eq!(code(got), Some("stopping"));
        let got = refusal(|| (None, true), || false, || panic!("looked"));
        assert_eq!(code(got), Some("pass-stale"));
        let old = std::cell::Cell::new(true);
        let re_read = || {
            old.set(false);
            true
        };
        assert_eq!(refusal(|| (None, old.get()), re_read, || None), None);
    }

    /// [`spend_judged`] with a pass on disk (`disk`), the one last judged
    /// (`judged`; the edits in `bad` stop the run), and a re-read that judges
    /// the pass there is, if it `answers`. What came of it, the digests
    /// hallpass was asked with, and how many re-reads were asked for.
    struct Judging {
        disk: std::cell::RefCell<Vec<Digest>>,
        judged: std::cell::Cell<Digest>,
        bad: Vec<Digest>,
        stopped: std::cell::Cell<bool>,
        answers: bool,
        re_reads: std::cell::Cell<usize>,
    }

    impl Judging {
        /// Each try and each re-read takes the next pass of `disk`, whose
        /// last one stays.
        fn new(judged: Digest, disk: &[Digest]) -> Self {
            Self {
                disk: disk.to_vec().into(),
                judged: judged.into(),
                bad: Vec::new(),
                stopped: false.into(),
                answers: true,
                re_reads: 0.into(),
            }
        }

        fn disk(&self) -> Digest {
            let mut disk = self.disk.borrow_mut();
            if disk.len() > 1 {
                disk.remove(0)
            } else {
                disk[0]
            }
        }

        fn spend(&self, client: Option<Digest>) -> (Result<Digest, &'static str>, Vec<Digest>) {
            let mut asked = Vec::new();
            let got = spend_judged(
                client,
                || {
                    if self.stopped.get() {
                        return Err(Withdrawn {
                            code: "narrowed",
                            message: String::new(),
                        });
                    }
                    Ok(((), self.judged.get()))
                },
                || {
                    self.re_reads.set(self.re_reads.get() + 1);
                    if self.answers {
                        let now = self.disk();
                        if self.bad.contains(&now) {
                            self.stopped.set(true);
                        } else {
                            self.judged.set(now);
                        }
                    }
                    self.answers
                },
                |(), pinned| {
                    asked.push(pinned);
                    let found = self.disk();
                    if found == pinned {
                        Ok(found)
                    } else {
                        Err(found)
                    }
                },
                |o| o.err(),
            );
            let got = got
                .map(|o| o.expect("not a refusal for another digest"))
                .map_err(|w| w.code);
            (got, asked)
        }
    }

    /// bn-2ssq: a spend is only ever pinned to a digest a re-read judged
    /// good; an edit costs it one re-read and one more try, and no more.
    #[test]
    fn a_spend_is_pinned_to_the_judged_digest_and_tried_once_more() {
        let [a, b, c] = ["a", "b", "c"].map(|t| Digest::of(t.as_bytes()));
        // No edit: no re-read.
        let j = Judging::new(a, &[a]);
        assert_eq!(j.spend(None), (Ok(a), vec![a]));
        assert_eq!(j.re_reads.get(), 0);
        // A harmless one.
        let j = Judging::new(a, &[b]);
        assert_eq!(j.spend(None), (Ok(b), vec![a, b]));
        assert_eq!(j.re_reads.get(), 1);
        // One that stops the run.
        let mut j = Judging::new(a, &[b]);
        j.bad.push(b);
        assert_eq!(j.spend(None), (Err("narrowed"), vec![a]));
        // One no re-read judges in time.
        let mut j = Judging::new(a, &[b]);
        j.answers = false;
        assert_eq!(j.spend(None), (Err("pass-changed"), vec![a]));
        assert_eq!(j.re_reads.get(), 1);
        // Another edit after the re-read.
        let j = Judging::new(a, &[b, b, c]);
        assert_eq!(j.spend(None), (Err("pass-changed"), vec![a, b]));
        assert_eq!(j.re_reads.get(), 1);
        // hallpass saw one edit and the re-read a later one, which counts.
        let j = Judging::new(a, &[b, c]);
        assert_eq!(j.spend(None), (Ok(c), vec![a, c]));
    }

    /// bn-2ssq: the client's digest is honoured, and never stands in for a
    /// judgement: hallpass is asked only once it is the judged one.
    #[test]
    fn a_clients_digest_counts_only_once_it_is_judged() {
        let [a, b] = ["a", "b"].map(|t| Digest::of(t.as_bytes()));
        let j = Judging::new(a, &[a]);
        assert_eq!(j.spend(Some(a)), (Ok(a), vec![a]));
        assert_eq!(j.re_reads.get(), 0);
        // It read an edit before the broker did.
        let j = Judging::new(a, &[b]);
        assert_eq!(j.spend(Some(b)), (Ok(b), vec![b]));
        assert_eq!(j.re_reads.get(), 1);
        let mut j = Judging::new(a, &[b]);
        j.bad.push(b);
        assert_eq!(j.spend(Some(b)), (Err("narrowed"), vec![]));
        // It gives the digest from before an edit that stops the run: the
        // finding, not `pass-changed`, which would have it ask again.
        let mut j = Judging::new(a, &[b]);
        j.bad.push(b);
        assert_eq!(j.spend(Some(a)), (Err("narrowed"), vec![a]));
        let mut j = Judging::new(a, &[b]);
        j.answers = false;
        assert_eq!(j.spend(Some(b)), (Err("pass-changed"), vec![]));
        // Its digest is an old one: not replaced by the new one.
        let j = Judging::new(b, &[b]);
        assert_eq!(j.spend(Some(a)), (Err("pass-changed"), vec![]));
        let j = Judging::new(a, &[b]);
        assert_eq!(j.spend(Some(a)), (Err("pass-changed"), vec![a]));
        assert_eq!(j.re_reads.get(), 1);
    }

    /// All of the limit is read, and not one byte past it.
    #[test]
    fn a_line_too_long_is_read_to_the_limit_exactly() {
        use std::io::Write as _;
        let (mut client, ours) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
        let sender = std::thread::spawn(move || {
            client
                .write_all(&vec![b'x'; READ_ON_BYTES + 100])
                .unwrap_or_else(|e| panic!("{e}"));
        });
        let mut reader = BufReader::with_capacity(64 * 1024, ours);
        // Some is in the reader's buffer already, as after a refused line.
        assert!(reader.fill_buf().is_ok_and(|b| !b.is_empty()));
        read_on(&mut reader);
        reader
            .get_ref()
            .set_read_timeout(None)
            .unwrap_or_else(|e| panic!("{e}"));
        let mut rest = Vec::new();
        reader
            .read_to_end(&mut rest)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(rest.len(), 100);
        assert!(sender.join().is_ok());
    }

    #[test]
    fn the_revision_is_a_full_commit() {
        assert_eq!(HALLPASS_REVISION.len(), 40, "{HALLPASS_REVISION}");
        assert_eq!(
            HALLPASS_REVISION,
            "c49daca22181193d5b0299a6767336c96d3707f8"
        );
    }

    #[test]
    fn host_paths_replace_the_proc_paths_everywhere() {
        let mut v = json!({"a": "/proc/self/fd/7/p.toml.ledger", "b": ["x /proc/self/fd/9/. y"]});
        scrub(
            &mut v,
            &[
                ("/proc/self/fd/9/.".into(), "/s/hallpass".into()),
                ("/proc/self/fd/7".into(), "/p".into()),
            ],
        );
        assert_eq!(
            v,
            json!({"a": "/p/p.toml.ledger", "b": ["x /s/hallpass y"]})
        );
    }

    #[test]
    fn every_failed_spend_says_what_it_left_in_the_ledger() {
        let usage = HpError::Usage("x".into());
        assert_eq!(recording("block-spend", &usage), Some("not-recorded"));
        let witness = HpError::WitnessNotUpdated {
            path: PathBuf::from("l"),
            seq: 3,
            detail: "d".into(),
        };
        assert_eq!(recording("spend-batch", &witness), Some("recorded"));
        let v = error_json("spend-batch", &witness);
        assert_eq!(v["error"]["seq"], 3);
        assert_eq!(v["result"], "error");
        let append = HpError::AppendUncertain {
            path: PathBuf::from("l"),
            event: "debit".into(),
            detail: "d".into(),
        };
        assert_eq!(recording("referenced-spend", &append), Some("uncertain"));
        let rolled = HpError::AppendRolledBack {
            path: PathBuf::from("l"),
            event: "debit".into(),
            detail: "d".into(),
        };
        assert_eq!(recording("block-spend", &rolled), Some("not-recorded"));
        let io = HpError::Io {
            path: PathBuf::from("l"),
            message: "m".into(),
        };
        assert_eq!(recording("referenced-spend", &io), None);
        assert_eq!(recording("receipt", &io), Some("not-recorded"));
    }

    /// bn-3bdr: the end line counts every spend that may have appended a
    /// line, failing closed: allowed, recorded, uncertain, and of unknown
    /// fate. Not one hallpass says recorded nothing, a refusal, or another
    /// operation.
    #[test]
    fn the_end_line_counts_every_spend_that_may_have_appended() {
        let error =
            |recording: Value| json!({"result": "error", "error": {"recording": recording}});
        let cases = [
            ("block-spend", json!({"result": "allowed"}), true),
            ("spend-batch", json!({"result": "allowed"}), true),
            ("referenced-spend", error(json!("recorded")), true),
            ("referenced-spend", error(json!("uncertain")), true),
            ("block-spend", error(Value::Null), true),
            ("block-spend", json!({"result": "error", "error": {}}), true),
            ("block-spend", error(json!("not-recorded")), false),
            ("block-spend", json!({"result": "refused"}), false),
            ("receipt", json!({"result": "allowed"}), false),
            ("hello", error(json!("uncertain")), false),
        ];
        for (op, reply, want) in cases {
            assert_eq!(appended(op, &reply), want, "{op} {reply}");
        }
        // An uncertain append is counted as the broker answers it.
        let append = HpError::AppendUncertain {
            path: PathBuf::from("l"),
            event: "debit".into(),
            detail: "d".into(),
        };
        assert!(appended(
            "referenced-spend",
            &error_json("referenced-spend", &append)
        ));
    }

    /// bn-3bdr (review of 7c5b27c9): once B ends, no spend begins, and
    /// every spend that began, appended or not, is in the count `end`
    /// reads, unless it said it appended nothing before. Threads begin
    /// spends and "append" (a second counter) while B ends at a varying
    /// point; the appends made, read after every thread is done, are never
    /// more than the count.
    #[test]
    fn no_append_follows_the_end_lines_count() {
        let c = Counts::default();
        assert!(c.spend_begins());
        assert!(c.spend_begins());
        c.spend_appended_nothing();
        assert_eq!(c.end().appended, 1);
        assert!(!c.spend_begins(), "a spend began after the end");
        assert_eq!(c.snapshot().appended, 1);
        for round in 0..200_u32 {
            let c = Arc::new(Counts::default());
            let made = Arc::new(AtomicU64::new(0));
            let workers: Vec<_> = (0..4)
                .map(|w| {
                    let (c, made) = (Arc::clone(&c), Arc::clone(&made));
                    std::thread::spawn(move || {
                        for i in 0_u32.. {
                            if !c.spend_begins() {
                                return;
                            }
                            if (i + w) % 3 == 0 {
                                c.spend_appended_nothing();
                            } else {
                                made.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    })
                })
                .collect();
            for _ in 0..(round % 50) * 20 {
                std::hint::spin_loop();
            }
            let counted = c.end().appended;
            for w in workers {
                w.join().expect("a worker");
            }
            let made = made.load(Ordering::SeqCst);
            assert!(
                made <= counted,
                "round {round}: {made} appends, {counted} counted"
            );
        }
    }

    #[test]
    fn targets_parse_as_hallpass_spend_parses_them() {
        let t = parse_targets(&["192.0.2.1:443/tcp".into()], Some("app.example.test"))
            .unwrap_or_default();
        assert_eq!(t.len(), 1);
        assert!(parse_targets(&["nonsense".into()], None).is_err());
        assert!(
            parse_targets(
                &["192.0.2.1:443/tcp".into(), "192.0.2.2:443/tcp".into()],
                Some("a.test")
            )
            .is_err()
        );
    }

    // ---- the ledger line bound under observed-native (bn-285i) ----

    /// One unit of a batch: its reference and targets.
    type Unit<'a> = (&'a str, &'a [NamedTarget]);

    /// The longest host name hallpass takes: 253 characters.
    fn longest_name() -> String {
        format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        )
    }

    /// A pass whose first destination is the longest target hallpass
    /// writes (an IPv6 address of eight four-digit groups, port 65535),
    /// with a 64-character label and the longest name, and a counter of 32
    /// characters with the largest ceiling.
    fn longest_pass(dir: &Path) -> PathBuf {
        let now = OffsetDateTime::now_utc();
        let stamp = |d: time::Duration| crate::hallpass_local::stamp(now + d);
        let text = format!(
            "format = 1\nid = \"bound-pass\"\nname = \"Bound\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"r\"\noperator = \"Sam\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n[[destination]]\nlabel = \"{}\"\naddress = \"2a0f:ffff:ffff:ffff:ffff:ffff:ffff:fffe\"\nprotocol = \"tcp\"\nports = 65535\nnames = [\"{}\"]\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.1\"\nprotocol = \"tcp\"\nports = 443\n\n[ceilings]\n{} = {}\n",
            stamp(time::Duration::hours(-1)),
            stamp(time::Duration::hours(1)),
            "l".repeat(64),
            longest_name(),
            "c".repeat(32),
            hallpass::MAX_CEILING,
        );
        let pass = dir.join("bound.pass.toml");
        std::fs::write(&pass, text).unwrap_or_else(|e| panic!("{e}"));
        let _ = std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600));
        pass
    }

    /// The last line of the ledger of `pass`, newline included.
    fn last_line(pass: &Path) -> String {
        let ledger = format!("{}.ledger", pass.display());
        let text = std::fs::read_to_string(&ledger).unwrap_or_else(|e| panic!("{ledger}: {e}"));
        let body = text.strip_suffix('\n').unwrap_or_else(|| panic!("{text}"));
        format!("{}\n", body.rsplit('\n').next().unwrap_or_default())
    }

    /// [`line_bound`] holds every line hallpass 0.2.0 writes for the
    /// broker's spends, measured against hallpass itself: the plain spend,
    /// the debit, the batch, with every field at its limit (a 500-character
    /// note of four-byte characters, a 128-character reference that JSON
    /// escapes whole, the largest amount, a 32-character counter, the
    /// longest target with the longest name and label). The longest debit
    /// with one target fits [`LEDGER_LINE_MAX`], so the broker accepts it
    /// under observed-native; a batch of 64 such units does not.
    #[test]
    fn the_line_bound_holds_every_line_hallpass_writes() {
        let root = tmpdir("bound");
        let state_dir = root.join("state");
        std::fs::create_dir_all(&state_dir).unwrap_or_else(|e| panic!("{e}"));
        let _ = std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700));
        let pass = longest_pass(&root);
        let hp = || {
            Hallpass::open(&pass)
                .state_dir(StateDir::new(&state_dir))
                .lock_timeout(Duration::from_secs(5))
        };
        let counter = "c".repeat(32);
        let n = hallpass::MAX_CEILING / 4;
        let note: String = std::iter::repeat_n('\u{10348}', hallpass::MAX_NOTE).collect();
        assert_eq!(note.len(), 4 * hallpass::MAX_NOTE);
        let reference = "\\".repeat(hallpass::MAX_CALLER_REF);
        let target: NamedTarget = format!(
            "[2a0f:ffff:ffff:ffff:ffff:ffff:ffff:fffe]:65535/tcp@{}",
            longest_name()
        )
        .parse()
        .unwrap_or_else(|e| panic!("{e}"));
        let mut measured = Vec::new();
        // The plain spend: one charge, no target, the longest note.
        let mut plain = SpendRequest::new(Charge::new(counter.as_str(), n));
        plain.note = Some(note.clone());
        let out = hp().spend(&plain).unwrap_or_else(|e| panic!("{e:?}"));
        assert!(out.refusal.is_none(), "{:?}", out.refusal);
        let line = last_line(&pass);
        let bound = line_bound(&plain_line(&counter, n, Some(&note)));
        measured.push(("plain", line.len(), bound));
        // The debit with one target and every field at its limit.
        let mut debit = SpendRequest::new(Charge::new(counter.as_str(), n));
        debit.note = Some(note.clone());
        debit.caller_ref = Some(reference.clone());
        debit.targets = vec![target.clone()];
        let out = hp().spend(&debit).unwrap_or_else(|e| panic!("{e}"));
        assert!(out.refusal.is_none(), "{:?}", out.refusal);
        let line = last_line(&pass);
        assert!(line.contains("\"event\":\"debit\""), "{line}");
        let bound = line_bound(&debit_line(
            &[(counter.as_str(), n)],
            Some(&note),
            Some(&reference),
            std::slice::from_ref(&target),
        ));
        measured.push(("debit", line.len(), bound));
        assert!(
            bound <= LEDGER_LINE_MAX,
            "the longest one-target debit is refused: bound {bound} over {LEDGER_LINE_MAX}"
        );
        // A batch of three units, each with the longest target.
        let units: Vec<SpendRequest> = (0..3)
            .map(|i| {
                let mut u = SpendRequest::new(Charge::new(counter.as_str(), 1))
                    .caller_ref(format!("{}{i}", "\\".repeat(hallpass::MAX_CALLER_REF - 1)))
                    .require_new_ref();
                u.targets = vec![target.clone()];
                u
            })
            .collect();
        let out = hp().spend_batch(&units).unwrap_or_else(|e| panic!("{e}"));
        assert!(out.refusal.is_none(), "{:?}", out.refusal);
        let line = last_line(&pass);
        assert!(line.contains("\"event\":\"debit-batch\""), "{line}");
        let refs: Vec<String> = units
            .iter()
            .map(|u| u.caller_ref.clone().unwrap_or_default())
            .collect();
        let one = [target];
        let shaped: Vec<Unit<'_>> = refs.iter().map(|r| (r.as_str(), &one[..])).collect();
        let bound = line_bound(&batch_line(&counter, &shaped));
        measured.push(("batch-3", line.len(), bound));
        for (what, actual, bound) in &measured {
            eprintln!("bn-285i ledger line {what}: hallpass wrote {actual} bytes, bound {bound}");
            assert!(actual <= bound, "{what}: {actual} > {bound}");
        }
        // 64 such units could not be read whole: the broker refuses them.
        let many: Vec<Unit<'_>> = (0..64).map(|_| (refs[0].as_str(), &one[..])).collect();
        assert!(line_bound(&batch_line(&counter, &many)) > LEDGER_LINE_MAX);
        let _ = std::fs::remove_dir_all(&root);
    }
}
