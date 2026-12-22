//! The installed observer service: `playpen observer serve` (plan 14.15,
//! 14.17; bn-2mgw).
//!
//! The service starts as root and does, in this order:
//!
//! 1. It reads its configuration ([`CONFIG`], or `--config`), a file of
//!    root's that no one else can write, in directories no one else can
//!    change. It refuses a service UID or GID of 0, and a service UID
//!    that is also an operator's.
//! 2. It takes the host-wide single-instance lock ([`LOCK`], an exclusive
//!    `flock`): one collector runs per host (14.17), and a second start is
//!    refused before it changes anything.
//! 3. It makes the service tree ([`Config::layout`]) or checks the one
//!    there: each directory must have exactly its owner and mode, and every
//!    directory above it must be root's and writable by no one else (or
//!    root's and sticky). A directory that differs is refused, not fixed.
//! 4. It loads the sensor and pins it in [`PIN_DIR`], a directory only
//!    root can enter ([`Sensor::load`]), registers the inodes the sensor's
//!    guard protects from enrolled tasks ([`super::guard::protect_service`]:
//!    its configuration, its state directories, the pins and its own
//!    cgroup), each of which it holds open until it exits (bn-axz3), and
//!    takes the descriptors it keeps: the enrollment handle
//!    ([`Origins::of`]) and the ring ([`Live::open`]).
//! 5. It drops: the bounding set and the ambient set emptied, supplementary
//!    groups cleared, `setresgid` and `setresuid` to the service IDs, the
//!    inheritable set cleared, `no_new_privs` set and the process made
//!    non-dumpable. It then reads `/proc/self/status` and refuses to go on
//!    unless every capability set is empty, `NoNewPrivs` is 1 and every UID
//!    and GID is the service's.
//! 6. Through the descriptors it kept, it runs one probe run (below), and
//!    starts the collector over the journal directory ([`Collector::recover`]).
//! 7. It tells the service manager `READY=1` over `$NOTIFY_SOCKET`
//!    (`Type=notify`; the socket is connected before the drop), prints
//!    `ready`, and only then accepts on the admission sockets, which it
//!    bound and listened on as root, after step 3 ([`super::admission`]).
//!    It admits runs and polls the collector until a stop signal, `SIGTERM`,
//!    `SIGINT` or any other asynchronous signal that would end it, the C
//!    library's own real-time signals too ([`stop_signals`]);
//!    then it closes admission at once, ends every run it admitted by the
//!    response ([`Admission::end_runs`]: the user's stop policy of
//!    2026-12-14, bn-3aka, which replaced waiting for the runs), goes on
//!    collecting until they have closed, within [`STOP_SETTLE`], and
//!    finishes the journals (`serve_ready`). A journal failure ends it at
//!    once ([`collect_until`]), while serving or stopping. Its exit status
//!    is 0 only with no run open, [`OPEN_RUNS_EXIT_CODE`] with one open,
//!    and [`super::journal::Failure::EXIT_CODE`] after a journal failure.
//!
//! **The probe.** Nothing it can see from the outside tells the service
//! that the descriptors it kept still work for an unprivileged process. So
//! after the drop it enrolls a child of its own on slot [`PROBE_SLOT`],
//! which makes [`PROBE_WRITES`] one-byte writes to a file in the probe
//! directory and exits; the service collects the run into the probe
//! directory's own journal and closes it. It becomes ready only when that
//! run closed complete with exactly those writes, of that file, journaled.
//! The probe directory is emptied at each start, so it holds the last
//! start's probe only, apart from the run journals.
//!
//! Before its writes the same child attempts a use of each of the service's
//! protected paths, through descriptors root opened before the drop, and
//! the service becomes ready only when the guard refused every one
//! ([`super::guard::RefusalCheck`]; bn-110p): an entry the sensor does not
//! match would otherwise leave a path open to a run with nothing said.
//!
//! Admission follows [`super::admission::Rules::SERVICE`]; neither the
//! configuration nor the command line nor the environment changes it.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::admission::{Admission, Listeners, Observing, Rules, Turn};
use super::collect::{self, CollectError, Collector, Live, Role, SensorRecord};
use super::guard::RefusalCheck;
use super::journal::{self, Journals, Kind, RunId};
use super::load::{PIN_DIR, Sensor};
use super::origin::Origins;
use super::respond::{self, Procedure, Walker};

/// The service's configuration file.
pub const CONFIG: &str = "/etc/playpen/observer.conf";

/// The host-wide single-instance lock. Its path is fixed, not configured,
/// so that two configurations cannot give two services two locks.
pub const LOCK: &str = "/run/playpen-observer.lock";

/// The runtime directory when the configuration names none.
pub const RUNTIME_DIR: &str = "/run/playpen/observer";

/// The largest configuration file read.
const MAX_CONFIG: u64 = 64 * 1024;

/// The sensor slot of the probe run.
pub const PROBE_SLOT: u64 = 1;

/// The probe run's id in the probe directory's journal.
pub const PROBE_RUN: RunId = RunId(1);

/// The one-byte writes the probe run makes.
pub const PROBE_WRITES: u64 = 16;

/// The file the probe run writes, in the probe directory.
pub const PROBE_TARGET: &str = "target";

/// `K_VFS_WRITE`, the sensor's record of a completed `vfs_write`.
const K_VFS_WRITE: u16 = 1;

/// How long a turn of the serving loop waits for a socket or a root to be
/// ready, once the collector has drained the ring.
const IDLE: Duration = Duration::from_millis(10);

/// How long the serving loop's next turn waits: [`IDLE`], or not at all
/// while the collector is behind the ring ([`Collector::behind`], bn-314e).
/// A 10 ms wait at every turn held the drain below the rate one run fills
/// the ring at.
const fn serving_wait(c: &Collector) -> Duration {
    if c.behind() { Duration::ZERO } else { IDLE }
}

/// How often, at most, the serving loop looks at how far the collector
/// fell behind the ring, and says so ([`lag_turn`]; bn-ut3f).
///
/// Each line is a `STATUS=` and a synced status-log line, and the look
/// reads the sensor's `gc` map, one system call, so neither is made per
/// turn of a loop that does not wait while the collector is behind.
pub const LAG_EVERY: Duration = Duration::from_secs(5);

/// What the serving loop's lag line last said ([`lag_turn`]).
#[derive(Debug, Default)]
pub(crate) struct LagReport {
    /// The last look; none before the first.
    looked: Option<Instant>,
    /// The sensor's lost socket releases when last said.
    release_lost: u64,
    /// The last `STATUS=` said lag (behind, or releases lost), so the
    /// next look that finds none says the collector keeps up (review
    /// th-32qt7q).
    said_lag: bool,
    /// The last look could not read the lost releases: said once, and no
    /// look clears a lag `STATUS=` until they read again (review
    /// th-33opii).
    unread: bool,
}

/// A lag line ([`lag_turn`]): the `STATUS=` notification, and the
/// status-log line when there is one (not for the line that says the
/// collector keeps up again).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LagLine {
    pub status: String,
    pub log: Option<String>,
}

/// A turn of the serving loop's look at how far the collector `c` fell
/// behind the ring of `src` (bn-ut3f), at most once each [`LAG_EVERY`]
/// (`r` holds the last look): a line when, since the last line, a poll
/// turn ended with records left ([`Collector::behind`]) or the sensor's
/// lost socket releases (`G_RELEASE_LOST`, bn-1wy5) rose. It gives the
/// turns that ended behind, the ring's fill at its peak
/// ([`collect::Lag::peak_used`]), the longest a record waited for its
/// journal's sync ([`Collector::take_longest_deferral`]; deferred up to
/// 50 ms by bn-314e), and the lost releases since the start; the peak and
/// the wait then start over. A line for lost releases alone, with no turn
/// behind, says that and not that the collector is behind (review
/// th-32qt7q). A look that cannot read the lost releases says so once,
/// and an unknown count is not taken for recovery: no look clears a lag
/// `STATUS=` until they read again (review th-33opii). Once a look finds
/// none of that after any such line, a `STATUS=` says the collector keeps
/// up. Per record the
/// collector does nothing more: it reads the ring's positions from their
/// mapped pages once a batch.
pub(crate) fn lag_turn(
    c: &mut Collector,
    src: &dyn collect::Source,
    now: Instant,
    r: &mut LagReport,
) -> Option<LagLine> {
    if r.looked
        .is_some_and(|t| now.saturating_duration_since(t) < LAG_EVERY)
    {
        return None;
    }
    r.looked = Some(now);
    let lag = c.lag();
    let lost = src.release_lost();
    let rose = matches!(lost, Ok(n) if n > r.release_lost);
    let unread = lost.is_err();
    let newly_unread = unread && !r.unread;
    r.unread = unread;
    if lag.behind_turns == 0 && !rose && !newly_unread {
        if !r.said_lag || unread {
            return None;
        }
        r.said_lag = false;
        return Some(LagLine {
            status: "STATUS=collector keeping up with the ring".to_owned(),
            log: None,
        });
    }
    c.reset_lag();
    let waited = c.take_longest_deferral(now);
    let ring = src.ring_bytes().max(1);
    let permille = (u128::from(lag.peak_used) * 1000 / u128::from(ring)).min(1000);
    let fill = format!("{}.{}%", permille / 10, permille % 10);
    let lost = match lost {
        Ok(n) => {
            r.release_lost = n;
            n.to_string()
        }
        Err(e) => format!("unread({})", e.raw_os_error().unwrap_or(0)),
    };
    let ms = waited.as_millis();
    r.said_lag = true;
    let what = if lag.behind_turns > 0 {
        format!("collector behind the ring in {} turn(s)", lag.behind_turns)
    } else if rose {
        "socket releases lost for want of ring space".to_owned()
    } else {
        "socket releases lost cannot be read".to_owned()
    };
    Some(LagLine {
        status: format!(
            "STATUS={what}: peak fill {fill} of {ring} bytes, longest journal sync wait {ms} ms, socket releases lost {lost}"
        ),
        log: Some(format!(
            "LAG behind-turns={} peak-fill={fill} peak-bytes={} ring-bytes={ring} sync-wait-ms={ms} release-lost={lost}",
            lag.behind_turns, lag.peak_used
        )),
    })
}

/// The service's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The UID the service drops to. Not 0 and no operator's.
    pub service_uid: u32,
    /// The GID the service drops to. Not 0.
    pub service_gid: u32,
    /// The operators' UIDs: each gets an operator socket directory.
    pub operators: Vec<u32>,
    /// The state directory: journals, probe and reports. On a durable
    /// filesystem.
    pub state_dir: PathBuf,
    /// The status logs' directory, on another durable filesystem than the
    /// state directory (the journals refuse one filesystem for both).
    pub status_dir: PathBuf,
    /// The runtime directory: the admission sockets' directories.
    pub runtime_dir: PathBuf,
}

/// Who owns a directory of the service tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Root (UID and GID 0).
    Root,
    /// The service UID and GID.
    Service,
    /// An operator's UID, GID 0.
    Operator(u32),
}

/// One directory of the service tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dir {
    /// Its path.
    pub path: PathBuf,
    /// Its owner.
    pub owner: Owner,
    /// Its mode (permission bits only).
    pub mode: u32,
}

/// A refused configuration.
#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn parse_id(key: &str, v: &str) -> Result<u32, ConfigError> {
    let bad = || ConfigError(format!("{key}={v}: not a decimal ID from 0 to 4294967294"));
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    match v.parse::<u32>() {
        Ok(id) if id != u32::MAX => Ok(id),
        _ => Err(bad()),
    }
}

fn parse_dir(key: &str, v: &str) -> Result<PathBuf, ConfigError> {
    // Checked as written: Path's components would hide a `.` or a
    // doubled `/`.
    let plain = v.strip_prefix('/').is_some_and(|rest| {
        rest.split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
    });
    if plain {
        Ok(PathBuf::from(v))
    } else {
        Err(ConfigError(format!(
            "{key}={v}: not an absolute path below / without empty, . or .. components"
        )))
    }
}

impl Config {
    /// Parses a configuration: one `key=value` per line, `#` comments and
    /// blank lines ignored. The keys are `service_uid`, `service_gid`,
    /// `state_dir` and `status_dir` (each once, required), `operator_uid`
    /// (once per operator, at least one) and `runtime_dir` (at most once;
    /// [`RUNTIME_DIR`] otherwise).
    ///
    /// # Errors
    ///
    /// A [`ConfigError`] naming the first problem: an unknown, repeated or
    /// missing key, a malformed value, a service UID or GID of 0, a
    /// service UID that is an operator's, an operator named twice, or two
    /// directories of which one holds the other.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut uid = None;
        let mut gid = None;
        let mut operators = Vec::new();
        let mut state = None;
        let mut status = None;
        let mut runtime = None;
        for (n, line) in (1..).zip(text.lines()) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                return Err(ConfigError(format!("line {n}: not key=value: {line}")));
            };
            let (k, v) = (k.trim(), v.trim());
            let once = |given: bool| {
                if given {
                    Err(ConfigError(format!("line {n}: {k} is given twice")))
                } else {
                    Ok(())
                }
            };
            match k {
                "service_uid" => {
                    once(uid.is_some())?;
                    uid = Some(parse_id(k, v)?);
                }
                "service_gid" => {
                    once(gid.is_some())?;
                    gid = Some(parse_id(k, v)?);
                }
                "operator_uid" => {
                    let op = parse_id(k, v)?;
                    if operators.contains(&op) {
                        return Err(ConfigError(format!(
                            "line {n}: operator_uid={op} is given twice"
                        )));
                    }
                    operators.push(op);
                }
                "state_dir" => {
                    once(state.is_some())?;
                    state = Some(parse_dir(k, v)?);
                }
                "status_dir" => {
                    once(status.is_some())?;
                    status = Some(parse_dir(k, v)?);
                }
                "runtime_dir" => {
                    once(runtime.is_some())?;
                    runtime = Some(parse_dir(k, v)?);
                }
                _ => return Err(ConfigError(format!("line {n}: unknown key {k}"))),
            }
        }
        let need = |name: &str| ConfigError(format!("{name} is missing"));
        let cfg = Self {
            service_uid: uid.ok_or_else(|| need("service_uid"))?,
            service_gid: gid.ok_or_else(|| need("service_gid"))?,
            operators,
            state_dir: state.ok_or_else(|| need("state_dir"))?,
            status_dir: status.ok_or_else(|| need("status_dir"))?,
            runtime_dir: runtime.unwrap_or_else(|| PathBuf::from(RUNTIME_DIR)),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.service_uid == 0 {
            return Err(ConfigError(
                "service_uid is 0: the service must drop to a UID of its own, not root".to_owned(),
            ));
        }
        if self.service_gid == 0 {
            return Err(ConfigError(
                "service_gid is 0: the service must drop to a GID of its own, not root's"
                    .to_owned(),
            ));
        }
        if self.operators.is_empty() {
            return Err(ConfigError("no operator_uid is given".to_owned()));
        }
        if self.operators.contains(&self.service_uid) {
            return Err(ConfigError(format!(
                "service_uid {} is also an operator_uid: the service needs a UID no operator has, or a workload under the operator's UID could control it (plan 14.15)",
                self.service_uid
            )));
        }
        let dirs = [
            ("state_dir", &self.state_dir),
            ("status_dir", &self.status_dir),
            ("runtime_dir", &self.runtime_dir),
        ];
        for (i, (a, pa)) in dirs.iter().enumerate() {
            for (b, pb) in &dirs[i + 1..] {
                if pa.starts_with(pb) || pb.starts_with(pa) {
                    return Err(ConfigError(format!(
                        "{a} {} and {b} {} overlap: each needs a directory of its own",
                        pa.display(),
                        pb.display()
                    )));
                }
            }
        }
        Ok(())
    }

    /// The journal directory.
    #[must_use]
    pub fn journal_dir(&self) -> PathBuf {
        self.state_dir.join("journal")
    }

    /// The probe directory.
    #[must_use]
    pub fn probe_dir(&self) -> PathBuf {
        self.state_dir.join("probe")
    }

    /// The reports directory.
    #[must_use]
    pub fn reports_dir(&self) -> PathBuf {
        self.state_dir.join("reports")
    }

    /// The directory of the shared admission socket.
    #[must_use]
    pub fn shared_dir(&self) -> PathBuf {
        self.runtime_dir.join("shared")
    }

    /// The directory of operator `uid`'s admission socket.
    #[must_use]
    pub fn operator_dir(&self, uid: u32) -> PathBuf {
        self.runtime_dir.join("operator").join(uid.to_string())
    }

    /// The service tree, parents before children (plan 14.15): the state
    /// and runtime directories are root's, so the service can change only
    /// what is below them and its own; the journal, probe and status
    /// directories are the service's alone; reports and the shared socket's
    /// directory are the service's and readable by others; each operator's
    /// socket directory is that operator's alone.
    #[must_use]
    pub fn layout(&self) -> Vec<Dir> {
        let d = |path: PathBuf, owner, mode| Dir { path, owner, mode };
        let mut out = vec![
            d(self.state_dir.clone(), Owner::Root, 0o755),
            d(self.journal_dir(), Owner::Service, 0o700),
            d(self.probe_dir(), Owner::Service, 0o700),
            d(self.reports_dir(), Owner::Service, 0o755),
            d(self.status_dir.clone(), Owner::Service, 0o700),
            d(self.runtime_dir.clone(), Owner::Root, 0o755),
            d(self.shared_dir(), Owner::Service, 0o755),
            d(self.runtime_dir.join("operator"), Owner::Root, 0o755),
        ];
        for &op in &self.operators {
            out.push(d(self.operator_dir(op), Owner::Operator(op), 0o700));
        }
        out
    }

    const fn ids(&self, owner: Owner) -> (u32, u32) {
        match owner {
            Owner::Root => (0, 0),
            Owner::Service => (self.service_uid, self.service_gid),
            Owner::Operator(uid) => (uid, 0),
        }
    }
}

/// A refusal or failure of the service, with the exit status it gives.
#[derive(Debug)]
pub struct ServeError {
    /// [`crate::cli::EXIT_REFUSED`] for a refusal before the service
    /// changed anything, [`crate::cli::EXIT_ERROR`] otherwise.
    pub status: i32,
    /// What went wrong.
    pub message: String,
}

fn refused(message: impl Into<String>) -> ServeError {
    ServeError {
        status: crate::cli::EXIT_REFUSED,
        message: message.into(),
    }
}

fn failed(message: impl Into<String>) -> ServeError {
    ServeError {
        status: crate::cli::EXIT_ERROR,
        message: message.into(),
    }
}

// ---- root's checks ----

/// `Ok` when no user but root can change `dir`: a real directory (not a
/// symbolic link) of root's, writable by no one else unless it is sticky.
pub(crate) fn root_guarded(dir: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mode = m.mode() & 0o7777;
    if !m.file_type().is_dir() {
        return Err(format!(
            "{} is not a directory (a symbolic link is not followed)",
            dir.display()
        ));
    }
    if m.uid() != 0 || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
        return Err(format!(
            "{} (UID {}, mode {mode:04o}) can be changed by a user other than root",
            dir.display(),
            m.uid()
        ));
    }
    Ok(())
}

/// Checks every directory above `path`, from `/` down, with
/// [`root_guarded`].
pub(crate) fn ancestors_guarded(path: &Path) -> Result<(), String> {
    let mut above: Vec<&Path> = path.ancestors().skip(1).collect();
    above.reverse();
    for a in above {
        root_guarded(a)?;
    }
    Ok(())
}

/// Reads the configuration at `path`: a regular file of root's that its
/// group and others cannot write, below directories only root can change.
pub(crate) fn read_config(path: &Path) -> Result<Config, ServeError> {
    let bad = |why: String| refused(format!("configuration {}: {why}", path.display()));
    if !path.is_absolute() {
        return Err(bad("not an absolute path".to_owned()));
    }
    ancestors_guarded(path).map_err(bad)?;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| bad(e.to_string()))?;
    let m = f.metadata().map_err(|e| bad(e.to_string()))?;
    if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(bad(format!(
            "must be a regular file of root's that no one else can write (UID {}, mode {:04o})",
            m.uid(),
            m.mode() & 0o7777
        )));
    }
    if m.len() > MAX_CONFIG {
        return Err(bad(format!("larger than {MAX_CONFIG} bytes")));
    }
    let mut text = String::new();
    f.read_to_string(&mut text)
        .map_err(|e| bad(e.to_string()))?;
    Config::parse(&text).map_err(|e| bad(e.0))
}

/// The single-instance lock, held: [`take_lock`] took it.
///
/// While it is held no service runs on this host but its holder's, so the holder may change
/// what only a stopped service leaves behind (its pins,
/// [`super::install::remove_stale_pins`]).
#[derive(Debug)]
pub struct InstanceLock {
    _held: OwnedFd,
}

#[cfg(test)]
impl InstanceLock {
    /// A value standing in for the lock in unit tests, which cannot take
    /// it (it is root's): it holds nothing.
    pub(crate) fn unheld_for_tests() -> Self {
        Self {
            _held: OwnedFd::from(File::open("/dev/null").expect("open /dev/null")),
        }
    }
}

/// Takes the single-instance lock.
///
/// The lock is [`LOCK`], a regular file of root's with no group or other
/// permission, locked with an exclusive `flock` that the
/// returned value holds. The holder's PID is written into it for the
/// refusal's message.
///
/// # Errors
///
/// A refusal when another process holds it, or it is not such a file.
pub fn take_lock() -> Result<InstanceLock, ServeError> {
    let path = Path::new(LOCK);
    ancestors_guarded(path).map_err(|e| refused(format!("single-instance lock {LOCK}: {e}")))?;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| refused(format!("single-instance lock {LOCK}: {e}")))?;
    let m = f
        .metadata()
        .map_err(|e| refused(format!("single-instance lock {LOCK}: {e}")))?;
    if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o077 != 0 {
        return Err(refused(format!(
            "single-instance lock {LOCK} must be a regular file of root's with no group or other permission (UID {}, mode {:04o})",
            m.uid(),
            m.mode() & 0o7777
        )));
    }
    // SAFETY: flock on a descriptor this process owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let mut holder = String::new();
            let _ = f.read_to_string(&mut holder);
            let holder = holder.trim();
            return Err(refused(format!(
                "another observer service holds the single-instance lock {LOCK}{}: one collector runs per host",
                if holder.is_empty() {
                    String::new()
                } else {
                    format!(" (PID {holder})")
                }
            )));
        }
        return Err(refused(format!("single-instance lock {LOCK}: flock: {e}")));
    }
    let pid = format!("{}\n", std::process::id());
    f.set_len(0)
        .and_then(|()| f.write_all(pid.as_bytes()))
        .map_err(|e| failed(format!("single-instance lock {LOCK}: {e}")))?;
    Ok(InstanceLock {
        _held: OwnedFd::from(f),
    })
}

/// Makes `dir` as root's with mode 0755 when it is missing, or checks the
/// one there with [`root_guarded`].
fn root_dir(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Ok(_) => root_guarded(dir),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            make(dir, 0, 0, 0o755)?;
            root_guarded(dir)
        }
        Err(e) => Err(format!("{}: {e}", dir.display())),
    }
}

/// Makes `dir`, which must not exist, with this owner and mode.
fn make(dir: &Path, uid: u32, gid: u32, mode: u32) -> Result<(), String> {
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{}: {what}: {e}", dir.display());
    std::fs::create_dir(dir).map_err(|e| fail("mkdir", &e))?;
    std::os::unix::fs::lchown(dir, Some(uid), Some(gid)).map_err(|e| fail("chown", &e))?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
        .map_err(|e| fail("chmod", &e))
}

/// Sets an operator's directory `dir`, which `operator` owns, back to GID 0
/// and mode 0700 with no access control list, when its owner changed them
/// (review: N4 of bn-24co): its owner can chmod and chgrp it, and so could
/// make every later start fail. It is opened from the directory above it,
/// root's and checked before, without following a link, and changed only
/// if what was opened is a directory `operator` owns; what it holds is not
/// touched. What it did, if anything.
fn repair_operator_dir(dir: &Path, operator: u32) -> Result<Option<String>, String> {
    let fail = |what: &str, e: &dyn std::fmt::Display| format!("{}: {what}: {e}", dir.display());
    let (Some(up), Some(name)) = (dir.parent(), dir.file_name()) else {
        return Err(format!("{}: not a directory below another", dir.display()));
    };
    let up = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(up)
        .map_err(|e| fail("open the directory above", &e))?;
    let name = std::ffi::CString::new(name.as_encoded_bytes())
        .map_err(|_| format!("{}: a NUL byte in its name", dir.display()))?;
    // SAFETY: a live directory descriptor and a NUL-terminated name.
    let raw = unsafe {
        libc::openat(
            up.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw < 0 {
        return Err(fail("open", &io::Error::last_os_error()));
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let f = File::from(fd);
    let m = f.metadata().map_err(|e| fail("fstat", &e))?;
    if !m.file_type().is_dir() || m.uid() != operator {
        return Ok(None);
    }
    // Whether it has one is asked first: a removal of none succeeds on
    // some filesystems (tmpfs: the kernel sets no ACL, whatever was there).
    let mut acl = false;
    for attr in [c"system.posix_acl_access", c"system.posix_acl_default"] {
        // SAFETY: a live descriptor, a NUL-terminated name, and no buffer
        // (size 0 asks only the value's size).
        if unsafe { libc::fgetxattr(f.as_raw_fd(), attr.as_ptr(), std::ptr::null_mut(), 0) } < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP)) {
                continue;
            }
            return Err(fail("read its access control list", &e));
        }
        acl = true;
        // SAFETY: a live descriptor and a NUL-terminated name.
        if unsafe { libc::fremovexattr(f.as_raw_fd(), attr.as_ptr()) } != 0 {
            let e = io::Error::last_os_error();
            if !matches!(e.raw_os_error(), Some(libc::ENODATA)) {
                return Err(fail("remove its access control list", &e));
            }
        }
    }
    let mode = m.mode() & 0o7777;
    if m.gid() == 0 && mode == 0o700 && !acl {
        return Ok(None);
    }
    std::os::unix::fs::fchown(&f, None, Some(0)).map_err(|e| fail("chown", &e))?;
    f.set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|e| fail("chmod", &e))?;
    Ok(Some(format!(
        "{} was GID {} mode {mode:04o}{}; set back to GID 0 mode 0700, as the service makes it (its operator can change them)",
        dir.display(),
        m.gid(),
        if acl {
            " with an access control list"
        } else {
            ""
        }
    )))
}

/// Makes or checks the service tree. The directories above each top
/// directory are made (root's, 0755) where missing; every one must be
/// root's and writable by no one else. Each directory of the layout is
/// made with its owner and mode, or must have exactly them already; an
/// operator's directory whose operator changed its group, mode or access
/// control list is set back first ([`repair_operator_dir`]).
fn make_tree(cfg: &Config) -> Result<(), String> {
    for top in [&cfg.state_dir, &cfg.status_dir, &cfg.runtime_dir] {
        let mut above: Vec<&Path> = top.ancestors().skip(1).collect();
        above.reverse();
        for a in above {
            root_dir(a)?;
        }
    }
    for d in cfg.layout() {
        let (uid, gid) = cfg.ids(d.owner);
        match std::fs::symlink_metadata(&d.path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => make(&d.path, uid, gid, d.mode)?,
            Err(e) => return Err(format!("{}: {e}", d.path.display())),
        }
        if let Owner::Operator(op) = d.owner
            && let Some(said) = repair_operator_dir(&d.path, op)?
        {
            sayln!("playpen observer: {said}");
        }
        let m =
            std::fs::symlink_metadata(&d.path).map_err(|e| format!("{}: {e}", d.path.display()))?;
        let mode = m.mode() & 0o7777;
        if !m.file_type().is_dir() || m.uid() != uid || m.gid() != gid || mode != d.mode {
            return Err(format!(
                "{} is {}UID {} GID {} mode {mode:04o}; it must be a directory of UID {uid} GID {gid} with mode {:04o}",
                d.path.display(),
                if m.file_type().is_dir() {
                    ""
                } else {
                    "not a directory: "
                },
                m.uid(),
                m.gid(),
                d.mode
            ));
        }
    }
    Ok(())
}

// ---- the drop ----

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

/// `struct __user_cap_data_struct`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// `_LINUX_CAPABILITY_VERSION_3`.
const CAP_VERSION_3: u32 = 0x2008_0522;

fn last_cap() -> Result<u64, String> {
    let s = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .map_err(|e| format!("/proc/sys/kernel/cap_last_cap: {e}"))?;
    s.trim()
        .parse::<u64>()
        .ok()
        .filter(|&n| n < 64)
        .ok_or_else(|| format!("/proc/sys/kernel/cap_last_cap holds {s:?}"))
}

fn prctl(what: &str, op: libc::c_int, arg: libc::c_ulong) -> Result<(), String> {
    // SAFETY: prctl with integer arguments only.
    if unsafe { libc::prctl(op, arg, 0_u64, 0_u64, 0_u64) } != 0 {
        return Err(format!("{what}: {}", io::Error::last_os_error()));
    }
    Ok(())
}

/// The process's thread count, from `/proc/self/status`.
fn threads() -> Result<u64, String> {
    let s = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("/proc/self/status: {e}"))?;
    status_field(&s, "Threads")
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| "/proc/self/status has no Threads line".to_owned())
}

/// Drops every privilege and becomes `uid`/`gid`. Capability sets and
/// `no_new_privs` are per thread, so the process must have one thread.
fn drop_to(uid: u32, gid: u32) -> Result<(), String> {
    let n = threads()?;
    if n != 1 {
        return Err(format!(
            "the process has {n} threads; the drop needs exactly one"
        ));
    }
    // The bounding set first: dropping from it needs CAP_SETPCAP, which
    // the UID change takes away.
    for cap in 0..=last_cap()? {
        prctl("PR_CAPBSET_DROP", libc::PR_CAPBSET_DROP, cap)?;
    }
    // SAFETY: prctl with integer arguments only.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL as libc::c_ulong,
            0_u64,
            0_u64,
            0_u64,
        )
    } != 0
    {
        return Err(format!(
            "PR_CAP_AMBIENT_CLEAR_ALL: {}",
            io::Error::last_os_error()
        ));
    }
    // Without KEEPCAPS, the UID change from 0 clears the permitted and
    // effective sets.
    prctl("PR_SET_KEEPCAPS", libc::PR_SET_KEEPCAPS, 0)?;
    nix::unistd::setgroups(&[]).map_err(|e| format!("setgroups: {e}"))?;
    let g = nix::unistd::Gid::from_raw(gid);
    nix::unistd::setresgid(g, g, g).map_err(|e| format!("setresgid({gid}): {e}"))?;
    let u = nix::unistd::Uid::from_raw(uid);
    nix::unistd::setresuid(u, u, u).map_err(|e| format!("setresuid({uid}): {e}"))?;
    // The inheritable set survives a UID change; clear it and the rest.
    let mut head = CapHeader {
        version: CAP_VERSION_3,
        pid: 0,
    };
    let data = [CapData::default(); 2];
    // SAFETY: capset reads a valid header and two data structs.
    if unsafe { libc::syscall(libc::SYS_capset, &raw mut head, data.as_ptr()) } != 0 {
        return Err(format!("capset: {}", io::Error::last_os_error()));
    }
    prctl("PR_SET_NO_NEW_PRIVS", libc::PR_SET_NO_NEW_PRIVS, 1)?;
    // Other processes of the service UID may not open its descriptors or
    // memory through /proc (plan 14.15, arrangement An).
    prctl("PR_SET_DUMPABLE", libc::PR_SET_DUMPABLE, 0)?;
    Ok(())
}

/// The value of `field` in a `/proc/PID/status` text.
fn status_field<'a>(status: &'a str, field: &str) -> Option<&'a str> {
    status.lines().find_map(|l| {
        l.strip_prefix(field)
            .and_then(|r| r.strip_prefix(':'))
            .map(str::trim)
    })
}

/// What in a `/proc/PID/status` text differs from a process dropped to
/// `uid`/`gid`: every capability set 0, `NoNewPrivs` 1, every UID `uid`,
/// every GID `gid`, no supplementary group. Empty when nothing does.
#[must_use]
pub fn drop_defects(status: &str, uid: u32, gid: u32) -> Vec<String> {
    let mut bad = Vec::new();
    for cap in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        match status_field(status, cap) {
            Some(v) if u64::from_str_radix(v, 16) == Ok(0) => {}
            v => bad.push(format!("{cap} is {v:?}, not 0")),
        }
    }
    if status_field(status, "NoNewPrivs") != Some("1") {
        bad.push(format!(
            "NoNewPrivs is {:?}, not 1",
            status_field(status, "NoNewPrivs")
        ));
    }
    for (field, id) in [("Uid", uid), ("Gid", gid)] {
        let want = vec![id.to_string(); 4];
        let got: Option<Vec<String>> =
            status_field(status, field).map(|v| v.split_whitespace().map(str::to_owned).collect());
        if got.as_ref() != Some(&want) {
            bad.push(format!("{field} is {got:?}, not {id} four times"));
        }
    }
    match status_field(status, "Groups") {
        Some("") => {}
        v => bad.push(format!("Groups is {v:?}, not empty")),
    }
    bad
}

// ---- the probe ----

/// A child of the service, parked until its go byte.
struct Child {
    pid: libc::pid_t,
    pidfd: OwnedFd,
    go: OwnedFd,
    /// Its exit status, once reaped. A reaped child's PID may name
    /// another process by now: nothing is sent to it then.
    reaped: Option<i32>,
}

impl Child {
    /// Reaps the child without blocking: its exit status (128 plus the
    /// signal that ended it), or `None` while it runs.
    fn try_reap(&mut self) -> io::Result<Option<i32>> {
        if let Some(st) = self.reaped {
            return Ok(Some(st));
        }
        let mut st = 0;
        #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
        // SAFETY: reaping our own, not yet reaped, child without blocking.
        let r = unsafe { libc::waitpid(self.pid, &raw mut st, libc::WNOHANG) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        if r == self.pid {
            let code = if libc::WIFEXITED(st) {
                libc::WEXITSTATUS(st)
            } else {
                128 + libc::WTERMSIG(st)
            };
            self.reaped = Some(code);
        }
        Ok(self.reaped)
    }

    /// Kills and reaps the child unless it was reaped already. The signal
    /// goes through its pidfd, which names this child and no other
    /// process, whatever became of its PID number. Whether a signal was
    /// sent.
    fn kill(&mut self) -> bool {
        if self.reaped.is_some() {
            return false;
        }
        // SAFETY: pidfd_send_signal on a pidfd this process holds, no
        // siginfo, no flags.
        let sent = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        } == 0;
        #[expect(
            clippy::disallowed_methods,
            reason = "reaps, after SIGKILL by its pidfd, playpen's own fork, which runs no program"
        )]
        // SAFETY: the child is ours and not reaped: its PID is still its
        // own (a zombie keeps it), so this reaps it and nothing else.
        unsafe {
            libc::waitpid(self.pid, std::ptr::null_mut(), 0)
        };
        self.reaped = Some(128 + libc::SIGKILL);
        sent
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        self.kill();
    }
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    if unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe2: {}", io::Error::last_os_error()));
    }
    // SAFETY: both are new descriptors this process owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) })
}

/// What the probe's workload found of the service's protected paths, one
/// slot an attempt, in memory it shares with the service: an enrolled task's
/// write to a pipe or a file would itself be the guard's to judge.
struct Outcomes {
    at: std::ptr::NonNull<std::sync::atomic::AtomicI32>,
    slots: usize,
    bytes: std::num::NonZeroUsize,
}

impl Outcomes {
    /// `slots` outcomes, none made.
    fn new(slots: usize) -> Result<Self, String> {
        use nix::sys::mman::{MapFlags, ProtFlags, mmap_anonymous};
        let bytes = std::num::NonZeroUsize::new(slots.max(1) * size_of::<i32>())
            .ok_or("no outcomes to map")?;
        // SAFETY: a new anonymous mapping, at an address the kernel picks.
        let at = unsafe {
            mmap_anonymous(
                None,
                bytes,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_SHARED,
            )
        }
        .map_err(|e| format!("map the probe's outcomes: {e}"))?;
        let o = Self {
            at: at.cast(),
            slots,
            bytes,
        };
        for s in o.all() {
            s.store(super::guard::NOT_MADE, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(o)
    }

    const fn all(&self) -> &[std::sync::atomic::AtomicI32] {
        // SAFETY: the mapping is page-aligned, at least `slots` zeroed
        // integers long, lives as long as `self`, and is only ever used
        // through atomics, by this process and its child.
        unsafe { std::slice::from_raw_parts(self.at.as_ptr(), self.slots) }
    }

    fn read(&self) -> Vec<i32> {
        self.all()
            .iter()
            .map(|s| s.load(std::sync::atomic::Ordering::Relaxed))
            .collect()
    }
}

impl Drop for Outcomes {
    fn drop(&mut self) {
        // SAFETY: the mapping made in `new`, unmapped once.
        let _ = unsafe { nix::sys::mman::munmap(self.at.cast(), self.bytes.get()) };
    }
}

/// Forks the probe's workload: it waits, without reading, until its go
/// pipe is readable, attempts each of `attempts`
/// ([`super::guard::attempt`]) and stores its outcome in `out`, makes
/// [`PROBE_WRITES`] one-byte writes to `file` and exits 0 (1 when a write
/// fails, 2 when the go pipe closed without a byte).
///
/// First of all it closes its copies of the go pipe's write end, without
/// which it would wait for ever when the service ended before the go byte,
/// and of `held`, the service's protected files (bn-axz3), which would keep
/// their filesystems busy.
fn fork_probe(
    file: &File,
    held: &[RawFd],
    attempts: &[(RawFd, super::guard::What)],
    out: &Outcomes,
) -> Result<Child, String> {
    let (go_r, go_w) = pipe()?;
    let fd = file.as_raw_fd();
    let r = go_r.as_raw_fd();
    let w = go_w.as_raw_fd();
    // SAFETY: the process has one thread (the drop checked), so the child
    // may run ordinary code; it ends with _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
        for &fd in std::iter::once(&w).chain(held) {
            // SAFETY: the child's own copies, which it uses no more; it
            // ends with _exit, so nothing closes them again.
            unsafe { libc::close(fd) };
        }
        let mut p = libc::pollfd {
            fd: r,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd.
        let n = unsafe { libc::poll(&raw mut p, 1, -1) };
        if n != 1 || p.revents & libc::POLLIN == 0 {
            // SAFETY: ends the child.
            unsafe { libc::_exit(2) };
        }
        for (&(fd, what), slot) in attempts.iter().zip(out.all()) {
            slot.store(
                super::guard::attempt(fd, what),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
        for _ in 0..PROBE_WRITES {
            // SAFETY: writing one byte from a live array.
            if unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) } != 1 {
                // SAFETY: ends the child.
                unsafe { libc::_exit(1) };
            }
        }
        // SAFETY: ends the child.
        unsafe { libc::_exit(0) };
    }
    drop(go_r);
    // SAFETY: pidfd_open on our own child.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    if r < 0 {
        let e = io::Error::last_os_error();
        // SAFETY: the child is ours and not reaped, so its PID is its own.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            #[expect(
                clippy::disallowed_methods,
                reason = "reaps, after SIGKILL, playpen's own fork, which runs no program"
            )]
            libc::waitpid(pid, std::ptr::null_mut(), 0);
        }
        return Err(format!("pidfd_open: {e}"));
    }
    let raw = i32::try_from(r).map_err(|_| "pidfd_open: a descriptor out of range".to_owned())?;
    Ok(Child {
        pid,
        // SAFETY: a new descriptor this process owns.
        pidfd: unsafe { OwnedFd::from_raw_fd(raw) },
        go: go_w,
        reaped: None,
    })
}

/// Empties the probe directory of the last start's files (the service's
/// own): every entry must be a regular file.
fn clear_probe(dir: &Path) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in entries {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let t = e
            .file_type()
            .map_err(|err| format!("{}: {err}", e.path().display()))?;
        if !t.is_file() {
            return Err(format!(
                "{} is not a regular file; the probe directory holds only the service's files",
                e.path().display()
            ));
        }
        std::fs::remove_file(e.path()).map_err(|err| format!("{}: {err}", e.path().display()))?;
    }
    Ok(())
}

/// What the probe found.
#[derive(Debug)]
pub struct Probe {
    /// The probe's writes the journal holds.
    pub writes: u64,
}

/// Releases the probe's workload `child`, waits for it to exit, and says
/// whether the guard refused it each of `checks`, whose outcomes are `out`.
///
/// The guard's count is read just before and after: admission has not
/// opened, so no other task is enrolled, and only the workload moves it.
fn release(
    c: &mut Collector,
    src: &mut Live<'_>,
    sensor: &Sensor,
    child: &mut Child,
    (checks, out): (&super::guard::Checks, &Outcomes),
) -> Result<(), String> {
    let count = || {
        super::guard::file_permission_refusals(sensor)
            .map_err(|e| format!("cannot check that the guard refuses a run the service's own files: its count: {e}. The service does not start"))
    };
    let before = if checks.len() > 0 { count()? } else { 0 };
    if nix::unistd::write(&child.go, b"g") != Ok(1) {
        return Err("cannot release the probe's workload".to_owned());
    }
    let status = wait_exit(c, src, child, Duration::from_secs(10))?;
    // Status 1, a write failed, comes after the attempts: they are judged
    // first, since an entry that is wrong can be why.
    if checks.len() > 0 && matches!(status, 0 | 1) {
        checks.verdict(&out.read(), count()?.saturating_sub(before))?;
    }
    if status != 0 {
        return Err(format!("the probe's workload exited with status {status}"));
    }
    Ok(())
}

/// Runs the probe (see the module documentation) through `origins` and
/// `src`, as the service UID: its workload holds none of `held` and is
/// refused each of `checks`.
fn probe(
    cfg: &Config,
    sensor: &Sensor,
    origins: &Origins,
    src: &mut Live<'_>,
    held: &[super::guard::Protected],
    mut checks: super::guard::Checks,
) -> Result<Probe, String> {
    let dir = cfg.probe_dir();
    clear_probe(&dir)?;
    let status_log = cfg.status_dir.join("probe.log");
    match std::fs::remove_file(&status_log) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", status_log.display())),
    }
    let journals = Journals::start(journal::Config::new(dir.clone(), status_log))
        .map_err(|e| format!("the probe's journals in {}: {e}", dir.display()))?;
    let misses = sensor.recursion_misses().map_err(|e| e.to_string())?;
    let mut c = Collector::new(
        sensor.epoch(),
        journals,
        collect::Config::default(),
        &misses,
    )
    .map_err(|e| e.to_string())?;
    let target_path = dir.join(PROBE_TARGET);
    let target = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC)
        .open(&target_path)
        .map_err(|e| format!("{}: {e}", target_path.display()))?;
    let ino = target
        .metadata()
        .map_err(|e| format!("{}: {e}", target_path.display()))?
        .ino();
    // The probe's workload writes its target through the descriptor it
    // inherits, inside the guard's protected probe directory.
    let _allowed = super::guard::allow(sensor, &target, PROBE_SLOT)
        .map_err(|e| format!("allow the probe its target: {e}"))?;
    let held: Vec<RawFd> = held.iter().map(super::guard::Protected::raw).collect();
    let out = Outcomes::new(checks.len())?;
    let mut child = fork_probe(&target, &held, &checks.raw(), &out)?;
    drop(target);
    checks.close();
    let enrolled = origins
        .enroll(PROBE_SLOT, child.pidfd.as_fd())
        .map_err(|e| format!("enroll the probe: {e}"))?;
    c.register(
        PROBE_SLOT,
        PROBE_RUN,
        Role::Run,
        enrolled.origin().pidfs,
        enrolled.counters(),
        src,
        Instant::now(),
    )
    .map_err(|e| format!("register the probe: {e}"))?;
    release(&mut c, src, sensor, &mut child, (&checks, &out))?;
    drop(child);
    c.end(PROBE_SLOT)
        .map_err(|e| format!("end the probe: {e}"))?;
    let end = Instant::now() + Duration::from_secs(20);
    let closure = loop {
        match c.close(PROBE_SLOT, src, Instant::now()) {
            Ok(closure) => break closure,
            Err(CollectError::Live { .. }) if Instant::now() < end => {
                c.poll(src, Instant::now());
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => return Err(format!("close the probe: {e}")),
        }
    };
    origins
        .release(enrolled)
        .map_err(|e| format!("release the probe's slot: {e}"))?;
    let path = c.journals().path(PROBE_RUN);
    c.finish()
        .map_err(|f| format!("the probe's journals failed: {f:?}"))?;
    if !closure.complete {
        return Err(format!(
            "the probe run closed incomplete; see {}",
            path.display()
        ));
    }
    let scan =
        journal::read_journal(&path, PROBE_RUN).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Some(d) = scan.defect {
        return Err(format!("{}: {d:?}", path.display()));
    }
    let writes = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret == 1)
        .count() as u64;
    if writes != PROBE_WRITES {
        return Err(format!(
            "the probe's journal {} holds {writes} of its {PROBE_WRITES} writes",
            path.display()
        ));
    }
    Ok(Probe { writes })
}

/// Registers the service's own paths with the guard
/// ([`super::guard::protect_service`]) and says which of them are on a
/// filesystem whose inode numbers repeat under one superblock: the guard
/// then also refuses runs what has the same number there (fail closed,
/// but said; bn-1q17, review th-fhwzk1 of cr-3okm7o; bn-3ckf). The caller
/// keeps what it returns until the service exits: the guard protects each
/// path only while it is held ([`super::guard::Protected`]; bn-axz3). The
/// probe's child closes its copies ([`fork_probe`]).
fn protect(
    sensor: &mut Sensor,
    cfg: &Config,
    config: &Path,
) -> Result<Vec<super::guard::Protected>, super::guard::GuardError> {
    let protected = super::guard::protect_service(sensor, cfg, config)?;
    for p in protected.iter().filter(|p| p.repeats) {
        sayln!(
            "playpen observer: NOTE: {} is on a filesystem whose inode numbers repeat under one superblock ({}); the guard also refuses runs every file or directory numbered {} there, and what is below such a directory",
            p.path.display(),
            p.why_repeats,
            p.ino
        );
    }
    Ok(protected)
}

/// The loaded sensor, the protected files the service holds, and what the
/// probe checks of them.
type Guarded = (Sensor, Vec<super::guard::Protected>, super::guard::Checks);

/// Loads the sensor `object`, registers the service's paths with its guard
/// ([`protect`]) and opens each for the probe's `check`, while root can; the
/// pins are removed again when that fails.
fn load_guarded(
    object: &[u8],
    cfg: &Config,
    config: &Path,
    check: RefusalCheck,
) -> Result<Guarded, ServeError> {
    use super::guard::Checks;
    let mut sensor =
        Sensor::load_object(object, Path::new(PIN_DIR)).map_err(|e| failed(e.to_string()))?;
    let guarded = protect(&mut sensor, cfg, config).and_then(|held| {
        let checks = match check {
            RefusalCheck::Made => Checks::open(&held)?,
            RefusalCheck::Skipped => Checks::none(),
        };
        Ok((held, checks))
    });
    match guarded {
        Ok((held, checks)) => Ok((sensor, held, checks)),
        Err(e) => {
            drop(sensor);
            super::load::remove_pins(Path::new(PIN_DIR));
            Err(failed(format!("the guard's protected inodes: {e}")))
        }
    }
}

/// Polls the collector until `child` exits, within `limit`; its exit
/// status, or 128 plus the signal that ended it.
fn wait_exit(
    c: &mut Collector,
    src: &mut Live<'_>,
    child: &mut Child,
    limit: Duration,
) -> Result<i32, String> {
    let end = Instant::now() + limit;
    loop {
        c.poll(src, Instant::now());
        if let Some(st) = child.try_reap().map_err(|e| format!("waitpid: {e}"))? {
            return Ok(st);
        }
        if Instant::now() >= end {
            return Err(format!(
                "the probe's workload did not exit within {limit:?}"
            ));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

// ---- readiness ----

/// The service manager's notification socket (`sd_notify`), connected
/// while the service is root: a connected datagram socket keeps working
/// after the drop, whatever the socket file's permissions.
#[derive(Debug)]
pub struct Notify(std::os::unix::net::UnixDatagram);

impl Notify {
    /// Connects to `addr`, `$NOTIFY_SOCKET`: an absolute path, or `@` and
    /// an abstract name.
    ///
    /// # Errors
    ///
    /// When `addr` is neither, or the socket cannot be connected.
    pub fn connect(addr: &std::ffi::OsStr) -> io::Result<Self> {
        use std::os::linux::net::SocketAddrExt as _;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        let b = addr.as_bytes();
        let sock = UnixDatagram::unbound()?;
        match b.first() {
            Some(b'@') => sock.connect_addr(&SocketAddr::from_abstract_name(&b[1..])?)?,
            Some(b'/') => sock.connect(Path::new(addr))?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NOTIFY_SOCKET is neither an absolute path nor @ and an abstract name",
                ));
            }
        }
        Ok(Self(sock))
    }

    /// Sends one notification, `READY=1`, waiting for room in the socket.
    ///
    /// # Errors
    ///
    /// When it cannot be sent whole.
    pub fn send(&self, state: &str) -> io::Result<()> {
        let n = self.0.send(state.as_bytes())?;
        if n == state.len() {
            Ok(())
        } else {
            Err(io::Error::other("a short notification"))
        }
    }

    /// Sends one notification without waiting (`MSG_DONTWAIT`): the stop's,
    /// `STOPPING=1` and `STATUS=`, which must not hold up the kills when
    /// the service manager is not reading its socket (review N3 of
    /// bn-3aka). A full socket drops it (`WouldBlock`).
    ///
    /// # Errors
    ///
    /// When it cannot be sent whole at once.
    pub fn send_now(&self, state: &str) -> io::Result<()> {
        // SAFETY: a connected socket and a valid buffer of that length.
        let n = unsafe {
            libc::send(
                self.0.as_raw_fd(),
                state.as_ptr().cast(),
                state.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        if usize::try_from(n).ok() == Some(state.len()) {
            Ok(())
        } else {
            Err(io::Error::other("a short notification"))
        }
    }
}

/// The `STATUS=` text of a step of the stop, `text`, after a journal
/// failure with `errno`, if there was one.
///
/// The failure, while serving or during the stop, stays in front, so the
/// stop's texts do not hide it (review N6 of bn-3aka).
#[must_use]
pub fn stop_status(errno: Option<i32>, text: &str) -> String {
    errno.map_or_else(
        || format!("STATUS={text}"),
        |e| format!("STATUS=journal failure errno {e}; {text}"),
    )
}

/// The notification socket `$NOTIFY_SOCKET` names, connected; `None`
/// when it is not set.
fn notify_from_env() -> Result<Option<Notify>, ServeError> {
    std::env::var_os("NOTIFY_SOCKET")
        .map(|addr| {
            Notify::connect(&addr)
                .map_err(|e| refused(format!("NOTIFY_SOCKET {}: {e}", Path::new(&addr).display())))
        })
        .transpose()
}

// ---- the service ----

/// The signals the service takes as a stop request, as the kernel's
/// signal mask: bit `sig - 1` for each of signals 1 to 64.
///
/// Every signal whose default action ends the process (signal(7): `Term`
/// or `Core`), so that nothing short of `SIGKILL` ends the service before
/// it has ended its runs (review S7 of bn-3aka: `SIGHUP` once did). That
/// includes the faults (`SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`,
/// `SIGTRAP`, `SIGSYS`: review th-248383): sent by `kill(2)` they are as
/// asynchronous as any other, and one the process itself causes the kernel
/// delivers whatever the mask (it unblocks the signal and resets it to its
/// default), so a real fault still ends the service, without Rust's
/// stack-overflow report. `SIGABRT` is in: `abort(3)` unblocks it before
/// it raises it. So are all the kernel's real-time signals, 32 to 64, the
/// C library's own too (glibc keeps 32 and 33, musl 32 to 34, and their
/// default ends the process: review R1 of the recheck of bn-3aka), which
/// is why the mask is the kernel's, built by hand: the C libraries'
/// `sigaddset` refuses their own signals. Left out ([`NOT_STOPS`]):
/// `SIGKILL` and `SIGSTOP`, which cannot be blocked; the signals whose
/// default does not end the process; and `SIGPIPE`, which
/// [`block_stop_signals`] ignores instead: a blocked `SIGPIPE` would stay
/// pending, so a write to a closed pipe would read as a stop, where an
/// ignored one is discarded, also when another process sends it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopMask(pub u64);

/// The signals that are not stops ([`StopMask`]): those that cannot be
/// blocked, `SIGPIPE`, and those whose default action is to do nothing,
/// continue or stop the process.
pub const NOT_STOPS: [libc::c_int; 10] = [
    libc::SIGKILL,
    libc::SIGSTOP,
    libc::SIGPIPE,
    libc::SIGCHLD,
    libc::SIGCONT,
    libc::SIGTSTP,
    libc::SIGTTIN,
    libc::SIGTTOU,
    libc::SIGURG,
    libc::SIGWINCH,
];

/// The service's stop signals ([`StopMask`]): signals 1 to 64 but the
/// [`NOT_STOPS`].
pub const STOP_MASK: StopMask = {
    let mut m = u64::MAX;
    let mut i = 0;
    while i < NOT_STOPS.len() {
        m &= !(1_u64 << (NOT_STOPS[i] - 1));
        i += 1;
    }
    StopMask(m)
};

impl StopMask {
    /// Whether `sig` is in the mask.
    #[must_use]
    pub const fn has(self, sig: libc::c_int) -> bool {
        sig >= 1 && sig <= 64 && self.0 & (1_u64 << (sig - 1)) != 0
    }
}

/// The [`STOP_MASK`]'s signals, in order.
pub fn stop_signals() -> impl Iterator<Item = libc::c_int> {
    (1..=64).filter(|&sig| STOP_MASK.has(sig))
}

/// The kernel's size of a signal set, for the `rt_sig*` system calls.
const KERNEL_SIGSET: usize = 8;

/// Blocks `mask` for the calling thread by the raw `rt_sigprocmask`
/// system call, which, unlike the C libraries' `sigprocmask`, does not
/// leave out their own real-time signals.
fn block_calling_thread(mask: StopMask) -> io::Result<()> {
    // SAFETY: rt_sigprocmask reads 8 bytes of the mask; no old set asked.
    let r = unsafe {
        libc::syscall(
            libc::SYS_rt_sigprocmask,
            libc::SIG_BLOCK,
            &raw const mask.0,
            std::ptr::null_mut::<u64>(),
            KERNEL_SIGSET,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// How many threads `/proc/self/status` says the process has; `None` when
/// it cannot be read. Allocates nothing, so a test may call it after a
/// fork.
fn thread_count() -> Option<u64> {
    let mut buf = [0_u8; 4096];
    // SAFETY: open with a NUL-terminated path; the descriptor is closed below.
    let fd = unsafe {
        libc::open(
            c"/proc/self/status".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut len = 0;
    while len < buf.len() {
        // SAFETY: reads into the rest of a live buffer.
        let n = unsafe { libc::read(fd, buf[len..].as_mut_ptr().cast(), buf.len() - len) };
        match usize::try_from(n) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(_) if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    // SAFETY: our own descriptor, closed once.
    unsafe { libc::close(fd) };
    let text = &buf[..len];
    let key = b"\nThreads:";
    let at = text.windows(key.len()).position(|w| w == key)? + key.len();
    let mut n: Option<u64> = None;
    for &b in &text[at..] {
        match b {
            b' ' | b'\t' if n.is_none() => {}
            b'0'..=b'9' => n = Some(n.unwrap_or(0) * 10 + u64::from(b - b'0')),
            _ => break,
        }
    }
    n
}

/// Blocks the [`stop_signals`], so they wait for [`stop_requested`], and
/// ignores `SIGPIPE`, so it ends nothing.
///
/// The mask is built and set by hand ([`StopMask`]), the C library's own
/// real-time signals in it. That is safe only while the service has one
/// thread and uses no POSIX timers and no thread cancellation, which those
/// signals serve, as it does: so it refuses unless `/proc/self/status`
/// says `Threads: 1` (the mask is the calling thread's, and a second
/// thread would also take a process-directed stop signal unblocked). The
/// Rust runtime ignores `SIGPIPE` too, but the service does not rely on
/// that. Allocates nothing unless it fails.
///
/// # Errors
///
/// When the process has more than one thread (or the count cannot be
/// read), the mask cannot be set, or `SIGPIPE` cannot be ignored.
pub fn block_stop_signals() -> Result<StopMask, String> {
    match thread_count() {
        Some(1) => {}
        Some(n) => {
            return Err(format!(
                "the service blocks its stop signals, the C library's own real-time signals among them, only with one thread, and it has {n}"
            ));
        }
        None => return Err("the service cannot read its thread count in /proc/self/status".into()),
    }
    block_calling_thread(STOP_MASK).map_err(|e| format!("rt_sigprocmask: {e}"))?;
    // SAFETY: ignoring SIGPIPE, process-wide.
    if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
        return Err(format!("ignore SIGPIPE: {}", io::Error::last_os_error()));
    }
    Ok(STOP_MASK)
}

/// Whether a stop signal of `mask` is pending, without taking it (the raw
/// `rt_sigpending`).
#[must_use]
pub fn stop_pending(mask: StopMask) -> bool {
    let mut pending: u64 = 0;
    // SAFETY: rt_sigpending writes 8 bytes to a live u64.
    let r = unsafe { libc::syscall(libc::SYS_rt_sigpending, &raw mut pending, KERNEL_SIGSET) };
    // Unknown: count it as a stop, so nothing is admitted.
    r != 0 || pending & mask.0 != 0
}

/// The blocked stop signal of `mask` that is pending, taken, without
/// waiting (the raw `rt_sigtimedwait`); `None` when there is none.
#[must_use]
pub fn stop_requested(mask: StopMask) -> Option<libc::c_int> {
    let t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a live 8-byte set and timeout; no siginfo is asked for.
    let r = unsafe {
        libc::syscall(
            libc::SYS_rt_sigtimedwait,
            &raw const mask.0,
            std::ptr::null_mut::<libc::siginfo_t>(),
            &raw const t,
            KERNEL_SIGSET,
        )
    };
    libc::c_int::try_from(r).ok().filter(|&sig| sig > 0)
}

/// `playpen observer serve`: see the module documentation. Returns the
/// process's exit status.
#[must_use]
pub fn serve(config: &Path) -> i32 {
    serve_with(config, &Rules::SERVICE)
}

/// The service with admission rules `rules`. The service itself uses
/// [`Rules::SERVICE`] only ([`serve`]); other rules are for tests that
/// build S09's planted services.
#[must_use]
pub fn serve_with(config: &Path, rules: &Rules) -> i32 {
    serve_planted(config, rules, Procedure::SERVICE)
}

/// The service with admission rules `rules` and response `procedure`.
///
/// The service itself uses [`Rules::SERVICE`] and [`Procedure::SERVICE`]
/// only ([`serve`]); other values are for tests that build planted
/// services (S09's, and bn-3aka's stop that does not respond).
#[must_use]
pub fn serve_planted(config: &Path, rules: &Rules, procedure: Procedure) -> i32 {
    serve_planted_sensor(
        config,
        rules,
        procedure,
        super::load::SENSOR_OBJECT,
        RefusalCheck::Made,
    )
}

/// [`serve_planted`] with the sensor object `object`.
///
/// It loads `object` in place of [`super::load::SENSOR_OBJECT`], for tests
/// whose planted service runs a test build of the sensor (bn-1wy5's, which
/// writes no socket release). The service itself loads the released object
/// only ([`serve`]). `check` is [`RefusalCheck::Skipped`] only for an
/// `object` whose guard refuses nothing (bn-110p).
#[doc(hidden)]
#[must_use]
pub fn serve_planted_sensor(
    config: &Path,
    rules: &Rules,
    procedure: Procedure,
    object: &[u8],
    check: RefusalCheck,
) -> i32 {
    match run(config, rules, procedure, (object, check), None) {
        Ok(status) => status,
        Err(e) => {
            sayln!("playpen observer: {}", e.message);
            e.status
        }
    }
}

/// A planted service's hook on its handles (`#[doc(hidden)]`): run once,
/// with the sensor loaded and the enrollment handle made, before the drop.
#[doc(hidden)]
pub type HandleHook<'a> = &'a dyn Fn(&Sensor, &Origins);

/// [`serve_planted_sensor`], running `hook` on the sensor and the
/// enrollment handle before the drop: for a test whose planted service
/// installs one of [`Origins`]' test hooks (bn-36lh). The service itself
/// runs no hook ([`serve`]).
#[doc(hidden)]
#[must_use]
pub fn serve_planted_hooked(
    config: &Path,
    rules: &Rules,
    procedure: Procedure,
    object: &[u8],
    check: RefusalCheck,
    hook: HandleHook<'_>,
) -> i32 {
    match run(config, rules, procedure, (object, check), Some(hook)) {
        Ok(status) => status,
        Err(e) => {
            sayln!("playpen observer: {}", e.message);
            e.status
        }
    }
}

/// The handles kept for after the drop: the guard's registry, through
/// which each enrolled run's cgroup is registered (bn-1szh), the mapping
/// policy maps (bn-314v), the enrollment handle, and the response's task
/// walk (bn-1yt3), whose link only root can open from its pin.
type Handles = (
    (super::guard::Registry, super::mappings::Mappings),
    Origins,
    Walker,
);

/// A planted service's `hook` runs once they are made.
fn handles(sensor: &mut Sensor, hook: Option<HandleHook<'_>>) -> Result<Handles, String> {
    let registry =
        super::guard::Registry::take(sensor).map_err(|e| format!("the guard's registry: {e}"))?;
    let mappings = super::mappings::Mappings::take(sensor)
        .map_err(|e| format!("the mapping policy maps: {e}"))?;
    let origins = Origins::of(sensor).map_err(|e| format!("the enrollment handle: {e}"))?;
    let walker = Walker::take(sensor).map_err(|e| format!("the response's walk: {e}"))?;
    if let Some(hook) = hook {
        hook(sensor, &origins);
    }
    Ok(((registry, mappings), origins, walker))
}

/// What admission needs to enroll runs (bn-1szh): the guard's registry,
/// the epoch, and how many LSM programs this sensor has attached.
fn observing(
    cfg: &Config,
    sensor: &Sensor,
    (guard, mappings): (super::guard::Registry, super::mappings::Mappings),
    walker: Walker,
    boot: Option<respond::BootId>,
    procedure: Procedure,
) -> Observing {
    Observing {
        guard,
        mappings,
        walker,
        boot,
        procedure,
        epoch: sensor.epoch(),
        lsm: sensor
            .programs()
            .iter()
            .filter(|p| p.kind == super::load::Kind::Lsm)
            .count(),
        journal_dir: cfg.journal_dir(),
        status_log: cfg.status_dir.join("status.log"),
        reports_dir: cfg.reports_dir(),
    }
}

/// This boot's ID, which a recorded boundary must be of to be acted on;
/// `None` when it is not known, and then no boundary is acted on and every
/// `ENROLL` is refused ([`super::admission::run_boundary`], review
/// th-q0gtf2).
fn boot_id() -> Option<respond::BootId> {
    match respond::BootId::current() {
        Ok(b) => Some(b),
        Err(e) => {
            sayln!(
                "playpen observer: no boot ID ({e}): no run is enrolled and no run's PID namespace is emptied"
            );
            None
        }
    }
}

/// The configuration at `config`, refused when it is the installed one
/// and its evidence roots are not the ones install made
/// ([`super::install::evidence_at_start`], review cr-1xkapb): checked
/// before the tree is made, the sensor loaded or anything recovered.
fn config_to_start(config: &Path) -> Result<Config, ServeError> {
    let cfg = read_config(config)?;
    super::install::evidence_at_start(config, &cfg).map_err(refused)?;
    Ok(cfg)
}

/// How long recovery responds to lost runs at a start.
///
/// It runs before `READY=1`, under the unit's start timeout
/// ([`START_TIMEOUT`]), which also covers the sensor's load and the probe
/// run; a run reached after this is responded to at the next start (review
/// FN7 of bn-1yt3). Recovery reads closed journals with no closed mark
/// whole within this time, but marks none: the service marks them after
/// `READY=1` ([`backfill_turn`]; review F1 of bn-2wci's Mythos review).
pub const RECOVERY_RESPONSES: Duration = Duration::from_secs(45);

/// The packaged unit's `TimeoutStartSec`.
///
/// It is recovery's time for responses ([`RECOVERY_RESPONSES`]) and a
/// minute and more for the rest of the start. Set in the unit, so a host whose default start timeout is lower
/// cannot cut recovery short (review R9 of bn-9e1y).
pub const START_TIMEOUT: Duration = Duration::from_secs(120);

/// Recovery ([`Collector::recover_bounded`]): a run whose lineage is lost
/// (its sensor load is gone) is responded to by its enclosing boundary,
/// its PID namespace emptied, when that was recorded in this boot, `boot`
/// (bn-1yt3; docs/sandbox-plan.md 9.6). It responds for `time`
/// ([`RECOVERY_RESPONSES`] at a start), and a run that would be acted on
/// after that is deferred: the deferral and the response go by the same
/// `boot` (review F2 of bn-1rap's Mythos review; a unit test drives this
/// call with a scripted walk).
pub(crate) fn recover(
    c: &mut Collector,
    src: &dyn collect::Source,
    walker: &mut dyn respond::Walk,
    boot: Option<respond::BootId>,
    time: Duration,
) -> Result<collect::Recovery, ServeError> {
    let now = Instant::now();
    let deadline = now + time;
    c.recover_bounded(
        src,
        now,
        boot,
        &|| Instant::now() >= deadline,
        &mut |_, recorded| {
            let mut lines = Vec::new();
            respond::boundary(&Procedure::SERVICE, walker, recorded, boot, &mut |l| {
                lines.push(l.to_owned());
            });
            lines
        },
    )
    .map_err(|e| failed(format!("recovery: {e}")))
}

fn run(
    config: &Path,
    rules: &Rules,
    procedure: Procedure,
    (object, check): (&[u8], RefusalCheck),
    hook: Option<HandleHook<'_>>,
) -> Result<i32, ServeError> {
    if !nix::unistd::getuid().is_root() || !nix::unistd::geteuid().is_root() {
        return Err(refused(
            "the observer service starts as root: it loads the sensor, then drops to its own UID",
        ));
    }
    let cfg = config_to_start(config)?;
    // Room for the runs its slots allow, where the hard limit permits;
    // admission refuses a run it has no descriptors for either way
    // (bn-389u).
    if let Err(e) = super::admission::raise_nofile() {
        sayln!(
            "playpen observer: cannot raise RLIMIT_NOFILE to its hard limit ({e}); runs past the soft limit {} will be refused",
            super::admission::nofile_limit()
        );
    }
    // Under systemd (Type=notify), readiness is told only once the probe
    // passed and recovery ran; a start that fails before then exits
    // non-zero having told nothing.
    let notify = notify_from_env()?;
    let _lock = lock_and_unpin()?;
    let stop = block_stop_signals().map_err(failed)?;
    make_tree(&cfg).map_err(|e| failed(format!("the service tree: {e}")))?;
    // Bound now: an operator's directory is out of reach after the drop.
    // Nothing is accepted before READY=1 (review cr-3qyvmx, th-38nm3d).
    let listeners =
        Listeners::bind(&cfg, rules).map_err(|e| failed(format!("the admission sockets: {e}")))?;
    // `held`: the protected files, open until the service exits (bn-axz3).
    let (mut sensor, held, checks) = load_guarded(object, &cfg, config, check)?;
    let (guard, origins, mut walker) = match handles(&mut sensor, hook) {
        Ok(t) => t,
        Err(e) => {
            drop(sensor);
            super::load::remove_pins(Path::new(PIN_DIR));
            return Err(failed(e));
        }
    };
    let mut src = match Live::open(&sensor, &origins) {
        Ok(s) => s,
        Err(e) => {
            drop(origins);
            drop(sensor);
            super::load::remove_pins(Path::new(PIN_DIR));
            return Err(failed(format!("the sensor's ring: {e}")));
        }
    };
    if let Err(e) = drop_to(cfg.service_uid, cfg.service_gid) {
        if nix::unistd::geteuid().is_root() {
            drop(src);
            drop(origins);
            drop(sensor);
            super::load::remove_pins(Path::new(PIN_DIR));
        }
        return Err(failed(format!("the drop to the service UID: {e}")));
    }
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| failed(format!("/proc/self/status: {e}")))?;
    let defects = drop_defects(&status, cfg.service_uid, cfg.service_gid);
    if !defects.is_empty() {
        return Err(failed(format!("after the drop: {}", defects.join("; "))));
    }
    let probe = probe(&cfg, &sensor, &origins, &mut src, &held, checks)
        .map_err(|e| failed(format!("the probe run after the drop: {e}")))?;
    let journals = Journals::start(journal::Config::new(
        cfg.journal_dir(),
        cfg.status_dir.join("status.log"),
    ))
    .map_err(|e| {
        failed(format!(
            "the journals in {}: {e}",
            cfg.journal_dir().display()
        ))
    })?;
    let misses = sensor
        .recursion_misses()
        .map_err(|e| failed(e.to_string()))?;
    let mut c = Collector::new(
        sensor.epoch(),
        journals,
        collect::Config::default(),
        &misses,
    )
    .map_err(|e| failed(e.to_string()))?;
    let boot = boot_id();
    let recovery = recover(&mut c, &src, &mut walker, boot, RECOVERY_RESPONSES)?;
    let adm = Admission::new(listeners, *rules, cfg.operators.clone())
        .observing(observing(&cfg, &sensor, guard, walker, boot, procedure));
    let cap = announce_ready(&mut c, notify.as_ref(), &adm)?;
    outln!(
        "{}",
        ready_line(&cfg, sensor.epoch(), &probe, &recovery, &cap)
    );
    let backfill = journal::Backfill::new(recovery.to_mark);
    Ok(serve_ready(
        c,
        &mut src,
        &origins,
        stop,
        notify.as_ref(),
        adm,
        backfill,
    ))
}

/// Tells the service manager `READY=1`, with `STATUS=` when the
/// descriptor limit leaves room for no run (review F4 of bn-389u): every
/// run would then be refused, so the service says so at start, on stderr
/// and in an `ADMIT-NOFILE` status-log line too, not only in each
/// refusal. The limit and the runs that fit, for the ready line.
fn announce_ready(
    c: &mut Collector,
    notify: Option<&Notify>,
    adm: &Admission,
) -> Result<super::admission::Capacity, ServeError> {
    let cap = adm.capacity();
    let mut ready = "READY=1".to_owned();
    if cap.fit == 0 {
        let why = cap.none_fit_line();
        sayln!("playpen observer: {why}");
        c.status_line(&format!("ADMIT-NOFILE {}", cap.words()));
        ready = format!("{ready}\nSTATUS={why}");
    }
    if let Some(n) = notify {
        n.send(&ready)
            .map_err(|e| failed(format!("cannot tell the service manager it is ready: {e}")))?;
    }
    Ok(cap)
}

/// The line the service says on stdout once it is ready: its identity,
/// the epoch `epoch`, the probe's writes and what `recovery` found, its
/// descriptor limit and the runs that fit under it (`cap`, review F4 of
/// bn-389u), the descriptors it held when it counted them and what the
/// first run needs free (`nofile-open`, `nofile-need`; bn-3c03), with the
/// closed journals it is to mark after `READY=1` (bn-2wci), last.
fn ready_line(
    cfg: &Config,
    epoch: u64,
    probe: &Probe,
    recovery: &collect::Recovery,
    cap: &super::admission::Capacity,
) -> String {
    format!(
        "playpen observer: ready pid={} uid={} gid={} epoch={epoch:016x} probe-writes={} resumed={} epoch-lost={} unjournaled={} nofile={}/{} runs-fit={} nofile-open={} nofile-need={} to-mark={}",
        std::process::id(),
        cfg.service_uid,
        cfg.service_gid,
        probe.writes,
        recovery.resumed.len(),
        recovery.epoch_lost.len(),
        recovery.unjournaled.len(),
        cap.soft,
        cap.hard,
        cap.fit,
        cap.open
            .map_or_else(|| "unknown".to_owned(), |n| n.to_string()),
        cap.need,
        recovery.to_mark.len()
    )
}

/// A turn of the marking of the closed journals recovery found with no
/// mark ([`journal::Backfill`]; bn-2wci): one journal, and only while no
/// run is open and the ring is not behind, so its `fsync`s hold up no
/// run's records, at most one admission by one journal's marking, and
/// nothing before `READY=1` (review F1 of bn-2wci's Mythos review). The
/// lines to say on stderr (review F8): when the last journal is done,
/// what was marked and what could not be; and when [`Journals::close`]
/// could not write a run's mark since the last turn, `said` the count
/// said so far. A stop leaves the rest to the next start, which reads
/// them whole again.
pub(crate) fn backfill_turn(
    c: &Collector,
    b: &mut journal::Backfill,
    said: &mut u64,
) -> Vec<String> {
    use std::fmt::Write as _;
    let mut lines = Vec::new();
    if b.left() > 0 && !c.behind() && !c.has_open_runs() && b.step(c.journals()) && b.left() == 0 {
        let mut line = format!(
            "playpen observer: marked {} closed journal(s); {} no longer matched their read; {} could not be marked",
            b.marked, b.skipped, b.failed
        );
        if let Some((run, op, errno)) = b.last_failure {
            let _ = write!(
                line,
                " (the last: run={run} {op:?} errno {errno}); those are read whole until a start marks them"
            );
        }
        lines.push(line);
    }
    lines.extend(unwritten_marks_line(c.journals(), said));
    lines
}

/// The line to say on stderr when [`Journals::close`] could not write
/// closed marks since the count `said` was last said, and the count then
/// said (review F8 of bn-2wci's Mythos review). Said at each serving turn
/// ([`backfill_turn`]) and once more after the stop's closes, before the
/// service exits (review R5 of its second Mythos review).
pub(crate) fn unwritten_marks_line(journals: &Journals, said: &mut u64) -> Option<String> {
    let (n, last) = journals.unwritten_marks();
    if n <= *said {
        return None;
    }
    *said = n;
    let last = last.map_or_else(String::new, |(run, op, errno)| {
        format!(" (the last: run={run} {op:?} errno {errno})")
    });
    Some(format!(
        "playpen observer: {n} closed mark(s) could not be written since the start{last}; those journals are read whole until a start marks them"
    ))
}

/// Takes the single-instance lock, then removes the pins an earlier start
/// left.
///
/// Every start loads a sensor of its own, with a new epoch (bn-24co): the
/// pins an earlier start left, when its stop did not remove them (the
/// unit's `ExecStopPost` does), are removed first, so the runs that start
/// left open become `EPOCHLOST` at recovery.
fn lock_and_unpin() -> Result<InstanceLock, ServeError> {
    let lock = take_lock()?;
    match super::install::remove_stale_pins(&lock, Path::new(PIN_DIR)) {
        Ok(true) => {
            outln!(
                "playpen observer: removed the sensor an earlier start left pinned in {PIN_DIR}"
            );
        }
        Ok(false) => {}
        Err(e) => return Err(refused(format!("the sensor's pins: {e}"))),
    }
    Ok(lock)
}

/// The exit status of a stop that left a run open: it was not seen to
/// end, so the service cannot say it observed all of it.
///
/// A run is open then when the service resumed it from an earlier start
/// ([`Collector::recover`]) and did not admit it, or when a run it
/// admitted did not close within [`STOP_SETTLE`] of the stop and
/// [`STOP_CLOSE_GRACE`] of the last live task of the origins, although its
/// origin was seen empty: its root was not reaped, or its close could not
/// read the ring. The service does not exit while an origin has a live
/// task (`wind_down`). Its journal has the stop's record and a `STOP`, no
/// `CLOSE`, and a next start's recovery responds to it by its boundary.
pub const OPEN_RUNS_EXIT_CODE: u8 = 4;

/// How long after a stop the service's responses to the runs it admitted
/// take, all together ([`Admission::end_runs`]): the service's procedure's
/// stop budget.
///
/// No run is skipped: each response's waits for confirmation are cut to
/// its share of what is left ([`Procedure::within`]), and its actions are
/// not. One response alone takes at most [`Procedure::longest`] (5.25 s
/// with [`Procedure::SERVICE`] and the launcher's 500 ms answers), and
/// almost always a few milliseconds: each step ends once confirmed, so the
/// runs reached later get the time the earlier ones did not use.
pub const STOP_RESPONSES: Duration = Procedure::SERVICE.stop_budget;

/// How often, while the stop waits for the runs it ended to close, it kills
/// by origin again any of them whose origin has a live task
/// ([`Admission::kill_again`]).
pub const KILL_AGAIN_EVERY: Duration = Duration::from_secs(1);

/// How long after a stop the service goes on collecting for the runs it
/// ended to close, when every origin is empty.
///
/// Past it, and
/// [`STOP_CLOSE_GRACE`] after the last live task, a run still open is
/// left open ([`OPEN_RUNS_EXIT_CODE`]). While an origin has a live task,
/// or cannot be walked, the service does not exit at all.
///
/// It is the service's procedure's: [`STOP_RESPONSES`], a margin as long
/// as one whole response ([`Procedure::longest`]) for the walks and syncs
/// outside the waits, and ten seconds for the closes: each drains the ring
/// for at most the collector's close drain (2 s).
pub const STOP_SETTLE: Duration = Procedure::SERVICE.stop_settle;

pub use super::respond::STOP_CLOSE_GRACE;

/// Admits and collects until a stop signal or a journal failure, then
/// finishes the journals; the exit status.
///
/// The stop is taken before each admission turn, and a turn asks again
/// before each decision and each `OK`, so no run is admitted once a stop
/// is pending (review th-zbpdd7). On a stop the listeners close, and the
/// service ends every run it admitted by the response, then collects
/// until each has closed (`wind_down`): the user's stop policy of
/// 2026-12-14 (bn-3aka), which replaced waiting for the runs (bn-j1by,
/// 2026-12-08). Each such run reads incomplete, its reason the stop
/// (`stopped`), never clean; one with findings and no other reason reads
/// violated. A journal failure while serving ends the serving the same
/// way. The service never exits while an admitted run's origin has a live
/// task (the lead's decision of 2026-12-15), so the packaged unit's
/// `TimeoutStopSec` is `infinity`; an operator's `SIGKILL` leaves the open
/// runs' journals with no `CLOSE`, so they read incomplete, and the next
/// start's recovery responds to them by their boundary. It exits 0 with
/// `EXIT ok` when no run is open then; a run left open gets a `STOP`
/// record, the status log ends `EXIT open runs=N`, and it exits
/// [`OPEN_RUNS_EXIT_CODE`]; after a journal failure it exits 3.
fn serve_ready(
    mut c: Collector,
    src: &mut Live<'_>,
    origins: &Origins,
    stop: StopMask,
    notify: Option<&Notify>,
    mut adm: Admission,
    mut backfill: journal::Backfill,
) -> i32 {
    let pending = || stop_pending(stop);
    let mut unwritten_said = 0;
    let mut lag = LagReport::default();
    let serving = collect_until(&mut c, src, |c, src| {
        if let Some(sig) = stop_requested(stop) {
            sayln!("playpen observer: signal {sig}: stopping");
            return true;
        }
        for line in backfill_turn(c, &mut backfill, &mut unwritten_said) {
            sayln!("{line}");
        }
        if let Some(line) = lag_turn(c, &*src, Instant::now(), &mut lag) {
            if let Some(n) = notify {
                let _ = n.send_now(&line.status);
            }
            if let Some(log) = &line.log {
                c.status_line(log);
            }
        }
        let wait = serving_wait(c);
        adm.turn(
            &mut Turn {
                c,
                src,
                origins,
                stopping: &pending,
            },
            wait,
        );
        false
    });
    if let Some(f) = serving {
        // Fail closed (review cr-3qyvmx, th-y6cnbx): a journal that cannot
        // be written makes every open run incomplete, and no new run may
        // start; the unit is marked failed. The runs admitted are ended as
        // at a stop first: none is left running unobserved (bn-3aka).
        sayln!(
            "playpen observer: the journals failed while serving: {f:?}; stopping, after the admitted runs are ended by origin"
        );
        if let Some(n) = notify {
            let _ = n.send_now(&format!(
                "STATUS=journal failure: {:?} errno {}\nERRNO={}",
                f.op, f.errno, f.errno
            ));
        }
    }
    let failed = wind_down(
        &mut c,
        src,
        origins,
        notify,
        &mut adm,
        Instant::now(),
        serving,
    );
    // The marks the stop's closes could not write (review R5 of bn-2wci's
    // second Mythos review): no serving turn comes after them.
    if let Some(line) = unwritten_marks_line(c.journals(), &mut unwritten_said) {
        sayln!("{line}");
    }
    if let Some(f) = failed {
        if serving.is_none() {
            sayln!("playpen observer: the journals failed during the stop: {f:?}");
        }
        let _ = c.finish();
        return i32::from(journal::Failure::EXIT_CODE);
    }
    let open = c.open_runs();
    if !open.is_empty() {
        let ids: Vec<String> = open.iter().map(|(s, r)| format!("{r}@{s}")).collect();
        sayln!(
            "playpen observer: stopped with {} run(s) not seen to end: {}",
            open.len(),
            ids.join(" ")
        );
        if let Some(n) = notify {
            let _ = n.send_now(&format!(
                "STATUS=stopped with {} run(s) open, not seen to end",
                open.len()
            ));
        }
        return match c.finish() {
            Ok(()) => i32::from(OPEN_RUNS_EXIT_CODE),
            Err(_) => i32::from(journal::Failure::EXIT_CODE),
        };
    }
    match c.finish() {
        Ok(()) => {
            outln!("playpen observer: stopped");
            0
        }
        Err(f) => {
            sayln!("playpen observer: the journals failed: {f:?}");
            i32::from(journal::Failure::EXIT_CODE)
        }
    }
}

/// After a stop taken at `stopped` (or a journal failure while serving,
/// `failure`): closes admission, ends every admitted run
/// ([`Admission::end_runs`], sharing [`STOP_RESPONSES`] after it), then
/// collects until each has closed; the journal failure, if there was one.
///
/// The service does not exit while the origin of a run it ended has a live
/// task (the lead's decision of 2026-12-15): each [`KILL_AGAIN_EVERY`] it
/// kills by origin again any such run ([`Admission::kill_again`]), and a
/// walk that fails counts as a live task. Past [`STOP_SETTLE`] it names
/// each run still live, with the PIDs of its live tasks and how long they
/// have outlived the stop, on stderr (when that changes, and each ten
/// seconds) and in `STATUS=` (each retry), and goes on. Once every origin
/// is seen empty, it waits for the runs to close until [`STOP_SETTLE`]
/// and [`STOP_CLOSE_GRACE`] after the last live task, then leaves the
/// rest open ([`OPEN_RUNS_EXIT_CODE`]). A task stuck where `SIGKILL` cannot
/// end it, in uninterruptible sleep, keeps the service up for as long.
///
/// A journal failure, then or before, changes only what is written: the
/// kill needs no journal, the retries and the emptiness check go on, and
/// the failure is said on stderr and in `STATUS=` instead; once every
/// origin is seen empty the failure is returned (the runs cannot close
/// complete). The runs that are done already close first, as they would
/// have without the stop, and are not responded to. A second stop signal
/// changes nothing: the [`stop_signals`] stay blocked and are not taken
/// again.
/// `STATUS=` says how many runs it is ending, then how many it waits for
/// to close, each time that number changes.
fn wind_down(
    c: &mut Collector,
    src: &mut Live<'_>,
    origins: &Origins,
    notify: Option<&Notify>,
    adm: &mut Admission,
    stopped: Instant,
    mut failure: Option<journal::Failure>,
) -> Option<journal::Failure> {
    // The errno of the journal failure, once there is one: the stop's
    // texts keep it in front (review N6).
    let failed_errno = std::cell::Cell::new(failure.map(|f| f.errno));
    let status = |text: &str| {
        if let Some(n) = notify {
            let _ = n.send_now(&stop_status(failed_errno.get(), text));
        }
    };
    if let Some(n) = notify {
        let _ = n.send_now("STOPPING=1");
    }
    // A journal failure while serving ends the runs as a stop does; the
    // launchers are told why (review S8).
    let why = if failure.is_some() {
        respond::Ending::JournalFailed
    } else {
        respond::Ending::Stopped
    };
    adm.stop(c);
    let procedure = adm.procedure();
    let stopping = || true;
    let left = adm.settle(&mut Turn {
        c,
        src,
        origins,
        stopping: &stopping,
    });
    // Not even a journal failure skips the response: the kill needs no
    // journal, and a run left alive past the service would be observed by
    // nothing.
    let mut last_act = None;
    if left > 0 {
        outln!("playpen observer: stopping: ending {left} admitted run(s)");
        status(&format!("stopping: ending {left} admitted run(s)"));
        let e = adm.end_runs(
            &mut Turn {
                c,
                src,
                origins,
                stopping: &stopping,
            },
            stopped,
            why,
        );
        if e.ended > 0 {
            // The grace after the last kill counts from the response's
            // (review N1).
            last_act = Some(Instant::now());
        }
        outln!(
            "playpen observer: stopping: responded to {} admitted run(s), ended by their own response already {}; the ring {} read to the stop",
            e.ended,
            e.already,
            if e.drained { "was" } else { "was not" }
        );
        if e.deferred > 0 {
            outln!(
                "playpen observer: stopping: deferred {} admitted run(s)",
                e.deferred
            );
        }
    }
    let mut said_failure = failure.is_some();
    let mut told = None;
    let mut wait = StopWait {
        stopped,
        procedure,
        again: None,
        last_act,
        named: None,
    };
    loop {
        failure = failure.or_else(|| c.journals().failure());
        if let Some(f) = failure.as_ref().filter(|_| !said_failure) {
            said_failure = true;
            sayln!(
                "playpen observer: stopping: the journals failed: {f:?}; the admitted runs are still ended by origin, and the service exits once none of them has a live task"
            );
            failed_errno.set(Some(f.errno));
            status("stopping: ending the admitted runs by origin");
            if procedure.on_stop == respond::OnStop::LeaveAtFailure {
                return failure;
            }
        }
        let mut turn = Turn {
            c,
            src,
            origins,
            stopping: &stopping,
        };
        let left = adm.settle(&mut turn);
        if left == 0 || wait.retry(adm, &mut turn, failure.is_some(), left, &status) {
            return failure;
        }
        if told != Some(left) {
            told = Some(left);
            outln!("playpen observer: stopping: waiting for {left} admitted run(s) to close");
            status(&format!(
                "stopping: waiting for {left} admitted run(s) to close"
            ));
        }
        c.poll(src, Instant::now());
        std::thread::sleep(IDLE);
    }
}

/// What the stop's wait for the runs it ended has seen (`wind_down`).
struct StopWait {
    stopped: Instant,
    procedure: Procedure,
    /// The last retry of kill by origin.
    again: Option<Instant>,
    /// The last kill by origin that found a live task: the stop's
    /// response, or a retry, whatever it signalled (review N1 of bn-3aka,
    /// R5 of its recheck).
    last_act: Option<Instant>,
    /// The survivors last named on stderr, and when.
    named: Option<(Vec<String>, Instant)>,
}

impl StopWait {
    /// Kills by origin again, once each [`KILL_AGAIN_EVERY`], every run the
    /// stop ended whose origin has a live task; whether the wait ends, with
    /// `left` runs not closed: only once every origin is seen empty, at
    /// once after a journal failure (`failed`), else past the settle and
    /// [`STOP_CLOSE_GRACE`] after the last kill by origin that found a live
    /// task ([`super::admission::Retried::add`]). Past the settle it names each survivor.
    fn retry(
        &mut self,
        adm: &mut Admission,
        turn: &mut Turn<'_, '_>,
        failed: bool,
        left: usize,
        status: &dyn Fn(&str),
    ) -> bool {
        if self.again.is_some_and(|t| t.elapsed() < KILL_AGAIN_EVERY) {
            return false;
        }
        self.again = Some(Instant::now());
        let retried = adm.kill_again(turn);
        if retried.acted {
            self.last_act = Some(Instant::now());
        }
        let live = retried.survivors;
        let settle = self.procedure.stop_settle;
        let past = self.stopped.elapsed() >= settle;
        if live.is_empty() {
            if failed {
                outln!(
                    "playpen observer: stopping: no admitted run's origin has a live task; {left} run(s) not closed after the journal failure"
                );
                return true;
            }
            if past
                && self
                    .last_act
                    .is_none_or(|t| t.elapsed() >= STOP_CLOSE_GRACE)
            {
                outln!(
                    "playpen observer: stopping: {left} admitted run(s) not closed {settle:?} after the stop, with no live task of their origin; left open for the next start's recovery"
                );
                return true;
            }
            return false;
        }
        self.last_act = Some(Instant::now());
        if !past {
            return false;
        }
        if self.procedure.on_stop == respond::OnStop::LeaveAtSettle {
            sayln!(
                "playpen observer: stopping: {} admitted run(s) still have a live task of their origin; left (planted)",
                live.len()
            );
            return true;
        }
        let words: Vec<String> = live.iter().map(super::admission::Survivor::words).collect();
        let outlived = self.stopped.elapsed().as_secs();
        status(&format!(
            "stopping: live {outlived} s after the stop, killed by origin again each second: {}",
            words.join("; ")
        ));
        if self
            .named
            .as_ref()
            .is_none_or(|(w, t)| *w != words || t.elapsed() >= Duration::from_secs(10))
        {
            sayln!(
                "playpen observer: stopping: {} admitted run(s) still have a live task of their origin {outlived} s after the stop, so the service does not exit; killing by origin again each second: {}",
                live.len(),
                words.join("; ")
            );
            self.named = Some((words, Instant::now()));
        }
        false
    }
}

/// The service's serving loop, until `turn` or a journal failure ends it.
///
/// Each turn runs `turn` (the service's admission, then its stop check),
/// which ends the loop when it returns `true` (`None`), then polls `c`; a
/// journal failure ends it too (the failure).
///
/// A journal failure is sticky ([`Journals`]): it ends the loop at the
/// turn that set it, so the service exits non-zero then, not when it is
/// next stopped, and no turn after it admits a run.
pub fn collect_until(
    c: &mut Collector,
    src: &mut dyn collect::Source,
    mut turn: impl FnMut(&mut Collector, &mut dyn collect::Source) -> bool,
) -> Option<journal::Failure> {
    loop {
        if let Some(f) = c.journals().failure() {
            return Some(f);
        }
        if turn(c, src) {
            return None;
        }
        c.poll(src, Instant::now());
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
