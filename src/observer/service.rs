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
//!    cgroup), and takes the descriptors it keeps: the enrollment handle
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
//!    It admits runs and polls the collector until `SIGTERM` or `SIGINT`;
//!    then it closes admission at once, goes on collecting, with no
//!    deadline of its own, until every run it admitted has ended and
//!    closed, and finishes the journals (`serve_ready`; the user's stop
//!    policy, bn-j1by, 2026-12-08). A journal failure ends it at once
//!    ([`collect_until`]), while serving or stopping. Its exit status is 0
//!    only with no run open, [`OPEN_RUNS_EXIT_CODE`] with one open, and
//!    [`super::journal::Failure::EXIT_CODE`] after a journal failure.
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
//! Admission follows [`super::admission::Rules::SERVICE`]; neither the
//! configuration nor the command line nor the environment changes it.

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::admission::{Admission, Listeners, Observing, Rules, Turn};
use super::collect::{self, CollectError, Collector, Live, Role, SensorRecord};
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
/// ready.
const IDLE: Duration = Duration::from_millis(10);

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

/// Makes or checks the service tree. The directories above each top
/// directory are made (root's, 0755) where missing; every one must be
/// root's and writable by no one else. Each directory of the layout is
/// made with its owner and mode, or must have exactly them already.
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
        // SAFETY: the child is ours and not reaped: its PID is still its
        // own (a zombie keeps it), so this reaps it and nothing else.
        unsafe { libc::waitpid(self.pid, std::ptr::null_mut(), 0) };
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

/// Forks the probe's workload: it waits, without reading, until its go
/// pipe is readable, makes [`PROBE_WRITES`] one-byte writes to `file` and
/// exits 0 (1 when a write fails, 2 when the go pipe closed without a
/// byte).
fn fork_probe(file: &File) -> Result<Child, String> {
    let (go_r, go_w) = pipe()?;
    let fd = file.as_raw_fd();
    let r = go_r.as_raw_fd();
    // SAFETY: the process has one thread (the drop checked), so the child
    // may run ordinary code; it ends with _exit.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", io::Error::last_os_error()));
    }
    if pid == 0 {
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

/// Runs the probe (see the module documentation) through `origins` and
/// `src`, as the service UID.
fn probe(
    cfg: &Config,
    sensor: &Sensor,
    origins: &Origins,
    src: &mut Live<'_>,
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
    let mut child = fork_probe(&target)?;
    drop(target);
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
    if nix::unistd::write(&child.go, b"g") != Ok(1) {
        return Err("cannot release the probe's workload".to_owned());
    }
    let status = wait_exit(&mut c, src, &mut child, Duration::from_secs(10))?;
    if status != 0 {
        return Err(format!("the probe's workload exited with status {status}"));
    }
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

    /// Sends one notification, `READY=1` or `STOPPING=1`.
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

/// Blocks `SIGTERM` and `SIGINT`, so they wait for [`stop_requested`].
fn block_stop_signals() -> Result<libc::sigset_t, String> {
    // SAFETY: a zeroed sigset_t is initialized by sigemptyset below.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: valid set pointers; sigprocmask on this (the only) thread.
    unsafe {
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        libc::sigaddset(&raw mut set, libc::SIGINT);
        if libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut()) != 0 {
            return Err(format!("sigprocmask: {}", io::Error::last_os_error()));
        }
    }
    Ok(set)
}

/// Whether a stop signal of `set` is pending, without taking it.
fn stop_pending(set: &libc::sigset_t) -> bool {
    // SAFETY: a zeroed sigset_t is valid storage for sigpending.
    let mut pending: libc::sigset_t = unsafe { std::mem::zeroed() };
    // SAFETY: sigpending fills the set; sigismember reads it and `set`.
    unsafe {
        if libc::sigpending(&raw mut pending) != 0 {
            // Unknown: count it as a stop, so nothing is admitted.
            return true;
        }
        [libc::SIGTERM, libc::SIGINT].iter().any(|&sig| {
            libc::sigismember(set, sig) == 1 && libc::sigismember(&raw const pending, sig) == 1
        })
    }
}

/// Whether a blocked stop signal is pending (taking it), without waiting.
fn stop_requested(set: &libc::sigset_t) -> bool {
    let t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid set and timeout; no siginfo is asked for.
    let r = unsafe { libc::sigtimedwait(set, std::ptr::null_mut(), &raw const t) };
    r == libc::SIGTERM || r == libc::SIGINT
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
    match run(config, rules) {
        Ok(status) => status,
        Err(e) => {
            sayln!("playpen observer: {}", e.message);
            e.status
        }
    }
}

/// The handles kept for after the drop: the guard's registry, through
/// which each enrolled run's cgroup is registered (bn-1szh), the
/// enrollment handle, and the response's task walk (bn-1yt3), whose link
/// only root can open from its pin.
fn handles(sensor: &mut Sensor) -> Result<(super::guard::Registry, Origins, Walker), String> {
    let registry =
        super::guard::Registry::take(sensor).map_err(|e| format!("the guard's registry: {e}"))?;
    let origins = Origins::of(sensor).map_err(|e| format!("the enrollment handle: {e}"))?;
    let walker = Walker::take(sensor).map_err(|e| format!("the response's walk: {e}"))?;
    Ok((registry, origins, walker))
}

/// What admission needs to enroll runs (bn-1szh): the guard's registry,
/// the epoch, and how many LSM programs this sensor has attached.
fn observing(
    cfg: &Config,
    sensor: &Sensor,
    guard: super::guard::Registry,
    walker: Walker,
    boot: Option<respond::BootId>,
) -> Observing {
    Observing {
        guard,
        walker,
        boot,
        procedure: Procedure::SERVICE,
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
/// FN7 of bn-1yt3).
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
/// (bn-1yt3; docs/sandbox-plan.md 9.6).
fn recover(
    c: &mut Collector,
    src: &Live<'_>,
    walker: &mut Walker,
    boot: Option<respond::BootId>,
) -> Result<collect::Recovery, ServeError> {
    let now = Instant::now();
    let deadline = now + RECOVERY_RESPONSES;
    c.recover_bounded(
        src,
        now,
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

fn run(config: &Path, rules: &Rules) -> Result<i32, ServeError> {
    if !nix::unistd::getuid().is_root() || !nix::unistd::geteuid().is_root() {
        return Err(refused(
            "the observer service starts as root: it loads the sensor, then drops to its own UID",
        ));
    }
    let cfg = config_to_start(config)?;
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
    let mut sensor = Sensor::load(Path::new(PIN_DIR)).map_err(|e| failed(e.to_string()))?;
    if let Err(e) = super::guard::protect_service(&mut sensor, &cfg, config) {
        drop(sensor);
        super::load::remove_pins(Path::new(PIN_DIR));
        return Err(failed(format!("the guard's protected inodes: {e}")));
    }
    let (registry, origins, mut walker) = match handles(&mut sensor) {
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
    let probe = probe(&cfg, &sensor, &origins, &mut src)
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
    let recovery = recover(&mut c, &src, &mut walker, boot)?;
    if let Some(n) = &notify {
        n.send("READY=1")
            .map_err(|e| failed(format!("cannot tell the service manager it is ready: {e}")))?;
    }
    outln!(
        "playpen observer: ready pid={} uid={} gid={} epoch={:016x} probe-writes={} resumed={} epoch-lost={} unjournaled={}",
        std::process::id(),
        cfg.service_uid,
        cfg.service_gid,
        sensor.epoch(),
        probe.writes,
        recovery.resumed.len(),
        recovery.epoch_lost.len(),
        recovery.unjournaled.len()
    );
    let adm = Admission::new(listeners, *rules, cfg.operators.clone())
        .observing(observing(&cfg, &sensor, registry, walker, boot));
    Ok(serve_ready(
        c,
        &mut src,
        &origins,
        &stop,
        notify.as_ref(),
        adm,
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
/// Every run this service admitted is waited for, so only a run it resumed from an
/// earlier start ([`Collector::recover`]) and did not admit can be open
/// then.
pub const OPEN_RUNS_EXIT_CODE: u8 = 4;

/// Admits and collects until a stop signal or a journal failure, then
/// finishes the journals; the exit status.
///
/// The stop is taken before each admission turn, and a turn asks again
/// before each decision and each `OK`, so no run is admitted once a stop
/// is pending (review th-zbpdd7). On a stop the listeners close, and the
/// service keeps its whole collection loop running (`wind_down`) until
/// every run it admitted has ended (its root exited) and closed (nothing
/// of it live), however long that takes: the user's stop policy
/// (bn-j1by, 2026-12-08). A stop does not end runs: the service ends a
/// run only at its violation (the response, bn-1yt3). The packaged unit sets
/// `TimeoutStopSec=infinity`, so systemd never kills it during the wait;
/// a `SIGKILL` from elsewhere leaves the waited-for runs' journals with no
/// `CLOSE` and no `STOP`, so they read incomplete. It exits 0 with
/// `EXIT ok` when no run is open then; a run it resumed and did not admit
/// gets a `STOP` record, the status log ends `EXIT open runs=N`, and it
/// exits [`OPEN_RUNS_EXIT_CODE`].
fn serve_ready(
    mut c: Collector,
    src: &mut Live<'_>,
    origins: &Origins,
    stop: &libc::sigset_t,
    notify: Option<&Notify>,
    mut adm: Admission,
) -> i32 {
    let pending = || stop_pending(stop);
    let failed = collect_until(&mut c, src, |c, src| {
        if stop_requested(stop) {
            return true;
        }
        adm.turn(
            &mut Turn {
                c,
                src,
                origins,
                stopping: &pending,
            },
            IDLE,
        );
        false
    })
    .or_else(|| wind_down(&mut c, src, origins, notify, &mut adm));
    if let Some(f) = failed {
        // Fail closed at once (review cr-3qyvmx, th-y6cnbx): a journal
        // that cannot be written makes every open run incomplete, and no
        // new run may start; the unit is marked failed.
        sayln!("playpen observer: the journals failed while serving: {f:?}; stopping");
        if let Some(n) = notify {
            let _ = n.send(&format!(
                "STATUS=journal failure: {:?} errno {}\nERRNO={}",
                f.op, f.errno, f.errno
            ));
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
            let _ = n.send(&format!(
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

/// After a stop: closes admission, then collects until every admitted run
/// has closed; a journal failure, if one ends it.
///
/// It has no deadline. A second `SIGTERM` or `SIGINT` does not cut the
/// wait short: both stay blocked and are not taken again, so only
/// `SIGKILL` (systemd's, at the unit's stop timeout) ends it early.
/// `STATUS=` names how many admitted runs it is waiting for, each time
/// that number changes. It sends no `EXTEND_TIMEOUT_USEC`: the unit's stop
/// timeout is the operator's bound on the wait.
fn wind_down(
    c: &mut Collector,
    src: &mut Live<'_>,
    origins: &Origins,
    notify: Option<&Notify>,
    adm: &mut Admission,
) -> Option<journal::Failure> {
    if let Some(n) = notify {
        let _ = n.send("STOPPING=1");
    }
    adm.stop(c);
    let stopping = || true;
    let mut told = None;
    loop {
        if let Some(f) = c.journals().failure() {
            return Some(f);
        }
        let left = adm.settle(&mut Turn {
            c,
            src,
            origins,
            stopping: &stopping,
        });
        if left == 0 {
            return None;
        }
        if told != Some(left) {
            told = Some(left);
            outln!("playpen observer: stopping: waiting for {left} admitted run(s) to end");
            if let Some(n) = notify {
                let _ = n.send(&format!(
                    "STATUS=stopping: waiting for {left} admitted run(s) to end"
                ));
            }
        }
        c.poll(src, Instant::now());
        std::thread::sleep(IDLE);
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
