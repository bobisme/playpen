//! The launcher's side of `--profile observed-native` (docs/sandbox-plan.md
//! 14.17; bn-1szh): finding the installed observer service and checking
//! it, enrolling the parked run, and reading the run's verdict.
//!
//! `observed-native` is `native` with the installed service. The launcher
//! stays the rootless supervisor (privilege model, 14.17). Its claim rests
//! only on what the operator cannot change (th-27gcfn;
//! [`crate::report::OBSERVED_TRUST`]). Before anything is built
//! ([`preflight`]) it refuses, with one sentence and before anything runs,
//! when:
//!
//! - the configuration ([`crate::observer::service::CONFIG`]; another
//!   path, `--observer-config`, is for tests and is checked the same way)
//!   is not a regular file of root's, or `/` or a directory down to it is
//!   not root's, is writable by group or others, or is a symbolic link
//!   ([`trusted_config`], [`root_dirs`]: each component opened beneath the
//!   last with `O_NOFOLLOW` and checked with `fstat`);
//! - it does not name the caller as an operator;
//! - the service UID or GID is root's, the caller's (or one of its
//!   groups), the command's, or in one of the caller's subordinate ranges
//!   ([`distinct_ids`]; checked again once the command's IDs are chosen,
//!   [`recheck_workload`]);
//! - the shared socket's directory or the reports directory is not the
//!   service UID's with mode 0755 in directories of root's
//!   ([`service_dir`]), or the socket is not the service UID's; nothing
//!   listens on it (no service);
//! - root did not make the socket listen (`SO_PEERCRED`, as the installed
//!   service binds and listens before its drop), or that process does
//!   not now run with the service's UIDs and GIDs (`SO_PEERPIDFD`;
//!   [`check_peer`]);
//! - `bpf` is not in the kernel's LSM list ([`crate::observer::load::LSM_LIST`]):
//!   the guard would attach and never run;
//! - the sensor's pin directory is not root's, 0700, on the BPF
//!   filesystem ([`check_pins`]), a consistency check only;
//! - `AppArmor` is enabled on the host and the launcher does not run under
//!   Playpen's profile `playpen` ([`second_layer`]): the command would get
//!   no `playpen//observed`, the second layer plan 14.17 requires where
//!   the host enables `AppArmor`. With `AppArmor` not enabled the run goes
//!   on with the guard alone, and the report and a note say so.
//!
//! The launcher connects through the descriptor of the socket's directory
//! it checked, never by path again, and reads the verdict through the
//! reports directory's.
//!
//! The run's setup then builds the root, and its init (I) parks before it
//! starts the command and reports the places of [`crate::observer::judge::native_places`]
//! bound to kernel identities in the run's mount namespace. The launcher
//! sends `ENROLL` ([`enroll`]) with I's pidfd, the run cgroup's directory,
//! `cgroup.freeze` and `cgroup.kill` (opened by the launcher, which made
//! the cgroup outside the run), and the policy in a sealed memfd. The
//! service registers the run durably, writes its origin and registers its
//! cgroup with the guard before it answers; the launcher releases I only
//! after an `OK` that also names as many attached LSM programs as its own
//! copy of the sensor has ([`expected_lsm`]), a consistency check: the
//! count is the service's word, and the claim rests on the anchors above.
//! Otherwise I is killed, never released.
//!
//! When the run is over the launcher reads the verdict the service wrote
//! from the run's journal ([`read_verdict`]), opened beneath the reports
//! directory without following a symbolic link; nothing the launcher saw
//! itself goes into it (EVD-02).

use std::ffi::OsStr;
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::observer::admission::{self, EnrollFds, Reply};
use crate::observer::journal::RunId;
use crate::observer::judge::{Access, Identity, ObjectId, PlaceKind};
use crate::observer::policy::{self, Grant, PolicyDoc};
use crate::observer::respond::Ask;
use crate::observer::service::Config;

/// How long the launcher waits for the service's reply to `ENROLL`.
pub const REPLY_WAIT: Duration = Duration::from_secs(10);

/// How long the launcher waits, after the run ended, for its verdict.
pub const VERDICT_WAIT: Duration = Duration::from_secs(30);

/// The largest configuration the launcher reads.
const MAX_CONFIG: u64 = 64 * 1024;

/// The installed service, as [`preflight`] found and checked it.
#[derive(Debug, Clone)]
pub struct Service {
    /// The shared socket's path, for messages.
    pub socket: PathBuf,
    /// The shared socket's directory, opened from `/` down and checked
    /// ([`service_dir`]); every connection goes through this descriptor.
    socket_dir: Arc<OwnedFd>,
    /// The reports directory's path, for messages.
    pub reports_dir: PathBuf,
    /// The reports directory, opened and checked like the socket's; the
    /// verdict is opened beneath it ([`read_verdict`]).
    reports: Arc<OwnedFd>,
    /// The service UID, as configured and as the listener runs.
    pub uid: u32,
    /// The service GID, as configured and as the listener runs.
    pub gid: u32,
    /// The caller's subordinate ranges, as [`preflight`] read them.
    ranges: Ranges,
    /// The second layer behind the service's identity and the guard.
    pub second_layer: SecondLayer,
}

/// What stands, on this host, beside the service's identity and the BPF
/// guard (plan 14.17; review of bn-2e1v, F2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecondLayer {
    /// `AppArmor` is enabled and the launcher runs under `playpen`: the
    /// command gets `playpen//observed`, which the run's stages check.
    AppArmor,
    /// `AppArmor` is not in the kernel's LSM list: the guard alone.
    NotEnabled,
}

impl SecondLayer {
    /// The report's words (`observer.second_layer`).
    #[must_use]
    pub const fn report(self) -> &'static str {
        match self {
            Self::AppArmor => "apparmor playpen//observed",
            Self::NotEnabled => {
                "none: apparmor is not enabled on this host, the guard stands alone"
            }
        }
    }
}

/// The second layer, given the kernel's LSM list (`lsm`) and a reader of
/// the launcher's `AppArmor` label (`/proc/self/attr/apparmor/current`).
///
/// # Errors
///
/// When `AppArmor` is enabled and the label cannot be read, or has no
/// component of Playpen's profile: the profile is not loaded, or this
/// binary is not at the path it attaches to.
pub fn second_layer(
    lsm: &str,
    label: impl FnOnce() -> std::io::Result<Vec<u8>>,
) -> Result<SecondLayer, String> {
    if !lsm.trim().split(',').any(|l| l == "apparmor") {
        return Ok(SecondLayer::NotEnabled);
    }
    let label = label().map_err(|e| {
        format!(
            "AppArmor is enabled on this host, and this playpen's AppArmor label cannot be read ({e}), \
             so it cannot tell whether the command gets the profile playpen//observed"
        )
    })?;
    if crate::sandbox::label_has_playpen(&label) {
        if crate::sandbox::label_enforcing(&label) {
            return Ok(SecondLayer::AppArmor);
        }
        return Err(format!(
            "AppArmor is enabled on this host, and this playpen runs under its profile playpen not \
             enforcing (its label is {:?}): a profile in complain mode allows what it does not \
             deny outright, playpen//observed's limits on signals and ptrace among it, so \
             --profile observed-native refuses. Load the profile this release ships in enforce \
             mode (apparmor_parser -r without -C; README \"Install\")",
            String::from_utf8_lossy(&label).trim()
        ));
    }
    Err(format!(
        "AppArmor is enabled on this host, and this playpen does not run under its profile playpen \
         (its label is {:?}), so the command would not get playpen//observed, which \
         --profile observed-native requires where AppArmor is enabled. Load the profile this \
         release ships (apparmor/playpen in the release bundle, packaging/apparmor/playpen in \
         the source; README \"Install\"), or install playpen at the path it names (@{{playpen}})",
        String::from_utf8_lossy(&label).trim()
    ))
}

/// A user's subordinate ranges, `(start, count)`: user IDs, then group IDs.
pub type Ranges = (Vec<(u32, u32)>, Vec<(u32, u32)>);

/// The packaged mode of the shared socket's directory and of the reports
/// directory (`Config::layout`, `playpen-observer.tmpfiles`).
pub const SERVICE_DIR_MODE: u32 = 0o755;

/// The packaged mode of the sensor's pin directory, made by the load.
const PIN_DIR_MODE: u32 = 0o700;

/// `BPF_FS_MAGIC`, the BPF filesystem's `f_type`.
const BPF_FS_MAGIC: u64 = 0xcafe_4a11;

/// Whether the LSM list `text` (`/sys/kernel/security/lsm`) holds `bpf`.
#[must_use]
pub fn lsm_has_bpf(text: &str) -> bool {
    text.trim().split(',').any(|l| l == "bpf")
}

/// The LSM programs of the sensor this binary carries: a service built
/// from the same source attaches as many.
///
/// # Errors
///
/// When the embedded object cannot be read.
pub fn expected_lsm() -> Result<usize, String> {
    let progs = crate::observer::load::programs(crate::observer::load::SENSOR_OBJECT)
        .map_err(|e| format!("the sensor object: {e}"))?;
    Ok(progs
        .iter()
        .filter(|p| p.kind == crate::observer::load::Kind::Lsm)
        .count())
}

/// The status of `fd`.
fn fstat(fd: BorrowedFd<'_>) -> std::io::Result<libc::stat> {
    // SAFETY: an all-zero stat is a valid value to be overwritten.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat of a descriptor this process holds, into `st`.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(st)
}

/// Opens `name` beneath the directory `dir` with `flags`, never following
/// a symbolic link (`O_NOFOLLOW`: with `O_PATH` the link itself is opened,
/// otherwise `ELOOP`).
fn openat(dir: BorrowedFd<'_>, name: &OsStr, flags: libc::c_int) -> std::io::Result<OwnedFd> {
    let c = std::ffi::CString::new(name.as_encoded_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    // SAFETY: openat with a NUL-terminated name beneath a held directory.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: a new descriptor this process owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Why `at` could not be opened without following a symbolic link.
fn unopened(at: &Path, e: &std::io::Error) -> String {
    if e.raw_os_error() == Some(libc::ELOOP) {
        format!("{} is a symbolic link", at.display())
    } else {
        format!("{}: {e}", at.display())
    }
}

/// The file type bits of `st`.
const fn kind(st: &libc::stat) -> libc::mode_t {
    st.st_mode & libc::S_IFMT
}

/// Refuses `at` unless it is a directory owned by root that neither its
/// group nor others can write: then only root can change which file any
/// name beneath it is.
fn root_owned_dir(at: &Path, st: &libc::stat) -> Result<(), String> {
    if kind(st) == libc::S_IFLNK {
        return Err(format!("{} is a symbolic link", at.display()));
    }
    if kind(st) != libc::S_IFDIR {
        return Err(format!("{} is not a directory", at.display()));
    }
    if st.st_uid != 0 {
        return Err(format!(
            "{} is owned by UID {}, not root",
            at.display(),
            st.st_uid
        ));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{} can be written by its group or others (mode {:o})",
            at.display(),
            st.st_mode & 0o7777
        ));
    }
    Ok(())
}

/// Opens the directory `path` from `/` down, and checks each directory.
///
/// One component at a time and never following a symbolic link: `/` and
/// every directory on the way must be root's and writable by no one else
/// ([`root_owned_dir`]). Returns the last one, opened `O_PATH`.
///
/// # Errors
///
/// The first component that is not, named, in one sentence.
pub fn root_dirs(path: &Path) -> Result<OwnedFd, String> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let root = open_at(Path::new("/"), libc::O_PATH | libc::O_DIRECTORY)?;
    let mut at = PathBuf::from("/");
    root_owned_dir(&at, &fstat(root.as_fd()).map_err(|e| unopened(&at, &e))?)?;
    let mut fd = root;
    for c in path.components() {
        let name = match c {
            std::path::Component::RootDir => continue,
            std::path::Component::Normal(n) => n,
            _ => return Err(format!("{} holds `.` or `..`", path.display())),
        };
        at.push(name);
        let next = openat(fd.as_fd(), name, libc::O_PATH).map_err(|e| unopened(&at, &e))?;
        root_owned_dir(&at, &fstat(next.as_fd()).map_err(|e| unopened(&at, &e))?)?;
        fd = next;
    }
    Ok(fd)
}

/// The parent and the last name of `path`.
fn split(path: &Path) -> Result<(&Path, &OsStr), String> {
    path.parent()
        .zip(path.file_name())
        .ok_or_else(|| format!("{} names no file in a directory", path.display()))
}

/// Reads the configuration at `path`: a regular file of root's that no
/// one else can write, in directories that are [`root_dirs`], opened
/// beneath its directory without following a symbolic link.
///
/// # Errors
///
/// Why it is not one, in one sentence.
pub fn trusted_config(path: &Path) -> Result<String, String> {
    use std::io::Read as _;
    let (dir, name) = split(path)?;
    let dir = root_dirs(dir)?;
    let fd = openat(dir.as_fd(), name, libc::O_RDONLY | libc::O_NONBLOCK)
        .map_err(|e| unopened(path, &e))?;
    let st = fstat(fd.as_fd()).map_err(|e| unopened(path, &e))?;
    if kind(&st) != libc::S_IFREG {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if st.st_uid != 0 || st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{} is owned by UID {} with mode {:o}, not root's and writable by no one else",
            path.display(),
            st.st_uid,
            st.st_mode & 0o7777
        ));
    }
    let mut text = String::new();
    std::fs::File::from(fd)
        .take(MAX_CONFIG)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(text)
}

/// Opens the service's directory `path` and checks it.
///
/// It is in directories that are [`root_dirs`], is opened without
/// following a symbolic link, and must be owned by `uid` with exactly
/// `mode`: then only the service (and root) can change which file any
/// name in it is.
///
/// # Errors
///
/// Why it is not, in one sentence.
pub fn service_dir(path: &Path, uid: u32, mode: u32) -> Result<OwnedFd, String> {
    let (dir, name) = split(path)?;
    let dir = root_dirs(dir)?;
    let fd = openat(dir.as_fd(), name, libc::O_PATH).map_err(|e| unopened(path, &e))?;
    let st = fstat(fd.as_fd()).map_err(|e| unopened(path, &e))?;
    if kind(&st) != libc::S_IFDIR {
        return Err(format!(
            "{} is {}",
            path.display(),
            if kind(&st) == libc::S_IFLNK {
                "a symbolic link"
            } else {
                "not a directory"
            }
        ));
    }
    if st.st_uid != uid || st.st_mode & 0o7777 != mode {
        return Err(format!(
            "{} is owned by UID {} with mode {:o}, not by the service UID {uid} with mode {mode:o}",
            path.display(),
            st.st_uid,
            st.st_mode & 0o7777
        ));
    }
    Ok(fd)
}

/// The caller's UID, and its GIDs: the real one, then the supplementary.
fn operator_ids() -> (u32, Vec<u32>) {
    let mut gids = vec![nix::unistd::getgid().as_raw()];
    gids.extend(
        nix::unistd::getgroups()
            .unwrap_or_default()
            .into_iter()
            .map(nix::unistd::Gid::as_raw),
    );
    (nix::unistd::getuid().as_raw(), gids)
}

/// Checks that the service's IDs are none the operator controls.
///
/// For a service of UID and GID `service`, an operator of UID
/// `operator.0` in the groups `operator.1`, with the subordinate ranges
/// `ranges` and, once known, a command to run as `workload`: neither ID
/// is root's, the operator's (or one of its groups), the command's, or in
/// one of the operator's subordinate ranges, where a user namespace of
/// the operator's could run as it.
///
/// # Errors
///
/// The first that is, in one sentence.
pub fn distinct_ids(
    service: (u32, u32),
    operator: (u32, &[u32]),
    ranges: &Ranges,
    workload: Option<(u32, u32)>,
) -> Result<(), String> {
    let check = |what: &str,
                 id: u32,
                 own: &[u32],
                 theirs: Option<u32>,
                 ranges: &[(u32, u32)],
                 file: &str| {
        if id == 0 {
            return Err(format!(
                "the observer service's configured {what} is root's: an observer that runs as root has not dropped its privileges (plan 14.15)"
            ));
        }
        if own.contains(&id) {
            return Err(format!(
                "the observer service's configured {what} {id} is yours: an observer that the workload's owner controls protects nothing (plan 14.15)"
            ));
        }
        if theirs == Some(id) {
            return Err(format!(
                "the observer service's configured {what} {id} is the {what} the command would run as, so the workload would own its observer"
            ));
        }
        if let Some((start, count)) = ranges.iter().find(|&&(s, c)| id >= s && id - s < c) {
            return Err(format!(
                "the observer service's configured {what} {id} is in your subordinate range {start}-{} ({file}): a user namespace of yours can run as it, and stand in for the observer",
                start + (count - 1)
            ));
        }
        Ok(())
    };
    check(
        "UID",
        service.0,
        &[operator.0],
        workload.map(|w| w.0),
        &ranges.0,
        "/etc/subuid",
    )?;
    check(
        "GID",
        service.1,
        operator.1,
        workload.map(|w| w.1),
        &ranges.1,
        "/etc/subgid",
    )
}

/// The IDs of a `/proc/PID/status` line (`Uid:` or `Gid:`) when all four
/// are one.
fn one_id(status: &str, line: &str) -> Option<u32> {
    let ids: Vec<u32> = status
        .lines()
        .find_map(|l| l.strip_prefix(line))
        .map_or_default(|v| {
            v.split_whitespace()
                .filter_map(|w| w.parse().ok())
                .collect()
        });
    match ids.as_slice() {
        [a, b, c, d] if a == b && b == c && c == d => Some(*a),
        _ => None,
    }
}

/// The UID of a listener's `/proc/PID/status`, if it may be the service.
///
/// For operator `operator` and a service configured with UID
/// `configured`: its real, effective, saved and filesystem UIDs are all
/// `configured`, which is neither root nor the operator.
///
/// # Errors
///
/// One sentence on what is wrong.
pub fn service_uid(status: &str, operator: u32, configured: u32) -> Result<u32, String> {
    let Some(uid) = one_id(status, "Uid:") else {
        return Err(
            "the observer service's UIDs could not be read, or differ from each other".into(),
        );
    };
    if uid == 0 {
        return Err(
            "the process answering on the observer socket runs as root, not as the service's own UID: the service has not dropped its privileges".into(),
        );
    }
    if uid == operator {
        return Err(format!(
            "the process answering on the observer socket runs as your own UID {uid}: an observer that the workload's owner controls protects nothing (plan 14.15)"
        ));
    }
    if uid != configured {
        return Err(format!(
            "the process answering on the observer socket runs as UID {uid}, not as the configured service UID {configured}"
        ));
    }
    Ok(uid)
}

/// Checks a listener's `/proc/PID/status` against the configured service
/// UID ([`service_uid`]) and GID `gid` (all four GIDs).
fn service_ids(status: &str, operator: u32, uid: u32, gid: u32) -> Result<(), String> {
    service_uid(status, operator, uid)?;
    match one_id(status, "Gid:") {
        Some(g) if g == gid => Ok(()),
        Some(g) => Err(format!(
            "the process answering on the observer socket runs as GID {g}, not as the configured service GID {gid}"
        )),
        None => {
            Err("the observer service's GIDs could not be read, or differ from each other".into())
        }
    }
}

/// `SO_PEERPIDFD` of a connected stream.
fn peer_pidfd(stream: &UnixStream) -> Result<OwnedFd, String> {
    const SO_PEERPIDFD: libc::c_int = 77;
    let mut p: libc::c_int = -1;
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
    // SAFETY: getsockopt into an int of the size given.
    let r = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            (&raw mut p).cast(),
            &raw mut len,
        )
    };
    if r != 0 || p < 0 {
        return Err(format!(
            "cannot tell which process answers on the observer socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor the kernel gave this process.
    Ok(unsafe { OwnedFd::from_raw_fd(p) })
}

/// `SO_PEERCRED` of a connected stream: for a listening socket, the
/// credentials of the process that called `listen`, as they were then.
fn peer_cred(stream: &UnixStream) -> Result<libc::ucred, String> {
    let mut c = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(12);
    // SAFETY: getsockopt into a ucred of the size given.
    let r = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut c).cast(),
            &raw mut len,
        )
    };
    if r != 0 {
        return Err(format!(
            "cannot read the observer socket's credentials: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(c)
}

/// Checks who answers on `stream`, for operator `operator` and the
/// service IDs `uid` and `gid`.
///
/// - `SO_PEERCRED`: the socket was made listening by root (UID 0 as this
///   process sees it, which a user namespace's root never shows), as the
///   installed service binds and listens before it drops its privileges;
/// - `SO_PEERPIDFD`: the same process, still live, whose four UIDs and
///   four GIDs are now the service's ([`service_ids`]).
///
/// # Errors
///
/// One sentence.
pub fn check_peer(stream: &UnixStream, operator: u32, uid: u32, gid: u32) -> Result<(), String> {
    let cred = peer_cred(stream)?;
    if cred.uid != 0 || cred.gid != 0 {
        return Err(format!(
            "the observer socket was made listening by UID {} GID {}, not by root as the installed service's is, before it drops its privileges",
            cred.uid, cred.gid
        ));
    }
    let pidfd = peer_pidfd(stream)?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", pidfd.as_raw_fd()))
        .map_err(|e| format!("cannot read the observer service's pidfd: {e}"))?;
    let pid: i64 = info
        .lines()
        .find_map(|l| l.strip_prefix("Pid:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    if pid <= 0 {
        return Err("the process that listens on the observer socket has exited".into());
    }
    if pid != i64::from(cred.pid) {
        return Err(format!(
            "the observer socket's credentials name process {}, and its pidfd process {pid}",
            cred.pid
        ));
    }
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|e| format!("cannot read the observer service's status: {e}"))?;
    if !admission::alive(pidfd.as_fd()).unwrap_or(false) {
        return Err("the process that listens on the observer socket has exited".into());
    }
    service_ids(&status, operator, uid, gid)
}

/// Checks the sensor's pin directory ([`crate::observer::load::PIN_DIR`]).
///
/// It must be a directory, not a symbolic link, of root's with mode 0700,
/// on the BPF filesystem. It shows that root made the load's pin directory since
/// this boot (the filesystem does not outlive it), and nothing more: not
/// that the programs pinned are attached, or the answering service's.
///
/// # Errors
///
/// Why not, in one sentence.
pub fn check_pins() -> Result<(), String> {
    let path = Path::new(crate::observer::load::PIN_DIR);
    let (dir, name) = split(path)?;
    let not = |why: String| {
        format!("the observer's sensor is not pinned as the installed service pins it: {why}")
    };
    let dir = open_at(dir, libc::O_PATH | libc::O_DIRECTORY).map_err(&not)?;
    let fd = openat(dir.as_fd(), name, libc::O_PATH).map_err(|e| not(unopened(path, &e)))?;
    let st = fstat(fd.as_fd()).map_err(|e| not(unopened(path, &e)))?;
    if kind(&st) != libc::S_IFDIR
        || st.st_uid != 0
        || st.st_gid != 0
        || st.st_mode & 0o7777 != PIN_DIR_MODE
    {
        return Err(not(format!(
            "{} is not root's directory with mode {PIN_DIR_MODE:o}",
            path.display()
        )));
    }
    // SAFETY: an all-zero statfs is a valid value to be overwritten.
    let mut fs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: fstatfs of a held descriptor, into `fs`.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &raw mut fs) } != 0 {
        return Err(not(format!(
            "{}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    #[allow(
        clippy::unnecessary_cast,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap
    )]
    let f_type = fs.f_type as u64;
    if f_type != BPF_FS_MAGIC {
        return Err(not(format!(
            "{} is not on the BPF filesystem",
            path.display()
        )));
    }
    Ok(())
}

/// Connects to the service's shared socket through its checked directory.
fn connect(service: &Service) -> std::io::Result<UnixStream> {
    UnixStream::connect(format!(
        "/proc/self/fd/{}/{}",
        service.socket_dir.as_raw_fd(),
        admission::SOCKET
    ))
}

/// Checks the service's IDs again for the IDs the command will run as,
/// once they are chosen ([`distinct_ids`]).
///
/// # Errors
///
/// One sentence.
pub fn recheck_workload(service: &Service, uid: u32, gid: u32) -> Result<(), String> {
    let (operator, groups) = operator_ids();
    distinct_ids(
        (service.uid, service.gid),
        (operator, &groups),
        &service.ranges,
        Some((uid, gid)),
    )
}

/// Finds and checks the installed service for the caller (see the module
/// documentation), before anything is built; `workload` is the IDs the
/// command would run as, when known.
///
/// # Errors
///
/// One sentence on why `observed-native` cannot run.
pub fn preflight(config: &Path, workload: Option<(u32, u32)>) -> Result<Service, String> {
    let (operator, groups) = operator_ids();
    let text = trusted_config(config).map_err(|e| {
        format!(
            "--profile observed-native needs the installed observer service, and its configuration {} is not one only root controls: {e}",
            config.display()
        )
    })?;
    let cfg = Config::parse(&text).map_err(|e| {
        format!(
            "the observer service's configuration {} is not usable: {e}",
            config.display()
        )
    })?;
    if !cfg.operators.contains(&operator) {
        return Err(format!(
            "the observer service of {} does not name UID {operator} as an operator, so it would refuse to observe your runs",
            config.display()
        ));
    }
    let ranges = crate::identity::caller_all_ranges()?;
    distinct_ids(
        (cfg.service_uid, cfg.service_gid),
        (operator, &groups),
        &ranges,
        workload,
    )?;
    let socket = admission::shared_socket(&cfg);
    let none = |why: &dyn std::fmt::Display| {
        format!(
            "--profile observed-native needs the installed observer service, and none answers on {} ({why})",
            socket.display()
        )
    };
    let shared = cfg.shared_dir();
    if matches!(std::fs::symlink_metadata(&shared), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(none(&format!("{} does not exist", shared.display())));
    }
    let socket_dir = service_dir(&shared, cfg.service_uid, SERVICE_DIR_MODE)?;
    let reports = service_dir(&cfg.reports_dir(), cfg.service_uid, SERVICE_DIR_MODE)?;
    let entry = openat(
        socket_dir.as_fd(),
        OsStr::new(admission::SOCKET),
        libc::O_PATH,
    )
    .map_err(|e| none(&unopened(&socket, &e)))?;
    let st = fstat(entry.as_fd()).map_err(|e| none(&unopened(&socket, &e)))?;
    if kind(&st) != libc::S_IFSOCK || st.st_uid != cfg.service_uid {
        return Err(format!(
            "{} is not a socket of the service UID {}",
            socket.display(),
            cfg.service_uid
        ));
    }
    // The second layer, before anything is asked of the service.
    let second_layer = second_layer(
        &std::fs::read_to_string(crate::observer::load::LSM_LIST).unwrap_or_default(),
        || std::fs::read("/proc/self/attr/apparmor/current"),
    )?;
    let service = Service {
        second_layer,
        socket: socket.clone(),
        socket_dir: Arc::new(socket_dir),
        reports_dir: cfg.reports_dir(),
        reports: Arc::new(reports),
        uid: cfg.service_uid,
        gid: cfg.service_gid,
        ranges,
    };
    let stream = connect(&service).map_err(|e| none(&e))?;
    check_peer(&stream, operator, service.uid, service.gid)?;
    drop(stream);
    let lsm = std::fs::read_to_string(crate::observer::load::LSM_LIST).unwrap_or_default();
    if !lsm_has_bpf(&lsm) {
        return Err(format!(
            "bpf is not in the kernel's LSM list ({}), so the observer's guard would never run",
            lsm.trim()
        ));
    }
    check_pins()?;
    Ok(service)
}

/// The launcher's standard streams, held for the run's whole life.
///
/// What they grant the run (comment 1 of bn-1szh): a stream that is a
/// regular file is granted by its identity alone ([`PlaceKind::Held`]),
/// which is safe only while it cannot be freed and its inode number given
/// to another file; so the launcher keeps a descriptor of each open until
/// the run's verdict is read. A stream on a device node is granted by its
/// device number, except a packet device or a character device whose
/// driver cannot be named, which is refused, as `check_stdio` refuses it
/// before (bn-1zpi): its number would grant every descriptor of the
/// device in the run. A pipe or socket needs no grant: bytes through one
/// change no file.
#[derive(Debug)]
pub struct Held {
    fds: Vec<OwnedFd>,
    grants: Vec<Grant>,
    /// What each is, for the operator: one per grant.
    labels: Vec<String>,
}

impl Held {
    /// Holds copies of `fds`, each with the right `what` says (`true`:
    /// written, `false`: read).
    ///
    /// # Errors
    ///
    /// When a descriptor cannot be copied or read, or is a packet device or
    /// a character device whose driver cannot be named.
    pub fn of(fds: &[(BorrowedFd<'_>, bool)]) -> Result<Self, String> {
        let mut held = Self {
            fds: Vec::new(),
            grants: Vec::new(),
            labels: Vec::new(),
        };
        for &(fd, written) in fds {
            let copy = fd
                .try_clone_to_owned()
                .map_err(|e| format!("cannot hold the standard stream {}: {e}", fd.as_raw_fd()))?;
            // The copy's object, which this value keeps open.
            let st = nix::sys::stat::fstat(copy.as_fd())
                .map_err(|e| format!("cannot read the standard stream {}: {e}", fd.as_raw_fd()))?;
            let access = if written { Access::WRITE } else { Access::READ };
            if let Some(why) = crate::packet_device::stream_refusal(
                &format!("the standard stream {}", fd.as_raw_fd()),
                copy.as_fd(),
            ) {
                return Err(why);
            }
            let grant = match st.st_mode & libc::S_IFMT {
                libc::S_IFREG => Some(Grant {
                    kind: PlaceKind::Held,
                    access,
                    identity: Identity::Held(held_object(copy.as_fd()).map_err(|e| {
                        format!(
                            "the standard stream {} is a regular file {e}; give the command its stream through a pipe instead",
                            fd.as_raw_fd()
                        )
                    })?),
                }),
                libc::S_IFCHR | libc::S_IFBLK => Some(Grant {
                    kind: PlaceKind::Devices,
                    access,
                    identity: Identity::Device(st.st_rdev),
                }),
                _ => None,
            };
            if let Some(g) = grant {
                held.grants.push(g);
                held.fds.push(copy);
                held.labels
                    .push(format!("the standard stream {}", fd.as_raw_fd()));
            }
        }
        Ok(held)
    }

    /// The launcher's own standard input (read), output and error
    /// (written).
    ///
    /// # Errors
    ///
    /// As [`Held::of`].
    pub fn stdio() -> Result<Self, String> {
        let (i, o, e) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
        Self::of(&[(i.as_fd(), false), (o.as_fd(), true), (e.as_fd(), true)])
    }

    /// Holds this binary's own file too, granted to read and execute by its
    /// identity alone, for the `--fixture` helper, which X starts from
    /// `/proc/self/exe` (bn-2e1v, review F6): that file is the launcher's,
    /// reached through the launcher's mount, which no place of the run's
    /// policy names, so its exec was judged a violation and every observed
    /// run with a fixture read `violated`. The grant names that one inode,
    /// held open (and executing) for the run's whole life.
    ///
    /// # Errors
    ///
    /// When `/proc/self/exe` cannot be opened or read.
    pub fn with_own_exe(mut self) -> Result<Self, String> {
        let exe = std::fs::File::open("/proc/self/exe")
            .map_err(|e| format!("cannot hold this playpen's own file: {e}"))?;
        let object = held_object(exe.as_fd()).map_err(|e| {
            format!(
                "this playpen's own file, which the --fixture helper runs, is a file {e}; run a playpen installed on another filesystem"
            )
        })?;
        self.grants.push(Grant {
            kind: PlaceKind::Held,
            access: Access::READ_EXEC,
            identity: Identity::Held(object),
        });
        self.fds.push(exe.into());
        self.labels.push("this playpen's own file".to_owned());
        Ok(self)
    }

    /// Holds the pass broker's run socket at `path` too (bn-285i): the
    /// command may connect to it, granted by the socket file's identity,
    /// which is what the sensor names a stream's peer by (the root reaches
    /// it through a bind mount the peer is not named by). Held here, as the
    /// other objects granted by their identity are, so that its name is
    /// checked again at the run's end ([`Held::renamed`], bn-3ckf).
    ///
    /// # Errors
    ///
    /// When the socket cannot be read, or is not a socket, or is a file
    /// that cannot be granted by its identity.
    pub fn with_broker_socket(mut self, path: &Path) -> Result<Self, String> {
        let fail = |e: &dyn std::fmt::Display| {
            format!(
                "cannot read the pass broker's socket {}: {e}",
                path.display()
            )
        };
        let fd = open_at(path, libc::O_PATH).map_err(|e| fail(&e))?;
        let st = nix::sys::stat::fstat(fd.as_fd()).map_err(|e| fail(&e))?;
        if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            return Err(format!("{} is not a socket", path.display()));
        }
        let object = held_object(fd.as_fd()).map_err(|e| {
            format!(
                "the pass broker's socket {} is a file {e}; set XDG_RUNTIME_DIR to a directory on tmpfs",
                path.display()
            )
        })?;
        self.grants.push(Grant {
            kind: PlaceKind::Held,
            access: Access::CONNECT,
            identity: Identity::Held(object),
        });
        self.fds.push(fd);
        self.labels
            .push(format!("the pass broker's socket {}", path.display()));
        Ok(self)
    }

    /// Each object granted by its identity whose name, as the sensor names
    /// it, is no longer the one granted, said for the operator; empty when
    /// every one is. Asked once the run's verdict is read (bn-3ckf,
    /// independent review F1 of 653f5446): btrfs frees a subvolume's device
    /// when the subvolume is deleted, even while a file in it is held, and
    /// a later subvolume can be given it; the name carries the subvolume's
    /// ID, which is not given again, and this is the second check. A file
    /// whose subvolume was deleted is named by no name (its device reads
    /// 0), so whatever the run wrote under the name granted is not known to
    /// be that file.
    #[must_use]
    pub fn renamed(&self) -> Vec<String> {
        self.fds
            .iter()
            .zip(&self.grants)
            .zip(&self.labels)
            .filter_map(|((fd, g), label)| {
                let Identity::Held(granted) = g.identity else {
                    return None;
                };
                let was = format!("device {:#x} inode {}", granted.sb, granted.ino);
                match held_object(fd.as_fd()) {
                    Ok(now) if now == granted => None,
                    Ok(now) => Some(format!(
                        "{label}, granted as {was}, is now named device {:#x} inode {}",
                        now.sb, now.ino
                    )),
                    Err(e) => Some(format!("{label}, granted as {was}, is now a file {e}")),
                }
            })
            .collect()
    }

    /// What the held objects grant.
    #[must_use]
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    /// The descriptors held, one per grant.
    #[must_use]
    pub fn fds(&self) -> Vec<BorrowedFd<'_>> {
        self.fds.iter().map(AsFd::as_fd).collect()
    }
}

/// The object open at `fd` as the sensor's records name it, for a grant
/// by its identity alone: its superblock's device
/// ([`crate::observer::journal::sensor_name`]) and its inode number.
///
/// On btrfs, when the sensor reads subvolumes, that is the subvolume's
/// device, `st_dev` (bn-3ckf). Where the name does not name one file
/// ([`SensorName::repeats`]: a btrfs subvolume on a kernel whose BTF lacks
/// btrfs's types, whose inode numbers then repeat in every other subvolume
/// of the btrfs, or a lower file of an overlay on two filesystems), a grant
/// by it would also grant every other file with that number there, and the
/// judge would read a run's write to one of them clean (review th-3zfmja of
/// cr-3okm7o; bn-3ckf's guest case, with this refusal planted out). So such
/// an object is refused: the error completes "… is a file" and says why
/// (plan 14.30).
///
/// [`SensorName::repeats`]: crate::observer::journal::SensorName::repeats
fn held_object(fd: BorrowedFd<'_>) -> Result<ObjectId, String> {
    let name = crate::observer::journal::sensor_name(fd)
        .map_err(|e| format!("that the observer cannot name ({e})"))?;
    held_name(&name)
}

/// [`held_object`] of the name the sensor gives a file.
fn held_name(name: &crate::observer::journal::SensorName) -> Result<ObjectId, String> {
    if name.repeats() {
        return Err(format!(
            "on a filesystem whose inode numbers repeat under one superblock ({}: st_dev {:#x}, superblock {:#x}), where the observer cannot grant one file by its identity",
            name.why_repeats(),
            name.st_dev,
            name.dev
        ));
    }
    Ok(ObjectId {
        sb: name.dev,
        ino: name.ino,
    })
}

/// The grant of every anonymous inode, by its one superblock.
///
/// The run's own eventfd, signalfd, timerfd and inotify descriptors live
/// on the kernel's one internal
/// `anon_inodefs`, which no path reaches, so reading and writing them
/// reads and changes no file. The guest run found the run's init reading
/// its signalfd judged an out-of-policy read without it (bn-1szh). Its
/// superblock is the device of an eventfd made here.
///
/// # Errors
///
/// When no eventfd can be made or read.
pub fn anonymous_grant() -> Result<Grant, String> {
    // SAFETY: eventfd with integer arguments; the result is checked.
    let raw = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC) };
    if raw < 0 {
        return Err(format!(
            "cannot make an eventfd: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor this process owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let st =
        nix::sys::stat::fstat(fd.as_fd()).map_err(|e| format!("cannot read an eventfd: {e}"))?;
    if st.st_dev == 0 || st.st_mode & libc::S_IFMT != 0 {
        return Err(format!(
            "an eventfd is not an anonymous inode here (device {}, mode {:o})",
            st.st_dev, st.st_mode
        ));
    }
    Ok(Grant {
        kind: PlaceKind::RunFilesystem,
        access: Access::READ_WRITE,
        identity: Identity::Superblock(st.st_dev),
    })
}

/// A run the service enrolled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// The run's id.
    pub run: RunId,
    /// Its sensor slot.
    pub slot: u64,
    /// The sensor's epoch.
    pub epoch: u64,
    /// The policy's digest.
    pub policy: String,
}

/// A memfd holding `bytes`, sealed against writes, growth, shrinking and
/// further seals: what the service takes as a policy.
///
/// # Errors
///
/// When the memfd cannot be made, written or sealed.
pub fn sealed(bytes: &[u8]) -> Result<OwnedFd, String> {
    // SAFETY: memfd_create takes a NUL-terminated name.
    let fd = unsafe {
        libc::memfd_create(
            c"playpen-policy".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot make the policy's memfd: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor this process owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut f = std::fs::File::from(fd);
    std::io::Write::write_all(&mut f, bytes)
        .map_err(|e| format!("cannot write the policy's memfd: {e}"))?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    // SAFETY: F_ADD_SEALS on a live memfd.
    if unsafe { libc::fcntl(f.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
        return Err(format!(
            "cannot seal the policy's memfd: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(OwnedFd::from(f))
}

fn open_at(path: &Path, flags: libc::c_int) -> Result<OwnedFd, String> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| format!("{} holds a NUL byte", path.display()))?;
    // SAFETY: open with a NUL-terminated path; checked.
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "cannot open {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor this process owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The launcher's end of an enrolled run's `ENROLL` connection.
///
/// The service keeps it open (bn-1yt3): when the kernel refuses the service's own
/// write to the run's `cgroup.freeze` or `cgroup.kill`, the service asks
/// the launcher to write it ([`admission::launcher_request`]), and the
/// launcher answers with its own write's errno.
#[derive(Debug)]
pub struct Link {
    stream: UnixStream,
    /// The run's `cgroup.freeze` and `cgroup.kill`, opened for writing at
    /// enrollment (the descriptors the service was passed copies of).
    freeze: std::fs::File,
    kill: std::fs::File,
    got: Vec<u8>,
    /// The requests answered, each with its errno.
    pub answered: Vec<(Ask, i32)>,
    /// The service said it is ending the run, and why
    /// ([`admission::launcher_notice`]).
    pub responding: Option<crate::observer::respond::Ending>,
}

impl Link {
    /// The connection, to poll for reading.
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.stream.as_fd()
    }

    /// Reads everything the service has sent, without waiting, and answers
    /// each request; `false` once the connection is closed or broken (the
    /// run has concluded, or the service is gone), or the service sent
    /// something else.
    pub fn serve(&mut self) -> bool {
        use std::io::Read as _;
        loop {
            let mut b = [0_u8; 64];
            match (&self.stream).read(&mut b) {
                Ok(0) => return false,
                Ok(n) => {
                    self.got.extend_from_slice(&b[..n]);
                    if !self.answer() {
                        return false;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return e.kind() == std::io::ErrorKind::WouldBlock,
            }
        }
    }

    /// Answers each whole line received; `false` on one that is not a
    /// request or notice, or a line longer than any.
    fn answer(&mut self) -> bool {
        use std::io::Write as _;
        while let Some(end) = self.got.iter().position(|&c| c == b'\n') {
            let line: Vec<u8> = self.got.drain(..=end).collect();
            let what = match admission::parse_launcher_request(&line[..end]) {
                Some(admission::ToLauncher::Ask(what)) => what,
                Some(admission::ToLauncher::Responding(why)) => {
                    self.responding = Some(why);
                    continue;
                }
                None => return false,
            };
            let mut file = match what {
                Ask::Freeze => &self.freeze,
                Ask::Kill => &self.kill,
            };
            let errno = match file.write(b"1") {
                Ok(1) => 0,
                Ok(_) => libc::EIO,
                Err(e) => e.raw_os_error().unwrap_or(libc::EIO),
            };
            self.answered.push((what, errno));
            if (&self.stream)
                .write_all(admission::launcher_answer(what, errno).as_bytes())
                .is_err()
            {
                return false;
            }
        }
        self.got.len() <= 64
    }
}

/// A helper (the pass broker, bn-285i) held in a group stop for its
/// registration.
///
/// `SIGSTOP` goes through its pidfd, then `waitid` until the
/// kernel reports the whole group stopped, so no thread of it is being
/// made while the service lists and marks its threads, which it refuses
/// otherwise (review F2 of bn-285i). Dropping it sends `SIGCONT`.
pub struct HelperStop<'a> {
    pidfd: BorrowedFd<'a>,
}

impl<'a> HelperStop<'a> {
    /// Stops the helper, this process's child, whose pidfd is `pidfd`, and
    /// waits for its group stop.
    ///
    /// # Errors
    ///
    /// When the signal cannot be sent, or the helper ended instead.
    pub fn new(pidfd: BorrowedFd<'a>) -> Result<Self, String> {
        signal_pidfd(pidfd, libc::SIGSTOP)
            .map_err(|e| format!("cannot stop the pass broker to enroll it: {e}"))?;
        // Continued from here on, whatever happens below.
        let stop = Self { pidfd };
        loop {
            // SAFETY: waitid fills a zeroed siginfo_t; WNOWAIT leaves the
            // report for the broker's reaper.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            #[expect(
                clippy::disallowed_methods,
                reason = "NOT bounded: a broker thread stuck reading the pass on a filesystem that stopped answering never stops, and this waits for it (bn-1nil's independent review, finding 5)"
            )]
            // SAFETY: a live pidfd of a child and a live siginfo_t.
            let r = unsafe {
                libc::waitid(
                    libc::P_PIDFD,
                    libc::id_t::try_from(pidfd.as_raw_fd()).unwrap_or(0),
                    &raw mut info,
                    libc::WSTOPPED | libc::WEXITED | libc::WNOWAIT,
                )
            };
            if r != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("cannot wait for the pass broker to stop: {e}"));
            }
            return match info.si_code {
                libc::CLD_STOPPED => Ok(stop),
                _ => Err("the pass broker ended before it could be enrolled".into()),
            };
        }
    }
}

impl Drop for HelperStop<'_> {
    fn drop(&mut self) {
        let _ = signal_pidfd(self.pidfd, libc::SIGCONT);
    }
}

/// Sends `sig` to the process whose pidfd is `pidfd`.
fn signal_pidfd(pidfd: BorrowedFd<'_>, sig: i32) -> std::io::Result<()> {
    // SAFETY: pidfd_send_signal with a live pidfd, no siginfo and no flags.
    let r = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Enrolls the run whose root (I, parked) is `root` with `service`.
///
/// The run is in the cgroup directory `cgroup`, under `doc`. Returns what
/// the service answered, and the connection, which the service keeps open
/// for its requests ([`Link`]). The caller releases the root only on `Ok`.
///
/// # Errors
///
/// One sentence on why the run was not enrolled: the root is then the
/// caller's to end.
pub fn enroll(
    service: &Service,
    label: &str,
    root: BorrowedFd<'_>,
    cgroup: &Path,
    doc: &PolicyDoc,
    helper: Option<BorrowedFd<'_>>,
) -> Result<(Enrolled, Link), String> {
    let operator = nix::unistd::getuid().as_raw();
    let text = doc.encode();
    let digest = policy::digest(text.as_bytes());
    let memfd = sealed(text.as_bytes())?;
    let dir = open_at(cgroup, libc::O_PATH | libc::O_DIRECTORY)?;
    let freeze = open_at(&cgroup.join("cgroup.freeze"), libc::O_WRONLY)?;
    let kill = open_at(&cgroup.join("cgroup.kill"), libc::O_WRONLY)?;
    let stream = connect(service).map_err(|e| {
        format!(
            "the observer service no longer answers on {} ({e})",
            service.socket.display()
        )
    })?;
    check_peer(&stream, operator, service.uid, service.gid)?;
    stream
        .set_read_timeout(Some(REPLY_WAIT))
        .map_err(|e| format!("cannot bound the wait for the observer service: {e}"))?;
    // The broker is held in a group stop while the service marks its
    // threads, so none is being made (review F2 of bn-285i); it continues
    // when this drops, whatever the reply.
    let _stopped = helper.map(HelperStop::new).transpose()?;
    let reply = admission::enroll(
        &stream,
        label,
        &digest,
        EnrollFds {
            root,
            cgroup: dir.as_fd(),
            freeze: freeze.as_fd(),
            kill: kill.as_fd(),
            policy: memfd.as_fd(),
            helper,
        },
    )
    .map_err(|e| format!("the observer service did not enroll the run: {e}"))?;
    let expected = expected_lsm()?;
    match reply {
        Reply::Enrolled {
            run,
            slot,
            epoch,
            lsm,
        } => {
            if lsm < expected {
                return Err(format!(
                    "the observer service has {lsm} of the sensor's {expected} LSM programs attached, so its guard is not whole"
                ));
            }
            stream
                .set_nonblocking(true)
                .map_err(|e| format!("cannot keep the observer service's connection: {e}"))?;
            Ok((
                Enrolled {
                    run,
                    slot,
                    epoch,
                    policy: digest,
                },
                Link {
                    stream,
                    freeze: std::fs::File::from(freeze),
                    kill: std::fs::File::from(kill),
                    got: Vec::new(),
                    answered: Vec::new(),
                    responding: None,
                },
            ))
        }
        Reply::Admitted { .. } => Err(
            "the observer service admitted the run without enrolling its policy and cgroup".into(),
        ),
        Reply::Refused(why) => Err(format!("the observer service refused the run: {why}")),
    }
}

/// What the pass broker may spend on under `observed-native` (bn-285i).
///
/// The destinations of `pass`, the pass as the run started, one rule for
/// each port range, and whether a debit may check no target. The observer
/// judges the broker's ledger lines by it ([`crate::observer::judge::Spend`]).
#[must_use]
pub fn spend_of(pass: &hallpass::Pass) -> crate::observer::judge::Spend {
    use crate::approval::Proto;
    let rules = pass
        .destinations
        .iter()
        .flat_map(|d| {
            let proto = match d.protocol {
                hallpass::Protocol::Tcp => Proto::Tcp,
                hallpass::Protocol::Udp => Proto::Udp,
            };
            let names: Vec<String> = d.names.iter().map(|n| n.as_str().to_owned()).collect();
            d.ports
                .normalized_ranges()
                .into_iter()
                .map(move |(first, last)| crate::observer::judge::SpendRule {
                    proto,
                    addr: d.network.addr(),
                    prefix: d.network.prefix(),
                    first,
                    last,
                    names: names.clone(),
                })
        })
        .collect();
    crate::observer::judge::Spend {
        rules,
        untargeted: !pass.require_target,
    }
}

/// A run's verdict, as the service wrote it from the run's journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// `clean`, `violated` or `incomplete`.
    pub class: String,
    /// The violations found.
    pub findings: u64,
    /// Why the run is incomplete; empty unless it is.
    pub reasons: Vec<String>,
    /// The response's steps, each `RESPONSE` line's words after the run
    /// (bn-1yt3).
    pub response: Vec<String>,
    /// The verdict's lines as the service wrote them, from `VERDICT` on.
    pub lines: Vec<String>,
}

/// Parses a verdict file the service wrote for `e`.
///
/// # Errors
///
/// When it is not one, or names another run, epoch or policy.
pub fn parse_verdict(text: &str, e: &Enrolled) -> Result<Verdict, String> {
    let mut lines = text.lines();
    if lines.next() != Some(admission::VERDICT_MAGIC) {
        return Err("the verdict file does not begin as one".into());
    }
    if lines.next() != Some(format!("epoch {:016x}", e.epoch).as_str()) {
        return Err("the verdict file names another epoch".into());
    }
    if lines.next() != Some(format!("policy {}", e.policy).as_str()) {
        return Err("the verdict file names another policy".into());
    }
    let rest: Vec<String> = lines.map(str::to_owned).collect();
    let head = rest.first().ok_or("the verdict file has no VERDICT line")?;
    let mut class = None;
    let mut findings = None;
    let mut reasons = Vec::new();
    let mut run_ok = false;
    for w in head.split(' ') {
        if let Some(r) = w.strip_prefix("run=") {
            run_ok = r == e.run.to_string();
        } else if let Some(c) = w.strip_prefix("class=") {
            class = Some(c.to_owned());
        } else if let Some(n) = w.strip_prefix("findings=") {
            findings = n.parse().ok();
        } else if let Some(r) = w.strip_prefix("reasons=")
            && r != "-"
        {
            reasons = r.split(',').map(str::to_owned).collect();
        }
    }
    if !head.starts_with("VERDICT ") || !run_ok {
        return Err("the verdict file's VERDICT line names another run".into());
    }
    let class = class.ok_or("the VERDICT line has no class")?;
    if !matches!(class.as_str(), "clean" | "violated" | "incomplete") {
        return Err(format!("the VERDICT line's class {class:?} is not one"));
    }
    let prefix = format!("RESPONSE run={} ", e.run);
    let response = rest
        .iter()
        .filter_map(|l| l.strip_prefix(&prefix).map(str::to_owned))
        .collect();
    Ok(Verdict {
        class,
        findings: findings.ok_or("the VERDICT line has no findings count")?,
        reasons,
        response,
        lines: rest,
    })
}

/// Waits up to `wait` for the verdict the service writes when run `e` has
/// closed, and reads it.
///
/// It is opened beneath the reports directory [`preflight`]
/// checked and holds, without following a symbolic link, it must be a
/// regular file of the service's UID that no one else can write.
///
/// # Errors
///
/// When none comes in time or it is not usable.
pub fn read_verdict(service: &Service, e: &Enrolled, wait: Duration) -> Result<Verdict, String> {
    use std::io::Read as _;
    let path = admission::verdict_path(&service.reports_dir, e.run);
    let name = path.file_name().unwrap_or_default().to_owned();
    let until = Instant::now() + wait;
    loop {
        match openat(
            service.reports.as_fd(),
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK,
        ) {
            Ok(fd) => {
                let st = fstat(fd.as_fd()).map_err(|err| unopened(&path, &err))?;
                if kind(&st) != libc::S_IFREG || st.st_uid != service.uid || st.st_mode & 0o022 != 0
                {
                    return Err(format!(
                        "{} is not a file only the observer service can write",
                        path.display()
                    ));
                }
                let mut text = String::new();
                std::fs::File::from(fd)
                    .read_to_string(&mut text)
                    .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
                return parse_verdict(&text, e);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "the verdict cannot be read: {}",
                    unopened(&path, &err)
                ));
            }
        }
        if Instant::now() >= until {
            return Err(format!(
                "the observer service wrote no verdict for run {} within {} s",
                e.run,
                wait.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt as _;

    /// With `AppArmor` enabled the launcher must run under `playpen`, or
    /// nothing is run; with it not enabled the guard stands alone, said in
    /// the report (review of bn-2e1v, F2).
    #[test]
    fn apparmor_enabled_needs_the_launcher_under_playpen() {
        let on = "capability,landlock,lockdown,yama,apparmor,bpf\n";
        let off = "capability,landlock,lockdown,yama,bpf\n";
        let never = || -> std::io::Result<Vec<u8>> { panic!("the label is not read") };
        assert_eq!(second_layer(off, never), Ok(SecondLayer::NotEnabled));
        assert_eq!(second_layer("", never), Ok(SecondLayer::NotEnabled));
        for label in [
            &b"playpen (enforce)\n"[..],
            b"foo//&playpen (enforce)\n",
            b"playpen//&playpen//command (enforce)\n",
        ] {
            assert_eq!(
                second_layer(on, || Ok(label.to_vec())),
                Ok(SecondLayer::AppArmor),
                "{}",
                String::from_utf8_lossy(label)
            );
        }
        // Not enforcing (review th-2anr8k of bn-2e1v).
        for label in [
            &b"playpen (complain)\n"[..],
            b"foo (enforce)//&playpen (complain)\n",
        ] {
            let r = second_layer(on, || Ok(label.to_vec()));
            assert!(
                r.as_ref().is_err_and(|e| e.contains("not enforcing")),
                "{}: {r:?}",
                String::from_utf8_lossy(label)
            );
        }
        for label in [
            &b"unconfined\n"[..],
            b"foo (enforce)\n",
            b"playpenx (enforce)\n",
        ] {
            let r = second_layer(on, || Ok(label.to_vec()));
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("does not run under its profile playpen")),
                "{}: {r:?}",
                String::from_utf8_lossy(label)
            );
        }
        let r = second_layer(on, || Err(std::io::Error::from_raw_os_error(libc::EACCES)));
        assert!(r.is_err(), "{r:?}");
        assert_eq!(
            SecondLayer::NotEnabled.report(),
            "none: apparmor is not enabled on this host, the guard stands alone"
        );
    }

    #[test]
    fn the_lsm_list_must_hold_bpf() {
        assert!(lsm_has_bpf("capability,landlock,lockdown,yama,bpf\n"));
        assert!(!lsm_has_bpf("capability,landlock,lockdown,yama,apparmor"));
        assert!(!lsm_has_bpf("capability,bpfx"));
        assert!(!lsm_has_bpf(""));
    }

    fn status(uids: &str) -> String {
        format!("Name:\tplaypen\nPid:\t9\nUid:\t{uids}\nGid:\t0\t0\t0\t0\n")
    }

    /// A listener as root, as the operator, as another UID than the
    /// configured one, or with mixed UIDs is refused; the configured
    /// service UID is taken.
    #[test]
    fn only_the_configured_service_uid_is_the_service() {
        assert_eq!(
            service_uid(&status("990\t990\t990\t990"), 1000, 990),
            Ok(990)
        );
        let root = service_uid(&status("0\t0\t0\t0"), 1000, 990).expect_err("refused");
        assert!(root.contains("runs as root"), "{root}");
        let own = service_uid(&status("1000\t1000\t1000\t1000"), 1000, 1000).expect_err("refused");
        assert!(own.contains("your own UID"), "{own}");
        let other = service_uid(&status("991\t991\t991\t991"), 1000, 990).expect_err("refused");
        assert!(other.contains("not as the configured"), "{other}");
        assert!(service_uid(&status("990\t0\t990\t990"), 1000, 990).is_err());
        assert!(service_uid("Name:\tx\n", 1000, 990).is_err());
    }

    /// Comment 1 of bn-1szh: a standard stream that is a regular file is
    /// granted by its identity alone, so the launcher holds it open for
    /// the run's whole life. The grant names the object the held copy
    /// keeps open, which stays open while the value lives, after the
    /// caller's descriptor is closed and the file unlinked; a pipe is
    /// granted nothing and not held.
    /// A listener's GIDs must all be the configured service GID too.
    #[test]
    fn the_listener_runs_with_the_configured_service_gid() {
        let status = |g: &str| format!("Uid:\t990\t990\t990\t990\nGid:\t{g}\n");
        assert_eq!(
            service_ids(&status("991\t991\t991\t991"), 1000, 990, 991),
            Ok(())
        );
        let other =
            service_ids(&status("1000\t1000\t1000\t1000"), 1000, 990, 991).expect_err("refused");
        assert!(
            other.contains("not as the configured service GID 991"),
            "{other}"
        );
        let mixed = service_ids(&status("991\t991\t0\t991"), 1000, 990, 991).expect_err("refused");
        assert!(mixed.contains("differ"), "{mixed}");
    }

    /// The service's UID and GID are refused when root's, the operator's
    /// (or one of its groups), the command's, or in one of the operator's
    /// subordinate ranges; other IDs are taken.
    #[test]
    fn the_service_ids_are_none_the_operator_controls() {
        let ranges: Ranges = (
            vec![(100_000, 65_536), (300_000, 10)],
            vec![(100_000, 65_536)],
        );
        let groups = [1000, 27];
        let op = (1000, &groups[..]);
        let work = Some((165_535, 165_535));
        let refused = |svc: (u32, u32), w: Option<(u32, u32)>, want: &str| {
            let e = distinct_ids(svc, op, &ranges, w).expect_err(want);
            assert!(e.contains(want), "{want:?} not in {e:?}");
        };
        assert_eq!(distinct_ids((990, 991), op, &ranges, work), Ok(()));
        assert_eq!(distinct_ids((165_536, 99_999), op, &ranges, None), Ok(()));
        refused((0, 991), work, "UID is root's");
        refused((990, 0), work, "GID is root's");
        refused((1000, 991), work, "UID 1000 is yours");
        refused((990, 27), work, "GID 27 is yours");
        refused((990, 1000), work, "GID 1000 is yours");
        refused(
            (165_535, 991),
            work,
            "UID 165535 is the UID the command would run as",
        );
        refused(
            (990, 165_535),
            work,
            "GID 165535 is the GID the command would run as",
        );
        refused(
            (100_000, 991),
            None,
            "UID 100000 is in your subordinate range 100000-165535 (/etc/subuid)",
        );
        refused(
            (300_009, 991),
            None,
            "UID 300009 is in your subordinate range 300000-300009",
        );
        refused(
            (990, 120_000),
            None,
            "GID 120000 is in your subordinate range 100000-165535 (/etc/subgid)",
        );
    }

    /// A file of root's in directories of root's is read; one beneath a
    /// symbolic link, or in a directory of another UID's, or one that
    /// group or others can write, is refused, as is a service directory
    /// of the wrong owner or mode.
    #[test]
    fn only_a_root_owned_path_without_links_is_trusted() {
        let passwd = trusted_config(Path::new("/etc/passwd")).expect("/etc/passwd is root's");
        assert!(passwd.contains("root:"), "{passwd}");
        let link = trusted_config(Path::new("/proc/self/status")).expect_err("through a link");
        assert_eq!(link, "/proc/self is a symbolic link");
        let tmp = std::env::temp_dir().join(format!("playpen-observed-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("mkdir");
        let mine = tmp.join("observer.conf");
        std::fs::write(&mine, "service_uid=990\n").expect("write");
        let e = trusted_config(&mine).expect_err("not root's");
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            e.contains("can be written by its group or others") || e.contains("not root"),
            "{e}"
        );
        let e = root_dirs(Path::new("/tmp")).expect_err("sticky and world-writable");
        assert!(
            e.contains("/tmp can be written by its group or others"),
            "{e}"
        );
        let e = root_dirs(Path::new("/etc/../tmp")).expect_err("dot-dot");
        assert!(e.contains("holds `.` or `..`"), "{e}");
        let e = service_dir(Path::new("/etc"), 990, SERVICE_DIR_MODE).expect_err("root's");
        assert!(e.contains("/etc is owned by UID 0"), "{e}");
        assert!(service_dir(Path::new("/etc"), 0, SERVICE_DIR_MODE).is_ok());
        let e = service_dir(Path::new("/etc"), 0, 0o700).expect_err("mode");
        assert!(e.contains("not by the service UID 0 with mode 700"), "{e}");
    }

    #[test]
    fn regular_file_streams_are_held_open_and_granted_by_identity() {
        let dir = std::env::temp_dir().join(format!("playpen-held-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let path = dir.join("out");
        let file = std::fs::File::create(&path).unwrap_or_else(|e| panic!("{e}"));
        let (r, w) =
            nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
        let held =
            Held::of(&[(file.as_fd(), true), (r.as_fd(), false)]).unwrap_or_else(|e| panic!("{e}"));
        let m = std::fs::metadata(&path).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            held.grants(),
            [Grant {
                kind: PlaceKind::Held,
                access: Access::WRITE,
                identity: Identity::Held(ObjectId {
                    sb: m.dev(),
                    ino: m.ino()
                }),
            }]
        );
        assert_eq!(held.fds().len(), 1);
        // The caller's descriptor and the file's name go; the held copy
        // keeps the inode.
        drop(file);
        std::fs::remove_file(&path).unwrap_or_else(|e| panic!("{e}"));
        let st = nix::sys::stat::fstat(held.fds()[0]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((st.st_dev, st.st_ino), (m.dev(), m.ino()));
        assert_eq!(st.st_nlink, 0, "unlinked, still open");
        drop(held);
        drop((r, w));
        let _ = std::fs::remove_dir(&dir);
    }

    /// A device-node stream is granted by its number, but a packet device
    /// is refused, so its number never grants the run its other
    /// descriptors (bn-1zpi): `/dev/null` is granted, `/dev/net/tun` (opened
    /// `O_PATH`, which opens no driver) refused.
    #[test]
    fn a_packet_device_stream_is_refused_not_granted() {
        let null = std::fs::File::open("/dev/null").unwrap_or_else(|e| panic!("{e}"));
        let held = Held::of(&[(null.as_fd(), true)]).unwrap_or_else(|e| panic!("{e}"));
        let rdev = std::fs::metadata("/dev/null")
            .unwrap_or_else(|e| panic!("{e}"))
            .rdev();
        assert_eq!(held.grants().len(), 1);
        assert_eq!(held.grants()[0].identity, Identity::Device(rdev));
        // SAFETY: open of a NUL-terminated path.
        let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            eprintln!("no /dev/net/tun on this host");
            return;
        }
        // SAFETY: the descriptor just opened, owned once.
        let tun = unsafe { OwnedFd::from_raw_fd(fd) };
        let e = Held::of(&[(null.as_fd(), true), (tun.as_fd(), true)])
            .expect_err("a tun stream granted");
        assert!(e.contains("/dev/net/tun (character device 10:200"), "{e}");
    }

    /// bn-3ckf: a held grant of a file on one btrfs subvolume never names
    /// the sensor's key of its same-numbered twin in another, whichever of
    /// the sensor and this process has btrfs's types in its kernel BTF.
    /// `a/out` and `b/twin` are inode 257 of subvolumes 256 and 257, of
    /// devices 0x21 and 0x22, of a btrfs whose superblock is 0x1f; `c/twin`
    /// is inode 257 of subvolume 258, made after `a` was deleted and given
    /// its device 0x21 (independent review F1 of 653f5446). The sensor
    /// names a twin (ID << 32 | device, 257) with the types, (0x1f, 257)
    /// without; this process names
    /// a/out by [`journal::name_from`] with or without them, and the grant
    /// is [`held_name`]'s. With both, the grant is a/out's own key; with
    /// neither, it is refused and says why; mixed, it matches nothing or is
    /// refused. Plant: `held_name` without its refusal grants (0x1f, 257),
    /// the twin's key, when neither has the types.
    ///
    /// [`journal::name_from`]: crate::observer::journal::name_from
    #[test]
    fn no_held_grant_on_btrfs_names_a_twin_whichever_side_lacks_the_types() {
        use crate::observer::journal::{BTRFS_SUPER_MAGIC, name_from};
        let sb = 0x1f;
        let sensor_key = |dev: u64, id: u64, types: bool| ObjectId {
            sb: if types { id << 32 | dev } else { sb },
            ino: 257,
        };
        for here in [true, false] {
            let name = name_from(
                (0x21, 257),
                BTRFS_SUPER_MAGIC,
                || Ok(here),
                || Ok(256),
                || Ok(sb),
            )
            .unwrap_or_else(|e| panic!("{e}"));
            let grant = held_name(&name);
            for sensor in [true, false] {
                for (twin, dev, id) in [("b/twin", 0x22, 257), ("c/twin", 0x21, 258)] {
                    if let Ok(g) = &grant {
                        assert_ne!(
                            *g,
                            sensor_key(dev, id, sensor),
                            "here {here}, sensor {sensor}: a/out's grant names {twin}"
                        );
                    }
                }
            }
            if here {
                assert_eq!(grant, Ok(sensor_key(0x21, 256, true)));
            } else {
                let e = grant.expect_err("granted by a repeating name");
                assert!(e.contains("BTF has no btrfs types"), "{e}");
            }
        }
    }

    /// The anonymous inodes' grant names the superblock of a signalfd as
    /// well as an eventfd's, and the judge built from it permits reading a
    /// signalfd (128 bytes, as the run's init does) and writing an
    /// eventfd; a regular file is not on it.
    #[test]
    fn anonymous_inodes_are_granted_by_their_one_superblock() {
        use crate::observer::judge::{Clocks, Effect, FileRef, Judge, Outcome, Record};
        let g = anonymous_grant().unwrap_or_else(|e| panic!("{e}"));
        let Identity::Superblock(sb) = g.identity else {
            panic!("{g:?}")
        };
        let mask = nix::sys::signal::SigSet::empty();
        let sfd = nix::sys::signalfd::SignalFd::new(&mask).unwrap_or_else(|e| panic!("{e}"));
        let st = nix::sys::stat::fstat(sfd.as_fd()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(st.st_dev, sb);
        let file = std::fs::File::open("/proc/self/exe").unwrap_or_else(|e| panic!("{e}"));
        let fst = nix::sys::stat::fstat(file.as_fd()).unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(fst.st_dev, sb);
        let doc = PolicyDoc::new(
            vec![g],
            1,
            &crate::approval::Approval::new(Vec::new(), None),
        );
        let clocks = Clocks {
            wall: time::OffsetDateTime::now_utc(),
            mono: 1,
        };
        let mut judge = Judge::new(doc.authorized(clocks).unwrap_or_else(|e| panic!("{e}")), 0);
        let read = |sb, ino| Record {
            time: 5,
            effect: Effect::Read {
                source: Some(FileRef {
                    object: ObjectId { sb, ino },
                    mount: Some(9),
                    rdev: None,
                    instance: None,
                }),
                result: 128,
            },
        };
        let anon = judge.judge(&read(sb, st.st_ino));
        assert_eq!(anon[0].outcome, Outcome::Permitted, "{anon:?}");
        let other = judge.judge(&read(fst.st_dev, fst.st_ino));
        assert_eq!(other[0].outcome, Outcome::Violation, "{other:?}");
    }

    fn enrolled() -> Enrolled {
        Enrolled {
            run: RunId(0xab),
            slot: 2,
            epoch: 0x1234,
            policy: "f".repeat(64),
        }
    }

    #[test]
    fn a_verdict_file_is_read_only_for_its_run_epoch_and_policy() {
        let e = enrolled();
        let good = format!(
            "{}\nepoch 0000000000001234\npolicy {}\nVERDICT run=00000000000000ab class=incomplete findings=0 reasons=gap,loss-seq\n",
            admission::VERDICT_MAGIC,
            "f".repeat(64)
        );
        let v = parse_verdict(&good, &e).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(v.class, "incomplete");
        assert_eq!(v.reasons, ["gap", "loss-seq"]);
        assert_eq!(v.findings, 0);
        for bad in [
            good.replace("epoch 0000000000001234", "epoch 0000000000001235"),
            good.replace("run=00000000000000ab", "run=00000000000000ac"),
            good.replace("policy f", "policy e"),
            good.replace("class=incomplete", "class=fine"),
            good.replace(admission::VERDICT_MAGIC, "playpen-verdict 2"),
        ] {
            assert!(parse_verdict(&bad, &e).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_verdict_files_response_lines_are_its_runs_only() {
        let e = enrolled();
        let text = format!(
            "{}\nepoch 0000000000001234\npolicy {}\n\
             VERDICT run=00000000000000ab class=violated findings=1 reasons=-\n\
             RESPONSE run=00000000000000ab freeze status=confirmed actuator=service\n\
             RESPONSE run=00000000000000ac freeze status=failed actuator=none\n\
             RESPONSE run=00000000000000ab task-rows=3\n\
             FINDING run=00000000000000ab jseq=4\n",
            admission::VERDICT_MAGIC,
            "f".repeat(64)
        );
        let v = parse_verdict(&text, &e).unwrap_or_else(|err| panic!("{err}"));
        assert_eq!(
            v.response,
            ["freeze status=confirmed actuator=service", "task-rows=3"]
        );
        assert_eq!(v.lines.len(), 5);
    }

    /// A pair of connected streams: the service's end and a launcher's
    /// [`Link`], with files standing for the cgroup's.
    fn link_pair(freeze: std::fs::File, kill: std::fs::File) -> (UnixStream, Link) {
        let (service, launcher) = UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
        launcher
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("{e}"));
        (
            service,
            Link {
                stream: launcher,
                freeze,
                kill,
                got: Vec::new(),
                answered: Vec::new(),
                responding: None,
            },
        )
    }

    #[test]
    fn the_launcher_writes_what_the_service_asks_and_answers_its_errno() {
        use std::io::{Read as _, Write as _};
        let dir = std::env::temp_dir().join(format!("pp-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let path = dir.join("freeze");
        let freeze = std::fs::File::create(&path).unwrap_or_else(|e| panic!("{e}"));
        // Read-only: the write fails with EBADF, which is answered.
        let kill = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
        let (mut service, mut link) = link_pair(freeze, kill);
        assert!(link.serve(), "nothing to read yet");
        assert_eq!(link.responding, None);
        // The notice and two requests, read in one call however they came.
        service
            .write_all(b"RESPONDING unjudged\nASK FREEZE\nASK KILL\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(link.serve());
        assert_eq!(
            link.responding,
            Some(crate::observer::respond::Ending::Unjudged),
            "the notice was not taken"
        );
        assert_eq!(link.answered, [(Ask::Freeze, 0), (Ask::Kill, libc::EBADF)]);
        assert_eq!(std::fs::read(&path).unwrap_or_default(), b"1");
        let mut got = [0_u8; 64];
        let n = service.read(&mut got).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            &got[..n],
            format!("DONE FREEZE 0\nDONE KILL {}\n", libc::EBADF).as_bytes()
        );
        // Anything else ends the link, as does the service closing it.
        service
            .write_all(b"ASK MORE\n")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!link.serve());
        drop(service);
        let freeze = std::fs::File::create(&path).unwrap_or_else(|e| panic!("{e}"));
        let kill = std::fs::File::create(&path).unwrap_or_else(|e| panic!("{e}"));
        let (service, mut link) = link_pair(freeze, kill);
        drop(service);
        assert!(!link.serve());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
