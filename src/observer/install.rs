//! Install, upgrade and uninstall the observer service (bn-24co; plan
//! 14.17, 19.2: "installation, upgrade, crash recovery, uninstall"; LIFE-06).
//!
//! `playpen observer install --operator USER...` runs as root, from the
//! installed binary [`BIN`] (README, Install), and:
//!
//! 1. writes the unit ([`UNIT_FILE`], `packaging/systemd/playpen-observer.service`)
//!    and the sysusers file ([`SYSUSERS_FILE`]), and runs `systemd-sysusers`
//!    on it, which makes the system user and group [`USER`];
//! 2. refuses, before it writes the configuration, a service UID or GID
//!    that is root's, an operator's, or in an operator's subordinate range
//!    (the launcher refuses such a service; plan 14.17's trust anchors),
//!    and a state and status directory not on two different durable
//!    filesystems (the journals refuse them);
//! 3. refuses evidence roots that are not dedicated to the service
//!    ([`evidence_root_refusal`]) and an installed configuration whose
//!    evidence cannot be established ([`EVIDENCE_FILE`]); writes a tmpfiles
//!    file ([`TMPFILES_FILE`]) made from the configuration's layout and
//!    runs `systemd-tmpfiles --create` on it, records the evidence ID, and
//!    then writes the configuration [`super::service::CONFIG`] with the
//!    user's numeric IDs and the operators' UIDs;
//! 4. reloads systemd, enables the unit, and starts it, or, when it runs
//!    already (an upgrade), restarts it without waiting: the running service
//!    stops admitting at once and ends every run it admitted by origin
//!    (the stop policy of bn-3aka, which replaced bn-j1by's wait): each
//!    reads incomplete (`stopped`), and the new binary starts once the old
//!    one has exited. Each start loads a sensor of its own with a new epoch.
//!
//! `playpen observer uninstall` refuses while a run's journal is open
//! (no `CLOSE` and no `EPOCHLOST`): the service observes each run until it
//! ends or a stop ends it, and a run a crash left open is reconciled (made `EPOCHLOST`) only
//! by the service's next start. Otherwise it stops and disables the unit,
//! removes the pins left, the admission sockets and the runtime directory,
//! the lock, the unit, sysusers, tmpfiles and configuration files, and
//! reloads systemd. It keeps the journals, verdicts and status logs, and the
//! user and group that own them, so that no later account is given the
//! UID of that evidence; `--purge` removes the state and status
//! directories too. The user and group stay.
//!
//! `playpen observer unpin`, the unit's `ExecStopPost`, removes the
//! sensor's pins once the service has stopped, under the single-instance
//! lock ([`remove_stale_pins`]), so a stopped service leaves no program
//! attached. The service itself removes pins an earlier start left before
//! it loads its own sensor.

use std::ffi::CStr;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::journal::{self, Kind, RunId};
use super::load::PIN_DIR;
use super::service::{
    self, CONFIG, Config, InstanceLock, LOCK, Owner, ancestors_guarded, read_config,
};

/// Where the installed binary is, as README's Install puts it, and the unit
/// starts it.
pub const BIN: &str = "/usr/local/bin/playpen";

/// The unit's name.
pub const UNIT: &str = "playpen-observer.service";

/// The installed unit: an administrator's unit, beside [`BIN`].
pub const UNIT_FILE: &str = "/usr/local/lib/systemd/system/playpen-observer.service";

/// The installed sysusers file.
pub const SYSUSERS_FILE: &str = "/usr/local/lib/sysusers.d/playpen-observer.conf";

/// The installed tmpfiles file.
pub const TMPFILES_FILE: &str = "/usr/local/lib/tmpfiles.d/playpen-observer.conf";

/// The service's user and group, made by `systemd-sysusers`.
pub const USER: &str = "playpen-observer";

/// The default state directory: journals, the probe's journal, verdicts.
pub const STATE_DIR: &str = "/var/lib/playpen/observer";

/// The default status directory. It must be on another durable filesystem
/// than [`STATE_DIR`]; on a host with one filesystem, give another with
/// `--status-dir`.
pub const STATUS_DIR: &str = "/var/log/playpen/observer";

/// The packaged unit, installed as it is.
pub const UNIT_TEXT: &str = include_str!("../../packaging/systemd/playpen-observer.service");

/// The packaged sysusers file, installed as it is.
pub const SYSUSERS_TEXT: &str = include_str!("../../packaging/systemd/playpen-observer.sysusers");

const SYSTEMCTL: &str = "/usr/bin/systemctl";
const SYSUSERS: &str = "/usr/bin/systemd-sysusers";
const TMPFILES: &str = "/usr/bin/systemd-tmpfiles";

/// `BPF_FS_MAGIC`.
const BPF_FS_MAGIC: i64 = 0xcafe_4a11;

/// What `install` was asked for.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Each operator, by user name or UID.
    pub operators: Vec<String>,
    /// The state directory.
    pub state_dir: PathBuf,
    /// The status directory.
    pub status_dir: PathBuf,
}

/// A failure with its exit status ([`crate::cli::EXIT_REFUSED`] before
/// anything changed, [`crate::cli::EXIT_ERROR`] after).
#[derive(Debug)]
struct Failed {
    status: i32,
    message: String,
}

fn refused(message: impl Into<String>) -> Failed {
    Failed {
        status: crate::cli::EXIT_REFUSED,
        message: message.into(),
    }
}

fn failed(message: impl Into<String>) -> Failed {
    Failed {
        status: crate::cli::EXIT_ERROR,
        message: message.into(),
    }
}

fn exit(r: Result<(), Failed>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(f) => {
            sayln!("playpen observer: {}", f.message);
            f.status
        }
    }
}

fn need_root() -> Result<(), Failed> {
    if nix::unistd::getuid().is_root() && nix::unistd::geteuid().is_root() {
        Ok(())
    } else {
        Err(refused(
            "installing, upgrading and uninstalling the observer service need root",
        ))
    }
}

// ---- the pins ----

/// Removes the sensor pinned in `dir` by an earlier start, which has
/// stopped: the holder of `_lock` is the only service on the host, so
/// nothing else uses those pins. Whether there were pins.
///
/// Refused, with nothing removed, unless `dir` is a directory of root's
/// with mode 0700 on the BPF filesystem (as [`super::load`] makes it) whose
/// entries are all `map-*` and `link-*` pins, and no process holds its
/// enrollment lock ([`super::origin::Origins`]). Removing the pins detaches
/// the earlier sensor's programs once nothing holds them; the runs it
/// observed that are still open have lost their epoch.
///
/// # Errors
///
/// Why it refused, or the removal that failed, in one sentence.
pub fn remove_stale_pins(_lock: &InstanceLock, dir: &Path) -> Result<bool, String> {
    let m = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mode = m.mode() & 0o7777;
    if !m.file_type().is_dir() || m.uid() != 0 || m.gid() != 0 || mode != 0o700 {
        return Err(format!(
            "{} is not root's directory with mode 0700 (UID {}, mode {mode:04o}); it was not made by the sensor's load, and is left alone",
            dir.display(),
            m.uid()
        ));
    }
    let d = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let t = journal::fs_type(&d).map_err(|e| format!("{}: {e}", dir.display()))?;
    if t != BPF_FS_MAGIC {
        return Err(format!(
            "{} is not on the BPF filesystem (f_type {t:#x}); it is left alone",
            dir.display()
        ));
    }
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(d.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            format!(
                "a process still holds the enrollment handle of the sensor pinned in {}",
                dir.display()
            )
        } else {
            format!("{}: flock: {e}", dir.display())
        });
    }
    let mut pins = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        let t = e
            .file_type()
            .map_err(|err| format!("{}: {err}", e.path().display()))?;
        if !t.is_file() || !(name.starts_with("map-") || name.starts_with("link-")) {
            return Err(format!(
                "{} holds {name}, which is not a pin of the sensor's; nothing is removed",
                dir.display()
            ));
        }
        pins.push(e.path());
    }
    for p in &pins {
        std::fs::remove_file(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    std::fs::remove_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    drop(d);
    Ok(true)
}

/// `playpen observer unpin`: [`remove_stale_pins`] at [`PIN_DIR`] under
/// the single-instance lock, which a running service holds (then it is
/// refused). The unit runs it as `ExecStopPost`.
#[must_use]
pub fn unpin() -> i32 {
    exit(need_root().and_then(|()| {
        let lock = service::take_lock().map_err(|e| Failed {
            status: e.status,
            message: e.message,
        })?;
        match remove_stale_pins(&lock, Path::new(PIN_DIR)) {
            Ok(true) => {
                outln!("playpen observer: removed the sensor's pins in {PIN_DIR}");
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(e) => Err(failed(format!("the sensor's pins: {e}"))),
        }
    }))
}

// ---- open runs ----

/// A run whose journal is open: the service has not seen it end, and no
/// later start has reconciled it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRun {
    /// The run.
    pub run: RunId,
    /// The file it is open by: its journal, or its registration when it
    /// has no journal.
    pub file: String,
    /// Why it counts as open, in a few words.
    pub why: String,
    /// Whether a start can settle it. One that cannot is open for good: a
    /// journal or a registration that cannot be read (recovery logs
    /// `RECOVER-UNREADABLE`, `REGISTRATION-UNREADABLE` or
    /// `REGISTRATION-BAD`), or a lost run with no registration recovery can
    /// respond from (review R3 of bn-9e1y).
    pub readable: bool,
    /// Whether a start may not settle it and a reboot then may: its last
    /// try did not empty its PID namespace
    /// ([`super::respond::unsettled_try`]: a walk or a signal failed, tasks
    /// outlived `SIGKILL`, or the boot was not known), so the next start in
    /// this boot may find the same, and the first after a reboot settles it
    /// (bn-1rap; review R3 of bn-9e1y); or what its last try did is not
    /// known ([`journal::Mark::Unknown`]: its retried marker does not read,
    /// or a write of it failed and left its temporary file; review F2 of
    /// cr-o2g1f7).
    pub reboot: bool,
}

/// Whether `run`'s answered marker in the journal directory `dir` is one
/// recovery accepts ([`journal::answered_at`] with the service's UID
/// `euid`): a marker that is there and fails its checks settles nothing,
/// as for recovery, which retries the response (review cr-3ibwhf).
fn answered(dir: Option<&File>, run: RunId, euid: u32) -> bool {
    dir.is_some_and(|d| matches!(journal::answered_at(d, run, euid), Ok(true)))
}

/// Whether the response to lost run `run`, whose journal is `scan`, is
/// settled as recovery judges it: its journal's last step says so
/// ([`super::respond::settled`]), or a later start marked it answered.
fn lost_settled(dir: Option<&File>, run: RunId, scan: &journal::Scan, euid: u32) -> bool {
    let lines: Vec<String> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect();
    super::respond::settled(lines.iter().map(String::as_str)) || answered(dir, run, euid)
}

/// The bytes of `run`'s journal in the journal directory `dir`, opened as
/// recovery opens it ([`journal::open_journal_at`] for the service's UID
/// `euid`: no link followed, no FIFO blocked on, a regular file of that
/// UID's that no other user can read or write) and read up to the
/// evaluator's size bound; the error number otherwise (review cr-1xkapb,
/// cr-3ibwhf).
fn journal_bytes(dir: &File, run: RunId, euid: u32) -> Result<Vec<u8>, i32> {
    use std::io::Read as _;
    let errno = |e: &io::Error| e.raw_os_error().unwrap_or(libc::EIO);
    let f = journal::open_journal_at(dir, run, euid).map_err(|e| errno(&e))?;
    let max = super::evaluate::MAX_JOURNAL_BYTES;
    if f.metadata().map_err(|e| errno(&e))?.len() > max {
        return Err(libc::EFBIG);
    }
    let mut bytes = Vec::new();
    f.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| errno(&e))?;
    if bytes.len() as u64 > max {
        return Err(libc::EFBIG);
    }
    Ok(bytes)
}

/// Registration-only run `run` (no journal, no answered marker) as an open
/// run: readable when its registration reads as this run's, for recovery
/// retries its response from it at each start; unreadable otherwise, for
/// recovery can respond with nothing (review cr-3ibwhf). Its retried
/// marker is its only record of a try: one whose last try did not settle
/// it, or is not known, may need a reboot as well (bn-1rap; review F2 of
/// cr-o2g1f7).
fn registered_only(dir: Option<&File>, run: RunId, euid: u32) -> OpenRun {
    let file = format!("run-{run}.reg");
    if let Some(why) = registration_unusable(dir, run, euid) {
        return OpenRun {
            run,
            file,
            why,
            readable: false,
            reboot: false,
        };
    }
    let (reboot, why) = match mark(dir, run, euid) {
        journal::Mark::Unknown => (
            true,
            "registered with no journal, its last try's result not known",
        ),
        journal::Mark::Read(m) if super::respond::unsettled_try(Some(&m.step)) => (
            true,
            "registered with no journal, its PID namespace not emptied by its last try",
        ),
        _ => (
            false,
            "registered with no journal, its response not settled",
        ),
    };
    OpenRun {
        run,
        file,
        why: why.to_owned(),
        readable: true,
        reboot,
    }
}

/// Why `run` has no registration recovery can respond from, if it has
/// none: it is not there, cannot be read as the service's file
/// ([`journal::registration_at`]), or is not this run's well-formed one.
fn registration_unusable(dir: Option<&File>, run: RunId, euid: u32) -> Option<String> {
    let read = dir.map_or_else(
        || Err(io::Error::from_raw_os_error(libc::EBADF)),
        |d| journal::registration_at(d, run, euid),
    );
    match read {
        Ok(Some(b)) if super::registry::Registration::decode(&b).is_some_and(|r| r.run == run) => {
            None
        }
        Ok(Some(_)) => Some("its registration is not well-formed".to_owned()),
        Ok(None) => Some("it has no registration".to_owned()),
        Err(e) => Some(format!("its registration cannot be read: {e}")),
    }
}

/// What `run`'s retried marker says of its last try, as recovery reads it
/// ([`journal::retried_mark_at`]): the step of the last response a start
/// tried for it that did not settle it, or that what that try did is not
/// known (a marker that does not read, or the temporary file of a write
/// that failed; review F2 of cr-o2g1f7). With no directory, not known.
fn mark(dir: Option<&File>, run: RunId, euid: u32) -> journal::Mark {
    dir.map_or(journal::Mark::Unknown, |d| {
        journal::retried_mark_at(d, run, euid)
    })
}

/// Lost run `run`, whose journal `file` is `scan` and whose response is
/// not settled, as an open run: no start can settle it without a
/// registration to respond from; one whose last try (the retried
/// marker's, or else its journal's) did not settle it may need a reboot
/// as well as a start, since a start in this boot may find the same
/// ([`super::respond::unsettled_try`]), and so may one whose last try is
/// not known by its marker (review F2 of cr-o2g1f7); one never tried is
/// settled by the next start, unless that start defers it (bn-1rap;
/// review R3 of bn-9e1y).
fn lost_open(
    dir: Option<&File>,
    run: RunId,
    file: String,
    scan: &journal::Scan,
    euid: u32,
) -> OpenRun {
    if let Some(why) = registration_unusable(dir, run, euid) {
        return OpenRun {
            run,
            file,
            why: format!("EPOCHLOST with its response not settled, and {why}"),
            readable: false,
            reboot: false,
        };
    }
    let lines: Vec<String> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect();
    let last = match mark(dir, run, euid) {
        journal::Mark::Unknown => None,
        journal::Mark::Read(m) => Some(Some(m.step)),
        journal::Mark::None => Some(
            super::respond::step_of(lines.iter().map(String::as_str))
                .filter(|s| super::respond::tried(Some(s)))
                .map(str::to_owned),
        ),
    };
    let (reboot, why) = match last {
        None => (true, "EPOCHLOST, its last try's result not known"),
        Some(s) if super::respond::unsettled_try(s.as_deref()) => (
            true,
            "EPOCHLOST, its PID namespace not emptied by its last try",
        ),
        Some(_) => (false, "EPOCHLOST with its response not settled"),
    };
    OpenRun {
        run,
        file,
        why: why.to_owned(),
        readable: true,
        reboot,
    }
}

/// The run of a journal directory's file name `name` with the suffix
/// `suffix` (`run-<16 hex>.journal`, `run-<16 hex>.reg`), by recovery's
/// rule ([`journal::parse_run_name`]: lower case only).
fn run_of(name: &std::ffi::OsStr, suffix: &str) -> Option<RunId> {
    use std::os::unix::ffi::OsStrExt as _;
    name.as_bytes()
        .strip_prefix(b"run-")
        .and_then(|n| n.strip_suffix(suffix.as_bytes()))
        .and_then(journal::parse_run_name)
}

/// The runs of the journal directory `dir`, whose files are the service's
/// (UID `euid`), that are open.
///
/// A run is open when its journal's last record is not a well-formed
/// `CLOSE` (as recovery reads it) and it
/// holds no `EPOCHLOST` (a later start
/// marks every run an earlier one left open `EPOCHLOST`), or holds one and
/// its response is not settled, which each later start retries (review
/// FN6 of bn-1yt3: removed with the journal, the retry is gone). A run
/// with a registration and no journal is open until a start marks its
/// response answered, as recovery retries it (`RESPOND-UNJOURNALED`); one
/// whose registration cannot be read or is not well-formed is open and
/// unreadable, as recovery can respond for it with nothing (review
/// cr-3ibwhf). An answered marker counts only as recovery reads it. A
/// journal that cannot be read counts as open; it is read as recovery
/// reads it, a file of the service's UID's that no other user can read
/// or write, without following a link or blocking on a FIFO, and up to
/// the evaluator's size bound (review cr-1xkapb, cr-3ibwhf). A directory
/// that does not exist has none.
///
/// Root lists at most [`MAX_JOURNAL_DIR_ENTRIES`] entries, journals or
/// not, and reads at most [`MAX_JOURNAL_BYTES_READ`] bytes of journals
/// (review: R9, th-2wz39a), so that a service UID that makes many files of
/// any name, or large or sparse journals, cannot make the check take
/// without bound; past either the check fails.
///
/// # Errors
///
/// When the directory cannot be listed, or holds more than root reads.
pub fn open_runs(dir: &Path, euid: u32) -> io::Result<Vec<OpenRun>> {
    open_runs_within(dir, euid, MAX_JOURNAL_DIR_ENTRIES, MAX_JOURNAL_BYTES_READ)
}

/// The most entries of a journal directory [`open_runs`] lists, journals
/// or not.
pub const MAX_JOURNAL_DIR_ENTRIES: usize = 100_000;

/// The most bytes of journals [`open_runs`] reads, in all.
pub const MAX_JOURNAL_BYTES_READ: u64 = 16 << 30;

/// [`open_runs`], listing at most `max_entries` entries and reading at
/// most `max_bytes` bytes of journals.
///
/// # Errors
///
/// As [`open_runs`].
pub fn open_runs_within(
    dir: &Path,
    euid: u32,
    max_entries: usize,
    max_bytes: u64,
) -> io::Result<Vec<OpenRun>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let too_many = || {
        io::Error::other(format!(
            "it holds more than {max_entries} entries or {max_bytes} bytes of journals, more than root reads to find the open runs; move closed journals and anything else out of it (keep the journals as the runs' evidence) and try again"
        ))
    };
    let (mut listed, mut bytes_read) = (0_usize, 0_u64);
    // A directory that cannot be opened has no marker recovery accepts.
    let checked = journal::open_dir(dir).ok();
    let mut out = Vec::new();
    let mut registered = Vec::new();
    let mut journaled = std::collections::BTreeSet::new();
    for e in entries {
        let e = e?;
        listed += 1;
        if listed > max_entries {
            return Err(too_many());
        }
        let name = e.file_name();
        if let Some(run) = run_of(&name, ".reg") {
            registered.push(run);
            continue;
        }
        let Some(run) = run_of(&name, ".journal") else {
            continue;
        };
        journaled.insert(run);
        let file = format!("run-{run}.journal");
        let read = checked
            .as_ref()
            .map_or(Err(libc::EBADF), |d| journal_bytes(d, run, euid));
        bytes_read += read.as_ref().map_or(0, |b| b.len() as u64);
        if bytes_read > max_bytes {
            return Err(too_many());
        }
        match read {
            Ok(bytes) => {
                let scan = journal::scan(&bytes, run);
                // Closed as recovery reads it: a last record that decodes
                // as a CLOSE (review cr-3ibwhf).
                let closed = scan
                    .records
                    .last()
                    .and_then(journal::Record::close)
                    .is_some();
                let lost = scan.records.iter().any(|r| r.kind == Kind::EpochLost);
                if !closed && !lost {
                    out.push(OpenRun {
                        run,
                        file,
                        why: "no CLOSE and no EPOCHLOST".to_owned(),
                        readable: true,
                        reboot: false,
                    });
                } else if !closed && !lost_settled(checked.as_ref(), run, &scan, euid) {
                    // Its recovery retries the response at each start
                    // until one settles it (review FN6 of bn-1yt3).
                    out.push(lost_open(checked.as_ref(), run, file, &scan, euid));
                }
            }
            Err(errno) => out.push(OpenRun {
                run,
                file,
                why: format!(
                    "its journal cannot be read: {}",
                    io::Error::from_raw_os_error(errno)
                ),
                readable: false,
                reboot: false,
            }),
        }
    }
    for run in registered {
        if !journaled.contains(&run) && !answered(checked.as_ref(), run, euid) {
            out.push(registered_only(checked.as_ref(), run, euid));
        }
    }
    out.sort_by_key(|o| o.run.0);
    Ok(out)
}

// ---- the files ----

/// The configuration file's text for `cfg`.
#[must_use]
pub fn config_text(cfg: &Config) -> String {
    use std::fmt::Write as _;
    let mut s = format!(
        "# Written by playpen observer install (bn-24co); see packaging/systemd/observer.conf.\n\
         service_uid={}\nservice_gid={}\n",
        cfg.service_uid, cfg.service_gid
    );
    for op in &cfg.operators {
        let _ = writeln!(s, "operator_uid={op}");
    }
    let _ = write!(
        s,
        "state_dir={}\nstatus_dir={}\nruntime_dir={}\n",
        cfg.state_dir.display(),
        cfg.status_dir.display(),
        cfg.runtime_dir.display()
    );
    s
}

/// The tmpfiles file for `cfg`.
///
/// One `d` line for each directory of its layout with its owner and mode,
/// operator directories aside (the
/// service makes those). `systemd-tmpfiles` makes a missing directory
/// above one as root's, mode 0755, which the service accepts.
#[must_use]
pub fn tmpfiles_text(cfg: &Config) -> String {
    use std::fmt::Write as _;
    let mut s = String::from(
        "# The observer service's tree (bn-2mgw, bn-24co), for the paths of observer.conf.\n\
         # playpen observer install writes it from the configuration. The service makes the\n\
         # same directories itself, with the same owners and modes, and refuses to start when\n\
         # one differs; each operator's socket directory is made by the service only.\n",
    );
    for d in cfg.layout() {
        let who = match d.owner {
            Owner::Root => "root",
            Owner::Service => USER,
            Owner::Operator(_) => continue,
        };
        let _ = writeln!(s, "d {} {:04o} {who} {who} -", d.path.display(), d.mode);
    }
    s
}

/// Writes `text` to `path` (root's, `mode`) whole or not at all: a new
/// temporary file beside it, synced, renamed into place, and the directory
/// synced. The directories above must be there ([`Recorder::dirs`] makes
/// them) and changeable by root only. A temporary file that cannot be
/// written whole or renamed into place is removed again.
fn put(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    ancestors_guarded(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| format!("{} has no file name", path.display()))?;
    let tmp = dir.join(format!(".{}.playpen-new", name.to_string_lossy()));
    let fail = |what: &str, e: &io::Error| format!("{}: {what}: {e}", tmp.display());
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(fail("remove", &e)),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)
        .map_err(|e| fail("create", &e))?;
    let written = f
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| fail("chmod", &e))
        .and_then(|()| f.write_all(text.as_bytes()).map_err(|e| fail("write", &e)))
        .and_then(|()| f.sync_all().map_err(|e| fail("fsync", &e)));
    drop(f);
    if let Err(e) = written.and_then(|()| {
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: rename: {e}", path.display()))
    }) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: fsync: {e}", dir.display()))
}

/// Removes the file `path`; whether it was there.
fn remove(path: &Path) -> Result<bool, String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Removes the directory `dir` if it is empty.
fn remove_empty_dir(dir: &Path) {
    let _ = std::fs::remove_dir(dir);
}

// ---- the directories install made ----

/// The record of every directory install made, which uninstall removes
/// again when empty (review: B1, N5).
///
/// It holds those made for the installed files and those above the state
/// and the status directory. Each is recorded as soon as it is made, so an
/// install refused or failed after it made one leaves it in the record too
/// (review: R2).
pub const MADE_FILE: &str = "/etc/playpen/observer.made";

/// The record, in the state directory, of the directories install made
/// above the state and the status directory, which `--purge` removes.
///
/// It is kept with the evidence, so a `--purge` after an uninstall that
/// kept the evidence finds it. Each install carries forward what it holds,
/// and what the state directory of before a move holds (review: R5).
pub const MADE_ABOVE: &str = "made-above";

/// The record of the evidence roots an install made that no installed
/// configuration names yet (review: th-1kujmu).
///
/// They are those of an install refused or failed after it made them and
/// before its configuration was in place. Install makes each missing root
/// itself, marked like the directories of [`MADE_FILE`], before
/// `systemd-tmpfiles` gives it its owner and mode (review: th-3ehpk6).
/// Each line is `state TOKEN PATH` or `status TOKEN PATH`. Uninstall
/// removes such a root when it is still marked with its token and holds
/// only what install puts there ([`remove_unused_root`]).
pub const ROOTS_FILE: &str = "/etc/playpen/observer.roots";

/// [`MADE_ABOVE`]'s temporary name while it is written.
const MADE_ABOVE_NEW: &str = ".made-above.playpen-new";

/// The most a record of made directories holds.
const MAX_MADE: u64 = 64 * 1024;

/// How the directories install makes are marked, and whose they are.
///
/// A directory install made is told from one made in its place by a mark
/// on the directory itself, an extended attribute holding the install's
/// token, read through the opened directory (review: R1). Its device and
/// inode numbers do not tell them apart: ext4 gives a directory removed
/// and made again at the same path the same inode, and the device number
/// of a btrfs, device-mapper or `NVMe` filesystem can change at a boot.
/// Its birth time does not either: on ext4 it has the kernel's coarse
/// clock, the same for a directory made again within a tick.
#[derive(Clone, Copy, Debug)]
pub struct Mark {
    /// The extended attribute set on each directory made.
    pub attr: &'static CStr,
    /// The UID that makes the directories and must own the directory each
    /// is made in or removed from.
    pub owner: u32,
}

/// Install's mark: a `trusted.` attribute, which only a process with
/// `CAP_SYS_ADMIN` can set or change, so a user cannot put it on a
/// directory of its own; and root's directories.
pub const MARK: Mark = Mark {
    attr: c"trusted.playpen.made",
    owner: 0,
};

/// A directory install made: its path, and the token of the install that
/// made it, which its mark holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// The token its mark holds: 32 lower-case hex digits.
    pub token: String,
    /// Its path.
    pub path: PathBuf,
}

/// 32 lower-case hex digits from `/dev/urandom`: a new evidence ID or
/// install token.
fn random_hex() -> Result<String, String> {
    let mut b = [0_u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| io::Read::read_exact(&mut f, &mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(b.iter().fold(String::new(), |mut out, x| {
        use std::fmt::Write as _;
        let _ = write!(out, "{x:02x}");
        out
    }))
}

/// Whether `s` is 32 lower-case hex digits.
fn is_hex32(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `name` as a C string.
fn c_name(name: &std::ffi::OsStr) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt as _;
    std::ffi::CString::new(name.as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Opens the directory `name` in `dir`, not following a symbolic link.
fn open_in(dir: &OwnedFd, name: &CStr) -> io::Result<OwnedFd> {
    // SAFETY: a live directory descriptor and a NUL-terminated name.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The names of the absolute path `p`, refusing `..` and anything but a
/// plain absolute path.
fn names(p: &Path) -> io::Result<Vec<&std::ffi::OsStr>> {
    use std::path::Component;
    if !p.is_absolute() {
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    p.components()
        .filter(|c| *c != Component::RootDir)
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(io::Error::from(io::ErrorKind::InvalidInput)),
        })
        .collect()
}

/// Opens the directory at the absolute path `p` one name at a time from
/// `/`, following no symbolic link on the way.
fn open_dir(p: &Path) -> io::Result<OwnedFd> {
    let mut fd = OwnedFd::from(File::open("/")?);
    for n in names(p)? {
        fd = open_in(&fd, &c_name(n)?)?;
    }
    Ok(fd)
}

/// `fstat` of `fd`.
fn stat_of(fd: &OwnedFd) -> io::Result<libc::stat> {
    // SAFETY: fstat fills a zeroed struct stat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and a live struct.
    if unsafe { libc::fstat(fd.as_raw_fd(), &raw mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(st)
}

/// Whether only `owner` can change the directory `fd`: it is `owner`'s,
/// and its group and others cannot write it unless it is sticky (then they
/// cannot rename or remove an entry of `owner`'s).
fn held_by(fd: &OwnedFd, owner: u32) -> bool {
    stat_of(fd).is_ok_and(|st| {
        let mode = st.st_mode & 0o7777;
        st.st_uid == owner && (mode & 0o022 == 0 || mode & 0o1000 != 0)
    })
}

/// The token `mark` holds on the directory `fd`, if it has one.
fn token_of(fd: &OwnedFd, mark: Mark) -> Option<String> {
    let mut buf = [0_u8; 64];
    // SAFETY: a live descriptor, a NUL-terminated name and a buffer of
    // buf.len() bytes.
    let n = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            mark.attr.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).ok()?;
    std::str::from_utf8(buf.get(..n)?).ok().map(str::to_owned)
}

/// Makes `target` and every directory above it that is missing, from the
/// top down: each `mark.owner`'s, mode 0755, marked with `token`, and
/// passed to `made` right after it is made, before the next is made.
///
/// Every step is relative to the directory above, opened without
/// following a link, which only `mark.owner` may be able to change: no one
/// else can make a directory first or put another in its place. One made
/// meanwhile by another is refused (`mkdir` fails). A directory whose mark
/// cannot be set (a filesystem without `trusted.` attributes) is made but
/// not passed to `made`, so uninstall keeps it; this is said on stderr. A
/// directory that cannot be finished (opened, chmod) or that `made` cannot
/// record is removed again before the error is returned (review:
/// th-2seaco), so that no directory is left that no record names.
///
/// # Errors
///
/// Why a directory could not be made, or what `made` returned.
pub fn make_dirs(
    target: &Path,
    mark: Mark,
    token: &str,
    made: &mut dyn FnMut(Made) -> Result<(), String>,
) -> Result<(), String> {
    let mut fd = OwnedFd::from(File::open("/").map_err(|e| format!("/: {e}"))?);
    let mut at = PathBuf::from("/");
    let mut making = false;
    for n in
        names(target).map_err(|_| format!("{} is not a plain absolute path", target.display()))?
    {
        at.push(n);
        let shown = at.display();
        let c = c_name(n).map_err(|e| format!("{shown}: {e}"))?;
        if !making {
            match open_in(&fd, &c) {
                Ok(next) => {
                    fd = next;
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => making = true,
                Err(e) => return Err(format!("{shown}: {e}")),
            }
        }
        if !held_by(&fd, mark.owner) {
            return Err(format!(
                "{shown}: the directory it would be made in can be changed by a user other than UID {}",
                mark.owner
            ));
        }
        // SAFETY: a live directory descriptor and a NUL-terminated name.
        if unsafe { libc::mkdirat(fd.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            return Err(format!("{shown}: mkdir: {}", io::Error::last_os_error()));
        }
        let mut finish = || -> Result<OwnedFd, String> {
            let next = open_in(&fd, &c).map_err(|e| format!("{shown}: {e}"))?;
            // SAFETY: a live descriptor, a NUL-terminated name and
            // token.len() bytes of value.
            let marked = unsafe {
                libc::fsetxattr(
                    next.as_raw_fd(),
                    mark.attr.as_ptr(),
                    token.as_ptr().cast(),
                    token.len(),
                    libc::XATTR_CREATE,
                )
            } == 0;
            let why = io::Error::last_os_error();
            // SAFETY: a live descriptor.
            if unsafe { libc::fchmod(next.as_raw_fd(), 0o755) } != 0 {
                return Err(format!("{shown}: chmod: {}", io::Error::last_os_error()));
            }
            if marked {
                made(Made {
                    token: token.to_owned(),
                    path: at.clone(),
                })?;
            } else {
                sayln!(
                    "playpen observer: made {shown} but cannot mark it as install's ({} {why}); uninstall keeps it",
                    mark.attr.to_string_lossy()
                );
            }
            Ok(next)
        };
        fd = match finish() {
            Ok(next) => next,
            // Not recorded, so nothing would remove it later: removed now,
            // while it is still empty, through the same handle on the
            // directory above (review: th-2seaco).
            Err(e) => return Err(format!("{e}; {}", unmake(&fd, &c, &at))),
        };
    }
    Ok(())
}

/// Removes the empty directory `name` in `dir` (at `at`) that
/// [`make_dirs`] has just made and could not finish or record; says
/// whether it is gone.
fn unmake(dir: &OwnedFd, name: &CStr, at: &Path) -> String {
    // SAFETY: a live directory descriptor and a NUL-terminated name.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } == 0 {
        format!("{} was removed again", at.display())
    } else {
        format!(
            "{} could not be removed again ({}): remove it by hand",
            at.display(),
            io::Error::last_os_error()
        )
    }
}

/// The text of a record of made directories: one `TOKEN PATH` line each.
#[must_use]
pub fn made_text(made: &[Made]) -> String {
    made.iter().fold(String::new(), |mut out, m| {
        use std::fmt::Write as _;
        let _ = writeln!(out, "{} {}", m.token, m.path.display());
        out
    })
}

/// The record at `path`, a file of `owner`'s (root's) ([`read_owned`]).
///
/// One that is missing, unreadable or malformed holds nothing: then no
/// directory is removed, which keeps a directory rather than removing one
/// install did not make. A record of the earlier form (`DEV INO PATH`,
/// bn-24co) is malformed.
#[must_use]
pub fn read_made(path: &Path, owner: u32) -> Vec<Made> {
    let Ok(Some(bytes)) = read_owned(path, owner, MAX_MADE) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((token, p)) = line.split_once(' ') else {
            return Vec::new();
        };
        let path = PathBuf::from(p);
        if !is_hex32(token) || names(&path).is_err() || path == Path::new("/") {
            return Vec::new();
        }
        out.push(Made {
            token: token.to_owned(),
            path,
        });
    }
    out
}

/// Whether `m` is still the directory install made: a directory at its
/// path, reached without following a link, whose mark holds its token.
#[must_use]
pub fn still_made(m: &Made, mark: Mark) -> bool {
    open_dir(&m.path)
        .ok()
        .and_then(|fd| token_of(&fd, mark))
        .is_some_and(|t| t == m.token)
}

/// Writes the record at `path`: what it holds that is still made
/// ([`still_made`]), and `new`.
fn record_made(path: &Path, new: Vec<Made>) -> Result<(), String> {
    let mut all: Vec<Made> = read_made(path, MARK.owner)
        .into_iter()
        .filter(|m| still_made(m, MARK))
        .collect();
    for m in new {
        if !all.iter().any(|a| a.path == m.path) {
            all.push(m);
        }
    }
    put(path, &made_text(&all), 0o644)
}

/// Removes `m` if it is still the directory install made and empty,
/// through one handle on the directory above it (review: R4): the entry is
/// opened without following a link, its mark checked on the opened
/// directory, and it is removed by name from that handle only if the name
/// still names the directory checked. The directory above must be
/// changeable by `mark.owner` only, so no one else can put another
/// directory at the name between the check and the removal.
fn remove_one(m: &Made, mark: Mark) -> io::Result<()> {
    let no = || io::Error::from(io::ErrorKind::InvalidInput);
    let (Some(up), Some(name)) = (m.path.parent(), m.path.file_name()) else {
        return Err(no());
    };
    let dir = open_dir(up)?;
    if !held_by(&dir, mark.owner) {
        return Err(no());
    }
    let name = c_name(name)?;
    let fd = open_in(&dir, &name)?;
    if token_of(&fd, mark).as_deref() != Some(m.token.as_str()) {
        return Err(no());
    }
    let opened = stat_of(&fd)?;
    // SAFETY: fstatat fills a zeroed struct stat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a live directory descriptor, a NUL-terminated name and a
    // live struct.
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            &raw mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if (st.st_dev, st.st_ino) != (opened.st_dev, opened.st_ino) {
        return Err(no());
    }
    drop(fd);
    // SAFETY: a live directory descriptor and a NUL-terminated name.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Removes the directories of `made` that are still the ones install made
/// and empty ([`remove_one`]), deepest first; the paths removed. A path
/// listed twice (in both records) is tried with each token.
#[must_use]
pub fn remove_made(made: &[Made], mark: Mark) -> Vec<String> {
    let mut v: Vec<&Made> = made.iter().collect();
    v.sort_by_key(|m| std::cmp::Reverse(m.path.components().count()));
    v.into_iter()
        .filter(|m| remove_one(m, mark).is_ok())
        .map(|m| m.path.display().to_string())
        .collect()
}

/// Makes the directories install needs, recording each in [`MADE_FILE`]
/// as soon as it is made and marked (review: R2). One made before the
/// record's own directory is there is recorded once that is made.
struct Recorder {
    token: String,
    pending: Vec<Made>,
}

impl Recorder {
    fn new() -> Result<Self, Failed> {
        Ok(Self {
            token: random_hex().map_err(failed)?,
            pending: Vec::new(),
        })
    }

    /// Makes `dir` and what is missing above it ([`make_dirs`]).
    fn dirs(&mut self, dir: &Path) -> Result<(), Failed> {
        let pending = &mut self.pending;
        make_dirs(dir, MARK, &self.token, &mut |m| {
            pending.push(m);
            let record = Path::new(MADE_FILE);
            if record.parent().is_some_and(Path::is_dir) {
                record_made(record, std::mem::take(pending))
            } else {
                Ok(())
            }
        })
        .map_err(failed)
    }

    /// Makes the directory of the file `f`.
    fn dir_of(&mut self, f: &str) -> Result<(), Failed> {
        self.dirs(Path::new(f).parent().unwrap_or_else(|| Path::new("/")))
    }

    /// Makes the evidence root `dir` (`which`), whose directory above is
    /// there, and records it in [`ROOTS_FILE`] as soon as it is made and
    /// marked (review: th-3ehpk6). A root that is there already is not
    /// made and not recorded.
    fn root(&self, which: Root, dir: &Path) -> Result<(), Failed> {
        make_dirs(dir, MARK, &self.token, &mut |m| {
            record_roots(&[(which, m)], &[])
        })
        .map_err(failed)
    }
}

/// The roots [`ROOTS_FILE`] holds, each with the token it was marked with;
/// a missing, unreadable or malformed record holds none. One of the
/// earlier form (`state PATH`, with no token) is malformed.
#[must_use]
pub fn read_roots(path: &Path) -> Vec<(Root, Made)> {
    let Ok(Some(bytes)) = read_owned(path, MARK.owner, MAX_MADE) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let mut parts = line.splitn(3, ' ');
        let which = match parts.next() {
            Some("state") => Root::State,
            Some("status") => Root::Status,
            _ => return Vec::new(),
        };
        let (Some(token), Some(p)) = (parts.next(), parts.next()) else {
            return Vec::new();
        };
        let path = PathBuf::from(p);
        if !is_hex32(token) || names(&path).is_err() || path == Path::new("/") {
            return Vec::new();
        }
        out.push((
            which,
            Made {
                token: token.to_owned(),
                path,
            },
        ));
    }
    out
}

/// Writes [`ROOTS_FILE`]: what it holds but `named`, and `add`; removes it
/// when nothing is left.
fn record_roots(add: &[(Root, Made)], named: &[&Path]) -> Result<(), String> {
    let mut all = read_roots(Path::new(ROOTS_FILE));
    all.retain(|(_, m)| !named.contains(&m.path.as_path()));
    for (w, m) in add {
        all.retain(|(_, a)| a.path != m.path);
        all.push((
            *w,
            Made {
                token: m.token.clone(),
                path: m.path.clone(),
            },
        ));
    }
    if all.is_empty() {
        return remove(Path::new(ROOTS_FILE)).map(|_| ());
    }
    let text = all.iter().fold(String::new(), |mut out, (w, m)| {
        use std::fmt::Write as _;
        let w = if *w == Root::State { "state" } else { "status" };
        let _ = writeln!(out, "{w} {} {}", m.token, m.path.display());
        out
    });
    put(Path::new(ROOTS_FILE), &text, 0o644)
}

/// Removes `root.path`, an evidence root (`which`) an install made before
/// it failed and before its configuration named it ([`ROOTS_FILE`]), when
/// it is still the directory that install made and holds only what install
/// puts there: its evidence ID and, in a state directory, [`MADE_ABOVE`]
/// and the empty directories of [`STATE_DIRS`]. Whether it was there to
/// remove; why it was kept otherwise. What a state root recorded made
/// above it is added to `made` once the root is known to be install's.
///
/// It is install's when its mark holds `root.token`, read on the opened
/// directory, and that directory is the one at the path (review:
/// th-3ehpk6): a directory made again at the path, by root or by
/// `systemd-tmpfiles`, has no mark or another token, and is kept. No
/// service ran on it (no installed configuration named it), so it holds no
/// evidence; anything else in it is kept, and so is a root below a
/// directory others can change ([`root_only`]) or that is a mount point.
/// Every removal is of a name, which `unlink` and `rmdir` do not follow.
fn remove_unused_root(
    root: &Made,
    which: Root,
    service: u32,
    made: &mut Vec<Made>,
) -> Result<bool, String> {
    let dir = root.path.as_path();
    let m = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.to_string()),
    };
    for a in dir.parent().unwrap_or_else(|| Path::new("/")).ancestors() {
        root_only(a)?;
    }
    if !m.file_type().is_dir() || (m.uid() != 0 && m.uid() != service) {
        return Err("it is not a directory of root's or the service's".to_owned());
    }
    let fd = open_dir(dir).map_err(|e| e.to_string())?;
    let st = stat_of(&fd).map_err(|e| e.to_string())?;
    if token_of(&fd, MARK).as_deref() != Some(root.token.as_str())
        || st.st_dev != m.dev()
        || st.st_ino != m.ino()
    {
        return Err(format!(
            "it is not the directory that install made there: its mark ({}) is missing or holds another install's token, so it was made again since",
            MARK.attr.to_string_lossy()
        ));
    }
    if mount_of(dir)?.1 {
        return Err("it is a mount point".to_owned());
    }
    if which == Root::State {
        made.extend(read_made(&dir.join(MADE_ABOVE), MARK.owner));
    }
    let (mut files, mut dirs) = (Vec::new(), Vec::new());
    for e in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let e = e.map_err(|e| e.to_string())?;
        let name = e.file_name().to_string_lossy().into_owned();
        let p = e.path();
        let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let empty = || std::fs::read_dir(&p).is_ok_and(|mut l| l.next().is_none());
        if which == Root::State && STATE_DIRS.contains(&name.as_str()) && m.is_dir() && empty() {
            dirs.push(p);
        } else if (name == EVIDENCE_ID || roots_file(which, &name)) && m.is_file() && m.uid() == 0 {
            files.push(p);
        } else {
            return Err(format!(
                "it holds {}, which install does not leave there",
                p.display()
            ));
        }
    }
    for f in &files {
        std::fs::remove_file(f).map_err(|e| format!("{}: {e}", f.display()))?;
    }
    for d in dirs.iter().chain(std::iter::once(&dir.to_path_buf())) {
        std::fs::remove_dir(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    Ok(true)
}

/// Writes the tmpfiles file of `cfg` and has `systemd-tmpfiles` make its
/// trees. The directories above the evidence roots are made first by
/// `rec`, marked and recorded in [`MADE_FILE`], and so are the roots that
/// are missing, recorded in [`ROOTS_FILE`] until the configuration names
/// them, so that uninstall finds them, and knows them from a directory
/// made later in their place, if this install stops before that (review:
/// th-1kujmu, th-3ehpk6). `systemd-tmpfiles` gives the roots their owners
/// and modes and makes the trees below them.
fn make_trees(rec: &mut Recorder, cfg: &Config) -> Result<(), Failed> {
    rec.dir_of(TMPFILES_FILE)?;
    put(Path::new(TMPFILES_FILE), &tmpfiles_text(cfg), 0o644).map_err(failed)?;
    for (which, d) in [
        (Root::State, &cfg.state_dir),
        (Root::Status, &cfg.status_dir),
    ] {
        rec.dirs(d.parent().unwrap_or_else(|| Path::new("/")))?;
        rec.root(which, d)?;
    }
    run_tool(TMPFILES, &["--create", TMPFILES_FILE]).map_err(failed)?;
    Ok(())
}

/// Writes [`MADE_ABOVE`] in the state directory of `cfg`: what it holds
/// still made, the directories of [`MADE_FILE`] above the state or the
/// status directory, and what the state directory `before` (of the
/// configuration this install replaces) holds (review: R5).
fn record_made_above(cfg: &Config, before: Option<&Path>) -> Result<(), String> {
    let above = |m: &Made| {
        [&cfg.state_dir, &cfg.status_dir]
            .iter()
            .any(|d| d.starts_with(&m.path) && **d != m.path)
    };
    let earlier = before
        .filter(|b| *b != cfg.state_dir)
        .map_or_else(Vec::new, |b| read_made(&b.join(MADE_ABOVE), MARK.owner));
    let new = read_made(Path::new(MADE_FILE), MARK.owner)
        .into_iter()
        .filter(above)
        .chain(earlier)
        .filter(|m| still_made(m, MARK))
        .collect();
    record_made(&cfg.state_dir.join(MADE_ABOVE), new)
}

/// Why `p` (`what`) cannot be written into the tmpfiles file, if it cannot.
///
/// `systemd-tmpfiles` splits a line at white space, expands `%`
/// specifiers and reads `\` escapes and quotes, so a path holding any of
/// them would make another directory than the configuration names (review:
/// N1). Only letters, digits and `/ . _ - + @ : , =` are accepted.
///
/// This is a limit, not only a guard (review: R8): systemd-tmpfiles reads
/// many other characters literally (letters outside ASCII, such as in
/// `données`, and `~ # ! ( ) { } [ ] * ?`), and a path holding one is
/// refused too.
#[must_use]
pub fn path_refusal(what: &str, p: &Path) -> Option<String> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b"/._-+@:,=".contains(&b);
    if p.as_os_str().as_encoded_bytes().iter().all(|&b| ok(b)) {
        None
    } else {
        Some(format!(
            "{what} {} holds a character systemd-tmpfiles would read otherwise (white space, %, \\, a quote or anything but letters, digits and / . _ - + @ : , =); name a directory without one",
            p.display()
        ))
    }
}

/// Refuses evidence roots `state` and `status` with a directory above them
/// that a user other than root can change (review: S1): such a user could
/// put a link in its place between root's check and root's act, and send
/// systemd-tmpfiles, the evidence ID and `--purge` elsewhere. The nearest
/// existing directory above each and every one above it must be root's
/// and writable by root only, sticky or not ([`root_only`]; review: R3): in
/// a sticky directory any user can make the missing directory below it
/// first. What is missing below it is made by root ([`make_dirs`]).
fn evidence_ancestors_guarded(state: &Path, status: &Path) -> Result<(), String> {
    for d in [state, status] {
        let up = d.parent().unwrap_or_else(|| Path::new("/"));
        for a in nearest_existing(up).ancestors() {
            root_only(a).map_err(|e| format!("a directory above {}: {e}", d.display()))?;
        }
    }
    Ok(())
}

/// `Ok` when `dir` is a real directory (not a symbolic link) of root's
/// that neither its group nor others can write, sticky or not.
fn root_only(dir: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mode = m.mode() & 0o7777;
    if !m.file_type().is_dir() {
        return Err(format!(
            "{} is not a directory (a symbolic link is not followed)",
            dir.display()
        ));
    }
    if m.uid() != 0 || mode & 0o022 != 0 {
        return Err(format!(
            "{} (UID {}, mode {mode:04o}) can be changed by a user other than root{}",
            dir.display(),
            m.uid(),
            if mode & 0o1000 != 0 {
                ": in a sticky directory any user can make a missing directory below it first"
            } else {
                ""
            }
        ));
    }
    Ok(())
}

// ---- systemd ----

/// Runs `tool` with `args`, with an empty environment but `PATH`; its
/// standard output, or why it failed with its standard error.
fn run_tool(tool: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(tool)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{tool}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "{tool} {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// The unit's `ActiveState` and `MainPID`, as systemd has them.
fn unit_state() -> Result<(String, u32), String> {
    let out = run_tool(SYSTEMCTL, &["show", "--property=ActiveState,MainPID", UNIT])?;
    let mut state = String::new();
    let mut pid = 0;
    for l in out.lines() {
        if let Some(v) = l.strip_prefix("ActiveState=") {
            v.clone_into(&mut state);
        } else if let Some(v) = l.strip_prefix("MainPID=") {
            pid = v.parse().unwrap_or(0);
        }
    }
    Ok((state, pid))
}

// ---- install ----

/// Checks that this process runs the installed binary [`BIN`]: a regular
/// file of root's that no one else can write, below directories only root
/// can change, the file this process executes.
fn this_is_the_installed_binary() -> Result<(), Failed> {
    let bin = Path::new(BIN);
    ancestors_guarded(bin).map_err(|e| refused(format!("the installed binary {BIN}: {e}")))?;
    let m = std::fs::symlink_metadata(bin).map_err(|e| {
        refused(format!(
            "the installed binary {BIN}: {e}; install playpen there first (README, Install)"
        ))
    })?;
    if !m.file_type().is_file() || m.uid() != 0 || m.mode() & 0o022 != 0 {
        return Err(refused(format!(
            "the installed binary {BIN} must be a regular file of root's that no one else can write (UID {}, mode {:04o}); the service runs it as root",
            m.uid(),
            m.mode() & 0o7777
        )));
    }
    let me =
        std::fs::metadata("/proc/self/exe").map_err(|e| failed(format!("/proc/self/exe: {e}")))?;
    if (me.dev(), me.ino()) != (m.dev(), m.ino()) {
        return Err(refused(format!(
            "this is not the installed binary {BIN}, which the unit starts: install this playpen there (README, Install) and run {BIN} observer install"
        )));
    }
    Ok(())
}

/// The UID of each operator, named by user name or UID.
fn operator_uids(names: &[String]) -> Result<Vec<u32>, Failed> {
    if names.is_empty() {
        return Err(refused(
            "name at least one operator with --operator USER: the users whose runs the service observes",
        ));
    }
    let mut out = Vec::new();
    for n in names {
        let uid = if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) {
            n.parse::<u32>()
                .ok()
                .filter(|&u| u != u32::MAX)
                .ok_or_else(|| refused(format!("--operator {n}: not a UID")))?
        } else {
            nix::unistd::User::from_name(n)
                .map_err(|e| failed(format!("--operator {n}: {e}")))?
                .ok_or_else(|| refused(format!("--operator {n}: no such user")))?
                .uid
                .as_raw()
        };
        if !out.contains(&uid) {
            out.push(uid);
        }
    }
    Ok(out)
}

/// The nearest directory at or above `p` that exists.
fn nearest_existing(p: &Path) -> &Path {
    p.ancestors()
        .find(|a| std::fs::symlink_metadata(a).is_ok())
        .unwrap_or_else(|| Path::new("/"))
}

/// The device and filesystem type of the nearest existing directory at or
/// above `p`.
fn fs_of(p: &Path) -> Result<(u64, i64, PathBuf), String> {
    let at = nearest_existing(p);
    let f = File::open(at).map_err(|e| format!("{}: {e}", at.display()))?;
    let dev = f
        .metadata()
        .map_err(|e| format!("{}: {e}", at.display()))?
        .dev();
    let t = journal::fs_type(&f).map_err(|e| format!("{}: {e}", at.display()))?;
    Ok((dev, t, at.to_owned()))
}

/// Refuses a state and status directory that are not on two different
/// durable filesystems, judged by where they are or would be made.
fn two_durable_filesystems(state: &Path, status: &Path) -> Result<(), Failed> {
    let (sd, st, sat) = fs_of(state).map_err(refused)?;
    let (ld, lt, lat) = fs_of(status).map_err(refused)?;
    for (what, p, t) in [("state", state, st), ("status", status, lt)] {
        if !journal::DURABLE_FILESYSTEMS.iter().any(|&(m, _)| m == t) {
            return Err(refused(format!(
                "the {what} directory {} would be on a filesystem not known to be durable (f_type {t:#x}); use ext4, xfs, btrfs or f2fs",
                p.display()
            )));
        }
    }
    if sd == ld {
        return Err(refused(format!(
            "the state directory {} ({}) and the status directory {} ({}) would be on one filesystem; the status log must be on another durable filesystem, so that a full or failing journal disk can still be recorded: mount one at {} or give --status-dir on another disk",
            state.display(),
            sat.display(),
            status.display(),
            lat.display(),
            status.parent().unwrap_or_else(|| Path::new("/")).display()
        )));
    }
    Ok(())
}

/// Why the launcher would refuse service IDs `uid` and `gid`, if it would.
///
/// It refuses root's, an operator's UID, and one in an operator's
/// subordinate ranges. Each operator is its UID and user name (empty when it has none);
/// `user_ranges` and `group_ranges` are the texts of `/etc/subuid` and
/// `/etc/subgid`.
#[must_use]
pub fn ids_refusal(
    uid: u32,
    gid: u32,
    operators: &[(u32, String)],
    user_ranges: &str,
    group_ranges: &str,
) -> Option<String> {
    if uid == 0 || gid == 0 {
        return Some(format!(
            "the user {USER} has UID {uid} and GID {gid}; the service must drop to IDs that are not root's"
        ));
    }
    for (op, name) in operators {
        if *op == uid {
            return Some(format!(
                "the user {USER} has UID {uid}, the operator's; the service needs a UID no operator has"
            ));
        }
        for (id, text, file) in [
            (uid, user_ranges, "/etc/subuid"),
            (gid, group_ranges, "/etc/subgid"),
        ] {
            for (start, count) in crate::identity::all_ranges(text, name, *op) {
                if id >= start && id - start < count {
                    return Some(format!(
                        "the user {USER}'s ID {id} is in operator {op}'s subordinate range {start}-{} ({file}): a user namespace of the operator's could run as it",
                        start + (count - 1)
                    ));
                }
            }
        }
    }
    None
}

/// Why `text`, the text of `file`, cannot be trusted to list every
/// subordinate range of the operators, if it cannot.
///
/// `file` is `/etc/subuid` or `/etc/subgid`. A bad text has a line that names an operator (by name or UID) but is not
/// `OWNER:START:COUNT` with a range that fits in 32 bits. Such a line is
/// refused rather than skipped (review cr-1xkapb): what it grants is not
/// known. Empty lines and lines that begin with `#` are skipped.
#[must_use]
pub fn ranges_refusal(text: &str, file: &str, operators: &[(u32, String)]) -> Option<String> {
    for (n, line) in text.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = l.split(':').collect();
        let owner = fields[0];
        let Some((op, _)) = operators
            .iter()
            .find(|(op, name)| owner == name || owner.parse::<u32>().is_ok_and(|u| u == *op))
        else {
            continue;
        };
        let whole = match fields[..] {
            [_, start, count] => start
                .parse::<u32>()
                .ok()
                .zip(count.parse::<u32>().ok())
                .is_some_and(|(s, c)| c == 0 || s.checked_add(c - 1).is_some()),
            _ => false,
        };
        if !whole {
            return Some(format!(
                "{file} line {}, for operator {op}, is not OWNER:START:COUNT with a range of 32-bit IDs; correct it, so that every subordinate range of the operator's is known",
                n + 1
            ));
        }
    }
    None
}

/// [`ids_refusal`] with the host's files and user names. It fails closed:
/// an operator without a user entry (whose ranges by name could not be
/// found), a lookup that fails, a range file that exists but cannot be
/// read, or a malformed line for an operator ([`ranges_refusal`]) refuses
/// the install. A range file that does not exist grants no range.
fn service_ids_allowed(uid: u32, gid: u32, operators: &[u32]) -> Result<(), Failed> {
    let mut named: Vec<(u32, String)> = Vec::new();
    for &op in operators {
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(op))
            .map_err(|e| refused(format!("operator {op}: the user lookup failed: {e}")))?
            .ok_or_else(|| {
                refused(format!(
                    "operator {op} has no user entry, so its subordinate ranges by name cannot be checked; name operators that are users of this host"
                ))
            })?;
        named.push((op, user.name));
    }
    let mut texts = Vec::new();
    for file in ["/etc/subuid", "/etc/subgid"] {
        let text = match std::fs::read_to_string(file) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(refused(format!(
                    "{file}: {e}; the service's IDs cannot be checked against the operators' subordinate ranges"
                )));
            }
        };
        if let Some(why) = ranges_refusal(&text, file, &named) {
            return Err(refused(why));
        }
        texts.push(text);
    }
    ids_refusal(uid, gid, &named, &texts[0], &texts[1]).map_or(Ok(()), |why| Err(refused(why)))
}

/// The directories the state directory holds (the layout's), besides the
/// evidence ID ([`EVIDENCE_ID`]).
pub const STATE_DIRS: [&str; 3] = ["journal", "probe", "reports"];

/// The installed evidence roots' ID, next to the configuration.
///
/// The same ID is in the state and the status directory themselves
/// ([`EVIDENCE_ID`]), so an evidence root that is not the one install
/// made (its filesystem not mounted, an empty one made in its place) is
/// told apart from it (review cr-1xkapb). Install writes them before the
/// configuration and uninstall removes this one after it, so an installed
/// configuration always has one; a move gives the new directories the
/// same ID, so an install cut off at any point leaves the configuration
/// and its evidence roots agreeing.
pub const EVIDENCE_FILE: &str = "/etc/playpen/observer.evidence";

/// The name of the evidence ID in each evidence root.
pub const EVIDENCE_ID: &str = "evidence-id";

/// The name an evidence ID is written under before it is renamed into
/// place; one an interrupted install left is replaced by the next.
const EVIDENCE_ID_NEW: &str = ".evidence-id.playpen-new";

/// The most an evidence ID file holds: 32 hex digits and a newline.
const MAX_EVIDENCE_ID: u64 = 64;

/// Reads the file at `path` as root reads a file in a directory another
/// user may change (review cr-1xkapb): without following a link, without
/// blocking on a FIFO, only a regular file of `owner`'s, and at most
/// `max` bytes. `None` when there is no such file.
fn read_owned(path: &Path, owner: u32, max: u64) -> Result<Option<Vec<u8>>, String> {
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !m.file_type().is_file() || m.uid() != owner {
        return Err(format!(
            "{} is not a regular file of UID {owner}",
            path.display()
        ));
    }
    if m.len() > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    let mut bytes = Vec::new();
    io::Read::read_to_end(&mut io::Read::take(f, max + 1), &mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > max {
        return Err(format!("{} is larger than {max} bytes", path.display()));
    }
    Ok(Some(bytes))
}

/// An evidence ID file's ID (32 lower-case hex digits), `None` when there
/// is no such file. The file must be a small regular file of `owner`'s
/// (root's), read without following a link or blocking ([`read_owned`]).
fn read_evidence_id(path: &Path, owner: u32) -> Result<Option<String>, String> {
    let Some(bytes) = read_owned(path, owner, MAX_EVIDENCE_ID)? else {
        return Ok(None);
    };
    let id = std::str::from_utf8(&bytes)
        .unwrap_or("")
        .trim_end_matches('\n');
    if is_hex32(id) {
        Ok(Some(id.to_owned()))
    } else {
        Err(format!("{} does not hold an evidence ID", path.display()))
    }
}

/// Writes `id` as the evidence ID of the status directory `dir`, which
/// is the service's (so [`put`], which wants a directory only root can
/// change, does not apply). Every step is relative to the directory opened
/// once (`O_DIRECTORY`, not following a link; the directories above are
/// root's, [`evidence_ancestors_guarded`]): a new file of root's
/// (`O_EXCL`, not following a link the service may have left), synced,
/// renamed into place, and the directory synced.
fn put_status_id(dir: &Path, id: &str) -> Result<(), String> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let cstr = |s: &str| std::ffi::CString::new(s).expect("a name without NUL");
    let shown = dir.display();
    let d = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)
        .map_err(|e| format!("{shown}: {e}"))?;
    let (tmp, name) = (cstr(EVIDENCE_ID_NEW), cstr(EVIDENCE_ID));
    let fail = |what: &str| {
        format!(
            "{shown}/{EVIDENCE_ID_NEW}: {what}: {}",
            io::Error::last_os_error()
        )
    };
    // SAFETY: a live directory descriptor and a NUL-terminated name.
    if unsafe { libc::unlinkat(d.as_raw_fd(), tmp.as_ptr(), 0) } != 0
        && io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
    {
        return Err(fail("remove"));
    }
    // SAFETY: as above; the mode is passed for O_CREAT.
    let fd = unsafe {
        libc::openat(
            d.as_raw_fd(),
            tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o644 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(fail("create"));
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    let mut f = File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    f.set_permissions(std::fs::Permissions::from_mode(0o644))
        .map_err(|e| format!("{shown}/{EVIDENCE_ID_NEW}: chmod: {e}"))?;
    f.write_all(format!("{id}\n").as_bytes())
        .map_err(|e| format!("{shown}/{EVIDENCE_ID_NEW}: write: {e}"))?;
    f.sync_all()
        .map_err(|e| format!("{shown}/{EVIDENCE_ID_NEW}: fsync: {e}"))?;
    drop(f);
    // SAFETY: a live directory descriptor and NUL-terminated names.
    if unsafe { libc::renameat(d.as_raw_fd(), tmp.as_ptr(), d.as_raw_fd(), name.as_ptr()) } != 0 {
        return Err(format!(
            "{shown}/{EVIDENCE_ID}: rename: {}",
            io::Error::last_os_error()
        ));
    }
    d.sync_all().map_err(|e| format!("{shown}: fsync: {e}"))
}

/// Gives the state and the status directory of `cfg` the evidence ID
/// `installed` (the installed configuration's, when there is one), or else
/// the ID the state or else the status directory has, or else a new one,
/// and records it at [`EVIDENCE_FILE`].
fn mark_evidence(cfg: &Config, installed: Option<String>) -> Result<(), Failed> {
    let in_state = cfg.state_dir.join(EVIDENCE_ID);
    let in_status = cfg.status_dir.join(EVIDENCE_ID);
    let state_has = read_evidence_id(&in_state, 0).map_err(refused)?;
    let status_has = read_evidence_id(&in_status, 0).map_err(refused)?;
    let id = if let Some(id) = installed
        .or_else(|| state_has.clone())
        .or_else(|| status_has.clone())
    {
        id
    } else {
        random_hex().map_err(failed)?
    };
    if state_has.as_ref() != Some(&id) {
        put(&in_state, &format!("{id}\n"), 0o644).map_err(failed)?;
    }
    if status_has.as_ref() != Some(&id) {
        put_status_id(&cfg.status_dir, &id).map_err(failed)?;
    }
    put(Path::new(EVIDENCE_FILE), &format!("{id}\n"), 0o644).map_err(failed)
}

/// The installed evidence ID of `cfg` (the installed configuration), or a
/// refusal when the installed evidence cannot be established: its journal
/// directory or its status directory is missing, [`EVIDENCE_FILE`] is
/// missing, or its state or status directory does not hold the ID
/// recorded there (review cr-1xkapb). Then "no journal is open" would be
/// a guess, the open journals perhaps on a filesystem that is not mounted,
/// and a status log made in the place of the installed one would split
/// the service's log across filesystems.
fn evidence_present(cfg: &Config) -> Result<String, Failed> {
    let unknown = |why: String| {
        refused(format!(
            "the installed evidence cannot be established: {why}; nothing was changed"
        ))
    };
    let mount = format!(
        "Mount the filesystems of the state and the status directory ({} and {}) and try again",
        cfg.state_dir.display(),
        cfg.status_dir.display()
    );
    for dir in [cfg.journal_dir(), cfg.status_dir.clone()] {
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(_) => {
                return Err(unknown(format!(
                    "{} is not a directory. {mount}",
                    dir.display()
                )));
            }
            // A status directory lost with its disk is made again empty;
            // its evidence ID is restored as the next refusal says (review:
            // R7). A journal directory is not: its open runs would be lost.
            Err(e) if e.kind() == io::ErrorKind::NotFound && dir == cfg.status_dir => {
                return Err(unknown(format!(
                    "{}: {e}. {mount}; if its filesystem is mounted and only the status directory was lost (its disk replaced), make it again as root (systemd-tmpfiles --create {TMPFILES_FILE}), then restore its evidence ID as uninstall then says",
                    dir.display()
                )));
            }
            Err(e) => return Err(unknown(format!("{}: {e}. {mount}", dir.display()))),
        }
    }
    let state_id = cfg.state_dir.join(EVIDENCE_ID);
    let rewrite = format!(
        "install -m 0644 -o root -g root {} {EVIDENCE_FILE}",
        state_id.display()
    );
    let Some(want) = read_evidence_id(Path::new(EVIDENCE_FILE), 0).map_err(|e| {
        unknown(format!(
            "{e}. {mount}; if both are the installed ones and only the record was damaged, write it again from the state directory as root ({rewrite}) and try again"
        ))
    })?
    else {
        return Err(unknown(format!(
            "{EVIDENCE_FILE} is missing, so {} and {} cannot be told from directories made in their place. {mount}; if both are the installed ones and only the record was lost, restore it from the state directory as root ({rewrite}) and try again",
            cfg.state_dir.display(),
            cfg.status_dir.display()
        )));
    };
    for (root, what) in [
        (&cfg.state_dir, "state directory"),
        (&cfg.status_dir, "status directory"),
    ] {
        let in_root = root.join(EVIDENCE_ID);
        let repair = format!(
            "{mount}; if {} is the installed {what} (its filesystem mounted, its contents the service's) and only its evidence ID was lost, restore it as root (install -m 0644 -o root -g root {EVIDENCE_FILE} {}) and try again",
            root.display(),
            in_root.display()
        );
        match read_evidence_id(&in_root, 0).map_err(|e| unknown(format!("{e}. {repair}")))? {
            Some(id) if id == want => {}
            Some(_) => {
                return Err(unknown(format!(
                    "{} holds another evidence ID than {EVIDENCE_FILE}: it is not the {what} install made. {repair}",
                    in_root.display()
                )));
            }
            None => {
                return Err(unknown(format!(
                    "{} has no evidence ID: it is not the {what} install made. {repair}",
                    root.display()
                )));
            }
        }
    }
    Ok(want)
}

/// Refuses the service's start from the installed configuration when its
/// evidence roots are not the ones install made.
///
/// Whatever starts it (systemd at boot, or by hand), when `config` is the
/// installed configuration, [`CONFIG`] by any path (the same file), its
/// evidence must be established ([`evidence_present`]; review cr-1xkapb):
/// [`EVIDENCE_FILE`] present and the state and the status directory of
/// `cfg` both holding its ID. It runs before the service takes its lock,
/// makes its tree, loads the sensor or recovers: started on a state
/// directory made in the place of one whose filesystem is not mounted, the
/// service would find none of the open journals there, so they would
/// never be made `EPOCHLOST`, and its own journals and status log would be
/// hidden once the filesystem is mounted again.
///
/// Another configuration file (a test's) is not checked; with no
/// [`CONFIG`] there is no installed configuration.
///
/// # Errors
///
/// Why the start is refused.
pub fn evidence_at_start(config: &Path, cfg: &Config) -> Result<(), String> {
    let installed = match std::fs::metadata(CONFIG) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{CONFIG}: {e}")),
    };
    let served = std::fs::metadata(config).map_err(|e| format!("{}: {e}", config.display()))?;
    if (served.dev(), served.ino()) != (installed.dev(), installed.ino()) {
        return Ok(());
    }
    evidence_present(cfg).map(|_| ()).map_err(|e| e.message)
}

/// The logs the status directory holds.
pub const STATUS_LOGS: [&str; 2] = ["status.log", "probe.log"];

/// Directories other software shares, which are never an evidence root.
const SHARED_DIRS: [&str; 30] = [
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/media",
    "/mnt",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/local",
    "/var",
    "/var/cache",
    "/var/lib",
    "/var/local",
    "/var/log",
    "/var/opt",
    "/var/spool",
    "/var/tmp",
    "/var/lib/playpen",
    "/var/log/playpen",
];

/// Which evidence root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    /// The state directory: [`STATE_DIRS`] and [`EVIDENCE_ID`].
    State,
    /// The status directory: [`STATUS_LOGS`] and [`EVIDENCE_ID`].
    Status,
}

impl Root {
    const fn what(self) -> &'static str {
        match self {
            Self::State => "state directory",
            Self::Status => "status directory",
        }
    }
}

/// Whether `name` is a file of root's in the evidence root `which` that
/// holds no evidence: a temporary file of [`put`]'s, or [`MADE_ABOVE`].
fn roots_file(which: Root, name: &str) -> bool {
    name == EVIDENCE_ID_NEW
        || (which == Root::State && (name == MADE_ABOVE || name == MADE_ABOVE_NEW))
}

/// Why `dir` cannot be the evidence root `which` that install may hand to
/// the service and `--purge` may remove, if it cannot (review cr-1xkapb);
/// `root` and `service` are the UIDs of root and of the service.
///
/// An evidence root is a dedicated leaf that holds what the service makes
/// and nothing else. It is not a directory other software shares
/// ([`SHARED_DIRS`]). If it exists, it is a real directory (not a symbolic
/// link) of root's or the service's and not a mount point, a bind mount
/// included (`systemd-tmpfiles` would change the owner and mode of what
/// is mounted). A state directory holds at most [`STATE_DIRS`], each a
/// directory of root's or the service's on the same mount and not a mount
/// point holding only regular files of the service's (what the service
/// writes after it drops to its UID). A status directory holds at most
/// [`STATUS_LOGS`], regular files of the service's. Either holds
/// [`EVIDENCE_ID`], a regular file of root's (and perhaps the one an
/// interrupted install left being written). One that holds any file but no
/// evidence ID is not a tree install made, and is refused: install adopts
/// only an empty tree or one an earlier install marked. One that does not
/// exist yet passes: `systemd-tmpfiles` makes it.
#[must_use]
pub fn evidence_root_refusal(dir: &Path, which: Root, root: u32, service: u32) -> Option<String> {
    let what = which.what();
    let shown = dir.display();
    if SHARED_DIRS.iter().any(|s| Path::new(s) == dir) {
        return Some(format!(
            "the {what} {shown} is a directory other software shares; give a directory of its own (such as {shown}/observer)"
        ));
    }
    let m = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => return Some(format!("the {what} {shown}: {e}")),
    };
    if !m.file_type().is_dir() {
        return Some(format!("the {what} {shown} exists and is not a directory"));
    }
    let mount = match mount_of(dir) {
        Ok((_, true)) => {
            return Some(format!(
                "the {what} {shown} is a mount point (a bind mount included); give a directory below it (such as {shown}/observer), so that what is mounted keeps its owner, mode and contents"
            ));
        }
        Ok((id, false)) => id,
        Err(e) => return Some(format!("the {what} {shown}: {e}")),
    };
    if m.uid() != root && m.uid() != service {
        return Some(format!(
            "the {what} {shown} exists and is owned by UID {}, not by root or the service: it is not an earlier install's; give a directory of its own",
            m.uid()
        ));
    }
    let not_ours = |p: &Path, why: &str| {
        Some(format!(
            "the {what} {shown} holds {}, {why}: it is not a directory of the service's own; give a directory of its own",
            p.display()
        ))
    };
    let list = match std::fs::read_dir(dir) {
        Ok(l) => l,
        Err(e) => return Some(format!("the {what} {shown}: {e}")),
    };
    let mut marked = false;
    let mut a_file = None;
    for e in list {
        let name = match e {
            Ok(e) => e.file_name(),
            Err(e) => return Some(format!("the {what} {shown}: {e}")),
        };
        let p = dir.join(&name);
        let m = match std::fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(e) => return Some(format!("the {what} {shown}: {}: {e}", p.display())),
        };
        let name = name.to_string_lossy();
        match which {
            Root::State if STATE_DIRS.contains(&name.as_ref()) => {
                if !m.file_type().is_dir() {
                    return not_ours(&p, "which is not a directory");
                }
                if m.uid() != root && m.uid() != service {
                    return not_ours(&p, "which is not root's or the service's");
                }
                match mount_of(&p) {
                    Ok((id, false)) if id == mount => {}
                    Ok(_) => return not_ours(&p, "which is a mount point or on another mount"),
                    Err(e) => return Some(format!("the {what} {shown}: {}: {e}", p.display())),
                }
                if let Err(why) = service_files(&p, service, &mut a_file) {
                    return Some(format!("the {what} {shown}: {why}"));
                }
            }
            _ if name == EVIDENCE_ID => {
                if !m.file_type().is_file() || m.uid() != root {
                    return not_ours(&p, "which is not a regular file of root's");
                }
                if let Err(why) = read_evidence_id(&p, root) {
                    return Some(format!("the {what} {shown}: {why}"));
                }
                marked = true;
            }
            _ if roots_file(which, &name) => {
                if !m.file_type().is_file() || m.uid() != root {
                    return not_ours(&p, "which is not a regular file of root's");
                }
            }
            Root::Status if STATUS_LOGS.contains(&name.as_ref()) => {
                if !m.file_type().is_file() || m.uid() != service {
                    return not_ours(&p, "which is not a regular file of the service's");
                }
                a_file.get_or_insert(p);
            }
            _ => return not_ours(&p, "which the service does not make"),
        }
    }
    match a_file {
        Some(f) if !marked => Some(format!(
            "the {what} {shown} holds {} but no {EVIDENCE_ID}: it is not a tree install made; give an empty directory or one of its own",
            f.display()
        )),
        _ => None,
    }
}

/// Checks that `dir` holds only regular files of `service`'s, and keeps
/// the first in `a_file`.
fn service_files(dir: &Path, service: u32, a_file: &mut Option<PathBuf>) -> Result<(), String> {
    let list = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in list {
        let p = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if !m.file_type().is_file() {
            return Err(format!(
                "{} is not a regular file, and the service writes only regular files there",
                p.display()
            ));
        }
        if m.uid() != service {
            return Err(format!(
                "{} is owned by UID {}, not by the service, which writes every file there",
                p.display(),
                m.uid()
            ));
        }
        if a_file.is_none() {
            *a_file = Some(p);
        }
    }
    Ok(())
}

/// `STATX_ATTR_MOUNT_ROOT`: the path is the root of a mount.
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;

/// The mount `path` is on (its mount ID) and whether it is the root of a
/// mount, a bind mount of a directory of the same filesystem included, by
/// `statx` without following a last symbolic link.
fn mount_of(path: &Path) -> Result<(u64, bool), String> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| "the path holds a NUL byte".to_owned())?;
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a live struct.
    let r = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            c.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            &raw mut st,
        )
    };
    if r != 0 {
        return Err(format!("statx: {}", io::Error::last_os_error()));
    }
    if st.stx_mask & libc::STATX_MNT_ID == 0 || st.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT == 0
    {
        return Err("the kernel does not say which mount it is on".to_owned());
    }
    Ok((
        st.stx_mnt_id,
        st.stx_attributes & STATX_ATTR_MOUNT_ROOT != 0,
    ))
}

/// [`evidence_root_refusal`] for both evidence roots of `state` and
/// `status`, root's and `service_uid`'s.
fn evidence_roots_refusal(state: &Path, status: &Path, service_uid: u32) -> Option<String> {
    evidence_root_refusal(state, Root::State, 0, service_uid)
        .or_else(|| evidence_root_refusal(status, Root::Status, 0, service_uid))
}

/// [`evidence_root_refusal`] for both evidence roots of `cfg`.
fn evidence_roots_dedicated(cfg: &Config) -> Result<(), Failed> {
    evidence_roots_refusal(&cfg.state_dir, &cfg.status_dir, cfg.service_uid).map_or(Ok(()), |why| {
        Err(refused(format!("{why}; nothing more was changed")))
    })
}

/// Refuses an install that would move the journals or the status log
/// (other `--state-dir` or `--status-dir` than the installed
/// configuration's) unless no service runs and no journal in the old
/// directory is open (review cr-1xkapb): the new service would recover
/// only the new directory, so an old run would never be made `EPOCHLOST`,
/// and uninstall, which checks the configured directory, would not see it.
///
/// A move takes the single-instance lock first, which a running service
/// holds, so no service admits a run between the check and the new
/// configuration; the caller holds the returned lock until the
/// configuration is in place. An installed configuration that cannot be
/// read refuses the install too, and so does one whose evidence cannot be
/// established ([`evidence_present`]), the paths unchanged or not (review
/// cr-1xkapb): `systemd-tmpfiles` would make a journal directory in the
/// place of one that is not mounted, and the service would start on it.
/// The installed evidence ID is returned with the lock, for the new state
/// directory.
fn evidence_stays_reconciled(
    draft: &Config,
) -> Result<(Option<InstanceLock>, Option<String>), Failed> {
    let path = Path::new(CONFIG);
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, None)),
        Err(e) => return Err(refused(format!("{CONFIG}: {e}"))),
    }
    let old = read_config(path).map_err(|e| {
        refused(format!(
            "the installed configuration: {}; nothing was changed",
            e.message
        ))
    })?;
    if old.state_dir == draft.state_dir && old.status_dir == draft.status_dir {
        return Ok((None, Some(evidence_present(&old)?)));
    }
    let stop_first = |why: String| {
        refused(format!(
            "moving the journals from {} and the status log from {} needs a stopped service: {why}; stop it (systemctl stop {UNIT}, which ends its open runs), then install again; nothing was changed",
            old.state_dir.display(),
            old.status_dir.display()
        ))
    };
    let (state, _) = unit_state().map_err(failed)?;
    if !matches!(state.as_str(), "inactive" | "failed" | "") {
        return Err(stop_first(format!("{UNIT} is {state}")));
    }
    let lock = service::take_lock().map_err(|e| stop_first(e.message))?;
    let id = evidence_present(&old)?;
    let dir = old.journal_dir();
    let open =
        open_runs(&dir, old.service_uid).map_err(|e| refused(format!("{}: {e}", dir.display())))?;
    if open.is_empty() {
        return Ok((Some(lock), Some(id)));
    }
    Err(refused(format!(
        "the installed configuration keeps the journals in {} and the status log in {}; {} run(s) open there ({}) would never be reconciled from {} and {}. Install with the installed directories, let the runs end (a run a killed service left open is reconciled by starting it once), then move them; nothing was changed",
        old.state_dir.display(),
        old.status_dir.display(),
        open.len(),
        open.iter()
            .map(|o| o.file.clone())
            .collect::<Vec<_>>()
            .join(", "),
        draft.state_dir.display(),
        draft.status_dir.display()
    )))
}

/// `playpen observer install`: see the module documentation.
#[must_use]
pub fn install(opts: &InstallOptions) -> i32 {
    exit(install_inner(opts))
}

fn install_inner(opts: &InstallOptions) -> Result<(), Failed> {
    need_root()?;
    this_is_the_installed_binary()?;
    let operators = operator_uids(&opts.operators)?;
    for (what, p) in [
        ("--state-dir", &opts.state_dir),
        ("--status-dir", &opts.status_dir),
    ] {
        if let Some(why) = path_refusal(what, p) {
            return Err(refused(format!("{why}; nothing was changed")));
        }
    }
    // IDs no operator has, for checking the paths before the user exists.
    let draft = Config {
        service_uid: u32::MAX - 1,
        service_gid: u32::MAX - 1,
        operators: operators.clone(),
        state_dir: opts.state_dir.clone(),
        status_dir: opts.status_dir.clone(),
        runtime_dir: PathBuf::from(service::RUNTIME_DIR),
    };
    // The paths, checked as the configuration's parser checks them.
    Config::parse(&config_text(&draft)).map_err(|e| refused(e.0))?;
    // Before any change to the host (review: S1).
    for f in [CONFIG, UNIT_FILE, SYSUSERS_FILE, TMPFILES_FILE] {
        let dir = Path::new(f).parent().unwrap_or_else(|| Path::new("/"));
        ancestors_guarded(&nearest_existing(dir).join("x"))
            .map_err(|e| refused(format!("{f}: {e}")))?;
    }
    evidence_ancestors_guarded(&opts.state_dir, &opts.status_dir)
        .map_err(|e| refused(format!("{e}; nothing was changed")))?;
    let (moving, installed) = evidence_stays_reconciled(&draft)?;
    // The state directory of the configuration this install replaces: its
    // record of the directories made above it is carried forward.
    let before = read_config(Path::new(CONFIG)).ok().map(|c| c.state_dir);
    two_durable_filesystems(&opts.state_dir, &opts.status_dir)?;
    // Each directory install makes is recorded as it is made, so that
    // uninstall removes it and nothing else (review: B1, N5, R2); the
    // record's own directory first.
    let mut rec = Recorder::new()?;
    rec.dir_of(MADE_FILE)?;
    rec.dir_of(SYSUSERS_FILE)?;
    put(Path::new(SYSUSERS_FILE), SYSUSERS_TEXT, 0o644).map_err(failed)?;
    run_tool(SYSUSERS, &[SYSUSERS_FILE]).map_err(failed)?;
    let user = nix::unistd::User::from_name(USER)
        .map_err(|e| failed(format!("the user {USER}: {e}")))?
        .ok_or_else(|| failed(format!("systemd-sysusers made no user {USER}")))?;
    let group = nix::unistd::Group::from_name(USER)
        .map_err(|e| failed(format!("the group {USER}: {e}")))?
        .ok_or_else(|| failed(format!("systemd-sysusers made no group {USER}")))?;
    let (uid, gid) = (user.uid.as_raw(), group.gid.as_raw());
    service_ids_allowed(uid, gid, &operators)?;
    let cfg = Config {
        service_uid: uid,
        service_gid: gid,
        ..draft
    };
    // Before systemd-tmpfiles hands them to the service.
    evidence_roots_dedicated(&cfg)?;
    let text = config_text(&cfg);
    if Config::parse(&text).as_ref() != Ok(&cfg) {
        return Err(failed("the configuration does not read back as written"));
    }
    let (state, pid) = unit_state().unwrap_or_default();
    let running = matches!(
        state.as_str(),
        "active" | "activating" | "reloading" | "deactivating"
    );
    make_trees(&mut rec, &cfg)?;
    // The evidence ID before the configuration: an installed configuration
    // always has its state directory's ID at EVIDENCE_FILE.
    mark_evidence(&cfg, installed)?;
    record_made_above(&cfg, before.as_deref()).map_err(failed)?;
    put(Path::new(CONFIG), &text, 0o644).map_err(failed)?;
    record_roots(&[], &[&cfg.state_dir, &cfg.status_dir]).map_err(failed)?;
    rec.dir_of(UNIT_FILE)?;
    put(Path::new(UNIT_FILE), UNIT_TEXT, 0o644).map_err(failed)?;
    run_tool(SYSTEMCTL, &["daemon-reload"]).map_err(failed)?;
    run_tool(SYSTEMCTL, &["enable", UNIT]).map_err(failed)?;
    outln!(
        "playpen observer: installed {UNIT_FILE}, {SYSUSERS_FILE}, {TMPFILES_FILE} and {CONFIG}; service user {USER} (UID {uid}, GID {gid}); operators {}",
        operators
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    );
    // The configuration is in place: a service may start from it now.
    drop(moving);
    if running {
        // The restart's stop ends every run the service admitted (bn-3aka),
        // and lasts while a task of one lives: not waited for here.
        run_tool(SYSTEMCTL, &["restart", "--no-block", UNIT]).map_err(failed)?;
        outln!(
            "playpen observer: upgrade: the running service (PID {pid}) stops admitting now and ends every run it admitted, which read incomplete (stopped); then {BIN} starts with a new epoch"
        );
    } else {
        run_tool(SYSTEMCTL, &["start", UNIT]).map_err(|e| {
            failed(format!(
                "{e}; see systemctl status {UNIT} and journalctl -u {UNIT}"
            ))
        })?;
        let (_, pid) = unit_state().map_err(failed)?;
        outln!("playpen observer: started (PID {pid})");
    }
    Ok(())
}

// ---- uninstall ----

/// `playpen observer uninstall`: see the module documentation.
#[must_use]
pub fn uninstall(purge: bool) -> i32 {
    exit(uninstall_inner(purge))
}

/// Refuses uninstall while a run of `journal_dir`, whose files are UID
/// `euid`'s, is open: before it changes anything, and again (`stopped`)
/// once the service is stopped and the single-instance lock held.
fn no_open_runs(journal_dir: &Path, euid: u32, stopped: bool) -> Result<(), Failed> {
    let open = open_runs(journal_dir, euid)
        .map_err(|e| refused(format!("{}: {e}", journal_dir.display())))?;
    if open.is_empty() {
        return Ok(());
    }
    let runs: Vec<String> = open
        .iter()
        .map(|o| format!("{} ({})", o.file, o.why))
        .collect();
    let mut advice = Vec::new();
    if open.iter().any(|o| o.readable && !o.reboot) {
        advice.push(if stopped {
            format!(
                "Start the service once (systemctl start {UNIT}) to reconcile the runs with no CLOSE (EPOCHLOST, incomplete), then uninstall; a run still open after that start is settled by the first start after a reboot that can read the boot ID ({}): reboot, start the service once, then uninstall",
                super::respond::BootId::PATH
            )
        } else {
            format!(
                "The service observes a run until it ends: end the runs and uninstall again. A run a stopped or crashed service left open is reconciled (EPOCHLOST, incomplete) by the service's next start: start it once (systemctl start {UNIT}), then uninstall; a run still open after that start is settled by the first start after a reboot that can read the boot ID ({}): reboot, start the service once, then uninstall",
                super::respond::BootId::PATH
            )
        });
    }
    if open.iter().any(|o| o.reboot) {
        advice.push(format!(
            "A lost run whose PID namespace its last try did not empty (a walk or a signal failed, tasks outlived SIGKILL, or the boot was not known), or whose last try's result is not known, is tried again at each start and may stay open until a reboot; the first start after a reboot that can read the boot ID ({}) settles it, its boundary being of another boot: start the service once (systemctl start {UNIT}); if the run is still open, reboot and start the service once; then uninstall. A start that cannot read the boot ID settles no run whose boundary was recorded, before a reboot or after it (its step says reason=boot-unknown, and the service says it has no boot ID): make it readable to the service first",
            super::respond::BootId::PATH
        ));
    }
    if open.iter().any(|o| !o.readable) {
        advice.push(format!(
            "A journal that cannot be read is reconciled by nothing, a start included (its recovery logs RECOVER-UNREADABLE), nor is a registration with no journal that cannot be read or is not well-formed (REGISTRATION-UNREADABLE, REGISTRATION-BAD), nor a lost run with no registration recovery can respond from: keep a copy of the run's files (run-<id>.*) as its evidence, move them out of {}, then uninstall",
            journal_dir.display()
        ));
    }
    Err(refused(if stopped {
        format!(
            "{} run(s) are open in {} with the service stopped: {}; the service is stopped and disabled, and nothing was removed. {}",
            open.len(),
            journal_dir.display(),
            runs.join(", "),
            advice.join(". ")
        )
    } else {
        format!(
            "{} run(s) open in {}: {}; nothing was changed. {}",
            open.len(),
            journal_dir.display(),
            runs.join(", "),
            advice.join(". ")
        )
    }))
}

/// Refuses `--purge` of evidence roots that are not the service's own
/// ([`evidence_root_refusal`]) or that have a directory above them a user
/// other than root can change ([`evidence_ancestors_guarded`]).
fn purgeable(state: &Path, status: &Path, service_uid: u32) -> Result<(), Failed> {
    evidence_ancestors_guarded(state, status).map_err(|e| refused(format!("--purge: {e}")))?;
    evidence_roots_refusal(state, status, service_uid)
        .map_or(Ok(()), |why| Err(refused(format!("--purge: {why}"))))
}

/// Whether the user [`USER`] exists.
fn service_user_exists() -> bool {
    nix::unistd::User::from_name(USER).ok().flatten().is_some()
}

/// `e`, an open-run refusal, naming the owner as the cause when the files
/// were checked as root's (`as_root`: no configuration and no service user
/// to give the service's UID), where every file of the service's reads as
/// one that cannot be read (review R9 of bn-9e1y).
fn owner_cause(e: Failed, as_root: bool) -> Failed {
    if !as_root {
        return e;
    }
    Failed {
        message: format!(
            "{} (with no {CONFIG} and no user {USER}, the service's UID is not known, so the journal directory's files were checked as root's: a file another UID owns, the service's included, reads as one that cannot be read for its owner, not its contents; restore {CONFIG} or the user {USER} and try again)",
            e.message
        ),
        ..e
    }
}

/// The UID of the user [`USER`], or root's when there is none.
fn installed_service_uid() -> u32 {
    nix::unistd::User::from_name(USER)
        .ok()
        .flatten()
        .map_or(0, |u| u.uid.as_raw())
}

/// What uninstall says it did.
fn say_uninstalled(removed: &[String], purge: bool, state: &Path, status: &Path) {
    outln!(
        "playpen observer: uninstalled; removed {}",
        if removed.is_empty() {
            "nothing (it was not installed)".to_owned()
        } else {
            removed.join(" ")
        }
    );
    if purge {
        outln!(
            "playpen observer: kept the user and group {USER}, which no file of the service's owns now"
        );
    } else {
        outln!(
            "playpen observer: kept the journals and verdicts in {} and the status logs in {}, and the user and group {USER} that own them (--purge removes the directories)",
            state.display(),
            status.display()
        );
    }
}

/// Why uninstall may not remove the runtime tree, if it may not (review
/// cr-1xkapb): it removes only [`service::RUNTIME_DIR`], the runtime
/// directory install writes into the configuration, so an installed
/// configuration `cfg` naming another one is refused (removing a path an
/// edit put there could remove anything); and that directory, if it
/// exists, must be a real directory of root's with no mount point at it
/// or below it, so that nothing mounted there is removed with it.
fn runtime_removable(cfg: Option<&Config>) -> Result<(), String> {
    let dir = Path::new(service::RUNTIME_DIR);
    if let Some(c) = cfg
        && c.runtime_dir != dir
    {
        return Err(format!(
            "{CONFIG} names the runtime directory {}, not {}, which install writes; uninstall removes only {}: put runtime_dir={} back",
            c.runtime_dir.display(),
            dir.display(),
            dir.display(),
            dir.display()
        ));
    }
    let m = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    if !m.file_type().is_dir() || m.uid() != 0 {
        return Err(format!(
            "{} is not a directory of root's, as the service makes it",
            dir.display()
        ));
    }
    let (mount, root) = mount_of(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if root {
        return Err(format!(
            "{} is a mount point (a bind mount included): what is mounted there is not the service's",
            dir.display()
        ));
    }
    no_mount_below(dir, mount)
}

/// Refuses a directory below `dir`, at any depth, that is a mount point or
/// on another mount than `mount`.
fn no_mount_below(dir: &Path, mount: u64) -> Result<(), String> {
    for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let p = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if m.file_type().is_dir() {
            match mount_of(&p) {
                Ok((id, false)) if id == mount => no_mount_below(&p, mount)?,
                Ok(_) => {
                    return Err(format!(
                        "{} is a mount point or on another mount",
                        p.display()
                    ));
                }
                Err(e) => return Err(format!("{}: {e}", p.display())),
            }
        }
    }
    Ok(())
}

fn uninstall_inner(purge: bool) -> Result<(), Failed> {
    need_root()?;
    let config = Path::new(CONFIG);
    let cfg = match std::fs::symlink_metadata(config) {
        Ok(_) => Some(read_config(config).map_err(|e| refused(e.message))?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(refused(format!("{CONFIG}: {e}"))),
    };
    let journal_dir = cfg
        .as_ref()
        .map_or_else(|| Path::new(STATE_DIR).join("journal"), Config::journal_dir);
    if let Some(c) = &cfg {
        evidence_present(c)?;
    }
    let service_uid = cfg
        .as_ref()
        .map_or_else(installed_service_uid, |c| c.service_uid);
    // With no configuration and no service user, the files are checked as
    // root's (review R9 of bn-9e1y).
    let as_root = cfg.is_none() && !service_user_exists();
    no_open_runs(&journal_dir, service_uid, false).map_err(|e| owner_cause(e, as_root))?;
    runtime_removable(cfg.as_ref())
        .map_err(|why| refused(format!("{why}; nothing was changed")))?;
    let (state, status) = cfg.as_ref().map_or_else(
        || (PathBuf::from(STATE_DIR), PathBuf::from(STATUS_DIR)),
        |c| (c.state_dir.clone(), c.status_dir.clone()),
    );
    if purge {
        purgeable(&state, &status, service_uid).map_err(|e| Failed {
            message: format!("{}; nothing was changed", e.message),
            ..e
        })?;
    }
    if Path::new(UNIT_FILE).exists() {
        // The stop ends any run admitted since the check above, and waits
        // for it to close (bn-3aka); the check under the lock below finds
        // one the stop left open.
        run_tool(SYSTEMCTL, &["disable", "--now", UNIT]).map_err(failed)?;
    }
    let lock = service::take_lock().map_err(|e| Failed {
        status: e.status,
        message: format!("{}; nothing more was removed", e.message),
    })?;
    // Again, with no service running and none able to start (review
    // cr-1xkapb): a run admitted after the first check is open now if the
    // service failed before it closed the run.
    no_open_runs(&journal_dir, service_uid, true).map_err(|e| owner_cause(e, as_root))?;
    if purge {
        purgeable(&state, &status, service_uid)?;
    }
    runtime_removable(cfg.as_ref()).map_err(|why| {
        refused(format!(
            "{why}; the service is stopped and disabled, and nothing was removed"
        ))
    })?;
    let mut removed = remove_runtime(&lock).map_err(failed)?;
    // The records go last, so that an uninstall that fails before the end
    // leaves them for the next (review: R5).
    let mut made = read_made(Path::new(MADE_FILE), MARK.owner);
    for f in [
        UNIT_FILE,
        SYSUSERS_FILE,
        TMPFILES_FILE,
        CONFIG,
        EVIDENCE_FILE,
    ] {
        if remove(Path::new(f)).map_err(failed)? {
            removed.push(f.to_owned());
        }
    }
    run_tool(SYSTEMCTL, &["daemon-reload"]).map_err(failed)?;
    let _ = run_tool(SYSTEMCTL, &["reset-failed", UNIT]);
    // Again right before the removal (review: S1). Refused here, the
    // service is already uninstalled: the rest of uninstall is done, what
    // it removed is said, and it fails (review: R6).
    let kept = if purge {
        evidence_ancestors_guarded(&state, &status).err()
    } else {
        None
    };
    if purge && kept.is_none() {
        made.extend(read_made(&state.join(MADE_ABOVE), MARK.owner));
        purge_roots(&state, &status, &mut removed).map_err(failed)?;
    }
    let kept_roots =
        remove_unused_roots(cfg.as_ref(), service_uid, &mut made, &mut removed).map_err(failed)?;
    if remove(Path::new(MADE_FILE)).map_err(failed)? {
        removed.push(MADE_FILE.to_owned());
    }
    // Only the directories install made, if empty (review: B1, N5): never
    // a parent an administrator made, such as /srv. Those above the kept
    // evidence are not empty, and stay in its record for a later --purge.
    removed.extend(remove_made(&made, MARK));
    if remove(Path::new(LOCK)).map_err(failed)? {
        removed.push(LOCK.to_owned());
    }
    drop(lock);
    for k in &kept_roots {
        outln!(
            "playpen observer: kept {k}; an install that did not finish recorded an evidence root there: remove it by hand if nothing in it is wanted"
        );
    }
    if let Some(e) = kept {
        say_uninstalled(&removed, false, &state, &status);
        return Err(failed(format!(
            "--purge: {e}; the service is uninstalled, and {} and {} were kept: remove them as root once only root can change the directories above them",
            state.display(),
            status.display()
        )));
    }
    say_uninstalled(&removed, purge, &state, &status);
    Ok(())
}

/// Removes the pins left and the runtime tree under the single-instance
/// `lock`; what it removed.
fn remove_runtime(lock: &InstanceLock) -> Result<Vec<String>, String> {
    let mut removed = Vec::new();
    if remove_stale_pins(lock, Path::new(PIN_DIR))? {
        removed.push(PIN_DIR.to_owned());
    }
    let runtime = Path::new(service::RUNTIME_DIR);
    match std::fs::remove_dir_all(runtime) {
        Ok(()) => removed.push(runtime.display().to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", runtime.display())),
    }
    // /run/playpen, playpen's own name on a tmpfs, which the tmpfiles file
    // makes again at every boot: removed when empty.
    if let Some(up) = runtime.parent() {
        remove_empty_dir(up);
    }
    Ok(removed)
}

/// Removes the roots of [`ROOTS_FILE`] that the installed configuration
/// `cfg` does not name, and the record (review: th-1kujmu): those of an
/// install that stopped before its configuration named them hold no
/// evidence, so they go with or without `--purge` when they hold only what
/// install put there ([`remove_unused_root`]). Each removed is added to
/// `removed`, and what a state root recorded made above it to `made`; the
/// ones kept, with why, are returned.
fn remove_unused_roots(
    cfg: Option<&Config>,
    service_uid: u32,
    made: &mut Vec<Made>,
    removed: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    let mut kept = Vec::new();
    for (which, root) in read_roots(Path::new(ROOTS_FILE)) {
        if cfg.is_some_and(|c| c.state_dir == root.path || c.status_dir == root.path) {
            continue;
        }
        match remove_unused_root(&root, which, service_uid, made) {
            Ok(true) => removed.push(root.path.display().to_string()),
            Ok(false) => {}
            Err(why) => kept.push(format!("{}: {why}", root.path.display())),
        }
    }
    if remove(Path::new(ROOTS_FILE))? {
        removed.push(ROOTS_FILE.to_owned());
    }
    Ok(kept)
}

/// Removes the status directory `status`, then the state directory
/// `state` with its record of the directories made above them
/// ([`MADE_ABOVE`]) last, so that a removal that fails leaves the record
/// (review: R5); each one removed is added to `removed`.
fn purge_roots(state: &Path, status: &Path, removed: &mut Vec<String>) -> Result<(), String> {
    let gone = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    match std::fs::remove_dir_all(status) {
        Ok(()) => removed.push(status.display().to_string()),
        Err(e) if gone(&e) => {}
        Err(e) => return Err(format!("{}: {e}", status.display())),
    }
    let list = match std::fs::read_dir(state) {
        Ok(l) => l,
        Err(e) if gone(&e) => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", state.display())),
    };
    for e in list {
        let e = e.map_err(|e| format!("{}: {e}", state.display()))?;
        if e.file_name() == MADE_ABOVE {
            continue;
        }
        let p = e.path();
        let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if m.file_type().is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        }
        .map_err(|e| format!("{}: {e}", p.display()))?;
    }
    remove(&state.join(MADE_ABOVE))?;
    std::fs::remove_dir(state).map_err(|e| format!("{}: {e}", state.display()))?;
    removed.push(state.display().to_string());
    Ok(())
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
