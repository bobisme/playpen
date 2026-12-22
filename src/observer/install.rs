//! Install, upgrade and uninstall the observer service (bn-24co; plan
//! 14.17, 19.2: "installation, upgrade, crash recovery, uninstall"; LIFE-06).
//!
//! `playpen observer install --operator USER...` runs as root, from the
//! installed binary [`BIN`] (README, Install), and:
//!
//! 1. checks, before it changes anything (review: N6 of bn-24co), the
//!    paths, the operators' subordinate ranges, the IDs of the service
//!    user [`USER`] when it is there already (not root's, not an
//!    operator's, in no operator's subordinate range: the launcher refuses
//!    such a service; plan 14.17's trust anchors), a state and status
//!    directory on two different durable filesystems (told apart by their
//!    superblock's device, so two subvolumes of one btrfs are one), evidence
//!    roots dedicated to the service ([`evidence_root_refusal`]), an
//!    installed configuration whose evidence can be established
//!    ([`EVIDENCE_FILE`]), and evidence IDs that keep each status log with
//!    the journals of its runs (review: N2 of bn-24co): a refusal exits
//!    [`crate::cli::EXIT_REFUSED`] and leaves the host as it was;
//! 2. writes the unit ([`UNIT_FILE`], `packaging/systemd/playpen-observer.service`)
//!    and the sysusers file ([`SYSUSERS_FILE`]), and runs `systemd-sysusers`
//!    on it, which makes the system user and group [`USER`]; checks the
//!    user's IDs again (a refusal now exits 1 and says to uninstall);
//! 3. makes the evidence roots with `systemd-tmpfiles --create` on a staged
//!    tmpfiles file ([`TMPFILES_STAGED`]) made from the configuration's
//!    layout, records the evidence ID, writes the configuration
//!    [`super::service::CONFIG`] with the user's numeric IDs and the
//!    operators' UIDs (only when it changed), and then moves the tmpfiles
//!    file into place ([`TMPFILES_FILE`]); each directory install makes is
//!    recorded before it is made ([`MADE_FILE`], [`ROOTS_FILE`]);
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
//! removes the pins left, the admission sockets and the runtime directory
//! (walked with a few descriptors whatever its depth, [`walk_tree`]),
//! the lock, the unit, sysusers, tmpfiles and configuration files, and
//! reloads systemd. It keeps the journals, verdicts and status logs, and the
//! user and group that own them, so that no later account is given the
//! UID of that evidence; evidence roots not at the default paths are
//! recorded in [`KEPT_FILE`] first. `--purge` removes the state and status
//! directories too, those of the configuration or of that record; one
//! that fails midway finishes the uninstall and exits 1, keeping the
//! records of what is left (review: S3 of bn-3d7x). The user and group
//! stay. Uninstall says why it keeps each directory install made that it
//! keeps.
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

/// An observed-native qualification that did not finish may have left the
/// service as its suite changed it: install and uninstall wait until it
/// is put back (independent review F4 of bn-2rlo), and hold the
/// qualification lock until they return so that none begins while they
/// change the host (review cr-cfym68, round 8). (`unpin`, the unit's
/// `ExecStopPost`, does not: it runs as the suite stops the unit.)
fn no_pending_qualification() -> Result<crate::qualification::pending::Lock, Failed> {
    crate::qualification::pending::exclude().map_err(refused)
}

/// Runs `change`, install or uninstall, as root under the qualification
/// lock ([`no_pending_qualification`]), then removes the lock's directory,
/// which is qualify's and was only borrowed, whether `change` succeeded,
/// refused or failed: neither leaves it (bn-1nvn). What came of that is
/// [`ended`]'s to judge.
fn with_qualify_lock(change: impl FnOnce() -> Result<(), Failed>) -> Result<(), Failed> {
    need_root()?;
    let lock = no_pending_qualification()?;
    let done = change();
    let (done, said) = ended(done, lock.remove_unused());
    if let Some(said) = said {
        sayln!("playpen observer: {said}");
    }
    done
}

/// The command's result and what else to say on stderr, from `done`, what
/// its change came to, and `removed`, what came of removing qualify's state
/// directory. A directory that stays, for what else it holds or because it
/// could not be removed (a filesystem mounted at it, for one), is said and
/// changes nothing. A lock that was lost is no such thing: others were not
/// excluded to the end, so a success becomes a failure; `done`'s own
/// failure or refusal stands.
fn ended(
    done: Result<(), Failed>,
    removed: Result<Vec<String>, crate::qualification::pending::Unremoved>,
) -> (Result<(), Failed>, Option<String>) {
    use crate::qualification::pending::{DIR, Unremoved};
    let why = match removed {
        Ok(others) if others.is_empty() => return (done, None),
        Ok(others) => format!("it holds {}", others.join(", ")),
        Err(Unremoved::Stays(e)) => e,
        Err(Unremoved::Lost(e)) => {
            let lost = format!(
                "the qualification lock went while this ran ({e}): another qualification, install or uninstall may have changed the host meanwhile"
            );
            return match done {
                Ok(()) => (
                    Err(failed(format!(
                        "{lost}. This command made its own changes; once nothing else runs, run it again"
                    ))),
                    None,
                ),
                Err(f) => (Err(f), Some(lost)),
            };
        }
    };
    let said = format!("kept {DIR}, qualify's state directory: {why}");
    (done, Some(said))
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
pub fn remove_stale_pins(lock: &InstanceLock, dir: &Path) -> Result<bool, String> {
    remove_stale_pins_of(lock, dir, (0, 0))
}

/// [`remove_stale_pins`] for pins whose directory is of `owner` (UID and
/// GID), root's but in a test (review: N9 of bn-24co: there each check is
/// reached).
fn remove_stale_pins_of(
    _lock: &InstanceLock,
    dir: &Path,
    owner: (u32, u32),
) -> Result<bool, String> {
    let m = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mode = m.mode() & 0o7777;
    if !m.file_type().is_dir() || (m.uid(), m.gid()) != owner || mode != 0o700 {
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
/// A journal with a closed mark that matches it
/// ([`journal::closed_mark_at`]: the journal ends, where the mark says,
/// with a well-formed `CLOSE`) is closed, and only that `CLOSE` is read;
/// one whose mark does not match is open and unreadable, as no start
/// settles it, whatever the rest of it holds (bn-2wci). A journal with no
/// mark is read whole.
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
/// or not: [`MAX_JOURNAL_DIR_RUNS`] closed runs, each with the files a
/// closed run keeps (its journal, its registration and its closed mark).
pub const MAX_JOURNAL_DIR_ENTRIES: usize = MAX_JOURNAL_DIR_RUNS * FILES_PER_CLOSED_RUN;

/// The closed runs a journal directory may hold for [`open_runs`]: the
/// entry bound counts every file of theirs (review F2 of bn-2wci's Mythos
/// review: the marks had made it 33,333 runs).
pub const MAX_JOURNAL_DIR_RUNS: usize = 100_000;

/// The files a closed run keeps in the journal directory:
/// `run-<id>.journal`, `run-<id>.reg` (nothing removes it) and
/// `run-<id>.closed` (bn-2wci).
pub const FILES_PER_CLOSED_RUN: usize = 3;

/// The most bytes of journals [`open_runs`] reads, in all.
pub const MAX_JOURNAL_BYTES_READ: u64 = 16 << 30;

/// [`open_runs`]'s refusal past its entry bound, `max`.
///
/// Two bounds, two pieces of advice (review F2 of bn-2wci's Mythos
/// review): the service's marks lower the bytes read, never the entries.
fn past_entries(max: usize) -> io::Error {
    io::Error::other(format!(
        "it holds more than {max} entries, more than root lists to find the open runs (a closed run keeps {FILES_PER_CLOSED_RUN} files there). A start of the service does not lower that: move closed runs' files (run-<id>.*) and anything else out of it, keeping them as the runs' evidence, then try again"
    ))
}

/// [`open_runs`]'s refusal past its bound on bytes read, `max`.
fn past_bytes(max: u64) -> io::Error {
    io::Error::other(format!(
        "it holds more than {max} bytes of journals to read whole, more than root reads to find the open runs. Closed journals with no closed mark (run-<id>.closed) are read whole. Start the service (systemctl start {UNIT}): its ready line says how many it will mark (to-mark=N on its stdout). When N is not 0, leave it running while no run is open until it says it marked them (\"marked N closed journal(s)\" on its stderr), then try again. When N is 0, a start does not lower the bytes: the journals read whole are ones the service does not mark (runs with no CLOSE, or bytes after it), so move closed and settled runs' files out of it, keeping them as the runs' evidence, then try again"
    ))
}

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
            return Err(past_entries(max_entries));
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
        // Closed by its mark: only its CLOSE read, where the mark says. A
        // mark that does not match is no proof of a close: the run is open
        // and no start settles it (bn-2wci).
        if let Some(d) = checked.as_ref() {
            let (mark, read) = journal::closed_mark_at(d, run, euid);
            bytes_read += read;
            if bytes_read > max_bytes {
                return Err(past_bytes(max_bytes));
            }
            match mark {
                journal::ClosedMark::Closed(_) => continue,
                journal::ClosedMark::Bad(_, why) => {
                    out.push(OpenRun {
                        run,
                        file,
                        why: format!("its closed mark does not match its journal: {why}"),
                        readable: false,
                        reboot: false,
                    });
                    continue;
                }
                journal::ClosedMark::Unmarked => {}
            }
        }
        let read = checked
            .as_ref()
            .map_or(Err(libc::EBADF), |d| journal_bytes(d, run, euid));
        bytes_read += read.as_ref().map_or(0, |b| b.len() as u64);
        if bytes_read > max_bytes {
            return Err(past_bytes(max_bytes));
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
/// top down: each `mark.owner`'s, mode 0755, marked with `token`.
///
/// Each is passed to `made` right before it is made (review: N3 of bn-3d7x), so
/// that a kill or a power loss leaves no directory that no record names: a
/// recorded path with no directory, or with one that does not hold the
/// token, is harmless, for removal goes by the mark. When `made` fails,
/// the directory is not made.
///
/// Every step is relative to the directory above, opened without
/// following a link, which only `mark.owner` may be able to change: no one
/// else can make a directory first or put another in its place. One made
/// meanwhile by another is refused (`mkdir` fails). A directory whose mark
/// cannot be set because the filesystem has no such attributes (`ENOTSUP`)
/// or refuses them to this process (`EPERM`) is made and kept unmarked, so
/// uninstall keeps it; this is said on stderr. A directory whose mark
/// fails otherwise (`ENOSPC`, `EDQUOT`, ...; review: N2 of bn-3d7x), or
/// that cannot be finished (opened, chmod), is removed again before the
/// error is returned (review: th-2seaco).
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
        made(Made {
            token: token.to_owned(),
            path: at.clone(),
        })?;
        // SAFETY: a live directory descriptor and a NUL-terminated name.
        if unsafe { libc::mkdirat(fd.as_raw_fd(), c.as_ptr(), 0o700) } != 0 {
            return Err(format!("{shown}: mkdir: {}", io::Error::last_os_error()));
        }
        let finish = || -> Result<OwnedFd, String> {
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
            if !marked && !matches!(why.raw_os_error(), Some(libc::ENOTSUP | libc::EPERM)) {
                return Err(format!(
                    "{shown}: cannot set its mark ({}): {why}",
                    mark.attr.to_string_lossy()
                ));
            }
            // SAFETY: a live descriptor.
            if unsafe { libc::fchmod(next.as_raw_fd(), 0o755) } != 0 {
                return Err(format!("{shown}: chmod: {}", io::Error::last_os_error()));
            }
            if !marked {
                sayln!(
                    "playpen observer: made {shown} but cannot mark it as install's ({} {why}); uninstall keeps it",
                    mark.attr.to_string_lossy()
                );
            }
            Ok(next)
        };
        fd = match finish() {
            Ok(next) => next,
            // Removed now, while it is still empty, through the same
            // handle on the directory above (review: th-2seaco).
            Err(e) => return Err(format!("{e}; {}", unmake(&fd, &c, &at))),
        };
    }
    Ok(())
}

/// Removes the empty directory `name` in `dir` (at `at`) that
/// [`make_dirs`] has just made and could not finish or mark; says whether
/// it is gone.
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

/// The record at `path`, a file of `owner`'s (root's) ([`read_owned`]):
/// none when it is not there.
///
/// # Errors
///
/// Why a record that is there cannot be used: not a regular file of
/// `owner`'s, too large, unreadable, empty (install removes a record
/// rather than leave it empty: [`record_made`], [`remove_made_dirs`];
/// review th-2mjpyr), not UTF-8, or a line that is not `TOKEN PATH` (the
/// earlier form `DEV INO PATH` of bn-24co is not).
/// Install and uninstall refuse then ([`record_damaged`]): a record read as
/// holding nothing would be written again or removed, and the directories
/// it named left in none (review: F3 of bn-mjx1).
pub fn read_made(path: &Path, owner: u32) -> Result<Vec<Made>, String> {
    let Some(bytes) = read_owned(path, owner, MAX_MADE)? else {
        return Ok(Vec::new());
    };
    if bytes.is_empty() {
        return Err(format!(
            "{} is empty: a record install writes names a directory at least",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let bad = || {
            format!(
                "{}: line {} ({line:?}) is not TOKEN PATH",
                path.display(),
                n + 1
            )
        };
        let (token, p) = line.split_once(' ').ok_or_else(bad)?;
        let path = PathBuf::from(p);
        if !is_hex32(token) || names(&path).is_err() || path == Path::new("/") {
            return Err(bad());
        }
        out.push(Made {
            token: token.to_owned(),
            path,
        });
    }
    Ok(out)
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

/// Whether the record of `m` is kept when a record is written again.
///
/// It is when its directory is still the one install made
/// ([`still_made`]), or cannot be opened to tell (gone, or on a filesystem
/// not mounted now; review: N7 of bn-3d7x). A recorded path with no directory of install's is
/// harmless, for removal goes by the mark; one whose directory is there
/// without the mark or with another token is not install's any more.
#[must_use]
pub fn still_recorded(m: &Made, mark: Mark) -> bool {
    open_dir(&m.path).map_or(true, |fd| token_of(&fd, mark).is_some_and(|t| t == m.token))
}

/// What a record holding `old` holds once `new` is added: what of `old` is
/// still recorded ([`still_recorded`]), and what of `new` names a path not
/// in it yet.
#[must_use]
pub fn merged(old: Vec<Made>, new: Vec<Made>, mark: Mark) -> Vec<Made> {
    let mut all: Vec<Made> = old
        .into_iter()
        .filter(|m| still_recorded(m, mark))
        .collect();
    for m in new {
        if !all.iter().any(|a| a.path == m.path) {
            all.push(m);
        }
    }
    all
}

/// Writes the record at `path`: what it holds and `new` ([`merged`]);
/// removes it when that is nothing, so that a record that is there names a
/// directory at least and an empty one reads as cut short ([`read_made`];
/// review th-2mjpyr).
fn record_made(path: &Path, new: Vec<Made>) -> Result<(), String> {
    record_made_with(path, new, MARK)
}

/// [`record_made`], with the mark `mark`.
fn record_made_with(path: &Path, new: Vec<Made>, mark: Mark) -> Result<(), String> {
    let all = merged(read_made(path, mark.owner)?, new, mark);
    if all.is_empty() {
        return remove(path).map(|_| ());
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

    /// Makes `dir` and what is missing above it ([`make_dirs`]), each
    /// recorded before it is made; those made before the record's own
    /// directory are recorded once it is there. One that could not be
    /// marked (a filesystem without `trusted.` attributes) leaves the
    /// record again at once: uninstall can never remove it, and install
    /// said so.
    fn dirs(&mut self, dir: &Path) -> Result<(), Failed> {
        let record = Path::new(MADE_FILE);
        let there = || record.parent().is_some_and(Path::is_dir);
        let pending = &mut self.pending;
        let mut now = Vec::new();
        let r = make_dirs(dir, MARK, &self.token, &mut |m| {
            now.push(m.clone());
            pending.push(m);
            if there() {
                record_made(record, std::mem::take(pending))
            } else {
                Ok(())
            }
        });
        let unmarked = now.iter().any(|m| !still_recorded(m, MARK));
        // The record's own directory, and any made above it, made since;
        // and the record without a directory left unmarked.
        let flushed = if (!pending.is_empty() || unmarked) && there() {
            record_made(record, std::mem::take(pending))
        } else {
            Ok(())
        };
        r.and(flushed).map_err(failed)
    }

    /// Makes the directory of the file `f`.
    fn dir_of(&mut self, f: &str) -> Result<(), Failed> {
        self.dirs(Path::new(f).parent().unwrap_or_else(|| Path::new("/")))
    }

    /// Makes the evidence root `dir` (`which`), whose directory above is
    /// there, and records it in [`ROOTS_FILE`] as soon as it is made and
    /// marked (review: th-3ehpk6). A root that is there already is not
    /// made and not recorded. One recorded here that is not there after a
    /// failure (its mkdir failed, or it was removed again) leaves the
    /// record: uninstall keeps the record of a root that is not there, as
    /// one whose filesystem may not be mounted (review cr-2hz8t9).
    fn root(&self, which: Root, dir: &Path) -> Result<(), Failed> {
        let mut recorded = false;
        let r = make_dirs(dir, MARK, &self.token, &mut |m| {
            recorded |= m.path == dir;
            record_roots(&[(which, m)], &[])
        });
        let Err(e) = r else {
            return Ok(());
        };
        let absent =
            matches!(std::fs::symlink_metadata(dir), Err(x) if x.kind() == io::ErrorKind::NotFound);
        if recorded
            && absent
            && let Err(e2) = record_roots(&[], &[dir])
        {
            return Err(failed(format!(
                "{e}; {ROOTS_FILE} still records {}, which is not there: {e2}",
                dir.display()
            )));
        }
        Err(failed(e))
    }
}

/// The roots [`ROOTS_FILE`] holds, each with the token it was marked with:
/// none when it is not there.
///
/// # Errors
///
/// Why a record that is there cannot be used: not a regular file of
/// root's, too large, unreadable, not UTF-8, empty ([`record_roots`]
/// removes it rather than leave it empty), or a line that is not `state
/// TOKEN PATH` or `status TOKEN PATH` (the earlier form, with no token, is
/// not). Install and uninstall refuse then ([`record_damaged`]; review: F3
/// of bn-mjx1).
pub fn read_roots(path: &Path) -> Result<Vec<(Root, Made)>, String> {
    read_roots_of(path, MARK.owner)
}

/// [`read_roots`], of a record of `owner`'s.
fn read_roots_of(path: &Path, owner: u32) -> Result<Vec<(Root, Made)>, String> {
    let Some(bytes) = read_owned(path, owner, MAX_MADE)? else {
        return Ok(Vec::new());
    };
    if bytes.is_empty() {
        return Err(format!(
            "{} is empty: a record install writes holds a root at least",
            path.display()
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| format!("{}: not UTF-8", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let bad = || {
            format!(
                "{}: line {} ({line:?}) is not state|status TOKEN PATH",
                path.display(),
                n + 1
            )
        };
        let mut parts = line.splitn(3, ' ');
        let which = match parts.next() {
            Some("state") => Root::State,
            Some("status") => Root::Status,
            _ => return Err(bad()),
        };
        let (Some(token), Some(p)) = (parts.next(), parts.next()) else {
            return Err(bad());
        };
        let path = PathBuf::from(p);
        if !is_hex32(token) || names(&path).is_err() || path == Path::new("/") {
            return Err(bad());
        }
        out.push((
            which,
            Made {
                token: token.to_owned(),
                path,
            },
        ));
    }
    Ok(out)
}

/// Why install or uninstall refuses a damaged record of the directories
/// install made ([`read_made`], [`read_roots`]): `why`, the record, and its
/// repair. The record is not removed or written again, so the directories
/// it names stay recorded (review: F3 of bn-mjx1).
fn record_damaged(why: &str) -> Failed {
    refused(format!(
        "{why}; nothing was changed. The records of the directories install made ({MADE_FILE}, {ROOTS_FILE}, and {MADE_ABOVE} in a state directory) are what install and uninstall remove directories by, so a damaged one is not removed or written again: restore it, or write it again as root, one line TOKEN PATH for each directory in {MADE_FILE} or {MADE_ABOVE} and one line state TOKEN PATH or status TOKEN PATH for each root in {ROOTS_FILE} (TOKEN is the directory's {} attribute: getfattr -n {} PATH), and try again. Deleting it instead keeps every directory it named: then remove those by hand",
        MARK.attr.to_string_lossy(),
        MARK.attr.to_string_lossy()
    ))
}

/// Refuses, before any change, when a record install or uninstall would
/// read is damaged ([`record_damaged`]): [`MADE_FILE`], [`ROOTS_FILE`],
/// and [`MADE_ABOVE`] in each of `states` and in each state root
/// [`ROOTS_FILE`] names.
fn records_readable(states: &[&Path]) -> Result<(), Failed> {
    read_made(Path::new(MADE_FILE), MARK.owner).map_err(|e| record_damaged(&e))?;
    let unfinished = read_roots(Path::new(ROOTS_FILE)).map_err(|e| record_damaged(&e))?;
    let more = unfinished
        .iter()
        .filter(|(w, _)| *w == Root::State)
        .map(|(_, m)| m.path.as_path());
    for state in states.iter().copied().chain(more) {
        read_made(&state.join(MADE_ABOVE), MARK.owner).map_err(|e| record_damaged(&e))?;
    }
    Ok(())
}

/// Writes [`ROOTS_FILE`]: what it holds but `named`, and `add`; removes it
/// when nothing is left.
fn record_roots(add: &[(Root, Made)], named: &[&Path]) -> Result<(), String> {
    let mut all = read_roots(Path::new(ROOTS_FILE))?;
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
        made.extend(read_made(&dir.join(MADE_ABOVE), MARK.owner)?);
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
///
/// The text goes to [`TMPFILES_STAGED`], which `systemd-tmpfiles` reads
/// only when named, not at boot; [`install_tmpfiles`] puts it in place once
/// the configuration names these roots, so that an install that fails
/// first leaves the installed tmpfiles file and the configuration agreeing
/// (review: N9 of bn-3d7x): at boot, and in the repair a refusal names.
fn make_trees(rec: &mut Recorder, cfg: &Config) -> Result<(), Failed> {
    rec.dir_of(TMPFILES_FILE)?;
    put(Path::new(TMPFILES_STAGED), &tmpfiles_text(cfg), 0o644).map_err(failed)?;
    for (which, d) in [
        (Root::State, &cfg.state_dir),
        (Root::Status, &cfg.status_dir),
    ] {
        rec.dirs(d.parent().unwrap_or_else(|| Path::new("/")))?;
        rec.root(which, d)?;
    }
    run_tool(TMPFILES, &["--create", TMPFILES_STAGED]).map_err(failed)?;
    Ok(())
}

/// The tmpfiles text of an install that has not put its configuration in
/// place yet; not a `.conf` file, so `systemd-tmpfiles` does not read it at
/// boot.
pub const TMPFILES_STAGED: &str = "/usr/local/lib/tmpfiles.d/playpen-observer.conf.staged";

/// The most of an installed configuration install reads to compare.
const MAX_CONFIG_READ: u64 = 64 * 1024;

/// Renames [`TMPFILES_STAGED`] to [`TMPFILES_FILE`] and syncs the
/// directory.
fn install_tmpfiles() -> Result<(), String> {
    std::fs::rename(TMPFILES_STAGED, TMPFILES_FILE)
        .map_err(|e| format!("{TMPFILES_STAGED}: rename to {TMPFILES_FILE}: {e}"))?;
    let dir = Path::new(TMPFILES_FILE)
        .parent()
        .unwrap_or_else(|| Path::new("/"));
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: fsync: {e}", dir.display()))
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
    let earlier = match before.filter(|b| *b != cfg.state_dir) {
        Some(b) => read_made(&b.join(MADE_ABOVE), MARK.owner)?,
        None => Vec::new(),
    };
    let new = read_made(Path::new(MADE_FILE), MARK.owner)?
        .into_iter()
        .filter(above)
        .chain(earlier)
        .filter(|m| still_recorded(m, MARK))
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
#[expect(
    clippy::disallowed_methods,
    reason = "the observer's install, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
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

/// The filesystem ([`journal::filesystem_of`]: its superblock's device, not
/// `st_dev`, which differs between two subvolumes of one btrfs) and the
/// filesystem type of the nearest existing directory at or above `p`.
fn fs_of(p: &Path) -> Result<((u32, u32), i64, PathBuf), String> {
    let at = nearest_existing(p);
    let f = File::open(at).map_err(|e| format!("{}: {e}", at.display()))?;
    let dev = journal::filesystem_of(&f).map_err(|e| format!("{}: {e}", at.display()))?;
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

/// Why install refuses `state` and `status` as not two durable
/// filesystems, if it does ([`two_durable_filesystems`]); for the guest
/// test that mounts two subvolumes of one btrfs (`tests/guest_btrfs.rs`).
#[must_use]
pub fn two_filesystems_refusal(state: &Path, status: &Path) -> Option<String> {
    two_durable_filesystems(state, status)
        .err()
        .map(|f| f.message)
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

/// The operators with their user names, and the texts of `/etc/subuid`
/// and `/etc/subgid`, as [`ids_refusal`] reads them. It fails closed: an
/// operator without a user entry (whose ranges by name could not be
/// found), a lookup that fails, a range file that exists but cannot be
/// read, or a malformed line for an operator ([`ranges_refusal`]) refuses
/// the install. A range file that does not exist grants no range.
type Ranges = (Vec<(u32, String)>, [String; 2]);

fn operators_ranges(operators: &[u32]) -> Result<Ranges, Failed> {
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
    let [user, group]: [String; 2] = texts.try_into().map_err(|_| failed("two range files"))?;
    Ok((named, [user, group]))
}

/// [`ids_refusal`] with the host's files and user names
/// ([`operators_ranges`]).
fn service_ids_allowed(uid: u32, gid: u32, operators: &[u32]) -> Result<(), Failed> {
    let (named, [user, group]) = operators_ranges(operators)?;
    ids_refusal(uid, gid, &named, &user, &group).map_or(Ok(()), |why| Err(refused(why)))
}

/// The UID and GID of the user and group [`USER`] when both are there
/// already (an upgrade, or an install after an uninstall, which keeps
/// them), so that install can check them before it changes anything
/// (review: N6 of bn-24co).
fn existing_service_ids() -> Result<Option<(u32, u32)>, Failed> {
    let user =
        nix::unistd::User::from_name(USER).map_err(|e| refused(format!("the user {USER}: {e}")))?;
    let group = nix::unistd::Group::from_name(USER)
        .map_err(|e| refused(format!("the group {USER}: {e}")))?;
    Ok(user
        .zip(group)
        .map(|(u, g)| (u.uid.as_raw(), g.gid.as_raw())))
}

/// `f`, a refusal or failure after install changed the host, as a failure
/// (review: N11 of bn-3d7x): the refused status says nothing changed.
fn after_changes(f: Failed) -> Failed {
    let Failed { message, .. } = f;
    failed(format!(
        "{}; install had already changed the host (the files and directories it made so far are recorded): run {BIN} observer uninstall to remove them, or install again once the cause is gone",
        message
            .trim_end_matches("; nothing was changed")
            .trim_end_matches("; nothing more was changed")
    ))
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

/// Whether the evidence root `dir` (`which`) holds what a service wrote:
/// a file in the journal, probe or reports directory of a state directory,
/// or a status or probe log in a status directory.
fn holds_evidence(dir: &Path, which: Root) -> bool {
    match which {
        Root::State => STATE_DIRS
            .iter()
            .any(|d| std::fs::read_dir(dir.join(d)).is_ok_and(|mut l| l.next().is_some())),
        Root::Status => STATUS_LOGS
            .iter()
            .any(|f| std::fs::symlink_metadata(dir.join(f)).is_ok()),
    }
}

/// The evidence ID install gives the evidence roots `state` and `status`:
/// `installed` (the installed configuration's, when there is one), or the
/// ID the roots have, or a new one (`None`). Checked before install changes
/// anything (review: N2 of bn-24co), so that no journals are parted from
/// the status log that names their runs, nor joined to another install's:
/// refused when a root holds another evidence ID than `installed`, when
/// the two roots hold two IDs, and when one root holds an ID and evidence
/// (a service ran on it) and the other holds no ID (it is not the root
/// that was beside it). A root of an install that did not finish holds no
/// evidence: its ID is given to the other.
fn evidence_id_for(
    state: &Path,
    status: &Path,
    installed: Option<String>,
) -> Result<Option<String>, Failed> {
    let state_has = read_evidence_id(&state.join(EVIDENCE_ID), 0).map_err(refused)?;
    let status_has = read_evidence_id(&status.join(EVIDENCE_ID), 0).map_err(refused)?;
    let shown = |p: &Path, id: &str| format!("{} holds the evidence ID {id}", p.display());
    let keep = "nothing was changed: keep each install's journals with its status log, and give a new directory (or both of that install's) instead";
    if let Some(want) = &installed {
        for (dir, has) in [(state, &state_has), (status, &status_has)] {
            if let Some(id) = has.as_ref().filter(|id| *id != want) {
                return Err(refused(format!(
                    "{}, another install's than the installed evidence's ({want}); {keep}",
                    shown(dir, id)
                )));
            }
        }
        return Ok(installed);
    }
    match (&state_has, &status_has) {
        (Some(a), Some(b)) if a != b => Err(refused(format!(
            "{} and {}: they are two installs' evidence roots; {keep}",
            shown(state, a),
            shown(status, b)
        ))),
        (Some(id), None) | (None, Some(id)) => {
            let (has, which, other) = if state_has.is_some() {
                (state, Root::State, status)
            } else {
                (status, Root::Status, state)
            };
            if holds_evidence(has, which) {
                return Err(refused(format!(
                    "{} and evidence an earlier service wrote, and {} holds no evidence ID: it is not the {} that was beside it, so {}; {keep}",
                    shown(has, id),
                    other.display(),
                    if which == Root::State {
                        "status directory"
                    } else {
                        "state directory"
                    },
                    if which == Root::State {
                        "these journals would be parted from the status log that names their runs"
                    } else {
                        "this status log would be parted from the journals of its runs"
                    }
                )));
            }
            Ok(Some(id.clone()))
        }
        _ => Ok(state_has.or(status_has)),
    }
}

/// Gives the state and the status directory of `cfg` the evidence ID `id`
/// ([`evidence_id_for`], a new one for `None`), and records it at
/// [`EVIDENCE_FILE`]. A root that holds another ID by now is not
/// overwritten.
fn mark_evidence(cfg: &Config, id: Option<String>) -> Result<(), Failed> {
    let in_state = cfg.state_dir.join(EVIDENCE_ID);
    let in_status = cfg.status_dir.join(EVIDENCE_ID);
    let state_has = read_evidence_id(&in_state, 0).map_err(failed)?;
    let status_has = read_evidence_id(&in_status, 0).map_err(failed)?;
    let id = match id {
        Some(id) => id,
        None => random_hex().map_err(failed)?,
    };
    for (p, has) in [(&in_state, &state_has), (&in_status, &status_has)] {
        if let Some(other) = has.as_ref().filter(|h| **h != id) {
            return Err(failed(format!(
                "{} holds the evidence ID {other} now, not {id}; it is not overwritten",
                p.display()
            )));
        }
    }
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
///
/// An entry gone between the listing and its `lstat` is skipped: the
/// running service renames and removes its files while an upgrade checks
/// its roots (review: N9 of bn-24co), and an entry that is not there holds
/// nothing to refuse.
#[must_use]
pub fn evidence_root_refusal(dir: &Path, which: Root, root: u32, service: u32) -> Option<String> {
    evidence_root_refusal_by(dir, which, root, service, &|p| std::fs::symlink_metadata(p))
}

/// How [`evidence_root_refusal`] reads an entry's metadata: `lstat`, or a
/// test's stand-in.
pub type Lstat<'a> = &'a dyn Fn(&Path) -> io::Result<std::fs::Metadata>;

/// The checks of [`evidence_root_refusal_by`] on the root `dir` itself,
/// the `what` of a configuration: the mount it is on, none if it is
/// missing, or why it is refused.
fn root_itself(dir: &Path, what: &str, root: u32, service: u32) -> Result<Option<u64>, String> {
    let shown = dir.display();
    if SHARED_DIRS.iter().any(|s| Path::new(s) == dir) {
        return Err(format!(
            "the {what} {shown} is a directory other software shares; give a directory of its own (such as {shown}/observer)"
        ));
    }
    let m = match std::fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("the {what} {shown}: {e}")),
    };
    if !m.file_type().is_dir() {
        return Err(format!("the {what} {shown} exists and is not a directory"));
    }
    let mount = match mount_of(dir) {
        Ok((_, true)) => {
            return Err(format!(
                "the {what} {shown} is a mount point (a bind mount included); give a directory below it (such as {shown}/observer), so that what is mounted keeps its owner, mode and contents"
            ));
        }
        Ok((id, false)) => id,
        Err(e) => return Err(format!("the {what} {shown}: {e}")),
    };
    if m.uid() != root && m.uid() != service {
        return Err(format!(
            "the {what} {shown} exists and is owned by UID {}, not by root or the service: it is not an earlier install's; give a directory of its own",
            m.uid()
        ));
    }
    Ok(Some(mount))
}

/// [`evidence_root_refusal`], reading each entry below `dir` with `lstat`.
#[must_use]
pub fn evidence_root_refusal_by(
    dir: &Path,
    which: Root,
    root: u32,
    service: u32,
    lstat: Lstat<'_>,
) -> Option<String> {
    let what = which.what();
    let shown = dir.display();
    let mount = match root_itself(dir, what, root, service) {
        Ok(Some(mount)) => mount,
        Ok(None) => return None,
        Err(why) => return Some(why),
    };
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
        let m = match lstat(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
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
                if let Err(why) = service_files(&p, service, &mut a_file, lstat) {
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
/// the first in `a_file`; an entry gone since the listing is skipped.
fn service_files(
    dir: &Path,
    service: u32,
    a_file: &mut Option<PathBuf>,
    lstat: Lstat<'_>,
) -> Result<(), String> {
    let list = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for e in list {
        let p = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let m = match lstat(&p) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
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

/// Why a move from the installed configuration `old` to `draft` that
/// keeps the journals and moves the status log is refused: the old log,
/// which names their runs, would stay behind (review: N2 of bn-24co).
/// `None` for any other move, and when no status log there holds a line.
fn status_log_parted(old: &Config, draft: &Config) -> Option<String> {
    if old.state_dir != draft.state_dir || old.status_dir == draft.status_dir {
        return None;
    }
    let log = STATUS_LOGS
        .iter()
        .map(|f| old.status_dir.join(f))
        .find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.len() > 0))?;
    Some(format!(
        "the journals stay in {} and the status log would move from {} to {}: {} names their runs, and would be parted from them. Move both (give --state-dir too: the journals then stay with that log in the old directories), or keep --status-dir {}; nothing was changed",
        old.state_dir.display(),
        old.status_dir.display(),
        draft.status_dir.display(),
        log.display(),
        old.status_dir.display()
    ))
}

/// Why a move from the installed configuration `old` to `draft` that
/// keeps the status log and moves the journals is refused, as
/// [`status_log_parted`] refuses the other way (bn-232i): the old journals,
/// probe journals and verdicts would stay behind, apart from the status log
/// that names their runs, which would go on with the new state directory.
/// `None` for any other move, and when the old state directory holds no
/// file of a run (a service never ran on it): nothing but the journal
/// directories' reserves ([`journal::RESERVE`]) and the probe's target
/// ([`service::PROBE_TARGET`]), which every start makes, in
/// [`STATE_DIRS`]. Any other file there counts as a run's, and a
/// directory of those that cannot be listed (but is not missing) refuses
/// too: what it holds is not known.
fn journals_parted(old: &Config, draft: &Config) -> Option<String> {
    if old.status_dir != draft.status_dir || old.state_dir == draft.state_dir {
        return None;
    }
    let what = STATE_DIRS.iter().find_map(|d| {
        let dir = old.state_dir.join(d);
        let unlisted = |e: io::Error| Some(format!("{} (it cannot be listed: {e})", dir.display()));
        let entries = match std::fs::read_dir(&dir) {
            Ok(l) => l,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
            Err(e) => return unlisted(e),
        };
        for e in entries {
            let e = match e {
                Ok(e) => e,
                Err(e) => return unlisted(e),
            };
            let name = e.file_name();
            let made_by_every_start = (*d != "reports" && name == journal::RESERVE)
                || (*d == "probe" && name == service::PROBE_TARGET);
            if !made_by_every_start {
                return Some(e.path().display().to_string());
            }
        }
        None
    })?;
    Some(format!(
        "the status log stays in {} and the journals would move from {} to {}: {what} is of a run the status log in {} names, and would be parted from it. Move both (give --status-dir too: the status log then stays with those journals in the old directories), or keep --state-dir {}; nothing was changed",
        old.status_dir.display(),
        old.state_dir.display(),
        draft.state_dir.display(),
        old.status_dir.display(),
        old.state_dir.display()
    ))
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
/// directory, unless both roots move: the new pair is then given an ID of
/// its own. A move of one root alone is refused when it would part the
/// journals from the status log that names their runs
/// ([`status_log_parted`], [`journals_parted`]).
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
    if let Some(why) = status_log_parted(&old, draft) {
        return Err(refused(why));
    }
    let dir = old.journal_dir();
    let open =
        open_runs(&dir, old.service_uid).map_err(|e| refused(format!("{}: {e}", dir.display())))?;
    if open.is_empty() {
        // Checked once no run is open: the refusal of an open run names
        // the run and its repair.
        if let Some(why) = journals_parted(&old, draft) {
            return Err(refused(why));
        }
        // A move of both roots makes a new pair, with an evidence ID of its
        // own ([`evidence_id_for`] with no installed ID): the old pair keeps
        // its ID, so no later install joins the old journals to the new
        // status log, nor the new journals to the old log (review: F5 of
        // bn-mjx1).
        let both = old.state_dir != draft.state_dir && old.status_dir != draft.status_dir;
        return Ok((Some(lock), (!both).then_some(id)));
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
    exit(with_qualify_lock(|| install_inner(opts)))
}

/// Writes [`SYSUSERS_FILE`] and runs `systemd-sysusers` on it; the UID and
/// GID of the service user it made, or found made.
fn make_service_user() -> Result<(u32, u32), Failed> {
    put(Path::new(SYSUSERS_FILE), SYSUSERS_TEXT, 0o644).map_err(failed)?;
    run_tool(SYSUSERS, &[SYSUSERS_FILE]).map_err(failed)?;
    let user = nix::unistd::User::from_name(USER)
        .map_err(|e| failed(format!("the user {USER}: {e}")))?
        .ok_or_else(|| failed(format!("systemd-sysusers made no user {USER}")))?;
    let group = nix::unistd::Group::from_name(USER)
        .map_err(|e| failed(format!("the group {USER}: {e}")))?
        .ok_or_else(|| failed(format!("systemd-sysusers made no group {USER}")))?;
    Ok((user.uid.as_raw(), group.gid.as_raw()))
}

/// Writes `text` to the root's file `path` unless it holds `text` already.
///
/// A running service's guard, which protects the file's inode, then still
/// protects it after an install that changed nothing in it (review: N9 of
/// bn-24co).
fn put_if_changed(path: &Path, text: &str) -> Result<(), String> {
    let same = read_owned(path, 0, MAX_CONFIG_READ)
        .ok()
        .flatten()
        .is_some_and(|b| b == text.as_bytes());
    if same { Ok(()) } else { put(path, text, 0o644) }
}

/// The record of the roots an earlier uninstall kept ([`KEPT_FILE`]),
/// which install writes again without the pair it names: one it cannot
/// read is refused, not dropped (review cr-2hz8t9).
fn kept_before_install() -> Result<Vec<Kept>, Failed> {
    read_kept(Path::new(KEPT_FILE)).map_err(|e| {
        refused(format!(
            "{e}; nothing was changed: restore it, or write it again as root, one line ID STATE STATUS for each pair an earlier uninstall kept, and try again"
        ))
    })
}

/// Refuses an install whose roots `state` and `status` name one directory
/// of a pair an earlier uninstall kept and not the other (review: N-b of
/// bn-mjx1): install writes the record again without the pairs it names
/// ([`not_named_by`]), and the other directory would be left in no record.
fn kept_pair_whole(kept: &[Kept], state: &Path, status: &Path) -> Result<(), Failed> {
    for k in kept {
        let ours = [state, status];
        let named = [&k.state, &k.status]
            .iter()
            .filter(|d| ours.contains(&d.as_path()))
            .count();
        if named > 0 && (k.state != state || k.status != status) {
            return Err(refused(format!(
                "{KEPT_FILE} records the journals in {} and the status log in {}, which an earlier uninstall kept together, and this install names only one of them, or names them the other way round: the other would be left in no record. Install with --state-dir {} --status-dir {}, or remove that pair first (uninstall --purge, with no configuration installed, removes it), and try again; nothing was changed",
                k.state.display(),
                k.status.display(),
                k.state.display(),
                k.status.display()
            )));
        }
    }
    Ok(())
}

/// The records install reads, checked before any change: the state
/// directory of the configuration this install replaces, whose record of
/// the directories made above it is carried forward, and the pairs an
/// earlier uninstall kept ([`records_readable`], [`kept_before_install`],
/// [`kept_pair_whole`]).
fn install_records(opts: &InstallOptions) -> Result<(Option<PathBuf>, Vec<Kept>), Failed> {
    let before = read_config(Path::new(CONFIG)).ok().map(|c| c.state_dir);
    let mut states = vec![opts.state_dir.as_path()];
    states.extend(before.as_deref());
    records_readable(&states)?;
    let earlier = kept_before_install()?;
    kept_pair_whole(&earlier, &opts.state_dir, &opts.status_dir)?;
    Ok((before, earlier))
}

/// The pairs of `kept` that name neither root of `cfg`.
fn not_named_by(kept: Vec<Kept>, cfg: &Config) -> Vec<Kept> {
    kept.into_iter()
        .filter(|k| k.state != cfg.state_dir && k.status != cfg.status_dir)
        .collect()
}

fn install_inner(opts: &InstallOptions) -> Result<(), Failed> {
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
    let (before, earlier) = install_records(opts)?;
    let (moving, installed) = evidence_stays_reconciled(&draft)?;
    two_durable_filesystems(&opts.state_dir, &opts.status_dir)?;
    // Every check runs before install changes anything (review: N6 of
    // bn-24co); those that need the IDs of the user systemd-sysusers makes
    // run with the user's IDs when it is there already (an upgrade, or an
    // install after an uninstall, which keeps it), and again once it is
    // made.
    let existing = existing_service_ids()?;
    match existing {
        Some((uid, gid)) => service_ids_allowed(uid, gid, &operators)?,
        None => drop(operators_ranges(&operators)?),
    }
    // With no user yet, no file is the service's.
    let maybe_service = existing.map_or(u32::MAX - 1, |(uid, _)| uid);
    if let Some(why) = evidence_roots_refusal(&opts.state_dir, &opts.status_dir, maybe_service) {
        return Err(refused(format!("{why}; nothing was changed")));
    }
    let id = evidence_id_for(&opts.state_dir, &opts.status_dir, installed)?;
    // Each directory install makes is recorded as it is made, so that
    // uninstall removes it and nothing else (review: B1, N5, R2); the
    // record's own directory first. From here on install changes the host.
    let mut rec = Recorder::new()?;
    rec.dir_of(MADE_FILE)?;
    rec.dir_of(SYSUSERS_FILE)?;
    let (uid, gid) = make_service_user()?;
    service_ids_allowed(uid, gid, &operators).map_err(after_changes)?;
    let cfg = Config {
        service_uid: uid,
        service_gid: gid,
        ..draft
    };
    // Before systemd-tmpfiles hands them to the service.
    evidence_roots_dedicated(&cfg).map_err(after_changes)?;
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
    mark_evidence(&cfg, id).map_err(after_changes)?;
    record_made_above(&cfg, before.as_deref()).map_err(failed)?;
    // An unchanged configuration is not written again, so that the running
    // service's guard, which protects the file's inode, still protects it
    // (review: N9 of bn-24co); a changed one is followed by a restart.
    put_if_changed(Path::new(CONFIG), &text).map_err(failed)?;
    // The tmpfiles file of these roots only once the configuration names
    // them (review: N9 of bn-3d7x).
    install_tmpfiles().map_err(failed)?;
    record_roots(&[], &[&cfg.state_dir, &cfg.status_dir]).map_err(failed)?;
    // A pair an earlier uninstall kept is the configuration's now.
    if !earlier.is_empty() {
        write_kept(&not_named_by(earlier, &cfg)).map_err(failed)?;
    }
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

// ---- the evidence roots uninstall kept ----

/// The record of the evidence roots an uninstall kept (review: N7 of
/// bn-24co, S3 of bn-3d7x).
///
/// One line `ID STATE STATUS` for each pair of state and status
/// directory, with their evidence ID, and a fourth field `status-purged`
/// or `state-purged` when a `--purge` that failed had removed that one
/// (review cr-2hz8t9).
///
/// A record that is there but cannot be read or does not parse refuses
/// uninstall and install before they change anything: uninstall would
/// otherwise act on the default directories, and lose the record of these
/// (review cr-2hz8t9).
///
/// Uninstall writes it before it removes the configuration, so that a
/// later `uninstall --purge`, with no configuration to name them, purges
/// those directories and not the default ones, also after an uninstall or
/// a `--purge` that stopped midway; `--purge` removes a pair once it
/// removed both directories. Install removes the pair its configuration
/// names. Paths hold no white space ([`path_refusal`]).
pub const KEPT_FILE: &str = "/etc/playpen/observer.kept";

/// A pair of evidence roots an uninstall kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// Their evidence ID.
    pub id: String,
    /// The state directory.
    pub state: PathBuf,
    /// The status directory.
    pub status: PathBuf,
    /// The one of them a `--purge` that failed had removed already.
    pub purged: Option<Root>,
}

/// The pairs [`KEPT_FILE`] at `path` holds: none when it is not there.
///
/// # Errors
///
/// Why a record that is there cannot be used: not a regular file of
/// root's, too large, unreadable, empty, or a line that does not parse. Uninstall
/// refuses then, and does not fall back to the default directories.
pub fn read_kept(path: &Path) -> Result<Vec<Kept>, String> {
    match read_owned(path, MARK.owner, MAX_MADE)? {
        None => Ok(Vec::new()),
        // Uninstall removes the record rather than leave it empty: an
        // empty one was cut short (review cr-2hz8t9).
        Some(bytes) if bytes.is_empty() => Err(format!(
            "{} is empty: a record uninstall writes holds a pair at least",
            path.display()
        )),
        Some(bytes) => {
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| format!("{}: not UTF-8", path.display()))?;
            parse_kept(text).map_err(|e| format!("{}: {e}", path.display()))
        }
    }
}

/// The pairs of the text of a [`KEPT_FILE`].
///
/// # Errors
///
/// The first line that is not `ID STATE STATUS [status-purged|state-purged]`,
/// with a 32-digit hex ID and plain absolute paths.
pub fn parse_kept(text: &str) -> Result<Vec<Kept>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let bad = || {
            format!(
                "line {} ({line:?}) is not ID STATE STATUS [status-purged|state-purged]",
                n + 1
            )
        };
        let w: Vec<&str> = line.split(' ').collect();
        let (id, state, status, purged) = match w[..] {
            [id, state, status] => (id, state, status, None),
            [id, state, status, "status-purged"] => (id, state, status, Some(Root::Status)),
            [id, state, status, "state-purged"] => (id, state, status, Some(Root::State)),
            _ => return Err(bad()),
        };
        let (state, status) = (PathBuf::from(state), PathBuf::from(status));
        let plain = |p: &Path| names(p).is_ok() && p != Path::new("/");
        if !is_hex32(id) || !plain(&state) || !plain(&status) {
            return Err(bad());
        }
        out.push(Kept {
            id: id.to_owned(),
            state,
            status,
            purged,
        });
    }
    Ok(out)
}

/// The text of [`KEPT_FILE`] for `kept`.
#[must_use]
pub fn kept_text(kept: &[Kept]) -> String {
    kept.iter().fold(String::new(), |mut out, k| {
        use std::fmt::Write as _;
        let purged = match k.purged {
            None => "",
            Some(Root::Status) => " status-purged",
            Some(Root::State) => " state-purged",
        };
        let _ = writeln!(
            out,
            "{} {} {}{purged}",
            k.id,
            k.state.display(),
            k.status.display()
        );
        out
    })
}

/// Writes [`KEPT_FILE`] to hold `kept`, each pair once (by its state
/// directory), or removes it when `kept` is empty.
fn write_kept(kept: &[Kept]) -> Result<(), String> {
    let mut all: Vec<Kept> = Vec::new();
    for k in kept {
        all.retain(|a| a.state != k.state && a.status != k.status);
        all.push(k.clone());
    }
    if all.is_empty() {
        return remove(Path::new(KEPT_FILE)).map(|_| ());
    }
    put(Path::new(KEPT_FILE), &kept_text(&all), 0o644)
}

/// Why the pair `k` is not the one an uninstall kept, if it is not: a
/// root that is there and does not hold its evidence ID (made again, or
/// another filesystem mounted there), or one an earlier `--purge` removed
/// that is there again. A root that is not there is refused by
/// `--purge` ([`purgeable`]).
fn kept_refusal(k: &Kept) -> Option<String> {
    for (root, which) in [(&k.state, Root::State), (&k.status, Root::Status)] {
        let there = std::fs::symlink_metadata(root).is_ok();
        if k.purged == Some(which) {
            if there {
                return Some(format!(
                    "{} was removed by an earlier --purge, as {KEPT_FILE} records, and a directory is there again: it is not the one an earlier uninstall kept",
                    root.display()
                ));
            }
            continue;
        }
        if !there {
            continue;
        }
        match read_evidence_id(&root.join(EVIDENCE_ID), 0) {
            Ok(Some(id)) if id == k.id => {}
            Ok(Some(id)) => {
                return Some(format!(
                    "{} holds the evidence ID {id}, not {} as {KEPT_FILE} records: it is not the directory an earlier uninstall kept",
                    root.display(),
                    k.id
                ));
            }
            Ok(None) => {
                return Some(format!(
                    "{} has no evidence ID: it is not the directory an earlier uninstall kept ({KEPT_FILE})",
                    root.display()
                ));
            }
            Err(e) => return Some(e),
        }
    }
    None
}

// ---- uninstall ----

/// `playpen observer uninstall`: see the module documentation.
#[must_use]
pub fn uninstall(purge: bool) -> i32 {
    exit(with_qualify_lock(|| uninstall_inner(purge)))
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
            "A journal that cannot be read is reconciled by nothing, a start included (its recovery logs RECOVER-UNREADABLE), nor is one whose closed mark (run-<id>.closed) does not match it (CLOSED-MARK-BAD), nor is a registration with no journal that cannot be read or is not well-formed (REGISTRATION-UNREADABLE, REGISTRATION-BAD), nor a lost run with no registration recovery can respond from: keep a copy of the run's files (run-<id>.*) as its evidence, move them out of {}, then uninstall",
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
/// other than root can change ([`evidence_ancestors_guarded`]); and of
/// roots a `record` names ([`CONFIG`] or [`KEPT_FILE`]) that are not
/// there: their filesystem may not be mounted, and a purge would drop the
/// record of them while they are kept (review cr-2hz8t9). Only the default
/// roots, of no record, may be missing.
fn purgeable(k: &Kept, service_uid: u32, record: Option<&str>) -> Result<(), Failed> {
    let (state, status) = (k.state.as_path(), k.status.as_path());
    if let Some(record) = record {
        for (root, which) in [(state, Root::State), (status, Root::Status)] {
            if k.purged == Some(which) {
                continue;
            }
            match std::fs::symlink_metadata(root) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    return Err(refused(format!(
                        "--purge: {} is not there, though {record} records it: its filesystem may not be mounted. Mount it and try again; if it was removed and nothing that was in it is wanted, remove its line from {record} as root, and the file with no line left, and try again",
                        root.display()
                    )));
                }
                Err(e) => return Err(refused(format!("--purge: {}: {e}", root.display()))),
            }
        }
    }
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

/// What uninstall says it did: what it removed, and the evidence roots it
/// kept that are there (review: N5 of bn-3d7x): those of `roots`, those
/// [`KEPT_FILE`] records (`record`), and the default ones whatever the
/// records say, so that it never says no file of the service's is left
/// while one of them is there (review: F2 of bn-mjx1).
fn say_uninstalled(removed: &[String], roots: &[Kept], record: &[Kept]) {
    outln!(
        "playpen observer: uninstalled; removed {}",
        if removed.is_empty() {
            "nothing (it was not installed)".to_owned()
        } else {
            removed.join(" ")
        }
    );
    let (default_state, default_status) = (PathBuf::from(STATE_DIR), PathBuf::from(STATUS_DIR));
    let mut there: Vec<String> = Vec::new();
    let mut recorded: Vec<String> = Vec::new();
    let pairs = roots.iter().chain(record).map(|k| [&k.state, &k.status]);
    for pair in pairs.chain([[&default_state, &default_status]]) {
        for p in pair {
            let shown = p.display().to_string();
            if std::fs::symlink_metadata(p).is_ok() && !there.contains(&shown) {
                there.push(shown);
            }
        }
    }
    for k in record {
        for p in [&k.state, &k.status] {
            let shown = p.display().to_string();
            if there.contains(&shown) && !recorded.contains(&shown) {
                recorded.push(shown);
            }
        }
    }
    if there.is_empty() {
        outln!(
            "playpen observer: kept the user and group {USER}, which no file of the service's owns now"
        );
    } else {
        outln!(
            "playpen observer: kept the journals, verdicts and status logs in {}, and the user and group {USER} that own them; {}",
            there.join(" "),
            if recorded.is_empty() {
                "--purge removes the directories".to_owned()
            } else if recorded.len() == there.len() {
                format!(
                    "{KEPT_FILE} records them, and --purge removes them, now or after this uninstall"
                )
            } else {
                format!(
                    "{KEPT_FILE} records {}, and --purge removes them all, now or after this uninstall",
                    recorded.join(" ")
                )
            }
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

/// Refuses an entry below `dir`, at any depth, a directory or a file
/// (review cr-2hz8t9), that is a mount point or on another mount than
/// `mount` ([`walk_tree`], which holds a few
/// descriptors whatever the depth: an operator's tree below its socket
/// directory may be deeper than a path can name; review: N3 of bn-24co).
fn no_mount_below(dir: &Path, mount: u64) -> Result<(), String> {
    walk_tree(dir, mount, Walk::Check)
}

/// What [`walk_tree`] does in each directory below its top.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walk {
    /// Checks that it is not a mount point and is on the top's mount.
    Check,
    /// Checks as [`Walk::Check`] does, and removes what it holds.
    Remove,
}

/// A directory [`walk_tree`] went down to: its device and inode, its name
/// in the directory above, and the names of the directories in it still to
/// walk.
struct Level {
    id: (u64, u64),
    name: std::ffi::CString,
    pending: Vec<std::ffi::CString>,
}

/// The most entries [`walk_tree`] lists in all before it gives up: an
/// operator could make entries as fast as root removes them.
pub const MAX_WALKED: usize = 10_000_000;

/// The mount of the open `fd` and whether it is the root of a mount, by
/// `statx`.
fn mount_of_fd(fd: &OwnedFd) -> io::Result<(u64, bool)> {
    mount_at(fd, c"", libc::AT_EMPTY_PATH)
}

/// [`mount_of_fd`] of the entry `name` of the directory `fd` (`flags`:
/// `AT_SYMLINK_NOFOLLOW`, or `AT_EMPTY_PATH` with an empty name for `fd`
/// itself).
fn mount_at(fd: &OwnedFd, name: &std::ffi::CStr, flags: i32) -> io::Result<(u64, bool)> {
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor, a NUL-terminated path, and a live struct.
    let r = unsafe {
        libc::statx(
            fd.as_raw_fd(),
            name.as_ptr(),
            flags,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            &raw mut st,
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    if st.stx_mask & libc::STATX_MNT_ID == 0 || st.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT == 0
    {
        return Err(io::Error::other(
            "the kernel does not say which mount it is on",
        ));
    }
    Ok((
        st.stx_mnt_id,
        st.stx_attributes & STATX_ATTR_MOUNT_ROOT != 0,
    ))
}

/// The names of the directories in the directory `fd`; with
/// [`Walk::Remove`], every other entry is removed. Each entry listed counts
/// toward `count`.
fn list_dirs(
    fd: &OwnedFd,
    mount: u64,
    walk: Walk,
    count: &mut usize,
) -> io::Result<Vec<std::ffi::CString>> {
    let mut d = nix::dir::Dir::openat(
        fd,
        ".",
        nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )?;
    let mut dirs = Vec::new();
    for e in d.iter() {
        let e = e?;
        let name = e.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        *count += 1;
        if *count > MAX_WALKED {
            return Err(io::Error::other(format!(
                "it holds more than {MAX_WALKED} entries, or entries are made in it as fast as they are removed"
            )));
        }
        // SAFETY: fstatat fills a zeroed struct stat.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a live directory descriptor, a NUL-terminated name and a
        // live struct.
        if unsafe {
            libc::fstatat(
                fd.as_raw_fd(),
                name.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                continue;
            }
            return Err(e);
        }
        if st.st_mode & libc::S_IFMT == libc::S_IFDIR {
            dirs.push(name.to_owned());
            continue;
        }
        // A file mounted there (a bind mount of a file) is refused in
        // either walk, so that the check before any change finds it
        // (review cr-2hz8t9); a directory's mount is checked when it is
        // opened.
        match mount_at(fd, name, libc::AT_SYMLINK_NOFOLLOW) {
            Ok((m, false)) if m == mount => {}
            Ok(_) => {
                return Err(io::Error::other(format!(
                    "an entry below it ({}) is a mount point or on another mount",
                    name.to_string_lossy()
                )));
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
            Err(e) => return Err(e),
        }
        if walk == Walk::Remove {
            // SAFETY: a live directory descriptor and a NUL-terminated name.
            if unsafe { libc::unlinkat(fd.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ENOENT) {
                    return Err(e);
                }
            }
        }
    }
    Ok(dirs)
}

/// Walks the tree below the directory `top`, reached from `/` without
/// following a link ([`Walk`]): each entry below, directory or not, must be
/// on the mount `mount` and not a mount point.
///
/// It holds at most three descriptors whatever the tree's depth (review:
/// N3 of bn-24co: an operator can make a tree below its socket directory
/// deeper than the open-file limit, which `remove_dir_all` keeps one
/// descriptor per level of): it goes down by name (`openat` with
/// `O_NOFOLLOW`) and back up by `..`, which must be the directory it came
/// down from, by device and inode, as GNU fts does it. A directory moved
/// out of the tree while it is walked ends the walk with an error before
/// anything outside the tree is touched; what was in it may have been
/// removed, and it was the tree's. A name that is not a directory by the
/// time it is opened is removed as a file. Entries made meanwhile are
/// found by a listing again before a directory is removed, and once more
/// when its removal finds it not empty (review: N-a of bn-mjx1), all
/// listings bounded by [`MAX_WALKED`] together.
///
/// # Errors
///
/// What failed, or why the walk stopped.
pub fn walk_tree(top: &Path, mount: u64, walk: Walk) -> Result<(), String> {
    walk_tree_with(top, mount, walk, &mut |_| {})
}

/// [`walk_tree`], calling `before_up` with the depth before each step back
/// up (a test moves a directory out of the tree there).
fn walk_tree_with(
    top: &Path,
    mount: u64,
    walk: Walk,
    before_up: &mut dyn FnMut(usize),
) -> Result<(), String> {
    let shown = top.display();
    let fail = |e: io::Error| format!("{shown}: {e}");
    let id = |st: &libc::stat| (st.st_dev, st.st_ino);
    let same_mount = |fd: &OwnedFd, name: &std::ffi::CStr| match mount_of_fd(fd).map_err(fail)? {
        (m, false) if m == mount => Ok(()),
        _ => Err(format!(
            "{shown}: a directory below it ({}) is a mount point or on another mount",
            name.to_string_lossy()
        )),
    };
    let mut cur = open_dir(top).map_err(fail)?;
    let mut count = 0;
    let mut levels = vec![Level {
        id: id(&stat_of(&cur).map_err(fail)?),
        name: std::ffi::CString::default(),
        pending: list_dirs(&cur, mount, walk, &mut count).map_err(fail)?,
    }];
    loop {
        let level = levels.last_mut().expect("the top is never left");
        if let Some(name) = level.pending.pop() {
            let next = match open_in(&cur, &name) {
                Ok(n) => n,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) => {
                    if walk == Walk::Remove {
                        // SAFETY: a live directory descriptor and a
                        // NUL-terminated name.
                        let _ = unsafe { libc::unlinkat(cur.as_raw_fd(), name.as_ptr(), 0) };
                    }
                    continue;
                }
                Err(e) => return Err(fail(e)),
            };
            same_mount(&next, &name)?;
            let st = stat_of(&next).map_err(fail)?;
            let pending = list_dirs(&next, mount, walk, &mut count).map_err(fail)?;
            levels.push(Level {
                id: id(&st),
                name,
                pending,
            });
            cur = next;
            continue;
        }
        // Entries made since the listing, before the directory goes.
        if walk == Walk::Remove {
            let more = list_dirs(&cur, mount, walk, &mut count).map_err(fail)?;
            if !more.is_empty() {
                levels.last_mut().expect("a level").pending = more;
                continue;
            }
        }
        if levels.len() == 1 {
            return Ok(());
        }
        let done = levels.pop().expect("a level below the top");
        before_up(levels.len());
        let up = open_in(&cur, c"..").map_err(fail)?;
        let above = levels.last().expect("the top").id;
        if id(&stat_of(&up).map_err(fail)?) != above {
            return Err(format!(
                "{shown}: a directory below it was moved out of it while it was walked; nothing outside it was touched"
            ));
        }
        if walk == Walk::Remove {
            // SAFETY: a live directory descriptor and a NUL-terminated name.
            if unsafe { libc::unlinkat(up.as_raw_fd(), done.name.as_ptr(), libc::AT_REMOVEDIR) }
                != 0
            {
                let e = io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::ENOENT) => {}
                    // An entry made in it since its last listing (review:
                    // N-a of bn-mjx1): it is walked again, the same
                    // directory, still bounded by MAX_WALKED.
                    Some(libc::ENOTEMPTY | libc::EEXIST) => {
                        let again = open_in(&up, &done.name).map_err(fail)?;
                        if id(&stat_of(&again).map_err(fail)?) != done.id {
                            return Err(format!(
                                "{shown}: {}: another directory was put in its place while it was walked; nothing outside it was touched",
                                done.name.to_string_lossy()
                            ));
                        }
                        same_mount(&again, &done.name)?;
                        let pending = list_dirs(&again, mount, walk, &mut count).map_err(fail)?;
                        levels.push(Level {
                            id: done.id,
                            name: done.name,
                            pending,
                        });
                        cur = again;
                        continue;
                    }
                    _ => return Err(format!("{shown}: {}: {e}", done.name.to_string_lossy())),
                }
            }
        }
        cur = up;
    }
}

/// The evidence roots uninstall acts on, with their evidence ID: those of
/// the installed configuration `cfg` ([`evidence_present`]); with none,
/// those an earlier uninstall kept ([`KEPT_FILE`], each checked by
/// [`kept_refusal`]; review: N7 of bn-24co); with neither, the default ones,
/// whose ID is not known. Whether they are the default ones.
/// [`unrecorded_defaults`] adds the default ones for `--purge` when they
/// are there beside others.
fn roots_of(cfg: Option<&Config>) -> Result<(Vec<Kept>, bool), Failed> {
    // Read first, with a configuration too: uninstall writes it again once
    // the service is stopped ([`record_kept`]), and one it cannot read
    // must refuse before any change (review cr-2hz8t9).
    let kept = read_kept(Path::new(KEPT_FILE)).map_err(|e| {
        refused(format!(
            "{e}; nothing was changed. It records the evidence roots an earlier uninstall kept, so without it uninstall would act on the default ones: restore it, or write it again as root, one line ID STATE STATUS for each pair kept (the ID is in STATE/{EVIDENCE_ID}), and try again"
        ))
    })?;
    if let Some(c) = cfg {
        let id = evidence_present(c)?;
        return Ok((
            vec![Kept {
                id,
                state: c.state_dir.clone(),
                status: c.status_dir.clone(),
                purged: None,
            }],
            false,
        ));
    }
    if kept.is_empty() {
        return Ok((
            vec![Kept {
                id: String::new(),
                state: PathBuf::from(STATE_DIR),
                status: PathBuf::from(STATUS_DIR),
                purged: None,
            }],
            true,
        ));
    }
    for k in &kept {
        if let Some(why) = kept_refusal(k) {
            // With its repair (review: N-d of bn-mjx1).
            return Err(refused(format!(
                "{why}; nothing was changed. If the kept directory was moved, put it back; if it was removed and nothing that was in it is wanted, remove the line of {} {} from {KEPT_FILE} as root, and the file with no line left, and try again",
                k.state.display(),
                k.status.display()
            )));
        }
    }
    Ok((kept, false))
}

/// Removes the directories of `made` install made, if empty (review: B1,
/// N5): never a parent an administrator made, such as /srv. Those above
/// kept evidence (`above_kept`) stay, and stay in the record for a later
/// uninstall ([`record_made_kept`]); with no record left, its own
/// directory and those above it go after it. Each removed is added to
/// `removed`; what uninstall says of those it kept ([`kept_made`]).
fn remove_made_dirs(
    made: &[Made],
    above_kept: &[PathBuf],
    removed: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    // Not those above a kept root, which stay with it even when empty: one
    // not there (its filesystem not mounted) may have its mount point
    // among them (review cr-2hz8t9).
    let removable: Vec<Made> = made
        .iter()
        .filter(|m| !above_kept.iter().any(|r| r.starts_with(&m.path)))
        .cloned()
        .collect();
    let mut gone = remove_made(&removable, MARK);
    if record_made_kept(made, &gone, above_kept)? {
        removed.push(MADE_FILE.to_owned());
        let rest: Vec<Made> = removable
            .iter()
            .filter(|m| !gone.contains(&m.path.display().to_string()))
            .cloned()
            .collect();
        gone.extend(remove_made(&rest, MARK));
    }
    let said = kept_made(made, &gone, above_kept);
    removed.extend(gone);
    Ok(said)
}

/// Writes the record of the kept roots before the configuration goes, so
/// that an uninstall or a `--purge` that stops midway leaves it (review: N7
/// of bn-24co, S3 of bn-3d7x): what [`KEPT_FILE`] held, and `roots` unless
/// they are the `default_roots` or the default directories, which need
/// none (with no configuration and no record, uninstall acts on them).
/// What it holds now.
fn record_kept(roots: &[Kept], default_roots: bool) -> Result<Vec<Kept>, String> {
    let mut kept = read_kept(Path::new(KEPT_FILE))?;
    if !default_roots {
        kept.extend(
            roots
                .iter()
                .filter(|k| k.state != Path::new(STATE_DIR) || k.status != Path::new(STATUS_DIR))
                .cloned(),
        );
        write_kept(&kept)?;
    }
    Ok(kept)
}

/// The default evidence roots, with no ID, when either is there and
/// neither is a root of `roots` or of an install that did not finish
/// (`unfinished`, from [`ROOTS_FILE`], which [`remove_unused_roots`] acts
/// on): an install at them that an uninstall without `--purge` ended left
/// them in no record, beside the roots of another configuration or of
/// [`KEPT_FILE`]. `--purge` finds them so (review: F2 of bn-mjx1).
fn unrecorded_defaults(roots: &[Kept], unfinished: &[PathBuf]) -> Option<Kept> {
    let (state, status) = (PathBuf::from(STATE_DIR), PathBuf::from(STATUS_DIR));
    let named = |p: &PathBuf| {
        roots.iter().any(|k| &k.state == p || &k.status == p) || unfinished.contains(p)
    };
    let there = |p: &PathBuf| std::fs::symlink_metadata(p).is_ok();
    (!named(&state) && !named(&status) && (there(&state) || there(&status))).then(|| Kept {
        id: String::new(),
        state,
        status,
        purged: None,
    })
}

/// Removes the files install wrote, but for its records; each removed is
/// added to `removed`.
fn remove_installed_files(removed: &mut Vec<String>) -> Result<(), String> {
    for f in [
        UNIT_FILE,
        SYSUSERS_FILE,
        TMPFILES_FILE,
        TMPFILES_STAGED,
        CONFIG,
        EVIDENCE_FILE,
    ] {
        if remove(Path::new(f))? {
            removed.push(f.to_owned());
        }
    }
    Ok(())
}

/// Purges each pair of `roots`, recorded unless it has no evidence ID (the
/// default ones; [`purge_roots`]; review: R6, S3 of bn-3d7x): a pair purged leaves
/// `kept`, and what its state root recorded made above it
/// joins `made`; what was removed is added to `removed`. Why each pair not
/// purged was kept, and the roots whose purge failed midway, which keep
/// the record of the directories made above them.
fn purge_each(
    roots: &[Kept],
    kept: &mut Vec<Kept>,
    made: &mut Vec<Made>,
    removed: &mut Vec<String>,
) -> (Vec<String>, Vec<PathBuf>) {
    let mut purge_failed = Vec::new();
    let mut keep_above = Vec::new();
    for k in roots {
        // Again right before the removal (review: S1).
        if let Err(e) = evidence_ancestors_guarded(&k.state, &k.status) {
            keep_above.extend([k.state.clone(), k.status.clone()]);
            purge_failed.push(format!(
                "{e}; {} and {} were kept, and the records of them: uninstall --purge again once only root can change the directories above them",
                k.state.display(),
                k.status.display()
            ));
            continue;
        }
        // Checked before any change too ([`records_readable`]).
        match read_made(&k.state.join(MADE_ABOVE), MARK.owner) {
            Ok(above) => made.extend(above),
            Err(e) => {
                keep_above.extend([k.state.clone(), k.status.clone()]);
                purge_failed.push(format!(
                    "{e}; {} and {} were kept, and the records of them: repair the record (restore it, or write it again as root, one line TOKEN PATH for each directory install made above them), and uninstall --purge again",
                    k.state.display(),
                    k.status.display()
                ));
                continue;
            }
        }
        match purge_roots(k, !k.id.is_empty(), removed) {
            Ok(()) => kept.retain(|x| x.state != k.state),
            Err(e) => {
                // A root removed before the failure is recorded as purged,
                // so that the purge run again does not take it for one not
                // mounted (review cr-2hz8t9).
                for (dir, which) in [(&k.status, Root::Status), (&k.state, Root::State)] {
                    if removed.contains(&dir.display().to_string()) {
                        for x in kept.iter_mut().filter(|x| x.state == k.state) {
                            x.purged = Some(which);
                        }
                    }
                }
                keep_above.extend([k.state.clone(), k.status.clone()]);
                purge_failed.push(format!(
                    "{e}; what is left of {} and {} was kept, with the records of them: uninstall --purge again once the cause is gone",
                    k.state.display(),
                    k.status.display()
                ));
            }
        }
    }
    (purge_failed, keep_above)
}

/// Writes [`MADE_FILE`] again with exactly the directories of `made` that
/// are not `gone` and are above a root of `above_kept` (an unfinished
/// install's root that was kept, so that a later uninstall removes them
/// with it, review: S2 of bn-3d7x; or a root whose purge failed), and
/// with those the directories above the record itself, which holds them,
/// as it does while [`KEPT_FILE`] is there; or removes it when none is;
/// whether it removed it.
fn record_made_kept(
    made: &[Made],
    gone: &[String],
    above_kept: &[PathBuf],
) -> Result<bool, String> {
    let left = |m: &&Made| !gone.contains(&m.path.display().to_string());
    let mut still: Vec<Made> = made
        .iter()
        .filter(left)
        .filter(|m| above_kept.iter().any(|r| r.starts_with(&m.path)))
        .cloned()
        .collect();
    if !still.is_empty() || Path::new(KEPT_FILE).exists() {
        let record: Vec<Made> = made
            .iter()
            .filter(left)
            .filter(|m| Path::new(MADE_FILE).starts_with(&m.path) && !still.contains(m))
            .cloned()
            .collect();
        still.extend(record);
    }
    if still.is_empty() {
        remove(Path::new(MADE_FILE))
    } else {
        put(Path::new(MADE_FILE), &made_text(&still), 0o644).map(|()| false)
    }
}

/// The evidence roots uninstall acts on ([`roots_of`]), with the default
/// ones for `--purge` ([`unrecorded_defaults`]), and whether they are the
/// default ones; the records it reads are checked first, before any
/// change, so that a refusal names the damaged one ([`records_readable`];
/// review: F3 of bn-mjx1), and then the records of the directories made
/// above the roots a purge removes.
fn uninstall_roots(cfg: Option<&Config>, purge: bool) -> Result<(Vec<Kept>, bool), Failed> {
    records_readable(&[])?;
    let (mut roots, default_roots) = roots_of(cfg)?;
    let unfinished: Vec<PathBuf> = read_roots(Path::new(ROOTS_FILE))
        .map_err(|e| record_damaged(&e))?
        .into_iter()
        .map(|(_, m)| m.path)
        .collect();
    if purge {
        roots.extend(unrecorded_defaults(&roots, &unfinished));
        let states: Vec<&Path> = roots.iter().map(|k| k.state.as_path()).collect();
        records_readable(&states)?;
    }
    Ok((roots, default_roots))
}

fn uninstall_inner(purge: bool) -> Result<(), Failed> {
    let config = Path::new(CONFIG);
    let cfg = match std::fs::symlink_metadata(config) {
        Ok(_) => Some(read_config(config).map_err(|e| refused(e.message))?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(refused(format!("{CONFIG}: {e}"))),
    };
    let (roots, default_roots) = uninstall_roots(cfg.as_ref(), purge)?;
    let service_uid = cfg
        .as_ref()
        .map_or_else(installed_service_uid, |c| c.service_uid);
    // With no configuration and no service user, the files are checked as
    // root's (review R9 of bn-9e1y).
    let as_root = cfg.is_none() && !service_user_exists();
    let open_check = |stopped: bool| -> Result<(), Failed> {
        for k in &roots {
            no_open_runs(&k.state.join("journal"), service_uid, stopped)
                .map_err(|e| owner_cause(e, as_root))?;
        }
        Ok(())
    };
    // The record that names each pair; the default ones have no ID.
    let record = |k: &Kept| match &cfg {
        _ if k.id.is_empty() => None,
        Some(_) => Some(CONFIG),
        None => Some(KEPT_FILE),
    };
    let purge_check = || -> Result<(), Failed> {
        for k in &roots {
            purgeable(k, service_uid, record(k))?;
        }
        Ok(())
    };
    open_check(false)?;
    runtime_removable(cfg.as_ref())
        .map_err(|why| refused(format!("{why}; nothing was changed")))?;
    if purge {
        purge_check().map_err(|e| Failed {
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
    open_check(true)?;
    if purge {
        purge_check()?;
    }
    runtime_removable(cfg.as_ref()).map_err(|why| {
        refused(format!(
            "{why}; the service is stopped and disabled, and nothing was removed"
        ))
    })?;
    let mut removed = remove_runtime(&lock).map_err(|e| {
        failed(format!(
            "{e}; the service is stopped and disabled, and its files and records are kept: uninstall again (review: N-a of bn-mjx1)"
        ))
    })?;
    let mut kept = record_kept(&roots, default_roots).map_err(failed)?;
    // The records go last, so that an uninstall that fails before the end
    // leaves them for the next (review: R5).
    let mut made = read_made(Path::new(MADE_FILE), MARK.owner).map_err(failed)?;
    remove_installed_files(&mut removed).map_err(failed)?;
    run_tool(SYSTEMCTL, &["daemon-reload"]).map_err(failed)?;
    let _ = run_tool(SYSTEMCTL, &["reset-failed", UNIT]);
    // Once the service is uninstalled, a --purge that is refused or fails
    // does the rest of uninstall, says what it removed and kept, and fails
    // (review: R6, S3 of bn-3d7x).
    let (purge_failed, mut keep_above) = if purge {
        purge_each(&roots, &mut kept, &mut made, &mut removed)
    } else {
        (Vec::new(), Vec::new())
    };
    let (kept_roots, unused_kept) =
        remove_unused_roots(cfg.as_ref(), service_uid, &mut made, &mut removed).map_err(failed)?;
    keep_above.extend(unused_kept);
    let above_kept = keep_above;
    if !default_roots || purge {
        let before = Path::new(KEPT_FILE).exists();
        write_kept(&kept).map_err(failed)?;
        if before && kept.is_empty() {
            removed.push(KEPT_FILE.to_owned());
        }
    }
    let said_kept = remove_made_dirs(&made, &above_kept, &mut removed).map_err(failed)?;
    if remove(Path::new(LOCK)).map_err(failed)? {
        removed.push(LOCK.to_owned());
    }
    drop(lock);
    for k in kept_roots.iter().chain(&said_kept) {
        outln!("playpen observer: kept {k}");
    }
    // Those of the roots and of the record that are still there.
    say_uninstalled(&removed, &roots, &kept);
    if !purge_failed.is_empty() {
        return Err(failed(format!(
            "--purge: {}; the service is uninstalled",
            purge_failed.join("; ")
        )));
    }
    Ok(())
}

/// What uninstall says of each recorded directory install made that it
/// keeps and that is there (review: S1 of bn-3d7x), but those removed
/// (`gone`): `PATH: why`, each path once.
fn kept_made(made: &[Made], gone: &[String], above_kept: &[PathBuf]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<&Path> = Vec::new();
    for m in made {
        let shown = m.path.display().to_string();
        if gone.contains(&shown)
            || seen.contains(&m.path.as_path())
            || std::fs::symlink_metadata(&m.path).is_err()
        {
            continue;
        }
        seen.push(&m.path);
        // Kept under one token, it may be another install's under another.
        if made.iter().any(|o| o.path == m.path && still_made(o, MARK)) {
            let why = if above_kept.iter().any(|r| r.starts_with(&m.path)) {
                "it is above an evidence root uninstall kept; it and its record are kept with that root's"
            } else if std::fs::read_dir(&m.path).is_ok_and(|mut l| l.next().is_some()) {
                "it is not empty"
            } else {
                "a user other than root can change the directory above it"
            };
            out.push(format!("{shown}: install made it, and {why}"));
        } else {
            out.push(format!(
                "{shown}: install made a directory there, but this one does not hold its mark ({}): it was made again since, or its filesystem has no trusted. attributes",
                MARK.attr.to_string_lossy()
            ));
        }
    }
    out
}

/// Removes the pins left and the runtime tree under the single-instance
/// `lock`; what it removed.
fn remove_runtime(lock: &InstanceLock) -> Result<Vec<String>, String> {
    let mut removed = Vec::new();
    if remove_stale_pins(lock, Path::new(PIN_DIR))? {
        removed.push(PIN_DIR.to_owned());
    }
    let runtime = Path::new(service::RUNTIME_DIR);
    match mount_of(runtime) {
        Ok((mount, false)) => {
            // A few descriptors whatever the depth of an operator's tree
            // (review: N3 of bn-24co).
            walk_tree(runtime, mount, Walk::Remove)?;
            std::fs::remove_dir(runtime).map_err(|e| format!("{}: {e}", runtime.display()))?;
            removed.push(runtime.display().to_string());
        }
        Ok((_, true)) => {
            return Err(format!(
                "{} is a mount point (a bind mount included): what is mounted there is not the service's",
                runtime.display()
            ));
        }
        Err(_)
            if std::fs::symlink_metadata(runtime)
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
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
/// `cfg` does not name (review: th-1kujmu): those of an install that
/// stopped before its configuration named them hold no evidence, so they
/// go with or without `--purge` when they hold only what install put there
/// ([`remove_unused_root`]). Each removed is added to `removed`, and what a
/// state root recorded made above it to `made`; the record keeps those
/// that were kept, so that a later uninstall finds them and the
/// directories install made above them (review: S2 of bn-3d7x). Returns
/// what was kept, with why, and the paths kept.
fn remove_unused_roots(
    cfg: Option<&Config>,
    service_uid: u32,
    made: &mut Vec<Made>,
    removed: &mut Vec<String>,
) -> Result<(Vec<String>, Vec<PathBuf>), String> {
    let (mut said, mut paths, mut left) = (Vec::new(), Vec::new(), Vec::new());
    for (which, root) in read_roots(Path::new(ROOTS_FILE))? {
        if cfg.is_some_and(|c| c.state_dir == root.path || c.status_dir == root.path) {
            continue;
        }
        match remove_unused_root(&root, which, service_uid, made) {
            Ok(true) => removed.push(root.path.display().to_string()),
            // Not there: its filesystem may not be mounted, and the record
            // is all that finds it and what install made above it once it
            // is (review cr-2hz8t9).
            Ok(false) => {
                said.push(format!(
                    "the record of {} in {ROOTS_FILE}: an install that did not finish recorded an evidence root there, and it is not there now: if its filesystem is not mounted, mount it and uninstall again, which removes it and the directories install made above it; if it was removed, remove its line from {ROOTS_FILE} as root, and the file with no line left, and uninstall again",
                    root.path.display()
                ));
                paths.push(root.path.clone());
                left.push((which, root));
            }
            Err(why) => {
                said.push(format!(
                    "{}: {why}; an install that did not finish recorded an evidence root there: remove what is in it by hand if nothing in it is wanted, then uninstall again, which removes it and the directories install made above it",
                    root.path.display()
                ));
                paths.push(root.path.clone());
                left.push((which, root));
            }
        }
    }
    if left.is_empty() {
        if remove(Path::new(ROOTS_FILE))? {
            removed.push(ROOTS_FILE.to_owned());
        }
    } else {
        let all = read_roots(Path::new(ROOTS_FILE))?;
        let gone: Vec<&Path> = all
            .iter()
            .map(|(_, m)| m.path.as_path())
            .filter(|p| !paths.iter().any(|k| k == p))
            .collect();
        record_roots(&[], &gone)?;
    }
    Ok((said, paths))
}

/// Removes the status directory `status` and the state directory `state`;
/// each one removed is added to `removed`. Both are emptied before either
/// goes, and in each its evidence ID goes last, and in the state directory
/// its record of the directories made above them ([`MADE_ABOVE`]) just
/// before, so that a removal that fails leaves both there and marked
/// (review: R5, S3 of bn-3d7x): a later `--purge` finds them as the roots
/// uninstall kept ([`kept_refusal`], [`purgeable`]). When a root cannot be
/// removed once its evidence ID went (an entry made in it meanwhile, say),
/// the ID is written back first (review th-ipbwf8).
///
/// A root that is not there is an error when the roots are `recorded` (by
/// the configuration or [`KEPT_FILE`]): its filesystem may not be mounted,
/// and the record must stay until it is (review cr-2hz8t9). Only the
/// default roots, of no record, may be missing, and the root the record
/// says an earlier purge removed ([`Kept::purged`]), which is skipped.
fn purge_roots(k: &Kept, recorded: bool, removed: &mut Vec<String>) -> Result<(), String> {
    let mut there = Vec::new();
    for (dir, which) in [(&k.status, Root::Status), (&k.state, Root::State)] {
        // Removed by an earlier purge ([`kept_refusal`] refuses one there
        // again).
        if k.purged == Some(which) {
            continue;
        }
        match std::fs::symlink_metadata(dir) {
            Ok(_) => there.push((dir, which)),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !recorded => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(format!(
                    "{} is not there, though it is recorded: its filesystem may not be mounted",
                    dir.display()
                ));
            }
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    for (dir, which) in &there {
        empty_root(dir, *which)?;
    }
    for (dir, which) in &there {
        if *which == Root::State {
            remove(&dir.join(MADE_ABOVE))?;
        }
        remove(&dir.join(EVIDENCE_ID))?;
        if let Err(e) = std::fs::remove_dir(dir) {
            // Its evidence ID back, written through the directory opened
            // without following a link, so that the purge run again finds
            // the root the record names (review th-ipbwf8). The default
            // roots have no recorded ID, and none is checked for them.
            let back = if k.id.is_empty() {
                Ok(())
            } else {
                put_status_id(dir, &k.id)
            };
            return Err(match back {
                Ok(()) => format!("{}: {e}", dir.display()),
                Err(b) => format!(
                    "{}: {e}; and its evidence ID could not be written back ({b}): write it as root (echo {} > {}/{EVIDENCE_ID}) before uninstall --purge again",
                    dir.display(),
                    k.id,
                    dir.display()
                ),
            });
        }
        removed.push(dir.display().to_string());
    }
    Ok(())
}

/// Removes what the evidence root `dir` (`which`) holds but its evidence
/// ID and, in a state directory, [`MADE_ABOVE`].
fn empty_root(dir: &Path, which: Root) -> Result<(), String> {
    let list = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let at_the_end =
        |n: &std::ffi::OsStr| n == EVIDENCE_ID || (which == Root::State && n == MADE_ABOVE);
    for e in list {
        let e = e.map_err(|e| format!("{}: {e}", dir.display()))?;
        if at_the_end(&e.file_name()) {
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
    Ok(())
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
