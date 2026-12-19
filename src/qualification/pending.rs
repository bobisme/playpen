//! The pending-restore record of `qualify --profile observed-native`
//! (independent review F4 of bn-2rlo).
//!
//! The observed suite changes the installed service while its cases run:
//! it stops and restarts the unit, freezes its cgroup, rewrites the
//! configuration and its directory's mode, and makes directories and
//! cgroups of its own. The suite puts each back after each case, from a
//! process that outlives the case; but a suite killed outright, or a
//! qualify killed with it, would leave the host changed with nothing to
//! say so. So before the first case qualify writes [`RECORD`], durable
//! and root's alone, with what it found; after each process of the suite
//! it puts back what differs ([`restore`]); and it removes the record
//! only once the host is as found ([`differs`]). While a record is there,
//! qualify and `playpen observer install`/`uninstall` refuse, and
//! `playpen observer status` says so, each naming [`RESTORE_COMMAND`].
//!
//! One qualification owns the record (review cr-cfym68, round 7): it
//! holds an exclusive lock on [`LOCK`] from before the record is made
//! until it is removed, the record is made with `O_EXCL`, and it is
//! removed only when it still carries this qualification's nonce. What
//! qualify puts back of what it and the suite made is only what they
//! listed in [`CREATED`] as they made it, by path, device and inode;
//! entries with the suite's names that were there before ([`Record::preexisting`])
//! are never touched, and any other is reported and left alone, which
//! keeps the record.

use crate::observer::install::UNIT;
use crate::observer::service::{CONFIG, Config};
use serde::{Deserialize, Serialize};
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// The record's directory: root's, mode 0700, on a durable filesystem
/// (not `/run`, which a reboot empties).
pub const DIR: &str = "/var/lib/playpen-qualify";

/// The record.
pub const RECORD: &str = "/var/lib/playpen-qualify/pending.json";

/// Held, with an exclusive `flock`, by the one qualification or restore
/// that may change the record.
pub const LOCK: &str = "/var/lib/playpen-qualify/lock";

/// What qualify and the suite made while the record is there, one line
/// each: `DEV INO PATH`, appended and synced as each is made.
pub const CREATED: &str = "/var/lib/playpen-qualify/created";

/// What puts the host back from the record, as root.
pub const RESTORE_COMMAND: &str = "playpen qualify --profile observed-native --restore";

const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// Where the suite keeps the time of its last start of the unit.
///
/// Kept between the suite's processes (their starts are spaced by it),
/// removed at the end. In [`DIR`], root's alone and owned by the holder of
/// [`LOCK`], so that no file there before qualify, nor a link, is written
/// (review cr-cfym68, round 8); [`begin`] removes a stale one.
pub const LAST_START: &str = "/var/lib/playpen-qualify/last-start";

/// The names of what the suite and qualify make, by prefix.
///
/// Each in a directory only root writes: the suite's directories under
/// `/run`, its cgroups and those qualify runs it in,
/// and the directories of its link cases under `/etc`. Only [`CREATED`]
/// says which of them a qualification made; a name alone never does.
pub const LEFTOVERS: [(&str, &str); 3] = [
    ("/run", "observed-qualify."),
    ("/sys/fs/cgroup", "observed-qualify."),
    ("/etc", "playpen-qualify-link."),
];

/// The prefix of the cgroup qualify runs each process of the suite in,
/// under `/sys/fs/cgroup`: one of [`LEFTOVERS`], so a killed suite's
/// processes are ended with it.
pub const SUITE_CGROUP: &str = "observed-qualify.suite-";

/// What qualify found before it changed anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Found {
    /// The unit's `ActiveState`.
    pub unit: String,
    /// The configuration's bytes, if it was a regular file.
    pub config: Option<Vec<u8>>,
    /// Its mode.
    pub config_mode: Option<u32>,
    /// The mode of its directory.
    pub dir_mode: Option<u32>,
    /// The unit cgroup's `cgroup.freeze`, when the unit had one.
    pub freeze: Option<String>,
}

/// The record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// When qualify wrote it, in seconds since the epoch.
    pub started: u64,
    /// The qualify process that wrote it.
    pub pid: u32,
    /// Random: which qualification's record it is.
    pub nonce: u64,
    pub found: Found,
    /// The entries with the suite's names that were there before
    /// ([`prefixed`]): never put back, removed or killed in.
    pub preexisting: Vec<PathBuf>,
}

/// The lock of [`LOCK`], held while this process owns the record: the
/// open file holds the `flock` until it is dropped.
#[derive(Debug)]
pub struct Lock {
    _held: std::fs::File,
}

/// Takes [`LOCK`] in `dir` without waiting.
fn lock_in(dir: &Path) -> Result<Lock, String> {
    use std::os::fd::AsRawFd as _;
    let path = dir.join("lock");
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: flock of a descriptor this process holds.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            format!(
                "another observed-native qualification, its restore, or an observer install or uninstall is running (it holds {})",
                path.display()
            )
        } else {
            format!("lock {}: {e}", path.display())
        });
    }
    Ok(Lock { _held: f })
}

/// Takes [`LOCK`], for qualify, `playpen observer install` or `uninstall`.
///
/// Each takes it before it reads or changes the host and holds it until it
/// returns, so that none of them begins while another runs (review
/// cr-cfym68, round 8): refused while another holds it or a record is
/// there.
///
/// # Errors
/// When the lock is held, a record is there, or [`DIR`] is not root's
/// with mode 0700.
pub fn exclude() -> Result<Lock, String> {
    make_dir()?;
    let lock = lock_in(Path::new(DIR))?;
    pending()?.map_or_else(|| Ok(lock), |r| Err(unfinished(&r)))
}

/// Whether a qualification, restore, install or uninstall holds [`LOCK`]
/// now.
#[must_use]
pub fn running() -> bool {
    Path::new(DIR).is_dir() && lock_in(Path::new(DIR)).is_err()
}

/// Makes the record `text` in `dir` with `O_EXCL`, synced: never over one
/// that is there.
fn create_record_in(dir: &Path, text: &[u8]) -> Result<(), String> {
    let path = dir.join("pending.json");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(text).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::File::open(dir).and_then(|d| d.sync_all()))
        .map_err(|e| format!("cannot make {}: {e}", path.display()))
}

/// Appends `path`'s identity to the list `list`, synced, if the list is
/// there (it is while a qualification owns the record).
fn note_in(list: &Path, path: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let open = std::fs::OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(list);
    let mut f = match open {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", list.display())),
    };
    let line = format!("{} {} {}\n", m.dev(), m.ino(), path.display());
    f.write_all(line.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", list.display()))
}

/// Notes that this qualification (or its suite) made `path`, which it
/// may then put back: in [`CREATED`], while a qualification owns the
/// record; otherwise nothing.
///
/// # Errors
/// When `path` or the list cannot be read or written.
pub fn note_created(path: &Path) -> Result<(), String> {
    note_in(Path::new(CREATED), path)
}

/// The entries of the list `list` whose path still names the same file
/// (device and inode).
fn listed_in(list: &Path) -> Vec<PathBuf> {
    let text = std::fs::read_to_string(list).unwrap_or_default();
    let mut out: Vec<PathBuf> = text
        .lines()
        .filter_map(|l| {
            let mut w = l.splitn(3, ' ');
            let dev: u64 = w.next()?.parse().ok()?;
            let ino: u64 = w.next()?.parse().ok()?;
            let path = PathBuf::from(w.next()?);
            std::fs::symlink_metadata(&path)
                .ok()
                .filter(|m| m.dev() == dev && m.ino() == ino)
                .map(|_| path)
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn mode_of(path: &Path) -> Option<u32> {
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.mode() & 0o7777)
}

fn config_dir() -> &'static Path {
    Path::new(CONFIG)
        .parent()
        .unwrap_or_else(|| Path::new("/etc"))
}

/// The unit's `ActiveState` and its cgroup's directory, if it has one.
fn unit_now() -> (String, Option<PathBuf>) {
    let out = Command::new(SYSTEMCTL)
        .args(["show", "-p", "ActiveState", "-p", "ControlGroup", UNIT])
        .output();
    let text = out.map_or_else(
        |_| String::new(),
        |o| String::from_utf8_lossy(&o.stdout).into_owned(),
    );
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let cg = field("ControlGroup=");
    (
        field("ActiveState="),
        cg.starts_with('/')
            .then(|| PathBuf::from(format!("/sys/fs/cgroup{cg}"))),
    )
}

/// What is there now.
#[must_use]
pub fn found_now() -> Found {
    let (unit, cg) = unit_now();
    let config = std::fs::symlink_metadata(CONFIG)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| std::fs::read(CONFIG).ok());
    Found {
        unit,
        config,
        config_mode: mode_of(Path::new(CONFIG)),
        dir_mode: mode_of(config_dir()),
        freeze: cg
            .and_then(|c| std::fs::read_to_string(c.join("cgroup.freeze")).ok())
            .map(|f| f.trim().to_owned()),
    }
}

/// The record, if there is one.
///
/// # Errors
/// When it is there but cannot be read or parsed (as a user other than
/// root, it cannot be read).
pub fn pending() -> Result<Option<Record>, String> {
    match std::fs::read(RECORD) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{RECORD}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{RECORD}: {e}")),
    }
}

/// Why a command refuses while `record` is there.
#[must_use]
pub fn refusal(record: &Record) -> String {
    if running() {
        return format!(
            "another observed-native qualification is running (process {}, which holds {LOCK} and owns {RECORD}): wait for it to end",
            record.pid
        );
    }
    unfinished(record)
}

/// Why a command that holds [`LOCK`] itself refuses while `record` is
/// there: its qualification did not finish.
fn unfinished(record: &Record) -> String {
    format!(
        "an observed-native qualification (process {}, started at {} s since the epoch) did not finish, and the host may still be as its suite changed it ({UNIT} stopped or frozen, {CONFIG} or its directory's mode changed); its record {RECORD} says what was found: run `{RESTORE_COMMAND}` as root first",
        record.pid, record.started
    )
}

/// Makes the record of what is there now, under `lock` ([`exclude`]).
///
/// Before qualify changes anything, with an empty [`CREATED`]: refused
/// while a record is there. The lock is held until [`end`] or the process
/// ends.
///
/// # Errors
/// When the record is there or cannot be made and synced.
pub fn begin(lock: Lock) -> Result<(Record, Lock), String> {
    if let Some(r) = pending()? {
        return Err(unfinished(&r));
    }
    let mut nonce = [0_u8; 8];
    // SAFETY: getrandom into a local buffer of its length.
    if unsafe { libc::getrandom(nonce.as_mut_ptr().cast(), nonce.len(), 0) } != 8 {
        return Err(format!("getrandom: {}", std::io::Error::last_os_error()));
    }
    let record = Record {
        started: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        pid: std::process::id(),
        nonce: u64::from_ne_bytes(nonce),
        found: found_now(),
        preexisting: prefixed(),
    };
    // A list with no record is an ended qualification's: begun afresh.
    let _ = std::fs::remove_file(CREATED);
    let _ = std::fs::remove_file(LAST_START);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(CREATED)
        .and_then(|f| f.sync_all())
        .map_err(|e| format!("cannot make {CREATED}: {e}"))?;
    let text = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    create_record_in(Path::new(DIR), &text)?;
    Ok((record, lock))
}

/// [`DIR`], made root's with mode 0700 if it is not there; refused if it
/// is there and is anything else.
fn make_dir() -> Result<(), String> {
    match std::fs::symlink_metadata(DIR) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(DIR).map_err(|e| format!("cannot make {DIR}: {e}"))?;
            std::fs::set_permissions(DIR, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("cannot chmod {DIR}: {e}"))?;
        }
        Err(e) => return Err(format!("{DIR}: {e}")),
        Ok(_) => {}
    }
    let m = std::fs::symlink_metadata(DIR).map_err(|e| format!("{DIR}: {e}"))?;
    if !m.is_dir() || m.uid() != 0 || m.mode() & 0o7777 != 0o700 {
        return Err(format!(
            "{DIR} is not a directory of root's with mode 0700 (type {:o}, UID {}, mode {:04o})",
            m.mode() & 0o170_000,
            m.uid(),
            m.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Removes the record, once [`differs`] found nothing, and then the list
/// and the lock: only when the record is still `record` (its nonce).
///
/// # Errors
/// When the record is another's or cannot be removed.
pub fn end(record: &Record, lock: Lock) -> Result<(), String> {
    match pending()? {
        Some(r) if r.nonce == record.nonce => {}
        Some(r) => {
            return Err(format!(
                "{RECORD} is another qualification's (process {}), not this one's: left",
                r.pid
            ));
        }
        None => return Err(format!("{RECORD} is gone: another removed it")),
    }
    std::fs::remove_file(RECORD)
        .and_then(|()| match std::fs::remove_file(CREATED) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        })
        .and_then(|()| std::fs::File::open(DIR).and_then(|d| d.sync_all()))
        .map_err(|e| format!("cannot remove {RECORD}: {e}"))?;
    drop(lock);
    Ok(())
}

/// Every entry with one of the suite's names ([`LEFTOVERS`]) there now,
/// whoever made it.
#[must_use]
pub fn prefixed() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for (dir, prefix) in LEFTOVERS {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if e.file_name().to_string_lossy().starts_with(prefix) {
                out.push(e.path());
            }
        }
    }
    out.sort();
    out
}

/// What this qualification made that is still there ([`CREATED`], same
/// device and inode); [`LAST_START`] only when `last`.
#[must_use]
pub fn leftovers(last: bool) -> Vec<PathBuf> {
    listed_in(Path::new(CREATED))
        .into_iter()
        .filter(|p| last || p != Path::new(LAST_START))
        .collect()
}

/// Entries with the suite's names that this qualification did not list
/// and that were not there before it: never touched, only reported.
#[must_use]
pub fn unknown(record: &Record) -> Vec<PathBuf> {
    let listed = listed_in(Path::new(CREATED));
    prefixed()
        .into_iter()
        .filter(|p| !listed.contains(p) && !record.preexisting.contains(p))
        .collect()
}

/// What differs from the record now: one line each. With `last`,
/// [`LAST_START`] counts too.
#[must_use]
pub fn differs(record: &Record, last: bool) -> Vec<String> {
    let now = found_now();
    let was = &record.found;
    let mut out = Vec::new();
    if now.unit != was.unit {
        out.push(format!("{UNIT} was {}, is {}", was.unit, now.unit));
    }
    if now.config != was.config {
        out.push(format!("{CONFIG}'s bytes differ"));
    }
    if now.config_mode != was.config_mode {
        out.push(format!(
            "{CONFIG}'s mode was {:?}, is {:?}",
            was.config_mode, now.config_mode
        ));
    }
    if now.dir_mode != was.dir_mode {
        out.push(format!(
            "{}'s mode was {:?}, is {:?}",
            config_dir().display(),
            was.dir_mode,
            now.dir_mode
        ));
    }
    if was.freeze.is_some() && now.freeze != was.freeze {
        out.push(format!(
            "{UNIT}'s cgroup.freeze was {:?}, is {:?}",
            was.freeze, now.freeze
        ));
    }
    for p in leftovers(last) {
        out.push(format!("{} is left", p.display()));
    }
    for p in unknown(record) {
        out.push(format!(
            "{} has a name of the suite's but is not listed as this qualification's: left alone; remove it by hand if it is one",
            p.display()
        ));
    }
    out
}

/// Puts back what differs from `record`; what was done, one line each.
///
/// In this order: what the suite
/// left running (its cgroups killed and removed), the configuration's
/// directory's mode (so only root writes there again), the unit thawed,
/// the configuration's bytes and mode (never through a link), the unit
/// started if it was active, and the suite's directories removed
/// ([`LAST_START`] too when `last`). What could not be is said too.
#[must_use]
pub fn restore(record: &Record, last: bool) -> Vec<String> {
    let was = &record.found;
    let mut done = Vec::new();
    for p in leftovers(last) {
        if p.starts_with("/sys/fs/cgroup") {
            done.push(match end_cgroup(&p) {
                Ok(()) => format!("ended and removed {}", p.display()),
                Err(e) => format!("could not end {}: {e}", p.display()),
            });
        }
    }
    let dir = config_dir();
    if let Some(mode) = was.dir_mode
        && mode_of(dir).is_some_and(|m| m != mode)
    {
        done.push(
            match std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)) {
                Ok(()) => format!("put back the mode {mode:04o} of {}", dir.display()),
                Err(e) => format!("could not put back the mode of {}: {e}", dir.display()),
            },
        );
    }
    if let (Some(want), (_, Some(cg))) = (&was.freeze, unit_now()) {
        let file = cg.join("cgroup.freeze");
        if std::fs::read_to_string(&file).is_ok_and(|f| f.trim() != want) {
            done.push(match std::fs::write(&file, want) {
                Ok(()) => format!("put back {UNIT}'s cgroup.freeze {want}"),
                Err(e) => format!("could not put back {UNIT}'s cgroup.freeze: {e}"),
            });
        }
    }
    if let Some(bytes) = &was.config {
        let mode = was.config_mode.unwrap_or(0o644);
        let same = std::fs::symlink_metadata(CONFIG)
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o7777 == mode)
            && std::fs::read(CONFIG).ok().as_ref() == Some(bytes);
        if !same {
            done.push(match put_back_config(bytes, mode) {
                Ok(()) => format!("put back {CONFIG}"),
                Err(e) => e,
            });
        }
    }
    if was.unit == "active" && unit_now().0 != "active" {
        // Not running, so a socket at its path is a stand-in's.
        if let Some(socket) = was
            .config
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|t| Config::parse(t).ok())
            .map(|c| c.shared_dir().join(crate::observer::admission::SOCKET))
            && std::fs::symlink_metadata(&socket).is_ok()
        {
            let _ = std::fs::remove_file(&socket);
        }
        let _ = Command::new(SYSTEMCTL)
            .args(["reset-failed", UNIT])
            .status();
        let started = Command::new(SYSTEMCTL).args(["start", UNIT]).status();
        let end = Instant::now() + Duration::from_secs(60);
        while unit_now().0 != "active" && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(200));
        }
        done.push(match started {
            Ok(s) if s.success() && unit_now().0 == "active" => format!("started {UNIT}"),
            other => format!("could not start {UNIT}: {other:?}, {}", unit_now().0),
        });
    }
    for p in leftovers(last) {
        if p.starts_with("/sys/fs/cgroup") {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if m.uid() != 0 {
            done.push(format!("left {}: not root's", p.display()));
            continue;
        }
        let removed = if m.is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
        done.push(match removed {
            Ok(()) => format!("removed {}", p.display()),
            Err(e) => format!("could not remove {}: {e}", p.display()),
        });
    }
    done
}

/// Whether the cgroup `dir` or one below it holds a process.
#[must_use]
pub fn populated(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("cgroup.events"))
        .is_ok_and(|ev| ev.lines().any(|l| l == "populated 1"))
}

/// Ends every process in the cgroup `dir` and below, and removes them.
///
/// # Errors
/// When it does not empty within 10 s, or cannot be removed.
pub fn end_cgroup(dir: &Path) -> Result<(), String> {
    let _ = std::fs::write(dir.join("cgroup.kill"), "1");
    let end = Instant::now() + Duration::from_secs(10);
    while populated(dir) {
        if Instant::now() > end {
            return Err("it did not empty within 10 s".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    remove_cgroup_tree(dir).map_err(|e| e.to_string())
}

fn remove_cgroup_tree(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)?.flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            remove_cgroup_tree(&e.path())?;
        }
    }
    std::fs::remove_dir(dir)
}

/// Writes `bytes` to the configuration, root's with `mode`, never through
/// a link: into the regular file of root's at its name, or else (a link,
/// another type or owner) that entry removed and the file made anew;
/// only when its directory and those above it are root's and writable by
/// no one else.
fn put_back_config(bytes: &[u8], mode: u32) -> Result<(), String> {
    let mut at = Some(config_dir());
    while let Some(d) = at {
        let m = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(format!(
                "could not put back {CONFIG}: {} can be written by another than root",
                d.display()
            ));
        }
        at = d.parent();
    }
    let open = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(CONFIG);
    if let Ok(f) = &open
        && f.metadata().is_ok_and(|m| m.is_file() && m.uid() == 0)
    {
        return f
            .set_len(0)
            .and_then(|()| (&*f).write_all(bytes))
            .and_then(|()| f.set_permissions(std::fs::Permissions::from_mode(mode)))
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("could not put back {CONFIG}: {e}"));
    }
    // unlink removes a link itself, never its target.
    let _ = std::fs::remove_file(CONFIG);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(CONFIG)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
        .map_err(|e| format!("could not make {CONFIG} anew: {e}"))
}

/// `qualify --profile observed-native --restore`.
///
/// Puts the host back from the record and removes it once nothing
/// differs. Exit 0 when there was
/// nothing to do or all is put back, 1 when something still differs, 2
/// when the record cannot be read.
#[must_use]
pub fn restore_command() -> (i32, String) {
    if !Path::new(RECORD).exists() {
        return (0, format!("no pending-restore record ({RECORD})"));
    }
    // Never while the qualification that owns the record still runs.
    let lock = match lock_in(Path::new(DIR)) {
        Ok(l) => l,
        Err(e) => return (1, e),
    };
    match pending() {
        Err(e) => (2, format!("cannot read the pending-restore record: {e}")),
        Ok(None) => (0, format!("no pending-restore record ({RECORD})")),
        Ok(Some(r)) => {
            let mut said: Vec<String> = restore(&r, true);
            let left = differs(&r, true);
            if left.is_empty() {
                match end(&r, lock) {
                    Ok(()) => {
                        said.push(format!("the host is as found; removed {RECORD}"));
                        (0, said.join("\n"))
                    }
                    Err(e) => {
                        said.push(e);
                        (1, said.join("\n"))
                    }
                }
            } else {
                said.push(format!(
                    "still not as found, {RECORD} kept: {}",
                    left.join("; ")
                ));
                (1, said.join("\n"))
            }
        }
    }
}

/// `playpen observer status`'s word on the record: exit 0 with none, 1
/// with one, 2 when it cannot be read.
#[must_use]
pub fn status() -> (i32, String) {
    match pending() {
        Err(e) => (
            2,
            format!("cannot read the pending-restore record (run as root): {e}"),
        ),
        Ok(None) if running() => (
            0,
            format!("no pending-restore record; a qualification is running ({LOCK} is held)"),
        ),
        Ok(None) => (0, format!("no pending-restore record ({RECORD})")),
        Ok(Some(r)) if running() => (
            1,
            format!(
                "an observed-native qualification (process {}) is running and holds {RECORD}",
                r.pid
            ),
        ),
        Ok(Some(r)) => (1, refusal(&r)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_refusal_names_the_restore_command_and_the_record() {
        let r = Record {
            started: 7,
            pid: 42,
            nonce: 1,
            found: Found {
                unit: "active".into(),
                config: None,
                config_mode: None,
                dir_mode: None,
                freeze: None,
            },
            preexisting: Vec::new(),
        };
        let said = refusal(&r);
        assert!(said.contains(RESTORE_COMMAND), "{said}");
        assert!(said.contains(RECORD), "{said}");
        assert!(said.contains("process 42"), "{said}");
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("playpen-pending-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        d
    }

    /// Review cr-cfym68 round 7: one owner. A second lock is refused while
    /// the first is held, and a record is never made over one.
    #[test]
    fn a_second_qualification_neither_takes_the_lock_nor_overwrites_the_record() {
        let d = scratch("lock");
        let first = lock_in(&d).unwrap_or_else(|e| panic!("{e}"));
        let second = lock_in(&d).map(|_| ()).expect_err("a second lock");
        assert!(second.contains("another"), "{second}");
        drop(first);
        assert!(lock_in(&d).is_ok());
        create_record_in(&d, b"one").unwrap_or_else(|e| panic!("{e}"));
        assert!(create_record_in(&d, b"two").is_err());
        assert_eq!(
            std::fs::read(d.join("pending.json")).ok().as_deref(),
            Some(&b"one"[..])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-cfym68 round 7: only what was listed, and only while its
    /// path still names the same file, is this qualification's.
    #[test]
    fn only_listed_entries_that_are_still_the_same_file_are_this_qualification_s() {
        let d = scratch("list");
        let list = d.join("created");
        let made = d.join("observed-qualify.made");
        let other = d.join("observed-qualify.other");
        let swapped = d.join("observed-qualify.swapped");
        // No list: nothing is noted.
        std::fs::create_dir(&made).unwrap_or_else(|e| panic!("{e}"));
        note_in(&list, &made).unwrap_or_else(|e| panic!("{e}"));
        assert!(!list.exists());
        std::fs::write(&list, "").unwrap_or_else(|e| panic!("{e}"));
        note_in(&list, &made).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir(&other).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir(&swapped).unwrap_or_else(|e| panic!("{e}"));
        note_in(&list, &swapped).unwrap_or_else(|e| panic!("{e}"));
        // Replaced by another file at the same name: no longer ours.
        std::fs::remove_dir(&swapped).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d.join("pad"), "x").unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir(&swapped).unwrap_or_else(|e| panic!("{e}"));
        // A line naming a path with another inode than its file's.
        let m = std::fs::symlink_metadata(&other).unwrap_or_else(|e| panic!("{e}"));
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&list)
            .unwrap_or_else(|e| panic!("{e}"));
        writeln!(f, "{} {} {}", m.dev(), m.ino() + 1, other.display())
            .unwrap_or_else(|e| panic!("{e}"));
        let listed = listed_in(&list);
        assert!(listed.contains(&made), "{listed:?}");
        assert!(!listed.contains(&other), "{listed:?}");
        let same_ino = std::fs::symlink_metadata(&swapped).map(|m| m.ino()).ok();
        let noted_ino = std::fs::read_to_string(&list)
            .unwrap_or_default()
            .lines()
            .find(|l| l.ends_with("swapped"))
            .and_then(|l| l.split(' ').nth(1).and_then(|i| i.parse().ok()));
        if same_ino != noted_ino {
            assert!(!listed.contains(&swapped), "{listed:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_suite_cgroup_is_a_leftover_by_name_and_last_start_is_in_the_record_s_directory() {
        let named = |dir: &str, name: &str| {
            LEFTOVERS
                .iter()
                .any(|(d, p)| *d == dir && name.starts_with(p))
        };
        assert!(named("/sys/fs/cgroup", &format!("{SUITE_CGROUP}0123")));
        assert_eq!(Path::new(LAST_START).parent(), Some(Path::new(DIR)));
        assert!(!named("/run", "playpen"));
    }
}
