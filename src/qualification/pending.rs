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
//! only once nothing it changed differs ([`differs`], [`settle`]). A unit
//! that was active and does not start again then is said, with how to
//! start it, but does not keep the record (bn-3fmi): why it does not start
//! is not qualify's to put back, and `observer install` and `uninstall`,
//! with which the operator fixes it, refuse while a record is there
//! (they must: an install or uninstall under a record would be undone by
//! the restore that puts back the recorded configuration). While a record is there,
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
//!
//! What is at qualify's state paths ([`DIR`], [`RECORD`], [`CREATED`]) is
//! read by lstat and opened without following a link: only nothing there
//! is no record or no list, and only root's own regular file is either
//! (bn-3jo1). Scope: qualify's state directory is root's own, mode 0700,
//! so only root can put anything at or in it. These checks defend against
//! wrong, stale or leftover entries (a link left by a mistake, a moved
//! directory, another user's file, a restored backup), and catch a single
//! change made while qualify reads ([`record_entry_in`]'s second look at
//! the directory, the list's lstat and fstat compared). They do not defend
//! against a concurrent root process racing qualify on purpose, which
//! could equally edit the configuration or the unit directly; nor, so, do
//! they hold the directory open and reach the record and list through it
//! (review cr-1uyjza th-2x40lm, decided with the lead).
//!
//! With no record, the restore looks for qualify's traces ([`traces_now`]:
//! entries with the suite's names, the unit installed and not active, its
//! cgroup frozen) and names them, exit 1, so that a state directory lost
//! whole is not taken for nothing to do (bn-3jgh). Scope: without the
//! record, qualify cannot know what the configuration was before it, so a
//! configuration changed while the unit runs, with no other trace, is not
//! detected. Nor can it tell an operator's stop from qualify's: the unit
//! installed and not active is a trace (exit 1, nothing changed), and the
//! restore says that if the operator stopped it this is not qualify's and
//! nothing needs restoring, otherwise to start it after checking the
//! configuration (decided with the lead: `--restore` is run when qualify
//! is suspected, and a stopped unit is what a killed qualify leaves). The exit-0 text says what was checked and that the
//! configuration was not (review cr-34h28v th-1clbo3, decided with the
//! lead: never exiting 0 without a record would make every clean host's
//! "nothing to do" a failure).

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

/// The format of [`CREATED`] this playpen writes and reads.
///
/// Its first line is `format 2` (bn-2mtc independent review V4), which
/// [`begin`] writes and syncs before the record. A list with no such line
/// is not acted on and keeps the record (bn-2oz8, review R2-2): only an
/// unreleased playpen wrote one (format 1, whose lines this one reads), and
/// otherwise it is damaged; the restore says how to go on. A list of a
/// newer format is not acted on either, and keeps the record. Lines of a kind not known are otherwise ignored:
/// a torn last line is one, and keeping the record for it would keep it
/// for good.
pub const LIST_FORMAT: u32 = 2;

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
    /// Its owner and group (bn-2mtc); `None` in a record made before
    /// they were recorded, and then not compared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_owner: Option<(u32, u32)>,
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
/// open file holds the `flock` until it is dropped, and it was the file at
/// the lock's path once locked ([`try_lock_in`]).
#[derive(Debug)]
pub struct Lock {
    held: std::fs::File,
    /// The state directory it is in, and whose that is.
    dir: PathBuf,
    uid: u32,
}

/// Who may hold [`LOCK`], after "an" or "another": every one of them takes
/// it before it reads or changes the host (bn-1uni).
const LOCK_HOLDERS: &str = "observed-native qualification, its restore (`playpen qualify --profile observed-native --restore`), or `playpen observer install` or `uninstall`";

/// How often a lock, or its directory, that another removed meanwhile is
/// looked for again before the command refuses.
const LOCK_TRIES: u32 = 100;

/// Whether `path` names the open file `m` now, by lstat.
fn still_at(path: &Path, m: &std::fs::Metadata) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|at| (at.dev(), at.ino()) == (m.dev(), m.ino()))
}

/// Refuses an open lock file that is not a regular file of `uid`'s, or that
/// others may open (bn-3jo1's rules, here for the lock).
fn lock_file_ours(path: &Path, m: &std::fs::Metadata, uid: u32) -> Result<(), String> {
    if !m.is_file() || m.uid() != uid || m.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not qualify's lock (type {:o}, UID {}, mode {:04o}): check by hand what it is and remove it",
            path.display(),
            m.mode() & 0o170_000,
            m.uid(),
            m.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Takes [`LOCK`] in `dir` (of `uid`'s) without waiting; `None` when the
/// directory, or the file it locked, is no longer there: its holder removed
/// it ([`Lock::remove_unused`]), and a lock on a file with no name excludes
/// nobody, so the caller looks again (bn-1nvn). `between` runs after the
/// open and before the `flock`.
fn try_lock_in(dir: &Path, uid: u32, between: &mut dyn FnMut()) -> Result<Option<Lock>, String> {
    use std::os::fd::AsRawFd as _;
    let path = dir.join("lock");
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    lock_file_ours(&path, &m, uid)?;
    between();
    // SAFETY: flock of a descriptor this process holds.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            format!(
                "another {LOCK_HOLDERS} is running (it holds {})",
                path.display()
            )
        } else {
            format!("lock {}: {e}", path.display())
        });
    }
    Ok(still_at(&path, &m).then(|| Lock {
        held: f,
        dir: dir.to_owned(),
        uid,
    }))
}

/// [`try_lock_in`], again while the lock goes meanwhile, each time after
/// `make`.
fn lock_after(
    dir: &Path,
    uid: u32,
    make: &mut dyn FnMut() -> Result<(), String>,
) -> Result<Lock, String> {
    for _ in 0..LOCK_TRIES {
        make()?;
        if let Some(lock) = try_lock_in(dir, uid, &mut || {})? {
            return Ok(lock);
        }
    }
    Err(format!(
        "{} went each of the {LOCK_TRIES} times it was locked: nothing was changed; run the command again",
        dir.join("lock").display()
    ))
}

/// Takes [`LOCK`] in `dir`, which is there, without waiting.
fn lock_in(dir: &Path, uid: u32) -> Result<Lock, String> {
    lock_after(dir, uid, &mut || Ok(()))
}

/// Why [`Lock::remove_unused`] did not leave the state directory gone or
/// named with what else it holds.
#[derive(Debug, PartialEq, Eq)]
pub enum Unremoved {
    /// The lock at the path is not the one taken, so it did not exclude
    /// others to the end: another holder may have run meanwhile.
    Lost(String),
    /// It was held throughout, and the directory could not be read or
    /// removed.
    Stays(String),
}

impl Lock {
    /// Removes the state directory, and gives the lock back, when it holds
    /// nothing but the lock; what else it holds otherwise, all of it left.
    ///
    /// For install and uninstall, which only borrow the directory for its
    /// lock (bn-1nvn). The lock's file goes first, while it is held, so
    /// that whoever opened it before sees that it went ([`try_lock_in`]);
    /// then the directory, only if it is empty: another command may have
    /// made its own lock there by then, and keeps it. A record, or anything
    /// else in the directory, is never removed.
    ///
    /// # Errors
    /// [`Unremoved`]: the lock is no longer the one taken, or the directory
    /// cannot be read or removed.
    pub fn remove_unused(self) -> Result<Vec<String>, Unremoved> {
        self.remove_unused_with(&mut || {})
    }

    /// [`Lock::remove_unused`], with `between` run after the lock's file
    /// went and before the directory does.
    fn remove_unused_with(self, between: &mut dyn FnMut()) -> Result<Vec<String>, Unremoved> {
        use std::os::fd::AsRawFd as _;
        let done = self.remove_if_unused(between);
        // Given back whatever came of it, not only closed: a child another
        // thread forked shares the open file, and the `flock` with it, until
        // its exec (bn-2l0h).
        // SAFETY: flock of a descriptor this process holds.
        unsafe { libc::flock(self.held.as_raw_fd(), libc::LOCK_UN) };
        done
    }

    /// [`Lock::remove_unused_with`]'s steps, the lock held throughout.
    fn remove_if_unused(&self, between: &mut dyn FnMut()) -> Result<Vec<String>, Unremoved> {
        use Unremoved::{Lost, Stays};
        let shown = self.dir.display();
        let path = self.dir.join("lock");
        let m = self
            .held
            .metadata()
            .map_err(|e| Stays(format!("{}: {e}", path.display())))?;
        let lost = || {
            Lost(format!(
                "{} is no longer the lock this command took",
                path.display()
            ))
        };
        if !still_at(&path, &m) {
            return Err(lost());
        }
        state_dir_in(&self.dir, self.uid)
            .map_err(|_| Stays("it is no longer a directory of root's with mode 0700".to_owned()))?
            .ok_or_else(lost)?;
        let mut others = Vec::new();
        let unread = |e| Stays(format!("cannot read {shown}: {e}"));
        for e in std::fs::read_dir(&self.dir).map_err(unread)? {
            let name = e.map_err(unread)?.file_name();
            if name != "lock" {
                others.push(name.to_string_lossy().into_owned());
            }
        }
        if !others.is_empty() {
            others.sort();
            return Ok(others);
        }
        std::fs::remove_file(&path)
            .map_err(|e| Stays(format!("cannot remove {}: {e}", path.display())))?;
        between();
        match std::fs::remove_dir(&self.dir) {
            Err(e)
                if !matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                Err(Stays(format!("cannot remove {shown}: {e}")))
            }
            _ => Ok(Vec::new()),
        }
    }
}

/// Takes [`LOCK`], for qualify, `playpen observer install` or `uninstall`.
///
/// Each takes it before it reads or changes the host and holds it until it
/// returns, so that none of them begins while another runs (review
/// cr-cfym68, round 8): refused while another holds it or a record is
/// there. Install and uninstall end with [`Lock::remove_unused`].
///
/// # Errors
/// When the lock is held, a record is there, or [`DIR`] is not root's
/// with mode 0700.
pub fn exclude() -> Result<Lock, String> {
    let dir = Path::new(DIR);
    let lock = lock_after(dir, 0, &mut || make_dir_in(dir, 0))?;
    pending()?.map_or_else(|| Ok(lock), |r| Err(unfinished(&r)))
}

/// Whether a qualification, restore, install or uninstall holds [`LOCK`]
/// now ([`running_in`]).
///
/// # Errors
/// When [`DIR`] or [`LOCK`] is not qualify's, or the lock cannot be
/// tried: the cause named, never taken for a qualification running.
pub fn running() -> Result<bool, String> {
    running_in(Path::new(DIR), 0)
}

/// Whether `dir`'s lock is held, `dir` read by lstat: nothing there is no
/// run, a directory is tried; anything else there (a link, one that leads
/// nowhere too, a file) is not qualify's, and reads as held, so that its
/// callers refuse rather than go on through it (bn-3jo1).
/// What is at `dir` when it is there and not a directory (by lstat), and
/// how to clear it by hand: [`running_in`] reads it as held, and a
/// refusal must not send the operator after a qualification that is not
/// running (bn-3jo1).
fn dir_not_ours_in(dir: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(dir)
        .ok()
        .filter(|m| !m.is_dir())?;
    let shown = dir.display();
    let what = if m.file_type().is_symlink() {
        match std::fs::read_link(dir) {
            Ok(to) if std::fs::metadata(dir).is_err() => {
                format!("a link to {}, which is not there", to.display())
            }
            Ok(to) => format!("a link to {}", to.display()),
            Err(e) => format!("a link that cannot be read ({e})"),
        }
    } else if m.is_file() {
        format!("a file of UID {}", m.uid())
    } else {
        format!("of type {:o}", m.mode() & 0o170_000)
    };
    Some(format!(
        "{shown} is not qualify's state directory: it is {what}; no qualification is known to run, and qualify, its restore and observer install refuse while it is there. Check by hand what it is: if it leads to qualify's state directory moved elsewhere, move that directory back to {shown} and run `{RESTORE_COMMAND}`; otherwise the record and the list are lost with that directory, and once this is removed the restore finds no record: it names the traces of qualify it can see (entries with the suite's names, the unit frozen) but cannot know what the configuration was: so first check by hand that the host is as before qualify ({UNIT} running and not frozen, {CONFIG} and its directory, entries with the suite's names), then remove it (rm removes a link itself, not what it leads to), and qualify makes the directory afresh, root's with mode 0700"
    ))
}

/// [`DIR`] (here `dir`) by lstat, before anything in it is read: nothing
/// there is `None` (no record either); a directory of `uid`'s with mode
/// 0700 is its device and inode, which later steps compare to stay bound
/// to it; anything else is refused with what it is and a way out by hand,
/// so that no record is read, and nothing removed, through a link at it
/// (bn-3jo1, review cr-1uyjza th-1xr845).
fn state_dir_in(dir: &Path, uid: u32) -> Result<Option<(u64, u64)>, String> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", dir.display())),
        Ok(m) if m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == 0o700 => {
            Ok(Some((m.dev(), m.ino())))
        }
        Ok(m) if m.is_dir() => Err(format!(
            "{} is not a directory of root's with mode 0700 (UID {}, mode {:04o}): nothing was changed; check by hand what it holds, then make it root's with mode 0700",
            dir.display(),
            m.uid(),
            m.mode() & 0o7777
        )),
        Ok(_) => Err(dir_not_ours_in(dir)
            .unwrap_or_else(|| format!("{} is not qualify's state directory", dir.display()))),
    }
}

/// What is at the record's path in the state directory `dir` (of `uid`'s),
/// by lstat, bound to that directory: `dir` checked first
/// ([`state_dir_in`]; not there is no record), then (after `between`) the
/// record's entry; and before nothing there is taken for no record, `dir`
/// checked again, the same device and inode, so that a directory put in
/// its place meanwhile is refused, not read as empty (review cr-1uyjza
/// th-2x40lm, th-21h96v).
fn record_entry_in(
    dir: &Path,
    uid: u32,
    between: &mut dyn FnMut(),
) -> Result<Option<std::fs::Metadata>, String> {
    let Some(id) = state_dir_in(dir, uid)? else {
        return Ok(None);
    };
    between();
    let record = dir.join("pending.json");
    match std::fs::symlink_metadata(&record) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if state_dir_in(dir, uid)? == Some(id) {
                Ok(None)
            } else {
                Err(format!(
                    "{} changed while {} was looked for: nothing was changed; run `{RESTORE_COMMAND}` again",
                    dir.display(),
                    record.display()
                ))
            }
        }
        Err(e) => Err(format!("{}: {e}", record.display())),
        Ok(m) => Ok(Some(m)),
    }
}

/// Whether `dir`'s lock is held by another process, `dir` qualify's state
/// directory of `uid`'s ([`state_dir_in`]: nothing there is no run, and
/// anything else there not one of root's with mode 0700 is refused with
/// what it is). The lock is opened only when it is there, never made here,
/// without following a link or taking a terminal, and must be a regular
/// file of `uid`'s; only `EWOULDBLOCK` is a qualification running. Any
/// other error is named, not read as one running (independent review F4
/// of bn-3jo1, bn-3jgh).
fn running_in(dir: &Path, uid: u32) -> Result<bool, String> {
    use std::os::fd::AsRawFd as _;
    if state_dir_in(dir, uid)?.is_none() {
        return Ok(false);
    }
    let path = dir.join("lock");
    let open = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(&path);
    let f = match open {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!(
                "{} cannot be opened to see whether a qualification holds it ({e}): check by hand what is there",
                path.display()
            ));
        }
        Ok(f) => f,
    };
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    lock_file_ours(&path, &m, uid)?;
    // SAFETY: flock of a descriptor this process holds; released with it.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(false);
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(true)
    } else {
        Err(format!("lock {}: {e}", path.display()))
    }
}

/// Makes the record `text` in `dir` with `O_EXCL`, synced: never over one
/// that is there.
fn create_record_in(dir: &Path, text: &[u8]) -> Result<(), String> {
    let path = dir.join("pending.json");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NOCTTY | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&path)
        .and_then(|mut f| f.write_all(text).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::File::open(dir).and_then(|d| d.sync_all()))
        .map_err(|e| format!("cannot make {}: {e}", path.display()))
}

/// Writes `line` at the end of the list open in `f`, synced: after a
/// newline when the list does not end in one, so that `line` is a line of
/// its own after a torn last line (a writer killed or failing mid-append;
/// bn-2mtc independent review V1).
fn write_line(f: &mut std::fs::File, line: &str) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt as _;
    let len = f.metadata()?.len();
    let mut last = [0_u8; 1];
    let torn = len > 0 && f.read_at(&mut last, len - 1)? == 1 && last[0] != b'\n';
    let text = if torn {
        format!("\n{line}")
    } else {
        line.to_owned()
    };
    f.write_all(text.as_bytes())?;
    f.sync_all()
}

/// The list `list` opened to append to, for its writer `uid`, or `None`
/// when it is not there and need not be (`must` false): looked at by lstat
/// first and refused unless a list qualify made ([`list_kind`]: a regular
/// file of `uid`'s that no other can write), so that a FIFO, a device or a
/// link there is never opened; then opened without following a link,
/// waiting or taking a terminal, and the open file checked by fstat the
/// same way and required to be the file looked at (independent review F3
/// of bn-3jo1; its verification's `O_NOCTTY`, bn-3jgh).
fn open_list_append(list: &Path, uid: u32, must: bool) -> Result<Option<std::fs::File>, String> {
    open_list_append_as(list, uid, must, &|p| std::fs::symlink_metadata(p))
}

/// [`open_list_append`], with the lstat done by `look`, so that a test can
/// give what a look before a swap would have seen.
fn open_list_append_as(
    list: &Path,
    uid: u32,
    must: bool,
    look: &dyn Fn(&Path) -> std::io::Result<std::fs::Metadata>,
) -> Result<Option<std::fs::File>, String> {
    let not_one = |what: String| {
        format!(
            "{} is not a list qualify made: it is {what}; nothing was written to it",
            list.display()
        )
    };
    let seen = match look(list) {
        Err(e) if !must && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", list.display())),
        Ok(m) => m,
    };
    if let Some(what) = list_kind(list, &seen, uid) {
        return Err(not_one(what));
    }
    let open = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(list);
    let f = match open {
        Ok(f) => f,
        Err(e) if !must && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", list.display())),
    };
    let m = f
        .metadata()
        .map_err(|e| format!("{}: {e}", list.display()))?;
    if let Some(what) = list_kind(list, &m, uid) {
        return Err(not_one(what));
    }
    if (m.dev(), m.ino()) != (seen.dev(), seen.ino()) {
        return Err(format!(
            "{} changed between its check and its open: nothing was written to it",
            list.display()
        ));
    }
    Ok(Some(f))
}

/// Appends `path`'s identity to the list `list`, synced, if the list is
/// there (it is while a qualification owns the record).
fn note_in(list: &Path, path: &Path) -> Result<(), String> {
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let Some(mut f) = open_list_append(list, nix::unistd::geteuid().as_raw(), false)? else {
        return Ok(());
    };
    let line = format!("{} {} {}\n", m.dev(), m.ino(), path.display());
    write_line(&mut f, &line).map_err(|e| format!("{}: {e}", list.display()))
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

/// Appends `line` to the list `list`, synced, if the list is there.
fn append_in(list: &Path, line: &str) -> Result<(), String> {
    let Some(mut f) = open_list_append(list, nix::unistd::geteuid().as_raw(), false)? else {
        return Ok(());
    };
    write_line(&mut f, line).map_err(|e| format!("{}: {e}", list.display()))
}

/// Appends `line` to the list `list`, synced; the list must be there.
fn append_strict(list: &Path, line: &str) -> Result<(), String> {
    let Some(mut f) = open_list_append(list, nix::unistd::geteuid().as_raw(), true)? else {
        return Err(format!("{} is not there", list.display()));
    };
    write_line(&mut f, line).map_err(|e| format!("{}: {e}", list.display()))
}

/// Notes, durably and before the restore removes `path` at one of the
/// service's paths, that it is about to, with the unit's
/// `InactiveExitTimestampMonotonic` as read `before` (`-` when not known):
/// `removing TS PATH` in the list `list`. Until a read after the removal
/// ends it ([`check_no_start_between`]), it keeps the record while the unit
/// is not read down ([`open_races_in`]), so a restore killed between, or
/// one that could not note the outcome, leaves the record (review cr-2094eo
/// th-v6tij4). When it cannot be noted (the list not there included),
/// nothing is removed: said in `done`, and false.
fn begin_removal(
    list: &Path,
    path: &Path,
    before: Option<&UnitRead>,
    done: &mut Vec<String>,
) -> bool {
    let ts = before
        .and_then(|u| u.inactive_exit)
        .map_or_else(|| "-".to_owned(), |t| t.to_string());
    match append_strict(list, &format!("removing {ts} {}\n", path.display())) {
        Ok(()) => true,
        Err(e) => {
            done.push(format!(
                "left {}: could not note its removal first ({e})",
                path.display()
            ));
            false
        }
    }
}

/// Whether a record is in the state directory `dir` (of `uid`'s), for a
/// removal to be noted first ([`record_entry_in`]: `dir` checked by lstat
/// first, a link or file there refused; review cr-1uyjza th-21h96v):
/// nothing there is none; a regular file of `uid`'s is one; anything else
/// (a link, one that leads nowhere too, a directory, another's file) is
/// refused, so that nothing is removed unnoted beside it (bn-3jo1).
fn record_noted_in(dir: &Path, uid: u32) -> Result<bool, String> {
    let record = dir.join("pending.json");
    match record_entry_in(dir, uid, &mut || {})? {
        None => Ok(false),
        Some(m) if m.is_file() && m.uid() == uid => Ok(true),
        Some(m) => Err(format!(
            "{} is there but is not a record qualify made (type {:o}, UID {}): nothing is removed beside it",
            record.display(),
            m.mode() & 0o170_000,
            m.uid()
        )),
    }
}

/// Removes `path` at one of the service's paths, for the suite.
///
/// For the suite's cleanup and its stand-ins (a socket, or with `dir` an
/// empty directory), only as the restore does (review cr-2094eo
/// th-10bk60): with the unit read
/// `inactive` or `failed` first; while a record is there, noted durably
/// before ([`begin_removal`]; refused when that cannot be); and checked by
/// a read after ([`check_no_start_between`]), so that a start of another's
/// in between keeps the record until the unit is restarted. A path that is
/// not there is nothing to do. What was done, one line each.
///
/// # Errors
/// When the unit is not read stopped, or the removal cannot be noted: then
/// nothing is removed.
pub fn remove_service_path(path: &Path, dir: bool) -> Result<Vec<String>, String> {
    remove_service_path_in(Path::new(DIR), 0, path, dir, &mut unit_read)
}

/// [`remove_service_path`], with the state directory `state` (of `uid`'s;
/// its list in it) and the unit read by `read` (independent review F5 of
/// bn-3jo1: its refusal is tested here, where it is acted on).
fn remove_service_path_in(
    state: &Path,
    uid: u32,
    path: &Path,
    dir: bool,
    read: &mut dyn FnMut() -> Option<UnitRead>,
) -> Result<Vec<String>, String> {
    if std::fs::symlink_metadata(path).is_err() {
        return Ok(Vec::new());
    }
    let before = read()
        .filter(|u| matches!(u.state.as_str(), "inactive" | "failed"))
        .ok_or_else(|| {
            format!(
                "left {}: {UNIT} is not read stopped, and the running service may hold it",
                path.display()
            )
        })?;
    let mut done = Vec::new();
    let list = &state.join("created");
    let noted = record_noted_in(state, uid).map_err(|e| format!("left {}: {e}", path.display()))?;
    if noted && !begin_removal(list, path, Some(&before), &mut done) {
        return Err(done.join("; "));
    }
    let removed = if dir {
        std::fs::remove_dir(path)
    } else {
        std::fs::remove_file(path)
    };
    done.push(match removed {
        Ok(()) => format!("removed {}", path.display()),
        Err(e) => format!("could not remove {}: {e}", path.display()),
    });
    if noted {
        check_no_start_between(
            list,
            Some(&before),
            read().as_ref(),
            &[path.to_path_buf()],
            &mut done,
        );
    } else if !no_start_between(Some(&before), read().as_ref()) {
        done.push(format!(
            "{UNIT} may have been started while {} was removed: restart it (`systemctl restart {UNIT}`)",
            path.display()
        ));
    }
    Ok(done)
}

/// Notes that the suite is about to make `path`, before it does.
///
/// For a stand-in's directory at one of the service's paths, which is not
/// there now: in [`CREATED`] as `intent PATH`, while a qualification owns
/// the record. Noted again by [`note_created`] once
/// made; a qualify killed between the two leaves an intent no identity
/// follows, which the restore removes before it starts the unit, or which
/// keeps the record while the unit is down (review cr-2094eo th-255rbr).
///
/// # Errors
/// When the list cannot be written.
pub fn note_intent(path: &Path) -> Result<(), String> {
    append_in(Path::new(CREATED), &format!("intent {}\n", path.display()))
}

/// The list `list` as text this playpen reads, or why it acts on none of
/// it: the line that keeps the record (review cr-2094eo th-xxwsn0,
/// th-15363o). Every reader of the list reads it through this.
///
/// - No list: empty (nothing was made; with the record there,
///   [`list_refused`] refuses it).
/// - A list that cannot be read: refused.
/// - Its first line `format N`, read as bytes before any decoding: a
///   number above [`LIST_FORMAT`] (or too large to read) is refused, and
///   so is a format line whose rest is not a number. A first line that is
///   not `format N` at all (none, or `format` with no number) is refused
///   too, rather than guessed at: [`begin`] writes the line and syncs it
///   before the record, so only an unreleased playpen or damage leaves a
///   list without it (bn-2oz8, review R2-2).
/// - Bytes that are not UTF-8: refused, except a character cut off at the
///   very end, which only a torn last write leaves: the text before it is
///   read, its torn line as any other ([`write_line`]).
///
/// A list of this format refused (no format line, or not text) is not one
/// another playpen reads: its refusal says how to go on by hand
/// ([`by_hand`]; review R2-1).
fn list_text(list: &Path) -> Result<String, String> {
    list_text_as(list, nix::unistd::geteuid().as_raw())
}

/// Why `m`, found at the list `list`, is not a list qualify made (a
/// regular file of `uid`'s that no other can write), with a way out by
/// hand; `None` when it is one.
fn not_a_list(list: &Path, m: &std::fs::Metadata, uid: u32) -> Option<String> {
    let what = list_kind(list, m, uid)?;
    Some(format!(
        "{} is not a list qualify made: it is {what}; nothing was restored; {}",
        list.display(),
        by_hand(
            list,
            "put the list back as root's regular file, or write the line `format 2` alone in a new one,"
        )
    ))
}

/// What `m`, found at the list `list`, is when it is not a list qualify
/// made (a regular file of `uid`'s that no other can write); `None` when
/// it is one. Its readers and its writers both check by it.
fn list_kind(list: &Path, m: &std::fs::Metadata, uid: u32) -> Option<String> {
    let t = m.file_type();
    let what = if t.is_symlink() {
        format!(
            "a link to {}",
            std::fs::read_link(list).map_or_else(|e| e.to_string(), |l| l.display().to_string())
        )
    } else if t.is_dir() {
        "a directory".to_owned()
    } else if !t.is_file() {
        format!("not a regular file (type {:o})", m.mode() & 0o170_000)
    } else if m.uid() != uid {
        format!("a file of UID {}", m.uid())
    } else if m.mode() & 0o022 != 0 {
        format!("a file others can write (mode {:04o})", m.mode() & 0o7777)
    } else {
        return None;
    };
    Some(what)
}

/// [`list_text`], with the list's owner `uid`: by lstat before it is
/// opened (a link, a FIFO or another's file there is refused, not read),
/// opened without following a link and without waiting, and the open file
/// the same one, of the same kind and owner (review cr-1uyjza th-17shne).
fn list_text_as(list: &Path, uid: u32) -> Result<String, String> {
    let shown = list.display();
    // By lstat, and opened without following a link: a link at the list,
    // one that leads nowhere too, is not an empty list (bn-3jo1).
    let seen = match std::fs::symlink_metadata(list) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => {
            return Err(format!(
                "{shown} cannot be read ({e}): nothing was restored; run `{RESTORE_COMMAND}` again once it can be"
            ));
        }
        Ok(m) => m,
    };
    if let Some(why) = not_a_list(list, &seen, uid) {
        return Err(why);
    }
    let read = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(list)
        .and_then(|mut f| {
            let opened = f.metadata()?;
            let mut b = Vec::new();
            if (opened.dev(), opened.ino()) == (seen.dev(), seen.ino())
                && not_a_list(list, &opened, uid).is_none()
            {
                std::io::Read::read_to_end(&mut f, &mut b)?;
                Ok(Some(b))
            } else {
                Ok(None)
            }
        });
    let bytes = match read {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err(format!(
                "{shown} changed between its check and its read: nothing was restored; run `{RESTORE_COMMAND}` again"
            ));
        }
        Err(e) => {
            return Err(format!(
                "{shown} cannot be read ({e}): nothing was restored; run `{RESTORE_COMMAND}` again once it can be"
            ));
        }
    };
    let head = bytes.split(|&b| b == b'\n').next().unwrap_or_default();
    let number = head
        .strip_prefix(b"format ")
        .map(<[u8]>::trim_ascii)
        .filter(|n| !n.is_empty());
    let Some(n) = number else {
        return Err(format!(
            "{shown} does not begin with a format line (its first line is {:?}): a playpen before format {LIST_FORMAT} wrote it, or it is damaged; nothing was restored; {}",
            String::from_utf8_lossy(head),
            by_hand(
                list,
                "put the line `format 2` before its lines, or write it alone,"
            )
        ));
    };
    {
        if n.iter().all(u8::is_ascii_digit) {
            let read = std::str::from_utf8(n)
                .ok()
                .and_then(|t| t.parse::<u32>().ok());
            if read.is_none_or(|v| v > LIST_FORMAT) {
                return Err(format!(
                    "{shown} is of format {}, newer than this playpen reads ({LIST_FORMAT}): nothing was restored; run `{RESTORE_COMMAND}` with the playpen that ran the qualification",
                    String::from_utf8_lossy(n)
                ));
            }
        } else {
            return Err(format!(
                "{shown} has a format line this playpen does not read ({:?}): nothing was restored; run `{RESTORE_COMMAND}` with the playpen that ran the qualification",
                String::from_utf8_lossy(head)
            ));
        }
    }
    match String::from_utf8(bytes) {
        Ok(t) => Ok(t),
        Err(e) => {
            let u = e.utf8_error();
            if u.error_len().is_none() {
                Ok(String::from_utf8_lossy(&e.as_bytes()[..u.valid_up_to()]).into_owned())
            } else {
                Err(format!(
                    "{shown} is not text this playpen reads (byte {} of {} is not UTF-8): nothing was restored; {}",
                    u.valid_up_to(),
                    e.as_bytes().len(),
                    by_hand(list, "write the line `format 2` alone to it")
                ))
            }
        }
    }
}

/// How to go on when the list `list` cannot be acted on and no other
/// playpen would read it: check by hand what qualify may have left, then
/// `fix` the list, and restore again. An empty list removes nothing by
/// itself, and entries with the suite's names still keep the record.
fn by_hand(list: &Path, fix: &str) -> String {
    format!(
        "check by hand what it may have left (entries with the suite's names, a stand-in's paths at the service's, the configuration, the unit), then {fix} at {} and run `{RESTORE_COMMAND}` again",
        list.display()
    )
}

/// What keeps the record when the list `list` is not acted on, read with
/// the record there: [`list_text`]'s refusals, and a list that is not
/// there. [`begin`] makes and syncs the list before the record, and
/// [`end`] removes the record before the list, so a record with no list
/// has lost what qualify made: none of it is known, and nothing is done
/// (review cr-2094eo th-17snet). Once what it may have left is checked by
/// hand, the line `format 2` written alone at the list lets the restore
/// run.
fn list_refused(list: &Path) -> Option<String> {
    if let Err(e) = std::fs::symlink_metadata(list)
        && e.kind() == std::io::ErrorKind::NotFound
    {
        return Some(format!(
            "{} is not there, while {RECORD} is: what qualify made is not known, and nothing was restored; {}",
            list.display(),
            by_hand(list, "write the line `format 2` alone")
        ));
    }
    list_text(list).err()
}

/// The paths of the list `list`'s intents that no identity line of the
/// same path and no `resolved` line follow; [`list_text`]'s refusal, never
/// "none", when the list is not read (bn-2oz8, review invariant 1).
fn open_intents_in(list: &Path) -> Result<Vec<PathBuf>, String> {
    let text = list_text(list)?;
    let mut out: Vec<PathBuf> = Vec::new();
    for l in text.lines() {
        if let Some(p) = l.strip_prefix("intent ") {
            out.push(PathBuf::from(p));
        } else if let Some(p) = l.strip_prefix("resolved ") {
            out.retain(|q| q != Path::new(p));
        } else {
            let mut w = l.splitn(3, ' ');
            if let (Some(d), Some(i), Some(p)) = (w.next(), w.next(), w.next())
                && d.parse::<u64>().is_ok()
                && i.parse::<u64>().is_ok()
            {
                out.retain(|q| q != Path::new(p));
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The entries of the list `list` whose path still names the same file
/// (device and inode); [`list_text`]'s refusal when it is not read.
fn listed_in(list: &Path) -> Result<Vec<PathBuf>, String> {
    let text = list_text(list)?;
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
    Ok(out)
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

/// The unit as `systemctl show` read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRead {
    /// Its `ActiveState`, never empty.
    pub state: String,
    /// Its cgroup's directory; `None` when systemd says it has none.
    pub cgroup: Option<PathBuf>,
    /// Its `InactiveExitTimestampMonotonic`, which systemd sets when the
    /// unit leaves `inactive` or `failed` (a start it ran, even one whose
    /// `ExecStartPre` then fails); `None` when not given.
    pub inactive_exit: Option<u64>,
    /// Its `LoadState`, when given.
    pub load_state: Option<String>,
    /// Its `ConditionTimestampMonotonic` and `ConditionResult`: systemd
    /// sets them when it tests the unit's conditions for a start, also one
    /// it then skips for a failed condition (bn-2mtc).
    pub condition: (Option<u64>, Option<String>),
    /// Its `AssertTimestampMonotonic` and `AssertResult`, likewise for its
    /// assertions.
    pub assertion: (Option<u64>, Option<String>),
}

/// `systemctl show -p ActiveState -p ControlGroup`'s output read: only
/// when it exited 0 (`ok`) and gave a non-empty `ActiveState` and a
/// `ControlGroup` line, empty or a path. Anything else is not known
/// (review cr-1qsxld th-18h0z0: a failed read is never taken for a unit
/// with no cgroup).
fn parse_show(ok: bool, text: &str) -> Option<UnitRead> {
    if !ok {
        return None;
    }
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|v| v.trim().to_owned())
    };
    let state = field("ActiveState=").filter(|s| !s.is_empty())?;
    let cg = field("ControlGroup=")?;
    if !cg.is_empty() && !cg.starts_with('/') {
        return None;
    }
    Some(UnitRead {
        state,
        cgroup: (!cg.is_empty()).then(|| PathBuf::from(format!("/sys/fs/cgroup{cg}"))),
        inactive_exit: field("InactiveExitTimestampMonotonic=").and_then(|v| v.parse().ok()),
        load_state: field("LoadState=").filter(|v| !v.is_empty()),
        condition: (
            field("ConditionTimestampMonotonic=").and_then(|v| v.parse().ok()),
            field("ConditionResult=").filter(|v| !v.is_empty()),
        ),
        assertion: (
            field("AssertTimestampMonotonic=").and_then(|v| v.parse().ok()),
            field("AssertResult=").filter(|v| !v.is_empty()),
        ),
    })
}

/// The unit now, if `systemctl show` could say.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn unit_read() -> Option<UnitRead> {
    let out = Command::new(SYSTEMCTL)
        .args([
            "show",
            "-p",
            "ActiveState",
            "-p",
            "ControlGroup",
            "-p",
            "InactiveExitTimestampMonotonic",
            "-p",
            "LoadState",
            "-p",
            "ConditionTimestampMonotonic",
            "-p",
            "ConditionResult",
            "-p",
            "AssertTimestampMonotonic",
            "-p",
            "AssertResult",
            UNIT,
        ])
        .output()
        .ok()?;
    parse_show(out.status.success(), &String::from_utf8_lossy(&out.stdout))
}

/// The unit's `ActiveState` (empty when not known) and its cgroup's
/// directory, if it has one.
fn unit_now() -> (String, Option<PathBuf>) {
    unit_read().map_or_else(|| (String::new(), None), |u| (u.state, u.cgroup))
}

/// What is there now.
#[must_use]
pub fn found_now() -> Found {
    found_with(unit_read().as_ref())
}

/// What is there now, with the unit as read (`None`: not known).
fn found_with(unit: Option<&UnitRead>) -> Found {
    let config = std::fs::symlink_metadata(CONFIG)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|_| std::fs::read(CONFIG).ok());
    Found {
        unit: unit.map_or_else(String::new, |u| u.state.clone()),
        config,
        config_mode: mode_of(Path::new(CONFIG)),
        config_owner: std::fs::symlink_metadata(CONFIG)
            .ok()
            .map(|m| (m.uid(), m.gid())),
        dir_mode: mode_of(config_dir()),
        freeze: unit
            .and_then(|u| u.cgroup.as_ref())
            .and_then(|c| std::fs::read_to_string(c.join("cgroup.freeze")).ok())
            .map(|f| f.trim().to_owned()),
    }
}

/// The record, if there is one.
///
/// Only nothing at [`RECORD`] (by lstat) is no record, and only a regular
/// file of root's, opened without following a link, is one: anything else
/// there (a link, one that leads nowhere too, a directory, another's file)
/// is refused with a way out by hand, never taken for no record, which
/// let [`begin`] remove the list, or for the record it may lead to
/// (bn-3jo1, found by review cr-1sa7l7 th-o0krl8).
///
/// # Errors
/// When something is there that is not a record, or it cannot be read or
/// parsed (as a user other than root, it cannot be read).
pub fn pending() -> Result<Option<Record>, String> {
    pending_in(Path::new(DIR), 0, &mut || {})
}

/// [`pending`], in the state directory `dir` of `uid`'s, `between` run
/// after the record's lstat and before its open: the record opened must
/// be the file looked at, the same device and inode, as the list's reader
/// requires (independent review F6 of bn-3jo1).
fn pending_in(dir: &Path, uid: u32, between: &mut dyn FnMut()) -> Result<Option<Record>, String> {
    // Its directory first: through a link there, the record's own lstat
    // would follow it (review cr-1uyjza th-1xr845); and the same directory
    // before none is said (th-2x40lm).
    let Some(m) = record_entry_in(dir, uid, &mut || {})? else {
        return Ok(None);
    };
    if !m.is_file() || m.uid() != uid {
        return Err(not_a_record(&m));
    }
    between();
    let record = dir.join("pending.json");
    let shown = record.display();
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(&record)
        .map_err(|e| format!("{shown}: {e}"))?;
    let opened = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if !opened.is_file() || opened.uid() != uid {
        return Err(not_a_record(&opened));
    }
    if (opened.dev(), opened.ino()) != (m.dev(), m.ino()) {
        return Err(format!(
            "{shown} changed between its check and its read: nothing was changed; try again"
        ));
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut f, &mut bytes).map_err(|e| format!("{shown}: {e}"))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("{shown}: {e}"))
}

/// Why `m`, found at [`RECORD`], is not taken for a record, and the way
/// out by hand.
fn not_a_record(m: &std::fs::Metadata) -> String {
    let t = m.file_type();
    let what = if t.is_symlink() {
        match std::fs::read_link(RECORD) {
            Ok(to) if std::fs::metadata(RECORD).is_err() => {
                format!("a link to {}, which is not there", to.display())
            }
            Ok(to) => format!("a link to {}", to.display()),
            Err(e) => format!("a link that cannot be read ({e})"),
        }
    } else if t.is_dir() {
        "a directory".to_owned()
    } else if t.is_file() {
        format!("a file of UID {}", m.uid())
    } else {
        format!("of type {:o}", m.mode() & 0o170_000)
    };
    format!(
        "{RECORD} is there but is not a record qualify made (a regular file of root's): it is {what}. Nothing was changed, and qualify, its restore and observer install refuse while it is there. Check by hand what it is: if it is the record moved elsewhere, put it back at {RECORD} as root's regular file and run `{RESTORE_COMMAND}`; otherwise check by hand that the host is as before qualify ({UNIT} running and not frozen, {CONFIG} and its directory, entries with the suite's names; {CREATED} lists what qualify made), then remove it (rm removes a link itself, not what it leads to)"
    )
}

/// Why a command refuses while `record` is there.
#[must_use]
pub fn refusal(record: &Record) -> String {
    if let Some(why) = dir_not_ours_in(Path::new(DIR)) {
        return why;
    }
    match running() {
        Ok(true) => format!(
            "another observed-native qualification is running (process {}, which holds {LOCK} and owns {RECORD}): wait for it to end",
            record.pid
        ),
        Ok(false) => unfinished(record),
        Err(e) => e,
    }
}

/// Why a command that holds [`LOCK`] itself refuses while `record` is
/// there: its qualification did not finish.
fn unfinished(record: &Record) -> String {
    format!(
        "an observed-native qualification (process {}, started at {} s since the epoch) did not finish, and the host may still be as its suite changed it ({UNIT} stopped or frozen, {CONFIG} or its directory's mode changed); its record {RECORD} says what was found: run `{RESTORE_COMMAND}` as root first. It puts back what qualify changed and removes the record, also when {UNIT} then does not start (it says so and how to start it); what it cannot put back it names, to fix by hand before you run it again",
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
    let _ = std::fs::remove_file(LAST_START);
    let text = serde_json::to_vec(&record).map_err(|e| e.to_string())?;
    list_then_record(Path::new(CREATED), Path::new(DIR), &text, &mut || {})?;
    Ok((record, lock))
}

/// [`begin`]'s two steps, in this order: the list `list` made afresh with
/// its format line and synced, then (after `between`) the record `text`
/// in `dir`. A qualify killed between them leaves a list and no record,
/// which the next [`begin`] makes afresh; never a record with no list,
/// which [`list_refused`] refuses as lost (review cr-2094eo th-17snet;
/// bn-2oz8, review invariant 2, pinned by a test that stops at `between`).
fn list_then_record(
    list: &Path,
    dir: &Path,
    text: &[u8],
    between: &mut dyn FnMut(),
) -> Result<(), String> {
    let _ = std::fs::remove_file(list);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(list)
        .and_then(|mut f| {
            f.write_all(format!("format {LIST_FORMAT}\n").as_bytes())
                .and_then(|()| f.sync_all())
        })
        .map_err(|e| format!("cannot make {}: {e}", list.display()))?;
    between();
    create_record_in(dir, text)
}

/// [`end`]'s two steps, in this order: the record `record` removed, then
/// (after `between`) the list `list`, then `dir` synced. A qualify killed
/// between them leaves a list and no record, as [`list_then_record`]
/// does.
fn record_then_list(
    record: &Path,
    list: &Path,
    dir: &Path,
    between: &mut dyn FnMut(),
) -> std::io::Result<()> {
    std::fs::remove_file(record)?;
    between();
    match std::fs::remove_file(list) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::File::open(dir).and_then(|d| d.sync_all())
}

/// The state directory `dir`, made `uid`'s (this process's) with mode 0700
/// if it is not there; refused if it is there and is anything else. It is
/// never open to others: made with 0700, which a umask can only narrow,
/// and then given all of 0700 (review cr-22tihb th-1vvhrv: a umask of 0177
/// left one that every later command refused). That is by path: if another
/// command removed it and made its own between the two, that one gets the
/// mode it should have anyway, and only root can put anything else there.
/// Another command that looks between the two, under such a umask, refuses
/// and changes nothing. One that went meanwhile is no error: [`lock_after`]
/// looks again.
fn make_dir_in(dir: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => match std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("cannot chmod {}: {e}", dir.display()));
            }
            _ => {}
        },
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("cannot make {}: {e}", dir.display())),
    }
    // As the restore reads it: a link or file there named for what it is
    // (review cr-1uyjza th-1xr845).
    state_dir_in(dir, uid).map(|_| ())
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
    record_then_list(
        Path::new(RECORD),
        Path::new(CREATED),
        Path::new(DIR),
        &mut || {},
    )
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
///
/// # Errors
/// [`list_text`]'s refusal, when the list is not read.
pub fn leftovers(last: bool) -> Result<Vec<PathBuf>, String> {
    Ok(listed_in(Path::new(CREATED))?
        .into_iter()
        .filter(|p| last || p != Path::new(LAST_START))
        .collect())
}

/// Entries with the suite's names that this qualification did not list
/// and that were not there before it: never touched, only reported.
///
/// # Errors
/// [`list_text`]'s refusal, when the list is not read.
pub fn unknown(record: &Record) -> Result<Vec<PathBuf>, String> {
    let listed = listed_in(Path::new(CREATED))?;
    Ok(prefixed()
        .into_iter()
        .filter(|p| !listed.contains(p) && !record.preexisting.contains(p))
        .collect())
}

/// What differs from the record now, after a [`restore`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Left {
    /// What qualify or its suite changed or made and is not put back, one
    /// line each: the record is kept while any is.
    pub owned: Vec<String>,
    /// The unit was active and systemd says it is `inactive` or `failed`,
    /// once [`restore`] tried to start it: its state now. Said, but it does not keep the record (bn-3fmi):
    /// once all that qualify changed is put back, why the unit does not
    /// start is the operator's to fix, with `playpen observer install` or
    /// `uninstall`, which the record would refuse.
    pub unit_down: Option<String>,
}

impl Left {
    /// Whether nothing differs.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.owned.is_empty() && self.unit_down.is_none()
    }

    /// Every line.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.unit_down
            .iter()
            .map(|s| format!("{UNIT} was active, is {s}"))
            .chain(self.owned.iter().cloned())
            .collect()
    }
}

/// What differs from the record now. With `last`, [`LAST_START`] counts
/// too.
#[must_use]
pub fn differs(record: &Record, last: bool) -> Left {
    let unit = unit_read();
    split(
        &record.found,
        &found_with(unit.as_ref()),
        unit.as_ref(),
        leftover_lines(record, last, unit.as_ref()),
    )
}

/// [`differs`] from what was found, what is there now and the unit as
/// read (`None`: `systemctl show` could not say).
///
/// Only a unit that was active and that systemd says is settled down
/// (`inactive` or `failed`) is [`Left::unit_down`]; then a freeze that
/// cannot be read is not a difference of its own only when systemd also
/// says the unit has no cgroup. A state not read, one in transition, and
/// any other difference of the unit's keep the record (review cr-1qsxld
/// th-18h0z0).
fn split(was: &Found, now: &Found, unit: Option<&UnitRead>, leftovers: Vec<String>) -> Left {
    let mut out = Vec::new();
    let Some(read) = unit else {
        out.push(format!(
            "{UNIT}'s state could not be read (`systemctl show` failed or gave no ActiveState or ControlGroup): kept until it can"
        ));
        out.extend(leftovers);
        return Left {
            owned: out,
            unit_down: None,
        };
    };
    let unit_down = (was.unit == "active" && matches!(read.state.as_str(), "inactive" | "failed"))
        .then(|| read.state.clone());
    if now.unit != was.unit && unit_down.is_none() {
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
    if was.config_owner.is_some() && now.config_owner != was.config_owner {
        out.push(format!(
            "{CONFIG}'s owner and group were {:?}, are {:?}",
            was.config_owner, now.config_owner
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
    if was.freeze.is_some()
        && now.freeze != was.freeze
        && !(unit_down.is_some() && read.cgroup.is_none() && now.freeze.is_none())
    {
        out.push(format!(
            "{UNIT}'s cgroup.freeze was {:?}, is {:?}",
            was.freeze, now.freeze
        ));
    }
    out.extend(leftovers);
    Left {
        owned: out,
        unit_down,
    }
}

/// What qualify or its suite made that is left, the entries with the
/// suite's names it did not make, a removal of service paths that a start
/// may have overlapped and that the unit has not put behind it
/// ([`open_races_in`]), and, unless the unit is read active (the
/// service then holds what is at its paths), a stand-in's intent that
/// was not ended and whose path is there ([`remove_intended`]): one line
/// each.
fn leftover_lines(record: &Record, last: bool, unit: Option<&UnitRead>) -> Vec<String> {
    let created = Path::new(CREATED);
    if let Some(line) = list_refused(created) {
        return vec![line];
    }
    let read = (|| {
        Ok::<_, String>((
            leftovers(last)?,
            open_races_in(created, unit)?,
            open_intents_in(created)?,
            unknown(record)?,
        ))
    })();
    let (left, races, intents, unknown) = match read {
        Ok(r) => r,
        Err(e) => return vec![e],
    };
    let mut out = Vec::new();
    for p in left {
        out.push(format!("{} is left", p.display()));
    }
    for (p, how) in races {
        out.push(match how {
            Race::Raced => format!(
                "{UNIT} may have been started while a restore removed {}, and has not been restarted since: it may run without it; restart it (`systemctl restart {UNIT}`), then run `{RESTORE_COMMAND}` again",
                p.display()
            ),
            Race::Unresolved => format!(
                "a restore removed {} and ended, or could not note the outcome, before it could tell whether {UNIT} was started meanwhile: stop {UNIT} (`systemctl stop {UNIT}`), then run `{RESTORE_COMMAND}`, which starts it again",
                p.display()
            ),
        });
    }
    if unit.is_none_or(|u| u.state != "active") {
        for p in intents {
            if std::fs::symlink_metadata(&p).is_ok() {
                out.push(format!(
                    "{} may be a stand-in's, made before it was listed: left; with {UNIT} stopped, remove it by hand if it is",
                    p.display()
                ));
            }
        }
    }
    for p in unknown {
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
/// the configuration's bytes, mode and owner (never through a link), what
/// the suite and its stand-ins made removed ([`LAST_START`] too when
/// `last`; before the start, so the service starts with directories of its
/// own, bn-2mtc), and the unit started if it was active. What could not be
/// is said too.
#[must_use]
pub fn restore(record: &Record, last: bool) -> Vec<String> {
    restore_tried(record, last).said
}

/// What [`restore_tried`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Restored {
    /// What was done, one line each.
    pub said: Vec<String>,
    /// Whether systemd ran a start of the unit ([`start_if_down`]). Only
    /// then may [`settle`] leave a unit that is down to the operator
    /// (review cr-1qsxld th-3qctbt, th-13smje).
    pub start_ran: bool,
}

/// [`restore`], saying whether it tried to start the unit.
#[must_use]
pub fn restore_tried(record: &Record, last: bool) -> Restored {
    // A list this playpen does not act on (of a newer format, unreadable,
    // not text it reads; [`list_text`]): nothing is done, before any of its
    // entries is read or the host changed (no cgroup ended, nothing
    // removed, the configuration, the freeze and the unit left alone); the
    // record is kept ([`leftover_lines`]; review cr-2094eo th-xxwsn0,
    // th-15363o).
    if let Some(line) = list_refused(Path::new(CREATED)) {
        return Restored {
            said: vec![line],
            start_ran: false,
        };
    }
    let was = &record.found;
    let listed = match leftovers(last) {
        Ok(m) => m,
        Err(e) => {
            return Restored {
                said: vec![e],
                start_ran: false,
            };
        }
    };
    let mut done = Vec::new();
    for p in listed {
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
    // The unit's state not read (`systemctl show` failed): its freeze and
    // its start are left alone, and a socket at its path is not taken for
    // a stand-in's; the record is kept ([`split`]; review cr-1qsxld
    // th-18h0z0).
    let unit = unit_read();
    if unit.is_none() {
        done.push(format!(
            "could not read {UNIT}'s state: left its freeze and its start alone"
        ));
    }
    if let (
        Some(want),
        Some(UnitRead {
            cgroup: Some(cg), ..
        }),
    ) = (&was.freeze, &unit)
    {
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
        // A record made before owners were recorded has none: then the
        // owner is neither compared nor changed, as before (review cr-2094eo
        // th-2n1fcd).
        let owner = was.config_owner;
        let same = std::fs::symlink_metadata(CONFIG).is_ok_and(|m| {
            m.is_file()
                && m.uid() == 0
                && m.mode() & 0o7777 == mode
                && owner.is_none_or(|o| (m.uid(), m.gid()) == o)
        }) && std::fs::read(CONFIG).ok().as_ref() == Some(bytes);
        if !same {
            done.push(match put_back_config(bytes, mode, owner) {
                Ok(()) => format!("put back {CONFIG}"),
                Err(e) => e,
            });
        }
    }
    // Before the start (bn-2mtc): a stand-in's directories at the
    // service's paths (its pin directory among them, which the service
    // will not start over) are gone when it starts.
    remove_made(last, unit.as_ref(), &mut done);
    let start_ran = start_if_down(was, &mut done);
    Restored {
        said: done,
        start_ran,
    }
}

/// Whether `p` is at one of the service's paths, which the running service
/// may hold: neither of the suite's names ([`suite_named`]) nor in
/// qualify's own [`DIR`] ([`LAST_START`]).
fn at_a_service_path(p: &Path) -> bool {
    !suite_named(p) && !p.starts_with(DIR)
}

/// Whether `p` has one of the suite's names ([`LEFTOVERS`]).
fn suite_named(p: &Path) -> bool {
    LEFTOVERS.iter().any(|(dir, prefix)| {
        p.parent() == Some(Path::new(dir))
            && p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(prefix))
    })
}

/// Removes what this qualification listed as made ([`leftovers`]), but
/// its cgroups (ended first, in [`restore_tried`]); said in `done`.
///
/// An entry not of root's is removed only when its directory is root's and
/// writable by no one else, so that no other user can have put it at the
/// listed path (a stand-in's directory given to the service's UID,
/// bn-2mtc). An entry at one of the service's paths ([`at_a_service_path`])
/// is left while the unit is active or its state is not known
/// (`unit`): the running service may hold it; stopped, the next restore
/// removes it.
fn remove_made(last: bool, unit: Option<&UnitRead>, done: &mut Vec<String>) {
    let service_may_hold = unit.is_none_or(|u| u.state != "inactive" && u.state != "failed");
    if !service_may_hold {
        close_removals(Path::new(CREATED), done);
    }
    let made = match leftovers(last) {
        Ok(m) => m,
        Err(e) => {
            done.push(e);
            return;
        }
    };
    let mut touched: Vec<PathBuf> = Vec::new();
    for p in made {
        if p.starts_with("/sys/fs/cgroup") {
            continue;
        }
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if service_may_hold && at_a_service_path(&p) {
            done.push(format!(
                "left {}: {UNIT} is not stopped and may hold it; stop {UNIT} and run `{RESTORE_COMMAND}` again",
                p.display()
            ));
            continue;
        }
        let parent_root_only = p
            .parent()
            .and_then(|d| std::fs::symlink_metadata(d).ok())
            .is_some_and(|d| d.is_dir() && d.uid() == 0 && d.mode() & 0o022 == 0);
        if m.uid() != 0 && !parent_root_only {
            done.push(format!(
                "left {}: not root's, in a directory another than root may write",
                p.display()
            ));
            continue;
        }
        if at_a_service_path(&p) {
            if !begin_removal(Path::new(CREATED), &p, unit, done) {
                continue;
            }
            touched.push(p.clone());
        }
        // A stand-in's directory at a service path is empty: one that is
        // not holds what another made there, the service started by hand
        // after a killed qualify among them, and is left, which keeps the
        // record while it is there ([`leftover_lines`]; bn-2mtc independent
        // review V2).
        let removed = if m.is_dir() && at_a_service_path(&p) {
            std::fs::remove_dir(&p)
        } else if m.is_dir() {
            std::fs::remove_dir_all(&p)
        } else {
            std::fs::remove_file(&p)
        };
        done.push(match removed {
            Ok(()) => format!("removed {}", p.display()),
            Err(e) if e.raw_os_error() == Some(libc::ENOTEMPTY) => format!(
                "left {}: a stand-in made it, and it is not empty, so another (the service, started by hand, among them) made something in it; with {UNIT} stopped, look at it and remove it by hand, then run `{RESTORE_COMMAND}` again",
                p.display()
            ),
            Err(e) => format!("could not remove {}: {e}", p.display()),
        });
    }
    if !service_may_hold {
        touched.extend(remove_intended(Path::new(CREATED), unit, done));
    }
    if !touched.is_empty() {
        check_no_start_between(
            Path::new(CREATED),
            unit,
            unit_read().as_ref(),
            &touched,
            done,
        );
    }
}

/// With the unit read `inactive` or `failed` (before this restore removes
/// or starts anything): closes every removal of a service path the list
/// `list` holds open ([`open_races_in`]) with a `settled` line. Such a
/// line is a `removing` one that no read after closed (a restore killed
/// between its removal and that read, its note of the outcome failed, or
/// the line torn), or a `raced` one. The service is not running, so it
/// runs without none of those paths, and the start that follows makes its
/// own. Left open, a `removing` line kept the record for good: every
/// restore ends with its own start, and then reads the unit active (bn-2mtc
/// independent review V1). Said; when the line cannot be written, said too,
/// and the record stays.
fn close_removals(list: &Path, done: &mut Vec<String>) {
    let open = match open_races_in(list, None) {
        Ok(o) => o,
        Err(e) => {
            done.push(e);
            return;
        }
    };
    if open.is_empty() {
        return;
    }
    let paths = open
        .iter()
        .map(|(p, _)| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    done.push(match append_strict(list, "settled\n") {
        Ok(()) => format!("{UNIT} is stopped: closed the open removals of {paths}"),
        Err(e) => format!("could not close the open removals of {paths} ({e})"),
    });
}

/// Whether no start of the unit began between the reads `before` and
/// `after`: both read, the unit `inactive` or `failed` in `after`, and its
/// `InactiveExitTimestampMonotonic` given by `before` and the same in
/// `after`. systemd sets that timestamp when the unit leaves `inactive` or
/// `failed`, before the service runs, a start that then fails included; so
/// with it unchanged the service touched none of its paths in between
/// (review cr-2094eo th-2dk9l7).
fn no_start_between(before: Option<&UnitRead>, after: Option<&UnitRead>) -> bool {
    matches!((before, after), (Some(b), Some(a))
        if matches!(a.state.as_str(), "inactive" | "failed")
            && b.inactive_exit.is_some()
            && a.inactive_exit == b.inactive_exit)
}

/// After the restore removed `touched` at the service's paths, on the
/// read `before` that the unit was stopped: unless [`no_start_between`]
/// that read and `after` (read once they are removed), a start may have
/// begun while they were, and the service may run without them. Each is
/// then noted in the list `list` as `raced TS PATH` (TS: `after`'s
/// `InactiveExitTimestampMonotonic`, `-` when not known), which keeps the
/// record until the unit is restarted after it or is down
/// ([`open_races_in`]), and said.
fn check_no_start_between(
    list: &Path,
    before: Option<&UnitRead>,
    after: Option<&UnitRead>,
    touched: &[PathBuf],
    done: &mut Vec<String>,
) {
    if no_start_between(before, after) {
        for p in touched {
            if let Err(e) = append_strict(list, &format!("removed {}\n", p.display())) {
                done.push(format!(
                    "could not note that {} was removed with no start of {UNIT} between ({e}): the record waits for {UNIT} to be read down",
                    p.display()
                ));
            }
        }
        return;
    }
    let ts = after
        .and_then(|a| a.inactive_exit)
        .map_or_else(|| "-".to_owned(), |t| t.to_string());
    for p in touched {
        done.push(format!(
            "{UNIT} may have been started while this restore removed {}: it may run without it; restart it (`systemctl restart {UNIT}`), then run `{RESTORE_COMMAND}` again",
            p.display()
        ));
        if let Err(e) = append_strict(list, &format!("raced {ts} {}\n", p.display())) {
            done.push(format!(
                "could not note it ({e}): its removal stays unresolved, which keeps the record until {UNIT} is read down"
            ));
        }
    }
}

/// What of the list `list`'s removals of service paths the unit as read
/// (`unit`) has not put behind it, each with how: a `raced TS PATH`
/// ([`check_no_start_between`]) open while the unit is not read, or is
/// neither `inactive` nor `failed` and has not left `inactive` since TS
/// (its `InactiveExitTimestampMonotonic` not greater, or either not known);
/// a `removing TS PATH` ([`begin_removal`]) that no `removed PATH` or
/// `raced … PATH` followed (the restore killed, or its note failing, before
/// it read the unit again) open until the unit is read `inactive` or
/// `failed`, since a start after it cannot be told from one that overlapped
/// it (review cr-2094eo th-v6tij4). A `settled` line ([`close_removals`])
/// closes every one before it. [`list_text`]'s refusal when the list is
/// not read.
fn open_races_in(list: &Path, unit: Option<&UnitRead>) -> Result<Vec<(PathBuf, Race)>, String> {
    let text = list_text(list)?;
    let down = unit.is_some_and(|u| matches!(u.state.as_str(), "inactive" | "failed"));
    let mut pending: Vec<PathBuf> = Vec::new();
    let mut raced: Vec<(PathBuf, Option<u64>)> = Vec::new();
    for l in text.lines() {
        let (kind, rest) = l.split_once(' ').unwrap_or((l, ""));
        match kind {
            "removing" | "raced" => {
                let Some((ts, path)) = rest.split_once(' ') else {
                    continue;
                };
                let path = PathBuf::from(path);
                pending.retain(|q| q != &path);
                if kind == "removing" {
                    pending.push(path);
                } else {
                    raced.push((path, ts.parse().ok()));
                }
            }
            "removed" => pending.retain(|q| q != Path::new(rest)),
            "settled" => {
                pending.clear();
                raced.clear();
            }
            _ => {}
        }
    }
    let mut out: Vec<(PathBuf, Race)> = Vec::new();
    if !down {
        out.extend(pending.into_iter().map(|p| (p, Race::Unresolved)));
        out.extend(raced.into_iter().filter_map(|(p, ts)| {
            let restarted = unit
                .is_some_and(|u| matches!((ts, u.inactive_exit), (Some(t), Some(now)) if now > t));
            (!restarted).then_some((p, Race::Raced))
        }));
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// How a removal of a service path is open ([`open_races_in`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Race {
    /// A read after it found that a start may have overlapped it.
    Raced,
    /// No read after it said either way.
    Unresolved,
}

/// With the unit stopped, ends each open intent of the list `list`
/// ([`note_intent`]): its path gone, or an empty directory there (which
/// the stand-in made and qualify was killed before it was listed; the
/// service, stopped, holds nothing in it) removed, and the intent then
/// marked resolved, so that what the service makes there once started is
/// not taken for the stand-in's. Anything else there is left and said,
/// and keeps the record while the unit is down ([`leftover_lines`]).
fn remove_intended(list: &Path, before: Option<&UnitRead>, done: &mut Vec<String>) -> Vec<PathBuf> {
    let mut removed = Vec::new();
    let intents = match open_intents_in(list) {
        Ok(i) => i,
        Err(e) => {
            done.push(e);
            return removed;
        }
    };
    for p in intents {
        let gone = match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(e) => {
                done.push(format!("could not read {}: {e}", p.display()));
                false
            }
            Ok(m) if m.is_dir() && !begin_removal(list, &p, before, done) => false,
            Ok(m) if m.is_dir() => match std::fs::remove_dir(&p) {
                Ok(()) => {
                    removed.push(p.clone());
                    done.push(format!(
                        "removed {} (a stand-in made it, and qualify was killed before it was listed)",
                        p.display()
                    ));
                    true
                }
                Err(e) => {
                    done.push(format!(
                        "left {}: a stand-in may have made it before it was listed, and it cannot be removed as an empty directory ({e})",
                        p.display()
                    ));
                    false
                }
            },
            Ok(_) => {
                done.push(format!(
                    "left {}: a stand-in was about to make a directory there, and it is not one",
                    p.display()
                ));
                false
            }
        };
        if gone && let Err(e) = append_in(list, &format!("resolved {}\n", p.display())) {
            done.push(e);
        }
    }
    removed
}

/// Starts the unit if it was active and systemd says it is stopped
/// (`inactive` or `failed`; a socket at the service's path, then a
/// stand-in's, removed first); in any other state not active, neither is
/// done (review cr-2094eo th-1xtwsh); said in
/// `done`. Whether systemd ran or answered a start of it ([`systemd_answered`]): a
/// `systemctl start` that failed to run or to reach systemd is not one
/// (review cr-1qsxld th-13smje).
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn start_if_down(was: &Found, done: &mut Vec<String>) -> bool {
    if was.unit != "active" {
        return false;
    }
    let Some(before) = unit_read().filter(|u| u.state != "active") else {
        return false;
    };
    // Only a unit systemd says is stopped (`inactive` or `failed`) runs no
    // service. One `activating` (a `Type=notify` unit is, until its
    // READY=1, after the service has bound its socket), `deactivating`
    // (its `ExecStop` runs, the service still serving) or in any other
    // state may: its socket and its start are left alone. The record is
    // kept, since the unit is not as found ([`split`]), and the next restore
    // decides once it has settled (review cr-2094eo th-1xtwsh).
    if !matches!(before.state.as_str(), "inactive" | "failed") {
        done.push(format!(
            "{UNIT} is {}: did not remove a socket at the service's admission path or start {UNIT}, since the service may hold it; run `{RESTORE_COMMAND}` again once {UNIT} is active or stopped",
            before.state
        ));
        return false;
    }
    // Not running, so a socket at its path is a stand-in's. Its removal is
    // noted first and checked by a read after it, as every removal at the
    // service's paths is: a start of another's between the read above and
    // the unlink may have bound the service's own (review cr-2094eo
    // th-ndpgg4).
    if let Some(socket) = was
        .config
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|t| Config::parse(t).ok())
        .map(|c| c.shared_dir().join(crate::observer::admission::SOCKET))
        && std::fs::symlink_metadata(&socket).is_ok()
        && begin_removal(Path::new(CREATED), &socket, Some(&before), done)
    {
        if let Err(e) = std::fs::remove_file(&socket) {
            done.push(format!("could not remove {}: {e}", socket.display()));
        }
        check_no_start_between(
            Path::new(CREATED),
            Some(&before),
            unit_read().as_ref(),
            std::slice::from_ref(&socket),
            done,
        );
    }
    let _ = Command::new(SYSTEMCTL)
        .args(["reset-failed", UNIT])
        .status();
    // Its reply read in the C locale: what systemd said decides whether a
    // start it did not run was answered (review cr-2094eo th-1p5b7x).
    let started = Command::new(SYSTEMCTL)
        .args(["start", UNIT])
        .env("LC_ALL", "C")
        .stdin(std::process::Stdio::null())
        .output();
    let reply = Reply {
        code: started.as_ref().ok().and_then(|o| o.status.code()),
        stderr: started
            .as_ref()
            .map_or_default(|o| String::from_utf8_lossy(&o.stderr).trim().to_owned()),
    };
    let end = Instant::now() + Duration::from_secs(60);
    while unit_now().0 != "active" && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
    }
    done.push(match &started {
        Ok(o) if o.status.success() && unit_now().0 == "active" => format!("started {UNIT}"),
        Ok(o) => format!(
            "could not start {UNIT}: `systemctl start` exited {:?}{}, {}",
            o.status.code(),
            if reply.stderr.is_empty() {
                String::new()
            } else {
                format!(" ({})", reply.stderr)
            },
            unit_now().0
        ),
        Err(e) => format!(
            "could not start {UNIT}: `systemctl start` did not run: {e}, {}",
            unit_now().0
        ),
    });
    match systemd_answered(&before, unit_read().as_ref(), &reply) {
        Some(Answer::Ran) => true,
        Some(Answer::Without(how)) => {
            done.push(format!(
                "systemd answered the start of {UNIT} without running it: {how}"
            ));
            true
        }
        None => {
            done.push(format!(
                "no sign that systemd ran or answered a start of {UNIT} (it is not active, its InactiveExitTimestampMonotonic did not change, and neither a grown Condition or Assert timestamp nor a masked or missing unit came with systemd's own reply to this start)"
            ));
            false
        }
    }
}

/// What `systemctl start` returned: its exit code (`None` when it did not
/// run or was killed) and its standard error, trimmed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Reply {
    code: Option<i32>,
    stderr: String,
}

/// How systemd answered a start of the unit.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answer {
    /// It ran it.
    Ran,
    /// It answered without running it, and how.
    Without(String),
}

/// Whether systemd ran or answered this restore's start of the unit, from
/// the reads `before` and `after` it and its `reply`. Ran: it is active, or
/// it left `inactive` or `failed` again since (its
/// `InactiveExitTimestampMonotonic`, given by both reads, grew). Answered
/// without running (bn-2mtc), each only with both the read after and this
/// start's own reply saying so, since a state the unit was already in says
/// nothing of whether this start reached systemd (review cr-2094eo
/// th-1p5b7x): masked or with no unit file (`LoadState`, and systemd's
/// "Unit … is masked." or "Unit … not found." in the reply, with a failing
/// exit); an assertion failed (its timestamp grew, and the reply says
/// "Assertion failed on job for …"); a condition failed and the start was
/// skipped (its timestamp grew, and the start exited 0, which a start that
/// did not reach systemd never does). An unread `after`, or a timestamp
/// either read did not give, is no sign (review cr-1qsxld th-2rjclv).
fn systemd_answered(before: &UnitRead, after: Option<&UnitRead>, reply: &Reply) -> Option<Answer> {
    let a = after?;
    let grew = |b: Option<u64>, t: Option<u64>| matches!((b, t), (Some(b), Some(t)) if t > b);
    if a.state == "active" || grew(before.inactive_exit, a.inactive_exit) {
        return Some(Answer::Ran);
    }
    let failed = reply.code.is_some_and(|c| c != 0);
    let said = |what: &str| failed && reply.stderr.contains(what);
    if let Some(load @ ("masked" | "not-found")) = a.load_state.as_deref()
        && said(&if load == "masked" {
            format!("Unit {UNIT} is masked.")
        } else {
            format!("Unit {UNIT} not found.")
        })
    {
        return Some(Answer::Without(format!(
            "it cannot be started (LoadState={load}); unmask it or install it again"
        )));
    }
    if grew(before.assertion.0, a.assertion.0)
        && said(&format!("Assertion failed on job for {UNIT}."))
    {
        let result = a.assertion.1.as_deref().unwrap_or("not given");
        return Some(Answer::Without(format!(
            "it tested the unit's assertions (AssertResult={result}); `systemctl status {UNIT}` names the one that failed"
        )));
    }
    if grew(before.condition.0, a.condition.0) && reply.code == Some(0) {
        let result = a.condition.1.as_deref().unwrap_or("not given");
        return Some(Answer::Without(format!(
            "it tested the unit's conditions (ConditionResult={result}) and did not start it; `systemctl status {UNIT}` names the one that failed"
        )));
    }
    None
}

/// Whether the cgroup `dir` or one below it holds a process.
#[must_use]
pub fn populated(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("cgroup.events"))
        .is_ok_and(|ev| ev.lines().any(|l| l == "populated 1"))
}

/// How far [`tasks_in`] looks before it stops short: it runs before the
/// cgroup is ended, so it must not hold that up (review cr-1qa4hk
/// th-28z8hd).
#[derive(Clone, Copy)]
struct TaskBound {
    /// Processes named at most.
    named: usize,
    /// Cgroups below the top looked into at most, and how deep.
    cgroups: usize,
    depth: usize,
    /// Bytes of one `cgroup.procs` read at most.
    procs_bytes: u64,
    /// Time spent at most.
    time: Duration,
}

const TASK_BOUND: TaskBound = TaskBound {
    named: 32,
    cgroups: 64,
    depth: 8,
    procs_bytes: 64 * 1024,
    time: Duration::from_millis(500),
};

/// Every process in the cgroup `dir` and below, each named (bn-2plb).
///
/// Its PID, its `comm`, its state and where it waits (`/proc/PID/stat`'s
/// state and `/proc/PID/wchan`), and the cgroup below `dir` it is in, if
/// any; so that what the suite's process left running can be told apart.
/// A process gone between the list and its read is said to be gone; a
/// cgroup that holds a task but lists no process (one exiting) is said.
/// Bounded ([`TASK_BOUND`]): past a limit it stops and says so, and what
/// it could not read is said, never left out unsaid.
#[must_use]
pub fn tasks_in(dir: &Path) -> Vec<String> {
    tasks_in_bounded(dir, TASK_BOUND)
}

fn tasks_in_bounded(dir: &Path, bound: TaskBound) -> Vec<String> {
    let mut walk = TaskWalk {
        top: dir,
        bound,
        end: Instant::now() + bound.time,
        named: 0,
        cgroups: 0,
        short: None,
        out: Vec::new(),
    };
    walk.below(dir, 0);
    let mut out = walk.out;
    if let Some(why) = walk.short {
        out.push(format!("and maybe more: the listing stopped short ({why})"));
    } else if out.is_empty() && populated(dir) {
        out.push("no process listed, while it reads populated (a task exiting?)".to_owned());
    }
    out
}

struct TaskWalk<'a> {
    top: &'a Path,
    bound: TaskBound,
    end: Instant,
    named: usize,
    cgroups: usize,
    short: Option<String>,
    out: Vec<String>,
}

impl TaskWalk<'_> {
    /// Whether to go on; when not, why is kept (the first reason only).
    fn go_on(&mut self) -> bool {
        if self.short.is_none() && Instant::now() >= self.end {
            self.short = Some(format!("after {} ms", self.bound.time.as_millis()));
        }
        self.short.is_none()
    }

    fn stop(&mut self, why: String) {
        if self.short.is_none() {
            self.short = Some(why);
        }
    }

    fn below(&mut self, dir: &Path, depth: usize) {
        use std::io::Read as _;
        if !self.go_on() {
            return;
        }
        let at = dir
            .strip_prefix(self.top)
            .ok()
            .filter(|r| !r.as_os_str().is_empty())
            .map_or_else(String::new, |r| {
                format!(" in {}", shown(r.as_os_str().as_encoded_bytes()))
            });
        let mut procs = Vec::new();
        let read = std::fs::File::open(dir.join("cgroup.procs"))
            .and_then(|f| f.take(self.bound.procs_bytes + 1).read_to_end(&mut procs));
        if let Err(e) = read {
            self.out
                .push(format!("cgroup{at}: its processes cannot be read ({e})"));
        }
        // Past its bound, the whole lines read are named, then it stops.
        let cut = if procs.len() as u64 > self.bound.procs_bytes {
            procs.truncate(usize::try_from(self.bound.procs_bytes).unwrap_or(usize::MAX));
            // The last line may be cut: only whole lines are read.
            let whole = procs.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
            procs.truncate(whole);
            Some(format!(
                "cgroup{at} lists more than {} bytes of processes",
                self.bound.procs_bytes
            ))
        } else {
            None
        };
        let pids = procs
            .split(|&b| b == b'\n')
            .filter_map(|l| std::str::from_utf8(l).ok()?.trim().parse::<u32>().ok());
        for pid in pids {
            if self.named >= self.bound.named {
                self.stop(format!("{} processes named", self.bound.named));
                return;
            }
            if !self.go_on() {
                return;
            }
            self.named += 1;
            self.out.push(format!("pid {pid} {}{at}", task_said(pid)));
        }
        if let Some(why) = cut {
            self.stop(why);
            return;
        }
        // What cannot be read below is said, not taken for nothing there
        // (review cr-1qa4hk th-3nr343).
        let mut subs: Vec<PathBuf> = Vec::new();
        match std::fs::read_dir(dir) {
            Err(e) => self.out.push(format!(
                "cgroup{at}: the cgroups below it cannot be read ({e})"
            )),
            Ok(entries) => {
                for e in entries {
                    if subs.len() > self.bound.cgroups {
                        break;
                    }
                    match e.and_then(|e| e.file_type().map(|t| (e, t))) {
                        Ok((e, t)) if t.is_dir() => subs.push(e.path()),
                        Ok(_) => {}
                        Err(e) => self.out.push(format!(
                            "cgroup{at}: a cgroup below it cannot be read ({e})"
                        )),
                    }
                }
            }
        }
        subs.sort();
        if !subs.is_empty() && depth >= self.bound.depth {
            self.stop(format!("cgroups more than {} deep", self.bound.depth));
            return;
        }
        for d in subs {
            if self.cgroups >= self.bound.cgroups {
                self.stop(format!("{} cgroups looked into", self.bound.cgroups));
                return;
            }
            self.cgroups += 1;
            self.below(&d, depth + 1);
            if self.short.is_some() {
                return;
            }
        }
    }
}

/// `b`, a name a process or cgroup chose, shown on one line and
/// unambiguously among the delimiters of the listing and of the message it
/// is put in: decoded lossily, and kept plain only when printable ASCII or
/// a space and none of `\\`, `,`, `;`, `[` and `]`; any other character
/// (a control one, a delimiter, any not ASCII) written as `\\u{..}`; so
/// that no name can cut the listing short or pass for another entry or
/// another message (review cr-1qa4hk th-hiuk6g, th-ryv087).
fn shown(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .chars()
        .flat_map(|c| {
            let escaped =
                !(c.is_ascii_graphic() || c == ' ') || matches!(c, '\\' | ',' | ';' | '[' | ']');
            let mut e = c.escape_unicode();
            let mut plain = Some(c);
            std::iter::from_fn(move || if escaped { e.next() } else { plain.take() })
        })
        .collect()
}

/// `[comm] state S wchan W` of the process `pid`, or that it is gone, or
/// why it cannot be read. `stat` is read as bytes: a `comm` may hold any
/// byte but NUL, shown lossily (review cr-1qa4hk th-14dw4s).
fn task_said(pid: u32) -> String {
    let stat = match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(b) => b,
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            return "(gone)".to_owned();
        }
        Err(e) => return format!("(its stat cannot be read: {e})"),
    };
    // comm is between the first '(' and the last ')'; the state follows.
    let open = stat.iter().position(|&b| b == b'(');
    let close = stat.iter().rposition(|&b| b == b')');
    let comm = match (open, close) {
        (Some(a), Some(b)) if a < b => shown(&stat[a + 1..b]),
        _ => "?".to_owned(),
    };
    let state = close
        .and_then(|b| {
            stat[b + 1..]
                .split(u8::is_ascii_whitespace)
                .find(|w| !w.is_empty())
        })
        .map_or_else(
            || "?".to_owned(),
            |w| String::from_utf8_lossy(w).into_owned(),
        );
    let wchan = std::fs::read(format!("/proc/{pid}/wchan"))
        .map(|w| shown(w.trim_ascii()))
        .ok()
        .filter(|w| !w.is_empty())
        .unwrap_or_else(|| "?".to_owned());
    format!("[{comm}] state {state} wchan {wchan}")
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

/// Writes `bytes` to the configuration, with `mode` and `owner` (its UID
/// and GID as recorded; with none, the regular file's kept, or root's for a
/// file made anew), never through a link: into the regular file of
/// root's at its name, or else (a link, another type or owner) that entry
/// removed and the file made anew; only when its directory and those
/// above it are root's and writable by no one else.
fn put_back_config(bytes: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<(), String> {
    let chown = |f: &std::fs::File| match owner {
        Some((uid, gid)) => std::os::unix::fs::fchown(f, Some(uid), Some(gid)),
        None => Ok(()),
    };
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
            .and_then(|()| chown(f))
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
        .and_then(|mut f| {
            f.write_all(bytes)
                .and_then(|()| chown(&f))
                .and_then(|()| f.set_permissions(std::fs::Permissions::from_mode(mode)))
                .and_then(|()| f.sync_all())
        })
        .map_err(|e| format!("could not make {CONFIG} anew: {e}"))
}

/// What became of the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// There was none.
    None,
    /// Removed: the host is as found.
    AsFound,
    /// Removed: all that qualify changed is put back, but the unit, which
    /// was active, did not start again.
    UnitDown,
    /// Kept: something of qualify's still differs, or the record could not
    /// be removed.
    Kept,
}

impl Outcome {
    /// The record's word in `--restore`'s JSON.
    #[must_use]
    pub const fn record(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AsFound | Self::UnitDown => "removed",
            Self::Kept => "kept",
        }
    }
}

/// `left`, with a unit down made one of qualify's own differences when
/// the restore did not try to start it.
fn held_unless_tried(mut left: Left, start_ran: bool) -> Left {
    if !start_ran && let Some(state) = left.unit_down.take() {
        left.owned.push(format!(
            "{UNIT} was active and is {state}, and this restore has no sign that systemd ran or answered a start of it (the start or a read of the unit failed): kept until a restore's start reaches systemd"
        ));
    }
    left
}

/// What to tell the operator when the record is removed with the unit not
/// started again (its state `now`).
fn unit_down_said(now: &str) -> String {
    format!(
        "{UNIT} was active and did not start again (it is {now}); all that qualify changed is put back, so the record no longer waits for it: removed {RECORD}. Find why with `systemctl status {UNIT}` and `journalctl -u {UNIT}`, fix it (`playpen observer install` and `uninstall` no longer refuse), then start it with `systemctl start {UNIT}`"
    )
}

/// After [`restore`]: removes the record or keeps it.
///
/// Removed, under `lock`, when nothing of qualify's differs any more
/// ([`Left::owned`]), even if the unit did not start again (bn-3fmi),
/// but only when systemd ran a start of it in the [`restore_tried`]
/// before (`start_ran`): a unit down with no such start (a read of it or
/// the start itself failed) keeps the record (review cr-1qsxld th-3qctbt,
/// th-13smje). Otherwise kept. What happened, and what to say.
#[must_use]
pub fn settle(record: &Record, lock: Lock, last: bool, start_ran: bool) -> (Outcome, String) {
    let left = held_unless_tried(differs(record, last), start_ran);
    if !left.owned.is_empty() {
        return (
            Outcome::Kept,
            format!(
                "still not as found, {RECORD} kept: {}; fix what this says qualify could not put back and run `{RESTORE_COMMAND}` again",
                left.lines().join("; ")
            ),
        );
    }
    match end(record, lock) {
        Err(e) => (Outcome::Kept, e),
        Ok(()) => left.unit_down.map_or_else(
            || {
                (
                    Outcome::AsFound,
                    format!("the host is as found; removed {RECORD}"),
                )
            },
            |now| (Outcome::UnitDown, unit_down_said(&now)),
        ),
    }
}

/// `qualify --profile observed-native --restore`.
///
/// Puts the host back from the record and removes it once nothing that
/// qualify changed differs ([`settle`]). Exit 0 when there was nothing to
/// do or all is put back, 1 when something of qualify's still differs (the
/// record kept) or when the unit did not start again (the record removed),
/// 2 when the record cannot be read.
#[must_use]
pub fn restore_command() -> (i32, String, Outcome) {
    restore_command_in(Path::new(DIR), 0, &mut || {})
}

/// [`restore_command`] in the state directory `dir` (of `uid`'s), with
/// `between` run after the lock is taken and before the record is read.
/// A record there before the lock and gone once it is held is a change
/// made meanwhile, refused (exit 2), never taken for no record: this
/// restore holds the lock, so its own lock would read as another
/// qualification running (review cr-34h28v th-3gadea).
fn restore_command_in(dir: &Path, uid: u32, between: &mut dyn FnMut()) -> (i32, String, Outcome) {
    let none = || {
        let traces = traces_now();
        let unseen = traces
            .is_err()
            .then(|| qualify_unseen_in(Path::new(CGROUP_ROOT), Path::new(SYSTEMCTL)))
            .flatten();
        no_record(traces, running_in(dir, uid), unseen)
    };
    let shown = dir.display();
    // The state directory by lstat before the record in it, and the same
    // directory once the lock is taken (review cr-1uyjza th-1xr845).
    let id = match state_dir_in(dir, uid) {
        Ok(None) => return none(),
        Ok(Some(id)) => id,
        Err(e) => return (2, e, Outcome::Kept),
    };
    // By lstat (a link that leads nowhere is not no record; bn-3jo1), in
    // the directory checked, the same one before none is said
    // (th-2x40lm).
    match record_entry_in(dir, uid, &mut || {}) {
        Ok(None) => return none(),
        Ok(Some(_)) => {}
        Err(e) => return (2, e, Outcome::Kept),
    }
    // Never while the qualification that owns the record still runs.
    let lock = match lock_in(dir, uid) {
        Ok(l) => l,
        Err(e) => return (1, e, Outcome::Kept),
    };
    if state_dir_in(dir, uid) != Ok(Some(id)) {
        return (
            2,
            format!(
                "{shown} changed while the restore took its lock: nothing was changed; run `{RESTORE_COMMAND}` again"
            ),
            Outcome::Kept,
        );
    }
    between();
    match pending_in(dir, uid, &mut || {}) {
        Err(e) => (
            2,
            format!("cannot read the pending-restore record: {e}"),
            Outcome::Kept,
        ),
        Ok(None) => (
            2,
            format!(
                "{} went while the restore took its lock: nothing was changed; check by hand who removed it, then run `{RESTORE_COMMAND}` again",
                dir.join("pending.json").display()
            ),
            Outcome::None,
        ),
        Ok(Some(r)) => {
            let restored = restore_tried(&r, true);
            let mut said = restored.said;
            let (outcome, last) = settle(&r, lock, true, restored.start_ran);
            said.push(last);
            let code = i32::from(outcome != Outcome::AsFound);
            (code, said.join("\n"), outcome)
        }
    }
}

/// What of qualify's own is on the host now, whoever left it: entries
/// with the suite's names ([`leftover_traces_in`]), and the unit installed
/// but not active, or its cgroup frozen ([`unit_trace`]; only the suite
/// freezes it, and stops it). With no record, nothing says what made them;
/// they are the traces of a qualification whose state directory was lost
/// (bn-3jgh, independent review F2 of bn-3jo1).
///
/// # Errors
/// What could not be read, so that a scan cut short is never taken for a
/// clean host (review cr-34h28v th-1clbo3).
fn traces_now() -> Result<Vec<String>, String> {
    traces_in(
        Path::new(CGROUP_ROOT),
        trace_places(),
        unit_read().as_ref(),
        &mut unit_read,
    )
}

/// Where [`traces_now`] looks for entries with the suite's names: every
/// one of [`LEFTOVERS`], /etc's links included (bn-1uni, independent
/// review of bn-3jgh, finding 2).
const fn trace_places() -> &'static [(&'static str, &'static str)] {
    &LEFTOVERS
}

/// The cgroup2 hierarchy observed-native qualify runs in.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What this restore cannot see of what observed-native qualify needs:
/// `systemctl` at `systemctl`, and the cgroup2 hierarchy whole at
/// `cgroup_root` ([`cgroup_root_seen`]). Without them observed-native
/// qualify cannot run, nor be checked, where this restore runs now; that
/// says nothing of an earlier qualification, made before the host changed
/// (review cr-15qnyp th-3j85ut). `None` when both are seen (bn-1uni,
/// independent review of bn-3jgh, finding 4).
fn qualify_unseen_in(cgroup_root: &Path, systemctl: &Path) -> Option<String> {
    let mut why = Vec::new();
    match std::fs::metadata(systemctl) {
        Ok(m) if m.is_file() => {}
        Ok(_) => why.push(format!("{} is not a program", systemctl.display())),
        Err(e) => why.push(format!("{} is not there ({e})", systemctl.display())),
    }
    if let Err(e) = cgroup_root_seen(cgroup_root) {
        why.push(e);
    }
    (!why.is_empty()).then(|| why.join("; "))
}

/// [`traces_now`] with the cgroup hierarchy at `cgroup_root`, the trace
/// directories `places`, the unit as read in `unit`, and `reread` to read
/// it again.
fn traces_in(
    cgroup_root: &Path,
    places: &[(&str, &str)],
    unit: Option<&UnitRead>,
    reread: &mut dyn FnMut() -> Option<UnitRead>,
) -> Result<Vec<String>, String> {
    // The directories first, so that what is seen there is named even when
    // the rest cannot be looked at (review cr-15qnyp th-3j85ut).
    let mut out = leftover_traces_in(places)?;
    let seen = |e: String, out: &[String]| {
        if out.is_empty() {
            e
        } else {
            format!(
                "{e}; seen meanwhile, entries with the suite's names: {}",
                out.join(", ")
            )
        }
    };
    cgroup_root_seen(cgroup_root).map_err(|e| seen(e, &out))?;
    let unit = unit_trace(unit, reread).map_err(|e| seen(e, &out))?;
    out.extend(unit);
    Ok(out)
}

/// Whether `root` is the cgroup2 hierarchy, seen whole: a cgroup2 mount
/// (by `statfs`) whose `cgroup.controllers` is there and which has none of
/// the files the kernel gives every cgroup but the hierarchy's root
/// (`cgroup.type`, `cgroup.freeze`, `cgroup.events`, `cgroup.kill`). A
/// child cgroup mounted or bound there, or the root of a cgroup namespace,
/// has them, and so sees only part of the host's cgroups; that, no mount,
/// or an empty directory, is an error, so that cgroups not seen are never
/// taken for none (review cr-34h28v th-1clbo3).
fn cgroup_root_seen(root: &Path) -> Result<(), String> {
    let shown = root.display();
    let fs = nix::sys::statfs::statfs(root)
        .map_err(|e| format!("{shown} cannot be looked at ({e}): its cgroups cannot be"))?;
    if fs.filesystem_type() != nix::sys::statfs::CGROUP2_SUPER_MAGIC {
        return Err(format!(
            "{shown} is not the cgroup2 hierarchy (not a cgroup2 mount)"
        ));
    }
    cgroup_root_files(root)
}

/// [`cgroup_root_seen`]'s look at the files in `root`, the mount aside.
fn cgroup_root_files(root: &Path) -> Result<(), String> {
    let shown = root.display();
    match std::fs::symlink_metadata(root.join("cgroup.controllers")) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Err(format!("{shown} is not the cgroup2 hierarchy")),
        Err(e) => {
            return Err(format!(
                "{shown} is not the cgroup2 hierarchy seen whole ({e}): its cgroups cannot be looked at"
            ));
        }
    }
    for f in [
        "cgroup.type",
        "cgroup.freeze",
        "cgroup.events",
        "cgroup.kill",
    ] {
        match std::fs::symlink_metadata(root.join(f)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(format!(
                    "{shown} is a cgroup below the hierarchy's root (it has {f}), not the cgroup2 hierarchy seen whole: the host's cgroups cannot all be looked at"
                ));
            }
            Err(e) => {
                return Err(format!(
                    "{} cannot be looked at ({e})",
                    root.join(f).display()
                ));
            }
        }
    }
    Ok(())
}

/// Every entry directly in one of `places`' directories whose name begins
/// with its prefix. Each directory must be there and read whole: one not
/// there, one that cannot be read, or an entry that cannot, is an error,
/// never none (review cr-34h28v th-1clbo3).
fn leftover_traces_in(places: &[(&str, &str)]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (dir, prefix) in places {
        let entries = match std::fs::read_dir(dir) {
            Err(e) => return Err(format!("{dir} cannot be read ({e})")),
            Ok(entries) => entries,
        };
        for e in entries {
            let e = e.map_err(|e| format!("an entry of {dir} cannot be read ({e})"))?;
            if e.file_name().to_string_lossy().starts_with(prefix) {
                out.push(e.path().display().to_string());
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The unit's traces as read in `unit`: installed (`LoadState` loaded)
/// and not active, or its cgroup frozen. The unit not read is an error.
/// The cgroup it names gone whole (no directory) holds nothing frozen
/// only if the unit, read again by `reread`, no longer names it (it
/// stopped after `systemctl show` named it); still named, or the unit not
/// read again, the cgroup is not seen here, an error. The cgroup there but
/// its `cgroup.freeze` not read, not there included, is an error: absent
/// because ended is told apart from not seen (review cr-34h28v
/// th-1clbo3; the cgroup root is checked first, [`cgroup_root_seen`]).
fn unit_trace(
    unit: Option<&UnitRead>,
    reread: &mut dyn FnMut() -> Option<UnitRead>,
) -> Result<Vec<String>, String> {
    let u = unit.ok_or_else(|| format!("{UNIT}'s state cannot be read (`systemctl show`)"))?;
    let mut out = Vec::new();
    if u.load_state.as_deref() == Some("loaded")
        && !matches!(u.state.as_str(), "active" | "activating" | "reloading")
    {
        out.push(format!("{UNIT} is installed and not active ({})", u.state));
    }
    if let Some(cg) = &u.cgroup {
        let freeze = cg.join("cgroup.freeze");
        match std::fs::read_to_string(&freeze) {
            Ok(f) if f.trim() == "1" => out.push(format!("{UNIT}'s cgroup frozen")),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::symlink_metadata(cg) {
                    Err(g) if g.kind() == std::io::ErrorKind::NotFound => {
                        let again = reread().ok_or_else(|| {
                            format!(
                                "{UNIT}'s cgroup {} is not there, and {UNIT}'s state cannot be read again (`systemctl show`)",
                                cg.display()
                            )
                        })?;
                        if again.cgroup.as_ref() == Some(cg) {
                            return Err(format!(
                                "systemd names {} as {UNIT}'s cgroup, but it is not seen here: the host's cgroups are not all seen",
                                cg.display()
                            ));
                        }
                    }
                    _ => return Err(format!("{} cannot be read ({e})", freeze.display())),
                }
            }
            Err(e) => return Err(format!("{} cannot be read ({e})", freeze.display())),
        }
    }
    Ok(out)
}

/// The restore's word when there is no record: none (exit 0) only when no
/// trace of qualify's is found, saying what was looked at and that the
/// configuration cannot be, or a qualification holding the lock is
/// running; a scan that could not be made whole, exit 2; otherwise the
/// traces named, with the check to make by hand, and exit 1: a state directory lost whole (a rollback of /var, a restore
/// from a backup taken before qualify, an `rm -r`) takes the record and
/// the list with it, and the host may still be as the suite changed it
/// (bn-3jgh, independent review F2 of bn-3jo1).
fn no_record(
    traces: Result<Vec<String>, String>,
    running: Result<bool, String>,
    unseen: Option<String>,
) -> (i32, String, Outcome) {
    match running {
        Ok(true) => {
            // Every holder named, and what is on the host now, which the
            // holder may be making (bn-1uni). A scan that could not be made
            // whole is never exit 0, held lock or not: its error, and what
            // it saw, are said (review cr-15qnyp th-6dm4dw).
            let now = match &traces {
                Ok(t) if t.is_empty() => " Nothing of qualify's is on the host now.".to_owned(),
                Ok(t) => format!(
                    " On the host now: {}; if they are still there once it has ended, run `{RESTORE_COMMAND}` again.",
                    t.join(", ")
                ),
                Err(e) => {
                    return (
                        2,
                        format!(
                            "no pending-restore record ({RECORD}); {LOCK} is held: an {LOCK_HOLDERS} is running; and whether qualify left the host changed cannot be told: {e}. Once it has ended, check by hand that the host is as before qualify ({UNIT} running and not frozen, {CONFIG} and its directory, entries with the suite's names), then run `{RESTORE_COMMAND}` again"
                        ),
                        Outcome::None,
                    );
                }
            };
            return (
                0,
                format!(
                    "no pending-restore record ({RECORD}); {LOCK} is held: an {LOCK_HOLDERS} is running.{now}"
                ),
                Outcome::None,
            );
        }
        Ok(false) => {}
        Err(e) => return (2, e, Outcome::None),
    }
    let traces = match traces {
        Ok(t) => t,
        Err(e) => {
            // Exit 2 kept, with why, where the host cannot run qualify
            // (bn-1uni, independent review of bn-3jgh, finding 4).
            let host = unseen.map_or_else(String::new, |why| {
                // Each reason once: one already said is not repeated.
                let more: Vec<&str> = why.split("; ").filter(|w| !e.contains(w)).collect();
                let more = if more.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", more.join("; "))
                };
                format!(
                    " This restore does not see what observed-native qualify needs{more}: observed-native qualify cannot run, nor be checked, where it runs now (no systemctl, cgroup v1 or hybrid, systemd in a container, or a view of the host such as another mount or cgroup namespace; there, run it in the host's own). That says nothing of what an earlier qualification left, before the host changed or the state directory was lost."
                )
            });
            return (
                2,
                format!(
                    "no pending-restore record ({RECORD}), and whether qualify left the host changed cannot be told: {e}.{host} Check by hand that the host is as before qualify ({UNIT} running and not frozen, {CONFIG} and its directory, entries with the suite's names), then run `{RESTORE_COMMAND}` again"
                ),
                Outcome::None,
            );
        }
    };
    if traces.is_empty() {
        // What was looked at, and what cannot be without a record (review
        // cr-34h28v th-1clbo3).
        return (
            0,
            format!(
                "no pending-restore record ({RECORD}); no trace of qualify found ({UNIT} active or not installed, not frozen, no entry with the suite's names). Without a record, {CONFIG} cannot be compared with what qualify found: if a qualification may have been cut short and {DIR} lost, check it by hand"
            ),
            Outcome::None,
        );
    }
    // The unit down may be the operator's own: say so (decided with the
    // lead on review cr-34h28v th-1clbo3).
    let down = format!("{UNIT} is installed and not active");
    let yours = if traces.iter().any(|t| t.starts_with(&down)) {
        format!(
            " {down}: if you stopped it yourself, this is not qualify's and nothing needs restoring; otherwise start it after checking {CONFIG}."
        )
    } else {
        String::new()
    };
    (
        1,
        format!(
            "no pending-restore record ({RECORD}), but qualify's traces are on the host: {}.{yours} Nothing says what qualify changed: its record and list are gone (the state directory {DIR} lost whole, by a rollback, a restore from a backup or an rm, or removed by hand). Check by hand that the host is as before qualify ({UNIT} running and not frozen, {CONFIG} and its directory), end what runs in each cgroup named and remove it (rmdir), remove the other entries named, then run `{RESTORE_COMMAND}` again. Nothing was changed",
            traces.join(", ")
        ),
        Outcome::None,
    )
}

/// `playpen observer status`'s word on the record: exit 0 with none, 1
/// with one, 2 when it cannot be read.
#[must_use]
pub fn status() -> (i32, String) {
    let running = running();
    match (pending(), running) {
        (Err(e), _) => (
            2,
            if nix::unistd::geteuid().is_root() {
                format!("cannot read the pending-restore record: {e}")
            } else {
                format!("cannot read the pending-restore record (run as root): {e}")
            },
        ),
        // The lock not what it should be is named (bn-3jgh).
        (Ok(_), Err(e)) => (2, e),
        (Ok(None), Ok(true)) => (
            0,
            format!("no pending-restore record; {LOCK} is held: an {LOCK_HOLDERS} is running"),
        ),
        (Ok(None), Ok(false)) => (0, format!("no pending-restore record ({RECORD})")),
        (Ok(Some(r)), Ok(true)) => (
            1,
            format!(
                "an observed-native qualification (process {}) is running and holds {RECORD}",
                r.pid
            ),
        ),
        (Ok(Some(r)), Ok(false)) => (1, refusal(&r)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The readers on a list the test made readable (a refused one is
    // tested against `super::`'s own).
    fn open_intents_in(list: &Path) -> Vec<PathBuf> {
        super::open_intents_in(list).expect("the list is read")
    }

    fn listed_in(list: &Path) -> Vec<PathBuf> {
        super::listed_in(list).expect("the list is read")
    }

    fn open_races_in(list: &Path, unit: Option<&UnitRead>) -> Vec<(PathBuf, Race)> {
        super::open_races_in(list, unit).expect("the list is read")
    }

    /// A state directory of the test's own, 0700, under `d`.
    fn state_in(d: &Path, name: &str) -> PathBuf {
        let s = d.join(name);
        std::fs::create_dir(&s).expect("a state directory");
        std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        s
    }

    fn a_record(pid: u32) -> Record {
        Record {
            started: 7,
            pid,
            nonce: 1,
            found: Found {
                unit: "active".into(),
                config: None,
                config_mode: None,
                config_owner: None,
                dir_mode: None,
                freeze: None,
            },
            preexisting: Vec::new(),
        }
    }

    /// Independent review F1 of bn-3jo1: the way out from a link at the
    /// state directory that leads nowhere says to check the host first,
    /// and that the restore then finds no record.
    #[test]
    fn a_dangling_link_at_the_state_directory_says_to_check_the_host_first() {
        let d = scratch("dir-gone");
        let at = d.join("state");
        std::os::unix::fs::symlink(d.join("not-there"), &at).expect("the link");
        let said = dir_not_ours_in(&at).expect("named");
        let check = said.find("check by hand that the host is as before qualify");
        let remove = said.find("then remove it");
        assert!(
            said.contains("the restore finds no record")
                && said.contains(UNIT)
                && said.contains(CONFIG)
                && check.is_some()
                && check < remove,
            "{said}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Independent review F5 of bn-3jo1: with a link at the state
    /// directory (to one with a record, or leading nowhere), or something
    /// that is not a record in it, `remove_service_path` refuses and the
    /// path is kept; with none, it is removed.
    #[test]
    fn a_service_path_is_not_removed_beside_a_state_directory_refused() {
        let d = scratch("remove-in");
        let uid = nix::unistd::geteuid().as_raw();
        let real = state_in(&d, "real");
        std::fs::write(real.join("pending.json"), b"{}").expect("the record");
        std::fs::write(real.join("created"), b"format 2\n").expect("the list");
        let odd = state_in(&d, "odd");
        std::os::unix::fs::symlink(d.join("elsewhere"), odd.join("pending.json")).expect("link");
        let linked = d.join("linked");
        std::os::unix::fs::symlink(&real, &linked).expect("the link");
        let gone = d.join("gone");
        std::os::unix::fs::symlink(d.join("not-there"), &gone).expect("the link");
        let path = d.join("stand-in");
        let mut stopped = || {
            Some(UnitRead {
                inactive_exit: Some(5),
                ..read("inactive", false)
            })
        };
        for (state, named) in [
            (&linked, "is not qualify's state directory"),
            (&gone, "is not qualify's state directory"),
            (&odd, "is not a record qualify made"),
        ] {
            std::fs::write(&path, b"").expect("the stand-in");
            let r = remove_service_path_in(state, uid, &path, false, &mut stopped);
            assert!(
                r.as_ref().is_err_and(|e| e.contains(named)) && path.exists(),
                "{}: {r:?}, the stand-in there {}",
                state.display(),
                path.exists()
            );
        }
        let absent = d.join("absent");
        let r = remove_service_path_in(&absent, uid, &path, false, &mut stopped);
        assert!(r.is_ok() && !path.exists(), "no state directory: {r:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Independent review F3 of bn-3jo1: the list's writers check the open
    /// file as its reader does: a FIFO, a directory, another's file or one
    /// others can write is refused and not written to.
    #[test]
    fn the_list_s_writers_write_only_to_a_list_qualify_made() {
        let d = scratch("writers");
        let uid = nix::unistd::geteuid().as_raw();
        let list = d.join("created");
        std::fs::write(&list, b"format 2\n").expect("the list");
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(
            open_list_append(&list, uid, true).is_ok_and(|f| f.is_some()),
            "its own"
        );
        let e = open_list_append(&list, uid + 1, true).expect_err("another's file");
        assert!(e.contains("a file of UID"), "{e}");
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o622)).expect("chmod");
        for w in [
            append_in(&list, "intent /x\n"),
            append_strict(&list, "settled\n"),
            note_in(&list, &d),
        ] {
            assert!(
                w.is_err_and(|e| e.contains("others can write")),
                "group-writable"
            );
        }
        std::fs::remove_file(&list).expect("rm");
        nix::unistd::mkfifo(&list, nix::sys::stat::Mode::from_bits_truncate(0o600)).expect("fifo");
        for w in [
            append_in(&list, "intent /x\n"),
            append_strict(&list, "settled\n"),
            note_in(&list, &d),
        ] {
            assert!(w.is_err_and(|e| e.contains("not a regular file")), "a FIFO");
        }
        std::fs::remove_file(&list).expect("rm");
        std::fs::create_dir(&list).expect("a directory");
        assert!(append_strict(&list, "settled\n").is_err(), "a directory");
        std::fs::remove_dir(&list).expect("rm");
        assert_eq!(
            append_in(&list, "intent /x\n"),
            Ok(()),
            "none: nothing to write"
        );
        assert!(
            append_strict(&list, "settled\n").is_err(),
            "none, when it must be there"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Independent review F6 of bn-3jo1: the record read is the one looked
    /// at: another put in its place between is refused.
    #[test]
    fn the_record_read_is_the_one_looked_at() {
        let d = scratch("record-same");
        let uid = nix::unistd::geteuid().as_raw();
        let state = state_in(&d, "state");
        let record = state.join("pending.json");
        std::fs::write(&record, serde_json::to_vec(&a_record(1)).expect("json")).expect("write");
        let r = pending_in(&state, uid, &mut || {});
        assert!(
            r.as_ref()
                .is_ok_and(|r| r.as_ref().is_some_and(|r| r.pid == 1)),
            "{r:?}"
        );
        let other = state.join("other");
        std::fs::write(&other, serde_json::to_vec(&a_record(2)).expect("json")).expect("write");
        let r = pending_in(&state, uid, &mut || {
            std::fs::rename(&other, &record).expect("another put in its place");
        });
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("changed between its check and its read")),
            "{:?}",
            r.map(|r| r.map(|r| r.pid))
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-2plb: what is left in a cgroup is named, process by process,
    /// with the cgroup below it is in; one gone is said to be.
    #[test]
    fn what_is_left_in_a_cgroup_is_named() {
        let d = std::env::temp_dir().join(format!("playpen-tasks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run")).expect("mkdir");
        let me = std::process::id();
        std::fs::write(d.join("cgroup.procs"), format!("{me}\n")).expect("procs");
        // A PID above pid_max is never a process.
        std::fs::write(d.join("run").join("cgroup.procs"), "4194305\n").expect("procs");
        let said = tasks_in(&d);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(
            said[0].starts_with(&format!("pid {me} ["))
                && said[0].contains("] state ")
                && said[0].contains(" wchan ")
                && !said[0].contains(" in "),
            "{said:?}"
        );
        assert_eq!(said[1], "pid 4194305 (gone) in run", "{said:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1qa4hk th-28z8hd: the listing stops short at each of its
    /// limits and says so, so that the cgroup's end is not held up.
    #[test]
    fn what_is_left_is_named_within_bounds() {
        let d = std::env::temp_dir().join(format!("playpen-tasks-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        // 5 PIDs here; 3 cgroups below, each 1 PID; one nested 3 deep.
        std::fs::create_dir_all(d.join("a/b/c")).expect("mkdir");
        std::fs::create_dir_all(d.join("x")).expect("mkdir");
        let gone = 4_194_305_u32;
        let pids = |n: u32| {
            (0..n)
                .map(|i| (gone + i).to_string() + "\n")
                .collect::<String>()
        };
        std::fs::write(d.join("cgroup.procs"), pids(5)).expect("procs");
        for c in ["a", "a/b", "a/b/c", "x"] {
            std::fs::write(d.join(c).join("cgroup.procs"), pids(1)).expect("procs");
        }
        let wide = TaskBound {
            named: 100,
            cgroups: 100,
            depth: 100,
            procs_bytes: 1 << 20,
            time: Duration::from_secs(60),
        };
        let all = tasks_in_bounded(&d, wide);
        assert_eq!(all.len(), 9, "all named, nothing said short: {all:?}");
        let cases = [
            (TaskBound { named: 3, ..wide }, 3, "3 processes named"),
            (TaskBound { cgroups: 2, ..wide }, 7, "2 cgroups looked into"),
            (
                TaskBound { depth: 1, ..wide },
                6,
                "cgroups more than 1 deep",
            ),
            (
                TaskBound {
                    procs_bytes: 17,
                    ..wide
                },
                2,
                "lists more than 17 bytes",
            ),
            (
                TaskBound {
                    time: Duration::ZERO,
                    ..wide
                },
                0,
                "after 0 ms",
            ),
        ];
        for (bound, n, why) in cases {
            let said = tasks_in_bounded(&d, bound);
            let (last, named) = said.split_last().expect("something said");
            assert!(
                named.iter().filter(|l| l.starts_with("pid ")).count() == n
                    && last.starts_with("and maybe more: the listing stopped short (")
                    && last.contains(why),
                "{why}: {said:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1qa4hk th-14dw4s: a live process whose comm is not UTF-8
    /// is named, its comm shown lossily, never said to be gone.
    #[test]
    fn a_process_whose_name_is_not_utf8_is_named() {
        use std::os::unix::ffi::OsStrExt as _;
        let d = std::env::temp_dir().join(format!("playpen-tasks-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        // comm is the name the program was run by: a link named so.
        let link = d.join(std::ffi::OsStr::from_bytes(b"bad-\xff-name"));
        std::os::unix::fs::symlink("/usr/bin/sleep", &link).expect("the link");
        let mut child = std::process::Command::new(&link)
            .arg("30")
            .spawn()
            .expect("sleep");
        let pid = child.id();
        // Until its exec is done, it is still this test's comm.
        let end = Instant::now() + Duration::from_secs(10);
        while !std::fs::read(format!("/proc/{pid}/stat"))
            .is_ok_and(|s| s.windows(4).any(|w| w == b"bad-"))
        {
            assert!(Instant::now() < end, "the child did not exec");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::write(d.join("cgroup.procs"), format!("{pid}\n")).expect("procs");
        let said = tasks_in(&d);
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!("pid {pid} [bad-\\u{{fffd}}-name] state ")),
            "{said:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1qa4hk th-hiuk6g: a name with a newline, a comma or
    /// brackets (a process's or a cgroup's) is escaped: the listing stays
    /// one line, each entry its own, the next one not hidden.
    #[test]
    fn a_name_cannot_cut_or_forge_the_listing() {
        use std::os::unix::ffi::OsStrExt as _;
        let d = std::env::temp_dir().join(format!("playpen-tasks-forge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        // 15 bytes: all of it is the comm.
        let name = b"ev\n, pid 1 [x]";
        let link = d.join(std::ffi::OsStr::from_bytes(name));
        std::os::unix::fs::symlink("/usr/bin/sleep", &link).expect("the link");
        let mut evil = std::process::Command::new(&link)
            .arg("30")
            .spawn()
            .expect("sleep");
        let mut plain = std::process::Command::new("/usr/bin/sleep")
            .arg("30")
            .spawn()
            .expect("sleep");
        let end = Instant::now() + Duration::from_secs(10);
        for (pid, what) in [(evil.id(), &b"(ev"[..]), (plain.id(), &b"(sleep)"[..])] {
            while !std::fs::read(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.windows(what.len()).any(|w| w == what))
            {
                assert!(Instant::now() < end, "the child did not exec");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // Review cr-1qa4hk th-ryv087: "; " joins the messages it is put in.
        let sub = d.join(std::ffi::OsStr::from_bytes(b"c\n, [y]; could not end x"));
        std::fs::create_dir(&sub).expect("a cgroup named so");
        std::fs::write(d.join("cgroup.procs"), format!("{}\n", evil.id())).expect("procs");
        std::fs::write(sub.join("cgroup.procs"), format!("{}\n", plain.id())).expect("procs");
        let said = tasks_in(&d);
        for c in [&mut evil, &mut plain] {
            let _ = c.kill();
            let _ = c.wait();
        }
        let joined = said.join(", ");
        assert!(
            said.len() == 2
                && !joined.contains(['\n', '\r'])
                && joined.split(", ").count() == 2
                && joined.matches('[').count() == 2
                && said[0].starts_with(&format!(
                    "pid {} [ev\\u{{a}}\\u{{2c}} pid 1 \\u{{5b}}x\\u{{5d}}] state ",
                    evil.id()
                ))
                && said[1].starts_with(&format!("pid {} [sleep] state ", plain.id()))
                && !joined.contains(';')
                && said[1].ends_with(" in c\\u{a}\\u{2c} \\u{5b}y\\u{5d}\\u{3b} could not end x"),
            "{said:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1qa4hk th-3nr343: cgroups below that cannot be read are
    /// said, not taken for none (as a user other than root, whom the mode
    /// does not stop).
    #[test]
    fn what_cannot_be_read_below_is_said() {
        use std::os::unix::fs::PermissionsExt as _;
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped: root reads a directory of mode 0000");
            return;
        }
        let d = std::env::temp_dir().join(format!("playpen-tasks-unread-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("shut")).expect("mkdir");
        std::fs::write(d.join("cgroup.procs"), "").expect("procs");
        // The top: its files can be opened, but its list not read.
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o300)).expect("chmod");
        let top = tasks_in(&d);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        std::fs::set_permissions(d.join("shut"), std::fs::Permissions::from_mode(0o000))
            .expect("chmod");
        let below = tasks_in(&d);
        std::fs::set_permissions(d.join("shut"), std::fs::Permissions::from_mode(0o700))
            .expect("chmod");
        assert!(
            top.len() == 1 && top[0].starts_with("cgroup: the cgroups below it cannot be read ("),
            "{top:?}"
        );
        assert!(
            below.iter().any(|l| l.starts_with("cgroup in shut: its processes cannot be read ("))
                && below
                    .iter()
                    .any(|l| l.starts_with("cgroup in shut: the cgroups below it cannot be read (")),
            "{below:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-1uni (independent review of bn-3jgh, finding 2): the scan looks
    /// in every one of [`LEFTOVERS`], /etc's links included, and finds an
    /// entry with each one's names in a directory standing for it.
    #[test]
    fn the_trace_scan_looks_in_every_leftovers_source() {
        assert_eq!(trace_places(), &LEFTOVERS[..]);
        assert!(
            trace_places().contains(&("/etc", "playpen-qualify-link.")),
            "{:?}",
            trace_places()
        );
        let d = std::env::temp_dir().join(format!("playpen-places-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut places = Vec::new();
        let mut want = Vec::new();
        for (i, (_, prefix)) in trace_places().iter().enumerate() {
            let dir = d.join(i.to_string());
            std::fs::create_dir_all(dir.join(format!("{prefix}left"))).expect("mkdir");
            std::fs::create_dir_all(dir.join("other")).expect("mkdir");
            want.push(dir.join(format!("{prefix}left")).display().to_string());
            places.push((dir.display().to_string(), *prefix));
        }
        let places: Vec<(&str, &str)> = places.iter().map(|(d, p)| (d.as_str(), *p)).collect();
        want.sort();
        assert_eq!(leftover_traces_in(&places), Ok(want));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-15qnyp th-3j85ut: a qualification's entry left (as when it
    /// ran before the host lost what qualify needs), then the cgroup root or
    /// the unit not seen: the scan cannot be made whole (exit 2), and names
    /// the entry it saw.
    #[test]
    fn what_the_scan_saw_is_named_when_it_cannot_be_made_whole() {
        let d = std::env::temp_dir().join(format!("playpen-seen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("etc/playpen-qualify-link.0123")).expect("mkdir");
        std::fs::create_dir_all(d.join("not-cgroup")).expect("mkdir");
        let etc = d.join("etc").display().to_string();
        let entry = d
            .join("etc/playpen-qualify-link.0123")
            .display()
            .to_string();
        let places = [(etc.as_str(), "playpen-qualify-link.")];
        let active = UnitRead {
            load_state: Some("loaded".to_owned()),
            ..read("active", false)
        };
        let r = traces_in(&d.join("not-cgroup"), &places, Some(&active), &mut || None);
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("not a cgroup2 mount") && e.contains(&entry)),
            "{r:?}"
        );
        let host = Path::new(CGROUP_ROOT);
        if cgroup_root_seen(host).is_ok() {
            let r = traces_in(host, &places, None, &mut || None);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("cannot be read") && e.contains(&entry)),
                "{r:?}"
            );
        }
        let (code, said, _) = no_record(r, Ok(false), Some("x is not there".to_owned()));
        assert!(code == 2 && said.contains(&entry), "{code}: {said}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-1uni (independent review of bn-3jgh, finding 4): a host that
    /// cannot run observed-native qualify is said, with why: no systemctl,
    /// /sys/fs/cgroup not the cgroup2 hierarchy seen whole; the exit stays 2
    /// and "cannot be told" stays.
    #[test]
    fn a_host_that_cannot_run_qualify_is_said() {
        let d = std::env::temp_dir().join(format!("playpen-unseen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        let none = d.join("no-systemctl");
        let why = qualify_unseen_in(&d, &none).expect("neither is there");
        assert!(
            why.contains(&format!("{} is not there", none.display()))
                && why.contains("not a cgroup2 mount"),
            "{why}"
        );
        let host = Path::new(CGROUP_ROOT);
        let real = Path::new(SYSTEMCTL);
        if cgroup_root_seen(host).is_ok() && real.is_file() {
            assert_eq!(qualify_unseen_in(host, real), None);
            let why = qualify_unseen_in(host, &none).expect("no systemctl");
            assert!(!why.contains("cgroup2"), "{why}");
        } else {
            eprintln!("skipped the host's own: it cannot run observed-native qualify");
        }
        let (code, said, outcome) = no_record(
            Err("/sys/fs/cgroup is not the cgroup2 hierarchy".to_owned()),
            Ok(false),
            Some(why),
        );
        assert!(
            code == 2
                && outcome == Outcome::None
                && said.contains("cannot be told")
                && said.contains("does not see what observed-native qualify needs")
                && said.contains("is not there")
                && said.contains("observed-native qualify cannot run, nor be checked")
                && said.contains("says nothing of what an earlier qualification left")
                && said.contains("Check by hand that the host is as before qualify"),
            "{said}"
        );
        // Review cr-15qnyp th-3j85ut: what is not seen now never says that
        // no qualification ran or that nothing needs restoring.
        for never in [
            "no qualification has run",
            "nothing to restore",
            "nothing needs restoring",
        ] {
            assert!(!said.contains(never), "{never}: {said}");
        }
        let e = "/sys/fs/cgroup is not the cgroup2 hierarchy (not a cgroup2 mount)";
        let (_, said, _) = no_record(Err(e.to_owned()), Ok(false), Some(e.to_owned()));
        assert!(
            said.matches(e).count() == 1
                && said.contains("does not see what observed-native qualify needs:"),
            "{said}"
        );
        let (_, said, _) = no_record(
            Err("a directory cannot be read".to_owned()),
            Ok(false),
            None,
        );
        assert!(!said.contains("observed-native qualify needs"), "{said}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-3jgh (independent review F2 of bn-3jo1): with no record, the
    /// restore says none and exits 0 only when nothing of qualify's is
    /// there or a qualification is running; traces are named with the
    /// check by hand, exit 1; a lock it cannot try is named, exit 2.
    #[test]
    fn no_record_with_qualify_s_traces_is_not_nothing_to_do() {
        let (code, said, outcome) = no_record(Ok(Vec::new()), Ok(false), None);
        assert!(
            code == 0 && outcome == Outcome::None && said.contains("no pending-restore record"),
            "{said}"
        );
        let traces = [
            "/run/observed-qualify.0123".to_owned(),
            format!("{UNIT}'s cgroup frozen"),
        ];
        let (code, said, outcome) = no_record(Ok(traces.to_vec()), Ok(false), None);
        assert!(
            code == 1
                && outcome == Outcome::None
                && said.contains("/run/observed-qualify.0123")
                && said.contains("cgroup frozen")
                && said.contains("Check by hand that the host is as before qualify")
                && said.contains(CONFIG)
                && said.contains(RESTORE_COMMAND),
            "{said}"
        );
        let (code, said, _) = no_record(Ok(traces.to_vec()), Ok(true), None);
        // bn-1uni: every holder named, and what is on the host now.
        assert!(
            code == 0
                && said.contains("an observed-native qualification")
                && said.contains("its restore")
                && said.contains("`playpen observer install` or `uninstall`")
                && said.contains("On the host now: /run/observed-qualify.0123"),
            "{said}"
        );
        // Review cr-15qnyp th-6dm4dw: a held lock never hides a scan cut
        // short, nor the entries it saw: exit 2, both said.
        let cut = "/sys/fs/cgroup is a cgroup below the hierarchy's root; seen meanwhile, entries with the suite's names: /etc/playpen-qualify-link.0123";
        let (code, said, outcome) = no_record(Err(cut.to_owned()), Ok(true), None);
        assert!(
            code == 2
                && outcome == Outcome::None
                && said.contains("is held")
                && said.contains("`playpen observer install` or `uninstall`")
                && said.contains("cannot be told")
                && said.contains("/etc/playpen-qualify-link.0123")
                && said.contains("check by hand"),
            "{code}: {said}"
        );
        let (_, said, _) = no_record(Ok(Vec::new()), Ok(true), None);
        assert!(
            said.contains("Nothing of qualify's is on the host now"),
            "{said}"
        );
        let (code, said, _) =
            no_record(Ok(traces.to_vec()), Err("the lock: named".to_owned()), None);
        assert!(code == 2 && said == "the lock: named", "{said}");
        // Review cr-34h28v th-1clbo3: exit 0 says what it looked at and what
        // it cannot; a scan cut short is exit 2, never none.
        let down = vec![format!("{UNIT} is installed and not active (inactive)")];
        let (code, said, outcome) = no_record(Ok(down), Ok(false), None);
        assert!(
            code == 1
                && outcome == Outcome::None
                && said.contains(
                    "if you stopped it yourself, this is not qualify's and nothing needs restoring"
                )
                && said.contains("otherwise start it after checking")
                && said.contains("Nothing was changed"),
            "{said}"
        );
        let (_, said, _) = no_record(Ok(traces.to_vec()), Ok(false), None);
        assert!(!said.contains("if you stopped it yourself"), "{said}");
        let (_, said, _) = no_record(Ok(Vec::new()), Ok(false), None);
        assert!(
            said.contains("no trace of qualify found") && said.contains("cannot be compared"),
            "{said}"
        );
        let (code, said, _) = no_record(
            Err("/run cannot be read (denied)".to_owned()),
            Ok(false),
            None,
        );
        assert!(
            code == 2 && said.contains("/run cannot be read") && said.contains("cannot be told"),
            "{said}"
        );
    }

    /// bn-3jgh (the verification NIT of bn-3jo1), the lstat first: a FIFO
    /// at the list is refused before any open, so a reader waiting on it is
    /// not woken (an open of a FIFO for writing would wake it).
    #[test]
    fn a_fifo_at_the_list_is_refused_before_it_is_opened() {
        let d = std::env::temp_dir().join(format!("playpen-fifo-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        nix::unistd::mkfifo(&list, nix::sys::stat::Mode::from_bits_truncate(0o600)).expect("fifo");
        let (tx, rx) = std::sync::mpsc::channel();
        let at = list.clone();
        let reader = std::thread::spawn(move || {
            // Blocks until a writer opens the FIFO.
            let f = std::fs::File::open(&at);
            let _ = tx.send(f.is_ok());
        });
        // Give the reader time to block in its open.
        std::thread::sleep(Duration::from_millis(200));
        let r = append_in(&list, "intent /x\n");
        let woken = rx.recv_timeout(Duration::from_millis(500)).is_ok();
        // Unblock the reader, whatever happened, so the test never hangs.
        let unblock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&list);
        let _ = reader.join();
        drop(unblock);
        let _ = std::fs::remove_dir_all(&d);
        assert!(
            r.as_ref().is_err_and(|e| e.contains("not a regular file")) && !woken,
            "refused {r:?}; the waiting reader woken {woken}"
        );
    }

    #[test]
    #[ignore = "run by a_terminal_reached_at_the_list_is_not_made_the_controlling_one"]
    fn noctty_helper() {
        let (Some(tty), Some(file)) = (
            std::env::var_os("PLAYPEN_TEST_TTY"),
            std::env::var_os("PLAYPEN_TEST_FILE"),
        ) else {
            return;
        };
        let uid = nix::unistd::geteuid().as_raw();
        // Looked at, a regular file of ours; opened, the terminal: as when
        // one is put at the list between the look and the open.
        let r = open_list_append_as(Path::new(&tty), uid, true, &|_| {
            std::fs::symlink_metadata(&file)
        });
        let stat = std::fs::read_to_string("/proc/self/stat").expect("stat");
        let tty_nr = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(4))
            .unwrap_or("?")
            .to_owned();
        println!("TTY_NR={tty_nr} OPEN={:?}", r.map(|f| f.is_some()));
    }

    /// bn-3jgh (the verification NIT of bn-3jo1), `O_NOCTTY`: a session
    /// leader with no controlling terminal whose list writer reaches a
    /// terminal (a regular file when looked at, a terminal when opened) does
    /// not take it as its controlling terminal, and refuses it.
    #[test]
    fn a_terminal_reached_at_the_list_is_not_made_the_controlling_one() {
        use std::os::unix::process::CommandExt as _;
        let master =
            nix::pty::posix_openpt(nix::fcntl::OFlag::O_RDWR | nix::fcntl::OFlag::O_NOCTTY)
                .expect("a pty");
        nix::pty::grantpt(&master).expect("grantpt");
        nix::pty::unlockpt(&master).expect("unlockpt");
        let slave = nix::pty::ptsname_r(&master).expect("ptsname");
        let d = std::env::temp_dir().join(format!("playpen-noctty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let file = d.join("created");
        std::fs::write(&file, b"format 2\n").expect("a list");
        let mut cmd = std::process::Command::new(std::env::current_exe().expect("exe"));
        cmd.args([
            "--exact",
            "qualification::pending::tests::noctty_helper",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PLAYPEN_TEST_TTY", &slave)
        .env("PLAYPEN_TEST_FILE", &file)
        .stdin(std::process::Stdio::null());
        // SAFETY: setsid only, between fork and exec: a session leader with
        // no controlling terminal.
        unsafe {
            cmd.pre_exec(|| {
                nix::unistd::setsid()
                    .map(|_| ())
                    .map_err(std::io::Error::from)
            });
        }
        let out = cmd.output().expect("the helper");
        drop(master);
        let _ = std::fs::remove_dir_all(&d);
        let text = String::from_utf8_lossy(&out.stdout);
        let said = text
            .split_once("TTY_NR=")
            .map_or("", |(_, r)| r.lines().next().unwrap_or_default());
        assert!(
            said.starts_with("0 ") && said.contains("OPEN=Err("),
            "the helper: {said:?} ({text})"
        );
    }

    /// Review cr-34h28v th-1clbo3: the entries with the suite's names are
    /// found; a directory not there holds none; one that cannot be read is
    /// an error, not none (as a user other than root).
    #[test]
    fn a_leftover_scan_that_cannot_read_is_not_clean() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-traces-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run/observed-qualify.0123")).expect("mkdir");
        std::fs::create_dir_all(d.join("run/other")).expect("mkdir");
        std::fs::create_dir_all(d.join("shut")).expect("mkdir");
        let run = d.join("run").display().to_string();
        let gone = d.join("gone").display().to_string();
        let shut = d.join("shut").display().to_string();
        let found = leftover_traces_in(&[(&run, "observed-qualify.")]);
        assert_eq!(
            found,
            Ok(vec![
                d.join("run/observed-qualify.0123").display().to_string()
            ])
        );
        // Review cr-34h28v th-1clbo3: a directory not there is not none.
        let r = leftover_traces_in(&[(&run, "observed-qualify."), (&gone, "observed-qualify.")]);
        assert!(r.as_ref().is_err_and(|e| e.contains(&gone)), "{r:?}");
        // The cgroup hierarchy only when it is one: an empty directory (a
        // mount hidden) is refused.
        let e = cgroup_root_seen(&d.join("run")).expect_err("not a cgroup2 mount");
        assert!(e.contains("is not the cgroup2 hierarchy"), "{e}");
        // And where the scan looks: the cgroup root hidden is refused before
        // anything is taken for no trace.
        let active = UnitRead {
            load_state: Some("loaded".to_owned()),
            ..read("active", false)
        };
        let r = traces_in(
            &d.join("run"),
            &[(&run, "observed-qualify.")],
            Some(&active),
            &mut || None,
        );
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("is not the cgroup2 hierarchy")),
            "{r:?}"
        );
        std::fs::write(d.join("run/cgroup.controllers"), "cpu memory\n").expect("write");
        // Review cr-34h28v th-1clbo3, round 3: a directory with a
        // cgroup.controllers is not a cgroup2 mount.
        let e = cgroup_root_seen(&d.join("run")).expect_err("a directory is no mount");
        assert!(e.contains("not a cgroup2 mount"), "{e}");
        assert_eq!(cgroup_root_files(&d.join("run")), Ok(()));
        for f in [
            "cgroup.type",
            "cgroup.freeze",
            "cgroup.events",
            "cgroup.kill",
        ] {
            std::fs::write(d.join("run").join(f), "").expect("write");
            let e = cgroup_root_files(&d.join("run")).expect_err(f);
            assert!(
                e.contains("a cgroup below the hierarchy's root") && e.contains(f),
                "{e}"
            );
            std::fs::remove_file(d.join("run").join(f)).expect("rm");
        }
        // The host's own: its root is seen whole; a child cgroup (what a
        // bind mount or a cgroup namespace shows at the root) is not.
        let host = Path::new("/sys/fs/cgroup");
        if nix::sys::statfs::statfs(host)
            .is_ok_and(|f| f.filesystem_type() == nix::sys::statfs::CGROUP2_SUPER_MAGIC)
        {
            assert_eq!(cgroup_root_seen(host), Ok(()));
            let child = std::fs::read_dir(host)
                .expect("read the cgroup root")
                .filter_map(Result::ok)
                .find(|e| e.path().join("cgroup.controllers").is_file())
                .expect("a child cgroup")
                .path();
            let e = cgroup_root_seen(&child).expect_err("a child cgroup is not the root");
            assert!(
                e.contains("a cgroup below the hierarchy's root"),
                "{}: {e}",
                child.display()
            );
        } else {
            eprintln!("skipped the host's cgroup root: /sys/fs/cgroup is not cgroup2 here");
        }
        assert_eq!(
            traces_in(
                Path::new("/sys/fs/cgroup"),
                &[(&run, "observed-qualify.")],
                Some(&active),
                &mut || None
            ),
            Ok(vec![
                d.join("run/observed-qualify.0123").display().to_string()
            ])
        );
        if nix::unistd::geteuid().is_root() {
            eprintln!("skipped the unreadable part: root reads a directory of mode 0000");
        } else {
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).expect("chmod");
            let r =
                leftover_traces_in(&[(&run, "observed-qualify."), (&shut, "observed-qualify.")]);
            std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).expect("chmod");
            assert!(r.as_ref().is_err_and(|e| e.contains(&shut)), "{r:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// [`unit_trace`] with the unit, read again, naming no cgroup (ended).
    fn unit_trace_ended(unit: Option<&UnitRead>) -> Result<Vec<String>, String> {
        unit_trace(unit, &mut || Some(read("inactive", false)))
    }

    /// Review cr-34h28v th-1clbo3, round 3: a cgroup the unit names that is
    /// not at its path is ended only if systemd, asked again, no longer
    /// names it; still named, or not read again, it is not seen here.
    #[test]
    fn a_named_cgroup_not_seen_is_not_one_ended() {
        let gone = PathBuf::from("/nonexistent/playpen-test/system.slice/u");
        let active = UnitRead {
            state: "active".into(),
            cgroup: Some(gone),
            load_state: Some("loaded".to_owned()),
            ..read("active", false)
        };
        let same = active.clone();
        let r = unit_trace(Some(&active), &mut || Some(same.clone()));
        assert!(
            r.as_ref().is_err_and(|e| e.contains("is not seen here")),
            "{r:?}"
        );
        let r = unit_trace(Some(&active), &mut || None);
        assert!(
            r.as_ref()
                .is_err_and(|e| e.contains("cannot be read again")),
            "{r:?}"
        );
        assert_eq!(
            unit_trace(Some(&active), &mut || Some(read("inactive", false))),
            Ok(Vec::new())
        );
    }

    /// Review cr-34h28v th-1clbo3: the unit installed and not active is a
    /// trace, and so is its cgroup frozen; not installed, or active, is
    /// not; the unit not read, or a freeze file not read, is an error.
    #[test]
    fn the_unit_down_or_frozen_is_a_trace() {
        let d = std::env::temp_dir().join(format!("playpen-unit-trace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("mkdir");
        let unit = |state: &str, load: Option<&str>, cgroup: Option<PathBuf>| UnitRead {
            load_state: load.map(str::to_owned),
            cgroup,
            ..read(state, false)
        };
        assert!(unit_trace_ended(None).is_err(), "not read");
        for state in ["inactive", "failed", "deactivating"] {
            let t = unit_trace_ended(Some(&unit(state, Some("loaded"), None)));
            assert_eq!(
                t,
                Ok(vec![format!(
                    "{UNIT} is installed and not active ({state})"
                )]),
                "{state}"
            );
        }
        assert_eq!(
            unit_trace_ended(Some(&unit("active", Some("loaded"), None))),
            Ok(Vec::new())
        );
        assert_eq!(
            unit_trace_ended(Some(&unit("inactive", Some("not-found"), None))),
            Ok(Vec::new())
        );
        std::fs::write(d.join("cgroup.freeze"), "1\n").expect("freeze");
        assert_eq!(
            unit_trace_ended(Some(&unit("active", Some("loaded"), Some(d.clone())))),
            Ok(vec![format!("{UNIT}'s cgroup frozen")])
        );
        std::fs::remove_file(d.join("cgroup.freeze")).expect("rm");
        // Review cr-34h28v th-1clbo3: the cgroup named, its freeze file not
        // there: unknown, not unfrozen.
        let r = unit_trace_ended(Some(&unit("active", Some("loaded"), Some(d.clone()))));
        assert!(
            r.as_ref().is_err_and(|e| e.contains("cgroup.freeze")),
            "not there: {r:?}"
        );
        // The cgroup named but ended (no directory): nothing frozen, not
        // an error, so a clean host whose unit stops meanwhile is none.
        assert_eq!(
            unit_trace_ended(Some(&unit("active", Some("loaded"), Some(d.join("ended"))))),
            Ok(Vec::new())
        );
        std::fs::create_dir(d.join("cgroup.freeze")).expect("a directory there");
        let r = unit_trace_ended(Some(&unit("active", Some("loaded"), Some(d.clone()))));
        assert!(
            r.as_ref().is_err_and(|e| e.contains("cgroup.freeze")),
            "{r:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-34h28v th-3gadea: a record there before the restore's lock
    /// and gone once it is held is refused as a change, exit 2; never read
    /// as another qualification running (this restore's own lock).
    #[test]
    fn a_record_gone_under_the_restore_s_lock_is_a_change() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-gone-locked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let record = d.join("pending.json");
        std::fs::write(&record, b"{}").expect("a record");
        let uid = nix::unistd::geteuid().as_raw();
        let (code, said, outcome) = restore_command_in(&d, uid, &mut || {
            std::fs::remove_file(&record).expect("the record removed");
        });
        let _ = std::fs::remove_dir_all(&d);
        assert!(
            code == 2
                && outcome == Outcome::None
                && said.contains("went while the restore took its lock"),
            "{code} {outcome:?}: {said}"
        );
    }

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
                config_owner: None,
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
        let first = lock_in(&d, nix::unistd::geteuid().as_raw()).unwrap_or_else(|e| panic!("{e}"));
        let second = lock_in(&d, nix::unistd::geteuid().as_raw())
            .map(|_| ())
            .expect_err("a second lock");
        assert!(
            second.contains("another observed-native qualification")
                && second.contains("`playpen observer install` or `uninstall`"),
            "{second}"
        );
        // Given back, not only closed: a child another test thread forks
        // shares the open file description, and the flock with it, until
        // its exec closes it (bn-2l0h, as bn-kmq3).
        let Lock { held: file, .. } = first;
        crate::forked_tests::unlock(file);
        assert!(lock_in(&d, nix::unistd::geteuid().as_raw()).is_ok());
        create_record_in(&d, b"one").unwrap_or_else(|e| panic!("{e}"));
        assert!(create_record_in(&d, b"two").is_err());
        assert_eq!(
            std::fs::read(d.join("pending.json")).ok().as_deref(),
            Some(&b"one"[..])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A state directory's path in a scratch directory, not made, and this
    /// process's UID.
    fn no_state_dir(name: &str) -> (PathBuf, PathBuf, u32) {
        let d = scratch(name);
        let dir = d.join("state");
        (d, dir, nix::unistd::geteuid().as_raw())
    }

    /// Takes the lock as [`exclude`] does, in `dir`.
    fn taken(dir: &Path, uid: u32) -> Result<Lock, String> {
        lock_after(dir, uid, &mut || make_dir_in(dir, uid))
    }

    /// bn-1nvn: the directory a command borrowed for its lock goes with it,
    /// and only when it holds nothing else: a record, a list with no
    /// record and any other entry are kept, untouched and named, the lock
    /// with them.
    #[test]
    fn the_state_directory_goes_only_when_it_holds_nothing_but_the_lock() {
        let (d, dir, uid) = no_state_dir("borrowed");
        let lock = taken(&dir, uid).expect("the lock");
        assert_eq!(
            std::fs::metadata(&dir).expect("the directory").mode() & 0o7777,
            0o700
        );
        assert_eq!(lock.remove_unused(), Ok(Vec::new()));
        assert!(std::fs::symlink_metadata(&dir).is_err(), "it is left");
        for name in ["pending.json", "created", "notes"] {
            let lock = taken(&dir, uid).expect("the lock");
            std::fs::write(dir.join(name), b"kept").expect("write");
            assert_eq!(lock.remove_unused(), Ok(vec![name.to_owned()]));
            assert_eq!(
                std::fs::read(dir.join(name)).ok().as_deref(),
                Some(&b"kept"[..]),
                "{name}"
            );
            assert!(dir.join("lock").exists(), "{name}: the lock went");
            std::fs::remove_file(dir.join(name)).expect("rm");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-22tihb th-1vvhrv: under a umask that takes the owner's own
    /// bits the state directory still gets mode 0700, so the command that
    /// made it, and the next, take the lock. In a process of its own: the
    /// umask is every thread's.
    #[test]
    fn a_restrictive_umask_leaves_a_state_directory_that_is_taken() {
        crate::forked_tests::run_alone(
            "qualification::pending::tests::state_directory_under_a_umask_alone",
            Duration::from_secs(30),
        );
    }

    #[test]
    #[ignore = "run alone by a_restrictive_umask_leaves_a_state_directory_that_is_taken"]
    fn state_directory_under_a_umask_alone() {
        let (d, dir, uid) = no_state_dir("umask");
        for mask in [0o177, 0o777] {
            // SAFETY: umask(2) only sets this process's mask.
            let before = unsafe { libc::umask(mask) };
            let first = taken(&dir, uid);
            // SAFETY: as above.
            unsafe { libc::umask(before) };
            let first = first.unwrap_or_else(|e| panic!("umask {mask:04o}: {e}"));
            let mode = std::fs::metadata(&dir).expect("the directory").mode() & 0o7777;
            assert_eq!(mode, 0o700, "umask {mask:04o}");
            assert_eq!(first.remove_unused(), Ok(Vec::new()));
            assert!(std::fs::symlink_metadata(&dir).is_err(), "it is left");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-1nvn: a command that opened the lock's file before its holder
    /// removed it holds nothing by locking it: it is told to look again,
    /// whether or not another command's lock is at the path by then.
    #[test]
    fn a_lock_removed_before_it_is_locked_is_not_taken() {
        let (d, dir, uid) = no_state_dir("went");
        for again in [false, true] {
            let mut first = Some(taken(&dir, uid).expect("the first lock"));
            let mut second = None;
            let got = try_lock_in(&dir, uid, &mut || {
                let first = first.take().expect("once");
                assert_eq!(first.remove_unused(), Ok(Vec::new()));
                if again {
                    second = Some(taken(&dir, uid).expect("another command's lock"));
                }
            });
            assert!(matches!(got, Ok(None)), "again {again}: {got:?}");
            if let Some(second) = second {
                let e = taken(&dir, uid).expect_err("while the other holds it");
                assert!(e.contains("is running"), "{e}");
                assert_eq!(second.remove_unused(), Ok(Vec::new()));
            }
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-1nvn: a command that takes the lock after its file went and before
    /// the directory does makes its own there, and keeps both.
    #[test]
    fn a_lock_taken_while_the_directory_is_removed_is_kept() {
        let (d, dir, uid) = no_state_dir("between");
        let first = taken(&dir, uid).expect("the first lock");
        let mut second = None;
        assert_eq!(
            first.remove_unused_with(&mut || second = Some(taken(&dir, uid).expect("the second"))),
            Ok(Vec::new())
        );
        assert_eq!(running_in(&dir, uid), Ok(true), "the second's lock went");
        let e = taken(&dir, uid).expect_err("a third");
        assert!(e.contains("is running"), "{e}");
        assert_eq!(second.expect("the second").remove_unused(), Ok(Vec::new()));
        assert!(std::fs::symlink_metadata(&dir).is_err(), "it is left");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-1nvn: a holder whose lock is no longer the file at the path
    /// removes nothing.
    #[test]
    fn a_holder_whose_lock_is_not_at_the_path_removes_nothing() {
        let (d, dir, uid) = no_state_dir("swapped");
        let lock = taken(&dir, uid).expect("the lock");
        std::fs::rename(dir.join("lock"), d.join("aside")).expect("mv");
        std::fs::write(dir.join("lock"), b"another").expect("write");
        let e = lock.remove_unused().expect_err("another's lock");
        assert!(
            matches!(&e, Unremoved::Lost(w) if w.contains("no longer the lock")),
            "{e:?}"
        );
        assert_eq!(
            std::fs::read(dir.join("lock")).ok().as_deref(),
            Some(&b"another"[..])
        );
        // The whole directory gone is the lock lost too; one whose mode was
        // changed, the lock still in it, only stays.
        std::fs::remove_dir_all(&dir).expect("rm");
        let lock = taken(&dir, uid).expect("the lock");
        std::fs::remove_dir_all(&dir).expect("rm");
        let e = lock.remove_unused().expect_err("no directory");
        assert!(matches!(e, Unremoved::Lost(_)), "{e:?}");
        let lock = taken(&dir, uid).expect("the lock");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let e = lock.remove_unused().expect_err("another mode");
        assert!(matches!(e, Unremoved::Stays(_)), "{e:?}");
        assert!(dir.join("lock").exists(), "the lock went");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-1nvn, bn-3jo1's rules: a link, a FIFO, or a file others may open
    /// at the lock's path is refused, named and left, never locked.
    #[test]
    fn only_a_private_regular_file_is_the_lock() {
        let (d, dir, uid) = no_state_dir("notalock");
        make_dir_in(&dir, uid).expect("the directory");
        let path = dir.join("lock");
        let target = d.join("target");
        std::fs::write(&target, b"").expect("write");
        let fifo = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("a path");
        let puts: [(&str, &dyn Fn()); 3] = [
            ("a link", &|| {
                std::os::unix::fs::symlink(&target, &path).expect("ln");
            }),
            ("a FIFO", &|| {
                // SAFETY: a NUL-terminated path.
                assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            }),
            ("mode 0644", &|| {
                std::fs::write(&path, b"").expect("write");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                    .expect("chmod");
            }),
        ];
        for (what, put) in puts {
            put();
            let e = taken(&dir, uid).expect_err(what);
            assert!(e.contains(&path.display().to_string()), "{what}: {e}");
            assert!(!e.contains("is running"), "{what}: {e}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{what}: it went");
            std::fs::remove_file(&path).expect("rm");
        }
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
        std::fs::write(&list, "format 2\n").unwrap_or_else(|e| panic!("{e}"));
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

    fn found(unit: &str, freeze: Option<&str>, config: &[u8]) -> Found {
        Found {
            unit: unit.into(),
            config: Some(config.to_vec()),
            config_mode: Some(0o644),
            config_owner: Some((0, 0)),
            dir_mode: Some(0o755),
            freeze: freeze.map(str::to_owned),
        }
    }

    fn read(state: &str, cgroup: bool) -> UnitRead {
        UnitRead {
            state: state.into(),
            cgroup: cgroup.then(|| PathBuf::from("/sys/fs/cgroup/system.slice/u")),
            inactive_exit: None,
            load_state: None,
            condition: (None, None),
            assertion: (None, None),
        }
    }

    /// Whether `systemd_answered` counts the start (it ran, or it was
    /// answered).
    fn counts(before: &UnitRead, after: Option<&UnitRead>) -> bool {
        systemd_answered(before, after, &Reply::default()).is_some()
    }

    /// bn-3fmi: a unit that was active and that systemd says is settled
    /// down does not keep the record once all of qualify's is put back;
    /// anything of qualify's still differing does, as does any other
    /// change of the unit's state, a state not read or in transition
    /// (review cr-1qsxld th-18h0z0), and a freeze that differs or cannot
    /// be read while the unit has a cgroup.
    #[test]
    fn only_a_unit_systemd_says_is_down_is_left_to_the_operator() {
        let was = found("active", Some("0"), b"c");
        let down_now = found("failed", None, b"c");
        let down = split(&was, &down_now, Some(&read("failed", false)), Vec::new());
        assert!(down.owned.is_empty(), "{down:?}");
        assert_eq!(down.unit_down.as_deref(), Some("failed"));
        assert!(!down.is_empty());
        assert!(down.lines()[0].contains("was active, is failed"));
        let inactive = split(
            &was,
            &found("inactive", None, b"c"),
            Some(&read("inactive", false)),
            Vec::new(),
        );
        assert!(inactive.owned.is_empty(), "{inactive:?}");
        // The state not read: kept, never taken for a unit with no cgroup.
        let unread_state = split(&was, &found("", None, b"c"), None, Vec::new());
        assert_eq!(unread_state.unit_down, None);
        assert!(!unread_state.owned.is_empty(), "{unread_state:?}");
        // In transition: kept.
        for state in ["activating", "deactivating", "reloading", "maintenance"] {
            let t = split(
                &was,
                &found(state, None, b"c"),
                Some(&read(state, false)),
                Vec::new(),
            );
            assert_eq!(t.unit_down, None, "{state}");
            assert!(!t.owned.is_empty(), "{state}: {t:?}");
        }
        // Down, but a cgroup whose freeze cannot be read: kept.
        let cg_unread = split(&was, &down_now, Some(&read("failed", true)), Vec::new());
        assert_eq!(cg_unread.owned.len(), 1, "{cg_unread:?}");
        // Down with a cgroup still frozen: kept.
        let cg_frozen = split(
            &was,
            &found("failed", Some("1"), b"c"),
            Some(&read("failed", true)),
            Vec::new(),
        );
        assert_eq!(cg_frozen.owned.len(), 1, "{cg_frozen:?}");
        // The configuration not put back keeps it.
        let config = split(
            &was,
            &found("failed", None, b"x"),
            Some(&read("failed", false)),
            Vec::new(),
        );
        assert_eq!(config.owned.len(), 1, "{config:?}");
        // A leftover keeps it.
        let made = split(
            &was,
            &down_now,
            Some(&read("failed", false)),
            vec!["/run/observed-qualify.x is left".into()],
        );
        assert_eq!(made.owned.len(), 1, "{made:?}");
        // Still frozen with the unit running keeps it.
        let frozen = split(
            &was,
            &found("active", Some("1"), b"c"),
            Some(&read("active", true)),
            Vec::new(),
        );
        assert_eq!(frozen.unit_down, None);
        assert_eq!(frozen.owned.len(), 1, "{frozen:?}");
        // A unit running whose freeze cannot be read keeps it.
        let unread = split(
            &was,
            &found("active", None, b"c"),
            Some(&read("active", false)),
            Vec::new(),
        );
        assert_eq!(unread.owned.len(), 1, "{unread:?}");
        // A unit that was not active and is now keeps it.
        let started = split(
            &found("inactive", None, b"c"),
            &was,
            Some(&read("active", true)),
            Vec::new(),
        );
        assert_eq!(started.unit_down, None);
        assert_eq!(started.owned.len(), 1, "{started:?}");
        // As found.
        assert!(split(&was, &was.clone(), Some(&read("active", true)), Vec::new()).is_empty());
    }

    /// bn-2mtc (R4 of bn-3fmi's review): the configuration's owner or
    /// group differing keeps the record; a record made before they were
    /// recorded (none) does not compare them, and reads as before.
    #[test]
    fn the_configuration_s_owner_is_compared_when_recorded() {
        let was = found("active", None, b"c");
        let other = Found {
            config_owner: Some((0, 1000)),
            ..was.clone()
        };
        let left = split(&was, &other, Some(&read("active", true)), Vec::new());
        assert_eq!(left.owned.len(), 1, "{left:?}");
        assert!(left.owned[0].contains("owner and group"), "{left:?}");
        let old = Found {
            config_owner: None,
            ..was
        };
        assert!(split(&old, &other, Some(&read("active", true)), Vec::new()).is_empty());
        let text = serde_json::to_string(&old).expect("json");
        assert!(!text.contains("config_owner"), "{text}");
        let back: Found = serde_json::from_str(&text).expect("an old record's found");
        assert_eq!(back, old);
    }

    /// Review cr-2094eo th-255rbr: an intent stays open until an identity
    /// line of its path or a `resolved` line follows; with the unit
    /// stopped, an open intent's empty directory is removed and the intent
    /// resolved, a path gone is resolved, and anything else is left open.
    #[test]
    fn an_intent_is_open_until_listed_or_resolved_and_its_empty_directory_goes() {
        let d = std::env::temp_dir().join(format!("playpen-intent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        let made = d.join("made");
        let empty = d.join("empty");
        let full = d.join("full");
        let gone = d.join("gone");
        let file = d.join("file");
        std::fs::create_dir(&made).expect("mkdir");
        std::fs::create_dir(&empty).expect("mkdir");
        std::fs::create_dir(&full).expect("mkdir");
        std::fs::write(full.join("x"), b"x").expect("write");
        std::fs::write(&file, b"x").expect("write");
        let m = std::fs::symlink_metadata(&made).expect("stat");
        let text: String = [&made, &empty, &full, &gone, &file]
            .iter()
            .map(|p| format!("intent {}\n", p.display()))
            .chain(std::iter::once(format!(
                "{} {} {}\n",
                m.dev(),
                m.ino(),
                made.display()
            )))
            .collect();
        std::fs::write(&list, format!("format 2\n{text}")).expect("write the list");
        let mut want = vec![empty.clone(), file.clone(), full.clone(), gone];
        want.sort();
        assert_eq!(open_intents_in(&list), want);
        let mut done = Vec::new();
        let stopped = UnitRead {
            inactive_exit: Some(5),
            ..read("inactive", false)
        };
        remove_intended(&list, Some(&stopped), &mut done);
        assert!(!empty.exists(), "{done:?}");
        assert!(
            full.join("x").exists() && file.exists() && made.exists(),
            "{done:?}"
        );
        let mut open = vec![file, full];
        open.sort();
        assert_eq!(open_intents_in(&list), open, "{done:?}");
        assert_eq!(done.len(), 3, "{done:?}");
        // A list that is not there: nothing noted, nothing open.
        assert_eq!(append_in(&d.join("none"), "intent /x\n"), Ok(()));
        assert!(!d.join("none").exists());
        assert_eq!(open_intents_in(&d.join("none")), Vec::<PathBuf>::new());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-2094eo th-2dk9l7: removing service paths is shown safe
    /// only by a read after it with the unit still stopped and its
    /// `InactiveExitTimestampMonotonic` unchanged.
    #[test]
    fn no_start_between_needs_the_unit_stopped_with_the_same_timestamp() {
        let at = |state: &str, t: Option<u64>| UnitRead {
            inactive_exit: t,
            ..read(state, false)
        };
        let before = at("inactive", Some(100));
        assert!(no_start_between(
            Some(&before),
            Some(&at("inactive", Some(100)))
        ));
        assert!(no_start_between(
            Some(&before),
            Some(&at("failed", Some(100)))
        ));
        for after in [
            at("inactive", Some(150)),
            at("failed", Some(150)),
            at("active", Some(100)),
            at("activating", Some(150)),
            at("inactive", None),
        ] {
            assert!(!no_start_between(Some(&before), Some(&after)), "{after:?}");
        }
        assert!(!no_start_between(Some(&before), None));
        assert!(!no_start_between(None, Some(&before)));
        assert!(!no_start_between(
            Some(&at("inactive", None)),
            Some(&at("inactive", None))
        ));
    }

    /// bn-2mtc independent review V1: with the unit read stopped, the
    /// restore closes every removal left open, a torn last line's among
    /// them, which then keeps no record; a removal noted after the close is
    /// open again. A list with nothing open gets no line.
    #[test]
    fn a_stopped_unit_closes_every_open_removal_a_torn_one_too() {
        let at = |state: &str, t: Option<u64>| UnitRead {
            inactive_exit: t,
            ..read(state, false)
        };
        let d = std::env::temp_dir().join(format!("playpen-settle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        let mut done = Vec::new();
        std::fs::write(&list, b"format 2\n").expect("the list");
        close_removals(&list, &mut done);
        assert_eq!(
            std::fs::read_to_string(&list).expect("the list"),
            "format 2\n",
            "nothing open, nothing written: {done:?}"
        );
        // Open: a raced line, a removing line never closed, and a torn
        // last line (a restore killed mid-append).
        std::fs::write(
            &list,
            b"format 2\nraced 700 /run/playpen/observer/shared/admit.sock\nremoving 5 /run/playpen/observer\nremoving 9 /sys/fs/bpf/pla",
        )
        .expect("the list");
        let active = at("active", Some(100));
        assert_eq!(open_races_in(&list, Some(&active)).len(), 3);
        close_removals(&list, &mut done);
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(done[0].contains("closed the open removals"), "{done:?}");
        let text = std::fs::read_to_string(&list).expect("the list");
        assert!(
            text.ends_with("/sys/fs/bpf/pla\nsettled\n"),
            "the close is a line of its own after the torn one: {text:?}"
        );
        assert_eq!(open_races_in(&list, Some(&active)), Vec::new());
        assert_eq!(open_races_in(&list, None), Vec::new());
        // A removal after the close is open until a read after it.
        let pins = PathBuf::from("/sys/fs/bpf/playpen");
        assert!(begin_removal(
            &list,
            &pins,
            Some(&at("inactive", Some(100))),
            &mut done
        ));
        assert_eq!(
            open_races_in(&list, Some(&active)),
            vec![(pins.clone(), Race::Unresolved)]
        );
        // Every append after a torn line starts a line of its own.
        std::fs::write(&list, b"format 2\nremoving 9 /sys/fs/bpf/pla").expect("the list");
        append_in(&list, "resolved /x\n").expect("append");
        assert_eq!(
            std::fs::read_to_string(&list).expect("the list"),
            "format 2\nremoving 9 /sys/fs/bpf/pla\nresolved /x\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-2oz8 (review invariant 2): `begin` makes the list, its format line
    /// synced, before the record, and `end` removes the record before the
    /// list. Stopped between the two steps (as a kill there leaves them),
    /// each leaves a list and no record, never a record with no list (which
    /// is refused as lost, th-17snet); the next begin makes that list afresh.
    #[test]
    fn begin_and_end_leave_a_list_without_a_record_never_the_reverse() {
        let d = std::env::temp_dir().join(format!("playpen-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        let record = d.join("pending.json");
        let state = || {
            (
                std::fs::read(&list).ok(),
                std::fs::symlink_metadata(&record).is_ok(),
            )
        };
        // A list an ended qualification left, a line in it.
        std::fs::write(&list, b"format 2\n1 2 /x\n").expect("an old list");
        let mut at = None;
        list_then_record(&list, &d, b"{}", &mut || at = Some(state())).expect("begin's steps");
        assert_eq!(
            at,
            Some((Some(b"format 2\n".to_vec()), false)),
            "begin, between its steps: a fresh list and no record"
        );
        assert_eq!(state(), (Some(b"format 2\n".to_vec()), true));
        let mut at = None;
        record_then_list(&record, &list, &d, &mut || at = Some(state())).expect("end's steps");
        assert_eq!(
            at,
            Some((Some(b"format 2\n".to_vec()), false)),
            "end, between its steps: the list and no record"
        );
        assert_eq!(state(), (None, false));
        // What a kill between end's steps leaves: begun afresh.
        std::fs::write(&list, b"format 2\n1 2 /x\n").expect("the list a kill left");
        list_then_record(&list, &d, b"{}", &mut || {}).expect("begin again");
        assert_eq!(state(), (Some(b"format 2\n".to_vec()), true));
        // And the reverse, a record with no list, is refused.
        std::fs::remove_file(&list).expect("rm the list");
        assert!(list_refused(&list).is_some_and(|l| l.contains("is not there")));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-3jo1: the state directory by lstat. Nothing there is no run; a
    /// directory is free until its lock is held; a link to one, a link that
    /// leads nowhere and a file are refused, named, so that callers refuse
    /// (bn-3jgh: named, no longer read as a qualification running).
    #[test]
    fn running_reads_the_directory_by_lstat() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-running-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let uid = nix::unistd::geteuid().as_raw();
        let dir = d.join("state");
        assert_eq!(running_in(&dir, uid), Ok(false), "nothing there");
        std::fs::create_dir(&dir).expect("the directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(running_in(&dir, uid), Ok(false), "a directory, no lock");
        assert!(!dir.join("lock").exists(), "running_in made the lock");
        let held = lock_in(&dir, uid).expect("the lock");
        assert_eq!(
            running_in(&dir, uid),
            Ok(true),
            "a directory, its lock held"
        );
        // Given back, not only closed (bn-2l0h, as bn-kmq3).
        let Lock { held: file, .. } = held;
        crate::forked_tests::unlock(file);
        assert_eq!(
            running_in(&dir, uid),
            Ok(false),
            "a directory, its lock free"
        );
        let link = d.join("state-link");
        std::os::unix::fs::symlink(&dir, &link).expect("the link");
        let gone = d.join("state-gone");
        std::os::unix::fs::symlink(d.join("not-there"), &gone).expect("the link");
        let file = d.join("state-file");
        std::fs::write(&file, b"").expect("the file");
        for (p, name) in [
            (&link, "a link to a directory"),
            (&gone, "a link that leads nowhere"),
            (&file, "a file"),
        ] {
            let r = running_in(p, uid);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("is not qualify's state directory")),
                "{name}: {r:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-3jgh (independent review F4 of bn-3jo1): only a lock held by
    /// another process is a qualification running. A state directory not
    /// root's 0700 is named, and no lock is made in it; a directory, a link
    /// or a FIFO at the lock is named, not read as one running.
    #[test]
    fn only_a_held_lock_is_a_qualification_running() {
        type Make<'a> = &'a dyn Fn(&Path);
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-running-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let uid = nix::unistd::geteuid().as_raw();
        let state = |name: &str, mode: u32| {
            let s = d.join(name);
            std::fs::create_dir(&s).expect("a state directory");
            std::fs::set_permissions(&s, std::fs::Permissions::from_mode(mode)).expect("chmod");
            s
        };
        let wide = state("wide", 0o755);
        let r = running_in(&wide, uid);
        assert!(
            r.as_ref().is_err_and(|e| e.contains("mode 0755")) && !wide.join("lock").exists(),
            "a 0755 state directory: {r:?}, the lock made {}",
            wide.join("lock").exists()
        );
        // (Another's file at the lock is refused too; not made here: a lib
        // test runs as a user other than root.)
        let at_lock: [(&str, Make); 3] = [
            ("a directory", &|l| std::fs::create_dir(l).expect("mkdir")),
            ("a link", &|l| {
                std::os::unix::fs::symlink("/dev/null", l).expect("the link");
            }),
            ("a FIFO", &|l| {
                nix::unistd::mkfifo(l, nix::sys::stat::Mode::from_bits_truncate(0o600))
                    .expect("fifo");
            }),
        ];
        for (i, (name, make)) in at_lock.into_iter().enumerate() {
            let s = state(&format!("s{i}"), 0o700);
            let lock = s.join("lock");
            make(&lock);
            let r = running_in(&s, uid);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains(&lock.display().to_string())),
                "{name} at the lock: {r:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1uyjza th-17shne: only a regular file of the reader's that
    /// no other can write is a list: another's file, one others can write,
    /// a FIFO (read without waiting for a writer) and a directory are
    /// refused, each named, with a way out by hand.
    #[test]
    fn only_the_reader_s_own_regular_file_is_a_list() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-list-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let uid = nix::unistd::geteuid().as_raw();
        let list = d.join("created");
        std::fs::write(&list, b"format 2\n").expect("the list");
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            list_text_as(&list, uid).as_deref(),
            Ok("format 2\n"),
            "the reader's own"
        );
        let e = list_text_as(&list, uid + 1).expect_err("another's file");
        assert!(
            e.contains("is not a list qualify made: it is a file of UID"),
            "{e}"
        );
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o620)).expect("chmod");
        let e = list_text_as(&list, uid).expect_err("one others can write");
        assert!(e.contains("a file others can write"), "{e}");
        std::fs::remove_file(&list).expect("rm");
        nix::unistd::mkfifo(&list, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .expect("mkfifo");
        let e = list_text_as(&list, uid).expect_err("a FIFO");
        assert!(
            e.contains("not a regular file (type 10000)") && e.contains(RESTORE_COMMAND),
            "{e}"
        );
        std::fs::remove_file(&list).expect("rm");
        std::fs::create_dir(&list).expect("a directory");
        let e = list_text_as(&list, uid).expect_err("a directory");
        assert!(e.contains("it is a directory"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1uyjza th-1xr845: the state directory by lstat. Nothing
    /// there is none; the owner's directory with mode 0700 is its identity;
    /// a link to one, a link that leads nowhere, a file, and a directory of
    /// another mode or owner are refused, each named.
    #[test]
    fn the_state_directory_is_read_by_lstat() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-state-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let uid = nix::unistd::geteuid().as_raw();
        let dir = d.join("state");
        assert_eq!(state_dir_in(&dir, uid), Ok(None), "nothing there");
        std::fs::create_dir(&dir).expect("the directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let m = std::fs::symlink_metadata(&dir).expect("lstat");
        assert_eq!(
            state_dir_in(&dir, uid),
            Ok(Some((m.dev(), m.ino()))),
            "the directory"
        );
        let e = state_dir_in(&dir, uid + 1).expect_err("another's");
        assert!(
            e.contains("is not a directory of root's with mode 0700"),
            "{e}"
        );
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let e = state_dir_in(&dir, uid).expect_err("mode 0755");
        assert!(e.contains("mode 0755"), "{e}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let link = d.join("state-link");
        std::os::unix::fs::symlink(&dir, &link).expect("the link");
        let gone = d.join("state-gone");
        std::os::unix::fs::symlink(d.join("not-there"), &gone).expect("the link");
        let file = d.join("state-file");
        std::fs::write(&file, b"").expect("the file");
        for p in [&link, &gone, &file] {
            let e = state_dir_in(p, uid).expect_err("not the directory");
            assert!(e.contains("is not qualify's state directory"), "{e}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-3jo1: a state directory that is not one is named for what it is,
    /// with a way out by hand, not taken for a qualification running.
    #[test]
    fn a_state_directory_that_is_not_one_is_named() {
        let d = std::env::temp_dir().join(format!("playpen-not-ours-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let dir = d.join("state");
        assert_eq!(dir_not_ours_in(&dir), None, "nothing there");
        std::fs::create_dir(&dir).expect("the directory");
        assert_eq!(dir_not_ours_in(&dir), None, "a directory");
        let link = d.join("state-link");
        std::os::unix::fs::symlink(&dir, &link).expect("the link");
        let gone = d.join("state-gone");
        std::os::unix::fs::symlink(d.join("not-there"), &gone).expect("the link");
        let file = d.join("state-file");
        std::fs::write(&file, b"").expect("the file");
        for (p, what) in [
            (&link, format!("a link to {};", dir.display())),
            (&gone, "which is not there".to_owned()),
            (&file, "a file of UID".to_owned()),
        ] {
            let why = dir_not_ours_in(p).unwrap_or_else(|| panic!("{} not named", p.display()));
            assert!(
                why.contains(&what)
                    && why.contains("is not qualify's state directory")
                    && why.contains("by hand")
                    && why.contains("no qualification is known to run")
                    && !why.contains("is running"),
                "{why}"
            );
            assert!(
                running_in(p, nix::unistd::geteuid().as_raw()).is_err(),
                "{} is refused, not free",
                p.display()
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-3jo1: whether a removal is noted reads the record by lstat: none
    /// when nothing is there, noted for a regular file of the owner's, and
    /// refused for a link (to a record or leading nowhere) or a directory.
    #[test]
    fn a_removal_is_noted_only_beside_a_record() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-noted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let uid = nix::unistd::geteuid().as_raw();
        let dir = d.join("state");
        assert_eq!(record_noted_in(&dir, uid), Ok(false), "no state directory");
        std::fs::create_dir(&dir).expect("the state directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let record = dir.join("pending.json");
        assert_eq!(record_noted_in(&dir, uid), Ok(false), "nothing there");
        std::fs::write(&record, b"{}").expect("the record");
        assert_eq!(record_noted_in(&dir, uid), Ok(true), "a record");
        // Review cr-1uyjza th-21h96v: the state directory behind a link.
        let link_dir = d.join("state-link");
        std::os::unix::fs::symlink(&dir, &link_dir).expect("the link");
        let gone_dir = d.join("state-gone");
        std::os::unix::fs::symlink(d.join("not-there"), &gone_dir).expect("the link");
        for p in [&link_dir, &gone_dir] {
            let e = record_noted_in(p, uid).expect_err("a link at the state directory");
            assert!(e.contains("is not qualify's state directory"), "{e}");
        }
        std::fs::remove_file(&record).expect("rm");
        let elsewhere = d.join("elsewhere.json");
        std::fs::write(&elsewhere, b"{}").expect("a record elsewhere");
        let at_record: [(&str, &dyn Fn()); 3] = [
            ("a link to a record", &|| {
                std::os::unix::fs::symlink(&elsewhere, &record).expect("the link");
            }),
            ("a link that leads nowhere", &|| {
                std::os::unix::fs::symlink(d.join("not-there"), &record).expect("the link");
            }),
            ("a directory", &|| {
                std::fs::create_dir(&record).expect("the directory");
            }),
        ];
        for (name, make) in at_record {
            make();
            let e = record_noted_in(&dir, uid).expect_err(name);
            assert!(e.contains("is not a record qualify made"), "{name}: {e}");
            let _ = std::fs::remove_file(&record).or_else(|_| std::fs::remove_dir(&record));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-1uyjza th-2x40lm: the record is looked for in the state
    /// directory checked, and before none is said that directory is checked
    /// again: one put in its place meanwhile is refused, not read as empty.
    #[test]
    fn no_record_is_said_only_of_the_directory_checked() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("playpen-bound-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let uid = nix::unistd::geteuid().as_raw();
        let dir = d.join("state");
        let make = |p: &Path| {
            std::fs::create_dir(p).expect("a state directory");
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        };
        make(&dir);
        std::fs::write(dir.join("pending.json"), b"{}").expect("the record");
        assert!(
            record_entry_in(&dir, uid, &mut || {}).is_ok_and(|m| m.is_some()),
            "the record"
        );
        // Between the check and the look: the directory with its record moved
        // aside, an empty one of the same owner and mode in its place.
        let moved = d.join("state.moved");
        let e = record_entry_in(&dir, uid, &mut || {
            std::fs::rename(&dir, &moved).expect("move the directory aside");
            make(&dir);
        })
        .expect_err("a directory put in its place");
        assert!(
            e.contains("changed while") && e.contains(RESTORE_COMMAND),
            "{e}"
        );
        assert_eq!(
            record_entry_in(&dir, uid, &mut || {}).map(|m| m.is_some()),
            Ok(false),
            "empty"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-3jo1: a link at the list, one that leads nowhere or one to a list
    /// of this format, is neither an empty list nor the list it leads to:
    /// refused by every reader, with a way out by hand.
    #[test]
    fn a_link_at_the_list_is_refused() {
        let d = std::env::temp_dir().join(format!("playpen-list-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        let target = d.join("created.real");
        std::fs::write(&target, b"format 2\n").expect("the list it leads to");
        for to in [d.join("created.gone"), target.clone()] {
            std::os::unix::fs::symlink(&to, &list).expect("the link");
            let e = list_text(&list).expect_err("a link at the list is refused");
            assert!(
                e.contains("is not a list qualify made") && e.contains(RESTORE_COMMAND),
                "{e}"
            );
            assert_eq!(list_refused(&list).as_deref(), Some(e.as_str()));
            assert!(super::listed_in(&list).is_err() && super::open_intents_in(&list).is_err());
            std::fs::remove_file(&list).expect("remove the link");
        }
        std::fs::remove_file(&target).expect("remove the list it leads to");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-2mtc independent review V4 and review cr-2094eo th-15363o: a list
    /// whose first line names a format newer than this playpen reads, one
    /// whose format line it cannot read, one that is not UTF-8 (after a
    /// newer head or a known one) and one that cannot be read are refused,
    /// saying so, and so is no list at all with the record there
    /// (th-17snet), and one whose first line is not a format line (bn-2oz8,
    /// R2-2); one of this format or format 1 named, with a torn line, or
    /// with a character cut off at its very end (a torn write) is read. A
    /// refusal of a list no other playpen reads says how to go on by hand
    /// (R2-1), and every reader returns it, not an empty list (invariant 1).
    #[test]
    fn a_list_not_read_keeps_the_record() {
        let d = std::env::temp_dir().join(format!("playpen-format-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        assert_eq!(list_text(&list), Ok(String::new()), "no list");
        let line = list_refused(&list).expect("no list, with the record there (th-17snet)");
        assert!(
            line.contains("is not there")
                && line.contains("format 2")
                && line.contains(RESTORE_COMMAND),
            "{line}"
        );
        let read: [(&[u8], &str); 3] = [
            (b"format 1\n", "format 1\n"),
            (b"format 2\nremov", "format 2\nremov"),
            (
                b"format 2\n1 2 /r\xc3\xa9\n3 4 /\xc3",
                "format 2\n1 2 /r\u{e9}\n3 4 /",
            ),
        ];
        for (bytes, want) in read {
            std::fs::write(&list, bytes).expect("the list");
            assert_eq!(list_text(&list).as_deref(), Ok(want), "{bytes:?}");
            assert_eq!(list_refused(&list), None, "{bytes:?}");
        }
        let headless = "does not begin with a format line";
        let refused: [(&[u8], &str); 12] = [
            (b"", headless),
            (b"1 2 /x\n", headless),
            (b"format \n", headless),
            (b"format\n1 2 /x\n", headless),
            (b"1 2 /x\nformat 3\n", headless),
            (b"format 3\n", "is of format 3, newer"),
            (b"format 10\nsomething new /x\n", "is of format 10, newer"),
            (b"format 99999999999\n", "is of format 99999999999, newer"),
            (
                b"format 3x\n1 2 /x\n",
                "has a format line this playpen does not read",
            ),
            (b"format 3\n1 2 /x\xff\n5 6 /y\n", "is of format 3, newer"),
            (
                b"format 2\n1 2 /x\xff\n5 6 /y\n",
                "byte 15 of 24 is not UTF-8",
            ),
            (b"1 2 /x\n\xff\xfe\n", headless),
        ];
        for (bytes, want) in refused {
            std::fs::write(&list, bytes).expect("the list");
            let line = list_refused(&list).unwrap_or_else(|| panic!("read: {bytes:?}"));
            assert!(
                line.contains(want)
                    && line.contains(RESTORE_COMMAND)
                    && line.contains("nothing was restored"),
                "{bytes:?}: {line}"
            );
            // One no other playpen reads: the way out by hand (R2-1), not
            // another playpen or a list to put back.
            if want == headless || want.contains("not UTF-8") {
                let fix = if want == headless {
                    "put the line `format 2` before its lines"
                } else {
                    "write the line `format 2` alone"
                };
                assert!(
                    line.contains("check by hand")
                        && line.contains(fix)
                        && !line.contains("put back the list")
                        && !line.contains("the playpen that ran"),
                    "{bytes:?}: {line}"
                );
            }
            assert_eq!(
                super::open_intents_in(&list),
                Err(line.clone()),
                "{bytes:?}"
            );
            assert_eq!(super::listed_in(&list), Err(line.clone()), "{bytes:?}");
            assert_eq!(super::open_races_in(&list, None), Err(line), "{bytes:?}");
        }
        std::fs::remove_file(&list).expect("rm");
        std::fs::create_dir(&list).expect("a directory at the list");
        let line = list_refused(&list).expect("a directory at the list");
        assert!(
            line.contains("is not a list qualify made: it is a directory"),
            "{line}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Review cr-2094eo th-2dk9l7 and th-v6tij4: a removal is noted before
    /// it is made, and stays open (keeping the record) until a read after it
    /// ends it: safe, it closes; raced, it stays open until the unit is down
    /// or restarted since; never ended (the restore killed, or its note
    /// failing), it stays open until the unit is read down. With no list,
    /// nothing is removed.
    #[test]
    fn a_removal_is_noted_first_and_closes_only_on_a_read_after_it() {
        let at = |state: &str, t: Option<u64>| UnitRead {
            inactive_exit: t,
            ..read(state, false)
        };
        let before = at("inactive", Some(100));
        let d = std::env::temp_dir().join(format!("playpen-raced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).expect("mkdir");
        let list = d.join("created");
        let pins = PathBuf::from("/sys/fs/bpf/playpen");
        let mut done = Vec::new();
        // No list: refused, nothing noted.
        assert!(!begin_removal(&list, &pins, Some(&before), &mut done));
        assert_eq!(done.len(), 1, "{done:?}");
        std::fs::write(&list, b"format 2\n").expect("the list");
        let open = |u: Option<&UnitRead>| open_races_in(&list, u);
        let none: Vec<(PathBuf, Race)> = Vec::new();
        // Noted, and nothing after it: open until the unit is read down,
        // whatever its timestamp says.
        assert!(begin_removal(&list, &pins, Some(&before), &mut done));
        for u in [
            Some(at("active", Some(150))),
            Some(at("active", Some(10_000))),
            Some(at("activating", Some(150))),
            None,
        ] {
            assert_eq!(
                open(u.as_ref()),
                vec![(pins.clone(), Race::Unresolved)],
                "{u:?}"
            );
        }
        assert_eq!(open(Some(&at("inactive", Some(150)))), none);
        assert_eq!(open(Some(&at("failed", Some(150)))), none);
        // A read after it with no start between: closed.
        check_no_start_between(
            &list,
            Some(&before),
            Some(&at("inactive", Some(100))),
            std::slice::from_ref(&pins),
            &mut done,
        );
        assert_eq!(open(Some(&at("active", Some(150)))), none);
        // Again, and a start began: raced, open until a restart or down.
        assert!(begin_removal(&list, &pins, Some(&before), &mut done));
        let said = done.len();
        check_no_start_between(
            &list,
            Some(&before),
            Some(&at("active", Some(150))),
            std::slice::from_ref(&pins),
            &mut done,
        );
        assert_eq!(done.len(), said + 1, "{done:?}");
        assert!(done[said].contains("systemctl restart"), "{done:?}");
        let raced = vec![(pins.clone(), Race::Raced)];
        assert_eq!(open(Some(&at("active", Some(150)))), raced);
        assert_eq!(open(Some(&at("active", None))), raced);
        assert_eq!(open(None), raced);
        assert_eq!(open(Some(&at("active", Some(151)))), none);
        assert_eq!(open(Some(&at("inactive", Some(150)))), none);
        // A raced timestamp not known: open until the unit is down.
        std::fs::write(&list, b"format 2\n").expect("the list");
        assert!(begin_removal(&list, &pins, Some(&before), &mut done));
        check_no_start_between(
            &list,
            Some(&before),
            None,
            std::slice::from_ref(&pins),
            &mut done,
        );
        assert_eq!(
            open(Some(&at("active", Some(10_000)))),
            vec![(pins.clone(), Race::Raced)]
        );
        assert_eq!(open(Some(&at("inactive", Some(10_000)))), none);
        // The outcome cannot be noted (the list gone): the removal noted
        // before stays open, as it would after a kill.
        std::fs::write(&list, b"format 2\n").expect("the list");
        assert!(begin_removal(&list, &pins, Some(&before), &mut done));
        let kept = std::fs::read(&list).expect("the list");
        std::fs::remove_file(&list).expect("remove the list");
        let said = done.len();
        check_no_start_between(
            &list,
            Some(&before),
            Some(&at("inactive", Some(100))),
            std::slice::from_ref(&pins),
            &mut done,
        );
        assert_eq!(done.len(), said + 1, "{done:?}");
        std::fs::write(&list, kept).expect("the list as it was");
        assert_eq!(
            open(Some(&at("active", Some(150)))),
            vec![(pins, Race::Unresolved)]
        );
        // Neither intents nor identities read these lines.
        assert_eq!(open_intents_in(&list), Vec::<PathBuf>::new());
        assert_eq!(listed_in(&list), Vec::<PathBuf>::new());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// bn-2mtc: only entries directly in a [`LEFTOVERS`] directory with
    /// its prefix are the suite's by name.
    #[test]
    fn suite_names_are_the_leftover_prefixes_only() {
        assert!(suite_named(Path::new("/run/observed-qualify.ab")));
        assert!(suite_named(Path::new("/etc/playpen-qualify-link.x")));
        assert!(!suite_named(Path::new("/run/playpen")));
        assert!(!suite_named(Path::new("/sys/fs/bpf/playpen")));
        assert!(!suite_named(Path::new("/run/x/observed-qualify.ab")));
        // qualify's own file is no service path (the full guest_qualify
        // run at 672a01d2 kept every record for it with the unit active).
        assert!(!at_a_service_path(Path::new(LAST_START)));
        assert!(!at_a_service_path(Path::new("/run/observed-qualify.ab")));
        assert!(at_a_service_path(Path::new("/sys/fs/bpf/playpen")));
        assert!(at_a_service_path(Path::new("/run/playpen/shared")));
    }

    /// Review cr-1qsxld th-3qctbt: a unit down is left to the operator only
    /// when the restore tried to start it.
    #[test]
    fn a_unit_down_no_restore_tried_to_start_keeps_the_record() {
        let down = Left {
            owned: Vec::new(),
            unit_down: Some("inactive".into()),
        };
        let tried = held_unless_tried(down.clone(), true);
        assert_eq!(tried, down);
        let skipped = held_unless_tried(down, false);
        assert_eq!(skipped.unit_down, None);
        assert_eq!(skipped.owned.len(), 1, "{skipped:?}");
        assert!(skipped.owned[0].contains("no sign that systemd ran or answered a start"));
        let as_found = Left::default();
        assert_eq!(held_unless_tried(as_found.clone(), false), as_found);
    }

    /// bn-2mtc (R2 of bn-3fmi's review): a start systemd answered without
    /// running it counts, said as how: masked or with no unit file, an
    /// assertion or a condition tested again, each only with systemd's own
    /// reply to this start saying so (review cr-2094eo th-1p5b7x: a unit
    /// already masked, with a start that failed before it reached systemd,
    /// is no answer). A timestamp that did not grow, or that a read did not
    /// give, is no sign.
    #[test]
    fn a_start_systemd_answered_without_running_counts_and_says_how() {
        let before = answer_before();
        let [masked, missing, asserted, skipped, bus, unrun] = replies();
        let without = |a: &UnitRead, r: &Reply| match systemd_answered(&before, Some(a), r) {
            Some(Answer::Without(how)) => how,
            other => panic!("{other:?} for {a:?} {r:?}"),
        };
        for (load, r) in [("masked", &masked), ("not-found", &missing)] {
            let a = UnitRead {
                load_state: Some(load.into()),
                ..before.clone()
            };
            assert!(without(&a, r).contains(&format!("LoadState={load}")));
            // Masked before and after, with a start that never reached
            // systemd, or with the other kind's reply: no answer.
            for other in [&bus, &unrun, &skipped, &asserted] {
                assert_eq!(
                    systemd_answered(&a, Some(&a), other),
                    None,
                    "{load} {other:?}"
                );
            }
            let wrong = if load == "masked" { &missing } else { &masked };
            assert_eq!(systemd_answered(&a, Some(&a), wrong), None, "{load}");
            // The message with exit 0 is no refusal.
            let zero = Reply {
                code: Some(0),
                ..r.clone()
            };
            assert_eq!(systemd_answered(&a, Some(&a), &zero), None, "{load}");
        }
        let cond = UnitRead {
            condition: (Some(20), Some("no".into())),
            ..before.clone()
        };
        assert!(without(&cond, &skipped).contains("ConditionResult=no"));
        for other in [&bus, &unrun, &asserted, &masked] {
            assert_eq!(
                systemd_answered(&before, Some(&cond), other),
                None,
                "{other:?}"
            );
        }
        let assert = UnitRead {
            condition: (Some(20), Some("yes".into())),
            assertion: (Some(20), Some("no".into())),
            ..before.clone()
        };
        assert!(without(&assert, &asserted).contains("AssertResult=no"));
        // A grown assertion timestamp with a start that failed locally: the
        // condition's growth is no answer either, since the start did not
        // exit 0.
        for other in [&bus, &unrun, &masked] {
            assert_eq!(
                systemd_answered(&before, Some(&assert), other),
                None,
                "{other:?}"
            );
        }
    }

    /// The unit read before a start, for the answer tests.
    fn answer_before() -> UnitRead {
        UnitRead {
            inactive_exit: Some(100),
            condition: (Some(10), Some("yes".into())),
            assertion: (Some(10), Some("yes".into())),
            load_state: Some("loaded".into()),
            ..read("inactive", false)
        }
    }

    /// Replies to a start: masked, not found, an assertion failed, skipped
    /// (exit 0), a bus failure before systemd, and a start that did not run.
    fn replies() -> [Reply; 6] {
        let reply = |code: Option<i32>, stderr: &str| Reply {
            code,
            stderr: stderr.into(),
        };
        [
            reply(
                Some(1),
                "Failed to start playpen-observer.service: Unit playpen-observer.service is masked.",
            ),
            reply(
                Some(5),
                "Failed to start playpen-observer.service: Unit playpen-observer.service not found.",
            ),
            reply(
                Some(1),
                "Assertion failed on job for playpen-observer.service.",
            ),
            reply(Some(0), ""),
            reply(
                Some(1),
                "Failed to connect to bus: No such file or directory",
            ),
            reply(None, ""),
        ]
    }

    /// bn-2mtc: what did not move, a timestamp either read omits or one
    /// that went back is no answer, whatever the reply; a start systemd ran
    /// is one whatever the reply.
    #[test]
    fn no_answer_without_a_grown_timestamp_and_ran_whatever_the_reply() {
        let before = answer_before();
        let [masked, missing, asserted, skipped, bus, unrun] = replies();
        // Nothing moved; a timestamp gone; one that went back.
        for r in [&masked, &missing, &asserted, &skipped] {
            assert_eq!(systemd_answered(&before, Some(&before), r), None, "{r:?}");
        }
        for (c, a) in [(None, Some(20)), (Some(20), None)] {
            let gone = UnitRead {
                condition: (c, Some("no".into())),
                assertion: (a, Some("no".into())),
                ..before.clone()
            };
            let none_before = UnitRead {
                condition: (None, None),
                assertion: (None, None),
                ..before.clone()
            };
            for r in [&asserted, &skipped] {
                assert_eq!(
                    systemd_answered(&none_before, Some(&gone), r),
                    None,
                    "{gone:?}"
                );
            }
        }
        let back = UnitRead {
            condition: (Some(5), Some("no".into())),
            ..before.clone()
        };
        assert_eq!(systemd_answered(&before, Some(&back), &skipped), None);
        // Loaded or another load state is no answer of its own.
        let bad = UnitRead {
            load_state: Some("bad-setting".into()),
            ..before.clone()
        };
        assert_eq!(systemd_answered(&before, Some(&bad), &masked), None);
        // An unread after is none.
        assert_eq!(systemd_answered(&before, None, &skipped), None);
        // A start it ran is Ran, whatever else moved or was replied.
        let ran = UnitRead {
            inactive_exit: Some(200),
            condition: (Some(20), Some("no".into())),
            ..before.clone()
        };
        for r in [&bus, &unrun, &skipped] {
            assert_eq!(systemd_answered(&before, Some(&ran), r), Some(Answer::Ran));
        }
        // Parsed from `systemctl show`.
        let u = parse_show(
            true,
            "ActiveState=inactive\nControlGroup=\nLoadState=masked\nConditionTimestampMonotonic=7\nConditionResult=no\nAssertTimestampMonotonic=8\nAssertResult=yes\n",
        )
        .expect("parsed");
        assert_eq!(u.load_state.as_deref(), Some("masked"));
        assert_eq!(u.condition, (Some(7), Some("no".into())));
        assert_eq!(u.assertion, (Some(8), Some("yes".into())));
        let u = parse_show(
            true,
            "ActiveState=inactive\nControlGroup=\nLoadState=\nConditionTimestampMonotonic=\nConditionResult=\n",
        )
        .expect("parsed");
        assert_eq!(
            (u.load_state, u.condition, u.assertion),
            (None, (None, None), (None, None))
        );
    }

    /// Review cr-1qsxld th-13smje: a start counts only when systemd ran it.
    #[test]
    fn a_start_counts_only_when_the_unit_left_inactive_again_or_runs() {
        let at = |state: &str, t: Option<u64>| UnitRead {
            inactive_exit: t,
            ..read(state, false)
        };
        let before = at("inactive", Some(100));
        assert!(counts(&before, Some(&at("failed", Some(200)))));
        assert!(counts(&before, Some(&at("active", Some(100)))));
        assert!(!counts(&before, Some(&at("inactive", Some(100)))));
        assert!(!counts(&before, Some(&at("failed", None))));
        assert!(!counts(&before, Some(&at("failed", Some(0)))));
        assert!(!counts(&before, Some(&at("failed", Some(50)))));
        assert!(!counts(&before, None));
        // Review cr-1qsxld th-2rjclv: a timestamp the before read did not
        // give is no sign of a start.
        assert!(!counts(&at("inactive", None), Some(&at("failed", Some(5)))));
        assert!(counts(
            &at("inactive", Some(0)),
            Some(&at("failed", Some(5)))
        ));
        assert_eq!(
            parse_show(
                true,
                "ActiveState=failed\nControlGroup=\nInactiveExitTimestampMonotonic=42\n"
            )
            .and_then(|u| u.inactive_exit),
            Some(42)
        );
        for bad in ["", "x", "-1", "4 2"] {
            assert_eq!(
                parse_show(
                    true,
                    &format!(
                        "ActiveState=failed\nControlGroup=\nInactiveExitTimestampMonotonic={bad}\n"
                    )
                )
                .and_then(|u| u.inactive_exit),
                None,
                "{bad:?}"
            );
        }
    }

    /// Review cr-1qsxld th-18h0z0: only a show that exited 0 with both
    /// fields is read.
    #[test]
    fn a_show_that_failed_or_lacks_a_field_is_not_read() {
        let full = "ActiveState=failed\nControlGroup=\n";
        assert_eq!(parse_show(true, full), Some(read("failed", false)));
        assert_eq!(parse_show(false, full), None);
        assert_eq!(parse_show(true, ""), None);
        assert_eq!(parse_show(true, "ActiveState=failed\n"), None);
        assert_eq!(parse_show(true, "ControlGroup=\n"), None);
        assert_eq!(parse_show(true, "ActiveState=\nControlGroup=\n"), None);
        assert_eq!(
            parse_show(true, "ActiveState=active\nControlGroup=x\n"),
            None
        );
        assert_eq!(
            parse_show(true, "ActiveState=active\nControlGroup=/system.slice/u\n"),
            Some(read("active", true))
        );
    }

    #[test]
    fn the_unit_down_message_names_the_record_s_removal_and_how_to_start_the_unit() {
        let said = unit_down_said("failed");
        assert!(said.contains(&format!("removed {RECORD}")), "{said}");
        assert!(said.contains(&format!("systemctl start {UNIT}")), "{said}");
        assert!(said.contains("is failed"), "{said}");
        assert_eq!(Outcome::UnitDown.record(), "removed");
        assert_eq!(Outcome::Kept.record(), "kept");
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
