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
//!    stops admitting at once and keeps observing until every run it
//!    admitted has ended (the stop policy of bn-j1by), and the new binary
//!    starts then. Each start loads a sensor of its own with a new epoch.
//!
//! `playpen observer uninstall` refuses while a run's journal is open
//! (no `CLOSE` and no `EPOCHLOST`): the service observes each run until it
//! ends, and a run a crash left open is reconciled (made `EPOCHLOST`) only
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

use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::AsRawFd as _;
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
    /// Why it counts as open, in a few words.
    pub why: String,
    /// Whether its journal could be read. One that cannot be read is open
    /// for good: the service's recovery cannot reconcile it either (it
    /// logs `RECOVER-UNREADABLE`).
    pub readable: bool,
}

/// The runs of the journal directory `dir` that are open.
///
/// A run is open when its journal's last record is not `CLOSE` and it
/// holds no `EPOCHLOST` (a later start
/// marks every run an earlier one left open `EPOCHLOST`). A journal that
/// cannot be read counts as open; it is read as root reads the
/// service's files, without following a link or blocking on a FIFO and up
/// to the evaluator's size bound (`evaluate::read_file`; review
/// cr-1xkapb). A directory that does not exist has none.
///
/// # Errors
///
/// When the directory cannot be listed.
pub fn open_runs(dir: &Path) -> io::Result<Vec<OpenRun>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e?;
        let name = e.file_name();
        let Some(run) = name
            .to_str()
            .and_then(|n| n.strip_prefix("run-"))
            .and_then(|n| n.strip_suffix(".journal"))
            .filter(|h| h.len() == 16)
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .map(RunId)
        else {
            continue;
        };
        match super::evaluate::read_file(&e.path()) {
            Ok(bytes) => {
                let scan = journal::scan(&bytes, run);
                let closed = scan.records.last().is_some_and(|r| r.kind == Kind::Close);
                let lost = scan.records.iter().any(|r| r.kind == Kind::EpochLost);
                if !closed && !lost {
                    out.push(OpenRun {
                        run,
                        why: "no CLOSE and no EPOCHLOST".to_owned(),
                        readable: true,
                    });
                }
            }
            Err(errno) => out.push(OpenRun {
                run,
                why: format!(
                    "its journal cannot be read: {}",
                    io::Error::from_raw_os_error(errno)
                ),
                readable: false,
            }),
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

/// Makes `dir` and every missing directory above it as root's with mode
/// 0755, then checks that only root can change it or any directory above.
fn root_dirs(dir: &Path) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut at = dir;
    while std::fs::symlink_metadata(at).is_err() {
        missing.push(at.to_owned());
        at = at
            .parent()
            .ok_or_else(|| format!("{} has no existing directory above it", dir.display()))?;
    }
    for d in missing.iter().rev() {
        std::fs::create_dir(d).map_err(|e| format!("{}: mkdir: {e}", d.display()))?;
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("{}: chmod: {e}", d.display()))?;
    }
    ancestors_guarded(&dir.join("x"))
}

/// Writes `text` to `path` (root's, `mode`) whole or not at all: a new
/// temporary file beside it, synced, renamed into place, and the directory
/// synced. The directories above are made as root's, 0755, when missing,
/// and must be changeable by root only.
fn put(path: &Path, text: &str, mode: u32) -> Result<(), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    root_dirs(dir)?;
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
    f.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(|e| fail("chmod", &e))?;
    f.write_all(text.as_bytes())
        .map_err(|e| fail("write", &e))?;
    f.sync_all().map_err(|e| fail("fsync", &e))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: rename: {e}", path.display()))?;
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

/// The record of the directories install made for the installed files
/// (the unit's, sysusers', tmpfiles' and the configuration's), which
/// uninstall removes again (review: B1, N5).
pub const MADE_FILE: &str = "/etc/playpen/observer.made";

/// The record, in the state directory, of the directories install made
/// above the state and the status directory, which `--purge` removes.
///
/// It is kept with the evidence, so a `--purge` after an uninstall that
/// kept the evidence finds it.
pub const MADE_ABOVE: &str = "made-above";

/// [`MADE_ABOVE`]'s temporary name while it is written.
const MADE_ABOVE_NEW: &str = ".made-above.playpen-new";

/// The most a record of made directories holds.
const MAX_MADE: u64 = 64 * 1024;

/// A directory install made: its path and its identity when made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Made {
    /// Its device.
    pub dev: u64,
    /// Its inode.
    pub ino: u64,
    /// Its path.
    pub path: PathBuf,
}

/// `target` and the directories above it that do not exist, deepest
/// first: what making `target` makes.
#[must_use]
pub fn missing_dirs(target: &Path) -> Vec<PathBuf> {
    target
        .ancestors()
        .take_while(|a| {
            matches!(std::fs::symlink_metadata(a), Err(e) if e.kind() == io::ErrorKind::NotFound)
        })
        .map(Path::to_path_buf)
        .collect()
}

/// Those of `missing` (from [`missing_dirs`] before a change) that are
/// real directories now, with their identity.
#[must_use]
pub fn made_now(missing: &[PathBuf]) -> Vec<Made> {
    missing
        .iter()
        .filter_map(|p| {
            let m = std::fs::symlink_metadata(p).ok()?;
            m.file_type().is_dir().then(|| Made {
                dev: m.dev(),
                ino: m.ino(),
                path: p.clone(),
            })
        })
        .collect()
}

/// The text of a record of made directories: one `DEV INO PATH` line each.
#[must_use]
pub fn made_text(made: &[Made]) -> String {
    made.iter().fold(String::new(), |mut out, m| {
        use std::fmt::Write as _;
        let _ = writeln!(out, "{} {} {}", m.dev, m.ino, m.path.display());
        out
    })
}

/// The record at `path`, a file of `owner`'s (root's) ([`read_owned`]).
///
/// One that is missing, unreadable or malformed holds nothing: then no
/// directory is removed, which keeps a directory rather than removing one
/// install did not make.
#[must_use]
pub fn read_made(path: &Path, owner: u32) -> Vec<Made> {
    let Ok(Some(bytes)) = read_owned(path, owner, MAX_MADE) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let mut f = line.splitn(3, ' ');
        let (Some(dev), Some(ino), Some(p)) = (f.next(), f.next(), f.next()) else {
            return Vec::new();
        };
        let (Ok(dev), Ok(ino)) = (dev.parse(), ino.parse()) else {
            return Vec::new();
        };
        let path = PathBuf::from(p);
        if !path.is_absolute() || path == Path::new("/") {
            return Vec::new();
        }
        out.push(Made { dev, ino, path });
    }
    out
}

/// Whether `m` is still the directory install made: a real directory with
/// the same identity at the same path.
fn still_made(m: &Made) -> bool {
    std::fs::symlink_metadata(&m.path)
        .is_ok_and(|x| x.file_type().is_dir() && x.dev() == m.dev && x.ino() == m.ino)
}

/// Writes the record at `path`: what it holds that is still made
/// ([`still_made`]), and `new`.
fn record_made(path: &Path, new: Vec<Made>) -> Result<(), String> {
    let mut all: Vec<Made> = read_made(path, 0).into_iter().filter(still_made).collect();
    for m in new {
        if !all.iter().any(|a| a.path == m.path) {
            all.push(m);
        }
    }
    put(path, &made_text(&all), 0o644)
}

/// Removes the directories of `made` that are still the ones install made
/// ([`still_made`]) and empty, deepest first; the paths removed.
fn remove_made(made: &[Made]) -> Vec<String> {
    let mut v: Vec<&Made> = made.iter().collect();
    v.sort_by_key(|m| std::cmp::Reverse(m.path.components().count()));
    v.into_iter()
        .filter(|m| still_made(m) && std::fs::remove_dir(&m.path).is_ok())
        .map(|m| m.path.display().to_string())
        .collect()
}

/// Why `p` (`what`) cannot be written into the tmpfiles file, if it cannot.
///
/// `systemd-tmpfiles` splits a line at white space, expands `%`
/// specifiers and reads `\` escapes and quotes, so a path holding any of
/// them would make another directory than the configuration names (review:
/// N1). Only letters, digits and `/ . _ - + @ : , =` are accepted.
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
/// ([`ancestors_guarded`]); what is missing below it is made by root.
fn evidence_ancestors_guarded(state: &Path, status: &Path) -> Result<(), String> {
    for d in [state, status] {
        let up = d.parent().unwrap_or_else(|| Path::new("/"));
        ancestors_guarded(&nearest_existing(up).join("x"))
            .map_err(|e| format!("a directory above {}: {e}", d.display()))?;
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
    if id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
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
        let mut b = [0_u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| io::Read::read_exact(&mut f, &mut b))
            .map_err(|e| failed(format!("/dev/urandom: {e}")))?;
        b.iter().fold(String::new(), |mut out, x| {
            use std::fmt::Write as _;
            let _ = write!(out, "{x:02x}");
            out
        })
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
            Err(e) => return Err(unknown(format!("{}: {e}. {mount}", dir.display()))),
        }
    }
    let state_id = cfg.state_dir.join(EVIDENCE_ID);
    let Some(want) = read_evidence_id(Path::new(EVIDENCE_FILE), 0).map_err(unknown)? else {
        return Err(unknown(format!(
            "{EVIDENCE_FILE} is missing, so {} and {} cannot be told from directories made in their place. {mount}; if both are the installed ones and only the record was lost, restore it from the state directory as root (install -m 0644 -o root -g root {} {EVIDENCE_FILE}) and try again",
            cfg.state_dir.display(),
            cfg.status_dir.display(),
            state_id.display()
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
            "moving the journals from {} and the status log from {} needs a stopped service: {why}; stop it (systemctl stop {UNIT}, which waits for its runs to end), then install again; nothing was changed",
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
    let open = open_runs(&dir).map_err(|e| refused(format!("{}: {e}", dir.display())))?;
    if open.is_empty() {
        return Ok((Some(lock), Some(id)));
    }
    Err(refused(format!(
        "the installed configuration keeps the journals in {} and the status log in {}; {} run(s) open there ({}) would never be reconciled from {} and {}. Install with the installed directories, let the runs end (a run a killed service left open is reconciled by starting it once), then move them; nothing was changed",
        old.state_dir.display(),
        old.status_dir.display(),
        open.len(),
        open.iter()
            .map(|o| format!("run-{}.journal", o.run))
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
    // Before any change to the host (review: S1), and what the change
    // makes, so that uninstall removes only that (review: B1, N5).
    let mut made_for_files = Vec::new();
    for f in [CONFIG, UNIT_FILE, SYSUSERS_FILE, TMPFILES_FILE] {
        let dir = Path::new(f).parent().unwrap_or_else(|| Path::new("/"));
        ancestors_guarded(&nearest_existing(dir).join("x"))
            .map_err(|e| refused(format!("{f}: {e}")))?;
        made_for_files.extend(missing_dirs(dir));
    }
    evidence_ancestors_guarded(&opts.state_dir, &opts.status_dir)
        .map_err(|e| refused(format!("{e}; nothing was changed")))?;
    let mut made_above = Vec::new();
    for d in [&opts.state_dir, &opts.status_dir] {
        made_above.extend(missing_dirs(d.parent().unwrap_or_else(|| Path::new("/"))));
    }
    let (moving, installed) = evidence_stays_reconciled(&draft)?;
    two_durable_filesystems(&opts.state_dir, &opts.status_dir)?;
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
    put(Path::new(TMPFILES_FILE), &tmpfiles_text(&cfg), 0o644).map_err(failed)?;
    run_tool(TMPFILES, &["--create", TMPFILES_FILE]).map_err(failed)?;
    // The evidence ID before the configuration: an installed configuration
    // always has its state directory's ID at EVIDENCE_FILE.
    mark_evidence(&cfg, installed)?;
    record_made(&cfg.state_dir.join(MADE_ABOVE), made_now(&made_above)).map_err(failed)?;
    put(Path::new(CONFIG), &text, 0o644).map_err(failed)?;
    put(Path::new(UNIT_FILE), UNIT_TEXT, 0o644).map_err(failed)?;
    record_made(Path::new(MADE_FILE), made_now(&made_for_files)).map_err(failed)?;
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
        // The restart's stop waits for every run the service admitted
        // (TimeoutStopSec=infinity): not here.
        run_tool(SYSTEMCTL, &["restart", "--no-block", UNIT]).map_err(failed)?;
        outln!(
            "playpen observer: upgrade: the running service (PID {pid}) stops admitting now and keeps observing until every run it admitted has ended; then {BIN} starts with a new epoch"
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

/// Refuses uninstall while a journal of `journal_dir` is open: before it
/// changes anything, and again (`stopped`) once the service is stopped
/// and the single-instance lock held.
fn no_open_runs(journal_dir: &Path, stopped: bool) -> Result<(), Failed> {
    let open =
        open_runs(journal_dir).map_err(|e| refused(format!("{}: {e}", journal_dir.display())))?;
    if open.is_empty() {
        return Ok(());
    }
    let runs: Vec<String> = open
        .iter()
        .map(|o| format!("run-{}.journal ({})", o.run, o.why))
        .collect();
    let mut advice = Vec::new();
    if open.iter().any(|o| o.readable) {
        advice.push(if stopped {
            format!(
                "Start the service once (systemctl start {UNIT}) to reconcile the runs with no CLOSE (EPOCHLOST, incomplete), then uninstall"
            )
        } else {
            format!(
                "The service observes a run until it ends: end the runs and uninstall again. A run a stopped or crashed service left open is reconciled (EPOCHLOST, incomplete) by the service's next start: start it once (systemctl start {UNIT}), then uninstall"
            )
        });
    }
    if open.iter().any(|o| !o.readable) {
        advice.push(format!(
            "A journal that cannot be read is reconciled by nothing, a start included (its recovery logs RECOVER-UNREADABLE): keep a copy of it as the run's evidence, move it out of {}, then uninstall",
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
    no_open_runs(&journal_dir, false)?;
    runtime_removable(cfg.as_ref())
        .map_err(|why| refused(format!("{why}; nothing was changed")))?;
    let (state, status) = cfg.as_ref().map_or_else(
        || (PathBuf::from(STATE_DIR), PathBuf::from(STATUS_DIR)),
        |c| (c.state_dir.clone(), c.status_dir.clone()),
    );
    let service_uid = cfg
        .as_ref()
        .map_or_else(installed_service_uid, |c| c.service_uid);
    if purge {
        purgeable(&state, &status, service_uid).map_err(|e| Failed {
            message: format!("{}; nothing was changed", e.message),
            ..e
        })?;
    }
    if Path::new(UNIT_FILE).exists() {
        // The stop waits for any run admitted since the check above.
        run_tool(SYSTEMCTL, &["disable", "--now", UNIT]).map_err(failed)?;
    }
    let lock = service::take_lock().map_err(|e| Failed {
        status: e.status,
        message: format!("{}; nothing more was removed", e.message),
    })?;
    // Again, with no service running and none able to start (review
    // cr-1xkapb): a run admitted after the first check is open now if the
    // service failed before it closed the run.
    no_open_runs(&journal_dir, true)?;
    if purge {
        purgeable(&state, &status, service_uid)?;
    }
    runtime_removable(cfg.as_ref()).map_err(|why| {
        refused(format!(
            "{why}; the service is stopped and disabled, and nothing was removed"
        ))
    })?;
    let mut removed = Vec::new();
    if remove_stale_pins(&lock, Path::new(PIN_DIR)).map_err(failed)? {
        removed.push(PIN_DIR.to_owned());
    }
    let runtime = Path::new(service::RUNTIME_DIR);
    match std::fs::remove_dir_all(runtime) {
        Ok(()) => removed.push(runtime.display().to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(failed(format!("{}: {e}", runtime.display()))),
    }
    // /run/playpen, playpen's own name on a tmpfs, which the tmpfiles file
    // makes again at every boot: removed when empty.
    if let Some(up) = runtime.parent() {
        remove_empty_dir(up);
    }
    let made_for_files = read_made(Path::new(MADE_FILE), 0);
    for f in [
        UNIT_FILE,
        SYSUSERS_FILE,
        TMPFILES_FILE,
        CONFIG,
        EVIDENCE_FILE,
        MADE_FILE,
    ] {
        if remove(Path::new(f)).map_err(failed)? {
            removed.push(f.to_owned());
        }
    }
    // Only the directories install made, if empty (review: B1, N5).
    removed.extend(remove_made(&made_for_files));
    run_tool(SYSTEMCTL, &["daemon-reload"]).map_err(failed)?;
    let _ = run_tool(SYSTEMCTL, &["reset-failed", UNIT]);
    if purge {
        // Again right before the removal (review: S1).
        evidence_ancestors_guarded(&state, &status).map_err(|e| {
            refused(format!(
                "--purge: {e}; the service is uninstalled, and {} and {} were kept",
                state.display(),
                status.display()
            ))
        })?;
        let made_above = read_made(&state.join(MADE_ABOVE), 0);
        for d in [&state, &status] {
            match std::fs::remove_dir_all(d) {
                Ok(()) => removed.push(d.display().to_string()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(failed(format!("{}: {e}", d.display()))),
            }
        }
        // Only the directories above them install made, if empty (review:
        // B1): never a parent an administrator made, such as /srv.
        removed.extend(remove_made(&made_above));
    }
    if remove(Path::new(LOCK)).map_err(failed)? {
        removed.push(LOCK.to_owned());
    }
    drop(lock);
    say_uninstalled(&removed, purge, &state, &status);
    Ok(())
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
