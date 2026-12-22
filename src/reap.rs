//! Removing what killed native runs left (bn-3i2).
//!
//! A `--workspace-copy` run keeps its directory under [`runs_dir`] locked
//! with `flock` for its lifetime ([`crate::workspace`]), from before the
//! directory has its `run-` name: it is made and locked as `forming-...`
//! and renamed after (review bn-1gw F4). When the launcher
//! is killed, stage I never removes the copy, and the caller cannot: it
//! belongs to a subordinate ID (plan §14.5). A directory whose lock can be
//! taken belongs to a dead run. [`reap`] takes the lock and removes the
//! directory, by descriptor beneath the runs directory and following no
//! link out of it. A copy that belongs to another ID, the subordinate ID it
//! was given (its `tree` directory's owner), is removed from a child in a
//! user namespace that maps the caller and that ID, where it may remove what
//! either owns. The owner is read from the tree, not from a record beside
//! it, so a directory whose removal was cut short, or made before this
//! existed, is still recognized.
//!
//! [`runs_dir`]: crate::workspace::runs_dir

use std::ffi::{OsStr, OsString};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, OpenHow, ResolveFlag, openat2};
use nix::sys::stat::{SFlag, fstatat};
use nix::unistd::{ForkResult, Pid};

use crate::workspace::{names, open_dir_beneath, remove_tree};

/// A directory without a lock file, or one whose name starts with
/// [`FORMING_PREFIX`], is taken for one being made unless it is older than
/// this. A run holds the lock of a `run-` directory from the moment
/// the name appears ([`crate::workspace`]); a `forming-` directory may hold
/// a lock not taken yet, so its lock says nothing until it is this old.
///
/// [`FORMING_PREFIX`]: crate::workspace::FORMING_PREFIX
const FORMING: Duration = Duration::from_secs(60);

/// What [`reap`] found and did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reaped {
    /// Directories of dead runs, removed.
    pub removed: Vec<PathBuf>,
    /// Directories of dead runs that could not be removed, with why.
    pub failed: Vec<(PathBuf, String)>,
    /// Directories of runs still alive, or being made, left alone.
    pub live: usize,
    /// The launchers' process IDs of those, from their directories' names
    /// (`run-PID-STAMP`, `forming-PID-STAMP`), so a run whose slot is also
    /// seen is counted once (bn-6f33).
    pub live_launchers: Vec<u32>,
    /// Why the runs directory itself could not be read; nothing was
    /// removed then. An absent runs directory is not an error.
    pub error: Option<String>,
}

impl Reaped {
    /// Lines for the caller: nothing when nothing was found dead.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.removed.is_empty() {
            let shown: Vec<String> = self
                .removed
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            out.push(format!(
                "playpen: removed {} directory(ies) that killed runs left: {}",
                self.removed.len(),
                shown.join(", ")
            ));
        }
        for (p, why) in &self.failed {
            out.push(format!(
                "playpen: cannot remove {}, which a killed run left: {why}",
                p.display()
            ));
        }
        if let Some(e) = &self.error {
            out.push(format!(
                "playpen: cannot look for what killed runs left: {e}"
            ));
        }
        out
    }

    /// Whether anything dead is known to be left, or could not be looked for.
    #[must_use]
    pub const fn left_something(&self) -> bool {
        !self.failed.is_empty() || self.error.is_some()
    }
}

/// Removes the directories of dead runs below `runs`.
///
/// Runs still alive are not touched. It has no time limit of its own: a caller that needs
/// one runs it in a process it can kill (`playpen cleanup`), which leaves a
/// directory partly removed and still dead.
#[must_use]
pub fn reap(runs: &Path) -> Reaped {
    let mut out = Reaped::default();
    // A directory or nothing: a FIFO there cannot hold the sweep (review
    // cr-29q25e).
    let opened = nix::fcntl::open(
        runs,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    );
    let dir = match opened {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return out,
        Err(Errno::ENOTDIR) => {
            out.error = Some(format!("{} is not a directory", runs.display()));
            return out;
        }
        Err(e) => {
            out.error = Some(format!("cannot open {}: {e}", runs.display()));
            return out;
        }
    };
    let entries = match names(&dir) {
        Ok(n) => n,
        Err(e) => {
            out.error = Some(format!("cannot list {}: {e}", runs.display()));
            return out;
        }
    };
    let mut entries: Vec<OsString> = entries
        .into_iter()
        .filter(|n| {
            n.as_bytes().starts_with(b"run-")
                || n.as_bytes()
                    .starts_with(crate::workspace::FORMING_PREFIX.as_bytes())
        })
        .collect();
    entries.sort();
    for name in entries {
        let path = runs.join(&name);
        match dead(&dir, &name) {
            Ok(Some((run, lock, ids))) => {
                // The copy first, beneath the run's directory as checked; the
                // lock and the directory only once it is gone, so a removal
                // cut short still looks dead (review cr-29q25e).
                let tree = std::ffi::OsStr::new(crate::workspace::TREE);
                let removed = ids
                    .map_or_else(
                        || remove_tree(&run, tree),
                        |ids| remove_mapped(&run, tree, ids),
                    )
                    .and_then(|()| {
                        drop(run);
                        remove_tree(&dir, &name)
                    });
                drop(lock);
                match removed {
                    Ok(()) => out.removed.push(path),
                    Err(e) => out.failed.push((path, e)),
                }
            }
            Ok(None) => {
                out.live += 1;
                out.live_launchers.extend(launcher(&name));
            }
            Err(e) => out.failed.push((path, e)),
        }
    }
    out
}

/// The launcher's process ID in a run directory's name, `run-PID-STAMP` or
/// `forming-PID-STAMP` ([`crate::workspace`]); `None` for another name.
fn launcher(name: &OsStr) -> Option<u32> {
    let name = name.to_str()?;
    let rest = name
        .strip_prefix("run-")
        .or_else(|| name.strip_prefix(crate::workspace::FORMING_PREFIX))?;
    let (pid, stamp) = rest.split_once('-')?;
    (!stamp.is_empty() && stamp.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
    pid.parse().ok()
}

/// A dead run: its directory, its lock, taken (none when it has none), and
/// the IDs that own its copy when they are not the caller's.
type Dead = (OwnedFd, Option<OwnedFd>, Option<(u32, u32)>);

/// The lock of a dead run, taken, and the IDs that own its copy when they
/// are not the caller's; `None` for a run that is alive or still being made.
fn dead(runs: &OwnedFd, name: &OsStr) -> Result<Option<Dead>, String> {
    let st = match fstatat(runs, name, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::ENOENT) => return Ok(None),
        Err(e) => return Err(format!("cannot inspect it: {e}")),
    };
    if SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFDIR {
        // Playpen makes directories only.
        return Err("it is not a directory, so not one playpen made".into());
    }
    let age = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .saturating_sub(u64::try_from(st.st_mtime).unwrap_or(0));
    // Being made: its lock may exist before it is taken.
    if name
        .as_bytes()
        .starts_with(crate::workspace::FORMING_PREFIX.as_bytes())
        && age < FORMING.as_secs()
    {
        return Ok(None);
    }
    let run =
        open_dir_beneath(runs, Path::new(name)).map_err(|e| format!("cannot open it: {e}"))?;
    let beneath = |file: &str, flags: OFlag| {
        openat2(
            &run,
            file,
            OpenHow::new()
                .flags(flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
                .resolve(ResolveFlag::RESOLVE_BENEATH | ResolveFlag::RESOLVE_NO_SYMLINKS),
        )
    };
    // Non-blocking, so a FIFO in its place cannot stop the sweep.
    let lock = match beneath("lock", OFlag::O_RDONLY | OFlag::O_NONBLOCK) {
        Ok(fd) => {
            let kind =
                nix::sys::stat::fstat(&fd).map_err(|e| format!("cannot inspect its lock: {e}"))?;
            if SFlag::from_bits_truncate(kind.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFREG {
                return Err("its lock is not a regular file, so not one playpen made".into());
            }
            // SAFETY: flock on a descriptor this function owns.
            let r = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if !taken(if r == 0 { Ok(()) } else { Err(Errno::last()) })? {
                return Ok(None);
            }
            Some(fd)
        }
        // A run makes its lock before its copy, so a copy without a lock is
        // a removal cut short, never a run being made.
        Err(Errno::ENOENT)
            if fstatat(&run, crate::workspace::TREE, AtFlags::AT_SYMLINK_NOFOLLOW).is_ok() =>
        {
            None
        }
        Err(Errno::ENOENT) => {
            if age < FORMING.as_secs() {
                return Ok(None);
            }
            None
        }
        Err(e) => return Err(format!("cannot open its lock: {e}")),
    };
    let ids = match fstatat(&run, crate::workspace::TREE, AtFlags::AT_SYMLINK_NOFOLLOW) {
        Ok(t) if t.st_uid != nix::unistd::getuid().as_raw() => Some((t.st_uid, t.st_gid)),
        // The caller's own copy, or none left.
        Ok(_) | Err(Errno::ENOENT) => None,
        Err(e) => return Err(format!("cannot inspect its copy: {e}")),
    };
    Ok(Some((run, lock, ids)))
}

/// Whether a run's lock was taken: held by another process means the run is
/// alive; any other failure says nothing about the run, so it is an error,
/// never a live run (review cr-29q25e).
fn taken(flock: Result<(), Errno>) -> Result<bool, String> {
    match flock {
        Ok(()) => Ok(true),
        Err(Errno::EWOULDBLOCK) => Ok(false),
        Err(e) => Err(format!(
            "cannot lock it to see whether its run is alive: {e}"
        )),
    }
}

/// Removes `name` below `runs` from a child in a user namespace that maps
/// 0 to the caller and [`crate::identity::INNER`] to `ids`, as the run had.
fn remove_mapped(runs: &OwnedFd, name: &OsStr, ids: (u32, u32)) -> Result<(), String> {
    let tools = crate::identity::resolve().map_err(|e| {
        format!(
            "it belongs to subordinate ID {}, and playpen cannot map it here: {e}",
            ids.0
        )
    })?;
    let (ready_r, ready_w) =
        nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    let (go_r, go_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    let (res_r, res_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    // SAFETY: the child only makes system calls, removes the directory and
    // leaves with `_exit`.
    let child = match unsafe { nix::unistd::fork() }.map_err(|e| format!("fork: {e}"))? {
        ForkResult::Child => {
            drop((ready_r, go_w, res_r));
            let msg = in_child(runs, name, &ready_w, &go_r);
            let _ = nix::unistd::write(&res_w, msg.as_bytes());
            // SAFETY: leaving the forked child without unwinding.
            unsafe { libc::_exit(0) }
        }
        ForkResult::Parent { child } => child,
    };
    drop((ready_w, go_r, res_w));
    let outcome = map_child(child, ids, &tools, &ready_r);
    let _ = nix::unistd::write(&go_w, if outcome.is_ok() { b"1" } else { b"0" });
    drop(go_w);
    let mut msg = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        match nix::unistd::read(&res_r, &mut buf) {
            Ok(0) => break,
            Ok(n) => msg.extend_from_slice(&buf[..n]),
            Err(Errno::EINTR) => {}
            Err(_) => break,
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "the removing child, playpen's own fork, which runs no program, has closed its result pipe and exits; its removal is bounded by reap_at_launch's kill at launch, and not under playpen cleanup run by hand (tooling, bn-ryp6)"
    )]
    while nix::sys::wait::waitpid(child, None) == Err(Errno::EINTR) {}
    outcome?;
    match String::from_utf8_lossy(&msg).trim() {
        "ok" => Ok(()),
        "" => Err("the removing child ended without a result".into()),
        why => Err(why.to_owned()),
    }
}

fn in_child(runs: &OwnedFd, name: &OsStr, ready: &OwnedFd, go: &OwnedFd) -> String {
    if let Err(e) = nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER) {
        let _ = nix::unistd::write(ready, b"0");
        return format!("cannot make a user namespace: {e}");
    }
    let _ = nix::unistd::write(ready, b"1");
    let mut byte = [0u8];
    loop {
        match nix::unistd::read(go, &mut byte) {
            Ok(1) if byte[0] == b'1' => break,
            Err(Errno::EINTR) => {}
            _ => return "not mapped".into(),
        }
    }
    match remove_tree(runs, name) {
        Ok(()) => "ok".into(),
        Err(e) => e,
    }
}

fn map_child(
    child: Pid,
    ids: (u32, u32),
    tools: &crate::identity::Workload,
    ready: &OwnedFd,
) -> Result<(), String> {
    let mut byte = [0u8];
    loop {
        match nix::unistd::read(ready, &mut byte) {
            Ok(1) if byte[0] == b'1' => break,
            Err(Errno::EINTR) => {}
            _ => return Err("the removing child could not make a user namespace".into()),
        }
    }
    for (tool, own, id, what) in [
        (
            &tools.newuidmap,
            nix::unistd::getuid().as_raw(),
            ids.0,
            "user",
        ),
        (
            &tools.newgidmap,
            nix::unistd::getgid().as_raw(),
            ids.1,
            "group",
        ),
    ] {
        let mut cmd = crate::sandbox::ToolCommand::new(tool);
        cmd.args(crate::identity::map_args(child.as_raw(), own, id));
        // Bounded (bn-3cwg).
        let out = crate::sandbox::run_tool(&cmd, crate::sandbox::tool_wait::MAP)
            .map_err(|e| format!("cannot map {what} ID {id}: {} {e}", tool.display()))?;
        if !out.status.success() {
            return Err(format!(
                "cannot map {what} ID {id}: {} {}: {}",
                tool.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::mpsc;

    fn base(name: &str) -> PathBuf {
        let b = std::env::temp_dir().join(format!("playpen-reap-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&b);
        fs::create_dir_all(b.join("runs")).unwrap_or_else(|e| panic!("{e}"));
        b
    }

    /// Runs [`reap`] on another thread, so a hang fails the test instead.
    fn reap_within(runs: &Path, secs: u64) -> Reaped {
        let (tx, rx) = mpsc::channel();
        let runs = runs.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(reap(&runs));
        });
        rx.recv_timeout(Duration::from_secs(secs))
            .unwrap_or_else(|_| panic!("reap did not return within {secs} s"))
    }

    fn run_dir(runs: &Path, name: &str) -> PathBuf {
        let r = runs.join(name);
        fs::create_dir_all(r.join("tree/sub")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(r.join("tree/sub/f"), "x").unwrap_or_else(|e| panic!("{e}"));
        fs::write(r.join("lock"), "").unwrap_or_else(|e| panic!("{e}"));
        r
    }

    #[test]
    fn dead_runs_are_removed_and_live_ones_left() {
        let b = base("live");
        let runs = b.join("runs");
        let dead = run_dir(&runs, "run-1-1");
        let live = run_dir(&runs, "run-2-2");
        let held = fs::File::open(live.join("lock")).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: flock on a descriptor this test owns.
        assert_eq!(unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX) }, 0);
        let r = reap_within(&runs, 10);
        assert_eq!(r.removed, vec![dead.clone()]);
        assert_eq!((r.live, r.failed.len(), r.error.is_some()), (1, 0, false));
        assert_eq!(r.live_launchers, [2], "{r:?}");
        assert!(!dead.exists());
        assert!(live.join("tree/sub/f").exists());
        drop(held);
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn a_fifo_for_a_lock_or_a_file_for_a_run_is_a_failure_not_a_hang() {
        let b = base("fifo");
        let runs = b.join("runs");
        let r = runs.join("run-1-1");
        fs::create_dir_all(r.join("tree")).unwrap_or_else(|e| panic!("{e}"));
        nix::unistd::mkfifo(
            &r.join("lock"),
            nix::sys::stat::Mode::from_bits_truncate(0o600),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        fs::write(runs.join("run-2-2"), "").unwrap_or_else(|e| panic!("{e}"));
        let got = reap_within(&runs, 10);
        let why: Vec<&str> = got.failed.iter().map(|(_, w)| w.as_str()).collect();
        assert_eq!(why.len(), 2, "{got:?}");
        assert!(why[0].contains("not a regular file"), "{got:?}");
        assert!(why[1].contains("not a directory"), "{got:?}");
        assert!(got.left_something());
        assert!(
            r.join("tree").exists(),
            "a run with a strange lock was removed"
        );
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn a_fresh_copy_without_a_lock_is_a_removal_cut_short() {
        let b = base("cut-short");
        let runs = b.join("runs");
        let cut = run_dir(&runs, "run-1-1");
        fs::remove_file(cut.join("lock")).unwrap_or_else(|e| panic!("{e}"));
        // Being made: no lock yet and no copy yet.
        let forming = runs.join("run-2-2");
        fs::create_dir(&forming).unwrap_or_else(|e| panic!("{e}"));
        let got = reap_within(&runs, 10);
        assert_eq!(got.removed, vec![cut.clone()], "{got:?}");
        assert_eq!(got.live, 1, "{got:?}");
        assert!(!cut.exists());
        assert!(forming.exists());
        let _ = fs::remove_dir_all(&b);
    }

    /// A directory still named `forming-...` is being made: its lock may
    /// not be taken yet, so it is left alone while it is young, and removed
    /// once it is older than [`FORMING`] and its lock is free (review bn-1gw
    /// F4).
    #[test]
    fn a_forming_directory_is_left_alone_until_it_is_old() {
        let b = base("forming");
        let runs = b.join("runs");
        let prefix = crate::workspace::FORMING_PREFIX;
        let young = runs.join(format!("{prefix}1-1"));
        let old = runs.join(format!("{prefix}2-2"));
        for d in [&young, &old] {
            fs::create_dir(d).unwrap_or_else(|e| panic!("{e}"));
            fs::write(d.join("lock"), "").unwrap_or_else(|e| panic!("{e}"));
        }
        let then = nix::sys::time::TimeSpec::new(1_000_000, 0);
        nix::sys::stat::utimensat(
            nix::fcntl::AT_FDCWD,
            &old,
            &then,
            &then,
            nix::sys::stat::UtimensatFlags::NoFollowSymlink,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let got = reap_within(&runs, 10);
        assert_eq!(got.removed, vec![old.clone()], "{got:?}");
        assert_eq!(got.live, 1, "{got:?}");
        assert_eq!(got.live_launchers, [1], "{got:?}");
        assert!(young.join("lock").exists() && !old.exists());
        let _ = fs::remove_dir_all(&b);
    }

    /// A run directory's name gives its launcher's process ID; a name
    /// playpen does not make gives none (bn-6f33).
    #[test]
    fn a_run_directory_names_its_launcher() {
        let prefix = crate::workspace::FORMING_PREFIX;
        for (name, want) in [
            ("run-4242-1764800000123456789".to_owned(), Some(4242)),
            (format!("{prefix}17-5"), Some(17)),
            ("run-forming".to_owned(), None),
            ("run-12".to_owned(), None),
            ("run-12-x".to_owned(), None),
            ("other-12-5".to_owned(), None),
        ] {
            assert_eq!(launcher(OsStr::new(&name)), want, "{name}");
        }
    }

    #[test]
    fn only_a_lock_held_elsewhere_makes_a_run_live() {
        assert_eq!(taken(Ok(())), Ok(true));
        assert_eq!(taken(Err(Errno::EWOULDBLOCK)), Ok(false));
        for e in [Errno::ENOLCK, Errno::EBADF, Errno::EINVAL, Errno::EINTR] {
            assert!(taken(Err(e)).is_err(), "{e} taken for a live run");
        }
    }

    #[test]
    fn a_fifo_for_the_runs_directory_is_an_error_not_a_hang() {
        let b = base("runs-fifo");
        let runs = b.join("runs");
        fs::remove_dir(&runs).unwrap_or_else(|e| panic!("{e}"));
        nix::unistd::mkfifo(&runs, nix::sys::stat::Mode::from_bits_truncate(0o600))
            .unwrap_or_else(|e| panic!("{e}"));
        let got = reap_within(&runs, 10);
        assert!(
            got.error
                .as_deref()
                .is_some_and(|e| e.contains("not a directory")),
            "{got:?}"
        );
        assert!(got.left_something());
        let _ = fs::remove_dir_all(&b);
    }

    #[test]
    fn an_unreadable_runs_directory_is_an_error_and_an_absent_one_is_not() {
        let b = base("unreadable");
        let runs = b.join("runs");
        run_dir(&runs, "run-1-1");
        fs::set_permissions(&runs, fs::Permissions::from_mode(0o000))
            .unwrap_or_else(|e| panic!("{e}"));
        let got = reap_within(&runs, 10);
        fs::set_permissions(&runs, fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            got.error
                .as_deref()
                .is_some_and(|e| e.contains("cannot open")),
            "{got:?}"
        );
        assert!(got.left_something());
        assert!(
            got.lines().iter().any(|l| l.contains("cannot look for")),
            "{got:?}"
        );
        let absent = reap_within(&b.join("none"), 10);
        assert_eq!(absent, Reaped::default());
        assert!(!absent.left_something());
        let _ = fs::remove_dir_all(&b);
    }
}
