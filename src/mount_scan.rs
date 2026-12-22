//! Whether anything has mounted a run's files (docs/spec.md, the hostile
//! preview's teardown), within a bound (bn-ydp6).
//!
//! A mount names a run's file when its mount point is at or below one of
//! the run's directories, or when it is a bind mount of one of them or of
//! anything in them, made anywhere. The second is found with a `stat` of
//! each mount point, compared by device and inode. A mount whose filesystem
//! has stopped answering, a hung NFS mount say, holds that `stat` without a
//! bound, so a killable child ([`crate::bounded`]) does them.
//!
//! **Two groups.** The mounts of the filesystems that hold the run's files
//! are looked at first. A filesystem is told here by its superblock's
//! device: `statx`'s mount ID for the file, then that mount's major:minor
//! in mountinfo, which every mount of the superblock shares. It is not told
//! by `st_dev`, which on btrfs is the subvolume's own and in no mountinfo.
//! One can fail to be looked at: it does not answer, or another
//! filesystem mounted over the way to it does not, its `stat` fails (the
//! directories dockerd binds onto themselves, under one only root may
//! enter), or another mount covers it.
//!
//! **What mountinfo tells of those.** Its fourth field is the path, within
//! the superblock, of what the mount shows ([`settle`]). A run directory's
//! is that field of its own mount and its path below that mount point; each
//! directory the scan was given has its own ([`Given`]). A mount whose field
//! is one of the run's directories or below it is found. One whose field is
//! anything else is no mount of a run's file, and is a *notice*, as long as
//! each of those has one link: another link of one has another path. When
//! neither can be told it is a *problem*: the check did not run. The field
//! is trusted only on the filesystems of [`TOLD`], where tests hold it to
//! `stat`; NFS, for one, prints a text of its own there. Where `stat`
//! answers, it decides alone.
//!
//! **A mount of a directory above the run's** shows the run's files too, as
//! every mount of the filesystem they were made on does, the host's `/` say.
//! It is not what the check looks for, a mount made of the run's own files:
//! it does not name them, and there is always one. `stat` calls it no match
//! and nothing is said of it; one that cannot be looked at is a notice like
//! any other, in words of its own.
//!
//! The other mounts come after. A mount of another superblock cannot hold
//! one of the run's files by device and inode: `st_dev` is either the
//! superblock's own device, or an anonymous one the kernel gave to one
//! subvolume (btrfs) or one layer (overlay) of one superblock, and no two
//! superblocks have one in common (`tests/guest_btrfs.rs` holds that to the
//! running kernel). So one of these that does not answer is a *notice*: it
//! is named, and the check stands. A match among them still counts.
//!
//! **Bounds.** [`OWN_WITHIN`] or [`OTHER_WITHIN`] for each mount, at most
//! [`STALLS`] children held up, [`ALL_WITHIN`] for reading the tables and
//! looking at every mount, and [`REAP_WITHIN`] more for judging them and
//! reaping the children: 6.5 s together. Judging waits for nothing and
//! reads each table once. Listing the run's own files ([`Files::of`]) comes
//! before and has no bound in time, only in their number: when their
//! filesystem does not answer it waits. So the teardown does it in a child
//! too, which a second stop signal ends.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read as _, Seek as _};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use serde::{Deserialize, Serialize};

use crate::bounded::{Child, send};

/// How long one mount of the run's own filesystems may take to answer.
pub const OWN_WITHIN: Duration = Duration::from_secs(3);
/// How long any other mount may.
pub const OTHER_WITHIN: Duration = Duration::from_secs(1);
/// How long all of them may, the reading of the tables included.
pub const ALL_WITHIN: Duration = Duration::from_secs(6);
/// How long judging them, and then the end of the killed children, may take.
pub const REAP_WITHIN: Duration = Duration::from_millis(500);
/// After this many mounts that did not answer no other is looked at: each
/// may leave a child that SIGKILL cannot end.
pub const STALLS: usize = 3;
/// How many mounts a message names before it only counts them.
const NAMED: usize = 3;
/// The most one mount's answer takes in the child's messages.
const ANSWER_MAX: usize = 64;
/// The filesystems on which mountinfo's fourth field was shown to agree
/// with `stat` (this module's tests and `tests/guest_btrfs.rs`).
const TOLD: [&[u8]; 4] = [b"ext4", b"btrfs", b"overlay", b"tmpfs"];

/// The directories that hold a hostile run's files: the run's own, and where
/// its output goes, `artifacts` or `out` in the run's own.
///
/// The teardown gives [`scan`] these, and so do its tests.
#[must_use]
pub fn run_dirs(run: &Path, artifacts: Option<&Path>) -> [PathBuf; 2] {
    let out = artifacts.map_or_else(|| run.join("out"), Path::to_path_buf);
    [run.to_path_buf(), out]
}

/// The most entries that [`Files::of`] reads, of all its directories together:
/// a run makes a few tens, and a directory that something else goes on filling
/// must end the listing. Each entry counts, whether or not it is another link
/// of a file seen before. This bounds the memory too: what is kept of an entry
/// is at most its path, and one longer than the kernel's `PATH_MAX` is an error.
const FILES_MAX: usize = 10_000;

/// One of the directories the scan was given.
#[derive(Debug, Clone)]
struct Given {
    path: PathBuf,
    canonical: PathBuf,
    /// Its superblock, and where on it the directory is. `None`, that no one
    /// recorded it, makes [`settle`] tell nothing.
    place: Option<((u32, u32), Place)>,
}

/// The files of a run, by what a mount is compared with.
///
/// It can be sent from a child, as paths of any bytes ([`Sent`]).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(from = "Sent", into = "Sent")]
pub struct Files {
    given: Vec<Given>,
    /// Device and inode of each, and of everything in them.
    ids: BTreeSet<(u64, u64)>,
    /// The superblocks they are on.
    filesystems: BTreeSet<(u32, u32)>,
    /// The first place met on each further `st_dev` in the directories: a
    /// subvolume, or another filesystem mounted there.
    inner: Vec<((u32, u32), Place)>,
    /// Files with another link, by superblock: mountinfo cannot tell that a
    /// mount there shows none of the run's.
    linked: Vec<((u32, u32), String)>,
}

/// A place, with its path as serde takes it whatever its bytes.
type SentPlace = ((u32, u32), Result<OsString, String>);

/// [`Files`] on its way through a pipe.
#[derive(Serialize, Deserialize)]
struct Sent {
    given: Vec<(OsString, OsString, Option<SentPlace>)>,
    ids: BTreeSet<(u64, u64)>,
    filesystems: BTreeSet<(u32, u32)>,
    inner: Vec<SentPlace>,
    linked: Vec<((u32, u32), String)>,
}

impl From<Files> for Sent {
    fn from(f: Files) -> Self {
        let place = |(device, at): ((u32, u32), Place)| (device, at.map(PathBuf::into_os_string));
        Self {
            given: f
                .given
                .into_iter()
                .map(|g| (g.path.into(), g.canonical.into(), g.place.map(place)))
                .collect(),
            ids: f.ids,
            filesystems: f.filesystems,
            inner: f.inner.into_iter().map(place).collect(),
            linked: f.linked,
        }
    }
}

impl From<Sent> for Files {
    fn from(s: Sent) -> Self {
        let place = |(device, at): SentPlace| (device, at.map(PathBuf::from));
        Self {
            given: s
                .given
                .into_iter()
                .map(|(path, canonical, at)| Given {
                    path: path.into(),
                    canonical: canonical.into(),
                    place: at.map(place),
                })
                .collect(),
            ids: s.ids,
            filesystems: s.filesystems,
            inner: s.inner.into_iter().map(place).collect(),
            linked: s.linked,
        }
    }
}

impl Files {
    /// Everything in `dirs`. A directory never made (the output of a run
    /// refused before its receiver started) can be neither a mount point's
    /// parent nor a bind's source: nothing to look for.
    ///
    /// It waits as long as their filesystems do, so the teardown does it in
    /// a child.
    ///
    /// # Errors
    /// When one cannot be read, or there are more than [`FILES_MAX`].
    pub fn of(dirs: &[&Path]) -> Result<Self, String> {
        let on =
            |p: &Path| place_of(p).map_err(|e| format!("the filesystem of {}: {e}", p.display()));
        let mut files = Self::default();
        let mut devices = BTreeMap::new();
        let mut todo = Vec::new();
        let mut entries = 0;
        let mut count = |at: &Path| {
            entries += 1;
            if entries > FILES_MAX {
                return Err(format!(
                    "more than {FILES_MAX} entries are in the run's directories, too many to look for (at {})",
                    at.display()
                ));
            }
            Ok(())
        };
        for d in dirs {
            count(d)?;
            let failed = |e: std::io::Error| format!("{}: {e}", d.display());
            match fs::symlink_metadata(d) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(failed(e)),
            }
            let canonical = fs::canonicalize(d).map_err(failed)?;
            let place = on(&canonical)?;
            files.filesystems.insert(place.0);
            todo.push(canonical.clone());
            files.given.push(Given {
                path: d.to_path_buf(),
                canonical,
                place: Some(place),
            });
        }
        while let Some(p) = todo.pop() {
            let m = fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            files.ids.insert((m.dev(), m.ino()));
            let device = if let Some(device) = devices.get(&m.dev()) {
                *device
            } else {
                let place = on(&p)?;
                let device = place.0;
                files.filesystems.insert(device);
                files.inner.push(place);
                devices.insert(m.dev(), device);
                device
            };
            if !m.is_dir() && m.nlink() != 1 {
                let why = format!("{} has {} links", p.display(), m.nlink());
                files.linked.push((device, why));
            }
            if m.is_dir() {
                for e in fs::read_dir(&p).map_err(|e| format!("{}: {e}", p.display()))? {
                    count(&p)?;
                    todo.push(e.map_err(|e| e.to_string())?.path());
                }
            }
        }
        Ok(files)
    }

    /// Whether `point` is one of the directories or below one.
    fn hold(&self, point: &Path) -> bool {
        self.given
            .iter()
            .any(|d| point.starts_with(&d.path) || point.starts_with(&d.canonical))
    }
}

/// A path within a superblock, or why it is not known.
type Place = Result<PathBuf, String>;

/// The superblock's device for what is at `p`, by its mount, and its path
/// within that superblock or why that is not known.
fn place_of(p: &Path) -> Result<((u32, u32), Place), String> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(p)
        .map_err(|e| e.to_string())?;
    let st = statx(f.as_raw_fd(), c"").map_err(|e| e.desc().to_owned())?;
    if st.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err("the kernel does not say which mount it is on".into());
    }
    let text =
        fs::read("/proc/self/mountinfo").map_err(|e| format!("/proc/self/mountinfo: {e}"))?;
    let own = text
        .split(|&b| b == b'\n')
        .filter_map(parse)
        .find(|m| m.id == st.stx_mnt_id)
        .ok_or_else(|| {
            format!(
                "its mount ({}) is not in /proc/self/mountinfo",
                st.stx_mnt_id
            )
        })?;
    // The kernel's own path for it, by the names its mount table has too.
    let shown = fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))
        .map_err(|e| format!("its path: {e}"))?;
    let place = own.told().and_then(|root| {
        shown
            .strip_prefix(&own.point)
            .map(|below| root.join(below))
            .map_err(|_| format!("{} is not below its mount point", shown.display()))
    });
    Ok((own.device, place))
}

/// A mount table, and the root its mount points are under.
///
/// Both are open files, so they outlast the process they were opened from:
/// an open `mountinfo` holds a reference to the mount namespace, which
/// keeps every mount in it, and the root is a reference to a place in that
/// namespace. They last until this is dropped, or this process ends.
#[derive(Debug)]
pub struct Table {
    what: &'static str,
    info: File,
    root: File,
}

impl Table {
    /// The mounts of `mountinfo`, a `/proc/PID/mountinfo`, seen from
    /// `root`, that process's `/proc/PID/root`. `what` names them in
    /// messages.
    ///
    /// # Errors
    /// When either cannot be opened.
    pub fn open(what: &'static str, mountinfo: &Path, root: &Path) -> Result<Self, String> {
        let cannot =
            |p: &Path, e: std::io::Error| format!("cannot read {} ({what}): {e}", p.display());
        Ok(Self {
            what,
            info: File::open(mountinfo).map_err(|e| cannot(mountinfo, e))?,
            root: fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
                .open(root)
                .map_err(|e| cannot(root, e))?,
        })
    }

    /// The table's text as it is now.
    fn read(&self) -> Result<Vec<u8>, String> {
        let mut text = Vec::new();
        let mut info = &self.info;
        info.rewind()
            .and_then(|()| info.read_to_end(&mut text))
            .map_err(|e| format!("cannot read {}: {e}", self.what))?;
        Ok(text)
    }
}

/// One line of a mount table, as much of it as is used.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mount {
    id: u64,
    device: (u32, u32),
    /// The fourth field, as it is there: what it shows of its filesystem.
    root: Vec<u8>,
    point: PathBuf,
    /// The filesystem's type; empty when the line does not say.
    kind: Vec<u8>,
}

impl Mount {
    /// The path within its superblock of what it shows, or why that is not
    /// known.
    fn told(&self) -> Result<PathBuf, String> {
        if !TOLD.contains(&self.kind.as_slice()) {
            return Err(format!(
                "what mountinfo says of {:?} is not relied on",
                String::from_utf8_lossy(&self.kind)
            ));
        }
        // The kernel's mark (`dentry_path`); no path has two slashes in a
        // row otherwise.
        if self.root.ends_with(b"//deleted") {
            return Err("what it shows was deleted".into());
        }
        let root = unescape(&self.root);
        if !root.starts_with(b"/") {
            return Err("mountinfo gives no path for what it shows".into());
        }
        Ok(PathBuf::from(std::ffi::OsStr::from_bytes(&root)))
    }
}

/// What mountinfo tells of a mount that could not be looked at.
#[derive(Debug, PartialEq, Eq)]
enum Told {
    /// It is a mount of one of the run's files or directories.
    Named,
    /// It is not, but of a directory that one of the run's is in.
    Above,
    /// It is neither.
    Not,
    /// None of these can be told, and why.
    Cannot(String),
}

/// Judges `mount`, of one of the run's own filesystems, by the path within
/// it that mountinfo gives.
fn settle(mount: &Mount, files: &Files) -> Told {
    let root = match mount.told() {
        Ok(root) => root,
        Err(e) => return Told::Cannot(e),
    };
    let (mut above, mut cannot) = (false, None);
    let given = files.given.iter().map(|d| d.place.as_ref());
    for place in given.chain(files.inner.iter().map(Some)) {
        match place {
            // On which filesystem is not known either.
            None => cannot = Some("where one of the run's directories is was not recorded".into()),
            Some((device, _)) if *device != mount.device => {}
            Some((_, Ok(place))) if root.starts_with(place) => return Told::Named,
            Some((_, Ok(place))) => above |= place.starts_with(&root),
            Some((_, Err(e))) => cannot = Some(e.clone()),
        }
    }
    let linked = files.linked.iter().find(|(on, _)| *on == mount.device);
    match cannot.or_else(|| linked.map(|(_, why)| why.clone())) {
        Some(why) => Told::Cannot(why),
        None if above => Told::Above,
        None => Told::Not,
    }
}

fn parse(line: &[u8]) -> Option<Mount> {
    let mut fields = line.split(|&b| b == b' ');
    let mut text = || std::str::from_utf8(fields.next()?).ok();
    let id = text()?.parse().ok()?;
    let _parent: u64 = text()?.parse().ok()?;
    let (major, minor) = text()?.split_once(':')?;
    let device = (major.parse().ok()?, minor.parse().ok()?);
    let root = fields.next()?.to_vec();
    let point = unescape(fields.next()?);
    let kind = fields.skip_while(|f| *f != b"-").nth(1);
    point.starts_with(b"/").then(|| Mount {
        id,
        device,
        root,
        point: PathBuf::from(std::ffi::OsStr::from_bytes(&point)),
        kind: kind.unwrap_or_default().to_vec(),
    })
}

/// A mountinfo field with its `\NNN` octal escapes undone.
fn unescape(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let of = |j: usize| u32::from(b[j] - b'0');
            out.push(u8::try_from(of(i + 1) * 64 + of(i + 2) * 8 + of(i + 3)).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// A mount to look at.
#[derive(Debug)]
struct Item {
    /// Which of the tables, and its root's descriptor.
    table: usize,
    root: RawFd,
    mount: Mount,
    line: String,
    /// On a filesystem that holds some of the run's files.
    own: bool,
}

/// What a look at a mount came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Look {
    /// It is one of the run's files.
    Match,
    /// It is not.
    Other,
    /// Its path leads to another mount, which covers it.
    Covered,
    /// It could not be looked at.
    Failed(Errno),
}

/// `statx` of `path` below `at`, or of `at` itself for an empty one.
fn statx(at: RawFd, path: &std::ffi::CStr) -> Result<libc::statx, Errno> {
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a descriptor the caller holds, a NUL-terminated path and a
    // live struct.
    let r = unsafe {
        libc::statx(
            at,
            path.as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_NO_AUTOMOUNT,
            libc::STATX_INO | libc::STATX_MNT_ID,
            &raw mut st,
        )
    };
    Errno::result(r).map(|_| st)
}

/// Looks at one mount: the call that can wait without a bound.
fn look(item: &Item, ids: &BTreeSet<(u64, u64)>) -> Look {
    let inside = item
        .mount
        .point
        .strip_prefix("/")
        .unwrap_or_else(|_| Path::new(""));
    let Ok(path) = std::ffi::CString::new(inside.as_os_str().as_bytes()) else {
        return Look::Failed(Errno::EINVAL);
    };
    let st = match statx(item.root, &path) {
        Ok(st) => st,
        Err(e) => return Look::Failed(e),
    };
    let device = libc::makedev(st.stx_dev_major, st.stx_dev_minor);
    if ids.contains(&(device, st.stx_ino)) {
        Look::Match
    } else if st.stx_mask & libc::STATX_MNT_ID != 0 && st.stx_mnt_id != item.mount.id {
        Look::Covered
    } else {
        Look::Other
    }
}

/// The child's work: says `at N` before it looks at item N and what that
/// came to after, then `done`.
fn child(items: &[Item], ids: &BTreeSet<(u64, u64)>, todo: &[usize], out: &OwnedFd) -> i32 {
    for &i in todo {
        if !send(out, format!("at {i}\n").as_bytes()) {
            return 1;
        }
        let said = match look(&items[i], ids) {
            Look::Match => format!("match {i}\n"),
            Look::Other => format!("other {i}\n"),
            Look::Covered => format!("covered {i}\n"),
            Look::Failed(e) => format!("failed {i} {}\n", e as i32),
        };
        if !send(out, said.as_bytes()) {
            return 1;
        }
    }
    i32::from(!send(out, b"done\n"))
}

/// What a child said, read as a whole each time: its answers, whether it is
/// done, and how many complete lines it has said.
fn read_answers(said: &[u8], todo: &[usize]) -> Result<(Vec<Look>, bool, usize), String> {
    let end = said.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    let text = std::str::from_utf8(&said[..end]).map_err(|e| e.to_string())?;
    let mut looks = Vec::new();
    let (mut at, mut done, mut lines) = (false, false, 0);
    for line in text.lines() {
        lines += 1;
        let mut words = line.split(' ');
        let word = words.next().unwrap_or_default();
        let item = words.next().and_then(|i| i.parse::<usize>().ok());
        let due = todo.get(looks.len()).copied();
        let ok = if word == "done" {
            done = due.is_none();
            done
        } else if word == "at" {
            let next = !at && item.is_some() && item == due;
            at = next;
            next
        } else {
            let look = match word {
                "match" => Some(Look::Match),
                "other" => Some(Look::Other),
                "covered" => Some(Look::Covered),
                "failed" => words
                    .next()
                    .and_then(|e| e.parse().ok())
                    .map(|e| Look::Failed(Errno::from_raw(e))),
                _ => None,
            };
            let fits = at && item == due && look.is_some();
            at = false;
            looks.extend(look);
            fits
        };
        if !ok {
            return Err(format!("it said {line:?}"));
        }
    }
    Ok((looks, done, lines))
}

/// What a scan found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// For each table, the lines that name the run's files.
    pub naming: Vec<Vec<String>>,
    /// Why the check did not run, or not for every mount that counts.
    pub problems: Vec<String>,
    /// Mounts that were not looked at and are not mounts of the run's files.
    pub notices: Vec<String>,
}

/// The mounts a message is about: the first of them by name, and how many.
#[derive(Default)]
struct Names {
    first: Vec<String>,
    all: usize,
}

impl Names {
    fn add(&mut self, what: String) {
        self.all += 1;
        if self.first.len() < NAMED {
            self.first.push(what);
        }
    }

    /// `N TEXT: a, b and M more`, or nothing.
    fn say(&self, one: &str, more: &str, out: &mut Vec<String>) {
        if self.all == 0 {
            return;
        }
        let rest = self.all - self.first.len();
        out.push(format!(
            "{} {}: {}{}",
            self.all,
            if self.all == 1 { one } else { more },
            self.first.join("; "),
            if rest == 0 {
                String::new()
            } else {
                format!("; and {rest} more")
            }
        ));
    }
}

/// The mounts of `tables` to look at, those of the run's own filesystems
/// first; those that a path tells already, and lines that cannot be read,
/// go to `found`.
fn sort_out(tables: &[Table], files: &Files, found: &mut Found) -> Vec<Item> {
    let mut items = Vec::new();
    let mut unread = Names::default();
    for (n, t) in tables.iter().enumerate() {
        found.naming.push(Vec::new());
        let text = match t.read() {
            Ok(text) => text,
            Err(e) => {
                found.problems.push(e);
                continue;
            }
        };
        if text.is_empty() {
            found.problems.push(format!("{} have no mount", t.what));
        }
        for line in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let shown = String::from_utf8_lossy(line).into_owned();
            let Some(mount) = parse(line) else {
                unread.add(format!("{shown:?} ({})", t.what));
                continue;
            };
            if files.hold(&mount.point) {
                found.naming[n].push(shown);
                continue;
            }
            items.push(Item {
                table: n,
                root: t.root.as_raw_fd(),
                own: files.filesystems.contains(&mount.device),
                mount,
                line: shown,
            });
        }
    }
    unread.say(
        "line of a mount table cannot be read, so its mount was not looked at",
        "lines of a mount table cannot be read, so their mounts were not looked at",
        &mut found.problems,
    );
    items.sort_by_key(|i| !i.own);
    items
}

/// How often [`scan`] calls back while it waits.
const MEANWHILE: Duration = Duration::from_millis(50);

/// How each mount ended, `None` for one not looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Looked(Look),
    /// It did not answer in this time, all that it may take.
    Stalled(Duration),
    /// The deadline came while the child was at it, before it had that time.
    Cut,
}

/// Looks at every item in children, within the bounds and until `deadline`;
/// the children that were held up, and why one gave no whole answer, if one
/// did not. `work` is what each child does, [`child`]; `meanwhile` as for
/// [`scan`].
fn run(
    items: &[Item],
    keep: &[RawFd],
    mut deadline: Instant,
    meanwhile: &mut dyn FnMut() -> bool,
    work: impl Fn(&[usize], &OwnedFd) -> i32,
) -> (Vec<Option<End>>, Vec<Child>, Option<String>) {
    let mut ends: Vec<Option<End>> = vec![None; items.len()];
    let mut left = Vec::new();
    let mut hung = BTreeSet::new();
    let mut todo: Vec<usize> = (0..items.len()).collect();
    while !todo.is_empty() && left.len() < STALLS && Instant::now() < deadline {
        let mut c = match Child::start(keep, |out| work(&todo, out)) {
            Ok(c) => c,
            Err(e) => return (ends, left, Some(e)),
        };
        let max = (todo.len() + 1) * ANSWER_MAX;
        let mut lines = 0;
        let mut since = Instant::now();
        // What it had said, why it is not whole, and how the mount it was at
        // ended.
        let (looks, broken, at) = loop {
            // Read before the clock is judged: after a stop of this process
            // what the child said meanwhile counts.
            let now = Instant::now();
            if meanwhile() {
                deadline = deadline.min(now);
            }
            let (looks, done, said) = match c.take(max).and_then(|()| read_answers(c.said(), &todo))
            {
                Ok(read) => read,
                Err(e) => break (Vec::new(), Some(e), None),
            };
            if done {
                break (looks, None, None);
            }
            if c.ended() {
                let how = match c.status() {
                    Some(Err(e)) => e,
                    _ => "it stopped before it was done".into(),
                };
                break (looks, Some(how), None);
            }
            if said > lines {
                (lines, since) = (said, now);
            }
            let limit = todo
                .get(looks.len())
                .map_or(OWN_WITHIN, |&i| within(&items[i]));
            let until = (since + limit).min(deadline);
            let Some(wait) = until.checked_duration_since(now).filter(|w| !w.is_zero()) else {
                let waited = now.saturating_duration_since(since);
                let at = if waited >= limit {
                    Some(End::Stalled(waited))
                } else {
                    // Two lines for each answer, and one before the next.
                    (said > 2 * looks.len()).then_some(End::Cut)
                };
                break (looks, None, at);
            };
            let wait = PollTimeout::try_from(wait.min(MEANWHILE)).unwrap_or(PollTimeout::MAX);
            if let Some(pipe) = c.pipe() {
                let _ = poll(&mut [PollFd::new(pipe.as_fd(), PollFlags::POLLIN)], wait);
            }
        };
        for (&i, &l) in todo.iter().zip(&looks) {
            ends[i] = Some(End::Looked(l));
        }
        todo.drain(..looks.len());
        c.kill();
        left.push(c);
        if broken.is_some() {
            return (ends, left, broken);
        }
        if todo.is_empty() {
            break;
        }
        ends[todo[0]] = at;
        if !matches!(at, Some(End::Stalled(_))) {
            // The deadline. The mount had not had its time, as when this
            // process was stopped meanwhile: it is not called slow.
            break;
        }
        // The first of the rest did not answer. Other mounts of the same
        // filesystem would not either; but one of the run's own may be held
        // up by what covers it, and the next may not be.
        let i = todo.remove(0);
        if !items[i].own {
            hung.insert(items[i].mount.device);
            todo.retain(|&j| !hung.contains(&items[j].mount.device));
        }
    }
    (ends, left, None)
}

const fn within(item: &Item) -> Duration {
    if item.own { OWN_WITHIN } else { OTHER_WITHIN }
}

/// The mounts of `tables` that name any of `files`, the run's directories and
/// all in them; when these could not be listed, that is a problem.
///
/// It forks, so the caller must have one thread; it returns within the
/// bounds of the module. While it waits it calls
/// `meanwhile` every [`MEANWHILE`]; once that says true, the mounts not yet
/// looked at are judged as when the time is up.
#[must_use]
pub fn scan(
    tables: &[Table],
    files: Result<Files, String>,
    meanwhile: &mut dyn FnMut() -> bool,
) -> Found {
    let mut found = Found::default();
    let files = match files {
        Ok(f) => f,
        Err(e) => {
            found.naming.resize(tables.len(), Vec::new());
            found.problems.push(e);
            return found;
        }
    };
    let from = Instant::now();
    if files.given.is_empty() {
        found.naming.resize(tables.len(), Vec::new());
        return found;
    }
    let items = sort_out(tables, &files, &mut found);
    let keep: Vec<RawFd> = tables.iter().map(|t| t.root.as_raw_fd()).collect();
    let (ends, children, broken) = run(&items, &keep, from + ALL_WITHIN, meanwhile, |todo, out| {
        child(&items, &files.ids, todo, out)
    });
    // For judging and then reaping.
    let deadline = Instant::now() + REAP_WITHIN;
    judge(tables, &items, &ends, &files, broken.as_deref(), &mut found);
    let mut stuck = Vec::new();
    for c in children {
        let wait = deadline.saturating_duration_since(Instant::now());
        stuck.extend(c.reap(wait).err());
    }
    if !stuck.is_empty() {
        let to = if found.problems.is_empty() {
            &mut found.notices
        } else {
            &mut found.problems
        };
        to.push(format!(
            "a process that looked at the mounts was left: {}",
            stuck.join("; ")
        ));
    }
    found
}

/// Says what each mount's end means for the check.
fn judge(
    tables: &[Table],
    items: &[Item],
    ends: &[Option<End>],
    files: &Files,
    broken: Option<&str>,
    found: &mut Found,
) {
    if let Some(e) = broken {
        found
            .problems
            .push(format!("the process that looks at the mounts failed: {e}"));
    }
    // One that is gone by now was unmounted while the scan ran. Each table
    // is read again once, for all of them.
    let now: Vec<Option<BTreeSet<u64>>> = tables
        .iter()
        .map(|t| {
            let text = t.read().ok()?;
            let mounts = text.split(|&b| b == b'\n').filter_map(parse);
            Some(mounts.map(|m| m.id).collect())
        })
        .collect();
    let still = |item: &Item| {
        now[item.table]
            .as_ref()
            .is_none_or(|ids| ids.contains(&item.mount.id))
    };
    let (mut own, mut told, mut above) = (Names::default(), Names::default(), Names::default());
    let (mut stalled, mut failed, mut left) =
        (Names::default(), Names::default(), Names::default());
    for (item, end) in items.iter().zip(ends) {
        let name = format!(
            "{} ({})",
            item.mount.point.display(),
            tables[item.table].what
        );
        let said = match end {
            Some(End::Looked(Look::Match)) => {
                found.naming[item.table].push(item.line.clone());
                continue;
            }
            Some(End::Looked(Look::Other)) => continue,
            Some(End::Looked(Look::Covered)) if !item.own || !still(item) => continue,
            Some(End::Looked(Look::Failed(_))) if item.own && !still(item) => continue,
            Some(End::Looked(Look::Covered)) => "another mount covers it".to_owned(),
            Some(End::Looked(Look::Failed(e))) => e.desc().to_owned(),
            Some(End::Stalled(t)) => format!("no answer in {:.1} s", t.as_secs_f64()),
            Some(End::Cut) => "the time was up before an answer was seen".to_owned(),
            None => "not looked at".to_owned(),
        };
        let named = format!("{name}: {said}");
        match end {
            _ if item.own => match settle(&item.mount, files) {
                Told::Named => found.naming[item.table].push(item.line.clone()),
                Told::Not => told.add(named),
                Told::Above => above.add(named),
                Told::Cannot(why) => own.add(format!("{named}, and {why}")),
            },
            Some(End::Stalled(_)) => stalled.add(named),
            Some(_) => failed.add(named),
            None => left.add(name),
        }
    }
    own.say(
        "mount of a filesystem that holds the run's files could not be looked at",
        "mounts of filesystems that hold the run's files could not be looked at",
        &mut found.problems,
    );
    for (names, one, more) in [
        (
            &told,
            "mount of a filesystem that holds the run's files could not be looked at, and by its entry in mountinfo is not one of them",
            "mounts of filesystems that hold the run's files could not be looked at, and by their entries in mountinfo are not among them",
        ),
        (
            &above,
            "mount of a filesystem that holds the run's files could not be looked at, and by its entry in mountinfo is not one of them, but of a directory they are in, so they can be seen through it",
            "mounts of filesystems that hold the run's files could not be looked at, and by their entries in mountinfo are not among them, but of directories they are in, so they can be seen through these",
        ),
        (
            &stalled,
            "mount of another filesystem did not answer, and cannot be one of the run's files",
            "mounts of other filesystems did not answer, and cannot be the run's files",
        ),
        (
            &failed,
            "mount of another filesystem could not be looked at, and cannot be one of the run's files",
            "mounts of other filesystems could not be looked at, and cannot be the run's files",
        ),
        (
            &left,
            "mount of another filesystem was not looked at, and cannot be one of the run's files",
            "mounts of other filesystems were not looked at, and cannot be the run's files",
        ),
    ] {
        names.say(one, more, &mut found.notices);
    }
}

/// [`scan`] of one table in this process, with no bound and any number of
/// threads: for the tests of the receiver, which make the mounts
/// themselves.
///
/// # Errors
/// When a mount could not be looked at, of whatever filesystem.
pub fn naming_unbounded(table: Table, dirs: &[&Path]) -> Result<Vec<String>, String> {
    let mut found = Found::default();
    let files = Files::of(dirs)?;
    let tables = [table];
    let items = sort_out(&tables, &files, &mut found);
    let ends: Vec<_> = items
        .iter()
        .map(|i| Some(End::Looked(look(i, &files.ids))))
        .collect();
    judge(&tables, &items, &ends, &files, None, &mut found);
    if found.problems.is_empty() {
        Ok(found.naming.swap_remove(0))
    } else {
        Err(found.problems.join("; "))
    }
}

/// For the tests that hold mountinfo's fourth field to `stat`.
///
/// Of the mounts of `table` on the filesystems of `dirs`: how many a `stat`
/// and the field judge alike, and the lines on which they do not agree or
/// the field cannot tell.
///
/// # Errors
/// When `dirs` or the table cannot be read.
pub fn compare(table: Table, dirs: &[&Path]) -> Result<(usize, Vec<String>), String> {
    let mut found = Found::default();
    let files = Files::of(dirs)?;
    let tables = [table];
    let items = sort_out(&tables, &files, &mut found);
    if !found.problems.is_empty() {
        return Err(found.problems.join("; "));
    }
    let (mut agreed, mut not) = (0, Vec::new());
    for item in items.iter().filter(|i| i.own) {
        let by_stat = look(item, &files.ids);
        match (by_stat, settle(&item.mount, &files)) {
            (Look::Match, Told::Named) | (Look::Other, Told::Not | Told::Above) => agreed += 1,
            (Look::Covered | Look::Failed(_), _) => {}
            (_, told) => not.push(format!("{by_stat:?} {told:?}: {}", item.line)),
        }
    }
    Ok((agreed, not))
}

#[cfg(test)]
mod tests;
