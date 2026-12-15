//! `--workspace-copy DIR` under `--profile native` (plan §7.1, `copy`).
//!
//! P copies DIR, as the caller, into a directory of its own for the run
//! under the caller's cache ([`runs_dir`]), holding a lock file there for the
//! run's lifetime. Stage I, root of the run's user namespace, gives the copy
//! to the command's ID and mounts an overlay at DIR's host path (nosuid,
//! nodev) as the command's working directory: the copy is its lower layer,
//! never written again, and the command's changes go to a bounded tmpfs
//! upper ([`crate::overlay`], `--write-max`; bn-2z7). Stage I removes the
//! copy once the command and everything it left running have ended: the
//! caller cannot remove files a subordinate ID owns (plan §14.5). P then
//! removes the run's directory.
//!
//! The host tree is only read. Links are copied as links and never followed;
//! hard links within the tree stay linked; sockets, FIFOs and devices are
//! left out and listed, and so is anything on another filesystem below DIR.
//! Set-user-ID and set-group-ID bits are dropped. A tree that changes while
//! it is copied yields a mix: the report calls the input captured bytes.
//!
//! `--workspace-overlay DIR` (plan §7.1, `overlay`; bn-16s) makes the same
//! copy with one difference: every file with data must be a reflink of
//! DIR's file (`FICLONE`), sharing its blocks, and the run is refused when
//! one cannot be. That copy is the overlay's lower layer, which nothing
//! writes, and stays the caller's; P removes it. The upper and work
//! directories are not here: they are on a bounded tmpfs that stage I makes
//! in the run's namespaces ([`crate::overlay`]), gone with them.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use nix::errno::Errno;
use nix::fcntl::{AtFlags, OFlag, OpenHow, ResolveFlag, openat2};
use nix::sys::stat::{FileStat, Mode, SFlag, fstat, fstatat};

/// Deepest directory nesting copied; deeper refuses the run.
const DEPTH: usize = 256;
/// Entries listed by name in a report or refusal.
const LISTED: usize = 10;
/// The copy's name in the run's directory: with an overlay, its lower layer.
pub const TREE: &str = "tree";

/// How the command gets its workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `--workspace-copy`: a copy, the command's own.
    Copy,
    /// `--workspace-overlay`: an overlay over a reflink import.
    Overlay,
}

impl Kind {
    /// The option that asks for it.
    #[must_use]
    pub const fn flag(self) -> &'static str {
        match self {
            Self::Copy => "--workspace-copy",
            Self::Overlay => "--workspace-overlay",
        }
    }

    /// The report's name for it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Copy => "copy",
            Self::Overlay => "overlay",
        }
    }

    /// `message` with its leading `--workspace-copy` (the copy's own
    /// messages) naming this mode's option instead.
    #[must_use]
    pub fn named(self, message: String) -> String {
        match message.strip_prefix(Self::Copy.flag()) {
            Some(rest) if self == Self::Overlay => format!("{}{rest}", self.flag()),
            _ => message,
        }
    }
}

/// What was copied.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Copied {
    /// Regular files, counting each hard-linked file once.
    pub files: u64,
    /// Directories, the top one included.
    pub dirs: u64,
    /// Symbolic links.
    pub symlinks: u64,
    /// Further names for a file already copied.
    pub hard_links: u64,
    /// Bytes of file content.
    pub bytes: u64,
    /// Left out, relative to the tree, with why.
    pub skipped: Vec<(PathBuf, &'static str)>,
    /// How long the copy took.
    pub millis: u64,
}

/// A run's directory: the lock P holds for the run's lifetime, and the copy.
#[derive(Debug)]
pub struct RunDir {
    /// The run's directory.
    pub path: PathBuf,
    /// Held, locked, until the run's directory is removed.
    pub lock: fs::File,
    /// The copy's top directory as P made it.
    pub tree: crate::grants::Object,
}

/// Where runs' directories go: `$XDG_CACHE_HOME/playpen/runs`, or
/// `~/.cache/playpen/runs` with the home from the account database. Not a
/// tmpfs: a copy there would count against the run's memory (plan §14.5).
///
/// # Errors
/// When neither gives an absolute path.
pub fn runs_dir() -> Result<PathBuf, String> {
    if let Some(x) = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from)
        && x.is_absolute()
    {
        return Ok(x.join("playpen/runs"));
    }
    nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map(|u| u.dir)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(".cache/playpen/runs"))
        .ok_or_else(|| {
            "--workspace-copy needs a cache directory: set XDG_CACHE_HOME, or have a home in the account database"
                .into()
        })
}

fn err(what: &str, e: impl std::fmt::Display) -> String {
    format!("--workspace-copy: cannot {what}: {e}")
}

pub(crate) fn open_dir_beneath(parent: impl AsFd, name: &Path) -> nix::Result<OwnedFd> {
    openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_XDEV,
            ),
    )
}

/// Opens `source` from `/` following no link, and refuses it unless it is
/// the directory P checked.
fn open_source(source: &crate::grants::Object) -> Result<OwnedFd, String> {
    let root = fs::File::open("/").map_err(|e| err("open /", e))?;
    let fd = openat2(
        &root,
        source.path.as_path(),
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_MAGICLINKS),
    )
    .map_err(|e| {
        err(
            &format!("open {} without following a link", source.path.display()),
            e,
        )
    })?;
    let st = fstat(&fd).map_err(|e| err("stat the tree", e))?;
    if (st.st_dev, st.st_ino) != (source.dev, source.ino) {
        return Err(format!(
            "--workspace-copy: {} changed after playpen checked it; nothing was copied",
            source.path.display()
        ));
    }
    Ok(fd)
}

/// The names in the directory `fd`, without `.` and `..`.
pub(crate) fn names(fd: &OwnedFd) -> nix::Result<Vec<OsString>> {
    let dup = fd.try_clone().map_err(|_| Errno::EMFILE)?;
    let mut dir = nix::dir::Dir::from_fd(dup)?;
    let mut out = Vec::new();
    for entry in dir.iter() {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name != b"." && name != b".." {
            out.push(OsStr::from_bytes(name).to_os_string());
        }
    }
    Ok(out)
}

const fn kind(st: &FileStat) -> SFlag {
    SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits())
}

/// Mode bits a copy keeps: permissions and the sticky bit, not set-ID bits.
const fn kept_mode(st: &FileStat) -> Mode {
    Mode::from_bits_truncate(st.st_mode & 0o1777)
}

const fn times(st: &FileStat) -> [nix::sys::time::TimeSpec; 2] {
    [
        nix::sys::time::TimeSpec::new(st.st_atime, st.st_atime_nsec),
        nix::sys::time::TimeSpec::new(st.st_mtime, st.st_mtime_nsec),
    ]
}

struct Copier {
    dev: u64,
    /// A hard-linked file's (dev, ino) and the path of its first copy.
    linked: HashMap<(u64, u64), PathBuf>,
    out: Copied,
    /// The copy's top directory, for `linkat`.
    top: OwnedFd,
    /// With `--workspace-overlay`: the tree and the runs directory, named
    /// when a file cannot be a reflink; every file with data must be.
    reflink: Option<(PathBuf, PathBuf)>,
}

impl Copier {
    /// Copies the contents of `src` into `dst`, both directories at `rel`.
    fn dir(
        &mut self,
        src: &OwnedFd,
        dst: &OwnedFd,
        rel: &Path,
        depth: usize,
    ) -> Result<(), String> {
        if depth > DEPTH {
            return Err(format!(
                "--workspace-copy: {} is nested more than {DEPTH} directories deep",
                rel.display()
            ));
        }
        let shown = |name: &OsStr| rel.join(name);
        for name in names(src).map_err(|e| err(&format!("list {}", rel.display()), e))? {
            let path = shown(&name);
            let st = match fstatat(src, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                // Gone since it was listed.
                Err(Errno::ENOENT) => continue,
                Err(e) => return Err(err(&format!("inspect {}", path.display()), e)),
            };
            match kind(&st) {
                SFlag::S_IFDIR => self.subdir(src, dst, &name, &path, &st, depth)?,
                SFlag::S_IFREG => self.file(src, dst, &name, &path, &st)?,
                SFlag::S_IFLNK => {
                    let target = readlinkat(src, &name, &path)?;
                    nix::unistd::symlinkat(target.as_os_str(), dst, name.as_os_str())
                        .map_err(|e| err(&format!("create the link {}", path.display()), e))?;
                    self.out.symlinks += 1;
                }
                SFlag::S_IFSOCK => self.out.skipped.push((path, "socket")),
                SFlag::S_IFIFO => self.out.skipped.push((path, "FIFO")),
                _ => self.out.skipped.push((path, "device")),
            }
        }
        Ok(())
    }

    fn subdir(
        &mut self,
        src: &OwnedFd,
        dst: &OwnedFd,
        name: &OsStr,
        path: &Path,
        st: &FileStat,
        depth: usize,
    ) -> Result<(), String> {
        if st.st_dev != self.dev {
            self.out
                .skipped
                .push((path.to_path_buf(), "another filesystem"));
            return Ok(());
        }
        let from = match open_dir_beneath(src, Path::new(name)) {
            Ok(fd) => fd,
            Err(Errno::EXDEV) => {
                self.out
                    .skipped
                    .push((path.to_path_buf(), "another filesystem"));
                return Ok(());
            }
            Err(Errno::EACCES) => {
                self.out.skipped.push((path.to_path_buf(), "unreadable"));
                return Ok(());
            }
            Err(e) => return Err(err(&format!("open {}", path.display()), e)),
        };
        let now = fstat(&from).map_err(|e| err(&format!("stat {}", path.display()), e))?;
        if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) {
            return Err(format!(
                "--workspace-copy: {} changed while it was copied; nothing was run",
                path.display()
            ));
        }
        nix::sys::stat::mkdirat(dst, name, Mode::from_bits_truncate(0o700))
            .map_err(|e| err(&format!("create {}", path.display()), e))?;
        let to = open_dir_beneath(dst, Path::new(name))
            .map_err(|e| err(&format!("open the copy of {}", path.display()), e))?;
        self.out.dirs += 1;
        self.dir(&from, &to, path, depth + 1)?;
        finish(&to, &now, path)
    }

    fn file(
        &mut self,
        src: &OwnedFd,
        dst: &OwnedFd,
        name: &OsStr,
        path: &Path,
        st: &FileStat,
    ) -> Result<(), String> {
        let key = (st.st_dev, st.st_ino);
        // Another filesystem, or a file bound here from elsewhere on this
        // one: left out like a directory there (review cr-1j0gyw). The open
        // below crosses no mount either, for the hard-link path too.
        if st.st_dev != self.dev {
            self.out
                .skipped
                .push((path.to_path_buf(), "another filesystem"));
            return Ok(());
        }
        // Non-blocking: a FIFO put here since the listing must not stall the
        // copy; its type is checked once it is open.
        let from = match openat2(
            src,
            Path::new(name),
            OpenHow::new()
                .flags(OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC)
                .resolve(
                    ResolveFlag::RESOLVE_BENEATH
                        | ResolveFlag::RESOLVE_NO_SYMLINKS
                        | ResolveFlag::RESOLVE_NO_XDEV,
                ),
        ) {
            Ok(fd) => fd,
            Err(Errno::EXDEV) => {
                self.out
                    .skipped
                    .push((path.to_path_buf(), "another filesystem"));
                return Ok(());
            }
            Err(Errno::ENOENT) => return Ok(()),
            Err(Errno::EACCES) => {
                self.out.skipped.push((path.to_path_buf(), "unreadable"));
                return Ok(());
            }
            Err(e) => return Err(err(&format!("open {}", path.display()), e)),
        };
        let now = fstat(&from).map_err(|e| err(&format!("stat {}", path.display()), e))?;
        if (now.st_dev, now.st_ino) != key || kind(&now) != SFlag::S_IFREG {
            return Err(format!(
                "--workspace-copy: {} changed while it was copied; nothing was run",
                path.display()
            ));
        }
        if st.st_nlink > 1
            && let Some(first) = self.linked.get(&key)
        {
            nix::unistd::linkat(&self.top, first.as_path(), dst, name, AtFlags::empty())
                .map_err(|e| err(&format!("link {}", path.display()), e))?;
            self.out.hard_links += 1;
            return Ok(());
        }
        let to = nix::fcntl::openat(
            dst,
            name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| err(&format!("create the copy of {}", path.display()), e))?;
        let (from, to) = (fs::File::from(from), fs::File::from(to));
        match (clone_file(&from, &to), &self.reflink) {
            (Ok(()), _) => {}
            // Nothing to share: an empty file is complete as made.
            (Err(_), Some(_)) if now.st_size == 0 => {}
            (Err(e), Some((tree, runs))) => return Err(unshared(tree, runs, path, e)),
            (Err(_), None) => {
                std::io::copy(&mut &from, &mut &to)
                    .map_err(|e| err(&format!("copy {}", path.display()), e))?;
            }
        }
        let to = OwnedFd::from(to);
        finish(&to, &now, path)?;
        self.out.files += 1;
        self.out.bytes += u64::try_from(now.st_size).unwrap_or(0);
        if st.st_nlink > 1 {
            self.linked.insert(key, path.to_path_buf());
        }
        Ok(())
    }
}

fn readlinkat(dir: &OwnedFd, name: &OsStr, path: &Path) -> Result<OsString, String> {
    nix::fcntl::readlinkat(dir, name)
        .map_err(|e| err(&format!("read the link {}", path.display()), e))
}

/// Renames `from` to `to`, refusing (`EEXIST`) when `to` exists:
/// `renameat2(RENAME_NOREPLACE)` as a system call, which nix offers only
/// with glibc and the release binary is built with musl.
fn rename_noreplace(from: &Path, to: &Path) -> Result<(), Errno> {
    let from = std::ffi::CString::new(from.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    let to = std::ffi::CString::new(to.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    // SAFETY: both are valid C strings that outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if r == 0 { Ok(()) } else { Err(Errno::last()) }
}

/// A reflink of `from` into `to` where the filesystem has them.
fn clone_file(from: &fs::File, to: &fs::File) -> Result<(), Errno> {
    // FICLONE, _IOW(0x94, 9, int); it fits the ioctl request type of both
    // glibc (c_ulong) and musl (c_int).
    const FICLONE: libc::Ioctl = 0x4004_9409;
    // SAFETY: both descriptors are open for the call; FICLONE takes the
    // source descriptor as its argument and writes no memory.
    if unsafe { libc::ioctl(to.as_raw_fd(), FICLONE, from.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(Errno::last())
    }
}

/// Why `--workspace-overlay` stops at `path`, which could not be a reflink
/// of the tree's file: a refusal naming `--workspace-copy` where the
/// filesystems cannot share data, an error otherwise.
fn unshared(tree: &Path, runs: &Path, path: &Path, e: Errno) -> String {
    match e {
        Errno::EOPNOTSUPP | Errno::EXDEV | Errno::EINVAL | Errno::ENOTTY => format!(
            "--workspace-overlay needs {} and playpen's run directories ({}) on one filesystem that can share file data (btrfs or xfs), for the overlay's lower layer: a reflink of {} could not be made ({e}); use --workspace-copy, or set XDG_CACHE_HOME to a directory on the tree's filesystem",
            tree.display(),
            runs.display(),
            path.display()
        ),
        _ => format!(
            "--workspace-overlay: cannot make a reflink of {} for the overlay's lower layer: {e}",
            path.display()
        ),
    }
}

/// Sets a copy's mode and times from `st`, once its contents are in.
fn finish(fd: &OwnedFd, st: &FileStat, path: &Path) -> Result<(), String> {
    nix::sys::stat::fchmod(fd, kept_mode(st)).map_err(|e| {
        err(
            &format!("set the mode of the copy of {}", path.display()),
            e,
        )
    })?;
    let [atime, mtime] = times(st);
    nix::sys::stat::futimens(fd, &atime, &mtime).map_err(|e| {
        err(
            &format!("set the times of the copy of {}", path.display()),
            e,
        )
    })
}

/// Makes the run's directory below `runs`, locks it, and copies `source`
/// into it; with [`Kind::Overlay`], by reflink only.
///
/// # Errors
/// When the directory cannot be made or the copy fails; what was copied is
/// removed again then. Messages name `mode`'s option.
pub fn prepare(
    source: &crate::grants::Object,
    runs: &Path,
    kind: Kind,
) -> Result<(RunDir, Copied), String> {
    prepare_as(source, runs, kind).map_err(|e| kind.named(e))
}

fn prepare_as(
    source: &crate::grants::Object,
    runs: &Path,
    kind: Kind,
) -> Result<(RunDir, Copied), String> {
    use std::os::unix::fs::MetadataExt as _;
    // Only plain names: a `..` after a part that does not exist yet cannot
    // be resolved before it is made (review cr-1j0gyw).
    if !runs.is_absolute()
        || runs
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(format!(
            "--workspace-copy: playpen's run directories ({}) need an absolute path without . or ..; set XDG_CACHE_HOME to one",
            runs.display()
        ));
    }
    refuse_overlap(&resolved(runs), source)?;
    fs::create_dir_all(runs).map_err(|e| err(&format!("create {}", runs.display()), e))?;
    // Again where it was made, through whatever links lie on the way now.
    let made_at =
        fs::canonicalize(runs).map_err(|e| err(&format!("resolve {}", runs.display()), e))?;
    refuse_overlap(&made_at, source)?;
    let started = Instant::now();
    let (path, lock) = fresh_dir(runs)?;
    let made = (|| {
        let reflink = (kind == Kind::Overlay).then(|| (source.path.clone(), made_at.clone()));
        let copied = copy_into(source, &path, reflink)?;
        let meta = fs::symlink_metadata(path.join(TREE)).map_err(|e| err("inspect the copy", e))?;
        Ok::<_, String>((copied, meta))
    })();
    match made {
        Ok((mut copied, meta)) => {
            copied.millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let tree = crate::grants::Object {
                path: path.join(TREE),
                dev: meta.dev(),
                ino: meta.ino(),
            };
            Ok((RunDir { path, lock, tree }, copied))
        }
        Err(e) => match remove_run_dir(&path) {
            Ok(()) => Err(e),
            Err(left) => Err(format!(
                "{e}; and what was copied could not be removed ({left}): it is left at {}",
                path.display()
            )),
        },
    }
}

/// Refuses a copy whose `source` lies in `at` or holds it.
///
/// `at` is a directory playpen writes the run into (made or not yet), resolved
/// through any links on its way as [`prepare`] resolves its run
/// directories. The hostile preview checks its own directories with it.
///
/// # Errors
/// When they overlap.
pub fn refuse_source_overlap(at: &Path, source: &crate::grants::Object) -> Result<(), String> {
    refuse_overlap(&resolved(at), source)
}

fn refuse_overlap(at: &Path, source: &crate::grants::Object) -> Result<(), String> {
    if at.starts_with(&source.path) || source.path.starts_with(at) {
        return Err(format!(
            "--workspace-copy: playpen's run directories ({}) would lie in {} or hold it, and the copy would copy itself; set XDG_CACHE_HOME outside it",
            at.display(),
            source.path.display()
        ));
    }
    Ok(())
}

/// `path` with its longest existing prefix made canonical: where it would
/// be once made, through any links on the way.
fn resolved(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = path.to_path_buf();
    loop {
        if let Ok(c) = fs::canonicalize(&at) {
            return rest.iter().rev().fold(c, |p, n: &OsString| p.join(n));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_os_string());
                at = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// The prefix of a run's directory while it is made, before it holds its
/// lock: [`crate::reap`] leaves such a directory alone until it is older
/// than a launch takes to get that far.
pub const FORMING_PREFIX: &str = "forming-";

/// A new run directory below `runs`, the caller's alone, and its lock,
/// held.
///
/// It is made and locked as `forming-...` and only then renamed to
/// `run-...`: a directory with the `run-` prefix always has its lock held
/// from the moment it can be seen, so [`crate::reap`], which takes a
/// `run-` directory whose lock it can take for a dead run's, cannot remove
/// it while it starts (review bn-1gw F4).
fn fresh_dir(runs: &Path) -> Result<(PathBuf, fs::File), String> {
    use std::os::unix::fs::DirBuilderExt as _;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!("{}-{stamp}", std::process::id());
    let forming = runs.join(format!("{FORMING_PREFIX}{name}"));
    let path = runs.join(format!("run-{name}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&forming)
        .map_err(|e| err(&format!("create {}", forming.display()), e))?;
    let locked = private(&forming)
        .and_then(|()| lock_file(&forming))
        .and_then(|lock| {
            rename_noreplace(&forming, &path)
                .map(|()| lock)
                .map_err(|e| {
                    err(
                        &format!("rename {} to {}", forming.display(), path.display()),
                        e,
                    )
                })
        });
    match locked {
        Ok(lock) => Ok((path, lock)),
        Err(e) => {
            let _ = remove_run_dir(&forming);
            Err(e)
        }
    }
}

/// Makes the run's directory the caller's alone, whatever the umask, and
/// checks it: no other host user may reach what is in it, the copy or the
/// overlay's import, which are the caller's (plan §7.1).
fn private(path: &Path) -> Result<(), String> {
    let fd = nix::fcntl::open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| err(&format!("open {}", path.display()), e))?;
    nix::sys::stat::fchmod(&fd, Mode::from_bits_truncate(0o700))
        .map_err(|e| err(&format!("set the mode of {}", path.display()), e))?;
    let st = fstat(&fd).map_err(|e| err(&format!("stat {}", path.display()), e))?;
    if st.st_uid == nix::unistd::getuid().as_raw() && st.st_mode & 0o7777 == 0o700 {
        Ok(())
    } else {
        Err(format!(
            "--workspace-copy: the run's directory {} is not yours alone (owner {}, mode {:o}); nothing was run",
            path.display(),
            st.st_uid,
            st.st_mode & 0o7777
        ))
    }
}

fn lock_file(run: &Path) -> Result<fs::File, String> {
    let lock = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(run.join("lock"))
        .map_err(|e| err("create the run's lock", e))?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(err(
            "lock the run's directory",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(lock)
}

fn copy_into(
    source: &crate::grants::Object,
    run: &Path,
    reflink: Option<(PathBuf, PathBuf)>,
) -> Result<Copied, String> {
    let src = open_source(source)?;
    let st = fstat(&src).map_err(|e| err("stat the tree", e))?;
    let run_fd = fs::File::open(run).map_err(|e| err(&format!("open {}", run.display()), e))?;
    nix::sys::stat::mkdirat(&run_fd, TREE, Mode::from_bits_truncate(0o700))
        .map_err(|e| err("create the copy", e))?;
    let top = open_dir_beneath(&run_fd, Path::new(TREE)).map_err(|e| err("open the copy", e))?;
    let mut c = Copier {
        dev: st.st_dev,
        linked: HashMap::new(),
        out: Copied {
            dirs: 1,
            ..Copied::default()
        },
        top: top.try_clone().map_err(|e| err("dup", e))?,
        reflink,
    };
    c.dir(&src, &top, Path::new(""), 0)?;
    finish(&top, &st, Path::new("."))?;
    Ok(c.out)
}

/// Removes the run's directory: what P made in it. The copy must be gone or
/// still the caller's.
///
/// # Errors
/// With the first entry that could not be removed.
pub fn remove_run_dir(run: &Path) -> Result<(), String> {
    let (Some(parent), Some(name)) = (run.parent(), run.file_name()) else {
        return Err(err("remove the run's directory", "it has no parent"));
    };
    let parent = OwnedFd::from(
        fs::File::open(parent).map_err(|e| err(&format!("open {}", parent.display()), e))?,
    );
    remove_tree(&parent, name)
}

type Id = (u64, u64);

fn id_of(fd: &OwnedFd) -> nix::Result<Id> {
    fstat(fd).map(|st| (st.st_dev, st.st_ino))
}

/// Removes `name` below the directory `parent` with everything in it,
/// following no link and crossing no mount.
///
/// Iterative, holding one directory open at a time: the command can make a
/// tree deeper than any stack or descriptor limit (review cr-1j0gyw). It
/// climbs back through `..`, checked against the directory it came from.
///
/// # Errors
/// With the first entry that could not be removed.
pub fn remove_tree(parent: &OwnedFd, name: impl AsRef<OsStr>) -> Result<(), String> {
    let name = name.as_ref();
    let mut cur = match open_for_removal(parent, Path::new(name)) {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return Ok(()),
        Err(e) => return Err(err(&format!("open {}", Path::new(name).display()), e)),
    };
    // Above `cur`, inside the tree: each directory's identity and the name
    // of the one below it.
    let mut above: Vec<(Id, OsString)> = Vec::new();
    let at = |above: &[(Id, OsString)], last: &OsStr| -> String {
        let mut p = PathBuf::from(name);
        for (_, n) in above {
            p.push(n);
        }
        p.push(last);
        p.display().to_string()
    };
    loop {
        let mut down = None;
        for entry in
            names(&cur).map_err(|e| err(&format!("list {}", at(&above, OsStr::new(""))), e))?
        {
            let st = match fstatat(&cur, entry.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::ENOENT) => continue,
                Err(e) => return Err(err(&format!("inspect {}", at(&above, &entry)), e)),
            };
            if kind(&st) == SFlag::S_IFDIR {
                down = Some(entry);
                break;
            }
            nix::unistd::unlinkat(
                &cur,
                entry.as_os_str(),
                nix::unistd::UnlinkatFlags::NoRemoveDir,
            )
            .map_err(|e| err(&format!("remove {}", at(&above, &entry)), e))?;
        }
        if let Some(entry) = down {
            let sub = open_for_removal(&cur, Path::new(&entry))
                .map_err(|e| err(&format!("open {}", at(&above, &entry)), e))?;
            let here = id_of(&cur).map_err(|e| err("stat a directory being removed", e))?;
            above.push((here, entry));
            cur = sub;
            continue;
        }
        // `cur` is empty: up one, and remove it there.
        let Some((want, below)) = above.pop() else {
            break;
        };
        let up = nix::fcntl::openat(
            &cur,
            "..",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| err("climb back up the tree being removed", e))?;
        if id_of(&up).ok() != Some(want) {
            return Err(err(
                &format!("remove {}", at(&above, &below)),
                "its parent moved during the removal",
            ));
        }
        cur = up;
        nix::unistd::unlinkat(
            &cur,
            below.as_os_str(),
            nix::unistd::UnlinkatFlags::RemoveDir,
        )
        .map_err(|e| err(&format!("remove {}", at(&above, &below)), e))?;
    }
    drop(cur);
    nix::unistd::unlinkat(parent, name, nix::unistd::UnlinkatFlags::RemoveDir)
        .map_err(|e| err(&format!("remove {}", Path::new(name).display()), e))
}

/// Opens the directory `name` below `parent` for removing its entries,
/// giving its owner read, write and search on it first: a directory closed
/// even to its owner cannot be opened to list it. Follows no link and
/// crosses no mount; refuses a directory swapped between the two opens.
fn open_for_removal(parent: &OwnedFd, name: &Path) -> nix::Result<OwnedFd> {
    let held = openat2(
        parent,
        name,
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_XDEV,
            ),
    )?;
    let st = fstat(&held)?;
    if st.st_mode & 0o700 != 0o700 {
        // Through the descriptor's own entry: the directory just opened,
        // whatever its name leads to now.
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(
            format!("/proc/self/fd/{}", held.as_raw_fd()),
            fs::Permissions::from_mode((st.st_mode & 0o7777) | 0o700),
        )
        .map_err(|e| Errno::from_raw(e.raw_os_error().unwrap_or(libc::EIO)))?;
    }
    let fd = open_dir_beneath(parent, name)?;
    if id_of(&fd)? == (st.st_dev, st.st_ino) {
        Ok(fd)
    } else {
        Err(Errno::ESTALE)
    }
}

/// Gives everything below and including the directory `top` to `id`,
/// following no link. Run in stage I before the command starts.
///
/// # Errors
/// With the first entry that could not be changed.
pub fn chown_tree(top: &OwnedFd, id: u32) -> Result<(), String> {
    let (uid, gid) = (
        Some(nix::unistd::Uid::from_raw(id)),
        Some(nix::unistd::Gid::from_raw(id)),
    );
    nix::unistd::fchown(top, uid, gid).map_err(|e| err("give the copy to the command", e))?;
    chown_contents(top, Path::new(""), uid, gid, 0)
}

fn chown_contents(
    dir: &OwnedFd,
    rel: &Path,
    uid: Option<nix::unistd::Uid>,
    gid: Option<nix::unistd::Gid>,
    depth: usize,
) -> Result<(), String> {
    if depth > DEPTH {
        return Err(format!(
            "--workspace-copy: the copy is nested more than {DEPTH} deep"
        ));
    }
    for name in names(dir).map_err(|e| err(&format!("list the copy's {}", rel.display()), e))? {
        let path = rel.join(&name);
        nix::unistd::fchownat(
            dir,
            name.as_os_str(),
            uid,
            gid,
            AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .map_err(|e| err(&format!("give {} to the command", path.display()), e))?;
        let st = fstatat(dir, name.as_os_str(), AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|e| err(&format!("inspect the copy's {}", path.display()), e))?;
        if kind(&st) == SFlag::S_IFDIR {
            let sub = open_dir_beneath(dir, Path::new(&name))
                .map_err(|e| err(&format!("open the copy's {}", path.display()), e))?;
            chown_contents(&sub, &path, uid, gid, depth + 1)?;
        }
    }
    Ok(())
}

/// Opens the run's directory and the copy in it for stage I, before the
/// root covers the host, and refuses a copy that is not the one P made.
///
/// # Errors
/// When either cannot be opened or the copy is another object.
pub fn open_held(tree: &crate::grants::Object) -> Result<(OwnedFd, OwnedFd), String> {
    let parent = tree
        .path
        .parent()
        .ok_or("--workspace-copy: the copy has no parent")?;
    let root = fs::File::open("/").map_err(|e| err("open /", e))?;
    let run = openat2(
        &root,
        parent,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_MAGICLINKS),
    )
    .map_err(|e| err(&format!("open {}", parent.display()), e))?;
    let top = open_dir_beneath(&run, Path::new(TREE)).map_err(|e| err("open the copy", e))?;
    let st = fstat(&top).map_err(|e| err("stat the copy", e))?;
    if (st.st_dev, st.st_ino) != (tree.dev, tree.ino) {
        return Err(format!(
            "--workspace-copy: {} is not the copy playpen made; nothing was run",
            tree.path.display()
        ));
    }
    Ok((run, top))
}

/// One line listing `skipped`, at most [`LISTED`] by name.
#[must_use]
pub fn listed(skipped: &[(PathBuf, &'static str)]) -> String {
    let mut shown: Vec<String> = skipped
        .iter()
        .take(LISTED)
        .map(|(p, why)| format!("{} ({why})", p.display()))
        .collect();
    if skipped.len() > LISTED {
        shown.push(format!("and {} more", skipped.len() - LISTED));
    }
    shown.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    fn tree(name: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("playpen-ws-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        base
    }

    fn object(path: &Path) -> crate::grants::Object {
        let m = fs::symlink_metadata(path).unwrap_or_else(|e| panic!("{e}"));
        crate::grants::Object {
            path: path.to_path_buf(),
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    #[test]
    fn a_tree_is_copied_with_modes_links_and_hard_links_and_removed() {
        let base = tree("copy");
        let src = base.join("src");
        fs::create_dir_all(src.join("a/b")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(src.join("a/secret"), "s").unwrap_or_else(|e| panic!("{e}"));
        fs::set_permissions(src.join("a/secret"), fs::Permissions::from_mode(0o4600))
            .unwrap_or_else(|e| panic!("{e}"));
        fs::write(src.join("a/b/run.sh"), "#!/bin/sh\n").unwrap_or_else(|e| panic!("{e}"));
        fs::set_permissions(src.join("a/b/run.sh"), fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{e}"));
        fs::hard_link(src.join("a/b/run.sh"), src.join("again.sh"))
            .unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink("/etc/passwd", src.join("out"))
            .unwrap_or_else(|e| panic!("{e}"));
        nix::unistd::mkfifo(&src.join("pipe"), Mode::from_bits_truncate(0o600))
            .unwrap_or_else(|e| panic!("{e}"));
        fs::set_permissions(src.join("a"), fs::Permissions::from_mode(0o500))
            .unwrap_or_else(|e| panic!("{e}"));

        let runs = base.join("runs");
        let (run, copied) =
            prepare(&object(&src), &runs, Kind::Copy).unwrap_or_else(|e| panic!("{e}"));
        let copy = run.path.join(TREE);
        assert_eq!(
            fs::read_to_string(copy.join("a/secret")).unwrap_or_default(),
            "s"
        );
        let mode = |p: &str| fs::symlink_metadata(copy.join(p)).map_or(0, |m| m.mode() & 0o7777);
        assert_eq!(mode("a/secret"), 0o600, "set-user-ID dropped");
        assert_eq!(mode("a/b/run.sh"), 0o755);
        assert_eq!(mode("a"), 0o500);
        let ino = |p: &str| fs::symlink_metadata(copy.join(p)).map_or(0, |m| m.ino());
        assert_eq!(ino("again.sh"), ino("a/b/run.sh"), "hard link kept");
        assert_eq!(
            fs::read_link(copy.join("out")).unwrap_or_default(),
            PathBuf::from("/etc/passwd")
        );
        assert!(fs::symlink_metadata(copy.join("pipe")).is_err());
        assert_eq!(copied.skipped, vec![(PathBuf::from("pipe"), "FIFO")]);
        assert_eq!(
            (
                copied.files,
                copied.hard_links,
                copied.symlinks,
                copied.dirs
            ),
            (2, 1, 1, 3)
        );
        assert!(run.path.join("lock").exists());
        assert_eq!(
            fs::metadata(&run.path).map_or(0, |m| m.mode() & 0o7777),
            0o700,
            "the run's directory is the caller's alone"
        );

        let run_fd = OwnedFd::from(fs::File::open(&run.path).unwrap_or_else(|e| panic!("{e}")));
        remove_tree(&run_fd, TREE).unwrap_or_else(|e| panic!("{e}"));
        drop(run.lock);
        remove_run_dir(&run.path).unwrap_or_else(|e| panic!("{e}"));
        assert!(!run.path.exists());
        fs::set_permissions(src.join("a"), fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        let _ = fs::remove_dir_all(&base);
    }

    /// Review bn-1gw F4: a sweep for dead runs ([`crate::reap`]) running
    /// in a loop the whole time run directories are made never takes one
    /// of them: each launch gets its directory, which still has its lock.
    /// A `run-` directory holds its lock from the moment it can be seen.
    #[test]
    fn a_sweep_never_takes_a_run_directory_being_made() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        const LAUNCHES: usize = 20_000;
        let base = tree("forming");
        let runs = base.join("runs");
        fs::create_dir_all(&runs).unwrap_or_else(|e| panic!("{e}"));
        let stop = Arc::new(AtomicBool::new(false));
        let sweeper = {
            let (stop, runs) = (Arc::clone(&stop), runs.clone());
            std::thread::spawn(move || {
                let mut sweeps = 0usize;
                while !stop.load(Ordering::Relaxed) {
                    // What it reports removed is not checked: it can name a
                    // directory this test removed after the sweep opened
                    // its lock, which it then finds gone.
                    let _ = crate::reap::reap(&runs);
                    sweeps += 1;
                }
                sweeps
            })
        };
        let mut lost = Vec::new();
        for _ in 0..LAUNCHES {
            match fresh_dir(&runs) {
                Ok((path, lock)) => {
                    if !path.join("lock").exists() {
                        lost.push(format!("{}: its lock is gone", path.display()));
                    }
                    // Removed while the lock is still held, as a run does.
                    let _ = remove_run_dir(&path);
                    drop(lock);
                }
                Err(e) => lost.push(e),
            }
        }
        stop.store(true, Ordering::Relaxed);
        let sweeps = sweeper.join().unwrap_or_else(|_| panic!("sweeper"));
        let _ = fs::remove_dir_all(&base);
        assert!(sweeps > 100, "only {sweeps} sweeps ran");
        assert!(
            lost.is_empty(),
            "{} of {LAUNCHES} launches lost their directory during {sweeps} sweeps: {:?}",
            lost.len(),
            lost.iter().take(3).collect::<Vec<_>>()
        );
    }

    #[test]
    fn an_overlay_import_is_made_of_reflinks_or_refused_naming_the_copy() {
        let base = tree("reflink");
        let src = base.join("src");
        fs::create_dir_all(src.join("d")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(src.join("d/f"), "data").unwrap_or_else(|e| panic!("{e}"));
        fs::write(src.join("empty"), "").unwrap_or_else(|e| panic!("{e}"));
        fs::set_permissions(&src, fs::Permissions::from_mode(0o750))
            .unwrap_or_else(|e| panic!("{e}"));
        // Whether this filesystem shares file data, asked of it directly.
        let shares = {
            let from = fs::File::open(src.join("d/f")).unwrap_or_else(|e| panic!("{e}"));
            let to = fs::File::create(base.join("probe")).unwrap_or_else(|e| panic!("{e}"));
            clone_file(&from, &to).is_ok()
        };
        let runs = base.join("runs");
        match prepare(&object(&src), &runs, Kind::Overlay) {
            Ok((run, copied)) => {
                assert!(shares, "imported where FICLONE fails");
                assert_eq!((copied.files, copied.bytes), (2, 4));
                assert_eq!(
                    fs::read_to_string(run.path.join("tree/d/f")).unwrap_or_default(),
                    "data"
                );
                let mode =
                    |p: &str| fs::metadata(run.path.join(p)).map_or(0, |m| m.mode() & 0o7777);
                assert_eq!((mode("."), mode(TREE)), (0o700, 0o750));
                // The run's directory holds the lock and the import only:
                // the upper layer is never on disk.
                let mut names: Vec<_> = fs::read_dir(&run.path).map_or_else(
                    |_| Vec::new(),
                    |d| d.filter_map(|e| e.ok().map(|e| e.file_name())).collect(),
                );
                names.sort();
                assert_eq!(names, ["lock", TREE]);
                drop(run.lock);
                remove_run_dir(&run.path).unwrap_or_else(|e| panic!("{e}"));
            }
            Err(e) => {
                assert!(!shares, "{e}");
                assert!(
                    e.starts_with("--workspace-overlay needs")
                        && e.contains("d/f")
                        && e.contains("use --workspace-copy"),
                    "{e}"
                );
                assert_eq!(fs::read_dir(&runs).map_or(9, Iterator::count), 0, "{e}");
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_tree_swapped_after_the_check_is_not_copied() {
        let base = tree("swap");
        fs::create_dir_all(base.join("src")).unwrap_or_else(|e| panic!("{e}"));
        fs::create_dir_all(base.join("other")).unwrap_or_else(|e| panic!("{e}"));
        let checked = object(&base.join("src"));
        fs::rename(base.join("src"), base.join("src.old")).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink(base.join("other"), base.join("src"))
            .unwrap_or_else(|e| panic!("{e}"));
        let e = prepare(&checked, &base.join("runs"), Kind::Copy)
            .err()
            .unwrap_or_default();
        assert!(e.contains("without following a link"), "{e}");
        assert_eq!(
            fs::read_dir(base.join("runs")).map_or(9, Iterator::count),
            0
        );
        let _ = fs::remove_file(base.join("src"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn run_directories_in_or_through_the_tree_are_refused_before_anything_is_made() {
        let base = tree("overlap");
        let src = base.join("src");
        fs::create_dir_all(&src).unwrap_or_else(|e| panic!("{e}"));
        fs::write(src.join("f"), "x").unwrap_or_else(|e| panic!("{e}"));
        // Inside the tree, not made yet.
        let inside = src.join(".cache/playpen/runs");
        let e = prepare(&object(&src), &inside, Kind::Copy)
            .err()
            .unwrap_or_default();
        assert!(e.contains("would copy itself"), "{e}");
        assert!(!src.join(".cache").exists(), "nothing made");
        // Through a link that leads into the tree.
        std::os::unix::fs::symlink(&src, base.join("link")).unwrap_or_else(|e| panic!("{e}"));
        let e = prepare(&object(&src), &base.join("link/cache/runs"), Kind::Copy)
            .err()
            .unwrap_or_default();
        assert!(e.contains("would copy itself"), "{e}");
        // Through `..` after a part that does not exist yet.
        let e = prepare(
            &object(&src),
            &base.join("unmade/../src/.cache"),
            Kind::Copy,
        )
        .err()
        .unwrap_or_default();
        assert!(e.contains("without . or .."), "{e}");
        assert!(!base.join("unmade").exists() && !src.join(".cache").exists());
        // Holding the tree.
        let e = prepare(&object(&src), &base, Kind::Copy)
            .err()
            .unwrap_or_default();
        assert!(e.contains("would copy itself"), "{e}");
        assert!(!src.join("cache").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_tree_deeper_than_any_descriptor_limit_is_removed() {
        let base = tree("deep");
        fs::create_dir_all(&base).unwrap_or_else(|e| panic!("{e}"));
        let top = OwnedFd::from(fs::File::open(&base).unwrap_or_else(|e| panic!("{e}")));
        nix::sys::stat::mkdirat(&top, "t", Mode::from_bits_truncate(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        let mut cur = open_dir_beneath(&top, Path::new("t")).unwrap_or_else(|e| panic!("{e}"));
        for i in 0..3000 {
            nix::sys::stat::mkdirat(&cur, "d", Mode::from_bits_truncate(0o700))
                .unwrap_or_else(|e| panic!("{e}"));
            if i % 7 == 0 {
                fs::write(format!("/proc/self/fd/{}/f", cur.as_raw_fd()), "x")
                    .unwrap_or_else(|e| panic!("{e}"));
            }
            cur = open_dir_beneath(&cur, Path::new("d")).unwrap_or_else(|e| panic!("{e}"));
        }
        // The deepest one closed to its owner.
        nix::sys::stat::fchmod(&cur, Mode::empty()).unwrap_or_else(|e| panic!("{e}"));
        drop(cur);
        remove_tree(&top, "t").unwrap_or_else(|e| panic!("{e}"));
        assert!(!base.join("t").exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// Runs `f` in a child in a user and mount namespace of its own, where
    /// it may mount; the child's exit code is `f`'s, 101 when `f` panics,
    /// and 1002 when the child does not end within five minutes. `None`
    /// where user namespaces are unavailable.
    ///
    /// The child allocates and runs whatever `f` runs, so its test must run
    /// alone in a process of its own ([`crate::forked_tests::run_alone`]):
    /// in the multi-threaded test process a lock another thread held at
    /// the fork would never be released in the child (bn-3lv9).
    fn in_mount_namespace(f: impl FnOnce() -> i32) -> Option<i32> {
        use nix::sched::CloneFlags;
        let (uid, gid) = (nix::unistd::getuid(), nix::unistd::getgid());
        // SAFETY: the child runs `f` and leaves with `_exit`.
        match unsafe { nix::unistd::fork() }.ok()? {
            nix::unistd::ForkResult::Child => {
                let code = (|| {
                    nix::sched::unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNS)
                        .map_err(|_| 77)?;
                    fs::write("/proc/self/setgroups", "deny").map_err(|_| 77)?;
                    fs::write("/proc/self/uid_map", format!("0 {uid} 1")).map_err(|_| 77)?;
                    fs::write("/proc/self/gid_map", format!("0 {gid} 1")).map_err(|_| 77)?;
                    nix::mount::mount(
                        None::<&str>,
                        "/",
                        None::<&str>,
                        nix::mount::MsFlags::MS_REC | nix::mount::MsFlags::MS_PRIVATE,
                        None::<&str>,
                    )
                    .map_err(|_| 77)?;
                    // A panic must not unwind into the test harness's
                    // copy in this child.
                    let f = std::panic::AssertUnwindSafe(f);
                    Ok::<i32, i32>(std::panic::catch_unwind(f).unwrap_or(101))
                })()
                .unwrap_or_else(|c| c);
                // SAFETY: leaving the forked child without unwinding.
                unsafe { libc::_exit(code) }
            }
            nix::unistd::ForkResult::Parent { child } => {
                let limit = std::time::Duration::from_secs(300);
                match crate::forked_tests::wait_bounded(child, limit) {
                    Ok(nix::sys::wait::WaitStatus::Exited(_, 77)) => None,
                    Ok(nix::sys::wait::WaitStatus::Exited(_, c)) => Some(c),
                    Ok(other) => Some(
                        1000 + i32::from(matches!(other, nix::sys::wait::WaitStatus::Signaled(..))),
                    ),
                    Err(_) => Some(1002),
                }
            }
        }
    }

    /// The test below, alone in a process of its own: its forked child
    /// copies a tree, which allocates (bn-3lv9).
    #[test]
    fn files_and_directories_mounted_into_the_tree_are_left_out() {
        crate::forked_tests::run_alone(
            "workspace::tests::files_and_directories_mounted_into_the_tree_are_left_out_alone",
            std::time::Duration::from_secs(600),
        );
    }

    #[test]
    #[ignore = "run alone, in a process of its own, by files_and_directories_mounted_into_the_tree_are_left_out"]
    fn files_and_directories_mounted_into_the_tree_are_left_out_alone() {
        let base = tree("mounted");
        let src = base.join("src");
        fs::create_dir_all(src.join("dir")).unwrap_or_else(|e| panic!("{e}"));
        fs::create_dir_all(base.join("elsewhere")).unwrap_or_else(|e| panic!("{e}"));
        for f in ["plain", "over-me", "linked", "dir/in"] {
            fs::write(src.join(f), "tree").unwrap_or_else(|e| panic!("{e}"));
        }
        fs::write(base.join("secret"), "SECRET").unwrap_or_else(|e| panic!("{e}"));
        fs::write(base.join("elsewhere/x"), "SECRET").unwrap_or_else(|e| panic!("{e}"));
        let bind = |from: &Path, to: &Path| {
            nix::mount::mount(
                Some(from),
                to,
                None::<&str>,
                nix::mount::MsFlags::MS_BIND,
                None::<&str>,
            )
        };
        let src2 = src;
        let base2 = base.clone();
        let code = in_mount_namespace(move || {
            // A file from outside bound over one in the tree (same device);
            // a file of the tree bound over another of it, which shares its
            // inode; a directory from outside bound over one in the tree.
            if bind(&base2.join("secret"), &src2.join("over-me")).is_err()
                || bind(&src2.join("plain"), &src2.join("linked")).is_err()
                || bind(&base2.join("elsewhere"), &src2.join("dir")).is_err()
            {
                return 77;
            }
            let Ok((run, copied)) = prepare(&object(&src2), &base2.join("runs"), Kind::Copy) else {
                return 2;
            };
            let copy = run.path.join(TREE);
            let mut skipped: Vec<_> = copied.skipped.iter().map(|(p, _)| p.clone()).collect();
            skipped.sort();
            let want: Vec<PathBuf> = ["dir", "linked", "over-me"]
                .iter()
                .map(PathBuf::from)
                .collect();
            let ok = skipped == want
                && copied
                    .skipped
                    .iter()
                    .all(|(_, why)| *why == "another filesystem")
                && fs::read_to_string(copy.join("plain")).unwrap_or_default() == "tree"
                && !copy.join("over-me").exists()
                && !copy.join("linked").exists()
                && !copy.join("dir").exists();
            i32::from(!ok) * 3
        });
        let _ = fs::remove_dir_all(&base);
        match code {
            None => eprintln!("SKIPPED: no user and mount namespace here"),
            Some(c) => assert_eq!(c, 0, "2: copy failed, 3: a mounted entry was copied"),
        }
    }
}
