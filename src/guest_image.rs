//! Installing the hostile preview's guest kernel and root image (plan
//! §14.18, "Installing the guest images"; bn-dn6z).
//!
//! `playpen hostile install-guest DIR` takes `vmlinux` and `rootfs.ext4`
//! from DIR (the output of `packaging/guest/build-guest.sh build`, or a
//! release's assets) and installs them in `playpen/guest` under the cache
//! home, where a run looks for them ([`crate::hostile::guest_dir`]).
//!
//! The trust root is the pair of `output` pins of
//! `packaging/guest/guest.lock` that playpen compiles in
//! ([`crate::hostile::pinned`]). DIR's own `SHA256SUMS` is not read.
//! [`Pin`]'s fields are private, and its only other constructor
//! (`Pin::for_test`) is compiled under `cfg(test)` alone, so no production
//! path checks against anything but the compiled-in digests.
//!
//! The cache is opened as Firecracker's is
//! ([`crate::firecracker::Cache`]): no symbolic link, no directory another
//! user may change, `guest` the operator's with mode 0700, on a durable
//! local filesystem. An exclusive `flock` on `guest` is held for the whole
//! install. Each image is copied through its source's descriptor into a
//! new file in `guest`, synced, read back from that file and hashed, so
//! the digest is of the bytes that will be renamed into place. Nothing is
//! renamed unless every image matched its pin; then each is renamed over
//! its name and the directory synced. A run takes only the exact names,
//! so it never reads a partly written image.

use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, openat, renameat};
use nix::sys::stat::Mode;
use nix::unistd::{UnlinkatFlags, unlinkat};

use crate::firecracker::{Cache, Error, Sha256Digest, hex};

/// The directories under the cache home that hold the images.
pub const DIRS: [&str; 2] = ["playpen", "guest"];

/// What an install's new files are named before the rename:
/// `.install-PID-NANOS-NAME`. A run never reads them.
const STAGED_PREFIX: &str = ".install-";

/// The largest kernel taken (6.1.194's `vmlinux` is 18 MiB).
const MAX_KERNEL: u64 = 64 << 20;
/// The largest root image taken (it is 128 MiB).
const MAX_ROOTFS: u64 = 512 << 20;

/// One image and the SHA-256 it must have.
#[derive(Debug, Clone)]
pub struct Pin {
    name: &'static str,
    sha256: Sha256Digest,
    cap: u64,
}

impl Pin {
    /// The kernel's and the root image's pins, compiled into playpen from
    /// `packaging/guest/guest.lock`.
    ///
    /// # Errors
    /// When the lock compiled in lacks a well-formed `output` pin.
    pub fn compiled() -> Result<[Self; 2], Error> {
        let pin = |name: &'static str, cap: u64| {
            crate::hostile::pinned(name)
                .and_then(parse_hex)
                .map(|sha256| Self { name, sha256, cap })
                .ok_or_else(|| Error::Failed(format!("this playpen pins no {name}")))
        };
        Ok([pin("vmlinux", MAX_KERNEL)?, pin("rootfs.ext4", MAX_ROOTFS)?])
    }

    /// The image's file name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// A pin for the tests' own images. Compiled only under `cfg(test)`.
    #[cfg(test)]
    pub(crate) const fn for_test(name: &'static str, sha256: Sha256Digest, cap: u64) -> Self {
        Self { name, sha256, cap }
    }
}

/// 64 lowercase hex digits as a digest.
fn parse_hex(s: &str) -> Option<Sha256Digest> {
    if s.len() != 64 {
        return None;
    }
    let mut d = [0u8; 32];
    for (i, b) in d.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    (hex(&d) == s).then_some(d)
}

/// An installed image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    /// Its file name.
    pub name: &'static str,
    /// Where it is now.
    pub path: PathBuf,
    /// The SHA-256 of the file renamed into place (its pin).
    pub sha256: Sha256Digest,
}

/// Installs the compiled-in images from `from` in `cache`, then checks
/// them as a run does ([`crate::hostile::find_images`]).
///
/// # Errors
/// As [`install_pins`]; and when the run's check of the installed files
/// fails.
pub fn install(cache: &Cache, from: &Path) -> Result<Vec<Installed>, Error> {
    let pins = Pin::compiled()?;
    let installed = install_pins(&pins, cache, from)?;
    let dir = installed
        .first()
        .and_then(|i| i.path.parent())
        .map(Path::to_path_buf)
        .ok_or_else(|| Error::Failed("nothing was installed".into()))?;
    crate::hostile::find_images(&dir).map_err(|e| {
        Error::Failed(format!(
            "the images were installed, but a run's check of them fails: {e}"
        ))
    })?;
    Ok(installed)
}

/// How long a run waits for another holder of the images' lock (an
/// install) before it refuses.
pub const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// A `flock` on the guest images' directory, released by `LOCK_UN` when
/// dropped in the process that took it.
///
/// The lock belongs to the open file description, which a child
/// forked without `exec` shares; closing this descriptor alone would leave
/// the lock with such a child for as long as it lives (an install would
/// then be refused, or a run wait, with no run or install going on). The
/// unlock is made only in the process that took the lock: a forked child
/// that dropped a copy of the guard would otherwise release its parent's
/// lock mid-run.
#[derive(Debug)]
pub struct DirLock {
    file: File,
    pid: u32,
}

impl DirLock {
    /// The guard of the lock `dir` holds already, taken by this process.
    #[must_use]
    pub fn held(dir: File) -> Self {
        Self {
            file: dir,
            pid: std::process::id(),
        }
    }
}

impl std::ops::Deref for DirLock {
    type Target = File;
    fn deref(&self) -> &File {
        &self.file
    }
}

impl std::os::fd::AsFd for DirLock {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        if std::process::id() == self.pid {
            let _ = self.file.unlock();
        }
    }
}

/// The processes holding a `flock` on `dir`, from `/proc/locks`.
///
/// Each is a PID (the process that took the lock) and whether its lock is
/// exclusive. Empty when none is found there (as on a filesystem whose device number
/// `/proc/locks` gives otherwise than `stat`).
#[must_use]
pub fn lock_holders(dir: &File) -> Vec<(u32, bool)> {
    let Ok(m) = dir.metadata() else {
        return Vec::new();
    };
    let want = format!(
        "{:02x}:{:02x}:{}",
        nix::sys::stat::major(m.dev()),
        nix::sys::stat::minor(m.dev()),
        m.ino()
    );
    let Ok(locks) = std::fs::read_to_string("/proc/locks") else {
        return Vec::new();
    };
    locks
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            // `N: FLOCK ADVISORY WRITE PID MAJ:MIN:INO 0 EOF`; a waiter's
            // line has `->` after the number.
            (f.len() >= 6 && f[1] == "FLOCK" && f[5] == want)
                .then(|| f[4].parse().ok().map(|pid| (pid, f[3] == "WRITE")))
                .flatten()
        })
        .collect()
}

/// Names the holders of a lock for a message: each PID with its command
/// line (when it can be read) and the kind of its lock.
#[must_use]
pub fn describe_holders(holders: &[(u32, bool)]) -> String {
    if holders.is_empty() {
        return "another process".into();
    }
    holders
        .iter()
        .map(|(pid, exclusive)| {
            let kind = if *exclusive { "exclusive" } else { "shared" };
            command_of(*pid).map_or_else(
                || format!("PID {pid} ({kind})"),
                |c| format!("PID {pid} ({c}; {kind})"),
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The first words of a process's command line, the program by its file
/// name, cut at 80 characters.
fn command_of(pid: u32) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let mut words = raw
        .split(|b| *b == 0)
        .filter(|w| !w.is_empty())
        .map(|w| String::from_utf8_lossy(w).into_owned());
    let prog = words.next()?;
    let prog = Path::new(&prog)
        .file_name()
        .map_or_else(|| prog.clone(), |n| n.to_string_lossy().into_owned());
    let mut c = std::iter::once(prog)
        .chain(words.take(3))
        .collect::<Vec<_>>()
        .join(" ");
    if c.chars().count() > 80 {
        c = c.chars().take(79).collect::<String>() + "…";
    }
    Some(c)
}

/// Installs each of `pins` from `from` in `cache`: see the module's
/// documentation. Nothing is renamed into place unless every image matched
/// its pin.
///
/// # Errors
/// [`Error::Mismatch`] naming the file for an image whose SHA-256 is not
/// its pin's, [`Error::Refused`] for a source or cache that breaks a rule,
/// [`Error::Failed`] otherwise.
pub fn install_pins(pins: &[Pin], cache: &Cache, from: &Path) -> Result<Vec<Installed>, Error> {
    let missing = |path: &Path| Error::Failed(format!("{} could not be made", path.display()));
    let (dir, dir_path) = cache.open_chain(&DIRS, true, "the guest image cache", &missing)?;
    // A run holds the lock shared from its check of the pins until the
    // VMM is done (`hostile::lock_images`), so no install replaces an image
    // under it. Other writers of the operator's are not held off: the run's
    // second hash reports what they change.
    if let Err(e) = dir.try_lock() {
        return Err(match e {
            std::fs::TryLockError::WouldBlock => Error::Refused(format!(
                "{} is locked by {}: a hostile run holds this lock (shared) while it uses the images, and install-guest (exclusive) while it installs; run install-guest again once it is free",
                dir_path.display(),
                describe_holders(&lock_holders(&dir))
            )),
            std::fs::TryLockError::Error(e) => {
                Error::Failed(format!("cannot lock {}: {e}", dir_path.display()))
            }
        });
    }
    let dir = DirLock::held(dir);
    remove_staged(&dir, &dir_path)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut staged: Vec<(String, &Pin, Sha256Digest)> = Vec::new();
    let unstage = |staged: &[(String, &Pin, Sha256Digest)]| {
        for (tmp, _, _) in staged {
            let _ = unlinkat(&dir, tmp.as_str(), UnlinkatFlags::NoRemoveDir);
        }
    };
    for pin in pins {
        let tmp = format!("{STAGED_PREFIX}{}-{nanos}-{}", std::process::id(), pin.name);
        match stage(pin, &dir, &dir_path, &tmp, from) {
            Ok(d) => staged.push((tmp, pin, d)),
            Err(e) => {
                unstage(&staged);
                return Err(e);
            }
        }
    }
    let mut installed = Vec::new();
    for (k, (tmp, pin, sha256)) in staged.iter().enumerate() {
        if let Err(e) = renameat(&dir, tmp.as_str(), &dir, pin.name) {
            unstage(&staged[k..]);
            return Err(Error::Failed(format!(
                "cannot rename {} over {}: {e}",
                dir_path.join(tmp).display(),
                dir_path.join(pin.name).display()
            )));
        }
        installed.push(Installed {
            name: pin.name,
            path: dir_path.join(pin.name),
            sha256: *sha256,
        });
    }
    dir.sync_all()
        .map_err(|e| Error::Failed(format!("{}: {e}", dir_path.display())))?;
    Ok(installed)
}

/// Copies `pin`'s image from `from` into `tmp` in `dir`, syncs it, and
/// hashes it from `tmp`. Returns its SHA-256, equal to the pin's; removes
/// `tmp` on any failure.
fn stage(
    pin: &Pin,
    dir: &File,
    dir_path: &Path,
    tmp: &str,
    from: &Path,
) -> Result<Sha256Digest, Error> {
    let src_path = from.join(pin.name);
    let mut src = open_source(&src_path, pin.cap)?;
    let tmp_path = dir_path.join(tmp);
    let mut out = openat(
        dir,
        tmp,
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o444),
    )
    .map(File::from)
    .map_err(|e| Error::Failed(format!("cannot make {}: {e}", tmp_path.display())))?;
    let result = copy_and_hash(pin, &mut src, &src_path, &mut out, &tmp_path);
    if result.is_err() {
        let _ = unlinkat(dir, tmp, UnlinkatFlags::NoRemoveDir);
    }
    result
}

fn copy_and_hash(
    pin: &Pin,
    src: &mut File,
    src_path: &Path,
    out: &mut File,
    tmp_path: &Path,
) -> Result<Sha256Digest, Error> {
    let tmp_fail = |e: io::Error| Error::Failed(format!("{}: {e}", tmp_path.display()));
    // The mode is set on the descriptor, not left to the umask: the VMM
    // reads the image under a subordinate ID.
    out.set_permissions(std::fs::Permissions::from_mode(0o444))
        .map_err(tmp_fail)?;
    let mode = out.metadata().map_err(tmp_fail)?.mode() & 0o7777;
    if mode != 0o444 {
        return Err(Error::Failed(format!(
            "{} has mode {mode:04o}, not 0444",
            tmp_path.display()
        )));
    }
    let n = io::copy(&mut src.take(pin.cap + 1), out)
        .map_err(|e| Error::Failed(format!("cannot copy {}: {e}", src_path.display())))?;
    if n > pin.cap {
        return Err(Error::Refused(format!(
            "{} is larger than {} bytes",
            src_path.display(),
            pin.cap
        )));
    }
    out.sync_all().map_err(tmp_fail)?;
    out.seek(SeekFrom::Start(0)).map_err(tmp_fail)?;
    let actual = crate::firecracker::sha256_of(out).map_err(tmp_fail)?;
    if actual != pin.sha256 {
        return Err(Error::Mismatch {
            file: format!("{} ({n} bytes)", src_path.display()),
            expected: pin.sha256,
            actual,
            expected_from: "the pin compiled into playpen (packaging/guest/guest.lock)",
        });
    }
    Ok(actual)
}

/// Opens the operator's image at `path`: a regular file, not a symbolic
/// link, of at most `cap` bytes.
fn open_source(path: &Path, cap: u64) -> Result<File, Error> {
    let refuse = |why: String| Error::Refused(format!("{}: {why}", path.display()));
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => refuse("is a symbolic link".into()),
            Some(libc::ENOENT) => refuse(
                "is not there; give the directory that packaging/guest/build-guest.sh build wrote (OUT)"
                    .into(),
            ),
            _ => Error::Failed(format!("cannot open {}: {e}", path.display())),
        })?;
    let m = f
        .metadata()
        .map_err(|e| Error::Failed(format!("{}: {e}", path.display())))?;
    if !m.file_type().is_file() {
        return Err(refuse("is not a regular file".into()));
    }
    if m.size() > cap {
        return Err(refuse(format!("is larger than {cap} bytes")));
    }
    Ok(f)
}

/// Removes what an install that was killed left in `dir`: its staged
/// files, which no run reads. Called with the lock held, so no install is
/// writing one.
fn remove_staged(dir: &File, dir_path: &Path) -> Result<(), Error> {
    let fail = |e: Errno| Error::Failed(format!("cannot list {}: {e}", dir_path.display()));
    let mut d = nix::dir::Dir::openat(
        dir,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(fail)?;
    let mut stale = Vec::new();
    for e in d.iter() {
        let e = e.map_err(fail)?;
        let name = e.file_name().to_bytes();
        if name.starts_with(STAGED_PREFIX.as_bytes()) {
            stale.push(std::ffi::OsStr::from_bytes(name).to_owned());
        }
    }
    for name in stale {
        match unlinkat(dir, name.as_os_str(), UnlinkatFlags::NoRemoveDir) {
            // No install makes a directory; one of that name is left alone
            // (an install's own names are new to it, so it is in no way).
            Ok(()) | Err(Errno::EISDIR) => {}
            Err(e) => {
                return Err(Error::Failed(format!(
                    "cannot remove {}, left by an install that did not finish: {e}",
                    dir_path.join(&name).display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "guest_image_tests.rs"]
mod tests;
