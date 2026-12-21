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
//!
//! `playpen hostile install-guest --download` ([`download`]) fetches the
//! two from a release (this playpen's own, [`release_base`], unless
//! `--url` names another) with `curl` over HTTPS, reading no more than
//! each image's pinned size plus one byte, into a new directory of its
//! own in the cache's `playpen` directory. Then it installs that directory
//! with [`install`]: the same code, and the same pin check, as
//! `install-guest DIR`. The host is not trusted; the pins decide
//! (bn-cxk2).

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufRead as _, Read as _, Seek as _, SeekFrom};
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

/// One image, the SHA-256 it must have and its size.
#[derive(Debug, Clone)]
pub struct Pin {
    name: &'static str,
    sha256: Sha256Digest,
    /// The pinned size: the largest source an install takes, and the size
    /// a download must have (no more than this is read, plus one byte).
    cap: u64,
}

impl Pin {
    /// The kernel's and the root image's pins, compiled into playpen from
    /// `packaging/guest/guest.lock`: each `output` line's SHA-256 and size.
    ///
    /// # Errors
    /// When the lock compiled in lacks a well-formed `output` pin.
    pub fn compiled() -> Result<[Self; 2], Error> {
        let pin = |name: &'static str| {
            Self::from_line(name, crate::hostile::output_pin(crate::hostile::LOCK, name))
        };
        Ok([pin("vmlinux")?, pin("rootfs.ext4")?])
    }

    /// The pin of image `name` from its `output` line's digest and size,
    /// as [`crate::hostile::output_pin`] read them; refused, naming what
    /// is missing, unless both are there.
    pub(crate) fn from_line(
        name: &'static str,
        (sha256, cap): (Option<&str>, Option<u64>),
    ) -> Result<Self, Error> {
        match (sha256.and_then(parse_hex), cap) {
            (Some(sha256), Some(cap)) => Ok(Self { name, sha256, cap }),
            (Some(_), None) => Err(Error::Failed(format!(
                "this playpen pins the SHA-256 of {name} but not its size: packaging/guest/guest.lock needs `output {name} SHA256 SIZE`"
            ))),
            _ => Err(Error::Failed(format!(
                "this playpen pins no {name}: packaging/guest/guest.lock needs exactly one line `output {name} SHA256 SIZE`"
            ))),
        }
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

/// Where this playpen's releases are: each carries `vmlinux` and
/// `rootfs.ext4` beside its tarball (`packaging/build-guest-assets.sh`).
pub const RELEASES: &str = "https://github.com/bobisme/playpen/releases/download";

/// The base URL of this playpen's own release: [`RELEASES`] and `v` with
/// its Cargo version. An image's URL is the base, `/` and its name.
#[must_use]
pub fn release_base() -> String {
    format!("{RELEASES}/v{}", env!("CARGO_PKG_VERSION"))
}

/// The URL of image `name` under `base`.
#[must_use]
pub fn image_url(base: &str, name: &str) -> String {
    format!("{}/{name}", base.trim_end_matches('/'))
}

/// What a download's directory in the cache's `playpen` directory is
/// named: `.guest-download-PIDNS-PID-NANOS`, PIDNS the inode of the
/// download's PID namespace (`/proc/self/ns/pid`), so that a cleanup
/// judges a PID only in its own namespace.
const DOWNLOAD_PREFIX: &str = ".guest-download-";

/// The inode of this process's PID namespace, if `/proc` shows it.
fn own_pid_namespace() -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata("/proc/self/ns/pid").ok().map(|m| m.ino())
}

/// Refuses a base URL that is not HTTPS, or that `/NAME` would not end.
///
/// That is one with a query, a fragment, a space or a control character.
/// A `{` or `}` is refused too: no URL needs one, and to `curl` without
/// `--globoff` it names several URLs (bn-cxk2 review). So is a user name or
/// password (`user:password@host`): a mirror needs none, as the pins
/// decide, and such a URL is not printed.
///
/// # Errors
/// [`Error::Refused`] naming the base, or, for one with a user name or
/// password, not naming it.
pub fn check_base(base: &str) -> Result<(), Error> {
    let after_scheme = base.split_once("://").map_or(base, |(_, rest)| rest);
    if after_scheme
        .split('/')
        .next()
        .is_some_and(|a| a.contains('@'))
    {
        return Err(Error::Refused(
            "the URL holds a user name or password (an @ before its path), which playpen does not send or print; give the mirror's URL without it".to_owned(),
        ));
    }
    let host = base.strip_prefix("https://").unwrap_or_default();
    let bad = base
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '?' | '#' | '{' | '}'));
    if host.is_empty() || host.starts_with('/') || bad {
        return Err(Error::Refused(format!(
            "the URL {base:?} is not an https:// URL to which /vmlinux and /rootfs.ext4 can be added"
        )));
    }
    Ok(())
}

/// Downloads this playpen's images from `base`, then installs them.
///
/// An image's URL is [`image_url`]. The install is [`install`], the code
/// `install-guest DIR` runs. Nothing is installed unless both were
/// downloaded whole and match their pins.
///
/// # Errors
/// [`Error::Refused`] for a base that is not HTTPS or a download larger or
/// smaller than its pinned size; [`Error::Failed`] for a transfer that
/// failed; and as [`install`].
pub fn download(cache: &Cache, base: &str) -> Result<Vec<Installed>, Error> {
    let pins = Pin::compiled()?;
    download_then(&pins, cache, base, &|staged| install(cache, staged))
}

/// Downloads each of `pins` from `base`, then runs `then` on them.
///
/// The images go into a new directory of its own in the cache's `playpen`
/// directory, which is removed whatever `then` returned. Production's `then` is
/// [`install`]; the download itself writes nothing in `guest` and checks no
/// digest.
pub(crate) fn download_then(
    pins: &[Pin],
    cache: &Cache,
    base: &str,
    then: &dyn Fn(&Path) -> Result<Vec<Installed>, Error>,
) -> Result<Vec<Installed>, Error> {
    check_base(base)?;
    let missing = |path: &Path| Error::Failed(format!("{} could not be made", path.display()));
    let (parent, parent_path) =
        cache.open_chain(&DIRS[..1], true, "the guest image cache", &missing)?;
    remove_dead_downloads(&parent, &parent_path);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let name = format!(
        "{DOWNLOAD_PREFIX}{}-{}-{nanos}",
        own_pid_namespace().unwrap_or(0),
        std::process::id()
    );
    let staged_path = parent_path.join(&name);
    nix::sys::stat::mkdirat(&parent, name.as_str(), Mode::from_bits_truncate(0o700))
        .map_err(|e| Error::Failed(format!("cannot make {}: {e}", staged_path.display())))?;
    let result = openat(
        &parent,
        name.as_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| Error::Failed(format!("cannot open {}: {e}", staged_path.display())))
    .and_then(|staged| {
        let r = pins
            .iter()
            .try_for_each(|pin| download_one(pin, base, &staged, &staged_path))
            .and_then(|()| then(&staged_path));
        for pin in pins {
            let _ = unlinkat(&staged, pin.name, UnlinkatFlags::NoRemoveDir);
        }
        r
    });
    let _ = unlinkat(&parent, name.as_str(), UnlinkatFlags::RemoveDir);
    result
}

/// Downloads `pin`'s image from `base` into a new file of its name in
/// `staged`: no more than its pinned size plus one byte is read, and
/// anything but exactly its pinned size is refused.
fn download_one(pin: &Pin, base: &str, staged: &File, staged_path: &Path) -> Result<(), Error> {
    use crate::firecracker::{DownloadError, curl_args, download_with};
    let url = image_url(base, pin.name);
    let path = staged_path.join(pin.name);
    let mut out = openat(
        staged,
        pin.name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map(File::from)
    .map_err(|e| Error::Failed(format!("cannot make {}: {e}", path.display())))?;
    let n = download_with("curl", &curl_args(&url, pin.cap), &mut out, pin.cap).map_err(
        |e| match e {
            DownloadError::Over(cap) => Error::Refused(format!(
                "the download of {url} is larger than {cap} bytes, the size this playpen pins for {} (packaging/guest/guest.lock)",
                pin.name
            )),
            DownloadError::Failed(why) => {
                Error::Failed(format!("the download of {url} failed: {why}"))
            }
        },
    )?;
    if n != pin.cap {
        return Err(Error::Refused(format!(
            "the download of {url} gave {n} bytes; this playpen pins {} at {} bytes (packaging/guest/guest.lock)",
            pin.name, pin.cap
        )));
    }
    Ok(())
}

/// Removes what a download that was killed left in `parent`, the cache's
/// `playpen` directory: each `.guest-download-PIDNS-PID-*` directory of
/// this process's PID namespace whose PID is no live process, by its two
/// image names and then the directory. A directory of another namespace
/// (a container sharing the cache), one that holds anything else, and
/// anything that is not a directory (a symbolic link is not followed) are
/// left. Nothing here can fail the download: it only frees space.
fn remove_dead_downloads(parent: &File, parent_path: &Path) {
    let Some(ns) = own_pid_namespace() else {
        return;
    };
    let Ok(mut d) = nix::dir::Dir::openat(
        parent,
        ".",
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    ) else {
        return;
    };
    let dead: Vec<String> = d
        .iter()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str().ok()?.to_owned();
            let mut w = name.strip_prefix(DOWNLOAD_PREFIX)?.splitn(3, '-');
            let of: u64 = w.next()?.parse().ok()?;
            let pid: u32 = w.next()?.parse().ok()?;
            (of == ns && !Path::new(&format!("/proc/{pid}")).exists()).then_some(name)
        })
        .collect();
    for name in dead {
        if let Ok(dir) = openat(
            parent,
            name.as_str(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map(File::from)
        {
            for image in ["vmlinux", "rootfs.ext4"] {
                let _ = unlinkat(&dir, image, UnlinkatFlags::NoRemoveDir);
            }
        }
        if unlinkat(parent, name.as_str(), UnlinkatFlags::RemoveDir).is_ok() {
            sayln!(
                "playpen: removed {}, left by a download that did not finish",
                parent_path.join(&name).display()
            );
        }
    }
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

/// How long [`lock_holders`] may take: three quarters of it walking
/// `/proc/PID/fdinfo`, the rest (and what the walk left) reading
/// `/proc/locks` for the processes the walk did not cover.
pub const HOLDERS_BUDGET: std::time::Duration = std::time::Duration::from_secs(1);

/// The bytes of each `fdinfo` read: its `lock:` lines come right after
/// `pos`, `flags`, `mnt_id` and `ino`, before what the file's own kind adds
/// (an epoll's or inotify's list, which can be long).
const FDINFO_HEAD: u64 = 4096;

/// The reads of `/proc/locks` whose lines are joined for the processes
/// the `fdinfo` walk did not cover, by the bytes each asks of the kernel
/// at a time. The sizes differ so that the reads break the list at
/// different places: a line skipped at a break in one read is seldom at
/// a break in all (bn-2grs: beside 16 threads taking and dropping locks,
/// a held lock was missing from all of 3 reads of one size up to 11 times
/// in 1 500, and from all of these 5 in none of 4 500). The kernel gives
/// at most about a page per `read` whatever the buffer, so only the sizes
/// under a page move the breaks, and a larger buffer does not make fewer
/// reads: a whole read beside 200 000 locks took 2 849 to 2 897 `read`s
/// and 28 to 73 s at 4 KiB, 8 KiB, 64 KiB and 1 MiB alike, against 0.03
/// to 0.1 s beside 22 000 (bn-1svo).
const LOCKS_READS: [usize; 5] = [8192, 1531, 2753, 907, 3301];

/// The bytes of `/proc/locks` each of those reads takes at most, line by
/// line. A bound on a read's work besides its deadline, not the deadline,
/// and not memory: a read keeps only its buffer, one line and the lines on
/// `want` ([`flocks_in`]). A line is about 58 bytes (a host with 22 000
/// locks listed 1 277 649 bytes in 22 207 lines), so 16 MiB is some
/// 290 000 locks. At 1 MiB (some 18 000) no read of that host reached its
/// end, and a holder listed after the first MiB was not named (bn-1svo,
/// bn-185b). A read that reaches the cap, or its deadline, is not whole
/// ([`Holders::unchecked`]).
pub(crate) const LOCKS_HEAD: u64 = 16 << 20;

/// The processes holding a `flock` on `dir`.
///
/// Each is a PID (the process that took the lock) and whether its lock is
/// exclusive, sorted. Empty when none is found (as on a filesystem whose
/// device number the kernel gives otherwise than `stat`).
///
/// They are read from the `lock:` lines of `/proc/PID/fdinfo/FD`, for each
/// descriptor of each process this one may inspect ([`holders_by_fdinfo`]).
/// The kernel prints those of one file under that file's own lock, so they
/// are whole. `/proc/locks` is not: it gives at most about a page per
/// `read`, and between reads it resumes by position in a list of every
/// lock on the host, so a lock taken or dropped anywhere before ours in
/// that list makes a read miss our line or give it twice (bn-2grs: about
/// 1 read in 100 on a busy host, and up to half of them beside 16 threads
/// taking and dropping locks, whatever the buffer). It is used only for
/// the processes the walk did not cover (another user's, one that is not
/// dumpable, those left when the walk's time ran out), as the best there
/// is: its lines from the [`LOCKS_READS`] of at most [`LOCKS_HEAD`]
/// bytes each are joined, one per PID and kind that the walk did not
/// already name. The whole takes [`HOLDERS_BUDGET`] and a read's last
/// line at most; what is not reached by then is not named.
///
/// When neither the walk covered every process nor a read of `/proc/locks`
/// was whole (read to its end, by its deadline and within [`LOCKS_HEAD`],
/// and joined), a holder may be missing, and [`Holders::unchecked`] says
/// how many processes were not checked, and whether `/proc` may not have
/// listed them all ([`listing_is_whole`]) (bn-1svo).
#[must_use]
pub fn lock_holders(dir: &File) -> Holders {
    lock_holders_by(dir, std::time::Instant::now() + HOLDERS_BUDGET)
}

/// What [`lock_holders`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Holders {
    /// Each holder found: its PID and whether its lock is exclusive,
    /// sorted.
    pub found: Vec<(u32, bool)>,
    /// When the search stopped short (its time, [`HOLDERS_BUDGET`], ran
    /// out, or [`LOCKS_HEAD`] was reached) with processes not checked:
    /// which. A holder among them is not in `found`.
    pub unchecked: Option<Unchecked>,
}

/// The processes a search that stopped short did not check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unchecked {
    /// Those `/proc` listed that the walk did not cover.
    pub processes: usize,
    /// Whether `/proc` may not have listed every process (an error reading
    /// it, PIDs it hides, or a `/proc` that is not the host's), so others,
    /// not counted, were not checked either.
    pub unlisted: bool,
}

/// What a search found not checked, from how many processes `/proc`
/// listed, how many of them the walk covered, whether that listing was
/// whole, whether a read of `/proc/locks` was, and whether `/proc` is the
/// host's ([`proc_is_the_hosts`]): nothing when it is and a read was whole,
/// or the walk covered a whole listing. A `/proc` of a child PID namespace
/// lists, in its directories and in `/proc/locks` alike, only that
/// namespace's processes, so no search through it is whole (review
/// th-3412oj).
pub(crate) fn unchecked_of(
    listed: usize,
    covered: usize,
    listing_whole: bool,
    read_whole: bool,
    hosts_proc: bool,
) -> Option<Unchecked> {
    let processes = listed.saturating_sub(covered);
    let whole = hosts_proc && (read_whole || (listing_whole && processes == 0));
    (!whole).then_some(Unchecked {
        processes,
        unlisted: !(listing_whole && hosts_proc),
    })
}

/// [`lock_holders`], done by `deadline`: the `fdinfo` walk stops at three
/// quarters of the time left, the reads of `/proc/locks` at `deadline`.
pub(crate) fn lock_holders_by(dir: &File, deadline: std::time::Instant) -> Holders {
    let start = std::time::Instant::now();
    let Ok(m) = dir.metadata() else {
        return Holders::default();
    };
    let want = format!(
        "{:02x}:{:02x}:{}",
        nix::sys::stat::major(m.dev()),
        nix::sys::stat::minor(m.dev()),
        m.ino()
    );
    let walk = holders_by_fdinfo(
        &want,
        start + deadline.saturating_duration_since(start) * 3 / 4,
    );
    let mut found = walk.found;
    let named: HashSet<(u32, bool)> = found.iter().copied().collect();
    let (others, whole) = holders_by_locks(
        || File::open("/proc/locks").ok(),
        &want,
        LOCKS_HEAD,
        &walk.covered,
        &named,
        deadline,
    );
    found.extend(others);
    found.sort_unstable();
    Holders {
        found,
        unchecked: unchecked_of(
            walk.listed,
            walk.covered.len(),
            walk.listing_whole && !proc_hides_any(),
            whole,
            proc_is_the_hosts(),
        ),
    }
}

/// Whether `/proc` may hide processes from its listing
/// ([`proc_hides_pids`]); so when `mountinfo` cannot be read.
fn proc_hides_any() -> bool {
    std::fs::read_to_string("/proc/self/mountinfo").map_or(true, |m| proc_hides_pids(&m))
}

/// Whether `/proc` is the initial PID namespace's, which lists every
/// process and every lock: this process is in that namespace
/// ([`is_the_initial_pid_namespace`]) and in no namespace below the
/// `/proc`'s own ([`in_a_child_pid_namespace`]). Not when either cannot be
/// read.
fn proc_is_the_hosts() -> bool {
    let initial = std::fs::read_link("/proc/self/ns/pid")
        .is_ok_and(|l| l.to_str().is_some_and(is_the_initial_pid_namespace));
    let nested =
        std::fs::read_to_string("/proc/self/status").map_or(true, |s| in_a_child_pid_namespace(&s));
    initial && !nested
}

/// Whether `link` (the target of `/proc/self/ns/pid`) is the initial PID
/// namespace: the kernel gives it the fixed inode `PROC_PID_INIT_INO`
/// (`0xEFFFFFFC`), and every other namespace another.
pub(crate) fn is_the_initial_pid_namespace(link: &str) -> bool {
    link == "pid:[4026531836]"
}

/// Whether the `proc` mounted at `/proc` (the last such line of
/// `mountinfo`, the one on top) may hide processes from a listing: its
/// `hidepid` is `invisible` (2) or `ptraceable` (4). `noaccess` (1) lists
/// every process and refuses its files, so the walk counts them as not
/// covered. True when no `proc` is mounted at `/proc`.
pub(crate) fn proc_hides_pids(mountinfo: &str) -> bool {
    let Some(supers) = mountinfo
        .lines()
        .filter_map(|l| {
            let (mine, theirs) = l.split_once(" - ")?;
            let point = mine.split(' ').nth(4)?;
            let mut t = theirs.split(' ');
            (point == "/proc" && t.next()? == "proc").then(|| t.nth(1).unwrap_or(""))
        })
        .next_back()
    else {
        return true;
    };
    supers.split(',').any(|o| {
        o.strip_prefix("hidepid=")
            .is_some_and(|v| !matches!(v, "0" | "off" | "1" | "noaccess"))
    })
}

/// Whether `status` (`/proc/self/status`) says this process is in a PID
/// namespace below the one of the `/proc` it was read from, which then
/// lists other processes than this one's namespace: `NSpid` has a PID per
/// level from the `/proc`'s namespace down. True when there is no `NSpid`
/// line.
pub(crate) fn in_a_child_pid_namespace(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .is_none_or(|p| p.split_whitespace().count() != 1)
}

/// The holders of `want` that the reads of `/proc/locks` (one per
/// [`LOCKS_READS`] size, each opened by `open` and of at most `cap` bytes)
/// list and the walk neither `covered` nor `named`, by `deadline`; and
/// whether one of those reads was whole: read to its end and every line of
/// it joined. A read cut by `cap` or the deadline is not whole, however
/// few of its lines there were to join (bn-1svo).
pub(crate) fn holders_by_locks<R: io::Read>(
    mut open: impl FnMut() -> Option<R>,
    want: &str,
    cap: u64,
    covered: &HashSet<u32>,
    named: &HashSet<(u32, bool)>,
    deadline: std::time::Instant,
) -> (HashSet<(u32, bool)>, bool) {
    let mut others = HashSet::new();
    let mut whole = false;
    for size in LOCKS_READS {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let Some(locks) = open() else {
            break;
        };
        let (lines, read_whole) = flocks_in(
            io::BufReader::with_capacity(size, locks),
            want,
            cap,
            deadline,
        );
        let joined = join_uncovered(&lines, covered, named, &mut others, deadline);
        whole |= read_whole && joined;
    }
    (others, whole)
}

/// Adds to `others` each of `lines` (holders from `/proc/locks`) whose PID
/// the walk did not cover and that `named` (what the walk named) does not
/// hold, stopping at `deadline`; `others` keeps one per PID and kind.
/// Whether every line was joined.
pub(crate) fn join_uncovered(
    lines: &[(u32, bool)],
    covered: &HashSet<u32>,
    named: &HashSet<(u32, bool)>,
    others: &mut HashSet<(u32, bool)>,
    deadline: std::time::Instant,
) -> bool {
    for h in lines {
        if std::time::Instant::now() >= deadline {
            return false;
        }
        if !covered.contains(&h.0) && !named.contains(h) {
            others.insert(*h);
        }
    }
    true
}

/// The `flock`s on `want` among the lines of `locks` (the text of
/// `/proc/locks`), reading at most `cap` bytes and stopping at `deadline`,
/// and whether it read to the end (not stopped by `cap`, the deadline or
/// an error). Streamed: each line is matched as it is read into one reused
/// buffer, and only the matches are kept, so `cap` bounds the bytes read,
/// not what is held.
pub(crate) fn flocks_in(
    locks: impl io::BufRead,
    want: &str,
    cap: u64,
    deadline: std::time::Instant,
) -> (Vec<(u32, bool)>, bool) {
    let mut locks = locks.take(cap);
    let mut line = String::new();
    let mut out = Vec::new();
    while std::time::Instant::now() < deadline {
        line.clear();
        match locks.read_line(&mut line) {
            // The end, unless it is the cap's: a text of exactly `cap`
            // bytes is taken as cut.
            Ok(0) => return (out, locks.limit() > 0),
            Err(_) => break,
            Ok(_) => out.extend(flock_of(&line, want)),
        }
    }
    (out, false)
}

/// The holder and kind of `line`'s lock, if it is a `flock` on `want`
/// (`MAJ:MIN:INO`). The line is one of `/proc/locks` or the part after
/// `lock:` of one of `fdinfo`'s: `N: FLOCK ADVISORY WRITE PID MAJ:MIN:INO 0
/// EOF`; a waiter's line has `->` after the number.
fn flock_of(line: &str, want: &str) -> Option<(u32, bool)> {
    // Most lines are other files' locks: no parse for a line without
    // `want` in it.
    if !line.contains(want) {
        return None;
    }
    let f: Vec<&str> = line.split_whitespace().collect();
    (f.len() >= 6 && f[1] == "FLOCK" && f[5] == want)
        .then(|| f[4].parse().ok().map(|pid| (pid, f[3] == "WRITE")))
        .flatten()
}

/// What [`holders_by_fdinfo`] found.
#[derive(Debug, Default)]
pub(crate) struct FdinfoWalk {
    /// One entry per lock: its holder and whether it is exclusive.
    pub found: Vec<(u32, bool)>,
    /// The processes whose every descriptor was read.
    pub covered: HashSet<u32>,
    /// How many processes `/proc` listed, this one with them: those not
    /// in `covered` were not checked.
    pub listed: usize,
    /// Whether `/proc` was read without error, every entry of it.
    pub listing_whole: bool,
}

/// The PIDs among `entries` (the names in `/proc`), and whether every
/// entry was read: an entry that was an error makes the listing not whole.
pub(crate) fn pids_listed(
    entries: impl Iterator<Item = io::Result<std::ffi::OsString>>,
) -> (Vec<i32>, bool) {
    let mut whole = true;
    let mut pids = Vec::new();
    for e in entries {
        match e {
            Ok(n) => pids.extend(n.to_str().and_then(|n| n.parse::<i32>().ok())),
            Err(_) => whole = false,
        }
    }
    (pids, whole)
}

/// The `flock`s on `want` (`MAJ:MIN:INO`) in the `fdinfo` of every
/// descriptor of every process whose descriptors this one may read, one
/// entry per lock, this process's own first, until `deadline`.
///
/// A lock shows in each descriptor of the open file it was taken through
/// (a `dup`, or a child's copy after `fork`), and two locks of one process
/// through two opens of the directory print the same line, so lines alike
/// are told apart by `kcmp(KCMP_FILE)`: the same open file is the same
/// lock. When `kcmp` cannot say (a process gone meanwhile), they are taken
/// as one, so a holder is not named twice. A process that ends during the
/// walk, or a lock dropped during it, is not counted; one taken during it
/// may be. A process is covered only when each of its descriptors was read
/// or had gone; one refused, or not reached by `deadline`, is not.
/// Reading another process's `fdinfo`, and `kcmp`, pass the kernel's
/// ptrace read check, so from inside a run the observer guards, the
/// processes outside it are refused (and counted as `GD_PTRACE`
/// refusals) and so not covered.
pub(crate) fn holders_by_fdinfo(want: &str, deadline: std::time::Instant) -> FdinfoWalk {
    // (holder, exclusive, a process with a descriptor of it, that descriptor)
    let mut locks: Vec<(u32, bool, i32, i32)> = Vec::new();
    let mut covered = HashSet::new();
    let me = i32::try_from(std::process::id()).unwrap_or(0);
    let (others, listing_whole) = std::fs::read_dir("/proc").map_or_else(
        |_| (Vec::new(), false),
        |d| pids_listed(d.map(|e| e.map(|e| e.file_name()))),
    );
    let pids: Vec<i32> = std::iter::once(me)
        .chain(others.into_iter().filter(|p| *p != me))
        .collect();
    let listed = pids.len();
    'procs: for pid in pids {
        if std::time::Instant::now() >= deadline {
            break;
        }
        let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fdinfo")) else {
            continue;
        };
        for e in fds {
            if std::time::Instant::now() >= deadline {
                break 'procs;
            }
            let Ok(e) = e else {
                continue 'procs;
            };
            let Some(fd) = e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()) else {
                continue;
            };
            let mut head = Vec::new();
            match File::open(e.path()).and_then(|f| f.take(FDINFO_HEAD).read_to_end(&mut head)) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => continue 'procs,
            }
            for (holder, exclusive) in String::from_utf8_lossy(&head)
                .lines()
                .filter_map(|l| l.strip_prefix("lock:"))
                .filter_map(|l| flock_of(l, want))
            {
                let known = locks.iter().any(|&(h, x, p2, fd2)| {
                    h == holder && x == exclusive && same_open_file(pid, fd, p2, fd2)
                });
                if !known {
                    locks.push((holder, exclusive, pid, fd));
                }
            }
        }
        covered.insert(pid.unsigned_abs());
    }
    FdinfoWalk {
        found: locks.into_iter().map(|(h, x, _, _)| (h, x)).collect(),
        covered,
        listed,
        listing_whole,
    }
}

/// Whether descriptor `fd1` of process `p1` and `fd2` of `p2` are the
/// same open file, by `kcmp(KCMP_FILE)`; also when `kcmp` fails.
fn same_open_file(p1: i32, fd1: i32, p2: i32, fd2: i32) -> bool {
    const KCMP_FILE: libc::c_int = 0;
    // SAFETY: kcmp reads only its integer arguments and touches no memory
    // of this process.
    let r = unsafe {
        libc::syscall(
            libc::SYS_kcmp,
            libc::pid_t::from(p1),
            libc::pid_t::from(p2),
            KCMP_FILE,
            libc::c_ulong::from(fd1.unsigned_abs()),
            libc::c_ulong::from(fd2.unsigned_abs()),
        )
    };
    // 0: the same; 1, 2, 3: not; -1: kcmp could not say.
    !matches!(r, 1..=3)
}

/// Names the holders of a lock for a message.
///
/// Each PID with its command line (when it can be read) and the kind of
/// its lock; and, when the search stopped short, that it did and how many
/// processes it did not check, so an empty or partial list does not read
/// as a whole one (bn-1svo).
#[must_use]
pub fn describe_holders(holders: &Holders) -> String {
    let named = name_holders(&holders.found);
    let Some(u) = holders.unchecked else {
        return named;
    };
    let what = if holders.found.is_empty() {
        "the holder"
    } else {
        "other holders"
    };
    let unlisted = "processes /proc may not have listed";
    let not = match (u.processes, u.unlisted) {
        (0, _) => format!("{unlisted} were not checked"),
        (1, false) => "1 process was not checked".into(),
        (n, false) => format!("{n} processes were not checked"),
        (n, true) => format!(
            "{n} process{} not checked, nor {unlisted}",
            if n == 1 { " was" } else { "es were" }
        ),
    };
    format!("{named} (the search for {what} stopped short: {not})")
}

/// [`describe_holders`]'s list, or "another process" when it is empty.
fn name_holders(holders: &[(u32, bool)]) -> String {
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
