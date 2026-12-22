//! The pinned Firecracker release of the hostile preview (plan §11.1,
//! §14.18).
//!
//! The release is fetched over HTTPS or read from a tarball the operator
//! gives, checked, and its `firecracker` binary kept in a cache that only
//! the operator can write. The launcher takes the binary through
//! [`lookup`], which hashes it again before every use.
//!
//! Firecracker publishes a SHA-256 file beside each release tarball and no
//! signature, and the `v1.18.0` tag is unsigned. The trust root is
//! therefore the tarball's SHA-256 compiled in here ([`FIRECRACKER`]),
//! which S16 checked against the published `.sha256.txt` on 2026-12-04
//! (plan §14.18, "Pinned artifacts"). That file is not fetched again: it comes from the same
//! place as the tarball and can say nothing the pin does not. Then each
//! member must match the release's own `SHA256SUMS`, and the binary must
//! match its own pin too.
//!
//! Only [`FIRECRACKER`] exists outside the tests. [`Pin`]'s fields are
//! private, and its only other constructor (`Pin::for_test`) is compiled
//! under `cfg(test)` alone, so no production path can check against
//! anything but the compiled-in digests.
//!
//! The cache is `playpen/firecracker/<version>/firecracker` under
//! `$XDG_CACHE_HOME` (or `~/.cache`). Every directory from `/` down to the
//! cache home is checked as the journals' are (no symbolic link, no other
//! user may change one), then `playpen` is opened beneath it with
//! `O_NOFOLLOW` (owned by the operator, writable by no one else), then
//! `firecracker` and the version directory (owned by the operator, mode
//! exactly 0700). The last must be on a durable local filesystem. All work
//! from there is through those directory descriptors. The binary is
//! written to a new file beside it, synced, renamed into place, and the
//! directory synced.
//!
//! The archive is parsed as untrusted even after its digest matched: the
//! pin may be wrong, and the tests' archives are hostile on purpose. Only
//! regular files and directories under the release directory are taken;
//! absolute names, `..`, empty components, links, devices, FIFOs, GNU
//! extension headers, pax global headers, pax headers with keys other than
//! a path, a size, times and owners, duplicates and bad header checksums
//! are refused,
//! and the archive, each member and the whole unpacked size are capped.
//! Nothing but the binary is written to disk; the other members are hashed
//! as they stream past.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nix::errno::Errno;
use nix::fcntl::{OFlag, openat, renameat};
use nix::sys::stat::{Mode, mkdirat};
use nix::unistd::{UnlinkatFlags, unlinkat};
use sha2::{Digest as _, Sha256};

use crate::observer::journal::{dir_is_safe, open_safe_dir, refuse_not_durable, unsafe_dir};

/// A SHA-256 digest.
pub type Sha256Digest = [u8; 32];

/// One pinned release: where it is, and the digests it must have.
#[derive(Debug)]
pub struct Pin {
    version: &'static str,
    url: &'static str,
    tarball_sha256: Sha256Digest,
    /// The directory every member lies in.
    dir: &'static str,
    /// The binary's name in `dir`.
    binary: &'static str,
    binary_sha256: Sha256Digest,
}

/// Firecracker v1.18.0 for x86-64, as S16 fetched and checked it (plan
/// §14.18, "Pinned artifacts").
pub const FIRECRACKER: Pin = Pin {
    version: "v1.18.0",
    url: "https://github.com/firecracker-microvm/firecracker/releases/download/v1.18.0/firecracker-v1.18.0-x86_64.tgz",
    tarball_sha256: sha256_hex("1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"),
    dir: "release-v1.18.0-x86_64",
    binary: "firecracker-v1.18.0-x86_64",
    binary_sha256: sha256_hex("b33f46cd6d88834cf6a4f8d184f08f219809c636236bffd286d233a60602a2ba"),
};

impl Pin {
    /// The release's version tag.
    #[must_use]
    pub const fn version(&self) -> &'static str {
        self.version
    }

    /// Where the tarball is downloaded from.
    #[must_use]
    pub const fn url(&self) -> &'static str {
        self.url
    }

    /// The SHA-256 the cached binary must have.
    #[must_use]
    pub const fn binary_sha256(&self) -> &Sha256Digest {
        &self.binary_sha256
    }

    /// A pin for the tests' own archives. Compiled only under `cfg(test)`:
    /// production code has no way to make a [`Pin`] but [`FIRECRACKER`].
    #[cfg(test)]
    pub(crate) const fn for_test(
        tarball_sha256: Sha256Digest,
        binary_sha256: Sha256Digest,
    ) -> Self {
        Self {
            version: "v0.0.0-test",
            url: "https://firecracker.invalid/never-fetched.tgz",
            tarball_sha256,
            dir: "release-test",
            binary: "firecracker-test",
            binary_sha256,
        }
    }
}

/// Parses 64 lowercase hex digits at compile time.
const fn sha256_hex(hex: &str) -> Sha256Digest {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("a pinned SHA-256 has lowercase hex digits only"),
        }
    }
    let b = hex.as_bytes();
    assert!(b.len() == 64, "a pinned SHA-256 has 64 hex digits");
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// A digest as lowercase hex.
#[must_use]
pub fn hex(d: &Sha256Digest) -> String {
    use std::fmt::Write as _;
    d.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The largest tarball taken (v1.18.0's is 7.6 MB).
const MAX_TARBALL: u64 = 64 << 20;
/// The most the archive may unpack to, in all.
const MAX_UNPACKED: u64 = 512 << 20;
/// The largest member.
const MAX_MEMBER: u64 = 256 << 20;
/// The largest binary installed or looked up.
const MAX_BINARY: u64 = 64 << 20;
/// The largest `SHA256SUMS`.
const MAX_SUMS: u64 = 64 << 10;
/// The most headers in the archive.
const MAX_ENTRIES: usize = 256;

/// The checksum list's name in the release directory.
const SUMS: &str = "SHA256SUMS";
/// The cached binary's name in the version directory.
const BINARY: &str = "firecracker";
/// The downloaded or copied tarball's name in a fetch's work directory.
const TARBALL: &str = "release.tgz";

/// Why a fetch or a lookup failed.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// A file's SHA-256 is not the one it must have.
    Mismatch {
        /// The file (or the archive and member) that was hashed.
        file: String,
        /// What it must be.
        expected: Sha256Digest,
        /// What it is.
        actual: Sha256Digest,
        /// Where `expected` comes from: the pin or `SHA256SUMS`.
        expected_from: &'static str,
    },
    /// A rule refused the archive or the cache.
    Refused(String),
    /// Something failed that is not a refusal: I/O, the download.
    Failed(String),
}

impl Error {
    /// Whether this is a refusal (a digest or a rule) rather than a failure.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        matches!(self, Self::Mismatch { .. } | Self::Refused(_))
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mismatch {
                file,
                expected,
                actual,
                expected_from,
            } => write!(
                f,
                "{file}: SHA-256 {}, but {expected_from} has {}",
                hex(actual),
                hex(expected)
            ),
            Self::Refused(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Error {}

/// Where the cache is: a cache home that holds `playpen/firecracker/`.
#[derive(Debug, Clone)]
pub struct Cache {
    home: PathBuf,
}

impl Cache {
    /// The cache under `$XDG_CACHE_HOME`, or `~/.cache` with the home from
    /// the account database, as the run directories are
    /// ([`crate::workspace::runs_dir`]).
    ///
    /// # Errors
    /// When neither gives an absolute path.
    pub fn from_env() -> Result<Self, Error> {
        if let Some(x) = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from)
            && x.is_absolute()
        {
            return Ok(Self { home: x });
        }
        nix::unistd::User::from_uid(nix::unistd::getuid())
            .ok()
            .flatten()
            .map(|u| u.dir)
            .filter(|d| d.is_absolute())
            .map(|d| Self {
                home: d.join(".cache"),
            })
            .ok_or_else(|| {
                Error::Failed(
                    "the Firecracker cache needs a cache directory: set XDG_CACHE_HOME, or have a home in the account database"
                        .into(),
                )
            })
    }

    /// The cache home: the directory that holds `playpen/`.
    #[must_use]
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The cache under `home` instead of the environment's.
    #[must_use]
    pub const fn at(home: PathBuf) -> Self {
        Self { home }
    }

    fn version_dir(&self, pin: &Pin) -> PathBuf {
        self.home
            .join("playpen")
            .join("firecracker")
            .join(pin.version)
    }

    /// Where `pin`'s binary is cached.
    #[must_use]
    pub fn binary_path(&self, pin: &Pin) -> PathBuf {
        self.version_dir(pin).join(BINARY)
    }

    /// Opens `pin`'s version directory, making what is missing if `create`;
    /// see the module's documentation for the checks.
    fn open_dir(&self, pin: &Pin, create: bool) -> Result<File, Error> {
        let not_fetched = |path: &Path| {
            Error::Refused(format!(
                "{} is not there: Firecracker {} has not been fetched; run `playpen hostile fetch`",
                path.display(),
                pin.version
            ))
        };
        self.open_chain(
            &["playpen", "firecracker", pin.version],
            create,
            "the Firecracker cache",
            &not_fetched,
        )
        .map(|(dir, _)| dir)
    }

    /// Opens `names` beneath the cache home, making what is missing (mode
    /// 0700) if `create`, and returns the last directory and its path.
    ///
    /// Every directory from `/` to the cache home is checked as the
    /// journals' are; then each of `names` is opened with `O_NOFOLLOW`
    /// beneath the one before. The first (`playpen`, which also holds the
    /// run directories) must be the operator's and writable by no one
    /// else, each later one the operator's with mode exactly 0700. The
    /// last must be on a durable local filesystem (`what` names it in the
    /// refusal). `missing` makes the refusal for a path that is not there
    /// when `create` is false.
    pub(crate) fn open_chain(
        &self,
        names: &[&str],
        create: bool,
        what: &str,
        missing: &dyn Fn(&Path) -> Error,
    ) -> Result<(File, PathBuf), Error> {
        let euid = nix::unistd::geteuid().as_raw();
        if create {
            // The directories that exist are checked before any is made, so
            // a refused cache makes nothing.
            existing_ancestors_are_safe(&self.home, euid)?;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.home)
                .map_err(|e| {
                    Error::Failed(format!(
                        "cannot make the cache home {}: {e}",
                        self.home.display()
                    ))
                })?;
        }
        let mut dir = open_safe_dir(&self.home, euid).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound && !create {
                missing(&self.home)
            } else {
                Error::Refused(format!("the cache home {}: {e}", self.home.display()))
            }
        })?;
        let mut path = self.home.clone();
        for (k, name) in names.iter().copied().enumerate() {
            path.push(name);
            if create {
                match mkdirat(&dir, name, Mode::from_bits_truncate(0o700)) {
                    Ok(()) | Err(Errno::EEXIST) => {}
                    Err(e) => {
                        return Err(Error::Failed(format!(
                            "cannot make {}: {e}",
                            path.display()
                        )));
                    }
                }
            }
            let sub = openat(
                &dir,
                name,
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(|e| match e {
                Errno::ENOENT => missing(&path),
                Errno::ELOOP | Errno::ENOTDIR => Error::Refused(format!(
                    "{} is a symbolic link or not a directory; the cache may have neither",
                    path.display()
                )),
                e => Error::Failed(format!("cannot open {}: {e}", path.display())),
            })?;
            let m = sub
                .metadata()
                .map_err(|e| Error::Failed(format!("{}: {e}", path.display())))?;
            let mode = m.mode() & 0o7777;
            // `playpen` also holds the run directories; those below are
            // this cache's own.
            let safe = m.uid() == euid
                && if k == 0 {
                    mode & 0o022 == 0
                } else {
                    mode == 0o700
                };
            if !safe {
                return Err(Error::Refused(format!(
                    "{} (UID {}, mode {mode:04o}) must be the operator's (UID {euid}) and {}",
                    path.display(),
                    m.uid(),
                    if k == 0 {
                        "writable by no one else"
                    } else {
                        "mode 0700"
                    }
                )));
            }
            dir = sub;
        }
        refuse_not_durable(&dir, what, &path).map_err(|e| Error::Refused(e.to_string()))?;
        Ok((dir, path))
    }
}

/// Checks each directory of `home` that exists, from `/` down, as
/// [`open_safe_dir`] checks the ancestors of a directory (no symbolic link;
/// the operator's or root's, writable by no one else unless root's and
/// sticky); `home` itself, if it exists, is checked by [`open_safe_dir`]
/// after. Missing ones are left to be made.
fn existing_ancestors_are_safe(home: &Path, euid: u32) -> Result<(), Error> {
    let abs = if home.is_absolute() {
        home.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|e| Error::Failed(format!("the current directory: {e}")))?
            .join(home)
    };
    let mut prefixes: Vec<&Path> = abs.ancestors().skip(1).collect();
    prefixes.reverse();
    for p in prefixes {
        let m = match std::fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Error::Failed(format!("{}: {e}", p.display()))),
        };
        if m.file_type().is_symlink() {
            return Err(Error::Refused(format!(
                "the cache home {}: {} is a symbolic link; the paths playpen keeps its state under may have none",
                home.display(),
                p.display()
            )));
        }
        if !dir_is_safe(m.uid(), m.mode(), euid) {
            return Err(Error::Refused(format!(
                "the cache home {}: {}",
                home.display(),
                unsafe_dir("the directory", p, &m)
            )));
        }
    }
    Ok(())
}

/// Where a fetch takes the tarball from.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    /// The pin's URL, over HTTPS with `curl`.
    Download,
    /// A tarball the operator has (offline use), checked the same way.
    Tarball(&'a Path),
}

/// The cached binary, hashed just now and equal to the pin.
#[derive(Debug)]
pub struct Verified {
    path: PathBuf,
    file: File,
    sha256: Sha256Digest,
}

impl Verified {
    /// The binary's path in the cache.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Its SHA-256 (equal to the pin's).
    #[must_use]
    pub const fn sha256(&self) -> &Sha256Digest {
        &self.sha256
    }

    /// The file [`Verified::into_file`] gives.
    #[must_use]
    pub const fn file(&self) -> &File {
        &self.file
    }

    /// The open, read-only file that was hashed, at offset 0. Copy the
    /// binary from this, not from the path, so that what runs is what was
    /// hashed.
    #[must_use]
    pub fn into_file(self) -> File {
        self.file
    }
}

/// Fetches `pin`'s release from `source`, checks it, and installs its
/// binary in `cache`; then looks it up as the launcher would.
///
/// The tarball goes first into a new work directory in the cache (a
/// download is written there as it arrives; an operator's tarball is copied
/// there, so that it cannot change between the check and the unpacking).
/// Its SHA-256 must equal the pin. Then each member must match
/// `SHA256SUMS`, and the binary its own pin. Nothing is installed unless
/// all of that holds. The work directory is removed either way.
///
/// # Errors
/// [`Error::Mismatch`] naming the file for any digest that differs,
/// [`Error::Refused`] for an archive or cache that breaks a rule, and
/// [`Error::Failed`] otherwise.
pub fn fetch(pin: &Pin, cache: &Cache, source: Source<'_>) -> Result<Verified, Error> {
    if !cfg!(target_arch = "x86_64") {
        return Err(Error::Refused(format!(
            "the pinned Firecracker {} is the x86-64 build; this host is not x86-64",
            pin.version
        )));
    }
    let dir = cache.open_dir(pin, true)?;
    let dir_path = cache.version_dir(pin);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let work_name = format!(".fetch-{}-{nanos}", std::process::id());
    let work_path = dir_path.join(&work_name);
    let fail = |what: &str, e: Errno| Error::Failed(format!("cannot {what}: {e}"));
    mkdirat(&dir, work_name.as_str(), Mode::from_bits_truncate(0o700))
        .map_err(|e| fail(&format!("make {}", work_path.display()), e))?;
    let result = openat(
        &dir,
        work_name.as_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| fail(&format!("open {}", work_path.display()), e))
    .and_then(|work| {
        let r = fetch_in(pin, &dir, &dir_path, &work, &work_path, source);
        let _ = unlinkat(&work, TARBALL, UnlinkatFlags::NoRemoveDir);
        r
    });
    let _ = unlinkat(&dir, work_name.as_str(), UnlinkatFlags::RemoveDir);
    result?;
    lookup(pin, cache)
}

fn fetch_in(
    pin: &Pin,
    dir: &File,
    dir_path: &Path,
    work: &File,
    work_path: &Path,
    source: Source<'_>,
) -> Result<(), Error> {
    let tar_path = work_path.join(TARBALL);
    let mut tarball = openat(
        work,
        TARBALL,
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map(File::from)
    .map_err(|e| Error::Failed(format!("cannot make {}: {e}", tar_path.display())))?;
    let label = match source {
        Source::Download => {
            download_with(
                "curl",
                &curl_args(pin.url, MAX_TARBALL),
                &mut tarball,
                MAX_TARBALL,
            )
            .map_err(|e| Error::Failed(format!("download of {}: {e}", pin.url)))?;
            format!("{} (downloaded from {})", tar_path.display(), pin.url)
        }
        Source::Tarball(p) => {
            copy_tarball(p, &mut tarball)?;
            p.display().to_string()
        }
    };
    let io_fail = |e: io::Error| Error::Failed(format!("{label}: {e}"));
    tarball.seek(SeekFrom::Start(0)).map_err(io_fail)?;
    let actual = sha256_of(&mut tarball).map_err(io_fail)?;
    if actual != pin.tarball_sha256 {
        return Err(Error::Mismatch {
            file: label,
            expected: pin.tarball_sha256,
            actual,
            expected_from: "the pin",
        });
    }
    tarball.seek(SeekFrom::Start(0)).map_err(io_fail)?;
    // Named after the work directory, which no other fetch has.
    let partial = format!(
        "{}.partial",
        work_path
            .file_name()
            .map_or_else(Default::default, |n| n.to_string_lossy())
    );
    let partial_path = dir_path.join(&partial);
    let _ = unlinkat(dir, partial.as_str(), UnlinkatFlags::NoRemoveDir);
    let mut out = openat(
        dir,
        partial.as_str(),
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o500),
    )
    .map(File::from)
    .map_err(|e| Error::Failed(format!("cannot make {}: {e}", partial_path.display())))?;
    let installed = unpack(pin, &label, BufReader::new(tarball), &mut out).and_then(|()| {
        out.sync_all()
            .map_err(|e| Error::Failed(format!("{}: {e}", partial_path.display())))?;
        renameat(dir, partial.as_str(), dir, BINARY).map_err(|e| {
            Error::Failed(format!(
                "cannot rename {} into place: {e}",
                partial_path.display()
            ))
        })?;
        dir.sync_all()
            .map_err(|e| Error::Failed(format!("{}: {e}", dir_path.display())))
    });
    if installed.is_err() {
        let _ = unlinkat(dir, partial.as_str(), UnlinkatFlags::NoRemoveDir);
    }
    installed
}

/// The arguments for `curl`: `-q` first so that no `.curlrc` applies, the
/// URL taken as it is (`--globoff`: `{a,b}` or `[1-2]` in it asks for one
/// URL, not several), HTTPS only (redirects too), TLS 1.2 or later, a
/// failure on any HTTP error, `cap` as the largest file, time limits, and
/// the body to standard output.
///
/// The time limits: 30 s to connect, an end once fewer than
/// [`CURL_SPEED_LIMIT`] bytes a second came for [`CURL_SPEED_TIME`] (a
/// stalled server), and at most [`CURL_MAX_TIME`] for the whole transfer,
/// enough for the 128 MiB root image at about 40 kB/s.
pub(crate) fn curl_args(url: &str, cap: u64) -> Vec<String> {
    [
        "-q",
        "--globoff",
        "--fail",
        "--location",
        "--max-redirs",
        "5",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "30",
        "--speed-limit",
        CURL_SPEED_LIMIT,
        "--speed-time",
        CURL_SPEED_TIME,
        "--max-time",
        CURL_MAX_TIME,
        "--max-filesize",
        &cap.to_string(),
        "--output",
        "-",
        "--url",
        url,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Bytes a second below which a transfer counts as stalled.
pub(crate) const CURL_SPEED_LIMIT: &str = "1024";

/// Seconds a transfer may stay below [`CURL_SPEED_LIMIT`] before `curl`
/// ends it.
pub(crate) const CURL_SPEED_TIME: &str = "30";

/// Seconds a whole transfer may take.
pub(crate) const CURL_MAX_TIME: &str = "3600";

/// Why [`download_with`] failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DownloadError {
    /// More than the cap came, or `curl` refused a body it was told is
    /// larger (its exit status 63).
    Over(u64),
    /// Anything else: the program, the transfer, or the copy.
    Failed(String),
}

impl std::fmt::Display for DownloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Over(cap) => write!(f, "more than {cap} bytes"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// `curl`'s exit status for a file larger than `--max-filesize`.
const CURL_FILESIZE_EXCEEDED: i32 = 63;

/// Runs `program` with `args` and writes its standard output to `out`,
/// killing it once more than `cap` bytes came, so that no more than
/// `cap + 1` bytes are read whatever the server sends. Its standard error
/// goes to ours. Returns how many bytes were written.
///
/// `program` gets `SIGKILL` when this process ends (`PR_SET_PDEATHSIG`,
/// set before its `exec`), so a playpen that is killed during a download
/// leaves no `curl` behind; if this process ended before that was set,
/// `program` is never run.
#[expect(
    clippy::disallowed_methods,
    reason = "the guest image download (streams to a file), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
pub(crate) fn download_with(
    program: &str,
    args: &[String],
    out: &mut File,
    cap: u64,
) -> Result<u64, DownloadError> {
    use std::os::unix::process::CommandExt as _;
    let failed = DownloadError::Failed;
    let parent = nix::unistd::getpid();
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    // SAFETY: between fork and exec the closure makes only two system
    // calls (prctl, getppid), both async-signal-safe, and allocates nothing.
    unsafe {
        command.pre_exec(move || {
            nix::sys::prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL)?;
            if nix::unistd::getppid() != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| failed(format!("cannot run {program}: {e}")))?;
    let copied = child
        .stdout
        .take()
        .ok_or_else(|| "no standard output".to_owned())
        .and_then(|stdout| io::copy(&mut stdout.take(cap + 1), out).map_err(|e| e.to_string()));
    let over = matches!(copied, Ok(n) if n > cap);
    if over || copied.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| failed(e.to_string()))?;
    let n = copied.map_err(failed)?;
    if over || status.code() == Some(CURL_FILESIZE_EXCEEDED) {
        return Err(DownloadError::Over(cap));
    }
    if !status.success() {
        return Err(failed(format!("{program} {status}")));
    }
    Ok(n)
}

/// Copies the operator's tarball at `path` (a regular file, not a symbolic
/// link) to `out`, up to the cap.
fn copy_tarball(path: &Path, out: &mut File) -> Result<(), Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let refuse = |why: String| Error::Refused(format!("{}: {why}", path.display()));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => refuse("is a symbolic link".into()),
            _ => Error::Failed(format!("cannot open {}: {e}", path.display())),
        })?;
    let m = f
        .metadata()
        .map_err(|e| Error::Failed(format!("{}: {e}", path.display())))?;
    if !m.file_type().is_file() {
        return Err(refuse("is not a regular file".into()));
    }
    let n = io::copy(&mut (&mut f).take(MAX_TARBALL + 1), out)
        .map_err(|e| Error::Failed(format!("cannot copy {}: {e}", path.display())))?;
    if n > MAX_TARBALL {
        return Err(refuse(format!("is larger than {MAX_TARBALL} bytes")));
    }
    Ok(())
}

/// The SHA-256 of what `r` gives, to its end.
pub(crate) fn sha256_of(r: &mut impl Read) -> io::Result<Sha256Digest> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(h.finalize().into()),
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Reads through to an error once more than `left` bytes came.
struct Capped<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.left = self.left.checked_sub(n as u64).ok_or_else(|| {
            io::Error::other(format!("unpacks to more than {MAX_UNPACKED} bytes"))
        })?;
        Ok(n)
    }
}

/// What a tar header may be.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    File,
    Dir,
    /// A pax extended header for the entry after it.
    Pax,
}

/// The largest pax extended header.
const MAX_PAX: u64 = 64 << 10;

/// What a pax extended header changes in the entry after it.
#[derive(Debug, Default, PartialEq, Eq)]
struct Pax {
    path: Option<String>,
    size: Option<u64>,
}

/// Parses a pax extended header's records (`LEN key=value\n`). It may set
/// `path` and `size`, and carry times, IDs and owner names, which are
/// ignored. Any other key (a link target, extended attributes, ...) is
/// refused.
fn parse_pax(mut rest: &[u8]) -> Result<Pax, String> {
    let bad = || "a pax extended header that cannot be parsed".to_owned();
    let mut pax = Pax::default();
    while !rest.is_empty() {
        let sp = rest.iter().position(|&c| c == b' ').ok_or_else(bad)?;
        let len: usize = std::str::from_utf8(&rest[..sp])
            .ok()
            .and_then(|n| n.parse().ok())
            .ok_or_else(bad)?;
        if len <= sp + 1 || len > rest.len() || rest[len - 1] != b'\n' {
            return Err(bad());
        }
        let record = &rest[sp + 1..len - 1];
        let eq = record.iter().position(|&c| c == b'=').ok_or_else(bad)?;
        let key = std::str::from_utf8(&record[..eq]).map_err(|_| bad())?;
        let value = std::str::from_utf8(&record[eq + 1..]).map_err(|_| bad())?;
        match key {
            "path" => pax.path = Some(value.to_owned()),
            "size" => pax.size = Some(value.parse().map_err(|_| bad())?),
            "mtime" | "atime" | "ctime" | "uid" | "gid" | "uname" | "gname" => {}
            k => return Err(format!("a pax extended header with the key {k:?}")),
        }
        rest = &rest[len..];
    }
    Ok(pax)
}

/// One tar header, checked.
#[derive(Debug)]
struct Entry {
    name: String,
    kind: Kind,
    size: u64,
}

/// A NUL-terminated field.
fn field(b: &[u8]) -> &[u8] {
    b.iter().position(|&c| c == 0).map_or(b, |n| &b[..n])
}

/// A numeric field in octal, with spaces or NULs around it. Base-256 (the
/// high bit set) is refused: no member here is that large.
fn octal(b: &[u8]) -> Result<u64, String> {
    if b.first().is_some_and(|c| c & 0x80 != 0) {
        return Err("a base-256 number".into());
    }
    let digits = field(b);
    let digits = digits.trim_ascii();
    let mut n: u64 = 0;
    for &c in digits {
        if !(b'0'..=b'7').contains(&c) {
            return Err("a number that is not octal".into());
        }
        n = n
            .checked_mul(8)
            .and_then(|n| n.checked_add(u64::from(c - b'0')))
            .ok_or("a number too large")?;
    }
    Ok(n)
}

/// Parses a header block, refusing what is not a plain file or directory.
fn parse_header(h: &[u8; 512]) -> Result<Entry, String> {
    let stored = octal(&h[148..156])?;
    let sum: u64 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(b)
            }
        })
        .sum();
    if stored != sum {
        return Err(format!("a header whose checksum is {stored}, not {sum}"));
    }
    let name = field(&h[0..100]);
    let name = if &h[257..263] == b"ustar\0" {
        let prefix = field(&h[345..500]);
        if prefix.is_empty() {
            name.to_vec()
        } else {
            [prefix, b"/", name].concat()
        }
    } else if &h[257..265] == b"ustar  \0" {
        name.to_vec()
    } else {
        return Err("a header that is neither ustar nor GNU tar".into());
    };
    let name = String::from_utf8(name).map_err(|_| "a member name that is not UTF-8".to_owned())?;
    let what = match h[156] {
        b'0' | 0 => None,
        b'5' => Some(Kind::Dir),
        b'1' => return Err(format!("{name:?}, a hard link")),
        b'2' => return Err(format!("{name:?}, a symbolic link")),
        b'3' | b'4' => return Err(format!("{name:?}, a device")),
        b'6' => return Err(format!("{name:?}, a FIFO")),
        b'x' => Some(Kind::Pax),
        b'g' => return Err("a pax global header".into()),
        b'L' | b'K' => return Err("a GNU long name header".into()),
        t => return Err(format!("{name:?}, of type {:?}", char::from(t))),
    };
    let size = octal(&h[124..136])?;
    Ok(Entry {
        name,
        kind: what.unwrap_or(Kind::File),
        size,
    })
}

/// Refuses a member name that is absolute or has a `..`, `.` or empty
/// component (a trailing `/` aside), or a control character.
fn check_name(name: &str) -> Result<(), String> {
    if name.starts_with('/') {
        return Err(format!("{name:?}, an absolute name"));
    }
    if name.chars().any(char::is_control) {
        return Err(format!("{name:?}, a name with a control character"));
    }
    for c in name.strip_suffix('/').unwrap_or(name).split('/') {
        match c {
            ".." => return Err(format!("{name:?}, a name with a .. component")),
            "" | "." => return Err(format!("{name:?}, a name with an empty or . component")),
            _ => {}
        }
    }
    Ok(())
}

/// Parses `SHA256SUMS`: lines of 64 hex digits, two spaces (or a space and
/// `*`), and a name relative to the release directory, with or without a
/// leading `./`; the name is checked as a member's is.
fn parse_sums(text: &[u8]) -> Result<Vec<(String, Sha256Digest)>, String> {
    let text = std::str::from_utf8(text).map_err(|_| "SHA256SUMS is not UTF-8".to_owned())?;
    let mut out: Vec<(String, Sha256Digest)> = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let bad = || format!("SHA256SUMS has a line that is not a digest and a name: {line:?}");
        let (digest, name) = line.split_at_checked(64).ok_or_else(bad)?;
        let name = name
            .strip_prefix("  ")
            .or_else(|| name.strip_prefix(" *"))
            .filter(|n| !n.is_empty())
            .ok_or_else(bad)?;
        // The release writes `./NAME`, as `sha256sum` run on `./*` does.
        let name = name.strip_prefix("./").unwrap_or(name);
        check_name(name).map_err(|w| format!("SHA256SUMS lists {w}"))?;
        if !digest
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(bad());
        }
        let mut d = [0u8; 32];
        for (i, byte) in d.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&digest[2 * i..2 * i + 2], 16).map_err(|_| bad())?;
        }
        if out.iter().any(|(n, _)| n == name) {
            return Err(format!("SHA256SUMS lists {name:?} twice"));
        }
        out.push((name.to_owned(), d));
    }
    Ok(out)
}

/// Reads `size` bytes of a member from `r`, hashing them, and writes them
/// to `out` or keeps them in `keep` as asked.
fn read_member(
    r: &mut impl Read,
    size: u64,
    mut out: Option<&mut File>,
    mut keep: Option<&mut Vec<u8>>,
) -> io::Result<Sha256Digest> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut left = size;
    while left > 0 {
        let n = usize::try_from(left.min(buf.len() as u64)).unwrap_or(buf.len());
        r.read_exact(&mut buf[..n])?;
        h.update(&buf[..n]);
        if let Some(out) = out.as_deref_mut() {
            out.write_all(&buf[..n])?;
        }
        if let Some(keep) = keep.as_deref_mut() {
            keep.extend_from_slice(&buf[..n]);
        }
        left -= n as u64;
    }
    Ok(h.finalize().into())
}

/// Reads a pax extended header of `size` bytes, and its padding, from `tar`.
fn read_pax(tar: &mut impl Read, size: u64) -> Result<Pax, String> {
    if size > MAX_PAX {
        return Err(format!(
            "holds a pax extended header of {size} bytes, more than {MAX_PAX}"
        ));
    }
    let mut keep = Vec::new();
    read_member(tar, size, None, Some(&mut keep))
        .and_then(|_| read_member(tar, (512 - size % 512) % 512, None, None))
        .map_err(|e| format!("not a gzip'd tar archive that can be read: {e}"))?;
    parse_pax(&keep).map_err(|w| format!("holds {w}"))
}

/// Unpacks the gzip'd tar `r` (the archive `label`): checks every header
/// and name, hashes every member, writes `pin`'s binary to `out`, and then
/// checks the members against `SHA256SUMS` and the binary against the pin.
fn unpack(pin: &Pin, label: &str, r: impl Read, out: &mut File) -> Result<(), Error> {
    let refuse = |why: String| Error::Refused(format!("{label}: {why}"));
    let read_fail =
        |e: io::Error| refuse(format!("not a gzip'd tar archive that can be read: {e}"));
    let mut tar = Capped {
        inner: flate2::read::GzDecoder::new(r),
        left: MAX_UNPACKED,
    };
    let top = format!("{}/", pin.dir);
    let mut members: Vec<(String, Sha256Digest)> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut sums: Option<Vec<u8>> = None;
    let mut binary: Option<Sha256Digest> = None;
    let mut ended = false;
    let mut pax: Option<Pax> = None;
    for _ in 0..MAX_ENTRIES {
        let mut h = [0u8; 512];
        tar.read_exact(&mut h).map_err(read_fail)?;
        if h.iter().all(|&b| b == 0) {
            ended = true;
            break;
        }
        let mut e = parse_header(&h).map_err(|w| refuse(format!("holds {w}")))?;
        if e.kind == Kind::Pax {
            if pax.is_some() {
                return Err(refuse("holds two pax extended headers in a row".into()));
            }
            pax = Some(read_pax(&mut tar, e.size).map_err(refuse)?);
            continue;
        }
        if let Some(p) = pax.take() {
            e.name = p.path.unwrap_or(e.name);
            e.size = p.size.unwrap_or(e.size);
        }
        check_name(&e.name).map_err(|w| refuse(format!("holds {w}")))?;
        let trimmed = e.name.strip_suffix('/').unwrap_or(&e.name);
        if names.iter().any(|n| n == trimmed) {
            return Err(refuse(format!("holds {:?} twice", e.name)));
        }
        names.push(trimmed.to_owned());
        if e.kind == Kind::Dir {
            if trimmed != pin.dir && !trimmed.starts_with(&top) {
                return Err(refuse(format!(
                    "holds {:?}, outside the release directory {}",
                    e.name, pin.dir
                )));
            }
            if e.size != 0 {
                return Err(refuse(format!("holds {:?}, a directory with data", e.name)));
            }
            continue;
        }
        let Some(rel) = e.name.strip_prefix(&top) else {
            return Err(refuse(format!(
                "holds {:?}, outside the release directory {}",
                e.name, pin.dir
            )));
        };
        let cap = if rel == SUMS {
            MAX_SUMS
        } else if rel == pin.binary {
            MAX_BINARY
        } else {
            MAX_MEMBER
        };
        if e.size > cap {
            return Err(refuse(format!(
                "holds {:?} of {} bytes, more than {cap}",
                e.name, e.size
            )));
        }
        let digest = if rel == SUMS {
            let mut keep = Vec::new();
            let d = read_member(&mut tar, e.size, None, Some(&mut keep)).map_err(read_fail)?;
            sums = Some(keep);
            d
        } else if rel == pin.binary {
            let d = read_member(&mut tar, e.size, Some(&mut *out), None).map_err(read_fail)?;
            binary = Some(d);
            d
        } else {
            read_member(&mut tar, e.size, None, None).map_err(read_fail)?
        };
        members.push((rel.to_owned(), digest));
        let pad = (512 - e.size % 512) % 512;
        read_member(&mut tar, pad, None, None).map_err(read_fail)?;
    }
    if !ended {
        return Err(refuse(format!("holds more than {MAX_ENTRIES} entries")));
    }
    if pax.is_some() {
        return Err(refuse("ends with a pax extended header".into()));
    }
    // The rest must still decompress, so that the gzip trailer's CRC and
    // length are checked.
    io::copy(&mut tar, &mut io::sink()).map_err(read_fail)?;
    check_members(pin, label, &members, sums, binary)
}

/// Checks the members' digests against `SHA256SUMS` (`sums`, if the archive
/// held it), and the binary's (`binary`) against the pin.
fn check_members(
    pin: &Pin,
    label: &str,
    members: &[(String, Sha256Digest)],
    sums: Option<Vec<u8>>,
    binary: Option<Sha256Digest>,
) -> Result<(), Error> {
    let refuse = |why: String| Error::Refused(format!("{label}: {why}"));
    let sums = sums.ok_or_else(|| refuse(format!("has no {}/{SUMS}", pin.dir)))?;
    let sums = parse_sums(&sums).map_err(|w| refuse(format!("{}/{w}", pin.dir)))?;
    for (rel, actual) in members.iter().filter(|(rel, _)| rel != SUMS) {
        let Some((_, expected)) = sums.iter().find(|(n, _)| n == rel) else {
            return Err(refuse(format!(
                "member {}/{rel} is not listed in {SUMS}",
                pin.dir
            )));
        };
        if expected != actual {
            return Err(Error::Mismatch {
                file: format!("{label}: member {}/{rel}", pin.dir),
                expected: *expected,
                actual: *actual,
                expected_from: SUMS,
            });
        }
    }
    if let Some((name, _)) = sums
        .iter()
        .find(|(n, _)| !members.iter().any(|(m, _)| m == n))
    {
        return Err(refuse(format!(
            "{SUMS} lists {name:?}, which the archive does not hold"
        )));
    }
    let actual = binary.ok_or_else(|| refuse(format!("has no {}/{}", pin.dir, pin.binary)))?;
    if actual != pin.binary_sha256 {
        return Err(Error::Mismatch {
            file: format!("{label}: member {}/{}", pin.dir, pin.binary),
            expected: pin.binary_sha256,
            actual,
            expected_from: "the pin",
        });
    }
    Ok(())
}

/// The cached binary of `pin`, hashed now. Call it before every launch.
///
/// It refuses a cache that breaks a rule, a binary that is not a regular file
/// of the operator's that only the operator can use, and any digest but
/// the pin's, naming the file and both digests.
///
/// # Errors
/// [`Error::Mismatch`] when the binary's digest is not the pin's,
/// [`Error::Refused`] when it or the cache breaks a rule or it was never
/// fetched, [`Error::Failed`] otherwise.
pub fn lookup(pin: &Pin, cache: &Cache) -> Result<Verified, Error> {
    let dir = cache.open_dir(pin, false)?;
    let path = cache.binary_path(pin);
    let euid = nix::unistd::geteuid().as_raw();
    let mut file = openat(
        &dir,
        BINARY,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|e| match e {
        Errno::ENOENT => Error::Refused(format!(
            "{} is not there: Firecracker {} has not been fetched; run `playpen hostile fetch`",
            path.display(),
            pin.version
        )),
        Errno::ELOOP => Error::Refused(format!("{} is a symbolic link", path.display())),
        e => Error::Failed(format!("cannot open {}: {e}", path.display())),
    })?;
    let m = file
        .metadata()
        .map_err(|e| Error::Failed(format!("{}: {e}", path.display())))?;
    if !m.file_type().is_file() || m.uid() != euid || m.mode() & 0o077 != 0 {
        return Err(Error::Refused(format!(
            "{} (UID {}, mode {:o}) must be a regular file of the operator's (UID {euid}) that no one else can use",
            path.display(),
            m.uid(),
            m.mode()
        )));
    }
    if m.len() > MAX_BINARY {
        return Err(Error::Refused(format!(
            "{} is larger than {MAX_BINARY} bytes",
            path.display()
        )));
    }
    let actual =
        sha256_of(&mut file).map_err(|e| Error::Failed(format!("{}: {e}", path.display())))?;
    if actual != pin.binary_sha256 {
        return Err(Error::Mismatch {
            file: path.display().to_string(),
            expected: pin.binary_sha256,
            actual,
            expected_from: "the pin",
        });
    }
    file.seek(SeekFrom::Start(0))
        .map_err(|e| Error::Failed(format!("{}: {e}", path.display())))?;
    Ok(Verified {
        path,
        file,
        sha256: actual,
    })
}

#[cfg(test)]
#[path = "firecracker_tests.rs"]
mod tests;
