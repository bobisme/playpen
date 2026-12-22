//! An ID of its own for each native run (bn-3g9; docs/sandbox-plan.md,
//! section 7.2).
//!
//! Two runs at one host ID could signal each other and read each other's
//! private files, so each native run takes a *slot*: one user ID and one
//! group ID from the top [`SLOTS`] of the caller's subordinate ranges, slot
//! `k` being the top IDs less `k`. Rootless container engines hand IDs out
//! from the start of the same ranges, so the top is the least likely to
//! meet one, which does not exclude it: an ID that any process on the host
//! runs as is never taken.
//!
//! A slot is a file in [`dir`] (`/run/user/UID/playpen/slots`, the same
//! for every run of the caller whatever its environment), named by its
//! user ID, that the run holds
//! locked with `flock` from before its IDs are used until after its
//! processes are gone and its workspace copy is removed. The file says
//! `busy`, the launcher's process ID and start time, and the runs
//! directory the run's copy goes in while a run has the slot, and `free`
//! once a run released it as verified. A slot whose lock is free and
//! whose file still says `busy` was held by a launcher that died: it
//! stays out of use (quarantined) until nothing of its IDs is left, no
//! process and no copy in the runs directory it names, which [`take`] and
//! [`sweep`] (`playpen cleanup`, for its own runs directory) check. A
//! sweep only reports a dead run's slot that names another runs directory.
//!
//! Processes are read from `/proc`: with `hidepid` there the processes of
//! other IDs are hidden, so no slot could be verified free, and the profile
//! is refused. A launch reads them whole once, in [`take`]; a sweep reads
//! them only to judge a killed run's slot, and a release not at all once
//! the launcher saw the run's PID namespace end ([`Slot::release_ended`];
//! docs/DESIGN.md, "IDs of native runs", bn-33em).

use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::{Mode, SFlag, fstat};

/// How many slots: as many native runs at once.
pub const SLOTS: u32 = 64;

/// How long a release waits for the run's processes to be gone.
const GONE_WITHIN: Duration = Duration::from_secs(5);

/// A subordinate range: the first ID and the count.
pub type Range = (u32, u32);

/// A slot held by this run.
#[derive(Debug)]
pub struct Slot {
    /// The command's host user ID.
    pub uid: u32,
    /// The command's host group ID.
    pub gid: u32,
    file: File,
}

/// What [`take`] found besides the slot.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Taken {
    /// The command's host user ID.
    pub uid: u32,
    /// The command's host group ID.
    pub gid: u32,
    /// Slots held by other runs alive now.
    pub busy: u32,
    /// Slots left out of use: a killed run's IDs still own something.
    pub quarantined: Vec<u32>,
    /// Slots skipped because a process not of playpen runs as their IDs.
    pub in_use_elsewhere: Vec<u32>,
    /// Processes on the host running as IDs of the caller's ranges outside
    /// the slots, as a rootless container engine started from the same
    /// ranges does: the plan asks for a range reserved for playpen then.
    pub others_in_range: usize,
    /// Why this run's slot could not be released; set after the run.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub release_error: Option<String>,
}

/// The slots' directory: `/run/user/UID/playpen/slots`.
///
/// It is named by the caller's user ID and never by the environment, so
/// every run of the caller locks in one place (review cr-8nrpc0: two runs with different
/// `XDG_RUNTIME_DIR`s could otherwise take the same IDs). The runtime
/// directory must be the caller's alone, as the login manager makes it.
///
/// # Errors
/// When `/run/user/UID` is absent, not a directory, or not the caller's
/// alone.
pub fn dir() -> Result<PathBuf, String> {
    let uid = nix::unistd::getuid().as_raw();
    let base = PathBuf::from(format!("/run/user/{uid}"));
    yours_alone(&base, uid)?;
    with_your_manager(uid)?;
    Ok(base.join("playpen/slots"))
}

/// Refuses unless `base` is a directory of `uid`'s alone (mode 0700), and
/// says so plainly when it does not exist (bn-pej).
fn yours_alone(base: &Path, uid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::symlink_metadata(base);
    if meta
        .as_ref()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Err(format!(
            "--profile native keeps the lock of each run's ID in {}, which does not exist: a login session, or systemd's user instance, makes it; pass --identity caller to run the command as you, with everything else of the profile",
            base.display()
        ));
    }
    let ok = meta.is_ok_and(|m| m.is_dir() && m.uid() == uid && (m.mode() & 0o777) == 0o700);
    if !ok {
        return Err(format!(
            "--profile native keeps the lock of each run's ID in {}, which is not a directory that is yours alone, as a login session makes it; pass --identity caller to run the command as you, with everything else of the profile",
            base.display()
        ));
    }
    Ok(())
}

/// Refuses unless this process reaches the same `/run/user/UID` mount as
/// the caller's systemd user manager, and both are in the PID namespace of
/// this `/proc` (review cr-8nrpc0). A path names one lock only within one
/// mount namespace: a launcher in another, as inside another sandbox with
/// its own `/run/user`, would lock another file and could take IDs a run
/// outside holds. Mount IDs are unique on the host, so one mount ID in
/// both views is one mount, and one set of lock files. The manager is the
/// process of the caller's ID in `user@UID.service/init.scope`; its
/// `mountinfo` and `status` can be read where its namespace links cannot.
fn with_your_manager(uid: u32) -> Result<(), String> {
    let procs = format!(
        "/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/init.scope/cgroup.procs"
    );
    let base = format!("/run/user/{uid}");
    let refuse = |why: String| {
        format!(
            "--profile native locks each run's ID under {base}, which is one lock only where your user manager sees the same mount there, and {why}: a run started here could take an ID a run outside holds; run playpen outside, or pass --identity caller to run the command as you, with everything else of the profile"
        )
    };
    let text = std::fs::read_to_string(&procs)
        .map_err(|e| refuse(format!("your user manager is not found ({procs}: {e})")))?;
    let mut manager = None;
    for pid in text.split_whitespace() {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        if status_ids(&status).is_some_and(|(u, _)| u.first() == Some(&uid)) {
            manager = Some((pid.to_owned(), status));
            break;
        }
    }
    let (pid, status) =
        manager.ok_or_else(|| refuse(format!("no process of yours is in {procs}")))?;
    let own = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| refuse(format!("/proc/self/status cannot be read: {e}")))?;
    if !one_pid_namespace(&status) || !one_pid_namespace(&own) {
        return Err(refuse(
            "this playpen or your user manager is in a PID namespace below this /proc's".into(),
        ));
    }
    let mount_of = |info: &str| mount_id(info, Path::new(&base));
    let theirs = std::fs::read_to_string(format!("/proc/{pid}/mountinfo"))
        .map_err(|e| refuse(format!("your user manager's mounts cannot be read: {e}")))?;
    let ours = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| refuse(format!("this process's mounts cannot be read: {e}")))?;
    match (mount_of(&ours), mount_of(&theirs)) {
        (Some(a), Some(b)) if a == b => Ok(()),
        (a, b) => Err(refuse(format!(
            "this playpen sees another mount there (mount {} here, {} for your user manager), as in another mount namespace",
            a.map_or_else(|| "none".into(), |m| m.to_string()),
            b.map_or_else(|| "none".into(), |m| m.to_string())
        ))),
    }
}

/// Whether a `/proc/PID/status` gives one PID only: the process is in the
/// PID namespace of the `/proc` it was read from, not below it.
fn one_pid_namespace(status: &str) -> bool {
    status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .is_some_and(|v| v.split_whitespace().count() == 1)
}

/// The ID of the mount that holds `path` in a `mountinfo`: the topmost of
/// those whose mount point is the longest prefix of it.
fn mount_id(mountinfo: &str, path: &Path) -> Option<u64> {
    let mut best: Option<(usize, u64)> = None;
    for line in mountinfo.lines() {
        let mut f = line.split_whitespace();
        let (Some(id), Some(point)) = (f.next(), f.nth(3)) else {
            continue;
        };
        let point = Path::new(point);
        if !path.starts_with(point) {
            continue;
        }
        let depth = point.components().count();
        let Ok(id) = id.parse() else {
            continue;
        };
        // Later lines are mounted over earlier ones at the same point.
        if best.is_none_or(|(d, _)| depth >= d) {
            best = Some((depth, id));
        }
    }
    best.map(|(_, id)| id)
}

/// The slot `k` of the ranges: the top IDs less `k`.
#[must_use]
pub const fn ids((us, uc): Range, (gs, gc): Range, k: u32) -> (u32, u32) {
    (us + (uc - 1) - k, gs + (gc - 1) - k)
}

/// How many slots the ranges hold.
#[must_use]
pub fn count((_, uc): Range, (_, gc): Range) -> u32 {
    SLOTS.min(uc).min(gc)
}

/// The IDs each thread on the host runs as: real, effective, saved and
/// filesystem user IDs; and real, effective, saved, filesystem and
/// supplementary group IDs.
///
/// They are kept in two flat lists rather than a pair of lists per thread:
/// a reading allocates per thread otherwise, and with several readers in
/// a static (musl) binary, whose allocator has one lock, those allocations
/// made most of a native launch's time (bn-39dw).
#[derive(Debug, Default)]
pub struct Processes {
    /// Every thread's IDs, one thread after another: its user IDs, then
    /// its group IDs.
    ids: Vec<u32>,
    /// Per thread, where its user IDs end and where its group IDs end in
    /// `ids`.
    ends: Vec<(usize, usize)>,
}

impl Processes {
    /// Reads `/proc`.
    ///
    /// # Errors
    /// When `/proc` cannot be listed or hides other IDs' processes, or a
    /// process's IDs cannot be read: a scan that missed one could give its
    /// IDs, so it fails closed (review cr-8nrpc0). Only a process that
    /// ended meanwhile is skipped.
    pub fn read() -> Result<Self, String> {
        hidepid()?;
        Self::read_in(Path::new("/proc"))
    }

    /// Reads the `/proc` at `proc`: every thread of every process.
    fn read_in(proc: &Path) -> Result<Self, String> {
        let dir = match open(
            proc,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        ) {
            Ok(dir) => dir,
            Err(e) if gone(&e.into()) => return Ok(Self::default()),
            Err(e) => {
                return Err(format!(
                    "cannot list {}: {}",
                    proc.display(),
                    std::io::Error::from(e)
                ));
            }
        };
        let mut pids = Vec::new();
        numbered(&dir, &mut vec![0; LISTING], &mut pids)
            .map_err(|e| format!("cannot list {}: {e}", proc.display()))?;
        // The kernel writes each status as it is read, which is most of a
        // reading's time (bn-1ho), so a few threads share the processes;
        // every one of them is still read.
        let workers = std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .clamp(1, READERS);
        let share = pids.len().div_ceil(workers).max(1);
        // Each reader names its thread first, so the wait below is for the
        // readers only, whatever other threads this process starts or ends
        // meanwhile (bn-391).
        let tids = std::sync::Mutex::new(Vec::new());
        let read = std::thread::scope(|scope| {
            // Every reader starts before any is joined.
            let mut readers = Vec::new();
            for part in pids.chunks(share) {
                let (tids, dir) = (&tids, &dir);
                readers.push(scope.spawn(move || {
                    // SAFETY: gettid has no preconditions.
                    let tid = unsafe { libc::gettid() };
                    tids.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push(tid);
                    read_part(proc, dir, part)
                }));
            }
            let mut all = Self::default();
            let mut failed = None;
            for reader in readers {
                match reader.join() {
                    Ok(Ok(part)) => all.append(&part),
                    Ok(Err(e)) => drop(failed.get_or_insert(e)),
                    Err(_) => drop(failed.get_or_insert_with(|| "a /proc reader failed".into())),
                }
            }
            failed.map_or(Ok(all), Err)
        });
        settle(
            &tids
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )?;
        read
    }

    /// Each thread's user IDs and group IDs.
    fn threads(&self) -> impl Iterator<Item = (&[u32], &[u32])> {
        let mut start = 0;
        self.ends.iter().map(move |&(u, g)| {
            let ids = (&self.ids[start..u], &self.ids[u..g]);
            start = g;
            ids
        })
    }

    /// Adds the threads of `other`.
    fn append(&mut self, other: &Self) {
        let base = self.ids.len();
        self.ids.extend_from_slice(&other.ids);
        self.ends
            .extend(other.ends.iter().map(|&(u, g)| (base + u, base + g)));
    }

    /// Adds a thread with the IDs of a `/proc/PID/status`, `text`: false,
    /// and nothing added, unless `Uid:` and `Gid:` hold four numbers each
    /// and `Groups:` is present with numbers only. Nothing is allocated
    /// but room in the lists.
    fn add_status(&mut self, text: &str) -> bool {
        let mark = self.ids.len();
        let field = |key: &str| text.lines().find_map(|l| l.strip_prefix(key));
        let add = |key: &str, ids: &mut Vec<u32>, want: Option<usize>| -> bool {
            let Some(v) = field(key) else {
                return false;
            };
            let at = ids.len();
            for n in v.split_whitespace() {
                let Ok(n) = n.parse() else {
                    return false;
                };
                ids.push(n);
            }
            want.is_none_or(|w| ids.len() - at == w)
        };
        let ok = add("Uid:", &mut self.ids, Some(4)) && {
            let u = self.ids.len();
            add("Gid:", &mut self.ids, Some(4)) && add("Groups:", &mut self.ids, None) && {
                self.ends.push((u, self.ids.len()));
                true
            }
        };
        if !ok {
            self.ids.truncate(mark);
        }
        ok
    }

    /// Adds a thread running as `uids` and `gids`.
    #[cfg(test)]
    fn add(&mut self, uids: &[u32], gids: &[u32]) {
        self.ids.extend_from_slice(uids);
        let u = self.ids.len();
        self.ids.extend_from_slice(gids);
        self.ends.push((u, self.ids.len()));
    }

    /// Whether a process runs as user ID `uid` or group ID `gid`.
    #[must_use]
    pub fn runs_as(&self, uid: u32, gid: u32) -> bool {
        self.threads()
            .any(|(u, g)| u.contains(&uid) || g.contains(&gid))
    }

    /// Processes running as an ID of the ranges outside `skip` (the slots).
    #[must_use]
    pub fn in_ranges(&self, (us, uc): Range, (gs, gc): Range, skip: u32) -> usize {
        let within = |id: u32, start: u32, count: u32, top_skip: u32| {
            id >= start && id - start < count && id - start < count - top_skip
        };
        self.threads()
            .filter(|(u, g)| {
                u.iter().any(|&id| within(id, us, uc, skip.min(uc)))
                    || g.iter().any(|&id| within(id, gs, gc, skip.min(gc)))
            })
            .count()
    }
}

/// The most threads [`Processes::read`] reads `/proc` with.
const READERS: usize = 8;

/// The bytes a reader lists a `/proc` directory with at a time.
const LISTING: usize = 32 * 1024;

/// Waits until the reader threads `tids` are gone from this process: a
/// joined thread is still a task of the process until the kernel has
/// finished removing it, and the launcher must be single-threaded to
/// create a user namespace (bn-1ho). Only the readers are waited for, not
/// the process's thread count, which other threads of a caller that is not
/// single-threaded change at any time (bn-391).
///
/// # Errors
/// When a reader is still a task of this process after a second.
fn settle(tids: &[libc::pid_t]) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let left: Vec<libc::pid_t> = tids
            .iter()
            .copied()
            .filter(|tid| {
                !matches!(std::fs::symlink_metadata(format!("/proc/self/task/{tid}")), Err(ref e) if gone(e))
            })
            .collect();
        if left.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "the threads that read /proc have not ended: {left:?} of {} are still there",
                tids.len()
            ));
        }
        std::thread::sleep(Duration::from_micros(50));
    }
}

/// Every thread's IDs of the processes `pids` under `proc`, open at `dir`.
/// The buffers are the reader's own and reused, and the paths are made on
/// the stack, so a thread read allocates nothing (bn-39dw).
fn read_part(proc: &Path, dir: &OwnedFd, pids: &[u32]) -> Result<Processes, String> {
    let mut ids = Processes::default();
    let mut buf = Vec::with_capacity(4096);
    let mut listing = vec![0; LISTING];
    let mut tids = Vec::new();
    let mut path = [0; PATH_ROOM];
    for &pid in pids {
        // Credentials are per thread (review cr-8nrpc0): every thread's
        // are read, not the leader's only.
        threads(proc, dir, pid, &mut listing, &mut tids)?;
        for &tid in &tids {
            let status = |proc: &Path| {
                proc.join(pid.to_string())
                    .join("task")
                    .join(tid.to_string())
                    .join("status")
            };
            let at = relative(&mut path, format_args!("{pid}/task/{tid}/status"));
            match read_at(dir, at, &mut buf) {
                Ok(()) => {}
                // Ended meanwhile: gone, which is what is asked.
                Err(e) if gone(&e) => continue,
                Err(e) => return Err(format!("cannot read {}: {e}", status(proc).display())),
            }
            let text = std::str::from_utf8(&buf)
                .map_err(|_| format!("{} is not text", status(proc).display()))?;
            if !ids.add_status(text) {
                return Err(format!(
                    "{} gives no complete user and group IDs",
                    status(proc).display()
                ));
            }
        }
    }
    Ok(ids)
}

/// The room for a path under `/proc`: two numbers of at most ten digits,
/// `/task/` and `/status`.
const PATH_ROOM: usize = 48;

/// `args` written into `room`: a path relative to the `/proc` directory,
/// made without the heap.
fn relative<'a>(room: &'a mut [u8; PATH_ROOM], args: std::fmt::Arguments) -> &'a [u8] {
    let mut rest = &mut room[..];
    // Two u32s and the fixed parts fit, so this cannot fail.
    let _ = rest.write_fmt(args);
    let len = PATH_ROOM - rest.len();
    &room[..len]
}

/// Reads the file at `at` beneath `dir` whole into `buf`.
fn read_at(dir: &OwnedFd, at: &[u8], buf: &mut Vec<u8>) -> std::io::Result<()> {
    let fd = openat(dir, at, OFlag::O_RDONLY | OFlag::O_CLOEXEC, Mode::empty())?;
    read_proc(&mut File::from(fd), buf)
}

/// Reads a `/proc` file whole into `buf`. `/proc` gives no size, so this
/// reads until the end rather than asking for one first, as
/// `read_to_string` does (bn-1ho).
fn read_proc(file: &mut File, buf: &mut Vec<u8>) -> std::io::Result<()> {
    buf.clear();
    loop {
        if buf.capacity() - buf.len() < 1024 {
            buf.reserve(4096);
        }
        let start = buf.len();
        buf.resize(buf.capacity(), 0);
        match file.read(&mut buf[start..]) {
            Ok(0) => {
                buf.truncate(start);
                return Ok(());
            }
            Ok(n) => buf.truncate(start + n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => buf.truncate(start),
            Err(e) => {
                buf.truncate(start);
                return Err(e);
            }
        }
    }
}

/// The thread IDs of process `pid` under `proc`, open at `dir`, into
/// `tids` (cleared first), listed with `listing`. An empty list only when
/// the process is gone: a task list that cannot be read while the process
/// is still there, as some kernels do once its main thread has ended, is an
/// error, since its other threads could hold an ID (review cr-8nrpc0).
fn threads(
    proc: &Path,
    dir: &OwnedFd,
    pid: u32,
    listing: &mut [u8],
    tids: &mut Vec<u32>,
) -> Result<(), String> {
    tids.clear();
    let mut room = [0; PATH_ROOM];
    let task = relative(&mut room, format_args!("{pid}/task"));
    let flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let failed = match openat(dir, task, flags, Mode::empty()) {
        Ok(fd) => match numbered(&fd, listing, tids) {
            Ok(()) => return Ok(()),
            Err(e) => e,
        },
        Err(e) => std::io::Error::from(e),
    };
    let pid_dir = proc.join(pid.to_string());
    if !gone(&failed) {
        return Err(format!(
            "cannot list {}: {failed}",
            pid_dir.join("task").display()
        ));
    }
    let at = relative(&mut room, format_args!("{pid}"));
    match nix::sys::stat::fstatat(dir, at, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW) {
        Err(e) if gone(&e.into()) => Ok(()),
        _ => Err(format!(
            "cannot list the threads of process {pid}: {} is there but its task list is not",
            pid_dir.display()
        )),
    }
}

/// The user IDs and the group IDs, supplementary ones included, of a
/// `/proc/PID/status`; `None` unless `Uid:` and `Gid:` hold four numbers
/// each and `Groups:` is present with numbers only.
fn status_ids(text: &str) -> Option<(Vec<u32>, Vec<u32>)> {
    let mut one = Processes::default();
    if !one.add_status(text) {
        return None;
    }
    one.threads().next().map(|(u, g)| (u.to_vec(), g.to_vec()))
}

/// Whether a `/proc` read failed because the process or thread ended.
fn gone(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH))
}

/// Adds the numbered entries of the `/proc` directory open at `dir`
/// (processes or threads) to `out`, listing them with `listing` and
/// without allocating per entry. Any failure is an error, a numbered name
/// too long for an ID among them: a missed entry could hold an ID.
fn numbered(dir: &OwnedFd, listing: &mut [u8], out: &mut Vec<u32>) -> std::io::Result<()> {
    // Offsets in a `struct linux_dirent64`: d_ino (8 bytes), d_off (8),
    // d_reclen (2), d_type (1), then the name, ended by a NUL.
    const RECLEN: usize = 16;
    const NAME: usize = 19;
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "a malformed entry");
    loop {
        // SAFETY: `listing` is writable for its whole length, and `dir` is
        // an open descriptor.
        let n = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir.as_raw_fd(),
                listing.as_mut_ptr(),
                listing.len(),
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let n = usize::try_from(n).map_err(|_| bad())?;
        if n == 0 {
            return Ok(());
        }
        let mut at = 0;
        while at < n {
            let reclen = listing
                .get(at + RECLEN..at + RECLEN + 2)
                .map(|b| usize::from(u16::from_ne_bytes([b[0], b[1]])))
                .ok_or_else(bad)?;
            let name = listing
                .get(at + NAME..at + reclen)
                .filter(|_| reclen > NAME)
                .ok_or_else(bad)?;
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            if !name.is_empty() && name.iter().all(u8::is_ascii_digit) {
                let id = std::str::from_utf8(name)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("{} is not an ID", String::from_utf8_lossy(name)),
                        )
                    })?;
                out.push(id);
            }
            at += reclen;
        }
    }
}

/// Refuses when `/proc` hides the processes of other IDs.
fn hidepid() -> Result<(), String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| format!("cannot read /proc/self/mountinfo: {e}"))?;
    if proc_hides(&info) {
        return Err("--profile native cannot tell when a run's ID is free: /proc is mounted with hidepid, which hides the processes of other IDs; pass --identity caller to run the command as you, with everything else of the profile".into());
    }
    Ok(())
}

/// Whether the `/proc` of a `mountinfo` hides other IDs' processes.
fn proc_hides(mountinfo: &str) -> bool {
    mountinfo.lines().any(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let Some(sep) = f.iter().position(|x| *x == "-") else {
            return false;
        };
        f.get(4) == Some(&"/proc")
            && f.get(sep + 1) == Some(&"proc")
            && f.get(sep + 3).is_some_and(|opts| {
                opts.split(',').any(|o| {
                    o.strip_prefix("hidepid=")
                        .is_some_and(|v| !matches!(v, "0" | "off"))
                })
            })
    })
}

/// Whether anything in the runs directory belongs to user ID `uid`: a
/// killed run's copy (its `tree`) not yet removed.
fn owns_a_copy(runs: &Path, uid: u32) -> Result<bool, String> {
    let entries = match std::fs::read_dir(runs) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("cannot list {}: {e}", runs.display())),
    };
    any_owned(entries.map(|e| e.map(|e| e.path())), runs, uid)
}

/// Whether a run directory among `entries` holds a copy owned by `uid`. An
/// entry that cannot be read fails it: a copy might be behind it (review
/// cr-8nrpc0).
fn any_owned(
    entries: impl Iterator<Item = std::io::Result<PathBuf>>,
    runs: &Path,
    uid: u32,
) -> Result<bool, String> {
    use std::os::unix::fs::MetadataExt as _;
    for e in entries {
        let e = e.map_err(|e| format!("cannot list {}: {e}", runs.display()))?;
        let tree = e.join(crate::workspace::TREE);
        match std::fs::symlink_metadata(&tree) {
            Ok(m) if m.uid() == uid => return Ok(true),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot inspect {}: {e}", tree.display())),
        }
    }
    Ok(false)
}

/// Why a slot's IDs are not free yet, if they are not.
fn left(procs: &Processes, runs: &Path, uid: u32, gid: u32) -> Result<Option<String>, String> {
    if procs.runs_as(uid, gid) {
        return Ok(Some(format!(
            "a process still runs as user ID {uid} or group ID {gid}"
        )));
    }
    Ok(owns_a_copy(runs, uid)?.then(|| {
        format!(
            "a workspace copy owned by user ID {uid} is still in {}",
            runs.display()
        )
    }))
}

/// The slots directory, made if absent, opened without following a link.
fn open_dir(path: &Path) -> Result<OwnedFd, String> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("cannot make {}: {e}", path.display()))?;
    let fd = open(
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let st = fstat(&fd).map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    if st.st_uid != nix::unistd::getuid().as_raw() || st.st_mode & 0o022 != 0 {
        return Err(format!(
            "{} is not yours alone, so playpen does not keep its locks there",
            path.display()
        ));
    }
    Ok(fd)
}

/// Opens a slot's file beneath `dir` and takes its lock without waiting:
/// `None` when another run holds it.
fn lock(dir: &OwnedFd, uid: u32) -> Result<Option<File>, String> {
    let fd = openat(
        dir,
        uid.to_string().as_str(),
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .map_err(|e| format!("cannot open the lock of user ID {uid}: {e}"))?;
    let st = fstat(&fd).map_err(|e| format!("cannot inspect the lock of user ID {uid}: {e}"))?;
    if SFlag::from_bits_truncate(st.st_mode & SFlag::S_IFMT.bits()) != SFlag::S_IFREG {
        return Err(format!(
            "the lock of user ID {uid} is not a regular file, so not one playpen made"
        ));
    }
    // SAFETY: flock on a descriptor this function owns.
    let r = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    match if r == 0 { Ok(()) } else { Err(Errno::last()) } {
        Ok(()) => Ok(Some(File::from(fd))),
        Err(Errno::EWOULDBLOCK) => Ok(None),
        Err(e) => Err(format!("cannot lock the lock of user ID {uid}: {e}")),
    }
}

/// How long one sweep retries, in all, the slots whose files name the
/// runs directory it sweeps but whose locks another process holds.
const BRIEF: std::time::Duration = std::time::Duration::from_millis(200);

/// Whether a slot's file says busy, for any runs directory, read without
/// its lock: it only decides whether the sweep tries the lock again. What
/// the sweep does is judged under the lock.
fn says_busy(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|bytes| matches!(parse_state(&bytes), State::Busy(_)))
}

/// The launcher that took a slot: its process ID and its start time, in
/// clock ticks after boot, which tell it from a later process given the
/// same ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Launcher {
    pid: u32,
    start: u64,
}

impl Launcher {
    /// This process.
    pub(crate) fn me() -> Result<Self, String> {
        let pid = std::process::id();
        let (_, start) = stat_of(pid)
            .ok_or_else(|| "cannot read this process's start time in /proc/self/stat".to_owned())?;
        Ok(Self { pid, start })
    }

    /// Whether the launcher still runs: a process with its ID and start
    /// time that has not ended. A zombie has closed its files, its lock
    /// with them.
    pub(crate) fn alive(self) -> bool {
        stat_of(self.pid)
            .is_some_and(|(state, start)| start == self.start && !matches!(state, 'Z' | 'X'))
    }

    /// The launcher as `PID START`, which [`Self::from_mark`] reads.
    pub(crate) fn mark(self) -> String {
        format!("{} {}", self.pid, self.start)
    }

    /// The launcher a [`Self::mark`] names, if `text` is exactly one.
    pub(crate) fn from_mark(text: &str) -> Option<Self> {
        let (pid, start) = text.split_once(' ')?;
        let digits = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit());
        (digits(pid) && digits(start)).then_some(())?;
        Some(Self {
            pid: pid.parse().ok()?,
            start: start.parse().ok()?,
        })
    }
}

/// The state letter and start time of process `pid`, from
/// `/proc/PID/stat`; `None` when it is gone or unreadable.
fn stat_of(pid: u32) -> Option<(char, u64)> {
    parse_stat(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)
}

/// The state letter and start time (fields 3 and 22) of a `stat` line. The
/// command name, field 2, is in parentheses and may hold anything, so the
/// fields are counted from its last `)`.
fn parse_stat(bytes: &[u8]) -> Option<(char, u64)> {
    let close = bytes.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(&bytes[close + 1..]).ok()?;
    let mut fields = rest.split_ascii_whitespace();
    let state = fields.next()?.chars().next()?;
    let start = fields.nth(18)?.parse().ok()?;
    Some((state, start))
}

/// The launcher a busy slot's file names, if it names one.
fn parse_launcher(bytes: &[u8]) -> Option<Launcher> {
    let head = &bytes[..bytes.iter().position(|&b| b == b'\n')?];
    let mut words = std::str::from_utf8(head.strip_prefix(b"busy ")?)
        .ok()?
        .split(' ');
    let launcher = Launcher {
        pid: words.next()?.parse().ok()?,
        start: words.next()?.parse().ok()?,
    };
    words.next().is_none().then_some(launcher)
}

/// What a slot's file says.
#[derive(Debug, PartialEq, Eq)]
enum State {
    /// Free, or never used.
    Free,
    /// A run has it, or had it and died; with the runs directory its copy
    /// would be in.
    Busy(PathBuf),
}

/// What a locked slot's file says: a first line of `busy` (with the
/// launcher, [`parse_launcher`]), then the runs directory; or anything
/// else for free.
fn state(file: &mut File) -> Result<State, String> {
    let mut bytes = Vec::new();
    file.rewind()
        .and_then(|()| file.read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read a slot's lock: {e}"))?;
    Ok(parse_state(&bytes))
}

fn parse_state(bytes: &[u8]) -> State {
    use std::os::unix::ffi::OsStrExt as _;
    let Some(nl) = bytes.iter().position(|&b| b == b'\n') else {
        return State::Free;
    };
    let (head, rest) = (&bytes[..nl], &bytes[nl + 1..]);
    if head != b"busy" && !head.starts_with(b"busy ") {
        return State::Free;
    }
    let path = rest.strip_suffix(b"\n").unwrap_or(rest);
    State::Busy(PathBuf::from(std::ffi::OsStr::from_bytes(path)))
}

/// A busy slot's file: taken by `by` for a run whose copy goes in `runs`.
fn busy(runs: &Path, by: Launcher) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;
    [
        format!("busy {} {}\n", by.pid, by.start).as_bytes(),
        runs.as_os_str().as_bytes(),
        b"\n",
    ]
    .concat()
}

/// Writes a locked slot's state: `busy`, by this process, with the runs
/// directory the run's copy goes in; or `free`.
fn set(file: &mut File, to: &State) -> Result<(), String> {
    let bytes = match to {
        State::Free => b"free\n".to_vec(),
        State::Busy(runs) => busy(runs, Launcher::me()?),
    };
    put(file, &bytes)
}

fn put(file: &mut File, bytes: &[u8]) -> Result<(), String> {
    file.set_len(0)
        .and_then(|()| file.rewind())
        .and_then(|()| file.write_all(bytes))
        .map_err(|e| format!("cannot write a slot's lock: {e}"))
}

/// Takes a free slot of the ranges for this run.
///
/// `usable` checks a slot's IDs on this host (mapped in this namespace,
/// not the caller's); `runs` is the runs directory and `slots` the slots'
/// ([`dir`]).
///
/// # Errors
/// When no slot is free, saying how many are busy, quarantined or in use
/// elsewhere; or when the slots cannot be read.
pub fn take(
    uids: Range,
    gids: Range,
    runs: &Path,
    slots: &Path,
    usable: &dyn Fn(u32, u32) -> Result<(), String>,
) -> Result<(Slot, Taken), String> {
    take_with(&Processes::read()?, uids, gids, runs, slots, usable)
}

/// [`take`] with the host's processes read already: `procs`, one reading
/// of `/proc` for the whole take.
fn take_with(
    procs: &Processes,
    uids: Range,
    gids: Range,
    runs: &Path,
    slots: &Path,
    usable: &dyn Fn(u32, u32) -> Result<(), String>,
) -> Result<(Slot, Taken), String> {
    let n = count(uids, gids);
    let dir = open_dir(slots)?;
    let mut seen = Taken {
        others_in_range: procs.in_ranges(uids, gids, n),
        ..Taken::default()
    };
    let mut unusable = None;
    for k in 0..n {
        let (uid, gid) = ids(uids, gids, k);
        if let Err(e) = usable(uid, gid) {
            unusable.get_or_insert(e);
            continue;
        }
        let Some(mut file) = lock(&dir, uid)? else {
            seen.busy += 1;
            continue;
        };
        match state(&mut file)? {
            // Its launcher died holding it; its copy, if any, is in the runs
            // directory it named.
            // A slot that cannot be judged (its runs directory unreadable)
            // stays out of use too, and the next is tried.
            State::Busy(theirs) => {
                if !matches!(left(procs, &theirs, uid, gid), Ok(None)) {
                    seen.quarantined.push(uid);
                    continue;
                }
            }
            State::Free => {
                if procs.runs_as(uid, gid) {
                    seen.in_use_elsewhere.push(uid);
                    continue;
                }
            }
        }
        set(&mut file, &State::Busy(runs.to_path_buf()))?;
        seen.uid = uid;
        seen.gid = gid;
        return Ok((Slot { uid, gid, file }, seen));
    }
    if let Some(e) = unusable.filter(|_| seen.busy == 0 && seen.quarantined.is_empty()) {
        return Err(e);
    }
    Err(format!(
        "--profile native has no free ID for this run: of its {n} slot(s) in {}, {} are held by runs alive now, {} are kept out of use until playpen cleanup removes what killed runs left, and {} have a process not of playpen running as their IDs",
        slots.display(),
        seen.busy,
        seen.quarantined.len(),
        seen.in_use_elsewhere.len()
    ))
}

impl Slot {
    /// The descriptor that holds its lock, for a child that releases it: the
    /// lock is the open file's, so it lasts until both have closed it.
    #[must_use]
    pub fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.file.as_raw_fd()
    }

    /// Releases the slot once its IDs own nothing: no process runs as them
    /// (waiting up to [`GONE_WITHIN`]) and no copy of theirs is in `runs`.
    ///
    /// # Errors
    /// Why it could not be verified; the slot then stays out of use until
    /// that is done (see [`sweep`]).
    pub fn release(mut self, runs: &Path) -> Result<(), String> {
        let deadline = Instant::now() + GONE_WITHIN;
        loop {
            let procs = Processes::read()?;
            match left(&procs, runs, self.uid, self.gid)? {
                None => return set(&mut self.file, &State::Free),
                Some(why) if Instant::now() >= deadline => {
                    return Err(format!(
                        "user ID {} stays out of use until playpen cleanup finds it free: {why}",
                        self.uid
                    ));
                }
                Some(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    /// Releases the slot of a run whose processes are known to be gone,
    /// once no copy of its IDs is in `runs`. `/proc` is not read: the
    /// caller saw I, PID 1 of the run's PID namespace, end on its pidfd,
    /// which the kernel allows only once every other process of that
    /// namespace is gone, and every process of a run that runs as its IDs
    /// is in that namespace. A process not of the run that holds the IDs is
    /// not this release's to find: every [`take`] reads `/proc` whole and
    /// gives no slot whose IDs a thread holds, whatever its file says
    /// (bn-33em; docs/DESIGN.md, "IDs of native runs").
    ///
    /// # Errors
    /// As [`Slot::release`], for the copy.
    pub fn release_ended(mut self, runs: &Path) -> Result<(), String> {
        if owns_a_copy(runs, self.uid)? {
            return Err(format!(
                "user ID {} stays out of use until playpen cleanup finds it free: a workspace copy owned by user ID {} is still in {}",
                self.uid,
                self.uid,
                runs.display()
            ));
        }
        set(&mut self.file, &State::Free)
    }
}

/// What [`sweep`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Swept {
    /// Quarantined slots found free and released.
    pub freed: Vec<u32>,
    /// Quarantined slots still not free, with why.
    pub kept: Vec<(u32, String)>,
    /// Slots naming the swept runs directory whose locks stayed taken for
    /// the whole retry while the launcher their files name still runs:
    /// runs alive now, which are not the sweep's.
    pub held: Vec<u32>,
    /// Slots naming the swept runs directory whose locks stayed taken for
    /// the whole retry though the launcher their files name has ended:
    /// another process (a cleanup, a run's take, or one its launcher left)
    /// held them throughout, so they were not judged and a later sweep must
    /// look again (review cr-2dzf3g, bn-6ey). A process running as their
    /// IDs does not make them held: a dead run can leave one.
    pub unjudged: Vec<u32>,
    /// Slots of dead runs (their locks free) whose files name another runs
    /// directory, another `XDG_CACHE_HOME`'s, and whose IDs still own
    /// something there or a process: the runs directory, the user ID and
    /// why. Not freed; that directory's cleanup does it (bn-20mt).
    pub elsewhere: Vec<(PathBuf, u32, String)>,
    /// Every run alive now that holds a slot, whatever runs directory its
    /// file names: that runs directory and the launcher's process ID, which
    /// also names the run's directory there, if it has one (bn-6f33). The
    /// runs of the swept runs directory are the ones in `held`.
    pub alive: Vec<(PathBuf, u32)>,
}

/// Releases the quarantined slots whose IDs own nothing any more
/// (`playpen cleanup`, after it removed what killed runs left).
///
/// # Errors
/// When the slots or `/proc` cannot be read.
pub fn sweep(uids: Range, gids: Range, runs: &Path, slots: &Path) -> Result<Swept, String> {
    let mut out = Swept::default();
    if !slots.exists() {
        return Ok(out);
    }
    // Refused as before whether or not a slot is judged.
    hidepid()?;
    let dir = open_dir(slots)?;
    let mut procs = OnDemand::new(&Processes::read);
    sweep_in(&mut procs, &dir, slots, (uids, gids), runs, &mut out)?;
    Ok(out)
}

/// A reading of `/proc` made the first time it is asked for, and then
/// kept. A sweep needs one only to judge a killed run's slot, so the sweep
/// each native launch makes reads none while no killed run's slot is left
/// (bn-33em).
struct OnDemand<'a> {
    read: &'a dyn Fn() -> Result<Processes, String>,
    got: Option<Processes>,
}

impl<'a> OnDemand<'a> {
    fn new(read: &'a dyn Fn() -> Result<Processes, String>) -> Self {
        Self { read, got: None }
    }

    /// The reading, made now if it has not been.
    fn get(&mut self) -> Result<&Processes, String> {
        if self.got.is_none() {
            self.got = Some((self.read)()?);
        }
        self.got
            .as_ref()
            .ok_or_else(|| "the reading of /proc was lost".to_owned())
    }
}

/// [`sweep`] over the slots in `dir` (`slots`), reading `/proc` from
/// `procs` only when a slot is judged.
fn sweep_in(
    procs: &mut OnDemand,
    dir: &OwnedFd,
    slots: &Path,
    (uids, gids): (Range, Range),
    runs: &Path,
    out: &mut Swept,
) -> Result<(), String> {
    // A reading takes long enough that another sweep could find a lock
    // held through all its retries, so it is made before any lock is
    // taken when a slot's file, read without its lock, names a launcher
    // that has ended: a killed run's slot, to be judged (bn-33em). A
    // launcher that dies after this look is read for under its slot's lock.
    let killed = (0..count(uids, gids)).any(|k| {
        let bytes = std::fs::read(slots.join(ids(uids, gids, k).0.to_string())).unwrap_or_default();
        matches!(parse_state(&bytes), State::Busy(_))
            && !parse_launcher(&bytes).is_some_and(Launcher::alive)
    });
    if killed {
        procs.get()?;
    }
    let mut judge = |file: &mut File, uid: u32, gid: u32, out: &mut Swept| -> Result<(), String> {
        // Only the slots of runs whose copies go in `runs` are freed:
        // another runs directory's are its own cleanup's, and every take
        // respects them. A dead run's slot of another runs directory whose
        // IDs still own something is reported, so this cleanup does not
        // call itself complete (bn-20mt); it is not swept from here.
        let theirs = match state(file)? {
            State::Free => return Ok(()),
            State::Busy(theirs) => theirs,
        };
        let procs = procs.get()?;
        if theirs != runs {
            match left(procs, &theirs, uid, gid) {
                Ok(None) => {}
                Ok(Some(why)) | Err(why) => out.elsewhere.push((theirs, uid, why)),
            }
            return Ok(());
        }
        match left(procs, runs, uid, gid) {
            Ok(None) => {
                set(file, &State::Free)?;
                out.freed.push(uid);
            }
            Ok(Some(why)) | Err(why) => out.kept.push((uid, why)),
        }
        Ok(())
    };
    // Another cleanup or a run's take locks every slot it looks at for a
    // moment. A busy slot found locked, of `runs` or of another runs
    // directory, is tried again, with all the others found so, for BRIEF
    // after this first pass: a dead run's slot locked for a moment is still
    // freed or reported, and live runs, which hold their locks for their
    // whole lives, cost the sweep BRIEF in all (bn-1uo, review cr-2dzf3g,
    // cr-16fk4w).
    let mut contended = Vec::new();
    for k in 0..count(uids, gids) {
        let (uid, gid) = ids(uids, gids, k);
        if nix::sys::stat::fstatat(
            dir,
            uid.to_string().as_str(),
            nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW,
        )
        .is_err()
        {
            continue;
        }
        match lock(dir, uid)? {
            Some(mut file) => judge(&mut file, uid, gid, out)?,
            None if says_busy(&slots.join(uid.to_string())) => contended.push((uid, gid)),
            None => {}
        }
    }
    let deadline = Instant::now() + BRIEF;
    while !contended.is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        let mut still = Vec::new();
        for (uid, gid) in contended {
            match lock(dir, uid)? {
                Some(mut file) => judge(&mut file, uid, gid, out)?,
                None => still.push((uid, gid)),
            }
        }
        contended = still;
    }
    // A lock held throughout is a live run's only while the launcher the
    // slot names still runs; otherwise another process held it, and the
    // slot is left for a later sweep, which cleanup reports: as not judged
    // when it names `runs`, in `elsewhere` when it names another runs
    // directory (review cr-16fk4w). A live run of another runs directory
    // is not this sweep's and is not reported. The file is read again: a
    // run that took the slot meanwhile has named itself, and one that
    // released it meanwhile has marked it free. A free slot is nobody's
    // to judge, whoever holds its lock: a released run's processes not all
    // gone yet, or a take judging it (bn-18du).
    for (uid, _) in contended {
        let bytes = std::fs::read(slots.join(uid.to_string())).unwrap_or_default();
        let launcher = parse_launcher(&bytes).filter(|l| l.alive());
        let alive = launcher.is_some();
        let state = parse_state(&bytes);
        if let (Some(l), State::Busy(theirs)) = (launcher, &state) {
            out.alive.push((theirs.clone(), l.pid));
        }
        match state {
            State::Free => {}
            State::Busy(theirs) if theirs != runs => {
                if !alive {
                    out.elsewhere.push((
                        theirs,
                        uid,
                        format!(
                            "the lock of user ID {uid} was held throughout by another process, though the run that had it has ended, so it was not judged"
                        ),
                    ));
                }
            }
            State::Busy(_) if alive => out.held.push(uid),
            State::Busy(_) => out.unjudged.push(uid),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forked_tests::unlock;

    /// A reading of `/proc` already made: `procs`.
    fn read(procs: Processes) -> OnDemand<'static> {
        OnDemand {
            read: &|| Err("read again".to_owned()),
            got: Some(procs),
        }
    }

    /// Marks slot `uid` busy for `runs` by launcher `by`, then takes its
    /// lock as another process would, and returns that lock. A test that
    /// lets that lock go, to stand for a run that ended, gives it back with
    /// [`unlock`]: closing it alone would leave it with a child another
    /// test thread forked meanwhile, until that child's exec (bn-kmq3).
    fn busy_and_locked(dir: &OwnedFd, slots: &Path, runs: &Path, uid: u32, by: Launcher) -> File {
        use std::os::fd::AsRawFd as _;
        let mut file = lock(dir, uid)
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("the slot is locked"));
        put(&mut file, &busy(runs, by)).unwrap_or_else(|e| panic!("{e}"));
        unlock(file);
        let other = File::open(slots.join(uid.to_string())).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: flock on a descriptor this test owns.
        assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX) }, 0);
        other
    }

    /// A dead run's slot whose lock another process takes for a moment is
    /// still freed, even after slots whose locks stay taken; those are
    /// reported held while the launcher they name runs, and unjudged when
    /// it has ended, even with a process running as their IDs (bn-6ey).
    /// The waiting is bounded by one BRIEF (bn-1uo, review cr-2dzf3g).
    #[test]
    fn the_sweep_frees_a_dead_slot_locked_for_a_moment_after_held_ones() {
        // IDs no process runs as and no file is owned by. ids() gives them
        // from the top, so k = 0..3 are swept before k = 3.
        let range: Range = (4_000_000_000, 4);
        let tmp = std::env::temp_dir().join(format!("playpen-sweep-{}", std::process::id()));
        let slots = tmp.join("slots");
        let runs = tmp.join("runs");
        std::fs::create_dir_all(&runs).unwrap_or_else(|e| panic!("{e}"));
        let dir = open_dir(&slots).unwrap_or_else(|e| panic!("{e}"));
        let locked: Vec<u32> = (0..3).map(|k| ids(range, range, k).0).collect();
        let (dead, _) = ids(range, range, 3);
        // Slot 0 names this process, which runs: a live run's. Slots 1 and
        // 2 name a launcher that has ended (this process ID with another
        // start time, as when the ID was given again), their locks held
        // throughout as another cleanup's or an orphan's would be.
        let me = Launcher::me().unwrap_or_else(|e| panic!("{e}"));
        let gone = Launcher {
            start: me.start + 1,
            ..me
        };
        let holders: Vec<File> = locked
            .iter()
            .zip([me, gone, gone])
            .map(|(&uid, by)| busy_and_locked(&dir, &slots, &runs, uid, by))
            .collect();
        // Read first, so the sweep's first pass takes no time: the dead
        // slot's lock is still taken when that pass tries it. Slots 0 and
        // 1 have a process running as their IDs; slot 1's is a dead run's
        // orphan.
        let mut procs = Processes::read().unwrap_or_else(|e| panic!("{e}"));
        for k in 0..2 {
            let (uid, gid) = ids(range, range, k);
            procs.add(&[uid], &[gid]);
        }
        let brief = busy_and_locked(&dir, &slots, &runs, dead, gone);
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            unlock(brief);
        });
        let start = Instant::now();
        let mut swept = Swept::default();
        sweep_in(
            &mut read(procs),
            &dir,
            &slots,
            (range, range),
            &runs,
            &mut swept,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        let took = start.elapsed();
        releaser
            .join()
            .unwrap_or_else(|_| panic!("the releasing thread panicked"));
        assert_eq!(
            swept.freed,
            [dead],
            "the dead slot locked for a moment: {swept:?}"
        );
        assert_eq!(swept.held, [locked[0]], "{swept:?}");
        // The live run is the only one alive: the launcher of slots 1 and
        // 2 has ended (bn-6f33).
        assert_eq!(swept.alive, [(runs.clone(), me.pid)], "{swept:?}");
        let mut unjudged = swept.unjudged.clone();
        unjudged.sort_unstable();
        let mut want = locked[1..].to_vec();
        want.sort_unstable();
        assert_eq!(unjudged, want, "{swept:?}");
        assert!(swept.kept.is_empty(), "{swept:?}");
        // One BRIEF of retries for all three held slots, not one each.
        assert!(took < BRIEF * 2, "the sweep took {took:?}");
        drop(holders);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A slot found busy and locked whose run marks it free while its lock
    /// stays taken to the end of the retry (the run's processes not all
    /// gone yet, or a take judging it) is nobody's to judge: the sweep
    /// reports it neither unjudged nor held (bn-18du). It said that the
    /// run that had it had ended and another process held its lock, and
    /// `playpen cleanup` called itself unfinished for a slot that was free.
    #[test]
    fn a_slot_freed_while_its_lock_stays_taken_is_not_reported_unjudged() {
        let range: Range = (4_000_000_400, 1);
        let tmp = std::env::temp_dir().join(format!("playpen-freed-{}", std::process::id()));
        let slots = tmp.join("slots");
        let runs = tmp.join("runs");
        std::fs::create_dir_all(&runs).unwrap_or_else(|e| panic!("{e}"));
        let dir = open_dir(&slots).unwrap_or_else(|e| panic!("{e}"));
        let (uid, _) = ids(range, range, 0);
        let me = Launcher::me().unwrap_or_else(|e| panic!("{e}"));
        // A live run's slot: this process's, its lock held throughout.
        let holder = busy_and_locked(&dir, &slots, &runs, uid, me);
        // Read first, so the sweep's first pass finds the slot still busy.
        let procs = Processes::read().unwrap_or_else(|e| panic!("{e}"));
        let path = slots.join(uid.to_string());
        let freer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            // The run releases it as verified; the lock is not let go.
            std::fs::write(&path, b"free\n").unwrap_or_else(|e| panic!("{e}"));
        });
        let mut swept = Swept::default();
        let start = Instant::now();
        sweep_in(
            &mut read(procs),
            &dir,
            &slots,
            (range, range),
            &runs,
            &mut swept,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        // It was found locked and busy, and tried again for the whole retry.
        assert!(
            start.elapsed() >= BRIEF,
            "the sweep took {:?}",
            start.elapsed()
        );
        freer
            .join()
            .unwrap_or_else(|_| panic!("the freeing thread panicked"));
        assert_eq!(swept, Swept::default(), "a free slot: {swept:?}");
        drop(holder);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A sweep reads `/proc` only to judge a killed run's slot (bn-33em):
    /// over a free slot, a slot a live run holds and a slot with no file it
    /// reads nothing; with a killed run's slot added, it reads once, before
    /// it takes that slot's lock, and frees the slot when no process runs
    /// as its IDs.
    #[test]
    fn the_sweep_reads_proc_only_for_a_killed_runs_slot() {
        let range: Range = (4_000_000_200, 4);
        let tmp = std::env::temp_dir().join(format!("playpen-ondemand-{}", std::process::id()));
        let slots = tmp.join("slots");
        let runs = tmp.join("runs");
        std::fs::create_dir_all(&runs).unwrap_or_else(|e| panic!("{e}"));
        let dir = open_dir(&slots).unwrap_or_else(|e| panic!("{e}"));
        let me = Launcher::me().unwrap_or_else(|e| panic!("{e}"));
        let gone = Launcher {
            start: me.start + 1,
            ..me
        };
        let (free, _) = ids(range, range, 0);
        let mut file = lock(&dir, free)
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("the slot is locked"));
        set(&mut file, &State::Free).unwrap_or_else(|e| panic!("{e}"));
        unlock(file);
        let (live, _) = ids(range, range, 1);
        let holder = busy_and_locked(&dir, &slots, &runs, live, me);
        let (dead, _) = ids(range, range, 3);
        let calls = std::cell::Cell::new(0);
        // Whether the dead slot's lock was free when `/proc` was read: no
        // other sweep finds it held throughout a reading.
        let unlocked = std::cell::Cell::new(None);
        let reader = || {
            calls.set(calls.get() + 1);
            let lock = File::open(slots.join(dead.to_string())).ok();
            unlocked.set(lock.map(|f| {
                // SAFETY: flock on a descriptor this test owns.
                let took =
                    unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
                if took {
                    unlock(f);
                }
                took
            }));
            Processes::read()
        };
        let mut swept = Swept::default();
        sweep_in(
            &mut OnDemand::new(&reader),
            &dir,
            &slots,
            (range, range),
            &runs,
            &mut swept,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            calls.get(),
            0,
            "read /proc with nothing to judge: {swept:?}"
        );
        assert_eq!(swept.held, [live], "{swept:?}");
        assert!(swept.freed.is_empty(), "{swept:?}");
        // Twin: a killed run's slot, its lock free and its file busy.
        unlock(busy_and_locked(&dir, &slots, &runs, dead, gone));
        let mut swept = Swept::default();
        sweep_in(
            &mut OnDemand::new(&reader),
            &dir,
            &slots,
            (range, range),
            &runs,
            &mut swept,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(calls.get(), 1, "{swept:?}");
        assert_eq!(unlocked.get(), Some(true), "read under the slot's lock");
        assert_eq!(swept.freed, [dead], "{swept:?}");
        drop(holder);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// A dead run's slot naming another runs directory is reported while
    /// its IDs own something, and left as it is; one whose IDs own nothing
    /// is not reported, and one a live run holds is named only as alive
    /// (bn-20mt, bn-6f33). One whose lock
    /// another process holds throughout, its launcher ended, is reported as
    /// not judged (review cr-16fk4w).
    #[test]
    fn the_sweep_reports_a_dead_slot_of_another_runs_directory() {
        let range: Range = (4_000_000_100, 4);
        let tmp = std::env::temp_dir().join(format!("playpen-elsewhere-{}", std::process::id()));
        let slots = tmp.join("slots");
        let runs = tmp.join("b/playpen/runs");
        let theirs = tmp.join("a/playpen/runs");
        let dir = open_dir(&slots).unwrap_or_else(|e| panic!("{e}"));
        let me = Launcher::me().unwrap_or_else(|e| panic!("{e}"));
        let gone = Launcher {
            start: me.start + 1,
            ..me
        };
        let [owning, empty, live, stuck] = [0, 1, 2, 3].map(|k| ids(range, range, k));
        // Dead, their locks free: one with a process left as its IDs, one
        // with nothing left. The third is held by a live launcher.
        for (uid, _) in [owning, empty] {
            unlock(busy_and_locked(&dir, &slots, &theirs, uid, gone));
        }
        let holder = busy_and_locked(&dir, &slots, &theirs, live.0, me);
        // Held for the whole sweep, its launcher gone: as another cleanup,
        // a take, or an orphan holding the lock would.
        let stuck_holder = busy_and_locked(&dir, &slots, &theirs, stuck.0, gone);
        let mut procs = Processes::read().unwrap_or_else(|e| panic!("{e}"));
        for (uid, gid) in [owning, live] {
            procs.add(&[uid], &[gid]);
        }
        let mut swept = Swept::default();
        sweep_in(
            &mut read(procs),
            &dir,
            &slots,
            (range, range),
            &runs,
            &mut swept,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(swept.elsewhere.len(), 2, "{swept:?}");
        let (dir_named, uid, why) = &swept.elsewhere[0];
        assert_eq!((dir_named, *uid), (&theirs, owning.0), "{swept:?}");
        assert!(why.contains("a process still runs"), "{why}");
        let (dir_named, uid, why) = &swept.elsewhere[1];
        assert_eq!((dir_named, *uid), (&theirs, stuck.0), "{swept:?}");
        assert!(why.contains("held throughout"), "{why}");
        assert!(swept.freed.is_empty() && swept.kept.is_empty(), "{swept:?}");
        assert!(
            swept.held.is_empty() && swept.unjudged.is_empty(),
            "{swept:?}"
        );
        // The live run of the other runs directory is named alive, with
        // that directory, and no other is (bn-6f33).
        assert_eq!(swept.alive, [(theirs.clone(), me.pid)], "{swept:?}");
        // Not swept from here: both dead slots still name their directory.
        for (uid, _) in [owning, empty] {
            let bytes = std::fs::read(slots.join(uid.to_string())).unwrap_or_default();
            assert_eq!(parse_state(&bytes), State::Busy(theirs.clone()), "{uid}");
        }
        drop((holder, stuck_holder));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_missing_runtime_directory_is_called_missing() {
        let uid = nix::unistd::getuid().as_raw();
        let tmp = std::env::temp_dir().join(format!("playpen-yours-alone-{}", std::process::id()));
        let missing = tmp.join("absent");
        let e = yours_alone(&missing, uid).err().unwrap_or_default();
        assert!(e.contains("which does not exist"), "{e}");
        std::fs::create_dir_all(&tmp).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{e}"));
        let e = yours_alone(&tmp, uid).err().unwrap_or_default();
        assert!(e.contains("not a directory that is yours alone"), "{e}");
        std::fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(yours_alone(&tmp, uid), Ok(()));
        std::fs::remove_dir(&tmp).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn the_mount_holding_a_path_is_the_topmost_longest_prefix() {
        let info = "\
1 0 259:4 / / rw shared:1 - ext4 /dev/x rw
2 1 0:26 / /run rw shared:5 - tmpfs tmpfs rw
3 2 0:50 / /run/user/1000 rw shared:9 - tmpfs tmpfs rw
4 2 0:51 / /run/user/10000 rw shared:10 - tmpfs tmpfs rw
5 3 0:52 / /run/user/1000 rw - tmpfs tmpfs rw
";
        let p = Path::new("/run/user/1000");
        assert_eq!(mount_id(info, p), Some(5));
        assert_eq!(
            mount_id(
                &info.replace("5 3 0:52 / /run/user/1000 rw - tmpfs tmpfs rw\n", ""),
                p
            ),
            Some(3)
        );
        assert_eq!(mount_id(info, Path::new("/run/user/100")), Some(2));
        assert_eq!(mount_id(info, Path::new("/etc")), Some(1));
        assert!(one_pid_namespace("Name:\tx\nNSpid:\t1414\n"));
        assert!(!one_pid_namespace("NSpid:\t5000\t1\n"));
        assert!(!one_pid_namespace("Name:\tx\n"));
    }

    /// A process whose task list is missing while the process is there is
    /// an error; one gone altogether has no threads.
    #[test]
    fn a_process_without_a_task_list_is_refused_unless_gone() {
        let proc = std::env::temp_dir().join(format!("slots-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc);
        std::fs::create_dir_all(proc.join("7/task/7")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(proc.join("7/task/9")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(proc.join("7/task/x")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir_all(proc.join("8")).unwrap_or_else(|e| panic!("{e}"));
        let dir = open(&proc, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut listing = vec![0; LISTING];
        // Left over from another process: cleared first.
        let mut seven = vec![1];
        threads(&proc, &dir, 7, &mut listing, &mut seven).unwrap_or_else(|e| panic!("{e}"));
        seven.sort_unstable();
        assert_eq!(seven, [7, 9]);
        let mut tids = Vec::new();
        let e = threads(&proc, &dir, 8, &mut listing, &mut tids)
            .err()
            .unwrap_or_default();
        assert!(e.contains("its task list is not"), "{e}");
        assert!(e.contains(&format!("{}/8 is there", proc.display())), "{e}");
        let mut tids = vec![1];
        assert_eq!(threads(&proc, &dir, 6, &mut listing, &mut tids), Ok(()));
        assert_eq!(tids, Vec::<u32>::new());
        let _ = std::fs::remove_dir_all(&proc);
    }

    /// A directory with more entries than one listing buffer holds is
    /// listed whole; a numbered name too long for an ID is an error, not
    /// skipped.
    #[test]
    fn a_listing_longer_than_its_buffer_is_read_whole() {
        let base = std::env::temp_dir().join(format!("slots-list-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for n in 1..=300 {
            std::fs::create_dir_all(base.join(n.to_string())).unwrap_or_else(|e| panic!("{e}"));
            std::fs::create_dir_all(base.join(format!("n{n}"))).unwrap_or_else(|e| panic!("{e}"));
        }
        let dir = open(&base, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut out = Vec::new();
        // Room for a few entries at a time.
        numbered(&dir, &mut [0; 128], &mut out).unwrap_or_else(|e| panic!("{e}"));
        out.sort_unstable();
        assert_eq!(out, (1..=300).collect::<Vec<u32>>());
        std::fs::create_dir_all(base.join("99999999999")).unwrap_or_else(|e| panic!("{e}"));
        let dir = open(&base, OFlag::O_RDONLY | OFlag::O_DIRECTORY, Mode::empty())
            .unwrap_or_else(|e| panic!("{e}"));
        let e = numbered(&dir, &mut [0; 128], &mut Vec::new())
            .err()
            .map_or_else(String::new, |e| e.to_string());
        assert!(e.contains("99999999999 is not an ID"), "{e}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A thread's status that cannot be read for another reason than its
    /// end fails the reading and names the file; one that is missing (the
    /// thread ended) is skipped.
    #[test]
    fn an_unreadable_status_fails_the_reading_unless_gone() {
        let proc = std::env::temp_dir().join(format!("slots-unreadable-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&proc);
        let ok = proc.join("5/task/5");
        std::fs::create_dir_all(&ok).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(
            ok.join("status"),
            "Uid:\t3\t3\t3\t3\nGid:\t4\t4\t4\t4\nGroups:\t\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        // A thread that ended: its directory is listed, its status gone.
        std::fs::create_dir_all(proc.join("5/task/6")).unwrap_or_else(|e| panic!("{e}"));
        let procs = Processes::read_in(&proc).unwrap_or_else(|e| panic!("{e}"));
        assert!(procs.runs_as(3, 4), "{procs:?}");
        assert_eq!(procs.ends.len(), 1, "{procs:?}");
        // A status that is a directory: reading it fails with EISDIR.
        std::fs::create_dir_all(proc.join("5/task/6/status")).unwrap_or_else(|e| panic!("{e}"));
        let e = Processes::read_in(&proc).err().unwrap_or_default();
        let _ = std::fs::remove_dir_all(&proc);
        assert!(
            e.starts_with(&format!("cannot read {}/5/task/6/status: ", proc.display())),
            "{e}"
        );
    }

    /// An entry of the runs directory that cannot be read fails the check
    /// instead of passing for no copy.
    #[test]
    fn an_unreadable_runs_entry_fails_the_copy_check() {
        let runs = Path::new("/nonexistent-runs");
        let entries = vec![
            Ok(runs.join("run-1")),
            Err(std::io::Error::from_raw_os_error(libc::EIO)),
        ];
        let e = any_owned(entries.into_iter(), runs, 5)
            .err()
            .unwrap_or_default();
        assert!(e.contains("cannot list /nonexistent-runs"), "{e}");
        let fine = vec![Ok(runs.join("run-1"))];
        assert_eq!(any_owned(fine.into_iter(), runs, 5), Ok(false));
    }

    #[test]
    fn a_slot_file_names_its_runs_directory() {
        assert_eq!(parse_state(b""), State::Free);
        assert_eq!(parse_state(b"free\n"), State::Free);
        assert_eq!(
            parse_state(b"busy\n/c/runs\n"),
            State::Busy("/c/runs".into())
        );
        assert_eq!(
            parse_state(b"busy\n/odd\nname\n"),
            State::Busy("/odd\nname".into())
        );
        assert_eq!(parse_state(b"busy\n"), State::Busy(PathBuf::new()));
        assert_eq!(
            parse_state(b"busy 12 345\n/c/runs\n"),
            State::Busy("/c/runs".into())
        );
        assert_eq!(parse_state(b"busybody\n/c/runs\n"), State::Free);
    }

    #[test]
    fn a_busy_slot_file_names_its_launcher() {
        let by = Launcher {
            pid: 12,
            start: 345,
        };
        let bytes = busy(Path::new("/c/runs"), by);
        assert_eq!(parse_launcher(&bytes), Some(by));
        assert_eq!(parse_state(&bytes), State::Busy("/c/runs".into()));
        assert_eq!(parse_launcher(b"busy\n/c/runs\n"), None);
        assert_eq!(parse_launcher(b"busy 12\n/c/runs\n"), None);
        assert_eq!(parse_launcher(b"busy 12 345 6\n/c/runs\n"), None);
        assert_eq!(parse_launcher(b"free\n"), None);
    }

    #[test]
    fn a_stat_line_gives_state_and_start_time_after_the_name() {
        let line = b"77 (a) b) c) S 1 77 77 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 98765 0 0\n";
        assert_eq!(parse_stat(line), Some(('S', 98765)));
        assert_eq!(parse_stat(b"77 (x) Z 1"), None);
        let me = Launcher::me().unwrap_or_else(|e| panic!("{e}"));
        assert!(me.alive());
        assert!(
            !Launcher {
                start: me.start + 1,
                ..me
            }
            .alive()
        );
    }

    #[test]
    fn slots_count_down_from_the_top_of_both_ranges() {
        let (u, g) = ((100_000, 65_536), (200_000, 65_536));
        assert_eq!(ids(u, g, 0), (165_535, 265_535));
        assert_eq!(ids(u, g, 3), (165_532, 265_532));
        assert_eq!(count(u, g), SLOTS);
        assert_eq!(count((5, 3), (9, 70)), 3);
    }

    /// Every thread of every process is read, however the processes are
    /// shared among the readers, and a status longer than one read is read
    /// whole (bn-1ho).
    #[test]
    fn a_reading_sees_every_thread_of_every_process() {
        let proc = std::env::temp_dir().join(format!("playpen-proc-{}", std::process::id()));
        // More processes than readers times two, so each reader has more
        // than one, with two threads each and an ID of their own.
        let n: u32 = u32::try_from(READERS).unwrap_or(8) * 2 + 3;
        let long: Vec<String> = (0..1500).map(|g| (70_000 + g).to_string()).collect();
        for pid in 1..=n {
            for (t, tid) in [pid, pid + 1000].into_iter().enumerate() {
                let dir = proc
                    .join(pid.to_string())
                    .join("task")
                    .join(tid.to_string());
                std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
                let uid = 10_000 + pid * 2 + u32::try_from(t).unwrap_or(0);
                // The last thread's groups make its status far longer than
                // one read.
                let groups = if pid == n && t == 1 {
                    long.join(" ")
                } else {
                    String::new()
                };
                let status = format!(
                    "Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\nGroups:\t{groups}\nVmRSS:\t1 kB\n"
                );
                std::fs::write(dir.join("status"), status).unwrap_or_else(|e| panic!("{e}"));
            }
        }
        let read = Processes::read_in(&proc);
        let _ = std::fs::remove_dir_all(&proc);
        let procs = read.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(procs.ends.len(), usize::try_from(n * 2).unwrap_or(0));
        for pid in 1..=n {
            for t in 0..2 {
                let uid = 10_000 + pid * 2 + t;
                assert!(procs.runs_as(uid, u32::MAX), "thread {t} of {pid} not seen");
            }
        }
        assert!(
            procs.runs_as(u32::MAX, 71_499),
            "the long status was cut short"
        );
    }

    /// A reading waits for its own readers only: a thread of the caller
    /// started while the reading runs, and alive after it, does not make it
    /// fail (bn-391). The one status is a FIFO, so the thread starts once
    /// a reader is in the reading and before that reader ends.
    #[test]
    fn a_reading_is_not_held_up_by_a_thread_of_the_caller() {
        let proc = std::env::temp_dir().join(format!("playpen-proc-busy-{}", std::process::id()));
        let task = proc.join("7/task/7");
        std::fs::create_dir_all(&task).unwrap_or_else(|e| panic!("{e}"));
        let status = task.join("status");
        nix::unistd::mkfifo(&status, Mode::from_bits_truncate(0o600))
            .unwrap_or_else(|e| panic!("{e}"));
        let reading = std::thread::spawn({
            let proc = proc.clone();
            move || Processes::read_in(&proc)
        });
        // Opening the write end waits for the reader to open the other.
        let mut fifo = std::fs::OpenOptions::new()
            .write(true)
            .open(&status)
            .unwrap_or_else(|e| panic!("{e}"));
        let (stop, stopped) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || {
            let _ = stopped.recv();
        });
        fifo.write_all(b"Uid:\t5\t5\t5\t5\nGid:\t6\t6\t6\t6\nGroups:\t\n")
            .unwrap_or_else(|e| panic!("{e}"));
        drop(fifo);
        let read = reading
            .join()
            .unwrap_or_else(|_| panic!("the reading panicked"));
        drop(stop);
        let _ = other.join();
        let _ = std::fs::remove_dir_all(&proc);
        let procs = read.unwrap_or_else(|e| panic!("{e}"));
        assert!(procs.runs_as(5, 6), "{procs:?}");
    }

    #[test]
    fn process_ids_are_read_from_status() {
        let text = "Name:\tsleep\nUid:\t1000\t1001\t1002\t1003\nGid:\t50\t51\t52\t53\nGroups:\t7 165530 \n";
        let mut p = Processes::default();
        assert!(p.add_status(text));
        assert!(p.runs_as(1002, 9));
        assert!(p.runs_as(9, 53));
        // A supplementary group counts (review cr-8nrpc0).
        assert!(p.runs_as(9, 165_530));
        assert!(!p.runs_as(999, 49));
        let empty_groups = "Uid:\t1\t1\t1\t1\nGid:\t2\t2\t2\t2\nGroups:\t\n";
        assert_eq!(status_ids(empty_groups), Some((vec![1; 4], vec![2; 4])));
    }

    /// A status without complete IDs is not taken for a process of none.
    #[test]
    fn an_incomplete_status_is_refused() {
        for text in [
            "Name:\tx\n",
            "Uid:\t1\t1\t1\t1\nGroups:\t\n",
            "Uid:\t1\t1\t1\nGid:\t2\t2\t2\t2\nGroups:\t\n",
            "Uid:\t1\t1\t1\t1\nGid:\t2\t2\t2\t2\n",
            "Uid:\t1\t1\t1\t1\nGid:\t2\t2\tx\t2\nGroups:\t\n",
            "Uid:\t1\t1\t1\t1\nGid:\t2\t2\t2\t2\nGroups:\t5 y\n",
        ] {
            assert_eq!(status_ids(text), None, "{text:?}");
            // A refused status leaves nothing behind of what it had read.
            let mut p = Processes::default();
            p.add(&[1; 4], &[2; 4]);
            assert!(!p.add_status(text), "{text:?}");
            assert_eq!((p.ids.len(), p.ends.len()), (8, 1), "{text:?}");
        }
    }

    #[test]
    fn processes_of_the_ranges_outside_the_slots_are_counted() {
        let mut p = Processes::default();
        p.add(&[100_000; 4], &[1; 4]); // the range's start: a container
        p.add(&[100_009; 4], &[1; 4]); // a slot (top 2 of 10)
        p.add(&[5; 4], &[200_000; 4]); // a group of the range
        p.add(&[5; 4], &[1; 4]); // not of the ranges
        assert_eq!(p.in_ranges((100_000, 10), (200_000, 10), 2), 2);
    }

    /// A fake thread's user IDs, group IDs and supplementary groups.
    type Thread<'a> = ([u32; 4], [u32; 4], &'a [u32]);

    /// A fake `/proc` at `proc` for [`take_with`]: process `pid`, its
    /// threads' status files `threads` (user IDs, group IDs, supplementary
    /// groups).
    fn fake_process(proc: &Path, pid: u32, threads: &[Thread]) {
        for (n, (u, g, groups)) in threads.iter().enumerate() {
            let task = proc.join(format!("{pid}/task/{}", pid as usize + n));
            std::fs::create_dir_all(&task).unwrap_or_else(|e| panic!("{e}"));
            let list = |ids: &[u32]| {
                ids.iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join("\t")
            };
            let groups: Vec<String> = groups.iter().map(u32::to_string).collect();
            std::fs::write(
                task.join("status"),
                format!(
                    "Name:\tfake\nUid:\t{}\nGid:\t{}\nGroups:\t{}\n",
                    list(u),
                    list(g),
                    groups.join(" ")
                ),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        }
    }

    /// [`take_with`] over a fake `/proc` built by `setup` and fresh slots
    /// and runs directories, with the first `held` slots locked by another
    /// open file, as a live run holds them: the slot taken and what was
    /// seen.
    fn take_over(name: &str, held: u32, setup: &dyn Fn(&Path)) -> (u32, Taken) {
        let tmp = std::env::temp_dir().join(format!("playpen-take-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let proc = tmp.join("proc");
        std::fs::create_dir_all(&proc).unwrap_or_else(|e| panic!("{e}"));
        // This process, as a reading of the real /proc has one.
        fake_process(&proc, 1, &[([1000; 4], [1000; 4], &[])]);
        setup(&proc);
        let procs = Processes::read_in(&proc).unwrap_or_else(|e| panic!("{e}"));
        let (slots, runs) = (tmp.join("slots"), tmp.join("runs"));
        let dir = open_dir(&slots).unwrap_or_else(|e| panic!("{e}"));
        let holds: Vec<File> = (0..held)
            .map(|k| {
                lock(&dir, ids(TAKE_RANGE, TAKE_RANGE, k).0)
                    .unwrap_or_else(|e| panic!("{e}"))
                    .unwrap_or_else(|| panic!("slot {k} is locked"))
            })
            .collect();
        let taken = take_with(
            &procs,
            TAKE_RANGE,
            TAKE_RANGE,
            &runs,
            &slots,
            &|_, _| Ok(()),
        );
        drop(holds);
        let _ = std::fs::remove_dir_all(&tmp);
        let (slot, seen) = taken.unwrap_or_else(|e| panic!("{e}"));
        (slot.uid, seen)
    }

    /// IDs no process of the fake `/proc` runs as unless a test says so:
    /// 16 slots, from 4,000,000,015 down.
    const TAKE_RANGE: Range = (4_000_000_000, 16);

    /// With no process running as a slot's IDs, the first slot not held
    /// is taken and none is called in use elsewhere: slot 0, and slot 8
    /// after 8 held ones (bn-1dhv, review th-vjpvl1). A phantom skip, a
    /// free slot taken for in use, fails here; the native suite cannot
    /// tell one from another run's process.
    #[test]
    fn a_slot_no_process_runs_as_is_taken() {
        for held in [0, 8] {
            let (uid, seen) = take_over(&format!("free{held}"), held, &|_| ());
            let (want, _) = ids(TAKE_RANGE, TAKE_RANGE, held);
            assert_eq!(uid, want, "{seen:?}");
            assert_eq!(seen.in_use_elsewhere, Vec::<u32>::new(), "{seen:?}");
            assert_eq!(seen.busy, held, "{seen:?}");
            assert_eq!(seen.quarantined, Vec::<u32>::new(), "{seen:?}");
        }
    }

    /// A slot whose IDs a process runs as is skipped and called in use
    /// elsewhere, and the next is taken: a process running as both of
    /// slot 0's IDs, a thread of another process whose user ID alone is
    /// slot 0's, and one holding slot 0's group as a supplementary group
    /// only, as `runs_as` counts them.
    #[test]
    fn a_slot_a_process_runs_as_is_skipped() {
        let (u0, g0) = ids(TAKE_RANGE, TAKE_RANGE, 0);
        let both: &[Thread] = &[([u0; 4], [g0; 4], &[])];
        let thread_uid: &[Thread] = &[([7; 4], [7; 4], &[]), ([7, u0, 7, 7], [7; 4], &[])];
        let group: &[Thread] = &[([7; 4], [7; 4], &[3, g0])];
        for (name, threads) in [("both", both), ("thread-uid", thread_uid), ("group", group)] {
            let (uid, seen) = take_over(name, 0, &|p| fake_process(p, 40, threads));
            assert_eq!(seen.in_use_elsewhere, vec![u0], "{name}: {seen:?}");
            assert_eq!(uid, ids(TAKE_RANGE, TAKE_RANGE, 1).0, "{name}: {seen:?}");
            assert_eq!(seen.busy, 0, "{name}: {seen:?}");
        }
    }

    #[test]
    fn hidepid_is_found_on_proc_only() {
        let plain = "22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw\n";
        let hidden = "22 1 0:21 / /proc rw,nosuid shared:5 - proc proc rw,hidepid=invisible\n";
        let off = "22 1 0:21 / /proc rw shared:5 - proc proc rw,hidepid=0\n";
        let elsewhere = "40 22 0:50 / /mnt rw - proc proc rw,hidepid=2\n";
        assert!(!proc_hides(plain));
        assert!(proc_hides(hidden));
        assert!(!proc_hides(off));
        assert!(!proc_hides(elsewhere));
    }
}
