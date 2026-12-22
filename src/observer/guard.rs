//! The guard's registry: the inodes the sensor's guard protects from
//! enrolled tasks (docs/sandbox-plan.md 14.15; bn-37h7).
//!
//! The guard is a set of BPF LSM programs in the sensor
//! (`src/observer/bpf/sensor.bpf.c`, "the guard"). For a task with an
//! origin, they refuse every `bpf()` command; a signal, a ptrace access
//! or a signal through a file's owner (`F_SETOWN`, `F_SETOWN_EX`,
//! `F_SETSIG`: `SIGIO`, `SIGURG`) toward a task outside the run of the
//! task that set it, or of one that changed its signal or `O_ASYNC` (kept
//! in `guard_fown`: the owner's run written only after the kernel set the
//! owner, the signal's runs joined with a compare-and-swap, room made by
//! the `fcntl` and `ioctl` programs, which refuse the command when the map
//! has none; a record lost anyway is [`fown_lost`], which makes every run
//! open meanwhile incomplete); an open, unlink, rename, truncate, link,
//! mknod (and open with `O_CREAT`), mkdir, symlink or rmdir of a protected
//! inode or of anything below a protected directory; and an `ftruncate`,
//! read, write (also `fallocate`) or `mmap` of one through a descriptor
//! the task already held, except a file the service handed to its run
//! ([`allow`]: the probe's target). They also refuse what makes the kernel
//! itself signal a task outside the run (see the inventory below). Each
//! refusal is counted per program in the `guard_counts` map ([`COUNTERS`]
//! names the slots).
//!
//! The protected inodes are in the `guard_inodes` map, keyed by the
//! device of the filesystem's superblock, as the sensor names it, and the
//! inode number ([`sensor_name`]; not `st_dev`, which on btrfs is the
//! subvolume's own device, bn-1q17), and the number is the kernel's
//! inode's, which may not be `stat(2)`'s and can change once the inode is
//! let go, so each registered file is held open ([`Protected`]; bn-axz3).
//! A file put in a registered one's place (by a rename) is not protected
//! until the service starts again. The service
//! registers its own at start, before any run is enrolled
//! ([`protect_service`]): its configuration file, its state, journal,
//! probe, reports, status and runtime directories, the pin directory and
//! the directory of its own cgroup. A directory protects everything below
//! it, to 16 levels and within its own mount, so the socket directories
//! in the runtime directory are covered with it. A run's cgroup is
//! registered by the service when it enrolls the run, through the cgroup
//! directory the launcher passed with the `ENROLL` request and the map
//! descriptor the service kept from before its drop ([`Registry`]), before
//! it answers and so before the launcher releases the root (bn-1szh). It is
//! removed again once the run has closed.
//!
//! # Signals the kernel sends for an enrolled task
//!
//! Some signals are sent by the kernel itself on a task's behalf
//! (`SEND_SIG_PRIV` or no permission check), so they pass neither
//! `task_kill` nor `file_send_sigiotask`. Below is the inventory against
//! Linux v7.3. "Read" means checked in the v7.3 source; "recalled" means
//! not checked there.
//!
//! Refused (counted, tested in `tests/guest_guard.rs` unless marked):
//! - `TIOCSWINSZ` (`tty_do_resize`, `pty_resize`: `SIGWINCH` to the
//!   foreground group of the terminal and its pty peer), `TIOCSIG` (pty
//!   master: `SIGINT`, `SIGQUIT`, `SIGTSTP` to the slave's group), and
//!   `TCXONC` `TCION`/`TCIOFF` (`tty_send_xchar` writes the START or STOP
//!   character into the peer's input, where ISIG can turn it into a
//!   signal). Read. These are refused in `file_ioctl` and
//!   `file_ioctl_compat` when the terminal's session or foreground group,
//!   or its peer's, has a process outside the run. The compat path is the
//!   same check, untested: there is no 32-bit task in the guest.
//! - `TIOCSTI` (`receive_buf`: ISIG characters into the terminal's own
//!   input). Read. Refused by the same rule, untested: on 7.3 with
//!   `legacy_tiocsti` 0, the default here, it already needs
//!   `CAP_SYS_ADMIN`.
//! - `TIOCVHANGUP` (`CAP_SYS_ADMIN`), `TIOCNOTTY` by a session leader
//!   (`SIGHUP`, `SIGCONT` to the foreground group), `TIOCSPGRP` and
//!   `TIOCSCTTY` (job control, no signal of their own). Read. Refused by
//!   the same rule, untested.
//! - A write to a terminal whose pty peer's session or foreground group
//!   has a process outside the run (a pty master: the slave's `VINTR`,
//!   `VQUIT` or `VSUSP` characters under ISIG). Read. Refused in
//!   `file_permission`. Any such write is refused, whatever its bytes:
//!   ISIG and the characters are the slave's termios, which the outside
//!   holder can change at any time, so reading the data would race.
//! - A write to a cgroup file: `cgroup.kill` (`send_sig(SIGKILL)` to every
//!   task of the cgroup, read), and also `cgroup.freeze`, the limits (an
//!   OOM kill) and `cgroup.procs`. Refused in `file_permission` for every
//!   cgroup. Which tasks a cgroup holds cannot be walked here, and no run
//!   has a cgroup of its own yet.
//! - `setpgid` into a process group that has a process outside the run
//!   (`lsm/task_setpgid`, read). Without this, the run could put itself in
//!   reach of the `SIGTTIN`, `SIGTTOU` and orphaned-group `SIGHUP` signals
//!   below by joining another job of its session.
//!
//! Membership is read by walking the session's or group's processes, at
//! most 64. Past that, or when a process cannot be looked up again by its
//! PID, the answer is outside, so the command is refused. A terminal with
//! no session and no group passes. So does everything on a pty the run
//! made itself, with its own session and foreground group (tested).
//! `TIOCGWINSZ`, `TCGETS`, `TCSETS` and ordinary reads and writes of the
//! run's own terminal still work. A run cannot resize, job-control or feed
//! input into a terminal it shares with processes outside it, such as the
//! caller's terminal in playpen's attached mode.
//!
//! Out of reach, or inherent:
//! - The run root's `SIGCHLD` to its parent, on exit and on stop or
//!   continue (`do_notify_parent`, `do_notify_parent_cldstop`). This is
//!   inherent: the parent is the launcher, which started the run.
//!   `CLONE_PARENT` cannot pick another signal: the child takes the group
//!   leader's `exit_signal`, and `clone3` refuses an `exit_signal` with
//!   `CLONE_PARENT` (fork.c, read). So it only adds more `SIGCHLD` to the
//!   same parent.
//! - `PR_SET_PDEATHSIG`: the signal goes to the caller itself (sys.c,
//!   read).
//! - POSIX timers: `SIGEV_THREAD_ID` must name a thread of the caller's
//!   own group (`good_sigevent`, read).
//! - `SIGIO` and `SIGURG`, lease breaks and dnotify all go through
//!   `send_sigio` and `file_send_sigiotask`, the guard above (recalled for
//!   leases and dnotify).
//! - `SIGTTIN` and `SIGTTOU` from `__tty_check_change` go to the caller's
//!   own process group (read). Processes outside the run share it only if
//!   the launcher put them there: in playpen's attached mode that is
//!   playpen's own process, by design, so the job stops as one. The
//!   `setpgid` check keeps a run from joining any other group.
//! - `vhangup(2)` needs `CAP_SYS_ADMIN`, and workloads have none
//!   (recalled).
//!
//! Not covered (stated limits):
//! - The orphaned-group `SIGHUP` and `SIGCONT` when a run task's exit
//!   orphans a stopped group (`kill_orphaned_pgrp`, read). An exit cannot
//!   be refused. It reaches outside processes only in a group the run
//!   shares from its enrollment, which in playpen means its launcher's.
//! - The hangup on the last close of a pty master (`pty_close`, then
//!   `tty_vhangup` of the slave: `SIGHUP` and `SIGCONT`). A close cannot
//!   be refused. It needs the run to hold the last master of a pty whose
//!   slave is an outside session's terminal, which only an outside process
//!   can bring about.
//! - `mq_notify`: the first message sent to an empty queue signals the
//!   registered process, bypassing `check_kill_permission`
//!   (`__do_notify`, read). `mq_timedsend` has no LSM hook. The target
//!   registered itself, on a queue the run may write to.
//! - The VT switch signals of `VT_SETMODE` `VT_PROCESS` (`relsig`,
//!   `acqsig`, set by the registering process) and `KDSIGACCEPT`
//!   (recalled). These need a virtual console as the terminal, or
//!   `CAP_SYS_TTY_CONFIG`. `VT_ACTIVATE` is not refused.
//! - A global OOM kill. The run's memory limit, which the launcher sets,
//!   bounds it; this is not the guard's to refuse.

use std::fmt;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use aya::maps::{Array, HashMap, Map, MapData};

use super::journal::SensorName;
use super::load::{PIN_DIR, Sensor};
use super::service::Config;

/// The guard's programs, in the order of their counter slots (`GD_*` in
/// the sensor).
pub const COUNTERS: [&str; 22] = [
    "guard_bpf",
    "guard_task_kill",
    "guard_ptrace",
    "guard_file_open",
    "guard_path_unlink",
    "guard_path_rename",
    "guard_path_truncate",
    "guard_path_link",
    "guard_path_mknod",
    "guard_path_mkdir",
    "guard_path_symlink",
    "guard_path_rmdir",
    "guard_file_send_sigiotask",
    "guard_file_fcntl",
    "guard_file_ioctl",
    "guard_file_ioctl_compat",
    "guard_file_truncate",
    "guard_file_permission",
    "guard_mmap_file",
    "guard_task_setpgid",
    "guard_file_mprotect",
    "own_anon",
];

/// A protected file the service hands to one run through a descriptor.
///
/// The guard's descriptor programs (`file_permission`, `file_truncate`,
/// `mmap_file`) let that run's tasks use it: an entry in the sensor's
/// `guard_allow`, removed when this drops.
#[derive(Debug)]
pub struct Allowed {
    map: std::os::fd::OwnedFd,
    key: [u64; 2],
}

/// Lets the tasks of run `run` use `file` through a descriptor they hold,
/// until the [`Allowed`] drops. Works through the loaded sensor's own map
/// descriptor, so after the service's privilege drop too.
///
/// The entry names `file` as the sensor does ([`sensor_name`]: its
/// superblock's device, not `st_dev`, which on btrfs is the subvolume's own
/// and matches nothing; bn-1q17). Where that name does not name one file
/// ([`SensorName::repeats`]: a btrfs subvolume, an overlay layer), the entry
/// would let the run use a protected file of another subvolume or layer with
/// the same inode number too. So such a file is refused to every admitted
/// run's slot (from [`super::admission::FIRST_SLOT`]); the service's own
/// probe, the one caller, hands its target to slot
/// [`super::service::PROBE_SLOT`], which no workload is enrolled on, only
/// while its probe runs, before admission starts (review th-3zfmja of
/// cr-3okm7o).
///
/// # Errors
///
/// When `file` cannot be read, its name repeats and `run` is an admitted
/// run's slot, the sensor has no `guard_allow` map, or the map refuses the
/// entry.
pub fn allow(sensor: &Sensor, file: &std::fs::File, run: u64) -> io::Result<Allowed> {
    use std::os::fd::AsFd as _;
    let name = sensor_name(file.as_fd())?;
    if name.repeats() && run >= super::admission::FIRST_SLOT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "its inode number repeats on its filesystem ({}: st_dev {:#x}, superblock {:#x}), so the guard cannot let slot {run} use it alone",
                name.why_repeats(),
                name.st_dev,
                name.dev
            ),
        ));
    }
    let key = [name.dev, name.ino];
    let map = match sensor.ebpf().map("guard_allow") {
        Some(Map::HashMap(d)) => d.fd().as_fd().try_clone_to_owned()?,
        _ => return Err(io::Error::other("the sensor has no guard_allow map")),
    };
    super::origin::map_update(map.as_fd(), &key, &run, 0)?;
    Ok(Allowed { map, key })
}

/// The sensor's name of the file open at `fd`: the device of its
/// filesystem's superblock, as the sensor reads it, its inode number, and
/// its `st_dev` ([`super::journal::sensor_name`]).
///
/// # Errors
///
/// When `fd` cannot be read or its mount is not in `/proc/self/mountinfo`.
pub fn sensor_name(fd: BorrowedFd<'_>) -> io::Result<SensorName> {
    super::journal::sensor_name(fd)
}

impl Drop for Allowed {
    fn drop(&mut self) {
        use std::os::fd::AsFd as _;
        let _ = super::origin::map_delete(self.map.as_fd(), &self.key);
    }
}

/// The `gc` slot that counts a run task's file owner the sensor could not
/// record (`G_FOWN_LOST` in the sensor).
pub const G_FOWN_LOST: u32 = 3;

/// The run tasks' file owners the guard could not record (`gc`
/// [`G_FOWN_LOST`]), read through the loaded sensor's own map descriptor.
///
/// # Errors
///
/// When the sensor has no `gc` map or the slot cannot be read.
pub fn fown_lost(sensor: &Sensor) -> io::Result<u64> {
    gc_slot(sensor, G_FOWN_LOST)
}

/// The `gc` slot that counts the socket releases the sensor had no ring
/// space for (`G_RELEASE_LOST` in the sensor; bn-1wy5).
pub const G_RELEASE_LOST: u32 = 4;

/// The `gc` slot of a registered helper's tasks refused after their counts
/// all missed (`G_HELPER_CAS_REFUSED` in the sensor; bn-36lh).
///
/// Each of the sensor's compare-and-exchanges of the slot's count found
/// the word changed. No reader in the service: it is the slot of the
/// sensor's pinned `gc` map to read.
pub const G_HELPER_CAS_REFUSED: u32 = 6;

/// The socket releases the sensor could not record (`gc`
/// [`G_RELEASE_LOST`]), read as [`fown_lost`] is (bn-ut3f).
///
/// # Errors
///
/// When the sensor has no `gc` map or the slot cannot be read.
pub fn release_lost(sensor: &Sensor) -> io::Result<u64> {
    gc_slot(sensor, G_RELEASE_LOST)
}

/// The sensor's `gc` counter `slot`, through its own map descriptor.
fn gc_slot(sensor: &Sensor, slot: u32) -> io::Result<u64> {
    slot_of(sensor, "gc", slot)
}

/// Slot `slot` of the sensor's array `name`, through its own map
/// descriptor: so after the service's privilege drop too.
fn slot_of(sensor: &Sensor, name: &str, slot: u32) -> io::Result<u64> {
    let map = sensor
        .ebpf()
        .map(name)
        .ok_or_else(|| io::Error::other(format!("the sensor has no {name} map")))?;
    let a: Array<&MapData, u64> =
        Array::try_from(map).map_err(|e| io::Error::other(format!("the {name} map: {e}")))?;
    a.get(&slot, 0)
        .map_err(|e| io::Error::other(format!("{name} slot {slot}: {e}")))
}

/// How often `guard_file_permission` has refused, read as [`fown_lost`] is.
///
/// # Errors
///
/// When the sensor has no `guard_counts` map or the slot cannot be read.
pub(crate) fn file_permission_refusals(sensor: &Sensor) -> io::Result<u64> {
    let slot = (0_u32..)
        .zip(COUNTERS)
        .find(|(_, n)| *n == "guard_file_permission")
        .ok_or_else(|| io::Error::other("no counter of guard_file_permission"))?
        .0;
    slot_of(sensor, "guard_counts", slot)
}

/// The cgroup2 mount the service finds its own cgroup under.
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// What a protected inode is: the value of its `guard_inodes` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum What {
    /// A regular file: the inode itself is protected.
    File = 1,
    /// A directory: the inode and every entry in it.
    Dir = 2,
}

/// One registered inode, held open: the entry names it only while this
/// value lives (bn-axz3).
///
/// On an overlay the kernel may let an inode nothing holds go, and give
/// the file another number when it is next looked up; the entry would then
/// match nothing, and the guard refuse nothing. Held, its number is also
/// given to no other file.
#[derive(Debug)]
#[must_use = "the guard protects the file only while this holds it open"]
pub struct Protected {
    /// The inode, open with `O_PATH`: it can be neither read nor written
    /// through this. Close-on-exec.
    held: std::os::fd::OwnedFd,
    /// The path it was registered by.
    pub path: PathBuf,
    /// Its superblock's device, as the sensor names it ([`sensor_name`]).
    pub dev: u64,
    /// Its inode number.
    pub ino: u64,
    /// A file or a directory.
    pub what: What,
    /// Its inode number may name other files of its superblock too
    /// ([`SensorName::repeats`]): the guard refuses an enrolled task those
    /// as well, and what is below them (fail closed).
    pub repeats: bool,
    /// Why its name repeats, when it does ([`SensorName::why_repeats`]);
    /// empty when it does not.
    pub why_repeats: &'static str,
}

impl Protected {
    /// Its descriptor's number, for the probe's child to close its copy.
    pub(crate) fn raw(&self) -> RawFd {
        self.held.as_raw_fd()
    }
}

/// A registration that failed.
#[derive(Debug)]
pub struct GuardError(pub String);

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GuardError {}

fn guard_inodes(sensor: &mut Sensor) -> Result<HashMap<&mut MapData, [u64; 2], u32>, GuardError> {
    let map = sensor
        .ebpf_mut()
        .map_mut("guard_inodes")
        .ok_or_else(|| GuardError("the sensor has no guard_inodes map".to_owned()))?;
    HashMap::try_from(map).map_err(|e| GuardError(format!("the guard_inodes map: {e}")))
}

/// Registers `path` in the sensor's `guard_inodes`: a regular file or a
/// directory, not followed if it is a symbolic link, by [`sensor_name`].
///
/// On an overlay whose layers are on two filesystems the key names a lower
/// file's number in every layer, and on btrfs, when the kernel's BTF lacks
/// btrfs's types, the inode number in every subvolume of that btrfs, since
/// the sensor then names them by the superblock: an enrolled task is refused
/// a file or directory of another subvolume or layer with the same number
/// too, and what is below such a directory ([`Protected::repeats`]; fail
/// closed; plan 14.30, 14.36). Otherwise a btrfs file is named by its
/// subvolume's device, and the key names that one inode (bn-3ckf).
///
/// What it returns holds the file: keep it for as long as the file is to be
/// protected.
///
/// # Errors
///
/// When `path` cannot be read, is neither a regular file nor a directory,
/// or the map refuses the entry.
pub fn protect(sensor: &mut Sensor, path: &Path) -> Result<Protected, GuardError> {
    use std::os::fd::AsFd as _;
    let fail = |e: &dyn fmt::Display| GuardError(format!("{}: {e}", path.display()));
    // The inode itself, not followed: O_PATH with O_NOFOLLOW opens a
    // symbolic link as itself, which the type check below refuses.
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| fail(&e))?;
    let m = f.metadata().map_err(|e| fail(&e))?;
    let what = if m.file_type().is_dir() {
        What::Dir
    } else if m.file_type().is_file() {
        What::File
    } else {
        return Err(GuardError(format!(
            "{} is neither a regular file nor a directory",
            path.display()
        )));
    };
    let name = sensor_name(f.as_fd()).map_err(|e| fail(&e))?;
    let p = Protected {
        held: f.into(),
        path: path.to_owned(),
        dev: name.dev,
        ino: name.ino,
        what,
        repeats: name.repeats(),
        why_repeats: if name.repeats() {
            name.why_repeats()
        } else {
            ""
        },
    };
    guard_inodes(sensor)?
        .insert(&[p.dev, p.ino], &(what as u32), 0)
        .map_err(|e| GuardError(format!("register {}: {e}", path.display())))?;
    Ok(p)
}

/// The `guard_inodes` map, taken from the loaded sensor by the service
/// before its drop, so that it can register and remove run cgroups after
/// it, through the descriptor it holds (bn-1szh).
pub struct Registry {
    map: HashMap<MapData, [u64; 2], u32>,
}

impl fmt::Debug for Registry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Registry")
    }
}

impl Registry {
    /// Takes `guard_inodes` out of `sensor`; [`protect`] on that sensor
    /// fails afterwards.
    ///
    /// # Errors
    ///
    /// When the sensor has no such map, or it was taken already.
    pub fn take(sensor: &mut Sensor) -> Result<Self, GuardError> {
        let map = sensor
            .ebpf_mut()
            .take_map("guard_inodes")
            .ok_or_else(|| GuardError("the sensor has no guard_inodes map".to_owned()))?;
        let map =
            HashMap::try_from(map).map_err(|e| GuardError(format!("the guard_inodes map: {e}")))?;
        Ok(Self { map })
    }

    /// Registers the directory open at `dir` ([`What::Dir`]): itself and
    /// everything below it. Returns its device and inode, which name it
    /// while the caller keeps `dir` open: the service does until it removes
    /// the entry (bn-axz3).
    ///
    /// # Errors
    ///
    /// When `dir` is not a directory or the map refuses the entry.
    pub fn protect_dir(&mut self, dir: BorrowedFd<'_>) -> Result<(u64, u64), GuardError> {
        let st = nix::sys::stat::fstat(dir).map_err(|e| GuardError(format!("fstat: {e}")))?;
        if st.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(GuardError("not a directory".to_owned()));
        }
        let name = sensor_name(dir).map_err(|e| GuardError(format!("its name: {e}")))?;
        self.map
            .insert(&[name.dev, name.ino], &(What::Dir as u32), 0)
            .map_err(|e| GuardError(format!("register: {e}")))?;
        Ok((name.dev, name.ino))
    }

    /// Removes the entry of device `dev` and inode `ino`.
    ///
    /// # Errors
    ///
    /// When the map refuses the removal.
    pub fn unprotect(&mut self, dev: u64, ino: u64) -> Result<(), GuardError> {
        self.map
            .remove(&[dev, ino])
            .map_err(|e| GuardError(format!("remove: {e}")))
    }
}

/// The directory of the calling process's own cgroup: its cgroup2 path
/// from `/proc/self/cgroup`, below [`CGROUP_ROOT`], which must be a
/// cgroup2 mount.
///
/// # Errors
///
/// When either cannot be read, [`CGROUP_ROOT`] is not cgroup2, or the
/// path is not a plain absolute path.
pub fn own_cgroup() -> Result<PathBuf, GuardError> {
    let st = nix::sys::statfs::statfs(CGROUP_ROOT)
        .map_err(|e| GuardError(format!("{CGROUP_ROOT}: {e}")))?;
    if st.filesystem_type() != nix::sys::statfs::CGROUP2_SUPER_MAGIC {
        return Err(GuardError(format!(
            "{CGROUP_ROOT} is not a cgroup2 mount (filesystem type {:?})",
            st.filesystem_type()
        )));
    }
    let text = std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| GuardError(format!("/proc/self/cgroup: {e}")))?;
    let path = text
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or_else(|| GuardError("/proc/self/cgroup has no cgroup2 line (0::)".to_owned()))?;
    if path == "/" {
        return Ok(PathBuf::from(CGROUP_ROOT));
    }
    let plain = path.strip_prefix('/').is_some_and(|rest| {
        rest.split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
    });
    if !plain {
        return Err(GuardError(format!(
            "/proc/self/cgroup names {path:?}, not a plain absolute path"
        )));
    }
    Ok(Path::new(CGROUP_ROOT).join(&path[1..]))
}

/// The paths [`protect_service`] registers.
///
/// For the service of `cfg`, configured by the file `config`, in the
/// cgroup `cgroup`: the configuration, the state, journal, probe, reports,
/// status and runtime directories, [`PIN_DIR`] and the cgroup's directory.
/// The sensor protects what is below a registered directory as well (to
/// 16 levels, within its mount), so the runtime directory covers the shared
/// and operators' socket directories and the sockets in them.
#[must_use]
pub fn service_paths(cfg: &Config, config: &Path, cgroup: &Path) -> Vec<PathBuf> {
    vec![
        config.to_owned(),
        cfg.state_dir.clone(),
        cfg.journal_dir(),
        cfg.probe_dir(),
        cfg.reports_dir(),
        cfg.status_dir.clone(),
        cfg.runtime_dir.clone(),
        PathBuf::from(PIN_DIR),
        cgroup.to_owned(),
    ]
}

/// Registers the service's own inodes ([`service_paths`], in the cgroup
/// [`own_cgroup`] names). The service calls it after the sensor's load,
/// before any run is enrolled, and keeps what it returns until it exits.
///
/// # Errors
///
/// The first registration that failed.
pub fn protect_service(
    sensor: &mut Sensor,
    cfg: &Config,
    config: &Path,
) -> Result<Vec<Protected>, GuardError> {
    let cgroup = own_cgroup()?;
    service_paths(cfg, config, &cgroup)
        .iter()
        .map(|p| protect(sensor, p))
        .collect()
}

/// Whether a service's start checks that its guard refuses a run each
/// protected path ([`Checks`]; bn-110p). A value of the code only: no flag,
/// configuration or environment sets it.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalCheck {
    /// The service's own start: always.
    Made,
    /// For a test's planted service whose sensor's guard refuses nothing on
    /// purpose; the check would refuse its start.
    Skipped,
}

/// The start's check that the guard refuses a run each protected path
/// (bn-110p).
///
/// The guard's entries are worked out in userspace ([`sensor_name`]); one
/// the sensor never matches refuses nothing, and nothing says so. So the
/// probe's workload, an enrolled task, attempts a use of each path, and the
/// service starts only when each attempt was refused by the guard.
///
/// Each path is opened for reading as root, before the drop, and the
/// attempt is made through that descriptor: by path, the service UID would
/// be stopped by the pin directory's mode, before the guard. The attempts
/// ([`attempt`]) read no byte of a file and change nothing.
///
/// It shows that each path is refused, by its own entry or by that of a
/// directory above it: the state directory's covers the journal, probe and
/// reports directories, so a wrong entry of one of those does not show.
#[derive(Debug)]
pub(crate) struct Checks {
    files: Vec<OwnedFd>,
    of: Vec<Checked>,
}

/// One path of a [`Checks`], as it was registered.
#[derive(Debug)]
struct Checked {
    path: PathBuf,
    dev: u64,
    ino: u64,
    what: What,
}

/// An attempt's outcome before it is made; otherwise 0 (it was let through)
/// or its errno.
pub(crate) const NOT_MADE: i32 = -1;

impl Checks {
    /// No path to check ([`RefusalCheck::Skipped`]).
    pub(crate) const fn none() -> Self {
        Self {
            files: Vec::new(),
            of: Vec::new(),
        }
    }

    /// Opens each of `held` for reading, by its path: what the path names
    /// now, not what was registered.
    ///
    /// # Errors
    ///
    /// The first that cannot be opened: it cannot be checked.
    pub(crate) fn open(held: &[Protected]) -> Result<Self, GuardError> {
        let mut c = Self::none();
        for p in held {
            // O_NONBLOCK: a pipe put in its place does not hold the start.
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(
                    libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOATIME | libc::O_CLOEXEC,
                )
                .open(&p.path)
                .map_err(|e| {
                    GuardError(format!(
                        "cannot check that the guard refuses a run {}: open it for reading: {e}. The service does not start",
                        p.path.display()
                    ))
                })?;
            c.files.push(f.into());
            c.of.push(Checked {
                path: p.path.clone(),
                dev: p.dev,
                ino: p.ino,
                what: p.what,
            });
        }
        Ok(c)
    }

    /// How many paths are checked.
    pub(crate) const fn len(&self) -> usize {
        self.of.len()
    }

    /// The descriptors, each with what it was registered as, for
    /// [`attempt`]; none once [closed](Self::close).
    pub(crate) fn raw(&self) -> Vec<(RawFd, What)> {
        self.files
            .iter()
            .zip(&self.of)
            .map(|(f, c)| (f.as_raw_fd(), c.what))
            .collect()
    }

    /// Closes the descriptors: the probe's workload has its own.
    pub(crate) fn close(&mut self) {
        self.files = Vec::new();
    }

    /// Whether the guard refused every attempt: `got` their outcomes, in
    /// order, and `counted` how much the guard's count of
    /// `guard_file_permission` rose meanwhile. The guard counts only what
    /// it refuses itself, so a refusal it did not count is another security
    /// module's, and says nothing of the guard.
    ///
    /// # Errors
    ///
    /// Every path that is not refused, and apart from them every one of
    /// which it cannot be told.
    pub(crate) fn verdict(&self, got: &[i32], counted: u64) -> Result<(), String> {
        let named = |c: &Checked| {
            format!(
                "{} (registered as device {:#x}, inode {})",
                c.path.display(),
                c.dev,
                c.ino
            )
        };
        let outcome = |i: usize| got.get(i).copied().unwrap_or(NOT_MADE);
        let mut through = Vec::new();
        let mut unknown = Vec::new();
        let mut refused = 0_u64;
        for (i, c) in self.of.iter().enumerate() {
            match outcome(i) {
                0 => through.push(c),
                libc::EPERM => refused += 1,
                NOT_MADE => unknown.push(format!("{}: no attempt was made", named(c))),
                e => unknown.push(format!(
                    "{}: the attempt gave \"{}\", not the guard's refusal, so another security module may have refused it first",
                    named(c),
                    io::Error::from_raw_os_error(e)
                )),
            }
        }
        let mut said = Vec::new();
        if !through.is_empty() {
            let all: Vec<String> = through.iter().map(|c| named(c)).collect();
            said.push(format!(
                "the guard does not refuse a run {}: what was registered is not what the sensor sees there, so a run would not be kept from it. The service does not start. {}.",
                all.join(", "),
                remedy(&through)
            ));
        }
        if counted < refused {
            unknown.push(format!(
                "{refused} attempts were refused and the guard counted {counted}, so another security module may have refused them first"
            ));
        }
        if !unknown.is_empty() {
            said.push(format!(
                "cannot check that the guard refuses a run the service's own files: {}. The service does not start.",
                unknown.join("; ")
            ));
        }
        if said.is_empty() {
            Ok(())
        } else {
            Err(said.join(" "))
        }
    }
}

/// What an operator can do about the paths `through`, which the guard does
/// not refuse.
fn remedy(through: &[&Checked]) -> String {
    let fixed = |c: &Checked| c.path == Path::new(PIN_DIR) || c.path.starts_with(CGROUP_ROOT);
    let mut say = Vec::new();
    if through.iter().any(|c| c.what == What::File) {
        say.push(
            "Write the configuration anew (cp it to a new file, mv that over it) and start again",
        );
    }
    if through.iter().any(|c| c.what == What::Dir && !fixed(c)) {
        say.push("Put the directory on another filesystem (state_dir, status_dir and runtime_dir in the configuration)");
    }
    if through.iter().any(|c| fixed(c)) {
        say.push("Report this, with the kernel's version: the pins' and the cgroup's place cannot be changed");
    }
    say.join(". ")
}

/// Attempts to use the protected file open for reading at `fd`: 0 when it
/// was let through, else the errno. A file is read for no byte, a directory
/// listed into a buffer that is dropped: the kernel asks `file_permission`
/// before either reaches the filesystem. A directory is not `read(2)`: some
/// filesystems' directories have no such operation, and the kernel then
/// refuses before it asks.
///
/// Makes one system call and allocates nothing: for a forked child.
pub(crate) fn attempt(fd: RawFd, what: What) -> i32 {
    // Room for the longest name, so that a listing let through is no error.
    let mut buf = [0_u64; 64];
    // SAFETY: a read of no byte, or a listing into a live buffer of the
    // size given; a bad descriptor gives EBADF.
    let r = unsafe {
        match what {
            What::File => libc::syscall(libc::SYS_read, fd, buf.as_mut_ptr(), 0_usize),
            What::Dir => libc::syscall(
                libc::SYS_getdents64,
                fd,
                buf.as_mut_ptr(),
                std::mem::size_of_val(&buf),
            ),
        }
    };
    if r >= 0 {
        0
    } else {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(NOT_MADE)
    }
}

/// The guard's refusal counts, in [`COUNTERS`] order, read from the
/// `guard_counts` map pinned in `pin_dir`.
///
/// # Errors
///
/// When the pin cannot be opened or a slot read.
pub fn counts(pin_dir: &Path) -> io::Result<[u64; COUNTERS.len()]> {
    let pin = pin_dir.join("map-guard_counts");
    let data =
        MapData::from_pin(&pin).map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?;
    let map = Map::from_map_data(data)
        .map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?;
    let a: Array<MapData, u64> =
        Array::try_from(map).map_err(|e| io::Error::other(format!("{}: {e}", pin.display())))?;
    let mut out = [0; COUNTERS.len()];
    for (i, v) in (0_u32..).zip(out.iter_mut()) {
        *v = a
            .get(&i, 0)
            .map_err(|e| io::Error::other(format!("{} slot {i}: {e}", pin.display())))?;
    }
    Ok(out)
}

#[cfg(test)]
#[path = "guard_tests.rs"]
mod tests;
