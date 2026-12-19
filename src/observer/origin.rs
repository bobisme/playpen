//! Run origin in the sensor's task storage: enrollment of a run's root,
//! lookup by pidfd, and the per-run counters (docs/sandbox-plan.md 8.2,
//! 14.13, 14.14, 14.17; bn-6awx).
//!
//! The sensor keeps each run task's [`Origin`] in a BPF task-storage map,
//! `origin`. The service enrolls a run's root: it writes the root's origin
//! through the root's pidfd ([`Origins::enroll`]), with the map descriptor
//! it kept after the load (14.17, privilege model). From then on the
//! sensor's `lsm/task_alloc` copies the origin to every task the root and
//! its descendants create, or refuses the task with `ENOMEM` when the
//! storage or the live-lineage entry cannot be had, so a run task without
//! origin is never created.
//!
//! Births: the sensor numbers the tasks it propagates to from 1 in a load;
//! a root's birth is [`ROOT_BIRTH`] with the root's pidfs inode, which the
//! kernel never reuses in a boot (14.13), so the two never meet.
//!
//! [`RunCounters`] are the run's counters outside the ring (S08): the
//! sequence counter every record of the run takes a number from before its
//! ring reservation, the live count, and the losses: failed reservations,
//! refused tasks (no lineage entry, no storage) and missed second stages.

use std::fmt;
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::SeqCst;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aya::maps::Map;

use super::load::Sensor;

/// Run numbers are `1..MAX_RUN`; 0 is "no run" (`MAXRUN` in the sensor).
pub const MAX_RUN: u64 = 1024;

/// The bit that marks a root's birth: a root's birth is this bit with its
/// pidfs inode.
pub const ROOT_BIRTH: u64 = 1 << 63;

/// The live-lineage map's entries: the most live tasks the sensor has
/// propagated an origin to, every run on the host together. The next task
/// is refused with `ENOMEM` (`LINEAGE_ENTRIES` in the sensor).
pub const LINEAGE_ENTRIES: u32 = 65_536;

/// [`Origin::flags`]: enrolled by the service, not created by a run task.
pub const O_ROOT: u32 = 2;
/// [`Origin::flags`]: the second stage ran for this task.
pub const O_STAGE2: u32 = 4;
/// [`Origin::flags`]: counted in its run's live count.
pub const O_COUNTED: u32 = 8;
/// [`Origin::flags`]: of a run enrolled with a policy (`ENROLL`).
///
/// The service installed the policy in the sensor before the enrollment; the sensor passes
/// it to every task the run makes and refuses such a task every file
/// mapping while its run's slot has no policy (bn-314v).
pub const O_POLICY: u32 = 0x10;
/// [`Origin::flags`]: a thread of a run's registered helper (bn-285i), with
/// `run` 0, `birth` the run's slot and `pidfs` the helper leader's pidfs
/// inode. No program that judges run tasks takes it for one.
pub const O_HELPER: u32 = 0x20;

/// `struct helper` of the sensor: a run's registered helper, at the run's
/// slot of the `helpers` map (bn-285i).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HelperEntry {
    /// The run's claim when the helper was registered: its root's pidfs
    /// inode. A helper of an earlier run of the slot writes nothing.
    pub root: u64,
    /// The ledger's directory: its superblock's device
    /// ([`super::journal::sensor_device`]).
    pub dev: u64,
    /// The ledger's directory: its inode.
    pub ino: u64,
    /// Nonzero once the run's broker authority is revoked: the sensor
    /// refuses the helper's every write in the directory.
    pub revoked: u64,
    /// The helper's writes the sensor has matched to the directory, refused
    /// or not: nonzero once the kernel has seen the directory named.
    pub matched: u64,
    /// The registered broker's leader's pidfs inode (bn-2nnh): a task
    /// whose helper mark names another leader is not this entry's helper,
    /// so a broker left marked by a refused registration neither writes
    /// records nor counts tasks against a later run of the slot.
    pub leader: u64,
}

const _: () = assert!(std::mem::size_of::<HelperEntry>() == 48);

/// `struct origin` of the sensor: one task's origin.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Origin {
    /// The run.
    pub run: u64,
    /// The task's birth: from the sensor's count, or [`ROOT_BIRTH`] with
    /// the pidfs inode for a root.
    pub birth: u64,
    /// The creator's birth; 0 for a root.
    pub parent_birth: u64,
    /// The task's pidfs inode, set by the second stage (by enrollment for a
    /// root); for a task the second stage missed, set when it exits; 0
    /// until then.
    pub pidfs: u64,
    /// `O_*` flags.
    pub flags: u32,
    /// The sensor's pending-send mark (`pend`, bn-sfo4): set by
    /// `lsm/socket_sendmsg` for a send it let through as hooked, cleared by
    /// the hooked function's entry; 0 at enrollment.
    pend: u32,
}

/// `struct rcnt` of the sensor: one run's counters.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunCounters {
    /// The last sequence number given to a record of the run.
    pub seq: u64,
    /// Live tasks of the run: its root, from enrollment, and every task
    /// created with its origin, until each is freed.
    pub live: u64,
    /// Records lost because the ring had no room.
    pub loss_reserve: u64,
    /// Tasks refused because the lineage map had no entry for them.
    pub loss_insert: u64,
    /// Tasks freed without their second stage.
    pub stage2_missed: u64,
    /// Tasks refused because their task storage could not be had.
    pub refuse_storage: u64,
    /// Writes of the run's registered helper in its ledger's directory that
    /// `lsm/file_permission` let through (bn-285i): each should be a
    /// `K_HELPER_WRITE` record of the run.
    pub helper_writes: u64,
    /// Live tasks the run's registered helper made after its registration
    /// (its threads and children, `O_HELPER_LIVE`, bn-2nnh), until each is
    /// freed. The helper's own threads, marked at registration, are its
    /// leader's, whose pidfd the service waits on. Like [`Self::live`], it
    /// must be 0 for the run to close, its slot to be given back, and a
    /// root to be enrolled in the slot (docs/sandbox-plan.md 14.35). The low
    /// half of the sensor's 64-bit `helper_live` word.
    pub helper_live: u32,
    /// The slot's helper generation (bn-2183): the high half of the word,
    /// which [`Origins::release`] steps after it deletes the claim. The
    /// sensor counts a helper's task by a compare-and-exchange of the whole
    /// word from a value it read before its test of the claim, so a count
    /// whose test passed before a release either lands before the step,
    /// or finds the word changed and tests the claim again.
    pub helper_gen: u32,
}

// The sensor's word is one little-endian u64: count low, generation high.
#[cfg(not(target_endian = "little"))]
compile_error!("RunCounters splits the sensor's helper_live word as little-endian");

const _: () = assert!(std::mem::size_of::<RunCounters>() == 64);

// SAFETY: plain integers, repr(C), no padding bytes.
unsafe impl aya::Pod for RunCounters {}

const _: () = assert!(std::mem::size_of::<Origin>() == 40);
const _: () = assert!(std::mem::size_of::<RunCounters>() == 64);

/// A root just enrolled: the one owner of its run's claim.
///
/// It is neither `Clone` nor `Copy`, its fields are private, and
/// [`Origins::release`] takes it by value, so a claim is given back at most
/// once, by the enrollment that took it. A second release of one
/// enrollment does not compile:
///
/// ```compile_fail,E0382
/// use playpen::observer::origin::{Enrolled, Origins};
/// fn twice(origins: &Origins, enrolled: Enrolled) {
///     let _ = origins.release(enrolled);
///     let _ = origins.release(enrolled);
/// }
/// ```
///
/// Nor does a copy made from its fields:
///
/// ```compile_fail,E0451
/// use playpen::observer::origin::{Enrolled, Origins};
/// fn forge(origins: &Origins, enrolled: &Enrolled) {
///     let _ = origins.release(Enrolled { origin: *enrolled.origin(), counters: *enrolled.counters() });
/// }
/// ```
///
/// One release compiles:
///
/// ```
/// use playpen::observer::origin::{Enrolled, Origins};
/// fn once(origins: &Origins, enrolled: Enrolled) {
///     let _ = origins.release(enrolled);
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Enrolled {
    origin: Origin,
    counters: RunCounters,
}

impl Enrolled {
    /// The origin written into the root's task storage.
    #[must_use]
    pub const fn origin(&self) -> &Origin {
        &self.origin
    }

    /// The run's counters as enrollment left them (`live` 1). The run's
    /// records take sequence numbers above `seq`.
    #[must_use]
    pub const fn counters(&self) -> &RunCounters {
        &self.counters
    }
}

/// A release that did not happen, with the enrollment, which still owns
/// the claim and can be released later.
#[derive(Debug)]
pub struct Unreleased {
    /// The enrollment, still owning its claim.
    pub enrolled: Enrolled,
    /// Why it was not released.
    pub error: EnrollError,
}

impl fmt::Display for Unreleased {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "run {} was not released: {}",
            self.enrolled.origin.run, self.error
        )
    }
}

impl std::error::Error for Unreleased {}

/// Why an [`Origins`] handle was not made.
#[derive(Debug)]
pub enum OriginsError {
    /// Another handle on this sensor holds the lock on its pin directory,
    /// in this process or another.
    Held(PathBuf),
    /// The pin directory could not be opened or locked.
    Lock {
        /// The pin directory.
        dir: PathBuf,
        /// The error.
        error: io::Error,
    },
    /// A map is missing, of another type, or its descriptor could not be
    /// duplicated or read.
    Map(io::Error),
    /// The handle was made in another process: this one is a fork of it,
    /// which shares its lock and copied its enrollments. Only the process
    /// that made the handle enrolls, releases or takes a closure snapshot.
    /// The processes are told apart by their pidfs inodes: a PID number can
    /// be the same in a fork in another PID namespace.
    Forked {
        /// The process that made the handle.
        created: ProcessId,
        /// This process.
        now: ProcessId,
    },
    /// This process's own pidfd could not be opened or read, so whether it
    /// made the handle is not known.
    Identity(io::Error),
}

/// A process, by the pidfs inode of its `struct pid` (unique for the
/// boot), with its PID number in its own namespace for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId {
    /// The PID, in the process's own PID namespace.
    pub pid: u32,
    /// The pidfs device.
    pub dev: u64,
    /// The pidfs inode.
    pub ino: u64,
}

impl ProcessId {
    /// The calling process: `pidfd_open(getpid())`, `fstat`, close.
    ///
    /// # Errors
    ///
    /// [`OriginsError::Identity`] when the pidfd cannot be opened or read.
    pub fn current() -> Result<Self, OriginsError> {
        Self::open_current().map(|(_, id)| id)
    }

    /// The calling process's pidfd (close-on-exec, as `pidfd_open` always
    /// makes it) and its identity.
    fn open_current() -> Result<(OwnedFd, Self), OriginsError> {
        let pid = std::process::id();
        let raw = libc::pid_t::try_from(pid)
            .map_err(|_| OriginsError::Identity(io::Error::other(format!("PID {pid}"))))?;
        // SAFETY: pidfd_open takes a PID and flags and returns a new
        // descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, raw, 0_u32) };
        if fd < 0 {
            return Err(OriginsError::Identity(io::Error::last_os_error()));
        }
        let fd = i32::try_from(fd)
            .map_err(|_| OriginsError::Identity(io::Error::other("a pidfd above i32")))?;
        // SAFETY: fd is the descriptor pidfd_open just returned to us.
        let fd = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        let id = Self::of_pidfd(fd.as_fd(), pid)?;
        Ok((fd, id))
    }

    /// The identity of the pidfd `fd`, shown with `pid`.
    fn of_pidfd(fd: BorrowedFd<'_>, pid: u32) -> Result<Self, OriginsError> {
        let st =
            nix::sys::stat::fstat(fd).map_err(|e| OriginsError::Identity(io::Error::from(e)))?;
        Ok(Self {
            pid,
            dev: st.st_dev,
            ino: st.st_ino,
        })
    }
}

impl fmt::Display for ProcessId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "pidfs inode {} (device {:#x}, PID {} in its namespace)",
            self.ino, self.dev, self.pid
        )
    }
}

impl fmt::Display for OriginsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Held(dir) => write!(
                f,
                "another enrollment handle holds the sensor pinned in {}; one is allowed",
                dir.display()
            ),
            Self::Lock { dir, error } => {
                write!(
                    f,
                    "cannot lock the pin directory {}: {error}",
                    dir.display()
                )
            }
            Self::Map(e) => write!(f, "the sensor's maps: {e}"),
            Self::Forked { created, now } => write!(
                f,
                "the enrollment handle was made by the process of {created}; this process, of {now}, is another (a fork) and may not use it"
            ),
            Self::Identity(e) => write!(f, "this process's pidfd: {e}"),
        }
    }
}

impl std::error::Error for OriginsError {}

/// Why a root was not enrolled.
#[derive(Debug)]
pub enum EnrollError {
    /// The run number is not in `1..MAX_RUN`.
    Run(u64),
    /// The descriptor is not a pidfd whose inode could be read.
    Pidfd(io::Error),
    /// Another enrollment holds the run's slot: it was claimed and not
    /// released ([`Origins::release`]).
    RunClaimed(u64),
    /// The run still has live tasks: its slot is in use.
    RunLive {
        /// The run.
        run: u64,
        /// Its live count.
        live: u64,
    },
    /// Tasks its registered helper made still live (bn-2nnh): its slot is
    /// in use.
    HelperLive {
        /// The run.
        run: u64,
        /// Its helper's live count ([`RunCounters::helper_live`]).
        tasks: u32,
    },
    /// The run's claim or counters could not be read or written.
    Counters(io::Error),
    /// The root's origin could not be written: it has one already
    /// (`EEXIST`), it has exited (`ENOENT`), or the kernel refused.
    Origin(io::Error),
    /// The handle cannot be used here: [`OriginsError::Forked`].
    Handle(OriginsError),
}

impl fmt::Display for EnrollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run(run) => write!(f, "run {run} is not in 1..{MAX_RUN}"),
            Self::Pidfd(e) => write!(f, "the root's pidfd cannot be read: {e}"),
            Self::RunClaimed(run) => write!(f, "run {run} is claimed by another enrollment"),
            Self::RunLive { run, live } => {
                write!(f, "run {run} has {live} live tasks; its slot is in use")
            }
            Self::HelperLive { run, tasks } => write!(
                f,
                "run {run}'s helper has {tasks} live tasks; its slot is in use"
            ),
            Self::Counters(e) => write!(f, "the run's counters: {e}"),
            Self::Origin(e) => write!(f, "the root's origin was not written: {e}"),
            Self::Handle(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for EnrollError {}

/// The sensor's origin, counter and run-claim maps, by descriptors of
/// their own: they stay usable after the load's root privilege is dropped.
///
/// A run's slot is claimed by inserting the run into the sensor's `runs`
/// map with `BPF_NOEXIST`, which the kernel does atomically under the
/// map's bucket lock. The claim is shared by every handle on the map, in
/// any process, so two enrollments into one run cannot both proceed, and
/// only the holder of a claim writes that run's live count from userspace
/// or gives the claim back.
///
/// Only one handle exists per sensor: [`Origins::of`] takes an exclusive
/// `flock` on the sensor's pin directory, held for the handle's life, and
/// refuses when another handle, in any process, holds it. Within the
/// handle, enrollments and releases run one at a time. So a claim's owner
/// is one [`Enrolled`] value of one handle, and nothing can come between a
/// release's ownership check and its delete; the `BPF_NOEXIST` claim stays
/// as a second line of defence.
///
/// A fork shares the lock (it follows the open file description) and copies
/// the handle and its enrollments, so the handle is bound to the process
/// that made it, by its pidfs inode, not its PID number, which a fork into
/// another PID namespace can share: in any other, [`Origins::enroll`], [`Origins::release`]
/// and [`Origins::closure`] return [`OriginsError::Forked`] before they
/// touch a map or take the handle's mutex, which a fork may have copied
/// locked. The locked descriptor is close-on-exec, so an exec'd program
/// does not inherit the lock either.
#[derive(Debug)]
pub struct Origins {
    origin: OwnedFd,
    counters: OwnedFd,
    runs: OwnedFd,
    /// The sensor's `helpers` map (bn-285i).
    helpers: OwnedFd,
    /// The pin directory, locked.
    _lock: OwnedFd,
    /// A pidfd of the process that made the handle, held open for the
    /// handle's life. It holds a reference to the creator's `struct pid`,
    /// and pidfs ties an inode number to that `struct pid`, so while any
    /// copy of this descriptor is open (this handle, or a fork's inherited
    /// copy of it) the creator's inode is not free to be given to another
    /// process, whatever the allocator does with freed numbers; a fork with
    /// a copy of the handle cannot have it. It is close-on-exec, as
    /// `pidfd_open` makes every pidfd.
    creator_fd: OwnedFd,
    /// The creator's identity when the handle was made, for messages.
    creator: ProcessId,
    /// The `rc` map's values, mapped shared (bn-2183): the release steps a
    /// slot's helper generation here, with an atomic add, and an enrollment
    /// sets the live count here, by a compare-and-exchange (bn-36lh).
    counter_words: CounterWords,
    /// The waits for the sensor's programs in flight that disarms ask for
    /// (bn-36lh), on a thread of their own.
    waiter: Arc<Waiter>,
    serial: Mutex<()>,
}

impl Drop for Origins {
    fn drop(&mut self) {
        let mut s = self.waiter.state();
        s.closing = true;
        drop(s);
        self.waiter.cv.notify_all();
    }
}

/// A wait for every non-sleepable BPF program running on the host to
/// return (bn-36lh): an array of maps the service makes for itself, one
/// entry, and the map it puts there. The kernel's update of an
/// array-of-maps entry from userspace returns only after an RCU grace
/// period (`maybe_wait_bpf_programs`, kernel/bpf/syscall.c, as
/// `synchronize_rcu_expedited` today): "so that userspace, when we return
/// to it, knows that all non-sleepable programs that could be running use
/// the new map value". Every program of the sensor that tests a helper's
/// claim is non-sleepable (`lsm/`, `kretprobe/` sessions), and runs inside
/// an RCU read-side section, so each one that began before
/// [`Quiesce::wait`] has returned when it returns. The maps are made at
/// [`Origins::of`], while the service may still make maps; the update
/// needs only their descriptors. No program uses them.
#[derive(Debug)]
struct Quiesce {
    outer: OwnedFd,
    inner: OwnedFd,
}

/// `BPF_MAP_CREATE`'s part of `union bpf_attr`, up to the name.
#[repr(C)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_TYPE_ARRAY: u32 = 2;
const BPF_MAP_TYPE_ARRAY_OF_MAPS: u32 = 12;

impl Quiesce {
    fn new() -> io::Result<Self> {
        let create = |map_type: u32, inner_map_fd: u32, name: &[u8]| -> io::Result<OwnedFd> {
            let mut map_name = [0_u8; 16];
            map_name[..name.len()].copy_from_slice(name);
            let attr = MapCreateAttr {
                map_type,
                key_size: 4,
                value_size: 4,
                max_entries: 1,
                map_flags: 0,
                inner_map_fd,
                numa_node: 0,
                map_name,
            };
            // SAFETY: BPF_MAP_CREATE with an attribute of the size passed;
            // it returns a new descriptor (close-on-exec) or -1.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    BPF_MAP_CREATE,
                    std::ptr::from_ref(&attr),
                    std::mem::size_of::<MapCreateAttr>(),
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = i32::try_from(r).map_err(|_| io::Error::other("a descriptor above i32"))?;
            // SAFETY: a new descriptor this process owns.
            Ok(unsafe { OwnedFd::from_raw_fd(fd) })
        };
        let inner = create(BPF_MAP_TYPE_ARRAY, 0, b"pp_quiesce_in")?;
        let inner_fd =
            u32::try_from(inner.as_raw_fd()).map_err(|_| io::Error::other("a bad descriptor"))?;
        let outer = create(BPF_MAP_TYPE_ARRAY_OF_MAPS, inner_fd, b"pp_quiesce")?;
        Ok(Self { outer, inner })
    }

    /// Returns once every non-sleepable BPF program that was running when
    /// it was called has returned.
    fn wait(&self) -> io::Result<()> {
        let fd = u32::try_from(self.inner.as_raw_fd())
            .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
        map_update(self.outer.as_fd(), &0_u32, &fd, BPF_ANY)
    }
}

/// How long the waiter waits before it tries a failed wait again.
const WAIT_RETRY: Duration = Duration::from_millis(100);

/// Where a disarm's wait for the programs in flight is
/// ([`Origins::disarmed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disarm {
    /// A wait that began after the disarm's clear has returned: every
    /// program that passed the claim's test before the clear has made its
    /// add.
    Done,
    /// Not yet.
    Waiting,
    /// The last wait, which served this ticket, failed with this error
    /// number; the waiter tries again ([`WAIT_RETRY`]). A ticket asked after
    /// that wait began reads [`Disarm::Waiting`] until a wait that serves it
    /// returns or fails (bn-1614).
    Failed(i32),
}

/// A test hook of the waiter (`#[doc(hidden)]` setters on [`Origins`]).
type Fault = Box<dyn Fn() -> bool + Send + Sync>;
/// A test seam of the waiter, run after each wait that returned.
type Seam = Box<dyn FnMut() + Send>;

impl WaitState {
    /// The error of the last wait, when it served `ticket`.
    fn failed_for(&self, ticket: u64) -> Option<i32> {
        self.failed
            .and_then(|(e, upto)| (ticket <= upto).then_some(e))
    }
}

/// What the waiter has been asked and has done. Tickets are numbered from
/// 1: a disarm takes `asked + 1` once its clear is made, and is done once
/// `done` reaches it.
#[derive(Debug, Default)]
struct WaitState {
    asked: u64,
    done: u64,
    /// The last wait's error number and the last ticket it served (the
    /// `asked` it began with), cleared by a wait that returns: a ticket
    /// above it was asked after that wait began, so the failure is not its
    /// own (bn-1614).
    failed: Option<(i32, u64)>,
    started: bool,
    closing: bool,
}

/// The waits that disarms ask for, made on a thread of their own
/// (bn-36lh), so that a long one holds neither the handle's mutex nor the
/// service's admission turn: a wait lasts until every program in flight
/// when it began has returned, and a refused operator's own broker may be
/// such a program, preempted. One wait serves every ticket asked before it
/// began.
///
/// The thread is made at the first ask, not with the handle: the service
/// drops its privileges with one thread (`service::drop_to`), and blocks its
/// stop signals with one thread (`service::block_stop_signals`). A thread
/// made after that inherits the blocked signals from the thread that makes
/// it (`pthread_create`), so a stop signal still waits for the serving loop.
/// It makes no system call but the wait's and the futex's, and allocates
/// nothing but in a test's seam.
struct Waiter {
    quiesce: Quiesce,
    state: Mutex<WaitState>,
    cv: Condvar,
    fault: Mutex<Option<Fault>>,
    spawn_fault: Mutex<Option<Fault>>,
    seam: Mutex<Option<Seam>>,
}

impl fmt::Debug for Waiter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Waiter")
            .field("quiesce", &self.quiesce)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl Waiter {
    fn state(&self) -> MutexGuard<'_, WaitState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A ticket for a wait that begins after this call; makes the thread
    /// at the first.
    fn ask(self: &Arc<Self>) -> io::Result<u64> {
        let mut s = self.state();
        if !s.started {
            let refused = self
                .spawn_fault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|f| f());
            if refused {
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
            let w = Arc::clone(self);
            std::thread::Builder::new()
                .name("pp-disarm-wait".to_owned())
                .spawn(move || w.serve())?;
            s.started = true;
        }
        s.asked += 1;
        let ticket = s.asked;
        drop(s);
        self.cv.notify_all();
        Ok(ticket)
    }

    fn poll(&self, ticket: u64) -> Disarm {
        let s = self.state();
        if s.done >= ticket {
            Disarm::Done
        } else if let Some(e) = s.failed_for(ticket) {
            Disarm::Failed(e)
        } else {
            Disarm::Waiting
        }
    }

    /// Blocks until `ticket` is done, or a wait fails.
    fn wait_for(&self, ticket: u64) -> io::Result<()> {
        let mut s = self.state();
        loop {
            if s.done >= ticket {
                return Ok(());
            }
            if let Some(e) = s.failed_for(ticket) {
                return Err(io::Error::from_raw_os_error(e));
            }
            s = self.cv.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The thread: each wait serves every ticket asked before it began.
    fn serve(&self) {
        loop {
            let target = {
                let mut s = self.state();
                while !s.closing && s.asked == s.done {
                    s = self.cv.wait(s).unwrap_or_else(PoisonError::into_inner);
                }
                if s.closing {
                    return;
                }
                s.asked
            };
            let faulted = self
                .fault
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
                .is_some_and(|f| f());
            let r = if faulted {
                Err(io::Error::from_raw_os_error(libc::EIO))
            } else {
                self.quiesce.wait()
            };
            if r.is_ok()
                && let Some(seam) = self
                    .seam
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .as_mut()
            {
                seam();
            }
            let mut s = self.state();
            match r {
                Ok(()) => {
                    s.done = s.done.max(target);
                    s.failed = None;
                }
                Err(e) => s.failed = Some((e.raw_os_error().unwrap_or(libc::EIO), target)),
            }
            let failed = s.failed.is_some();
            drop(s);
            self.cv.notify_all();
            if failed {
                let s = self.state();
                if !s.closing {
                    drop(
                        self.cv
                            .wait_timeout(s, WAIT_RETRY)
                            .unwrap_or_else(PoisonError::into_inner),
                    );
                }
            }
        }
    }
}

/// The sensor's `rc` array (`BPF_F_MMAPABLE`), mapped read-write. Only two
/// words of a slot are ever written through it, each by an atomic: the
/// `helper_live` word, by an add, and the `live` word, by a
/// compare-and-exchange (bn-36lh).
#[derive(Debug)]
struct CounterWords {
    ptr: std::ptr::NonNull<libc::c_void>,
    len: usize,
}

// SAFETY: the mapping is shared memory the kernel and the sensor's
// programs write atomically; this handle only reads and adds through
// atomics, from any thread.
unsafe impl Send for CounterWords {}
// SAFETY: as for Send: every access is atomic.
unsafe impl Sync for CounterWords {}

impl CounterWords {
    fn map(fd: BorrowedFd<'_>) -> io::Result<Self> {
        let len = usize::try_from(MAX_RUN).map_err(|_| io::Error::other("MAX_RUN"))?
            * std::mem::size_of::<RunCounters>();
        // SAFETY: a new shared mapping of the array's values; the kernel
        // checks the length against the map and that it is mappable.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let ptr = std::ptr::NonNull::new(ptr).ok_or_else(|| io::Error::other("mmap gave null"))?;
        Ok(Self { ptr, len })
    }

    /// The `helper_live` word of slot `key`.
    fn helper_word(&self, key: u32) -> &std::sync::atomic::AtomicU64 {
        self.word(key, std::mem::offset_of!(RunCounters, helper_live))
    }

    /// The `live` word of slot `key`.
    fn live_word(&self, key: u32) -> &std::sync::atomic::AtomicU64 {
        self.word(key, std::mem::offset_of!(RunCounters, live))
    }

    /// The word at byte `offset` of slot `key`'s counters.
    fn word(&self, key: u32, offset: usize) -> &std::sync::atomic::AtomicU64 {
        const WORD: usize = std::mem::size_of::<u64>();
        const _: () = assert!(std::mem::offset_of!(RunCounters, helper_live) % WORD == 0);
        const _: () = assert!(std::mem::offset_of!(RunCounters, live) % WORD == 0);
        assert!(offset.is_multiple_of(WORD), "a word at offset {offset}");
        let at = usize::try_from(key).unwrap_or(usize::MAX) * std::mem::size_of::<RunCounters>()
            + offset;
        assert!(at + WORD <= self.len, "slot {key} is outside the counters");
        // SAFETY: inside the mapping, which lives as long as self; 8-byte
        // aligned (the mapping is page aligned, values are 64 bytes and
        // the word's offset is a multiple of 8); the sensor writes the word
        // only atomically.
        unsafe {
            &*self
                .ptr
                .as_ptr()
                .cast::<std::sync::atomic::AtomicU64>()
                .add(at / WORD)
        }
    }
}

impl Drop for CounterWords {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly the mapping made in map.
        unsafe { libc::munmap(self.ptr.as_ptr(), self.len) };
    }
}

impl Origins {
    /// The one enrollment handle of `sensor`: locks its pin directory and
    /// takes descriptors of its `origin`, `rc` and `runs` maps.
    ///
    /// # Errors
    ///
    /// [`OriginsError::Held`] while another handle on the sensor lives;
    /// [`OriginsError::Identity`], [`OriginsError::Lock`] or
    /// [`OriginsError::Map`] otherwise.
    pub fn of(sensor: &Sensor) -> Result<Self, OriginsError> {
        let (creator_fd, creator) = ProcessId::open_current()?;
        let lock = lock_dir(sensor.pin_dir())?;
        let missing = |what: &str| {
            OriginsError::Map(io::Error::new(io::ErrorKind::NotFound, what.to_owned()))
        };
        let dup = |fd: BorrowedFd<'_>| fd.try_clone_to_owned().map_err(OriginsError::Map);
        let origin = match sensor.ebpf().map("origin") {
            Some(Map::Unsupported(m)) => dup(m.fd().as_fd())?,
            _ => return Err(missing("no task storage map `origin` in the sensor")),
        };
        let counters = match sensor.ebpf().map("rc") {
            Some(Map::Array(m)) => dup(m.fd().as_fd())?,
            _ => return Err(missing("no array map `rc` in the sensor")),
        };
        let counter_words = CounterWords::map(counters.as_fd()).map_err(OriginsError::Map)?;
        let waiter = Arc::new(Waiter {
            quiesce: Quiesce::new().map_err(OriginsError::Map)?,
            state: Mutex::new(WaitState::default()),
            cv: Condvar::new(),
            fault: Mutex::new(None),
            spawn_fault: Mutex::new(None),
            seam: Mutex::new(None),
        });
        let runs = match sensor.ebpf().map("runs") {
            Some(Map::HashMap(m)) => dup(m.fd().as_fd())?,
            _ => return Err(missing("no hash map `runs` in the sensor")),
        };
        let helpers = match sensor.ebpf().map("helpers") {
            Some(Map::Array(m)) => dup(m.fd().as_fd())?,
            _ => return Err(missing("no array map `helpers` in the sensor")),
        };
        Ok(Self {
            origin,
            counters,
            runs,
            helpers,
            _lock: lock,
            creator_fd,
            creator,
            counter_words,
            waiter,
            serial: Mutex::new(()),
        })
    }

    /// `Ok` in the process that made the handle; [`OriginsError::Forked`]
    /// in a fork of it, or [`OriginsError::Identity`] when this process's
    /// pidfd cannot be read.
    fn in_own_process(&self) -> Result<(), OriginsError> {
        let held = ProcessId::of_pidfd(self.creator_fd.as_fd(), self.creator.pid)?;
        let now = ProcessId::current()?;
        if (now.dev, now.ino) == (held.dev, held.ino) {
            Ok(())
        } else {
            Err(OriginsError::Forked {
                created: self.creator,
                now,
            })
        }
    }

    /// Enrolls the process `root` (a pidfd) in `run`: claims the run's
    /// slot, sets its live count to 1 and writes the root's origin, which
    /// the root must not have yet. The root should not run until this
    /// returns (the launcher's parked child): a task it creates before has
    /// no origin. The slot stays claimed until [`Origins::release`].
    ///
    /// # Errors
    ///
    /// An [`EnrollError`]; [`EnrollError::Handle`] in a fork of the
    /// process that made the handle. A failure after the claim undoes only
    /// what this call did: the live count it set, then its own claim.
    pub fn enroll(&self, run: u64, root: BorrowedFd<'_>) -> Result<Enrolled, EnrollError> {
        self.enroll_with(run, root, 0)
    }

    /// [`Origins::enroll`], with `flags` (such as [`O_POLICY`]) in the root's
    /// origin beside [`O_ROOT`] and [`O_COUNTED`].
    ///
    /// # Errors
    ///
    /// As [`Origins::enroll`].
    pub fn enroll_with(
        &self,
        run: u64,
        root: BorrowedFd<'_>,
        flags: u32,
    ) -> Result<Enrolled, EnrollError> {
        self.in_own_process().map_err(EnrollError::Handle)?;
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        let key = u32::try_from(run)
            .ok()
            .filter(|_| run != 0 && run < MAX_RUN)
            .ok_or(EnrollError::Run(run))?;
        let pidfs = nix::sys::stat::fstat(root)
            .map_err(|e| EnrollError::Pidfd(e.into()))?
            .st_ino;
        if pidfs == 0 || pidfs & ROOT_BIRTH != 0 {
            return Err(EnrollError::Pidfd(io::Error::other(format!(
                "pidfs inode {pidfs} cannot make a root birth"
            ))));
        }
        match map_update(self.runs.as_fd(), &key, &pidfs, BPF_NOEXIST) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                return Err(EnrollError::RunClaimed(run));
            }
            Err(e) => return Err(EnrollError::Counters(e)),
        }
        // From here this call holds the claim: no other enrollment writes
        // the run's live count, and no task carries the run while it is 0.
        let unclaim = |err: EnrollError| {
            let _ = map_delete(self.runs.as_fd(), &key);
            err
        };
        let before = self
            .counters(run)
            .map_err(|e| unclaim(EnrollError::Counters(e)))?;
        if before.live != 0 {
            return Err(unclaim(EnrollError::RunLive {
                run,
                live: before.live,
            }));
        }
        // A task an earlier run's helper made still carries the slot's
        // helper mark (bn-2nnh): the slot is not free until it is gone.
        if before.helper_live != 0 {
            return Err(unclaim(EnrollError::HelperLive {
                run,
                tasks: before.helper_live,
            }));
        }
        // Only the live count is written, by a compare-and-exchange from
        // the 0 read above through the mapping (bn-36lh): an add the sensor
        // makes to another counter of the slot between the read and this
        // write is kept, where a write of the whole value would put back
        // what the read saw. No task of the run moves the count while it
        // is 0 and the claim is this call's.
        let live = self.counter_words.live_word(key);
        if let Err(now) = live.compare_exchange(0, 1, SeqCst, SeqCst) {
            return Err(unclaim(EnrollError::RunLive { run, live: now }));
        }
        let counters = RunCounters { live: 1, ..before };
        let origin = Origin {
            run,
            birth: ROOT_BIRTH | pidfs,
            parent_birth: 0,
            pidfs,
            flags: O_ROOT | O_COUNTED | flags,
            pend: 0,
        };
        let fd = root.as_raw_fd();
        if let Err(e) = map_update(self.origin.as_fd(), &fd, &origin, BPF_NOEXIST) {
            // No task carries the run, so the live count is still the 1
            // set above; put back the 0 this call found.
            let _ = live.compare_exchange(1, 0, SeqCst, SeqCst);
            return Err(unclaim(EnrollError::Origin(e)));
        }
        Ok(Enrolled { origin, counters })
    }

    /// Gives back the claim `enrolled` took on its run's slot, once the run
    /// has no live task, so a later enrollment can take the slot. It takes
    /// the enrollment by value: the claim is given back once, by its owner
    /// (see [`Enrolled`]).
    ///
    /// # Errors
    ///
    /// [`Unreleased`], which returns the enrollment, with
    /// [`EnrollError::RunLive`] while a task of the run lives,
    /// [`EnrollError::RunClaimed`] when the slot is not claimed by this
    /// enrollment, [`EnrollError::Counters`] when a map cannot be read, or
    /// [`EnrollError::Handle`] in a fork of the process that made the
    /// handle, where the claim is not touched.
    pub fn release(&self, enrolled: Enrolled) -> Result<(), Box<Unreleased>> {
        if let Err(e) = self.in_own_process() {
            return Err(Box::new(Unreleased {
                enrolled,
                error: EnrollError::Handle(e),
            }));
        }
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        self.release_claim(&enrolled, || {})
            .map_err(|error| Box::new(Unreleased { enrolled, error }))
    }

    /// [`Origins::release`], running `between` after the release deletes
    /// the claim and before it steps the slot's helper generation, with the
    /// handle's mutex held: a test seam, so a guest test can show that a
    /// helper's fork whose test of the claim follows the step finds the
    /// claim gone (bn-36lh, review finding 1 of bn-2183).
    ///
    /// # Errors
    ///
    /// As for [`Origins::release`].
    #[doc(hidden)]
    pub fn release_between(
        &self,
        enrolled: Enrolled,
        between: impl FnOnce(),
    ) -> Result<(), Box<Unreleased>> {
        if let Err(e) = self.in_own_process() {
            return Err(Box::new(Unreleased {
                enrolled,
                error: EnrollError::Handle(e),
            }));
        }
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        self.release_claim(&enrolled, between)
            .map_err(|error| Box::new(Unreleased { enrolled, error }))
    }

    fn release_claim(
        &self,
        enrolled: &Enrolled,
        between: impl FnOnce(),
    ) -> Result<(), EnrollError> {
        let run = enrolled.origin.run;
        let key = u32::try_from(run)
            .ok()
            .filter(|_| run != 0 && run < MAX_RUN)
            .ok_or(EnrollError::Run(run))?;
        let mut holder = 0_u64;
        match map_lookup(self.runs.as_fd(), &key, &mut holder) {
            Ok(()) if holder == enrolled.origin.pidfs => {}
            Ok(()) => return Err(EnrollError::RunClaimed(run)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                return Err(EnrollError::RunClaimed(run));
            }
            Err(e) => return Err(EnrollError::Counters(e)),
        }
        let c = self.counters(run).map_err(EnrollError::Counters)?;
        if c.live != 0 {
            return Err(EnrollError::RunLive { run, live: c.live });
        }
        if c.helper_live != 0 {
            return Err(EnrollError::HelperLive {
                run,
                tasks: c.helper_live,
            });
        }
        map_delete(self.runs.as_fd(), &key).map_err(EnrollError::Counters)?;
        between();
        // The claim is gone: step the slot's helper generation (bn-2183). A
        // helper's fork whose test of the claim passed before the delete
        // and that has not counted yet finds the word changed and tests the
        // claim again, so it counts against no later run of the slot. One
        // that counted after the read above and before this step is in the
        // count, which the next enrollment of the slot reads and refuses
        // until that task is freed. The delete comes first: a fork that
        // reads the word after the step tests the claim after the delete,
        // so it finds the claim gone; with the step first, a fork could
        // read the stepped word, pass the test before the delete, and count
        // on the next run (review finding 1 of bn-2183).
        self.counter_words
            .helper_word(key)
            .fetch_add(1 << 32, SeqCst);
        Ok(())
    }

    /// Disarms the helper of the run `enrolled` (bn-36lh), whose
    /// registration was refused, and blocks until the disarm is done:
    /// [`Origins::disarm_start`], then the wait for its ticket.
    ///
    /// # Errors
    ///
    /// As for [`Origins::disarm_start`]; [`OriginsError::Map`] when the
    /// wait fails.
    pub fn disarm_helper(&self, enrolled: &Enrolled) -> Result<(), OriginsError> {
        let ticket = self.disarm_start(enrolled)?;
        self.waiter.wait_for(ticket).map_err(OriginsError::Map)
    }

    /// Begins the disarm of the helper of the run `enrolled` (bn-36lh),
    /// whose registration was refused: with the handle's mutex held, clears
    /// the slot's helper entry if it names the run's claim and steps the
    /// slot's helper generation; then, without it, asks the waiter for a
    /// wait for every program of the sensor in flight ([`Quiesce`]), and
    /// returns its ticket, which [`Origins::disarmed`] reads.
    ///
    /// A refused broker stays marked and running, its marks naming the
    /// slot. From the clear on, its threads pass no test of the claim
    /// (`helper_of`): they write no record, count no write and no task. A
    /// write, count or fork of the broker that passed the test before the
    /// clear has made its add to the slot's counters once the ticket is
    /// done: against the refused run, which still holds the slot, never
    /// against the slot's next run, whose enrollment reads the counters only
    /// after [`Origins::release`]. The clear comes before the ask: a wait
    /// that began before the clear would not wait for a program that passed
    /// the test after the wait began and before the clear. It is the clear
    /// and the wait that keep the next run's counters clean; the step only
    /// keeps a fork that read its word before the step from counting
    /// against the refused run, which would hold that run open. Admission
    /// keeps a refused registration's run, and so its slot, until its ticket
    /// is done.
    ///
    /// # Errors
    ///
    /// [`OriginsError::Forked`] in a fork of the process that made the
    /// handle; [`OriginsError::Map`] when the slot is not claimed by the
    /// run's root, a map cannot be read or written, or the waiter's thread
    /// cannot be made.
    pub fn disarm_start(&self, enrolled: &Enrolled) -> Result<u64, OriginsError> {
        self.in_own_process()?;
        let serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        let key = run_key(enrolled.origin.run).map_err(OriginsError::Map)?;
        let mut holder = 0_u64;
        map_lookup(self.runs.as_fd(), &key, &mut holder).map_err(OriginsError::Map)?;
        if holder != enrolled.origin.pidfs {
            return Err(OriginsError::Map(io::Error::other(format!(
                "slot {} is not claimed by the run's root",
                enrolled.origin.run
            ))));
        }
        let mut entry = HelperEntry::default();
        map_lookup(self.helpers.as_fd(), &key, &mut entry).map_err(OriginsError::Map)?;
        if entry.root == enrolled.origin.pidfs {
            map_update(self.helpers.as_fd(), &key, &HelperEntry::default(), BPF_ANY)
                .map_err(OriginsError::Map)?;
        }
        self.counter_words
            .helper_word(key)
            .fetch_add(1 << 32, SeqCst);
        drop(serial);
        self.waiter.ask().map_err(OriginsError::Map)
    }

    /// Where the disarm whose ticket is `ticket` ([`Origins::disarm_start`])
    /// is.
    #[must_use]
    pub fn disarmed(&self, ticket: u64) -> Disarm {
        self.waiter.poll(ticket)
    }

    /// A test hook (bn-36lh): while `fault` returns true, each of the
    /// waiter's waits fails with `EIO` before it is made. `None` removes it.
    #[doc(hidden)]
    pub fn fault_disarm_waits(&self, fault: Option<Box<dyn Fn() -> bool + Send + Sync>>) {
        *self
            .waiter
            .fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fault;
    }

    /// A test hook (bn-1614): while `fault` returns true, the waiter's
    /// thread is not made, and the ask fails with `EAGAIN`, as when
    /// `pthread_create` fails; the next ask tries again. `None` removes it.
    #[doc(hidden)]
    pub fn fault_waiter_spawns(&self, fault: Option<Box<dyn Fn() -> bool + Send + Sync>>) {
        *self
            .waiter
            .spawn_fault
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = fault;
    }

    /// A test seam (bn-36lh): `seam` runs on the waiter's thread after each
    /// wait returns, before the tickets it serves are done. `None` removes
    /// it.
    #[doc(hidden)]
    pub fn after_disarm_waits(&self, seam: Option<Box<dyn FnMut() + Send>>) {
        *self
            .waiter
            .seam
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = seam;
    }

    /// The origin of the task `pidfd` names (a process, or a thread with
    /// `PIDFD_THREAD`); `None` when it has none. A task that has exited has
    /// none either: a caller that needs "no run" must check that the task
    /// still lives after the lookup (8.2).
    ///
    /// # Errors
    ///
    /// Any lookup error but `ENOENT`.
    pub fn lookup(&self, pidfd: BorrowedFd<'_>) -> io::Result<Option<Origin>> {
        let fd = pidfd.as_raw_fd();
        let mut origin = Origin::default();
        match map_lookup(self.origin.as_fd(), &fd, &mut origin) {
            Ok(()) => Ok(Some(origin)),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Registers the helper of the run `enrolled` (bn-285i): its slot's
    /// entry in the sensor's `helpers` map, naming the run's claim and the
    /// ledger's directory `dir` (device as `stat` gives it, inode) and the
    /// broker's leader's pidfs inode `leader` (bn-2nnh), not revoked. The
    /// helper's threads are marked with
    /// [`Origins::mark_helper_thread`] after it.
    ///
    /// # Errors
    ///
    /// [`OriginsError::Forked`] in a fork of the process that made the
    /// handle, [`OriginsError::Map`] when the slot is not claimed by the
    /// run's root or the map cannot be written.
    pub fn set_helper(
        &self,
        enrolled: &Enrolled,
        dir: (u64, u64),
        leader: u64,
    ) -> Result<(), OriginsError> {
        self.in_own_process()?;
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        let key = run_key(enrolled.origin.run).map_err(OriginsError::Map)?;
        let mut holder = 0_u64;
        map_lookup(self.runs.as_fd(), &key, &mut holder).map_err(OriginsError::Map)?;
        if holder != enrolled.origin.pidfs {
            return Err(OriginsError::Map(io::Error::other(format!(
                "slot {} is not claimed by the run's root",
                enrolled.origin.run
            ))));
        }
        let entry = HelperEntry {
            root: enrolled.origin.pidfs,
            dev: dir.0,
            ino: dir.1,
            revoked: 0,
            matched: 0,
            leader,
        };
        map_update(self.helpers.as_fd(), &key, &entry, BPF_ANY).map_err(OriginsError::Map)
    }

    /// Marks the task `thread` (a `PIDFD_THREAD` pidfd, or a process's) as a
    /// thread of the helper of slot `run`, whose leader has pidfs inode
    /// `leader`: from here its writes in the ledger's directory are the
    /// run's evidence, and the threads it makes are marked too. A task
    /// that already has an origin, or a mark of another helper, is
    /// refused; one marked for this helper already is `Ok(false)`.
    ///
    /// # Errors
    ///
    /// [`OriginsError::Forked`] in a fork of the process that made the
    /// handle; [`OriginsError::Map`] when the storage cannot be written,
    /// or the task has an origin or another mark (`EEXIST`).
    pub fn mark_helper_thread(
        &self,
        run: u64,
        leader: u64,
        thread: BorrowedFd<'_>,
    ) -> Result<bool, OriginsError> {
        self.in_own_process()?;
        run_key(run).map_err(OriginsError::Map)?;
        let mark = Origin {
            run: 0,
            birth: run,
            parent_birth: 0,
            pidfs: leader,
            flags: O_HELPER,
            pend: 0,
        };
        let fd = thread.as_raw_fd();
        match map_update(self.origin.as_fd(), &fd, &mark, BPF_NOEXIST) {
            Ok(()) => Ok(true),
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {
                let mut now = Origin::default();
                map_lookup(self.origin.as_fd(), &fd, &mut now).map_err(OriginsError::Map)?;
                if now == mark {
                    Ok(false)
                } else {
                    Err(OriginsError::Map(e))
                }
            }
            Err(e) => Err(OriginsError::Map(e)),
        }
    }

    /// The handle by which the response revokes the broker authority of
    /// the run `enrolled` (bn-285i): its own descriptor of the sensor's
    /// `helpers` map, the run's slot and claim.
    ///
    /// # Errors
    ///
    /// When the map's descriptor cannot be duplicated.
    pub fn helper_handle(&self, enrolled: &Enrolled) -> io::Result<HelperHandle> {
        Ok(HelperHandle {
            helpers: self.helpers.try_clone()?,
            run: enrolled.origin.run,
            root: enrolled.origin.pidfs,
        })
    }

    /// The helper entry of slot `run`, as the sensor holds it.
    ///
    /// # Errors
    ///
    /// When `run` is out of range or the map cannot be read.
    pub fn helper_entry(&self, run: u64) -> io::Result<HelperEntry> {
        let key = run_key(run)?;
        let mut entry = HelperEntry::default();
        map_lookup(self.helpers.as_fd(), &key, &mut entry)?;
        Ok(entry)
    }

    /// The closure snapshot of the run `enrolled` holds: its counters once
    /// the run has no live task, or `None` while it has one.
    ///
    /// It runs under the handle's mutex, so no enrollment or release of
    /// the handle comes between its reads. It reads the counters; when that
    /// read shows a live count of 0 it reads them again, and returns the
    /// second read only when it also shows 0 and the run's claim still
    /// holds this enrollment's root. One lookup copies the 64-byte value
    /// without a lock, so it can pair a live count of 0 with a sequence
    /// counter or a loss count from before the last task's final writes;
    /// every write a task makes comes before its live decrement, so the
    /// second read holds all of them, and the claim check shows the slot
    /// was not given to another enrollment.
    ///
    /// # Errors
    ///
    /// [`OriginsError::Forked`] in a fork of the process that made the
    /// handle; [`OriginsError::Map`] when a map cannot be read.
    pub fn closure(&self, enrolled: &Enrolled) -> Result<Option<RunCounters>, OriginsError> {
        self.closure_between(enrolled, || {})
    }

    /// [`Origins::closure`] of slot `run` whose claim is held by the root
    /// with pidfs inode `holder`, for a closer that keeps the claim from a
    /// registration rather than the [`Enrolled`] (the collector after a
    /// restart, bn-2g38).
    ///
    /// # Errors
    ///
    /// As for [`Origins::closure`].
    pub fn closure_of(&self, run: u64, holder: u64) -> Result<Option<RunCounters>, OriginsError> {
        self.fence(run, holder, || {})
    }

    /// [`Origins::closure`], running `between` after the read that showed a
    /// live count of 0 and before the second read, with the handle's mutex
    /// held: a test seam, so a guest test can show which read is returned,
    /// that the second read and the claim are checked, and that an
    /// enrollment waits for the snapshot.
    ///
    /// # Errors
    ///
    /// As for [`Origins::closure`].
    #[doc(hidden)]
    pub fn closure_between(
        &self,
        enrolled: &Enrolled,
        between: impl FnOnce(),
    ) -> Result<Option<RunCounters>, OriginsError> {
        self.fence(enrolled.origin.run, enrolled.origin.pidfs, between)
    }

    fn fence(
        &self,
        run: u64,
        holder_pidfs: u64,
        between: impl FnOnce(),
    ) -> Result<Option<RunCounters>, OriginsError> {
        self.in_own_process()?;
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        // A task of the run, or one its helper made (bn-2nnh), may still
        // write a record numbered in the run's sequence.
        let busy = |c: &RunCounters| c.live != 0 || c.helper_live != 0;
        if busy(&self.counters(run).map_err(OriginsError::Map)?) {
            return Ok(None);
        }
        between();
        let second = self.counters(run).map_err(OriginsError::Map)?;
        if busy(&second) {
            return Ok(None);
        }
        let key = run_key(run).map_err(OriginsError::Map)?;
        let mut holder = 0_u64;
        match map_lookup(self.runs.as_fd(), &key, &mut holder) {
            Ok(()) if holder == holder_pidfs => Ok(Some(second)),
            Ok(()) => Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
            Err(e) => Err(OriginsError::Map(e)),
        }
    }

    /// The counters of `run`, from one lookup. This is not a closure fence:
    /// the lookup copies the value without a lock, so its fields can come
    /// from different moments; use [`Origins::closure`].
    ///
    /// # Errors
    ///
    /// When `run` is out of range or the map cannot be read.
    pub fn counters(&self, run: u64) -> io::Result<RunCounters> {
        let key = run_key(run)?;
        let mut c = RunCounters::default();
        map_lookup(self.counters.as_fd(), &key, &mut c)?;
        Ok(c)
    }
}

/// A run's registered helper, for the response's revocation (bn-285i;
/// [`Origins::helper_handle`]).
#[derive(Debug)]
pub struct HelperHandle {
    helpers: OwnedFd,
    run: u64,
    root: u64,
}

impl HelperHandle {
    /// Revokes the run's broker authority: sets its helper entry revoked
    /// and reads it back. From the write on, the sensor refuses the
    /// helper's every write in the ledger's directory, as far as the
    /// sensor matches the directory it was given: [`Revoked::Matched`]
    /// when it has matched one of the helper's writes there,
    /// [`Revoked::Unmatched`] when it never has (a broker that has written
    /// nothing yet, or a directory named by a device the sensor never sees;
    /// review F1 of bn-285i). [`Revoked::NotRegistered`] when the slot's
    /// entry is not this run's (no helper registered for it).
    ///
    /// # Errors
    ///
    /// When the map cannot be read or written, or the entry read back is
    /// not revoked.
    pub fn revoke(&self) -> io::Result<Revoked> {
        let key = run_key(self.run)?;
        let mut entry = HelperEntry::default();
        map_lookup(self.helpers.as_fd(), &key, &mut entry)?;
        if entry.root == 0 || entry.root != self.root {
            return Ok(Revoked::NotRegistered);
        }
        entry.revoked = 1;
        map_update(self.helpers.as_fd(), &key, &entry, BPF_ANY)?;
        let mut back = HelperEntry::default();
        map_lookup(self.helpers.as_fd(), &key, &mut back)?;
        if back.root != self.root || back.revoked == 0 {
            return Err(io::Error::other(
                "the helper entry read back is not revoked",
            ));
        }
        // The write above may have put back an older count; the sensor's
        // count only grows, so the larger is the truer.
        Ok(if back.matched.max(entry.matched) > 0 {
            Revoked::Matched
        } else {
            Revoked::Unmatched
        })
    }
}

/// What [`HelperHandle::revoke`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revoked {
    /// Revoked, and the sensor has matched the helper's writes to the
    /// directory: its next write there is refused.
    Matched,
    /// Revoked, but the sensor has never matched a write of the helper to
    /// the directory, so the refusal is not shown to reach it.
    Unmatched,
    /// The slot has no helper of this run.
    NotRegistered,
}

/// Opens `dir`, close-on-exec, and takes an exclusive, non-blocking
/// `flock` on it. bpffs holds no regular files, so the lock is on the pin
/// directory itself.
fn lock_dir(dir: &Path) -> Result<OwnedFd, OriginsError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let bad = |error: io::Error| OriginsError::Lock {
        dir: dir.to_owned(),
        error,
    };
    let fd = OwnedFd::from(
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(dir)
            .map_err(bad)?,
    );
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(OriginsError::Held(dir.to_owned()));
        }
        return Err(bad(e));
    }
    Ok(fd)
}

fn run_key(run: u64) -> io::Result<u32> {
    if run >= MAX_RUN {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    u32::try_from(run).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_ANY: u64 = 0;
const BPF_NOEXIST: u64 = 1;

/// The `BPF_MAP_*_ELEM` member of `union bpf_attr`.
#[repr(C)]
struct ElemAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

fn map_call<K, V>(
    cmd: libc::c_long,
    map: BorrowedFd<'_>,
    key: &K,
    value: *const V,
    flags: u64,
) -> io::Result<()> {
    let attr = ElemAttr {
        map_fd: u32::try_from(map.as_raw_fd())
            .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
        pad: 0,
        key: std::ptr::from_ref(key) as u64,
        value: value as u64,
        flags,
    };
    // SAFETY: a BPF_MAP_*_ELEM attribute of the size passed; key and value
    // point at live values of the map's key and value sizes (the callers'
    // types mirror the sensor's), which the kernel reads or, for a lookup,
    // writes, before the call returns.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_ref(&attr),
            std::mem::size_of::<ElemAttr>(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn map_update<K, V>(
    map: BorrowedFd<'_>,
    key: &K,
    value: &V,
    flags: u64,
) -> io::Result<()> {
    map_call(
        BPF_MAP_UPDATE_ELEM,
        map,
        key,
        std::ptr::from_ref(value),
        flags,
    )
}

pub(super) fn map_delete<K>(map: BorrowedFd<'_>, key: &K) -> io::Result<()> {
    map_call::<K, u8>(BPF_MAP_DELETE_ELEM, map, key, std::ptr::null(), 0)
}

pub(super) fn map_lookup<K, V>(map: BorrowedFd<'_>, key: &K, value: &mut V) -> io::Result<()> {
    map_call(
        BPF_MAP_LOOKUP_ELEM,
        map,
        key,
        std::ptr::from_mut(value).cast_const(),
        0,
    )
}
