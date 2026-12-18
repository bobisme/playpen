//! The response: what the service does to a run whose first violation it
//! has seen, and to a run whose lineage is lost (docs/sandbox-plan.md 9.1,
//! 9.5, 9.6, 14.16, 14.17; bn-1yt3).
//!
//! **A violation** ([`violation`]). The caller journals the violation and
//! syncs the journal before it calls (the evidence is latched first); then,
//! in this order, each step journaled with its status:
//!
//! 1. *Revoke* the run's broker authority. Its scope is the brokers
//!    registered with the observer for the run: the pass broker, when the
//!    run has one (bn-285i). The service sets the run's helper entry in the
//!    sensor revoked and reads it back; from that write on, the sensor
//!    refuses every write of the broker's threads in the ledger's directory
//!    (`guard_file_permission`), so the broker's next spend records nothing,
//!    whatever the broker itself has been told. The step is `confirmed`
//!    once the entry reads back revoked (`brokers=1 actuator=sensor`),
//!    `failed` otherwise, and `not-applicable` with `brokers=0` for a run
//!    with no broker. The launcher, told why the run ends, also tells the
//!    broker to stop spending (`stop`), which makes its own replies refuse.
//! 2. *Freeze* the run's cgroup by writing its `cgroup.freeze` through the
//!    descriptor the launcher passed at enrollment (kernfs checked the
//!    permission when the launcher opened it), and confirm it by reading
//!    `frozen 1` in the cgroup's `cgroup.events` within
//!    [`Procedure::freeze_wait`]; the response does not wait longer before
//!    it kills (9.5). If the kernel refuses the write, the launcher is asked
//!    to freeze ([`Launcher`]), and the step names it as the actuator.
//! 3. *Kill by origin*: the sensor's task walk ([`Walker`], `iter/task`)
//!    sends `SIGKILL` with `bpf_send_signal_task` to every task whose origin
//!    is the run, wherever it is, in its cgroup or not, and the journal gets
//!    one row per task with the helper's return ([`TASK_ROW`]). A task is
//!    counted signalled only when that return is 0; a task whose every
//!    signal failed is counted failed, never killed (S05). A task whose
//!    signal returned `-ESRCH` is counted gone, apart from both
//!    ([`Tasks::gone`], bn-1es7): the helper returns it only for a task
//!    already released (reaped). A walk does not
//!    reach a task created after it passed the task's place, so the response
//!    walks again, without signalling, until it finds no task of the origin
//!    that is not exiting, and walks with the signal again whenever one it
//!    has not signalled appears (a fork storm), up to [`MAX_WALKS`] walks
//!    within [`Procedure::kill_wait`].
//! 4. *`cgroup.kill`*, through the passed descriptor (or the launcher), and
//!    confirmed by `populated 0` in `cgroup.events`.
//!
//! A cgroup can be removed only once no live task is left in it, and the
//! launcher removes the run's when its root has ended, which kill by
//! origin can bring about before a later step reads `cgroup.events`. A
//! freeze or `cgroup.kill` that finds the cgroup removed (`removed=1`:
//! `cgroup.events` is gone through the directory's descriptor, `ENOENT`,
//! or its node is being removed, `ENODEV`: [`cgroup_removed`]) is
//! therefore confirmed.
//!
//! **Lost lineage** ([`boundary`]). Once a run's epoch is lost (the sensor
//! load that held its origins is gone, §14.14 `restart`), no walk can find
//! its tasks by origin, and an empty cgroup proves nothing (9.6). The
//! enclosing boundary of `native` is the run's PID namespace, whose PID 1 is
//! the run's init: the service found it at enrollment by the walk
//! ([`Walker::boundary`]) and recorded it in the run's registration. The
//! response then signals every task in that namespace or one below it, one
//! row per task ([`BOUNDARY_ROW`]), and confirms the namespace emptied
//! when a walk finds no task in it that is not exiting (a zombie waits for
//! its parent to reap it, which may be outside). A run whose root was not PID 1 of a
//! namespace of its own has no boundary, and the response says it cannot
//! act rather than signal a larger one.
//!
//! The namespace's ID (`NS_GET_ID`) comes from a 64-bit counter that only
//! grows within a boot and starts again at the next (`kernel/nstree.c`),
//! so within one boot it names one namespace for good, and in another
//! boot it may name any. The registration therefore records the boot's ID
//! ([`BootId`]) with it, and the response acts only when the recovering
//! service's boot is the recorded one: a run of an earlier boot (its tasks
//! died with that boot) stays incomplete with nothing signalled. Within
//! the boot, the ID and the level suffice: the namespace's inode number is
//! weaker (the kernel reuses it), and requiring the root alive as PID 1
//! would add no identity the ID lacks, while a namespace whose PID 1 has
//! died is emptied by the kernel itself.
//!
//! **Status** (9.1). Every step is `requested`, `confirmed`, `failed` or
//! `unknown` ([`Status`]). Kill by origin is confirmed when no task of the
//! origin is left that is not exiting; failed when a task whose every
//! signal failed is left at the deadline; unknown otherwise. Green does not
//! prove that data already sent is recalled: it is not.
//!
//! **A stop** ([`stop`]; bn-3aka). When the service is stopped (a
//! `systemctl stop`, an upgrade's restart, a shutdown), it ends every run
//! it admitted with the same steps, after it journaled a `STOP` record
//! saying so: a run admitted with its cgroup's descriptors (`ENROLL`) gets
//! the four, and a run admitted without them (`ADMIT`) gets kill by origin
//! only, its freeze and `cgroup.kill` journaled `not-applicable`.
//!
//! The service runs [`Procedure::SERVICE`]; the other values of
//! [`Procedure`] are the planted responses the guest tests show their
//! checks catch.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::path::Path;
use std::time::{Duration, Instant};

use aya::maps::{Array, MapData};

use super::load::Sensor;
use super::origin::{HelperHandle, Revoked};

/// The first word of a kill-by-origin row: one per task per walk.
pub const TASK_ROW: &str = "kill-task ";

/// The first word of a boundary row: one per task per walk.
pub const BOUNDARY_ROW: &str = "pidns-task ";

/// The most walks with the signal one step makes.
pub const MAX_WALKS: u32 = 16;

/// The most task rows a step journals.
///
/// Past them, one `rows-omitted` line counts the rest, so the response's
/// records fit the journal's room for them (`journal::respond_room`). The
/// step's counts are of every task.
pub const MAX_ROWS: u64 = 4096;

/// A step's task rows, journaled up to [`MAX_ROWS`].
struct RowLog<'a> {
    prefix: &'a str,
    journaled: u64,
    omitted: u64,
}

impl<'a> RowLog<'a> {
    const fn new(prefix: &'a str) -> Self {
        Self {
            prefix,
            journaled: 0,
            omitted: 0,
        }
    }

    /// Journals walk `walk`'s rows, or counts them past the cap.
    fn log(&mut self, rows: &[Row], walk: u32, journal: &mut dyn FnMut(&str)) {
        for r in rows {
            if self.journaled < MAX_ROWS {
                self.journaled += 1;
                journal(&format!("{}{}", self.prefix, r.words(walk)));
            } else {
                self.omitted += 1;
            }
        }
    }

    /// Journals the count of rows past the cap, if any were.
    fn finish(&self, action: &str, journal: &mut dyn FnMut(&str)) {
        if self.omitted > 0 {
            journal(&format!("rows-omitted step={action} rows={}", self.omitted));
        }
    }
}

/// The link of the sensor's walk, as pinned by the load.
pub const LINK_PIN: &str = "link-respond";

/// The walk's settings map.
const MAP: &str = "resp";

// `resp` slots and modes (`R_*`, `RM_*` in the sensor).
const R_MODE: u32 = 0;
const R_TARGET: u32 = 1;
const R_LEVEL: u32 = 2;
const R_SIGNAL: u32 = 3;
const RM_NONE: u64 = 0;
const RM_RUN: u64 = 1;
const RM_PIDNS: u64 = 2;
const RM_PIDFS: u64 = 3;
const RM_URING: u64 = 4;

/// `RESP_MAGIC`, "PRSP".
const ROW_MAGIC: u32 = 0x5053_5250;

/// The length of a row (`struct resp_row`).
pub const ROW_LEN: usize = 72;

/// Row flags (`RF_*` in the sensor).
pub mod flag {
    /// The task is exiting (`PF_EXITING`).
    pub const EXITING: u32 = 1;
    /// A kernel thread.
    pub const KTHREAD: u32 = 2;
    /// A signal was sent; `err` is the helper's return.
    pub const SIGNAL: u32 = 4;
    /// Test builds: the error was forced and nothing was sent.
    pub const FORCED: u32 = 8;
    /// The task's PID namespace is deeper than the walk reads.
    pub const DEEP: u32 = 16;
    /// A walk for a ring of `io_uring` ([`Walker::uring_held`]) found one.
    ///
    /// The task holds one, mapped or in its descriptor table, or has an
    /// `io_uring` task context, or the walk could not look; the sensor
    /// wrote a `K_IO_URING` record for its run (bn-3r89).
    pub const URING: u32 = 32;
    /// A walk of one task by its pidfs inode found its memory shared.
    ///
    /// The task's memory has more users than its thread group has threads,
    /// so a process outside the group shares it (`CLONE_VM`) or holds it
    /// for a moment, or the task made a task sharing it since its first
    /// such walk (bn-3r89).
    pub const MM_SHARED: u32 = 64;
    /// A walk of one task by its pidfs inode: the sensor could not make
    /// the entry that watches it for the tasks it makes sharing its memory
    /// (bn-3r89, the independent review's finding 3).
    pub const MM_MARK_LOST: u32 = 128;
    /// A walk of one task by its pidfs inode: its thread group has more
    /// than one thread, read in the same walk that starts the watch of
    /// its memory (review fr1 of bn-3r89, N1).
    pub const MM_THREADS: u32 = 256;
}

/// A PID namespace, by its ID (`NS_GET_ID`, never reused in a boot) and
/// its level (1 or more: never the initial namespace).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidNs {
    /// Its ID.
    pub id: u64,
    /// Its level.
    pub level: u32,
}

impl PidNs {
    /// The namespace `id` at `level`: `None` for ID 0, the initial
    /// namespace's level 0, or a level the walk cannot read (past 31).
    #[must_use]
    pub const fn new(id: u64, level: u32) -> Option<Self> {
        if id == 0 || level == 0 || level > 31 {
            None
        } else {
            Some(Self { id, level })
        }
    }
}

/// A boot of the kernel: its `boot_id`, 128 random bits the kernel makes
/// at each boot.
///
/// A PID namespace's ID comes from a counter that starts again at each
/// boot, so an ID recorded in one boot may name another namespace in the
/// next; a recorded boundary is acted on only in the boot that recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootId(pub u128);

impl BootId {
    /// Where the kernel gives it.
    pub const PATH: &str = "/proc/sys/kernel/random/boot_id";

    /// This boot's.
    ///
    /// # Errors
    ///
    /// When [`Self::PATH`] cannot be read or does not hold one.
    pub fn current() -> io::Result<Self> {
        let text = std::fs::read_to_string(Self::PATH)?;
        Self::parse(text.trim_end_matches('\n')).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} does not hold a boot ID", Self::PATH),
            )
        })
    }

    /// One as the kernel writes it: a UUID, `8-4-4-4-12` lowercase hex
    /// digits; never all zero.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let groups: Vec<&str> = text.split('-').collect();
        let lens: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        if lens != [8, 4, 4, 4, 12] {
            return None;
        }
        Self::from_hex(&groups.concat())
    }

    /// Its 32 lowercase hex digits, as a registration records it.
    #[must_use]
    pub fn hex(self) -> String {
        format!("{:032x}", self.0)
    }

    /// From [`Self::hex`]: exactly 32 lowercase hex digits, not all zero.
    #[must_use]
    pub fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 32
            || !text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        u128::from_str_radix(text, 16)
            .ok()
            .filter(|&v| v != 0)
            .map(Self)
    }
}

/// A run's enclosing boundary as its registration records it: the PID
/// namespace whose PID 1 its root was, in the boot it was recorded in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boundary {
    /// The namespace.
    pub ns: PidNs,
    /// The boot its ID belongs to.
    pub boot: BootId,
}

/// Which tasks a walk matches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every task whose origin is the run in this slot.
    Run(u64),
    /// Every task in this PID namespace or one below it.
    PidNs(PidNs),
    /// The task whose pidfs inode this is.
    Pidfs(u64),
}

/// One task a walk matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    /// Its PID and thread-group ID, in the initial namespace.
    pub pid: u32,
    /// Its thread group.
    pub tgid: u32,
    /// [`flag`] bits.
    pub flags: u32,
    /// `bpf_send_signal_task`'s return, when [`flag::SIGNAL`] is set.
    pub err: i64,
    /// Its origin's run slot; 0 without one.
    pub run: u64,
    /// Its origin's birth; 0 without one.
    pub birth: u64,
    /// Its pidfs inode.
    pub pidfs: u64,
    /// Its cgroup's ID.
    pub cgid: u64,
    /// Its PID namespace's ID.
    pub ns_id: u64,
    /// That namespace's level.
    pub level: u32,
    /// Its PID in that namespace.
    pub nr: u32,
}

fn le_u32(b: &[u8], at: usize) -> u32 {
    let mut x = [0; 4];
    x.copy_from_slice(&b[at..at + 4]);
    u32::from_ne_bytes(x)
}

fn le_u64(b: &[u8], at: usize) -> u64 {
    let mut x = [0; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_ne_bytes(x)
}

impl Row {
    /// The row in `b`, [`ROW_LEN`] bytes in the kernel's byte order, if it
    /// is one.
    #[must_use]
    pub fn decode(b: &[u8]) -> Option<Self> {
        (b.len() == ROW_LEN && le_u32(b, 0) == ROW_MAGIC).then(|| Self {
            pid: le_u32(b, 4),
            tgid: le_u32(b, 8),
            flags: le_u32(b, 12),
            err: le_u64(b, 16).cast_signed(),
            run: le_u64(b, 24),
            birth: le_u64(b, 32),
            pidfs: le_u64(b, 40),
            cgid: le_u64(b, 48),
            ns_id: le_u64(b, 56),
            level: le_u32(b, 64),
            nr: le_u32(b, 68),
        })
    }

    /// The row's bytes, as the sensor writes them (for tests).
    #[must_use]
    pub fn encode(&self) -> [u8; ROW_LEN] {
        let mut b = [0; ROW_LEN];
        for (at, v) in [
            (0, ROW_MAGIC),
            (4, self.pid),
            (8, self.tgid),
            (12, self.flags),
            (64, self.level),
            (68, self.nr),
        ] {
            b[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        }
        for (at, v) in [
            (16, self.err.cast_unsigned()),
            (24, self.run),
            (32, self.birth),
            (40, self.pidfs),
            (48, self.cgid),
            (56, self.ns_id),
        ] {
            b[at..at + 8].copy_from_slice(&v.to_ne_bytes());
        }
        b
    }

    /// Whether the task is exiting.
    #[must_use]
    pub const fn exiting(&self) -> bool {
        self.flags & flag::EXITING != 0
    }

    /// The row as journal words.
    fn words(&self, walk: u32) -> String {
        format!(
            "walk={walk} pid={} tgid={} pidfs={} birth={} cgid={} pidns={}/{} nr={} err={} exiting={} forced={}",
            self.pid,
            self.tgid,
            self.pidfs,
            self.birth,
            self.cgid,
            self.ns_id,
            self.level,
            self.nr,
            self.err,
            u8::from(self.exiting()),
            u8::from(self.flags & flag::FORCED != 0),
        )
    }
}

/// A walk over the host's tasks.
pub trait Walk {
    /// Walks every task `scope` matches, sending each `SIGKILL` first when
    /// `kill` is set; a row per task.
    ///
    /// # Errors
    ///
    /// When the walk cannot be made or read.
    fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>>;
}

/// The sensor's walk (`iter/task respond`), through the link and settings
/// map the service takes from the load before its drop.
pub struct Walker {
    link: OwnedFd,
    resp: Array<MapData, u64>,
}

impl std::fmt::Debug for Walker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Walker")
            .field("link", &self.link.as_raw_fd())
            .finish_non_exhaustive()
    }
}

const BPF_OBJ_GET: libc::c_long = 7;
const BPF_ITER_CREATE: libc::c_long = 33;

/// The `BPF_OBJ_*` member of `union bpf_attr`.
#[repr(C)]
struct ObjAttr {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
    path_fd: i32,
    pad: u32,
}

/// The `iter_create` member of `union bpf_attr`.
#[repr(C)]
struct IterAttr {
    link_fd: u32,
    flags: u32,
}

fn bpf<A>(cmd: libc::c_long, attr: &A) -> io::Result<OwnedFd> {
    // SAFETY: a `union bpf_attr` member of the size passed, read by the
    // kernel before the call returns.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_ref(attr),
            std::mem::size_of::<A>(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = i32::try_from(r).map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?;
    // SAFETY: a new descriptor the kernel gave this process.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

impl Walker {
    /// Takes the walk out of `sensor`: its `resp` map, and its link opened
    /// from the pin (as root, before the drop).
    ///
    /// # Errors
    ///
    /// When the sensor has no such map or pin, or it was taken already.
    pub fn take(sensor: &mut Sensor) -> Result<Self, String> {
        let pin = sensor.pin_dir().join(LINK_PIN);
        let link = Self::open_link(&pin)?;
        let map = sensor
            .ebpf_mut()
            .take_map(MAP)
            .ok_or_else(|| format!("the sensor has no {MAP} map"))?;
        let resp = Array::try_from(map).map_err(|e| format!("the {MAP} map: {e}"))?;
        Ok(Self { link, resp })
    }

    fn open_link(pin: &Path) -> Result<OwnedFd, String> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::ffi::CString::new(pin.as_os_str().as_bytes())
            .map_err(|_| format!("{} holds a NUL", pin.display()))?;
        bpf(
            BPF_OBJ_GET,
            &ObjAttr {
                pathname: path.as_ptr() as u64,
                bpf_fd: 0,
                file_flags: 0,
                path_fd: 0,
                pad: 0,
            },
        )
        .map_err(|e| format!("the walk's link {}: {e}", pin.display()))
    }

    fn set(&mut self, mode: u64, target: u64, level: u64, signal: u64) -> io::Result<()> {
        let map_err = |e: aya::maps::MapError| io::Error::other(e.to_string());
        // The mode last: a walk with a half-written setting matches nothing.
        self.resp.set(R_MODE, &RM_NONE, 0).map_err(map_err)?;
        self.resp.set(R_TARGET, &target, 0).map_err(map_err)?;
        self.resp.set(R_LEVEL, &level, 0).map_err(map_err)?;
        self.resp.set(R_SIGNAL, &signal, 0).map_err(map_err)?;
        self.resp.set(R_MODE, &mode, 0).map_err(map_err)
    }

    fn read_walk(&self) -> io::Result<Vec<Row>> {
        let fd = bpf(
            BPF_ITER_CREATE,
            &IterAttr {
                link_fd: u32::try_from(self.link.as_raw_fd())
                    .map_err(|_| io::Error::from_raw_os_error(libc::EBADF))?,
                flags: 0,
            },
        )?;
        let mut bytes = Vec::new();
        let mut buf = vec![0_u8; 64 * ROW_LEN];
        loop {
            match nix::unistd::read(&fd, &mut buf) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&buf[..n]),
                Err(nix::errno::Errno::EINTR) => {}
                Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
        if bytes.len() % ROW_LEN != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the walk gave {} bytes, not whole rows", bytes.len()),
            ));
        }
        bytes
            .chunks(ROW_LEN)
            .map(|c| {
                Row::decode(c).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "a walk row without its magic")
                })
            })
            .collect()
    }

    /// The PID namespace whose PID 1 is the task with pidfs inode `pidfs`
    /// (a run's root), when it is the leader of its thread group and PID 1
    /// of a namespace other than the initial one; `None` otherwise.
    ///
    /// # Errors
    ///
    /// When the walk fails.
    pub fn boundary(&mut self, pidfs: u64) -> io::Result<Option<PidNs>> {
        Ok(boundary_of(&self.walk(Scope::Pidfs(pidfs), false)?))
    }

    /// The rows of a walk of the task whose pidfs inode is `pidfs`, a run's
    /// root just registered, that also looks for a ring of `io_uring` the
    /// root holds, mapped or in its descriptor table: when it finds one, or
    /// cannot look, the sensor writes a `K_IO_URING` record (`held`) for
    /// the root's run and flags the row [`flag::URING`] (bn-3r89; plan
    /// 14.32). A ring held from before the admission can submit through a
    /// polling thread outside the run from the root's stores alone.
    ///
    /// # Errors
    ///
    /// When the walk fails.
    pub fn uring_held(&mut self, pidfs: u64) -> io::Result<Vec<Row>> {
        if pidfs == 0 {
            return Ok(Vec::new());
        }
        self.set(RM_URING, pidfs, 0, 0)?;
        let rows = self.read_walk();
        let reset = self.set(RM_NONE, 0, 0, 0);
        let rows = rows?;
        reset?;
        Ok(rows)
    }

    /// The row of the task whose pidfs inode is `pidfs`, when one walk
    /// finds it alone: its cgroup and PID namespace as the kernel holds
    /// them now.
    ///
    /// # Errors
    ///
    /// When the walk fails.
    pub fn task(&mut self, pidfs: u64) -> io::Result<Option<Row>> {
        Ok(match self.walk(Scope::Pidfs(pidfs), false)?.as_slice() {
            [r] => Some(*r),
            _ => None,
        })
    }
}

/// The namespace the one row of a root's walk is PID 1 of.
const fn boundary_of(rows: &[Row]) -> Option<PidNs> {
    let [r] = rows else {
        return None;
    };
    if r.pid != r.tgid || r.nr != 1 || r.flags & (flag::DEEP | flag::KTHREAD) != 0 {
        return None;
    }
    PidNs::new(r.ns_id, r.level)
}

impl Walk for Walker {
    fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>> {
        let (mode, target, level) = match scope {
            Scope::Run(slot) => (RM_RUN, slot, 0),
            Scope::PidNs(n) => (RM_PIDNS, n.id, u64::from(n.level)),
            Scope::Pidfs(ino) => (RM_PIDFS, ino, 0),
        };
        if target == 0 {
            return Ok(Vec::new());
        }
        self.set(mode, target, level, if kill { 9 } else { 0 })?;
        let rows = self.read_walk();
        let reset = self.set(RM_NONE, 0, 0, 0);
        let rows = rows?;
        reset?;
        Ok(rows)
    }
}

/// A step's status (9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// Asked for; not seen done.
    Requested,
    /// Seen done.
    Confirmed,
    /// Refused, or seen not done.
    Failed,
    /// Not known.
    Unknown,
    /// Nothing to do: the step has no object (a revocation with no broker
    /// registered for the run).
    NotApplicable,
}

impl Status {
    /// The word in the journal and the report.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Confirmed => "confirmed",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not-applicable",
        }
    }
}

/// Who wrote a cgroup file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actuator {
    /// The service, through the descriptor passed at enrollment.
    Service,
    /// The launcher, on the service's request.
    Launcher,
    /// Nobody: neither could.
    None,
}

impl Actuator {
    const fn word(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Launcher => "launcher",
            Self::None => "none",
        }
    }
}

/// What the service asks the launcher to write, when the kernel refuses
/// the service's own write through the passed descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// `cgroup.freeze`.
    Freeze,
    /// `cgroup.kill`.
    Kill,
}

impl Ask {
    /// The request's word on the enrollment connection.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Freeze => "FREEZE",
            Self::Kill => "KILL",
        }
    }
}

/// The run's launcher, which writes the run's cgroup files on request.
pub trait Launcher {
    /// Asks the launcher to write `what`; `Err` with the errno it
    /// answered, or of the request itself.
    ///
    /// # Errors
    ///
    /// When the launcher could not, or did not answer.
    fn ask(&mut self, what: Ask) -> Result<(), i32>;
}

/// A run's cgroup, through the descriptors the launcher passed.
#[derive(Clone, Copy, Debug)]
pub struct Cgroup<'a> {
    /// Its directory.
    pub dir: BorrowedFd<'a>,
    /// Its `cgroup.freeze`, open for writing.
    pub freeze: BorrowedFd<'a>,
    /// Its `cgroup.kill`, open for writing.
    pub kill: BorrowedFd<'a>,
}

/// How kill by origin is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kill {
    /// By origin, walking until no task of it is left (the service's).
    Origin,
    /// Planted: only the tasks a walk listed before the freeze, each by
    /// its pidfs inode, as a response that takes a task list first would.
    Snapshot,
    /// Planted: none; the freeze and `cgroup.kill` only.
    None,
}

/// The response's procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Procedure {
    /// How kill by origin is done.
    pub kill: Kill,
    /// Planted when set: every row counts as a task killed, its return
    /// unread (the bug S05's review found).
    pub count_errors: bool,
    /// Whether lost lineage empties the run's PID namespace.
    pub boundary: bool,
    /// Whether the boundary is acted on only in the boot that recorded it;
    /// planted when not.
    pub check_boot: bool,
    /// How long the freeze may take to be confirmed before the response
    /// goes on.
    pub freeze_wait: Duration,
    /// How long kill by origin, and then `cgroup.kill`, may take to be
    /// confirmed.
    pub kill_wait: Duration,
    /// What a stop of the service does to each run it admitted ([`stop`]).
    pub on_stop: OnStop,
    /// How long after a stop the service's responses to the runs it
    /// admitted may take, all together: the runs share it, each response's
    /// waits cut to its share ([`Procedure::within`]); none is skipped.
    pub stop_budget: Duration,
    /// How long after a stop the service waits for the runs it ended to
    /// close: past it, and [`STOP_CLOSE_GRACE`] after the last live task of
    /// their origins, a run whose origin is empty and that has not closed
    /// is left open. A run whose origin has a live task, or whose origin
    /// cannot be walked, is never left: the service does not exit while one
    /// is (bn-3aka, the lead's decision of 2026-12-15).
    pub stop_settle: Duration,
    /// What tests force on a stop: nothing in the service.
    pub forced: Forcing,
}

/// What a test forces on a stop ([`Procedure::forced`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forcing {
    /// For this long after the first response of the service (to a
    /// violation, or the stop's), every signal of a response and of
    /// [`kill_again`] fails ([`Forced`]), as a task in uninterruptible
    /// sleep or a failing helper would make it.
    pub fail_signals: Duration,
    /// For this long after the first response, every walk fails with `EIO`
    /// ([`Forced`]), so no response or retry can tell what the origin has.
    pub fail_walks: Duration,
    /// The stop's drain of the ring times out at once: the runs are judged
    /// without it.
    pub no_drain: bool,
    /// When not zero, an `ENROLL`ed run's mapping policy is installed after
    /// its root's enrollment and this long after it, as before the review of
    /// bn-314v, not before it (the planted service `latepolicy`).
    pub late_policy: Duration,
    /// When not zero, the walk of a root just admitted for a ring it holds
    /// ([`Walker::uring_held`]) comes this long after the run's
    /// registration (the planted services `uringlate`, bn-3r89), so that a
    /// root that is not parked can use and drop a ring before it.
    pub uring_walk_late: Duration,
    /// When not zero, an admission waits this long after its first check
    /// that the root shares its memory with no other process, before it
    /// enrolls the root (the planted services `mmlate`, bn-3r89), so that
    /// a root that is not parked can make a task sharing its memory, which
    /// exits, between the two checks.
    pub mm_check_late: Duration,
    /// When not zero, an admission waits this long after its check of the
    /// root's threads in `/proc` and before the first walk of the root's
    /// memory (the planted services `shapelate`, review fr1 of bn-3r89), so
    /// that a root that is not parked can make a thread between the two.
    pub shape_check_late: Duration,
    /// When not zero, an admission waits this long after it enrolls the
    /// root and before its second check of the root (the planted services
    /// `shapelate`, review fr1 of bn-3r89), so that a thread the root made
    /// can act after the enrollment and exit before that check.
    pub alone_check_late: Duration,
}

impl Forcing {
    /// Nothing forced: the service's.
    pub const NONE: Self = Self {
        fail_signals: Duration::ZERO,
        fail_walks: Duration::ZERO,
        no_drain: false,
        late_policy: Duration::ZERO,
        uring_walk_late: Duration::ZERO,
        mm_check_late: Duration::ZERO,
        shape_check_late: Duration::ZERO,
        alone_check_late: Duration::ZERO,
    };

    /// Whether it forces no walk and no signal to fail.
    #[must_use]
    pub const fn walks_as_they_are(&self) -> bool {
        self.fail_signals.is_zero() && self.fail_walks.is_zero()
    }
}

/// What a stop of the service does to each run it admitted (bn-3aka).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnStop {
    /// The response (the service's), to each run its violation's response
    /// has not already ended.
    Respond,
    /// Planted: nothing, as a stop that only closes admission would.
    Nothing,
    /// Planted: the response to every run, also one its violation's
    /// response has already ended, which then reads stopped, not violated.
    Again,
    /// Planted: a run reached once the stop's budget is spent gets the
    /// stop's record only, no response, and is left alive (the deadline
    /// review th-1cw7bf found).
    Defer,
    /// Planted: the service exits at [`Procedure::stop_settle`] although a
    /// run's origin still has a live task (the exit review th-24hlay found).
    LeaveAtSettle,
    /// Planted: a journal failure during the stop ends the stop at once,
    /// before the origins are seen empty (the return review cr-3aotvp's
    /// third round found).
    LeaveAtFailure,
    /// Planted: a stop whose drain did not reach the stop still writes the
    /// plain stop record ([`STOP_ENDED`](super::journal::STOP_ENDED)), not
    /// the unjudged one (review th-i1k8ul).
    Unmarked,
}

impl Procedure {
    /// The service's procedure.
    pub const SERVICE: Self = Self {
        kill: Kill::Origin,
        count_errors: false,
        boundary: true,
        check_boot: true,
        freeze_wait: Duration::from_millis(250),
        kill_wait: Duration::from_secs(2),
        on_stop: OnStop::Respond,
        stop_budget: Duration::from_secs(30),
        stop_settle: Duration::from_secs(45),
        forced: Forcing::NONE,
    };

    /// The longest one response to one run takes, by its own bounds: the
    /// freeze's wait, kill by origin's and `cgroup.kill`'s, and the
    /// launcher's answer to each of its two requests (`launcher_wait`). A
    /// walk itself is not bounded here; it reads the host's task list once.
    #[must_use]
    pub fn longest(&self, launcher_wait: Duration) -> Duration {
        self.freeze_wait + self.kill_wait * 2 + launcher_wait * 2
    }

    /// This procedure with its waits, and the launcher's (`launcher_wait`),
    /// cut in proportion so that one response takes no longer than `share`
    /// by its bounds ([`Procedure::longest`]); itself when it fits.
    ///
    /// Only the waits for confirmation are cut, never an action: the
    /// freeze and `cgroup.kill` are still written, and kill by origin still
    /// signals every task its first walk finds, with a share of zero too,
    /// so every task of the origin gets its `SIGKILL` (bn-3aka, review
    /// th-1cw7bf). A cut wait can leave a step `unknown`, never `confirmed`
    /// without its confirmation.
    #[must_use]
    pub fn within(&self, share: Duration, launcher_wait: Duration) -> (Self, Duration) {
        let full = self.longest(launcher_wait);
        if share >= full {
            return (*self, launcher_wait);
        }
        let f = share.as_secs_f64() / full.as_secs_f64();
        (
            Self {
                freeze_wait: self.freeze_wait.mul_f64(f),
                kill_wait: self.kill_wait.mul_f64(f),
                ..*self
            },
            launcher_wait.mul_f64(f),
        )
    }
}

/// One cgroup write and its confirmation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Write {
    /// Its status.
    pub status: Status,
    /// Who wrote it.
    pub actuator: Actuator,
    /// The service's write's errno (0: it wrote), and the launcher's when
    /// it was asked and refused.
    pub errno: i32,
    /// From the step's start to its confirmation, or to its end.
    pub ms: f64,
}

/// A step that signals tasks.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tasks {
    /// Its status.
    pub status: Status,
    /// Tasks with a signal that returned 0.
    pub signalled: u64,
    /// Tasks every signal to which failed, none of them seen exiting.
    pub failed: u64,
    /// Tasks every signal to which failed, seen exiting: ending already,
    /// not by this step (the helper refuses an exiting task, `-EPERM`).
    /// The sensor reads a task's flags again after that refusal, so a task
    /// that began to exit after the walk first read them is seen exiting
    /// too (bn-wyk5).
    pub exiting: u64,
    /// Tasks every signal to which failed, none of them seen exiting, one
    /// with `-ESRCH` (bn-1es7): released between the walk's lookup of the
    /// task and its signal, so dead, not a task whose signal failed.
    ///
    /// In Linux 7.3.8, `bpf_send_signal_task` returns `-ESRCH` only from
    /// `do_send_sig_info`, when `lock_task_sighand` finds the task's
    /// `sighand` NULL (`kernel/signal.c`); only `__exit_signal`, in
    /// `release_task`, sets it NULL, after it detached the task's PID
    /// (`kernel/exit.c`). Its permission check passes at once for the
    /// helper's `SI_KERNEL` signal, and the helper's other errors are
    /// `-EPERM`, `-EINVAL` and `-EBUSY`. In the guests, a group's
    /// non-leader thread, killed by the group's signal at its leader's
    /// row, was reaped this way before its own row's signal.
    ///
    /// A gone task does not decide the status: the walks that look for
    /// what is left do. A task with `-ESRCH` that a later walk still finds
    /// there, not exiting, is counted failed instead (fail-closed).
    pub gone: u64,
    /// Walks with the signal.
    pub walks: u32,
    /// Tasks still there that are not exiting, at the end.
    pub left: u64,
    /// The walk's errno, when a walk failed.
    pub errno: i32,
    /// From the step's start to its end.
    pub ms: f64,
}

impl Tasks {
    /// The step's journal line: `action`, its status, `extra`, its counts.
    fn line(&self, action: &str, extra: &str) -> String {
        format!(
            "{action} status={} {extra}signalled={} failed={} exiting={} gone={} walks={} left={} errno={} ms={:.3}",
            self.status.word(),
            self.signalled,
            self.failed,
            self.exiting,
            self.gone,
            self.walks,
            self.left,
            self.errno,
            self.ms
        )
    }
}

/// What [`violation`] did.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Outcome {
    /// The broker revocation.
    pub revoke: Status,
    /// The freeze.
    pub freeze: Write,
    /// Kill by origin.
    pub kill: Tasks,
    /// `cgroup.kill`.
    pub cgroup_kill: Write,
}

impl Outcome {
    /// The summary words of the report (`revoke=… freeze=… …`).
    #[must_use]
    pub fn summary(&self) -> String {
        format!(
            "summary revoke={} freeze={} freeze_actuator={} kill_by_origin={} cgroup_kill={} cgroup_kill_actuator={}",
            self.revoke.word(),
            self.freeze.status.word(),
            self.freeze.actuator.word(),
            self.kill.status.word(),
            self.cgroup_kill.status.word(),
            self.cgroup_kill.actuator.word(),
        )
    }
}

fn ms_since(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

fn errno_of(e: &io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Writes `1` to `fd`.
fn write_one(fd: BorrowedFd<'_>) -> Result<(), i32> {
    loop {
        match nix::unistd::write(fd, b"1") {
            Ok(1) => return Ok(()),
            Ok(_) => return Err(libc::EIO),
            Err(nix::errno::Errno::EINTR) => {}
            Err(e) => return Err(e as i32),
        }
    }
}

/// How a step reads a cgroup's `cgroup.events`: [`event`], or a test's
/// stand-in that fails as the kernel can (review R3 of the recheck of
/// bn-3aka).
type Events = dyn Fn(BorrowedFd<'_>, &str) -> io::Result<Option<u64>>;

/// The value of `key` in the cgroup's `cgroup.events`, read now.
fn event(dir: BorrowedFd<'_>, key: &str) -> io::Result<Option<u64>> {
    let name = c"cgroup.events";
    // SAFETY: openat beneath a directory descriptor with a NUL-terminated
    // name; the result is checked.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor this function owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut text = Vec::new();
    let mut buf = [0_u8; 256];
    loop {
        match nix::unistd::read(&fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => text.extend_from_slice(&buf[..n]),
            Err(nix::errno::Errno::EINTR) => {}
            Err(e) => return Err(io::Error::from_raw_os_error(e as i32)),
        }
        if text.len() > 4096 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&text).lines().find_map(|l| {
        l.strip_prefix(key)
            .and_then(|v| v.strip_prefix(' '))
            .and_then(|v| v.trim().parse().ok())
    }))
}

/// Polls `cgroup.events` by `events` until `key` reads `want`, within
/// `wait`.
fn confirm(
    events: &Events,
    dir: BorrowedFd<'_>,
    key: &str,
    want: u64,
    within: Duration,
) -> (Status, i32) {
    let until = Instant::now() + within;
    loop {
        match events(dir, key) {
            Ok(Some(v)) if v == want => return (Status::Confirmed, 0),
            Ok(_) => {}
            Err(e) => return (Status::Unknown, errno_of(&e)),
        }
        if Instant::now() >= until {
            return (Status::Unknown, 0);
        }
        std::thread::sleep(Duration::from_micros(500));
    }
}

/// Writes one cgroup file through `fd`, or has the launcher write it, then
/// confirms `key` reaching `want` within `wait`; journals `action`.
#[expect(clippy::too_many_arguments, reason = "the step's parts")]
fn cgroup_write(
    action: &str,
    events: &Events,
    fd: BorrowedFd<'_>,
    dir: BorrowedFd<'_>,
    ask: Ask,
    launcher: &mut Option<&mut dyn Launcher>,
    key: &str,
    want: u64,
    within: Duration,
    unconfirmed: Status,
    journal: &mut dyn FnMut(&str),
) -> Write {
    let t = Instant::now();
    let (actuator, errno, launcher_errno) = match write_one(fd) {
        Ok(()) => (Actuator::Service, 0, 0),
        Err(e) => match launcher.as_deref_mut().map(|l| l.ask(ask)) {
            Some(Ok(())) => (Actuator::Launcher, e, 0),
            Some(Err(le)) => (Actuator::None, e, le),
            None => (Actuator::None, e, 0),
        },
    };
    // A cgroup is removed only once no live task is left in it (its
    // launcher removes it when the run's root has ended), so a removed one
    // is as good as frozen and emptied ([`cgroup_removed`]).
    let (status, read_errno) = if actuator == Actuator::None {
        match events(dir, key) {
            Err(e) if cgroup_removed(errno_of(&e)) => (Status::Confirmed, errno_of(&e)),
            _ => (Status::Failed, 0),
        }
    } else {
        match confirm(events, dir, key, want, within) {
            (Status::Confirmed, _) => (Status::Confirmed, 0),
            (_, e) if cgroup_removed(e) => (Status::Confirmed, e),
            (_, e) => (unconfirmed, e),
        }
    };
    let w = Write {
        status,
        actuator,
        errno,
        ms: ms_since(t),
    };
    // The cgroup the step is of, by its ID (its directory's inode number):
    // the one the root was in at enrollment, which the launcher may have
    // emptied or removed since (review F3 of bn-1yt3).
    let cgroup = nix::sys::stat::fstat(dir).map_or(0, |st| st.st_ino);
    journal(&format!(
        "{action} status={} actuator={} errno={errno} launcher_errno={launcher_errno} events_errno={read_errno} removed={} cgroup={cgroup} ms={:.3}",
        status.word(),
        actuator.word(),
        u8::from(cgroup_removed(read_errno)),
        w.ms
    ));
    w
}

/// Whether reading a cgroup's `cgroup.events` through its directory's
/// descriptor failed with `errno` because the cgroup is removed.
///
/// A removed cgroup is empty: cgroup's `rmdir` refuses a populated cgroup
/// before it removes its node. The file is then gone (`ENOENT`), or, while its node is
/// being removed, kernfs refuses to open it (`ENODEV`: an open that finds
/// the node deactivated), which the stop's guest cases met when the
/// launcher removed the cgroup during the step.
#[must_use]
pub const fn cgroup_removed(errno: i32) -> bool {
    errno == libc::ENOENT || errno == libc::ENODEV
}

/// What a signalling step knows of one task.
#[derive(Clone, Copy, Default)]
struct Known {
    /// A signal to it returned 0.
    ok: bool,
    /// It was seen exiting.
    exiting: bool,
    /// A signal to it returned `-ESRCH`: it was released ([`Tasks::gone`]),
    /// unless a later walk found it still there ([`Seen::still_there`]).
    released: bool,
}

/// What a signalling step knows of each task, by pidfs inode.
#[derive(Default)]
struct Seen {
    tasks: BTreeMap<u64, Known>,
}

/// The counts of a step: signalled, failed, exiting, gone.
struct Counts {
    signalled: u64,
    failed: u64,
    exiting: u64,
    gone: u64,
}

impl Seen {
    fn add(&mut self, rows: &[Row]) {
        for r in rows {
            let e = self.tasks.entry(r.pidfs).or_default();
            let sent = r.flags & flag::SIGNAL != 0;
            e.ok |= sent && r.err == 0;
            e.exiting |= r.exiting();
            e.released |= sent && r.err == -i64::from(libc::ESRCH);
        }
    }

    /// A walk after its signal found the task `pidfs` there and not
    /// exiting: whatever its signal returned, it was not released, and its
    /// `-ESRCH`, if it had one, is a failed signal (fail-closed).
    fn still_there(&mut self, pidfs: u64) {
        if let Some(k) = self.tasks.get_mut(&pidfs) {
            k.released = false;
        }
    }

    /// The rows of a walk without the signal that `left` keeps, each
    /// [`Seen::still_there`].
    fn left<'r>(&mut self, rows: &'r [Row], left: fn(&Row) -> bool) -> Vec<&'r Row> {
        let live: Vec<&Row> = rows.iter().filter(|r| left(r)).collect();
        for r in &live {
            self.still_there(r.pidfs);
        }
        live
    }

    fn ok(&self, pidfs: u64) -> bool {
        self.tasks.get(&pidfs).is_some_and(|k| k.ok)
    }

    fn counts(&self, count_errors: bool) -> Counts {
        let all = self.tasks.len() as u64;
        if count_errors {
            return Counts {
                signalled: all,
                failed: 0,
                exiting: 0,
                gone: 0,
            };
        }
        let signalled = self.tasks.values().filter(|k| k.ok).count() as u64;
        let exiting = self.tasks.values().filter(|k| !k.ok && k.exiting).count() as u64;
        let gone = self
            .tasks
            .values()
            .filter(|k| !k.ok && !k.exiting && k.released)
            .count() as u64;
        Counts {
            signalled,
            failed: all - signalled - exiting - gone,
            exiting,
            gone,
        }
    }
}

/// Signals every task `scope` matches, walking again until none is left
/// (`left` decides what is left), within `wait`; journals one `row` line
/// per task per walk and the step's `action` line with `extra`.
#[expect(clippy::too_many_arguments, reason = "the step's parts")]
fn signal_all(
    w: &mut dyn Walk,
    scope: Scope,
    row: &str,
    action: &str,
    extra: &str,
    left: fn(&Row) -> bool,
    count_errors: bool,
    wait: Duration,
    journal: &mut dyn FnMut(&str),
) -> Tasks {
    let t = Instant::now();
    let until = t + wait;
    let mut seen = Seen::default();
    let mut walks = 0;
    let mut errno = 0;
    let mut remaining = 0;
    let mut done = false;
    let mut log = RowLog::new(row);
    'walks: while walks < MAX_WALKS {
        walks += 1;
        match w.walk(scope, true) {
            Ok(rows) => {
                log.log(&rows, walks, journal);
                seen.add(&rows);
            }
            Err(e) => {
                errno = errno_of(&e);
                break;
            }
        }
        loop {
            let rows = match w.walk(scope, false) {
                Ok(rows) => rows,
                Err(e) => {
                    errno = errno_of(&e);
                    break 'walks;
                }
            };
            let live = seen.left(&rows, left);
            remaining = live.len() as u64;
            if live.is_empty() {
                done = true;
                break 'walks;
            }
            if Instant::now() >= until {
                break 'walks;
            }
            // A task never signalled: created since the last walk.
            if live.iter().any(|r| !seen.tasks.contains_key(&r.pidfs)) && walks < MAX_WALKS {
                continue 'walks;
            }
            // Only tasks whose signal failed are left: walk again for them,
            // while walks remain.
            if live.iter().all(|r| !seen.ok(r.pidfs)) && walks < MAX_WALKS {
                std::thread::sleep(Duration::from_millis(1));
                continue 'walks;
            }
            std::thread::sleep(Duration::from_micros(500));
        }
    }
    // After the walks run out, wait out the deadline for what is left.
    if !done && errno == 0 {
        loop {
            match w.walk(scope, false) {
                Ok(rows) => {
                    remaining = seen.left(&rows, left).len() as u64;
                    if remaining == 0 {
                        done = true;
                        break;
                    }
                }
                Err(e) => {
                    errno = errno_of(&e);
                    break;
                }
            }
            if Instant::now() >= until {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    log.finish(action, journal);
    let Counts {
        signalled,
        failed,
        exiting,
        gone,
    } = seen.counts(count_errors);
    let status = if errno != 0 {
        Status::Failed
    } else if done {
        Status::Confirmed
    } else if failed > 0 {
        Status::Failed
    } else {
        Status::Unknown
    };
    let out = Tasks {
        status,
        signalled,
        failed,
        exiting,
        gone,
        walks,
        left: remaining,
        errno,
        ms: ms_since(t),
    };
    journal(&out.line(action, extra));
    out
}

/// A task that is still there and not exiting (an exiting task cannot
/// return to user space, and a zombie is no task that runs).
const fn alive(r: &Row) -> bool {
    !r.exiting()
}

/// The planted [`Kill::Snapshot`]: signals each task listed before the
/// freeze by its pidfs inode, once, and waits for those.
fn signal_snapshot(
    w: &mut dyn Walk,
    slot: u64,
    listed: &[Row],
    count_errors: bool,
    wait: Duration,
    journal: &mut dyn FnMut(&str),
) -> Tasks {
    let t = Instant::now();
    let mut seen = Seen::default();
    let mut errno = 0;
    for r in listed {
        match w.walk(Scope::Pidfs(r.pidfs), true) {
            Ok(rows) => {
                for x in &rows {
                    journal(&format!("{TASK_ROW}{}", x.words(1)));
                }
                seen.add(&rows);
            }
            Err(e) => errno = errno_of(&e),
        }
    }
    let until = t + wait;
    let mut remaining;
    loop {
        remaining = w.walk(Scope::Run(slot), false).map_or(0, |rows| {
            let listed: Vec<Row> = rows
                .into_iter()
                .filter(|r| seen.tasks.contains_key(&r.pidfs))
                .collect();
            seen.left(&listed, alive).len() as u64
        });
        if remaining == 0 || Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let Counts {
        signalled,
        failed,
        exiting,
        gone,
    } = seen.counts(count_errors);
    let status = if remaining == 0 && errno == 0 {
        Status::Confirmed
    } else {
        Status::Unknown
    };
    let out = Tasks {
        status,
        signalled,
        failed,
        exiting,
        gone,
        walks: 1,
        left: remaining,
        errno,
        ms: ms_since(t),
    };
    journal(&out.line("kill-by-origin", ""));
    out
}

/// Responds to the first violation of the run in `slot`, whose cgroup is
/// `cg`.
///
/// Revoke, freeze, kill by origin, `cgroup.kill`, each journaled
/// through `journal` with its status. The caller has journaled the
/// violation and synced the journal. `launcher`, when the run has one to
/// ask, writes a cgroup file the kernel refuses the service.
pub fn violation(
    p: &Procedure,
    w: &mut dyn Walk,
    slot: u64,
    cg: &Cgroup<'_>,
    revoke: Option<&HelperHandle>,
    launcher: Option<&mut dyn Launcher>,
    journal: &mut dyn FnMut(&str),
) -> Outcome {
    respond_to(p, w, slot, Some(cg), revoke, launcher, journal)
}

/// The step line of a stop whose procedure skips the response: the
/// planted stop that only closes admission ([`Procedure::on_stop`]).
pub const STOP_NOT_DONE: &str = "stop-response status=unknown reason=not-done";

/// Responds to the run in `slot` because the service is stopping
/// (bn-3aka).
///
/// The steps of [`violation`] when the run's cgroup `cg` is known, and
/// otherwise kill by origin alone, the freeze and `cgroup.kill` journaled
/// `not-applicable` (a run admitted without its cgroup's descriptors). The
/// caller has journaled the `STOP` record and synced the journal.
///
/// `None`, with [`STOP_NOT_DONE`] journaled, under a planted procedure
/// that does not respond at a stop.
pub fn stop(
    p: &Procedure,
    w: &mut dyn Walk,
    slot: u64,
    cg: Option<&Cgroup<'_>>,
    revoke: Option<&HelperHandle>,
    launcher: Option<&mut dyn Launcher>,
    journal: &mut dyn FnMut(&str),
) -> Option<Outcome> {
    if p.on_stop == OnStop::Nothing {
        journal(STOP_NOT_DONE);
        return None;
    }
    Some(respond_to(p, w, slot, cg, revoke, launcher, journal))
}

/// How long one [`kill_again`] may take to confirm.
pub const KILL_AGAIN_WAIT: Duration = Duration::from_millis(200);

/// How long the service still waits for the runs a stop ended to close
/// after the last live task of their origins.
///
/// Only past [`Procedure::stop_settle`]; a close drains the ring for at
/// most the collector's close drain (2 s).
pub const STOP_CLOSE_GRACE: Duration = Duration::from_secs(10);

/// What one [`kill_again`] that acted did.
#[derive(Clone, Debug, PartialEq)]
pub struct Again {
    /// The step.
    pub tasks: Tasks,
    /// What the origin still has after it: its live tasks' rows (none when
    /// the step was confirmed), or the errno of the walk that could not
    /// tell, which counts as not empty.
    pub live: Result<Vec<Row>, i32>,
}

impl Again {
    /// Whether the origin is not seen empty after the step.
    #[must_use]
    pub fn survived(&self) -> bool {
        self.live.as_ref().map_or(true, |rows| !rows.is_empty())
    }
}

/// Kill by origin again for the run in `slot`, which a stop's response
/// ended and which has not closed (bn-3aka, review th-24hlay).
///
/// `None`, and nothing journaled, when a walk sees its origin with no live
/// task; otherwise the step (`kill-again`, its rows and its line, through
/// `journal`), which waits at most [`KILL_AGAIN_WAIT`], and what is left
/// of the origin after it. A walk that fails says nothing of the origin:
/// the step runs, and the origin counts as not empty.
pub fn kill_again(
    p: &Procedure,
    w: &mut dyn Walk,
    slot: u64,
    journal: &mut dyn FnMut(&str),
) -> Option<Again> {
    if w.walk(Scope::Run(slot), false)
        .is_ok_and(|rows| !rows.iter().any(alive))
    {
        return None;
    }
    let tasks = signal_all(
        w,
        Scope::Run(slot),
        TASK_ROW,
        "kill-again",
        "",
        alive,
        p.count_errors,
        KILL_AGAIN_WAIT,
        journal,
    );
    let live = if tasks.status == Status::Confirmed {
        Ok(Vec::new())
    } else {
        w.walk(Scope::Run(slot), false)
            .map(|rows| rows.into_iter().filter(alive).collect())
            .map_err(|e| errno_of(&e))
    };
    Some(Again { tasks, live })
}

/// A walk whose signals, and then walks, are forced to fail for a time.
///
/// Before `walks_until` every walk fails with `EIO`. Then before
/// `signals_until` a walk with `kill` set walks without signals instead,
/// and reports each row as a signal the helper refused (`-EBUSY`,
/// [`flag::FORCED`]), as the test sensor's `T_SIGNAL_FAIL` does. Only a
/// procedure with [`Forcing`] set uses it; the service's has none.
pub struct Forced<'a> {
    /// The walk.
    pub inner: &'a mut dyn Walk,
    /// When the signals work again.
    pub signals_until: Instant,
    /// When the walks work again.
    pub walks_until: Instant,
}

impl<'a> Forced<'a> {
    /// `inner` under `forcing`, from `from`, the first response.
    #[must_use]
    pub fn new(inner: &'a mut dyn Walk, forcing: &Forcing, from: Instant) -> Self {
        Self {
            inner,
            signals_until: from + forcing.fail_signals,
            walks_until: from + forcing.fail_walks,
        }
    }
}

impl Walk for Forced<'_> {
    fn walk(&mut self, scope: Scope, kill: bool) -> io::Result<Vec<Row>> {
        let now = Instant::now();
        if now < self.walks_until {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        if !kill || now >= self.signals_until {
            return self.inner.walk(scope, kill);
        }
        let mut rows = self.inner.walk(scope, false)?;
        for r in &mut rows {
            r.flags |= flag::SIGNAL | flag::FORCED;
            r.err = -i64::from(libc::EBUSY);
        }
        Ok(rows)
    }
}

/// The first step (bn-285i): the run's broker authority revoked in the
/// sensor, and read back. A run with no registered broker has nothing to
/// revoke, and the step says so rather than claim a revocation (review F4
/// of bn-1yt3).
fn revoke_step(helper: Option<&HelperHandle>, journal: &mut dyn FnMut(&str)) -> Status {
    const SCOPE: &str = "scope=registered-brokers";
    let Some(h) = helper else {
        journal(&format!("revoke status=not-applicable {SCOPE} brokers=0"));
        return Status::NotApplicable;
    };
    let began = Instant::now();
    let done = h.revoke();
    let ms = began.elapsed().as_secs_f64() * 1000.0;
    let (status, tail) = match done {
        Ok(Revoked::Matched) => (Status::Confirmed, String::new()),
        // Set, but the kernel has never matched the ledger's directory, so
        // nothing shows the refusal reaches the broker (review F1 of
        // bn-285i).
        Ok(Revoked::Unmatched) => (Status::Unknown, " reason=ledger-unmatched".to_owned()),
        Ok(Revoked::NotRegistered) => (Status::Failed, " reason=not-registered".to_owned()),
        Err(e) => (
            Status::Failed,
            format!(" errno={}", e.raw_os_error().unwrap_or(libc::EIO)),
        ),
    };
    journal(&format!(
        "revoke status={} {SCOPE} brokers=1 actuator=sensor ms={ms:.3}{tail}",
        status.word()
    ));
    status
}

/// A cgroup step that has no object: the run was admitted without its
/// cgroup's descriptors.
fn no_cgroup(action: &str, journal: &mut dyn FnMut(&str)) -> Write {
    journal(&format!("{action} status=not-applicable reason=no-cgroup"));
    Write {
        status: Status::NotApplicable,
        actuator: Actuator::None,
        errno: 0,
        ms: 0.0,
    }
}

/// The response's steps (see the module documentation): the cgroup's two
/// only with `cg`.
fn respond_to(
    p: &Procedure,
    w: &mut dyn Walk,
    slot: u64,
    cg: Option<&Cgroup<'_>>,
    helper: Option<&HelperHandle>,
    mut launcher: Option<&mut dyn Launcher>,
    journal: &mut dyn FnMut(&str),
) -> Outcome {
    let revoke = revoke_step(helper, journal);
    let listed = if p.kill == Kill::Snapshot {
        w.walk(Scope::Run(slot), false).unwrap_or_default()
    } else {
        Vec::new()
    };
    let freeze = match cg {
        Some(cg) => cgroup_write(
            "freeze",
            &event,
            cg.freeze,
            cg.dir,
            Ask::Freeze,
            &mut launcher,
            "frozen",
            1,
            p.freeze_wait,
            Status::Unknown,
            journal,
        ),
        None => no_cgroup("freeze", journal),
    };
    let kill = match p.kill {
        Kill::Origin => signal_all(
            w,
            Scope::Run(slot),
            TASK_ROW,
            "kill-by-origin",
            "",
            alive,
            p.count_errors,
            p.kill_wait,
            journal,
        ),
        Kill::Snapshot => signal_snapshot(w, slot, &listed, p.count_errors, p.kill_wait, journal),
        Kill::None => {
            journal("kill-by-origin status=unknown reason=not-done");
            Tasks {
                status: Status::Unknown,
                signalled: 0,
                failed: 0,
                exiting: 0,
                gone: 0,
                walks: 0,
                left: 0,
                errno: 0,
                ms: 0.0,
            }
        }
    };
    let cgroup_kill = match cg {
        Some(cg) => cgroup_write(
            "cgroup-kill",
            &event,
            cg.kill,
            cg.dir,
            Ask::Kill,
            &mut launcher,
            "populated",
            0,
            p.kill_wait,
            Status::Requested,
            journal,
        ),
        None => no_cgroup("cgroup-kill", journal),
    };
    let out = Outcome {
        revoke,
        freeze,
        kill,
        cgroup_kill,
    };
    journal(&out.summary());
    out
}

/// Empties the PID namespace of `recorded`, the enclosing boundary of a
/// run whose lineage is lost, when it was recorded in this boot (`boot`).
///
/// `None`, with a journal line saying why, for a run with no boundary
/// recorded, one recorded in another boot (its namespace ID may now name
/// any namespace), or when this boot's ID is not known. Journals each row
/// and the step.
pub fn boundary(
    p: &Procedure,
    w: &mut dyn Walk,
    recorded: Option<Boundary>,
    boot: Option<BootId>,
    journal: &mut dyn FnMut(&str),
) -> Option<Tasks> {
    let refuse = |journal: &mut dyn FnMut(&str), why: &str| {
        journal(&format!("pidns-kill status=unknown reason={why}"));
    };
    if !p.boundary {
        refuse(journal, "not-done");
        return None;
    }
    let Some(recorded) = recorded else {
        refuse(journal, "no-boundary-recorded");
        return None;
    };
    if p.check_boot {
        match boot {
            None => {
                refuse(journal, "boot-unknown");
                return None;
            }
            Some(b) if b != recorded.boot => {
                refuse(
                    journal,
                    &format!(
                        "other-boot recorded_boot={} boot={}",
                        recorded.boot.hex(),
                        b.hex()
                    ),
                );
                return None;
            }
            Some(_) => {}
        }
    }
    let ns = recorded.ns;
    let extra = format!("pidns={}/{} ", ns.id, ns.level);
    let out = signal_all(
        w,
        Scope::PidNs(ns),
        BOUNDARY_ROW,
        "pidns-kill",
        &extra,
        alive,
        p.count_errors,
        p.kill_wait,
        journal,
    );
    Some(out)
}

/// The step recovery journals, in place of a response by boundary, for a
/// lost run whose registration is there but did not read.
///
/// The boundary may be in it (or it was not whole), so the step settles
/// nothing ([`settled`]) and a later start that reads it responds (review
/// th-2xbjoc of bn-1yt3).
pub const REGISTRATION_UNREAD: &str = "pidns-kill status=unknown reason=registration-unread";

/// The step recovery journals for a lost run it reached too late.
///
/// It stands in place of a response by boundary for a run recovery reached
/// after its time for responses ran out
/// ([`super::collect::Collector::recover_bounded`]): it settles nothing
/// ([`settled`]), so a later start responds (review FN7 of bn-1yt3).
pub const DEFERRED: &str = "pidns-kill status=unknown reason=deferred";

/// Whether the lines of a response by boundary ([`boundary`]) settle the
/// run.
///
/// They do when its step says the namespace was confirmed emptied, or that no
/// later start could do more (no boundary was recorded, or it was
/// recorded in another boot). A boot not known, a walk or signal that
/// failed or was unknown, a registration that did not read
/// ([`REGISTRATION_UNREAD`]), or no step at all, does not settle it: a
/// later start in the same boot tries again (reviews th-2prr8u and
/// th-2xbjoc of bn-1yt3).
#[must_use]
pub fn settled<'a>(lines: impl IntoIterator<Item = &'a str>) -> bool {
    step_of(lines).is_some_and(|l| {
        let mut words = l.split(' ').skip(1);
        match (words.next(), words.next()) {
            (Some("status=confirmed"), _) => true,
            (Some("status=unknown"), Some(why)) => {
                why == "reason=no-boundary-recorded" || why == "reason=other-boot"
            }
            _ => false,
        }
    })
}

/// The step of a response by boundary's `lines`: the last `pidns-kill`
/// line, if any.
#[must_use]
pub fn step_of<'a>(lines: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    lines
        .into_iter()
        .filter(|l| l.starts_with("pidns-kill "))
        .last()
}

/// Whether `step` was a response tried.
///
/// It was when it is there and neither [`DEFERRED`] nor
/// [`REGISTRATION_UNREAD`], which stand in place of one. Recovery keeps,
/// in a run's retried marker, the number and the step of its last try that
/// did not settle it, and writes nothing for a step that was no try; it
/// retries first the runs tried longest ago, so every run that does not
/// settle has its turn (bn-1rap; review R2 of bn-9e1y).
#[must_use]
pub fn tried(step: Option<&str>) -> bool {
    step.is_some_and(|s| s != DEFERRED && s != REGISTRATION_UNREAD)
}

/// Whether `step` is a try that did not settle the run.
///
/// A response by its boundary was made ([`tried`]) and its PID namespace
/// was not confirmed emptied ([`settled`]).
///
/// That is a walk or a signal that failed (`status=failed`), tasks left
/// after `SIGKILL` at the deadline (`status=unknown … left=N`), or this
/// boot's ID not known (`reason=boot-unknown`). In this boot a later start
/// may find the same, and the first start after a reboot settles the run,
/// its boundary being of another boot; so install's gate advises a start
/// and, if the run is still open, a reboot and a start (bn-1rap; review R3
/// of bn-9e1y).
#[must_use]
pub fn unsettled_try(step: Option<&str>) -> bool {
    tried(step) && !step.is_some_and(|s| settled([s]))
}

/// Whether a response by `recorded` in the boot `boot` would act.
///
/// It signals only in the boot its boundary was recorded in ([`boundary`]),
/// and otherwise journals a step at once (`other-boot`, which settles the
/// run, or `boot-unknown`). Recovery defers only a response that would
/// act, since only that one can take its time (review N7 of bn-9e1y's
/// recheck).
#[must_use]
pub fn acts(recorded: &Boundary, boot: Option<BootId>) -> bool {
    boot == Some(recorded.boot)
}

/// The journal line of a violation, written and synced before the
/// response.
///
/// It holds the record's sequence number, kind, rule and task, and the
/// time from the event to now in microseconds (`detect_us`, by
/// `CLOCK_MONOTONIC`, the clock of the sensor's `ts`).
#[must_use]
pub fn violation_line(seq: u64, kind: u16, rule: &str, pidfs: u64, ts: u64) -> String {
    let now = monotonic_ns();
    let mut s = format!("violation seq={seq} kind={kind} rule={rule} pidfs={pidfs} ts={ts}");
    let _ = write!(s, " detect_us={}", now.saturating_sub(ts) / 1000);
    s
}

/// Why the service ends a run (bn-1yt3, bn-3aka).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// The live detector found a violation.
    Violation,
    /// The live detector could not judge a send that had an effect: its
    /// connection's serial may be one the detector's table evicted (review
    /// B1 of bn-1yt3), so a violation may be among the run's sends.
    Unjudged,
    /// The service is stopping, and ends every run it admitted (the user's
    /// decision of 2026-12-14; bn-3aka).
    Stopped,
    /// The journals failed while the service was serving: it ends every
    /// run it admitted, as at a stop, and exits (review S8 of bn-3aka).
    JournalFailed,
}

impl Ending {
    /// Its word, in the launcher's notice and the `RESPOND` status line.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Violation => "violation",
            Self::Unjudged => "unjudged",
            Self::Stopped => "stopped",
            Self::JournalFailed => "journal-failed",
        }
    }

    /// Every ending.
    pub const ALL: [Self; 4] = [
        Self::Violation,
        Self::Unjudged,
        Self::Stopped,
        Self::JournalFailed,
    ];

    /// The ending of `word` ([`Ending::word`]).
    #[must_use]
    pub fn of_word(word: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|e| e.word().as_bytes() == word)
    }
}

/// What the response to a run begins with, and its evidence line.
///
/// After the run's detector judged the events admitted (bn-1yt3): the
/// violation `found`, else the send the detector could not judge
/// (`unjudged`), with the line to journal and sync first; `None`: nothing
/// to respond to.
///
/// A send held past what the detector holds is not one: the record it
/// waits for was lost, maybe by another run, and a loss makes a run
/// incomplete, not ended (the user's decision of 2026-12-14; review S1).
#[must_use]
pub fn evidence(
    found: Option<&super::evaluate::Finding>,
    unjudged: Option<&super::evaluate::Unjudged>,
) -> Option<(Ending, String)> {
    if let Some(f) = found {
        let e = &f.event;
        return Some((
            Ending::Violation,
            violation_line(e.seq, e.kind, f.decision.rule.name(), e.pidfs, e.ts),
        ));
    }
    unjudged.map(|u| (Ending::Unjudged, unjudged_line(u)))
}

/// The evidence line of a response to a send the detector could not
/// judge (review B1 of bn-1yt3).
///
/// It holds the record's sequence number, kind, serial and task, the
/// highest serial the detector's table had evicted (`mark`), and the time
/// from the event to now (`detect_us`).
#[must_use]
pub fn unjudged_line(u: &super::evaluate::Unjudged) -> String {
    let e = &u.event;
    let now = monotonic_ns();
    format!(
        "unjudged reason=evicted seq={} kind={} serial={} mark={} pidfs={} ts={} detect_us={}",
        e.seq,
        e.kind,
        e.a2,
        u.mark,
        e.pidfs,
        e.ts,
        now.saturating_sub(e.ts) / 1000
    )
}

/// `CLOCK_MONOTONIC` in nanoseconds, the clock of the sensor's `ts`.
#[must_use]
pub fn monotonic_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes the timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) };
    u64::try_from(t.tv_sec).unwrap_or(0) * 1_000_000_000 + u64::try_from(t.tv_nsec).unwrap_or(0)
}

/// The steps of responses by boundary as [`boundary`] writes them, made
/// against a scripted walk, for the tests of the modules that read steps
/// (recovery's order, install's gate; review N2 of bn-9e1y's recheck).
#[cfg(test)]
pub(crate) mod scripted {
    use super::{BootId, Boundary, PidNs, Procedure, Row, Scope, Walk, boundary, flag};
    use std::io;
    use std::time::Duration;

    /// What the one task of the namespace does.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Task {
        /// Signalled with 0, and gone by the next walk.
        Ends,
        /// Signalled with 0, and still there, not exiting, at the deadline
        /// (a task that outlives `SIGKILL`, in uninterruptible sleep).
        Stays,
        /// Its signal fails (`-EBUSY`), and it stays.
        Refused,
        /// The walk itself fails (`EIO`).
        WalkFails,
    }

    struct One(Task, bool);

    impl Walk for One {
        fn walk(&mut self, _: Scope, kill: bool) -> io::Result<Vec<Row>> {
            if self.0 == Task::WalkFails {
                return Err(io::Error::from_raw_os_error(libc::EIO));
            }
            if self.1 {
                return Ok(Vec::new());
            }
            let mut r = Row {
                pid: 100,
                tgid: 100,
                flags: 0,
                err: 0,
                run: 0,
                birth: 0,
                pidfs: 7,
                cgid: 1,
                ns_id: 9,
                level: 1,
                nr: 1,
            };
            if kill {
                r.flags = flag::SIGNAL;
                if self.0 == Task::Refused {
                    r.err = -i64::from(libc::EBUSY);
                } else if self.0 == Task::Ends {
                    self.1 = true;
                }
            }
            Ok(vec![r])
        }
    }

    /// The boundary the tests record: namespace 9 at level 1, in boot
    /// `0x1234`.
    pub fn recorded() -> Boundary {
        Boundary {
            ns: PidNs::new(9, 1).expect("a namespace"),
            boot: BootId(0x1234),
        }
    }

    /// The lines [`boundary`] journals with the service's procedure (its
    /// wait cut to 20 ms) for `recorded` in boot `boot`, against a namespace
    /// whose one task does `task`.
    pub fn lines(task: Task, recorded: Option<Boundary>, boot: Option<BootId>) -> Vec<String> {
        let p = Procedure {
            kill_wait: Duration::from_millis(20),
            ..Procedure::SERVICE
        };
        let mut out = Vec::new();
        boundary(&p, &mut One(task, false), recorded, boot, &mut |l| {
            out.push(l.to_owned());
        });
        out
    }

    /// The step of [`lines`] for the recorded boundary in its own boot.
    pub fn step(task: Task) -> String {
        let r = recorded();
        super::step_of(
            lines(task, Some(r), Some(r.boot))
                .iter()
                .map(String::as_str),
        )
        .expect("a step")
        .to_owned()
    }
}

#[cfg(test)]
#[path = "respond_tests.rs"]
mod tests;
