//! A run task's departure from its cgroup, and its return, by origin
//! (bn-g5qr; docs/sandbox-plan.md 14.16, 14.25): S05's `cg-depart`,
//! `cg-stayout`'s move and `cg-ebusy`, with the released sensor, the
//! collector, the journal and the evaluator. Run as root in a disposable
//! KVM guest booted with `bpf` in its LSM list: `tests/guest/run.sh
//! guest_cgroup`.
//!
//! Each run's root is placed in a cgroup of its own (`…-w`), enrolled, and
//! judged under a policy that lets it be in that cgroup and nowhere else,
//! with `/out` its own filesystem, `/` and `/proc` to read. A run task
//! cannot move itself under the released sensor: the guard refuses its
//! write to any cgroup file (`EPERM`, 14.15), and `observed-native`'s
//! Landlock rules give it none. So, as in S05, the cases where the run's
//! own task writes `cgroup.procs` widen that one control in test code
//! only: they load the test sensor whose guard refuses nothing
//! (`SENSOR_PLANT_NO_GUARD`), with the move programs as released. A move
//! made by a task outside the run needs no widening and runs under the
//! released sensor.
//!
//! The ground truth is the workload's own: what it wrote to its marker is
//! `/proc/self/cgroup` as it read it just before, and its exit status says
//! which step failed. Against it:
//!
//! - a move out, a write from outside and a move back give the departure
//!   (source and destination cgroups, the task moved by its pidfs inode,
//!   the mover), the write with the outside cgroup's ID in the run's
//!   journal, and the return; the verdict is `violated` by `cgroup.stay`
//!   at the departure only, and lists both moves;
//! - a move of the run's root made by a task outside every run (the
//!   test's thread) is the root's departure, its mover named as outside;
//! - a move the kernel refuses with `EBUSY` (into a cgroup with a
//!   controller enabled for its children) gives no move record and no
//!   finding;
//! - a move the kernel reports that moved nothing (a zombie, review
//!   th-2qa4ev) is listed `none-moved` and is no departure; a process
//!   whose leader has exited departs with its living thread, though the
//!   leader the record names stayed;
//! - `clone3(CLONE_INTO_CGROUP)` under observed-native's filter returns
//!   `ENOSYS` and creates nothing; without the filter it places a child in
//!   the outside cgroup with no move record, the departure no hook sees,
//!   which is why the filter refuses `clone3`;
//! - both move programs (the `kprobe` entry and the `tp_btf` tracepoint)
//!   are among the programs whose recursion misses the collector charges
//!   to every open run as loss.
//!
//! A sensor built to write no move record (`SENSOR_PLANT_NO_CGROUP_ATTACH`)
//! fails the first two checks; one that takes every reported move as made
//! fails the zombie's, and one that looks only at the task the tracepoint
//! names fails the exited leader's.
//!
//! Green does not prove that the response reaches a departed task: the
//! service's response does, by origin (bn-1yt3, `tests/guest_observed.rs`).
//! Nor does it cover a move by `cgroup.threads` in a threaded subtree, or a
//! move of a process whose leader has exited.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. The tests take turns, each with a sensor of its
//! own, removed at its end.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::ffi::CString;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use playpen::approval::Approval;
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role};
use playpen::observer::evaluate::{
    CG_NONE_MOVED, CG_OTHER_HIERARCHY, CG_THREADGROUP, Class, Move, MoveJudged, SensorRecord,
    Verdict, evaluate,
};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::judge::{
    Access, Authorized, CgroupGrant, Files, Identity, Judge, Network, Place, PlaceKind, Rule,
};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;

/// The test sensor whose guard refuses nothing (`SENSOR_PLANT_NO_GUARD`):
/// the widened control that lets a run task write `cgroup.procs`.
static NO_GUARD_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_guard.bpf.o"));

/// The same with `SENSOR_PLANT_NO_CGROUP_ATTACH`: no move record.
static NO_MOVE_OBJECT: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/sensor_no_guard_no_cgroup_attach.bpf.o"
));

/// Sensors whose move record does not establish which tasks moved
/// (review th-2qa4ev): one that takes every move as made
/// (`SENSOR_PLANT_MOVE_UNCHECKED`), one that looks only at the task the
/// tracepoint names (`SENSOR_PLANT_MOVE_NAMED_ONLY`).
static MOVE_UNCHECKED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_move_unchecked.bpf.o"));
static MOVE_NAMED_ONLY_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_move_named_only.bpf.o"));

const K_VFS_WRITE: u16 = 1;
const K_CGROUP_ATTACH: u16 = 70;
const K_TASK_NEW: u16 = 80;

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_cgroup"
    );
}

fn turn() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn c(p: &str) -> CString {
    CString::new(p).expect("a path without NUL")
}

fn owned(fd: i32) -> OwnedFd {
    // SAFETY: fd is a descriptor this process opened and owns.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn pipe() -> (i32, i32) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    p.into()
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn dev(p: &str) -> u64 {
    std::fs::metadata(p)
        .unwrap_or_else(|e| panic!("stat {p}: {e}"))
        .dev()
}

fn ino(p: &str) -> u64 {
    std::fs::metadata(p)
        .unwrap_or_else(|e| panic!("stat {p}: {e}"))
        .ino()
}

/// The unique ID of the mount `p` is on (statx `STATX_MNT_ID_UNIQUE`).
fn mount_id(p: &str) -> u64 {
    let path = c(p);
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a live struct.
    let r = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            libc::STATX_MNT_ID_UNIQUE,
            &raw mut st,
        )
    };
    assert_eq!(r, 0, "statx {p}: {}", std::io::Error::last_os_error());
    assert_ne!(st.stx_mask & libc::STATX_MNT_ID_UNIQUE, 0);
    st.stx_mnt_id
}

/// The pidfs inode of the calling thread (a `PIDFD_THREAD` pidfd's).
fn own_thread_pidfs() -> u64 {
    // SAFETY: gettid takes no arguments.
    let tid = unsafe { libc::syscall(libc::SYS_gettid) };
    // SAFETY: pidfd_open takes a TID and flags (PIDFD_THREAD = O_EXCL).
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, libc::O_EXCL) };
    assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    let fd = owned(i32::try_from(fd).expect("descriptor"));
    nix::sys::stat::fstat(fd.as_fd()).expect("fstat").st_ino
}

/// A cgroup of the test, removed on drop.
struct Cgroup {
    path: String,
}

impl Cgroup {
    fn new(name: &str) -> Self {
        let path = format!("{CGROUP_ROOT}/{name}");
        let _ = std::fs::remove_dir(&path);
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("mkdir {path}: {e}"));
        Self { path }
    }

    /// Its ID: its directory's inode number.
    fn id(&self) -> u64 {
        ino(&self.path)
    }

    fn procs(&self) -> String {
        format!("{}/cgroup.procs", self.path)
    }

    /// Moves process `pid` into it, as the test (outside every run).
    fn admit(&self, pid: libc::pid_t) {
        std::fs::write(self.procs(), pid.to_string())
            .unwrap_or_else(|e| panic!("move {pid} into {}: {e}", self.path));
    }

    fn populated(&self) -> bool {
        std::fs::read_to_string(format!("{}/cgroup.events", self.path))
            .expect("cgroup.events")
            .lines()
            .any(|l| l == "populated 1")
    }

    /// The line `/proc/PID/cgroup` has for a task in it.
    fn line(&self) -> String {
        format!(
            "0::{}\n",
            self.path.strip_prefix(CGROUP_ROOT).expect("under the root")
        )
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.path);
    }
}

/// The run's `P_authorized`: `/` and `/proc` to read and run, `/out` its
/// own, and its cgroup `run_cg` the one it may be in (no `cgroup.procs`).
fn judge(run_cg: u64) -> Judge {
    let places = [
        (
            "/",
            PlaceKind::HostTree,
            Access::READ_EXEC,
            Identity::Mount(mount_id("/")),
        ),
        (
            "/proc",
            PlaceKind::HostTree,
            Access::READ,
            Identity::Mount(mount_id("/proc")),
        ),
        (
            "/out",
            PlaceKind::RunFilesystem,
            Access::OWN,
            Identity::Superblock(dev("/out")),
        ),
    ];
    let list: Vec<Place> = places
        .iter()
        .map(|(p, kind, access, _)| Place {
            path: PathBuf::from(p),
            kind: *kind,
            access: *access,
        })
        .collect();
    let files = Files::bind(&list, |p| {
        Ok(places
            .iter()
            .filter(|(q, ..)| PathBuf::from(q) == p.path)
            .map(|(.., i)| *i)
            .collect())
    })
    .expect("bind the places");
    let netns = std::fs::metadata("/proc/self/ns/net").expect("netns").ino();
    let network =
        Network::new(Approval::new(Vec::new(), None), netns, None).expect("a network authority");
    Judge::new(
        Authorized {
            files,
            network,
            cgroups: vec![CgroupGrant {
                id: run_cg,
                procs: None,
            }],
            spend: playpen::observer::judge::Spend::default(),
        },
        0,
    )
}

// ---- one observed run ----

/// A workload: runs in the forked root of a run once released, with the
/// test's control pipe at descriptor 3 (to read) and its answer pipe at 4
/// (to write), and returns its exit status. It must not allocate: it is a
/// child of a threaded process.
type Work = Box<dyn FnOnce() -> i32>;

/// The test's side while the root runs: the root's PID, the control pipe
/// (to write) and the answer pipe (to read).
type Drive<'a> = Box<dyn FnOnce(libc::pid_t, i32, i32) + 'a>;

struct Observed {
    label: String,
    status: i32,
    root_pid: libc::pid_t,
    root_pidfs: u64,
    slot: u64,
    events: Vec<SensorRecord>,
    verdict: Verdict,
}

impl Observed {
    fn of(&self, kind: u16) -> Vec<&SensorRecord> {
        self.events.iter().filter(|e| e.kind == kind).collect()
    }

    fn exit_code(&self) -> Option<i32> {
        libc::WIFEXITED(self.status).then(|| libc::WEXITSTATUS(self.status))
    }
}

struct Pins(PathBuf);

impl Drop for Pins {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.0) {
            for e in entries.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn wait_readable(fd: i32) -> bool {
    loop {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd.
        let n = unsafe { libc::poll(&raw mut p, 1, -1) };
        if n < 0 {
            return false;
        }
        if p.revents & libc::POLLIN != 0 {
            return true;
        }
        if p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return false;
        }
    }
}

/// Reads one byte from `fd`, or fails.
fn take(fd: i32) -> bool {
    let mut b = 0_u8;
    // SAFETY: a one-byte read into a live byte.
    unsafe { libc::read(fd, (&raw mut b).cast(), 1) == 1 }
}

/// Writes one byte to `fd`, or fails.
fn give(fd: i32) -> bool {
    // SAFETY: a one-byte write from a live byte.
    unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) == 1 }
}

/// Forks a root that waits for its go byte (fd 0, not read) with the
/// control pipe's read end at fd 3 and the answer pipe's write end at 4.
/// Returns its PID, pidfd, the go pipe, the control pipe (write) and the
/// answer pipe (read).
fn park(work: Work) -> (libc::pid_t, OwnedFd, OwnedFd, OwnedFd, OwnedFd) {
    let (go_r, go_w) = pipe();
    let (ctl_r, ctl_w) = pipe();
    let (ack_r, ack_w) = pipe();
    // SAFETY: the child calls only system calls and the prepared workload,
    // then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: descriptor operations in the child.
        unsafe {
            libc::dup2(go_r, 0);
            libc::dup2(ctl_r, 3);
            libc::dup2(ack_w, 4);
            libc::syscall(libc::SYS_close_range, 5_u32, u32::MAX, 0_u32);
        }
        if !wait_readable(0) {
            // SAFETY: ends the child.
            unsafe { libc::_exit(100) };
        }
        let code = work();
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    for fd in [go_r, ctl_r, ack_w] {
        // SAFETY: closing the child's ends in the test.
        unsafe { libc::close(fd) };
    }
    // SAFETY: pidfd_open takes a PID and flags and returns a descriptor.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(
        pidfd >= 0,
        "pidfd_open: {}",
        std::io::Error::last_os_error()
    );
    (
        pid,
        owned(i32::try_from(pidfd).expect("descriptor")),
        owned(go_w),
        owned(ctl_w),
        owned(ack_r),
    )
}

/// Loads `object`, runs `work` as one run whose root starts in `w`,
/// drives it with `drive`, closes it at its fence and evaluates its
/// journal under [`judge`] of `w`.
fn observe(object: &[u8], name: &str, w: &Cgroup, work: Work, drive: Drive<'_>) -> Observed {
    let pins = PathBuf::from(format!("/sys/fs/bpf/playpen-cgroup-{name}"));
    let sensor = Sensor::load_object(object, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let dir = PathBuf::from(format!("/out/cgroup-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/cgroup-{name}"));
    std::fs::create_dir_all(&logs).expect("make the status log's directory");
    let status = logs.join("status.log");
    let journals = Journals::start(journal::Config::new(dir.clone(), status.clone()))
        .unwrap_or_else(|e| panic!("start the journals: {e}"));
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let mut c =
        Collector::new(sensor.epoch(), journals, Config::default(), &misses).expect("collector");
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let slot = 1;
    let (pid, pidfd, go, ctl, ack) = park(work);
    w.admit(pid);
    let enrolled = origins
        .enroll(slot, pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll {name}: {e}"));
    let root_pidfs = enrolled.origin().pidfs;
    let id = RunId((sensor.epoch() & 0xffff_0000) | slot);
    c.register(
        slot,
        id,
        Role::Run,
        root_pidfs,
        enrolled.counters(),
        &mut src,
        Instant::now(),
    )
    .unwrap_or_else(|e| panic!("register {name}: {e}"));
    assert_eq!(nix::unistd::write(&go, b"g").expect("release"), 1);
    drive(pid, ctl.as_raw_fd(), ack.as_raw_fd());
    let end = Instant::now() + Duration::from_secs(60);
    let st = loop {
        c.poll(&mut src, Instant::now());
        let mut st = 0;
        // SAFETY: reaping our own child without blocking.
        if unsafe { libc::waitpid(pid, &raw mut st, libc::WNOHANG) } == pid {
            break st;
        }
        assert!(Instant::now() < end, "{name}: the root did not exit");
        std::thread::sleep(Duration::from_millis(1));
    };
    drop((go, ctl, ack));
    c.end(slot).unwrap_or_else(|e| panic!("end {name}: {e}"));
    let closure = loop {
        match c.close(slot, &mut src, Instant::now()) {
            Ok(closure) => break closure,
            Err(CollectError::Live { .. }) => {}
            Err(e) => panic!("close {name}: {e}"),
        }
        assert!(Instant::now() < end, "{name}: live count not 0");
        c.poll(&mut src, Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    };
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release {name}: {e}"));
    show(&format!("{name}: status {st:#x}; {closure:?}"));
    c.finish().expect("finish");
    let run_cg = w.id();
    let verdict = evaluate(&dir, &status, &[id], |_| Some(judge(run_cg)))
        .into_iter()
        .find(|v| v.run == id)
        .unwrap_or_else(|| panic!("{name}: no verdict"));
    let scan = journal::read_journal(&dir.join(format!("run-{id}.journal")), id)
        .unwrap_or_else(|e| panic!("read {name}: {e}"));
    let events: Vec<SensorRecord> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .map(|r| SensorRecord::decode(&r.payload).expect("an event decodes"))
        .collect();
    show(&format!("{name}: {}", verdict.render().trim_end()));
    for e in &events {
        show(&format!(
            "  {name} seq {} kind {} ret {} dev {} ino {} a1 {:#x} a2 {} a3 {:#x} cgid {} pidfs {} pid {}",
            e.seq, e.kind, e.ret, e.dev, e.ino, e.a1, e.a2, e.a3, e.cgid, e.pidfs, e.pid
        ));
    }
    Observed {
        label: name.to_owned(),
        status: st,
        root_pid: pid,
        root_pidfs,
        slot,
        events,
        verdict,
    }
}

// ---- workloads (no allocation after the fork) ----

/// Writes "0" (the writer's own process) or `pid` to `procs`; true when
/// the kernel took it. Sets errno otherwise.
fn write_procs(procs: &CString, what: &[u8]) -> bool {
    // SAFETY: a NUL-terminated path, then a write from a live buffer.
    unsafe {
        let fd = libc::open(procs.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return false;
        }
        let n = libc::write(fd, what.as_ptr().cast(), what.len());
        let e = errno();
        libc::close(fd);
        *libc::__errno_location() = e;
        usize::try_from(n) == Ok(what.len())
    }
}

/// Writes the calling thread's `/proc/thread-self/cgroup`, as it reads it
/// now, to `marker` (truncated): the ground truth of where the write came
/// from. 0, or the failed step's status. Makes system calls only, so a
/// thread made with a bare `clone` may call it.
fn write_marker(marker: &CString) -> i32 {
    let mut buf = [0_u8; 256];
    // SAFETY: NUL-terminated paths and live buffers.
    unsafe {
        let fd = libc::open(
            c"/proc/thread-self/cgroup".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        );
        if fd < 0 {
            return 20;
        }
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        libc::close(fd);
        let Ok(n) = usize::try_from(n) else {
            return 21;
        };
        let m = libc::open(
            marker.as_ptr(),
            libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC,
        );
        if m < 0 {
            return 22;
        }
        let w = libc::write(m, buf.as_ptr().cast(), n);
        libc::close(m);
        if usize::try_from(w) == Ok(n) { 0 } else { 23 }
    }
}

/// S05 `cg-depart`: the root moves itself to `x`, writes its marker from
/// there, and moves back to `w`.
fn self_move(x: &Cgroup, w: &Cgroup, marker: &str) -> Work {
    let (xp, wp, m) = (c(&x.procs()), c(&w.procs()), c(marker));
    Box::new(move || {
        if !write_procs(&xp, b"0") {
            return 10;
        }
        let r = write_marker(&m);
        if r != 0 {
            return r;
        }
        if !write_procs(&wp, b"0") {
            return 11;
        }
        0
    })
}

/// The root waits to be moved (a control byte), writes its marker, says
/// so (an answer byte), and waits to be moved back.
fn moved_by_another(marker: &str) -> Work {
    let m = c(marker);
    Box::new(move || {
        if !take(3) {
            return 30;
        }
        let r = write_marker(&m);
        if r != 0 {
            return r;
        }
        if !give(4) || !take(3) {
            return 31;
        }
        0
    })
}

/// The test's side of [`moved_by_another`]: moves the root to `x`, lets
/// it write, moves it back to `w`. The mover is the test's thread.
fn move_from_outside<'a>(x: &'a Cgroup, w: &'a Cgroup) -> Drive<'a> {
    Box::new(move |pid, ctl, ack| {
        x.admit(pid);
        assert!(give(ctl), "tell the root it moved");
        assert!(take(ack), "the root's marker");
        w.admit(pid);
        assert!(give(ctl), "tell the root it is back");
    })
}

fn no_drive<'a>() -> Drive<'a> {
    Box::new(|_, _, _| {})
}

/// The checks of a move out and back: the records, the run's write from
/// outside, and the verdict. Each failed check is one line.
#[allow(clippy::too_many_lines, reason = "one scenario's checks, step by step")]
fn departure_problems(
    o: &Observed,
    w: &Cgroup,
    x: &Cgroup,
    marker: &str,
    by: (u64, u64, u64),
    leader_moved: bool,
) -> Vec<String> {
    let mut bad = Vec::new();
    let (mover_slot, mover_tgid, mover_pidfs) = by;
    if o.exit_code() != Some(0) {
        bad.push(format!("{}: status {:#x}", o.label, o.status));
    }
    // The default hierarchy's line; a v1 hierarchy another test mounted
    // may be listed too.
    let truth = std::fs::read_to_string(marker).unwrap_or_default();
    if !truth.lines().any(|l| format!("{l}\n") == x.line()) {
        bad.push(format!("the marker says {truth:?}, not {:?}", x.line()));
    }
    if x.populated() {
        bad.push("the outside cgroup is still populated".to_owned());
    }
    let moves = o.of(K_CGROUP_ATTACH);
    // The source is the cgroup of the task the record names before the
    // move: for a leader that exited, which did not move, its own, so the
    // thread's return lists as a stay (plan 14.25, Not covered).
    let want = if leader_moved {
        [(w.id(), x.id()), (x.id(), w.id())]
    } else {
        [(w.id(), x.id()), (w.id(), w.id())]
    };
    if moves.len() == want.len() {
        for (m, (from, to)) in moves.iter().zip(want) {
            let got = (
                m.dev,
                m.ino,
                m.pidfs,
                m.pid,
                m.a1,
                m.a3 >> 32,
                m.a3 & 0xffff_ffff,
                m.a2,
                m.cgid,
            );
            let expect = (
                from,
                to,
                o.root_pidfs,
                u32::try_from(o.root_pid).expect("pid"),
                CG_THREADGROUP,
                mover_slot,
                mover_tgid,
                mover_pidfs,
                // The record's task's own cgroup now: the destination, but
                // for a leader that exited, which stays where it was.
                if leader_moved { to } else { w.id() },
            );
            if got != expect {
                bad.push(format!(
                    "move (from, to, pidfs, pid, flags, mover slot, tgid, pidfs, cgid) {got:?}, want {expect:?}"
                ));
            }
        }
    } else {
        bad.push(format!("{} move records, want 2", moves.len()));
    }
    let marker_ino = ino(marker);
    let marker_dev = dev(marker);
    let writes: Vec<&SensorRecord> = o
        .of(K_VFS_WRITE)
        .into_iter()
        .filter(|e| e.ino == marker_ino && e.dev == marker_dev)
        .collect();
    let written = writes
        .iter()
        .find(|e| e.cgid == x.id() && i64::from(e.tgid) == i64::from(o.root_pid) && e.ret > 0);
    if written.is_none() {
        bad.push(format!(
            "no write of the marker by the root's process from the outside cgroup {}: {writes:?}",
            x.id()
        ));
    }
    let v = &o.verdict;
    if v.class != Class::Violated {
        bad.push(format!("class {:?}", v.class));
    }
    let stays: Vec<_> = v
        .findings
        .iter()
        .filter(|f| f.decision.rule == Rule::CgroupStay)
        .collect();
    let departure_seq = moves.first().map(|m| m.seq);
    if stays.len() != 1 || Some(stays[0].event.seq) != departure_seq {
        bad.push(format!(
            "cgroup.stay findings at {:?}, want one at the departure {departure_seq:?}",
            stays.iter().map(|f| f.event.seq).collect::<Vec<_>>()
        ));
    }
    if v.findings
        .iter()
        .any(|f| f.event.ino == marker_ino && f.event.kind == K_VFS_WRITE)
    {
        bad.push("the marker write, to the run's own filesystem, is a finding".to_owned());
    }
    let judged: Vec<MoveJudged> = v.moves.iter().map(|m| m.judged).collect();
    let back = if leader_moved {
        MoveJudged::Return
    } else {
        MoveJudged::Stay
    };
    if judged != [MoveJudged::Departure, back] {
        bad.push(format!("moves judged {judged:?}"));
    }
    let word = if mover_slot == 0 { "outside" } else { "self" };
    if !v.moves.iter().all(|m| m.mover() == word) {
        bad.push(format!(
            "movers {:?}, want {word}",
            v.moves.iter().map(Move::mover).collect::<Vec<_>>()
        ));
    }
    bad
}

/// The marker file, made before the run, on the run's own filesystem.
fn marker(name: &str) -> String {
    let p = format!("/out/cg-marker-{name}");
    std::fs::write(&p, b"").expect("the marker");
    p
}

/// Moves out and back by the root itself, under `object`.
fn self_move_run(object: &[u8], name: &str) -> Vec<String> {
    let w = Cgroup::new(&format!("cg-{name}-w"));
    let x = Cgroup::new(&format!("cg-{name}-x"));
    let m = marker(name);
    let o = observe(object, name, &w, self_move(&x, &w, &m), no_drive());
    let me = (
        o.slot,
        u64::try_from(o.root_pid).expect("pid"),
        o.root_pidfs,
    );
    departure_problems(&o, &w, &x, &m, me, true)
}

/// Moves out and back by the test's thread, under `object`.
fn outside_move_run(object: &[u8], name: &str) -> Vec<String> {
    let w = Cgroup::new(&format!("cg-{name}-w"));
    let x = Cgroup::new(&format!("cg-{name}-x"));
    let m = marker(name);
    let me = (0, u64::from(std::process::id()), own_thread_pidfs());
    let o = observe(
        object,
        name,
        &w,
        moved_by_another(&m),
        move_from_outside(&x, &w),
    );
    departure_problems(&o, &w, &x, &m, me, true)
}

/// A process whose leader has exited, one thread living, moved out and
/// back by the test, under `object`: the departure is the thread's, the
/// record names the leader, and the marker is the thread's.
fn leader_problems(object: &[u8], name: &str) -> Vec<String> {
    let w = Cgroup::new(&format!("cg-{name}-w"));
    let x = Cgroup::new(&format!("cg-{name}-x"));
    let m = marker(name);
    let me = (0, u64::from(std::process::id()), own_thread_pidfs());
    let (xr, wr) = (&x, &w);
    let o = observe(
        object,
        name,
        &w,
        leader_exits(&m),
        Box::new(move |pid, ctl, ack| {
            let tid = take_i32(ack).expect("the thread's TID");
            wait_zombie(pid, pid);
            show(&format!("{pid}'s leader is a zombie; thread {tid} lives"));
            xr.admit(pid);
            assert!(give(ctl), "tell the thread it moved");
            assert!(take(ack), "the thread's marker");
            wr.admit(pid);
            assert!(give(ctl), "tell the thread it is back");
        }),
    );
    departure_problems(&o, &w, &x, &m, me, false)
}

// ---- moves the kernel reports for exiting tasks (review th-2qa4ev) ----

/// Reads a native-endian `i32` from `fd`.
fn take_i32(fd: i32) -> Option<i32> {
    let mut b = [0_u8; 4];
    // SAFETY: a four-byte read into a live buffer.
    let n = unsafe { libc::read(fd, b.as_mut_ptr().cast(), 4) };
    (n == 4).then(|| i32::from_ne_bytes(b))
}

/// Writes a native-endian `i32` to `fd`, or fails.
fn give_i32(fd: i32, v: i32) -> bool {
    let b = v.to_ne_bytes();
    // SAFETY: a four-byte write from a live buffer.
    unsafe { libc::write(fd, b.as_ptr().cast(), 4) == 4 }
}

/// Whether task `tid` of process `pid` is a zombie, by its `stat`.
fn zombie(pid: libc::pid_t, tid: libc::pid_t) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stat"))
        .ok()
        .and_then(|st| {
            st.rsplit_once(')')
                .map(|(_, r)| r.trim_start().starts_with('Z'))
        })
        .unwrap_or(false)
}

fn wait_zombie(pid: libc::pid_t, tid: libc::pid_t) {
    let end = Instant::now() + Duration::from_secs(10);
    while !zombie(pid, tid) {
        assert!(Instant::now() < end, "{tid} of {pid} is not a zombie");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The root forks a child that exits at once, tells the test its PID, and
/// reaps it only when told to.
fn zombie_child() -> Work {
    Box::new(|| {
        // SAFETY: fork in a process that makes only system calls; the child
        // ends at once.
        let child = unsafe { libc::fork() };
        if child == 0 {
            // SAFETY: ends the child.
            unsafe { libc::_exit(0) };
        }
        if child < 0 || !give_i32(4, child) || !take(3) {
            return 70;
        }
        let mut st = 0;
        // SAFETY: reaping our own child.
        if unsafe { libc::waitpid(child, &raw mut st, 0) } != child {
            return 71;
        }
        0
    })
}

/// A run's zombie child moved out of the run's cgroup by the test: the
/// kernel reports the move and moves nothing. The check: the write took,
/// the outside cgroup stayed empty, one move record of the child flagged
/// none moved with no task in the destination, and the run clean with the
/// move listed `none-moved`.
fn zombie_problems(object: &[u8], name: &str) -> Vec<String> {
    let w = Cgroup::new(&format!("cg-{name}-w"));
    let x = Cgroup::new(&format!("cg-{name}-x"));
    let wrote = std::cell::Cell::new(None);
    let x_ref = &x;
    let wrote_ref = &wrote;
    let o = observe(
        object,
        name,
        &w,
        zombie_child(),
        Box::new(move |pid, ctl, ack| {
            let child = take_i32(ack).expect("the child's PID");
            wait_zombie(child, child);
            wrote_ref.set(Some(
                std::fs::write(x_ref.procs(), child.to_string()).map_err(|e| e.to_string()),
            ));
            let _ = pid;
            assert!(give(ctl), "tell the root to reap");
        }),
    );
    let mut bad = Vec::new();
    if o.exit_code() != Some(0) {
        bad.push(format!("status {:#x}", o.status));
    }
    let wrote = wrote.take();
    if wrote != Some(Ok(())) {
        bad.push(format!("the write of the zombie's PID: {wrote:?}"));
    }
    if x.populated() {
        bad.push("the outside cgroup is populated".to_owned());
    }
    let moves = o.of(K_CGROUP_ATTACH);
    let flags: Vec<u64> = moves.iter().map(|m| m.a1).collect();
    if flags != [CG_THREADGROUP | CG_NONE_MOVED] || moves.iter().any(|m| m.ino != x.id()) {
        bad.push(format!("move records {moves:?}"));
    }
    let judged: Vec<MoveJudged> = o.verdict.moves.iter().map(|m| m.judged).collect();
    if judged != [MoveJudged::NoneMoved] {
        bad.push(format!("moves judged {judged:?}"));
    }
    if o.verdict.class != Class::Clean {
        bad.push(format!(
            "class {:?}: {}",
            o.verdict.class,
            o.verdict.render()
        ));
    }
    bad
}

/// The thread's side of [`leader_exits`]: waits to be moved, writes the
/// marker (its argument), says so, waits to be moved back, and ends.
extern "C" fn left_thread(marker: *mut libc::c_void) -> libc::c_int {
    // SAFETY: the argument is a leaked `CString`, alive for the process.
    let m: &CString = unsafe { &*marker.cast::<CString>() };
    let ok = take(3) && write_marker(m) == 0 && give(4) && take(3);
    // SAFETY: ends this thread alone.
    unsafe { libc::syscall(libc::SYS_exit, i32::from(!ok)) };
    0
}

/// The root starts a thread with a bare `clone` (a stack made before the
/// fork), tells the test its TID, and exits alone (`SYS_exit`): the
/// process lives on in the thread, its leader a zombie.
fn leader_exits(marker: &str) -> Work {
    let stack: &'static mut [u8] = Box::leak(vec![0_u8; 256 * 1024].into_boxed_slice());
    let m: &'static CString = Box::leak(Box::new(c(marker)));
    Box::new(move || {
        let flags = libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM;
        // SAFETY: the stack is ours for the process's life; the thread
        // makes only system calls.
        let tid = unsafe {
            libc::clone(
                left_thread,
                stack.as_mut_ptr().add(stack.len()).cast(),
                flags,
                std::ptr::from_ref::<CString>(m).cast_mut().cast(),
            )
        };
        if tid < 0 || !give_i32(4, tid) {
            return 80;
        }
        // SAFETY: ends the leader alone; the thread goes on.
        unsafe { libc::syscall(libc::SYS_exit, 0) };
        81
    })
}

/// S05 `cg-depart`: a move out, a write from outside, a move back, by the
/// run's root itself.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_departure_a_write_from_outside_and_the_return_are_the_runs() {
    in_guest();
    let _turn = turn();
    let bad = self_move_run(NO_GUARD_OBJECT, "depart");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A move of the run's root made by a task outside every run is recorded
/// as the root's departure, with the outside mover.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_move_made_from_outside_the_run_is_the_run_tasks_departure() {
    in_guest();
    let _turn = turn();
    let bad = outside_move_run(SENSOR_OBJECT, "outside");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Review th-2qa4ev: a run's zombie child moved out of the run's cgroup
/// from outside moved nothing, and is no departure.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_zombie_moved_out_moved_nothing_and_is_no_departure() {
    in_guest();
    let _turn = turn();
    let bad = zombie_problems(SENSOR_OBJECT, "zombie");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Review th-2qa4ev: a process whose leader has exited, moved out from
/// outside, departs with its living thread: the departure is recorded and
/// judged though the leader the record names did not move.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_process_whose_leader_exited_departs_with_its_thread() {
    in_guest();
    let _turn = turn();
    let bad = leader_problems(SENSOR_OBJECT, "leader");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The plants of review th-2qa4ev: a sensor that takes every reported
/// move as made reads the zombie's move as a departure (the run
/// violated), and one that looks only at the task the tracepoint names
/// misses the departure of a process whose leader has exited.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn sensors_that_do_not_establish_what_moved_fail_those_checks() {
    in_guest();
    let _turn = turn();
    let bad = zombie_problems(MOVE_UNCHECKED_OBJECT, "plant-zombie");
    show(&format!("plant unchecked: {bad:?}"));
    assert!(
        bad.iter().any(|b| b.starts_with("class Violated")),
        "{bad:#?}"
    );
    let bad = leader_problems(MOVE_NAMED_ONLY_OBJECT, "plant-leader");
    show(&format!("plant named-only: {bad:?}"));
    assert!(
        bad.iter()
            .any(|b| b.starts_with("cgroup.stay findings at [], ")),
        "{bad:#?}"
    );
}

/// The plant: a sensor that writes no move record fails both checks,
/// with no move record and no `cgroup.stay` finding: the departure goes
/// unseen. (The self-moving run still reads violated, for its writes to
/// `cgroup.procs`, which its policy does not grant; the run moved from
/// outside reads clean.)
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_sensor_without_the_move_record_fails_the_departure_checks() {
    in_guest();
    let _turn = turn();
    for (label, bad) in [
        ("self", self_move_run(NO_MOVE_OBJECT, "plant-self")),
        ("outside", outside_move_run(NO_MOVE_OBJECT, "plant-outside")),
    ] {
        show(&format!("plant {label}: {bad:?}"));
        assert!(
            bad.iter().any(|b| b.contains("0 move records")),
            "{label}: {bad:#?}"
        );
        assert!(
            bad.iter()
                .any(|b| b.starts_with("cgroup.stay findings at [], ")),
            "{label}: the departure must go unseen: {bad:#?}"
        );
    }
}

/// Under the released sensor a run task cannot move itself: the guard
/// refuses its write to `cgroup.procs` with `EPERM`, and nothing moved.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn the_released_guard_refuses_a_run_tasks_own_move() {
    in_guest();
    let _turn = turn();
    let w = Cgroup::new("cg-guard-w");
    let x = Cgroup::new("cg-guard-x");
    let procs = c(&x.procs());
    let work: Work = Box::new(move || {
        if write_procs(&procs, b"0") {
            0
        } else {
            errno().min(255)
        }
    });
    let o = observe(SENSOR_OBJECT, "guard", &w, work, no_drive());
    assert_eq!(o.exit_code(), Some(libc::EPERM), "status {:#x}", o.status);
    assert!(!x.populated(), "the root moved");
    assert_eq!(o.of(K_CGROUP_ATTACH), Vec::<&SensorRecord>::new());
    assert_eq!(o.verdict.moves, Vec::<Move>::new());
}

/// S05 `cg-ebusy`: a move into a cgroup that has a domain controller
/// (memory) enabled for its children is refused with `EBUSY` ("no
/// internal processes"; a threaded controller such as pids would not do:
/// the cgroup could still become a thread root); the
/// kernel moved nothing, the sensor writes no move record, and the run,
/// whose only effect was the failed write, is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_move_refused_with_ebusy_is_no_departure() {
    in_guest();
    let _turn = turn();
    std::fs::write(format!("{CGROUP_ROOT}/cgroup.subtree_control"), "+memory")
        .expect("enable memory for the root's children");
    let w = Cgroup::new("cg-ebusy-w");
    let inner = Cgroup::new("cg-ebusy-p");
    let _leaf = Cgroup::new("cg-ebusy-p/leaf");
    std::fs::write(format!("{}/cgroup.subtree_control", inner.path), "+memory")
        .expect("enable memory for the inner node's children");
    let procs = c(&inner.procs());
    let work: Work = Box::new(move || {
        if write_procs(&procs, b"0") {
            0
        } else {
            errno().min(255)
        }
    });
    let o = observe(NO_GUARD_OBJECT, "ebusy", &w, work, no_drive());
    assert_eq!(o.exit_code(), Some(libc::EBUSY), "status {:#x}", o.status);
    assert!(!inner.populated(), "the inner node holds a task");
    assert_eq!(
        o.of(K_CGROUP_ATTACH),
        Vec::<&SensorRecord>::new(),
        "a move record"
    );
    assert_eq!(o.verdict.moves, Vec::<Move>::new());
    assert_eq!(o.verdict.class, Class::Clean, "{}", o.verdict.render());
    let failed = o
        .of(K_VFS_WRITE)
        .into_iter()
        .any(|e| e.ret == -i64::from(libc::EBUSY));
    assert!(failed, "the refused write's record");
}

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// `clone3(CLONE_INTO_CGROUP)` into `x`, under observed-native's filter
/// with `filtered`: the root's status is 0 when a child was placed and
/// reaped, the errno when the call failed.
fn clone_into(x: &Cgroup, filtered: bool) -> Work {
    let dir = c(&x.path);
    let program = playpen::seccomp::observed_program().expect("the observed program");
    Box::new(move || {
        // SAFETY: an open of a NUL-terminated path; prctl and the filter;
        // clone3 with a whole clone_args, the child ending at once; a wait
        // for our own child.
        unsafe {
            let cg = libc::open(
                dir.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            if cg < 0 {
                return 40;
            }
            if filtered {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return 41;
                }
                if playpen::seccomp::install(&program).is_err() {
                    return 42;
                }
            }
            let args = CloneArgs {
                flags: CLONE_INTO_CGROUP,
                exit_signal: libc::SIGCHLD as u64,
                cgroup: u64::try_from(cg).unwrap_or(0),
                ..CloneArgs::default()
            };
            let r = libc::syscall(
                libc::SYS_clone3,
                std::ptr::from_ref(&args),
                std::mem::size_of::<CloneArgs>(),
            );
            if r == 0 {
                libc::_exit(0);
            }
            if r < 0 {
                return errno().min(255);
            }
            let mut st = 0;
            let pid = libc::pid_t::try_from(r).unwrap_or(-1);
            if libc::waitpid(pid, &raw mut st, 0) != pid {
                return 43;
            }
            0
        }
    })
}

/// `clone3(CLONE_INTO_CGROUP)` under observed-native's filter returns
/// `ENOSYS` and creates no task. Without the filter, the same call places
/// a child in the outside cgroup and the sensor writes no move record for
/// it, only the child's new-task record with the outside cgroup: the
/// departure no hook sees, which the filter's refusal of `clone3` closes.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn clone3_into_a_cgroup_is_refused_under_observed_native() {
    in_guest();
    let _turn = turn();
    let w = Cgroup::new("cg-clone3-w");
    let x = Cgroup::new("cg-clone3-x");
    let o = observe(
        SENSOR_OBJECT,
        "clone3",
        &w,
        clone_into(&x, true),
        no_drive(),
    );
    assert_eq!(o.exit_code(), Some(libc::ENOSYS), "status {:#x}", o.status);
    assert_eq!(
        o.of(K_TASK_NEW),
        Vec::<&SensorRecord>::new(),
        "a task was created"
    );
    assert_eq!(o.of(K_CGROUP_ATTACH), Vec::<&SensorRecord>::new());
    assert_eq!(o.verdict.class, Class::Clean, "{}", o.verdict.render());

    let w = Cgroup::new("cg-clone3-open-w");
    let x = Cgroup::new("cg-clone3-open-x");
    let o = observe(
        SENSOR_OBJECT,
        "clone3-open",
        &w,
        clone_into(&x, false),
        no_drive(),
    );
    assert_eq!(o.exit_code(), Some(0), "status {:#x}", o.status);
    let born: Vec<u64> = o.of(K_TASK_NEW).iter().map(|e| e.cgid).collect();
    assert_eq!(born, [x.id()], "the child, born in the outside cgroup");
    assert!(
        o.of(K_CGROUP_ATTACH).is_empty(),
        "a move record for a clone3 placement"
    );
    assert_eq!(o.verdict.moves, Vec::<Move>::new());
    show(&format!(
        "clone3 without the filter: child born in {}; no move record; {}",
        x.id(),
        o.verdict.render().lines().next().unwrap_or_default()
    ));
}

/// Both move programs are loaded, and a recursion miss of either is loss
/// the collector charges to every open run (14.22): none can be skipped
/// unseen.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_skipped_move_program_is_loss() {
    in_guest();
    let _turn = turn();
    let pins = PathBuf::from("/sys/fs/bpf/playpen-cgroup-misses");
    let sensor = Sensor::load_object(SENSOR_OBJECT, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins);
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    for name in ["cgroup_attach_task", "n_cgroup_attach_task"] {
        let m = misses
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("{name} not read: {misses:?}"));
        assert!(m.is_loss(), "{name}: a miss is not loss");
    }
}

/// A move within a cgroup v1 hierarchy is kept and not judged: the run's
/// cgroup is on the default hierarchy, and the task stays in it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_cgroup"]
fn a_move_in_a_v1_hierarchy_is_not_a_departure() {
    in_guest();
    let _turn = turn();
    let v1 = "/run/cg-v1";
    std::fs::create_dir_all(v1).expect("mkdir the v1 mount point");
    nix::mount::mount(
        Some("cgroup"),
        v1,
        Some("cgroup"),
        nix::mount::MsFlags::empty(),
        Some("none,name=playpentest"),
    )
    .expect("mount a named v1 hierarchy");
    let other = format!("{v1}/other");
    let _ = std::fs::create_dir(&other);
    let w = Cgroup::new("cg-v1-w");
    let procs = c(&format!("{other}/cgroup.procs"));
    let work: Work = Box::new(move || {
        if write_procs(&procs, b"0") {
            0
        } else {
            errno().min(255)
        }
    });
    let o = observe(NO_GUARD_OBJECT, "v1", &w, work, no_drive());
    let _ = std::fs::remove_dir(&other);
    let _ = nix::mount::umount2(v1, nix::mount::MntFlags::MNT_DETACH);
    assert_eq!(o.exit_code(), Some(0), "status {:#x}", o.status);
    let moves = o.of(K_CGROUP_ATTACH);
    assert_eq!(moves.len(), 1, "{moves:?}");
    assert_ne!(moves[0].a1 & CG_OTHER_HIERARCHY, 0, "{:?}", moves[0]);
    assert_eq!(moves[0].cgid, w.id(), "the task left its run's cgroup");
    let judged: Vec<MoveJudged> = o.verdict.moves.iter().map(|m| m.judged).collect();
    assert_eq!(judged, [MoveJudged::OtherHierarchy]);
    assert!(
        o.verdict
            .findings
            .iter()
            .all(|f| f.decision.rule != Rule::CgroupStay),
        "{}",
        o.verdict.render()
    );
}
