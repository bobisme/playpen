//! Run origin propagates in task storage, and a task that cannot carry it
//! is refused (bn-6awx; docs/sandbox-plan.md 8.2, 14.13, 14.14). Run as
//! root in a disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_origin`.
//!
//! These are the checks of the S06 spike's `analyze.py` (false attribution,
//! missing origin, creator, lineage), made against ground truth the test
//! takes from the kernel itself, not from the sensor: each task's pidfs
//! inode (`pidfd_open` and `fstat`), its PID namespace (`NS_GET_ID`) and its
//! cgroup (the cgroup directory's inode). Green does not prove S06's corpus
//! (storms, `io_uring` workers, PID reuse, nested namespaces);
//! `guest_origin_corpus` runs it (bn-znw9).
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. The tests take turns: each loads a sensor of its
//! own, and a test's counts are read while no other workload runs.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::collections::BTreeMap;
use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, MapData, RingBuf};
use playpen::observer::load::Sensor;
use playpen::observer::origin::{
    self, Enrolled, O_COUNTED, O_ROOT, O_STAGE2, Origin, Origins, ROOT_BIRTH, RunCounters,
};

/// The sensor built with `SENSOR_TEST`: a live-lineage map of 64 entries and
/// the `tcfg` map (build/sensor.rs).
static SENSOR_TEST_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_test.bpf.o"));

/// The same with `SENSOR_PLANT_SKIP_THREADS`: threads get no origin.
static SENSOR_SKIP_THREADS_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_skip_threads.bpf.o"));

/// `tcfg` slots of the test build.
const T_FAIL_STORAGE: u32 = 0;
const T_SKIP_STAGE2: u32 = 1;
const T_SLOW_FREE: u32 = 2;

/// Record kinds of the sensor.
const K_TASK_NEW: u16 = 80;
const K_TASK_REFUSED: u16 = 81;
const K_TASK_UNSTAGED: u16 = 82;

/// `gc` slot: lineage entries `task_free` failed to remove.
const G_LINEAGE_KEPT: u32 = 2;

/// `PIDFD_THREAD`, which is `O_EXCL`.
const PIDFD_THREAD: libc::c_uint = libc::O_EXCL as libc::c_uint;

/// `NS_GET_ID`: `_IOR(0xb7, 0xd, __u64)`.
const NS_GET_ID: libc::c_ulong = 0x8008_b70d;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Writes a line to the test binary's stdout, which libtest does not
/// capture, so it reaches the guest's test log.
///
/// It is one `writev(2)` to descriptor 1 and takes no lock: forked
/// children of this multi-threaded test process call it, and std's stdout
/// lock, which libtest's thread may hold at the fork while it reports a
/// result, is never released in a child (bn-3lv9).
fn show(line: &str) {
    let parts = [
        libc::iovec {
            iov_base: line.as_ptr().cast_mut().cast(),
            iov_len: line.len(),
        },
        libc::iovec {
            iov_base: b"\n".as_ptr().cast_mut().cast(),
            iov_len: 1,
        },
    ];
    // SAFETY: both buffers outlive the call and their lengths are theirs;
    // writev only reads them.
    let _ = unsafe { libc::writev(1, parts.as_ptr(), 2) };
}

/// `PLAYPEN_RACE_ATTEMPTS` when this target was built (bn-w666): unset,
/// every race loop makes its full count of attempts; set, each makes at
/// most this many, for routine runs, and its case says so in its output
/// (see [`race_attempts`]). The run before review and merge leaves it
/// unset: a reduced count still catches what a loop's plants show
/// often (bn-2183's count-as-at-main plant failed the held-fork case at
/// 200), but not surely the rare outcomes, such as a slot's count
/// wrapping (31 of 2,001 held forks at 357df14a: 200 show none about one
/// time in twenty), which need the full count. It is read by
/// `option_env!` on the host, so the runner passes nothing into the
/// guest, and cargo builds the target again when it changes. A value that
/// is not a whole number from 1 fails the build.
const RACE_ATTEMPTS: Option<u64> = match option_env!("PLAYPEN_RACE_ATTEMPTS") {
    None => None,
    Some(v) => match u64::from_str_radix(v, 10) {
        Ok(n) if n > 0 => Some(n),
        _ => panic!("PLAYPEN_RACE_ATTEMPTS is not a whole number from 1"),
    },
};

/// The attempts a race loop whose full count is `full` makes: `full`, or
/// [`RACE_ATTEMPTS`] when that is lower, which the case's output then
/// says, so a reduced run is never taken for a full one.
fn race_attempts(full: u64) -> u64 {
    match RACE_ATTEMPTS {
        Some(n) if n < full => {
            show(&format!(
                "race attempts {n} (reduced; full count before merge)"
            ));
            n
        }
        _ => full,
    }
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_origin"
    );
}

/// A test's sensor, whose pins are removed when the test drops it, so its
/// programs detach. Pinned links outlive the `Sensor`: kept, every load
/// of this target stayed attached, each holding two of the kernel's 38
/// trampoline links on `__x64_sys_fsync` (its fentry and fexit), and with
/// one more test a late load failed to attach there with `E2BIG`
/// (bn-3fix).
struct Loaded {
    sensor: Sensor,
    dir: PathBuf,
}

impl std::ops::Deref for Loaded {
    type Target = Sensor;
    fn deref(&self) -> &Sensor {
        &self.sensor
    }
}

impl std::ops::DerefMut for Loaded {
    fn deref_mut(&mut self) -> &mut Sensor {
        &mut self.sensor
    }
}

impl Drop for Loaded {
    fn drop(&mut self) {
        if let Ok(entries) = std::fs::read_dir(&self.dir) {
            for e in entries.flatten() {
                let _ = std::fs::remove_file(e.path());
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn load(object: &[u8], name: &str) -> Loaded {
    let dir = PathBuf::from(format!("/sys/fs/bpf/playpen-origin-{name}"));
    let sensor = Sensor::load_object(object, &dir).unwrap_or_else(|e| panic!("{e}"));
    Loaded { sensor, dir }
}

fn set_tcfg(sensor: &mut Sensor, slot: u32, value: u64) {
    let mut tcfg: Array<&mut MapData, u64> =
        Array::try_from(sensor.ebpf_mut().map_mut("tcfg").expect("tcfg map")).expect("tcfg");
    tcfg.set(slot, &value, 0).expect("set tcfg");
}

fn gc(sensor: &Sensor, slot: u32) -> u64 {
    let gc: Array<&MapData, u64> =
        Array::try_from(sensor.ebpf().map("gc").expect("gc map")).expect("gc");
    gc.get(&slot, 0).expect("gc slot")
}

fn newtask_misses(sensor: &Sensor) -> u64 {
    sensor
        .recursion_misses()
        .unwrap_or_else(|e| panic!("{e}"))
        .iter()
        .find(|m| m.name == "task_newtask")
        .expect("task_newtask misses")
        .misses
}

// ---- records ----

/// One record of the sensor's ring (`struct ev`).
#[derive(Debug, Clone, Copy)]
struct Record {
    kind: u16,
    epoch: u64,
    run: u64,
    seq: u64,
    birth: u64,
    pbirth: u64,
    pidfs: u64,
    dev: u64,
    ino: u64,
    ret: i64,
    a1: u64,
    a2: u64,
    a3: u64,
    cgid: u64,
    pid: u32,
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

fn decode(d: &[u8]) -> Record {
    assert!(d.len() >= 152, "a record of {} bytes", d.len());
    assert_eq!(
        u32::from_ne_bytes(d[0..4].try_into().expect("magic")),
        0x5050_5345,
        "magic"
    );
    Record {
        kind: u16::from_ne_bytes(d[4..6].try_into().expect("kind")),
        epoch: u64_at(d, 8),
        run: u64_at(d, 16),
        seq: u64_at(d, 24),
        birth: u64_at(d, 40),
        pbirth: u64_at(d, 48),
        pidfs: u64_at(d, 56),
        dev: u64_at(d, 64),
        ino: u64_at(d, 72),
        ret: i64::from_ne_bytes(d[80..88].try_into().expect("ret")),
        a1: u64_at(d, 88),
        a2: u64_at(d, 96),
        a3: u64_at(d, 104),
        cgid: u64_at(d, 112),
        pid: u32::from_ne_bytes(d[120..124].try_into().expect("pid")),
    }
}

/// The task records (kinds 80 to 82) in the ring; the others are dropped.
fn drain(sensor: &mut Sensor) -> Vec<Record> {
    let epoch = sensor.epoch();
    let mut rb = RingBuf::try_from(sensor.ebpf_mut().map_mut("rb").expect("rb map")).expect("ring");
    let mut out = Vec::new();
    while let Some(item) = rb.next() {
        let r = decode(&item);
        assert_eq!(r.epoch, epoch, "a record of another epoch: {r:?}");
        if (K_TASK_NEW..=K_TASK_UNSTAGED).contains(&r.kind) {
            out.push(r);
        }
    }
    out
}

// ---- the workload: a parked root and the tasks it creates ----

/// What a workload task reports to the test: a tag and a value, written in
/// one `write(2)` of 16 bytes.
const TAG_ERR: u64 = 0xEE;

/// The ends a workload's tasks use.
#[derive(Clone, Copy)]
struct Ctx {
    report: i32,
    hold: i32,
    /// A second hold pipe, which the test closes on its own.
    late: i32,
}

fn say(c: Ctx, tag: u64, val: u64) {
    let m = [tag, val];
    // SAFETY: writing 16 bytes from a live array.
    unsafe { libc::write(c.report, m.as_ptr().cast(), 16) };
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Reports a failed step and ends the process.
fn fail(c: Ctx, step: u64) -> ! {
    say(
        c,
        TAG_ERR,
        (step << 16) | u64::try_from(errno()).unwrap_or(0),
    );
    // SAFETY: ends the process.
    unsafe { libc::_exit(1) }
}

/// Blocks until the test closes the hold pipe.
fn hold(c: Ctx) {
    wait_eof(c.hold);
}

/// Blocks until the pipe `fd` reads from is closed at the other end.
fn wait_eof(fd: i32) {
    let mut b = 0_u8;
    // SAFETY: reading into a live byte.
    while unsafe { libc::read(fd, std::ptr::from_mut(&mut b).cast(), 1) } > 0 {}
}

fn wait_all() {
    let mut status = 0;
    // SAFETY: reaps children until there are none.
    while unsafe { libc::waitpid(-1, &raw mut status, 0) } > 0 {}
}

fn gettid() -> u64 {
    // SAFETY: gettid has no arguments.
    u64::try_from(unsafe { libc::gettid() }).unwrap_or(0)
}

fn getpid() -> u64 {
    // SAFETY: getpid has no arguments.
    u64::try_from(unsafe { libc::getpid() }).unwrap_or(0)
}

/// `fork`; the child runs `child`, which does not return.
fn fork_into(c: Ctx, step: u64, child: impl FnOnce() -> !) -> libc::pid_t {
    // SAFETY: the child runs only the closure, which ends with _exit or exec.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        fail(c, step);
    }
    if pid == 0 {
        child();
    }
    pid
}

fn exit0() -> ! {
    // SAFETY: ends the process.
    unsafe { libc::_exit(0) }
}

/// A parked root, its pidfd, and the test's ends of its pipes.
struct Root {
    pid: libc::pid_t,
    pidfd: OwnedFd,
    go: OwnedFd,
    report: OwnedFd,
    hold: Option<OwnedFd>,
    late: Option<OwnedFd>,
}

fn pipe() -> (i32, i32) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    p.into()
}

fn owned(fd: i32) -> OwnedFd {
    // SAFETY: fd is a descriptor this process opened and owns.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// Forks a root that waits for [`Root::release`] and then runs `work`.
fn park(work: impl FnOnce(Ctx) -> !) -> Root {
    let (go_r, go_w) = pipe();
    let (rep_r, rep_w) = pipe();
    let (hold_r, hold_w) = pipe();
    let (late_r, late_w) = pipe();
    // SAFETY: the child closes the test's ends, waits on the go pipe and
    // runs the workload, which ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // The child keeps only its own ends, as descriptors 0 (go), 1
        // (report), 2 (hold) and 3 (late): an end of another root's pipe held open
        // here would keep that root from seeing its hold pipe close.
        // SAFETY: descriptor operations in the child; every pipe end is
        // above 2, since the test's 0 to 2 are open.
        unsafe {
            libc::dup2(go_r, 0);
            libc::dup2(rep_w, 1);
            libc::dup2(hold_r, 2);
            libc::dup2(late_r, 3);
            libc::syscall(libc::SYS_close_range, 4_u32, u32::MAX, 0_u32);
        }
        let c = Ctx {
            report: 1,
            hold: 2,
            late: 3,
        };
        let mut b = 0_u8;
        // SAFETY: reading into a live byte.
        if unsafe { libc::read(0, std::ptr::from_mut(&mut b).cast(), 1) } != 1 {
            fail(c, 0);
        }
        work(c);
    }
    // SAFETY: closing the child's ends in the test.
    unsafe {
        libc::close(go_r);
        libc::close(rep_w);
        libc::close(hold_r);
        libc::close(late_r);
    }
    Root {
        pid,
        pidfd: pidfd(pid, 0),
        go: owned(go_w),
        report: owned(rep_r),
        hold: Some(owned(hold_w)),
        late: Some(owned(late_w)),
    }
}

impl Root {
    fn release(&self) {
        let b = *b"g";
        assert_eq!(
            nix::unistd::write(&self.go, &b).expect("release the root"),
            1
        );
    }

    /// The next `n` reports, within 20 s.
    fn reports(&self, n: usize) -> Vec<(u64, u64)> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut out = Vec::new();
        while out.len() < n {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut pfd = libc::pollfd {
                fd: std::os::fd::AsRawFd::as_raw_fd(&self.report),
                events: libc::POLLIN,
                revents: 0,
            };
            let ms = i32::try_from(left.as_millis()).unwrap_or(i32::MAX);
            // SAFETY: polling one live pollfd.
            let r = unsafe { libc::poll(&raw mut pfd, 1, ms) };
            assert!(r > 0, "{} of {n} reports after 20 s: {out:?}", out.len());
            let mut m = [0_u64; 2];
            let got = nix::unistd::read(
                &self.report,
                // SAFETY: a view of the array as its 16 bytes.
                unsafe { std::slice::from_raw_parts_mut(m.as_mut_ptr().cast::<u8>(), 16) },
            )
            .expect("read a report");
            assert_eq!(
                got, 16,
                "a report of {got} bytes, or the workload ended: {out:?}"
            );
            assert_ne!(
                m[0],
                TAG_ERR,
                "a workload step {} failed with errno {}",
                m[1] >> 16,
                m[1] & 0xffff
            );
            out.push(m.into());
        }
        out
    }

    /// Ends a root that may still be parked: closes every pipe, so a parked
    /// root reads the end of its go pipe and exits, and reaps it.
    fn abandon(self) {
        let Self {
            pid,
            go,
            hold,
            late,
            ..
        } = self;
        drop((go, hold, late));
        let mut status = 0;
        // SAFETY: reaping our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    }

    /// Closes the hold pipe and reaps the root; returns its exit status.
    fn finish(mut self) -> i32 {
        drop(self.hold.take());
        let mut status = 0;
        // SAFETY: reaping our own child.
        assert_eq!(
            unsafe { libc::waitpid(self.pid, &raw mut status, 0) },
            self.pid
        );
        status
    }
}

fn pidfd(pid: libc::pid_t, flags: libc::c_uint) -> OwnedFd {
    // SAFETY: pidfd_open takes a PID and flags and returns a new descriptor.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, flags) };
    assert!(
        r >= 0,
        "pidfd_open {pid}: {}",
        std::io::Error::last_os_error()
    );
    owned(i32::try_from(r).expect("descriptor"))
}

fn inode(fd: &OwnedFd) -> u64 {
    nix::sys::stat::fstat(fd.as_fd()).expect("fstat").st_ino
}

/// The ID (`NS_GET_ID`) of the PID namespace of the task `tid`.
fn pid_ns_id(tid: libc::pid_t) -> u64 {
    let f = std::fs::File::open(format!("/proc/{tid}/ns/pid")).expect("open the PID namespace");
    let mut id = 0_u64;
    // SAFETY: NS_GET_ID writes one u64 into id.
    let r = unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&f), NS_GET_ID, &raw mut id) };
    assert_eq!(r, 0, "NS_GET_ID: {}", std::io::Error::last_os_error());
    id
}

/// A cgroup the test makes, with the root moved into it while parked.
struct Cgroup(PathBuf);

impl Cgroup {
    fn new(name: &str, root: libc::pid_t) -> Self {
        let p = Path::new("/sys/fs/cgroup").join(name);
        std::fs::create_dir(&p).expect("make the cgroup");
        std::fs::write(p.join("cgroup.procs"), root.to_string()).expect("move the root");
        Self(p)
    }

    /// The cgroup's ID: its directory's inode, which is its kernfs ID.
    fn id(&self) -> u64 {
        std::fs::metadata(&self.0).expect("stat the cgroup").ino()
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "{what}: not within 10 s");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// ---- the tree workload and the attribution check ----

/// The tasks of the tree workload, by tag: name, creator, whether a thread.
const TREE: &[(u64, &str, &str, bool)] = &[
    (1, "fork", "root", false),
    (2, "grandchild", "fork", false),
    (3, "thread", "root", true),
    (4, "thread's fork", "thread", false),
    (5, "exec", "root", false),
    (6, "thread's thread", "thread", true),
];

/// The root makes a child that makes a child, a thread that makes a child
/// and a thread, and a child that execs `cat`; each task reports its own
/// TID and holds until the test closes the hold pipe.
fn tree(c: Ctx) -> ! {
    fork_into(c, 1, || {
        fork_into(c, 2, || {
            say(c, 2, getpid());
            hold(c);
            exit0()
        });
        say(c, 1, getpid());
        hold(c);
        wait_all();
        exit0()
    });
    fork_into(c, 5, || {
        say(c, 5, getpid());
        // SAFETY: stdin from the hold pipe, stdout to /dev/null, then exec.
        unsafe {
            libc::dup2(c.hold, 0);
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
            libc::dup2(null, 1);
            let argv = [c"cat".as_ptr(), std::ptr::null()];
            libc::execv(c"/usr/bin/cat".as_ptr(), argv.as_ptr());
        }
        fail(c, 5)
    });
    let t = std::thread::Builder::new()
        .spawn(move || {
            say(c, 3, gettid());
            fork_into(c, 4, || {
                say(c, 4, getpid());
                hold(c);
                exit0()
            });
            let t2 = std::thread::Builder::new()
                .spawn(move || {
                    say(c, 6, gettid());
                    hold(c);
                })
                .unwrap_or_else(|_| fail(c, 6));
            hold(c);
            let _ = t2.join();
        })
        .unwrap_or_else(|_| fail(c, 3));
    hold(c);
    let _ = t.join();
    wait_all();
    exit0()
}

/// One task of the truth, from the kernel.
struct Task {
    name: &'static str,
    creator: &'static str,
    tid: libc::pid_t,
    pidfs: u64,
    pid_ns: u64,
    cgroup: u64,
    /// The sensor's origin of the task, looked up by its pidfd.
    origin: Option<Origin>,
}

/// The root and the tree's tasks once each has reported, with their origins.
fn truth(root: &Root, origins: &Origins, cgroup: &Cgroup) -> Vec<Task> {
    let reports: BTreeMap<u64, u64> = root.reports(TREE.len()).into_iter().collect();
    let mut tasks = vec![Task {
        name: "root",
        creator: "",
        tid: root.pid,
        pidfs: inode(&root.pidfd),
        pid_ns: pid_ns_id(root.pid),
        cgroup: cgroup.id(),
        origin: origins
            .lookup(root.pidfd.as_fd())
            .expect("look up the root"),
    }];
    for &(tag, name, creator, thread) in TREE {
        let tid = libc::pid_t::try_from(reports[&tag]).expect("a TID");
        if tag == 5 {
            wait_for("the exec child runs cat", || {
                std::fs::read_link(format!("/proc/{tid}/exe"))
                    .is_ok_and(|p| p == Path::new("/usr/bin/cat"))
            });
        }
        let fd = pidfd(tid, if thread { PIDFD_THREAD } else { 0 });
        tasks.push(Task {
            name,
            creator,
            tid,
            pidfs: inode(&fd),
            pid_ns: pid_ns_id(tid),
            cgroup: cgroup.id(),
            origin: origins.lookup(fd.as_fd()).expect("look up a task"),
        });
    }
    tasks
}

/// S06's checks of one group against its truth: for a run (`run` > 0)
/// every task carries the run (missing origin, false attribution), its
/// own pidfs inode (identity), its creator's birth (lineage), and has one
/// second-stage record naming its creator by pidfs inode (creator), its
/// PID namespace and its cgroup; for a control (`run` 0) no task carries
/// an origin and no record names one. Returns every failure.
fn attribution(run: u64, tasks: &[Task], records: &[Record]) -> Vec<String> {
    let mut bad = Vec::new();
    let by_name: BTreeMap<&str, &Task> = tasks.iter().map(|t| (t.name, t)).collect();
    for t in tasks {
        let named: Vec<&Record> = records.iter().filter(|r| r.pidfs == t.pidfs).collect();
        if run == 0 {
            if let Some(o) = t.origin {
                bad.push(format!(
                    "false attribution: {} carries run {}",
                    t.name, o.run
                ));
            }
            for r in named {
                bad.push(format!("false attribution: record {r:?} names {}", t.name));
            }
            continue;
        }
        let Some(o) = t.origin else {
            bad.push(format!("missing origin: {} has none", t.name));
            continue;
        };
        if o.run != run {
            bad.push(format!(
                "false attribution: {} carries run {}, not {run}",
                t.name, o.run
            ));
        }
        if o.pidfs != t.pidfs {
            bad.push(format!(
                "identity: {} has pidfs {} in its origin, the kernel says {}",
                t.name, o.pidfs, t.pidfs
            ));
        }
        if t.name == "root" {
            if o.flags & O_ROOT == 0 || o.birth != ROOT_BIRTH | t.pidfs || o.parent_birth != 0 {
                bad.push(format!("lineage: the root's origin is {o:?}"));
            }
            continue;
        }
        if o.flags & (O_ROOT | O_STAGE2 | O_COUNTED) != O_STAGE2 | O_COUNTED {
            bad.push(format!("identity: {} has flags {:#x}", t.name, o.flags));
        }
        let creator = by_name[t.creator];
        let creator_birth = creator.origin.map(|c| c.birth);
        if creator_birth != Some(o.parent_birth) {
            bad.push(format!(
                "lineage: {} has parent birth {}, its creator {} has birth {creator_birth:?}",
                t.name, o.parent_birth, creator.name
            ));
        }
        let new: Vec<&&Record> = named.iter().filter(|r| r.kind == K_TASK_NEW).collect();
        let [r] = new.as_slice() else {
            bad.push(format!(
                "missing origin: {} has {} second-stage records",
                t.name,
                new.len()
            ));
            continue;
        };
        if r.run != run || r.birth != o.birth || r.pbirth != o.parent_birth {
            bad.push(format!(
                "lineage: {}'s second-stage record {r:?}, origin {o:?}",
                t.name
            ));
        }
        if r.a2 != creator.pidfs {
            bad.push(format!(
                "creator: {}'s record names creator pidfs {}, the truth's {} is {}",
                t.name, r.a2, creator.name, creator.pidfs
            ));
        }
        if r.a3 != t.pid_ns || r.dev != u64::try_from(t.tid).unwrap_or(0) || r.ino != 0 {
            bad.push(format!(
                "pid namespace: {}'s record says namespace {} PID {} level {}, the truth {} PID {}",
                t.name, r.a3, r.dev, r.ino, t.pid_ns, t.tid
            ));
        }
        if r.cgid != t.cgroup {
            bad.push(format!(
                "cgroup: {}'s record says cgroup {}, the truth {}",
                t.name, r.cgid, t.cgroup
            ));
        }
        if u64::from(r.pid) != u64::try_from(t.tid).unwrap_or(0) {
            bad.push(format!("identity: {}'s record has PID {}", t.name, r.pid));
        }
    }
    bad
}

/// A record no task of the truth explains.
fn unexplained(records: &[Record], groups: &[&[Task]]) -> Vec<String> {
    records
        .iter()
        .filter(|r| r.kind == K_TASK_NEW)
        .filter(|r| !groups.iter().any(|g| g.iter().any(|t| t.pidfs == r.pidfs)))
        .map(|r| format!("unexplained record {r:?}"))
        .collect()
}

fn show_tasks(group: &str, tasks: &[Task]) {
    for t in tasks {
        show(&format!(
            "{group} {}: tid {} pidfs {} pidns {} cgroup {} origin {:?}",
            t.name, t.tid, t.pidfs, t.pid_ns, t.cgroup, t.origin
        ));
    }
}

/// Runs the tree under `object` with run 1 enrolled beside an unenrolled
/// control; returns the failures of the attribution check and the run's
/// counters while every task lived.
fn run_tree(object: &[u8], name: &str) -> (Vec<String>, RunCounters, RunCounters) {
    let mut sensor = load(object, name);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let misses = newtask_misses(&sensor);
    let run_root = park(tree);
    let ctl_root = park(tree);
    let run_cg = Cgroup::new(&format!("{name}-run"), run_root.pid);
    let ctl_cg = Cgroup::new(&format!("{name}-ctl"), ctl_root.pid);
    let enrolled = origins
        .enroll(1, run_root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    show(&format!("enrolled: {enrolled:?}"));
    assert_eq!(enrolled.counters().live, 1);
    run_root.release();
    ctl_root.release();
    let run_tasks = truth(&run_root, &origins, &run_cg);
    let ctl_tasks = truth(&ctl_root, &origins, &ctl_cg);
    let live = origins.counters(1).expect("run 1's counters");
    let records = drain(&mut sensor);
    show_tasks("run", &run_tasks);
    show_tasks("control", &ctl_tasks);
    for r in &records {
        show(&format!("record {r:?}"));
    }
    let mut bad = attribution(1, &run_tasks, &records);
    let mut seqs: Vec<u64> = records
        .iter()
        .filter(|r| r.run == 1)
        .map(|r| r.seq)
        .collect();
    seqs.sort_unstable();
    seqs.dedup();
    if seqs.len() != records.iter().filter(|r| r.run == 1).count()
        || seqs.first() == Some(&0)
        || seqs.last().is_some_and(|&s| s > live.seq)
    {
        bad.push(format!(
            "sequence: run 1's records have {seqs:?}, its counter {}",
            live.seq
        ));
    }
    bad.extend(attribution(0, &ctl_tasks, &records));
    bad.extend(unexplained(&records, &[&run_tasks, &ctl_tasks]));
    assert_eq!(run_root.finish(), 0, "the run's root failed");
    assert_eq!(ctl_root.finish(), 0, "the control's root failed");
    wait_for("run 1's live count reaches 0", || {
        origins.counters(1).is_ok_and(|c| c.live == 0)
    });
    let end = origins.counters(1).expect("run 1's counters");
    let late = drain(&mut sensor);
    show(&format!("live counters {live:?}; at the end {end:?}"));
    show(&format!(
        "task_newtask recursion misses: {misses} before, {} after; lineage entries kept {}",
        newtask_misses(&sensor),
        gc(&sensor, G_LINEAGE_KEPT)
    ));
    for r in &late {
        bad.push(format!("a record after the tasks ended: {r:?}"));
    }
    (bad, live, end)
}

/// An enrolled root's fork, thread and exec children, and theirs, carry its
/// run and the right parent birth by pidfs inode; an unenrolled control
/// running the same code (same names) carries none. The run's live count
/// is its tasks and returns to 0 when they end.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn an_enrolled_roots_children_carry_its_origin_and_a_control_none() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (bad, live, end) = run_tree(playpen::observer::load::SENSOR_OBJECT, "tree");
    for b in &bad {
        show(&format!("FAIL {b}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert_eq!(live.live, 1 + TREE.len() as u64, "{live:?}");
    assert_eq!(
        (live.loss_insert, live.refuse_storage, live.loss_reserve),
        (0, 0, 0),
        "{live:?}"
    );
    assert_eq!(end.live, 0, "{end:?}");
    assert_eq!(end.stage2_missed, 0, "{end:?}");
    // Each second-stage record took a number from the run's counter.
    assert!(live.seq >= TREE.len() as u64, "{live:?}");
}

/// The planted sensor that gives threads no origin (a test build) fails the
/// attribution check: the check is not vacuous.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_sensor_that_skips_threads_fails_the_attribution_check() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (bad, _, _) = run_tree(SENSOR_SKIP_THREADS_OBJECT, "skip-threads");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for name in ["thread", "thread's thread", "thread's fork"] {
        assert!(
            bad.iter()
                .any(|b| b == &format!("missing origin: {name} has none")),
            "the check did not report {name}: {bad:#?}"
        );
    }
    assert!(
        !bad.iter().any(|b| b.starts_with("false attribution")),
        "{bad:#?}"
    );
}

/// Waits for `n` reports of `tag` and returns their values.
fn values(root: &Root, n: usize, tag: u64) -> Vec<u64> {
    root.reports(n)
        .into_iter()
        .map(|(t, v)| {
            assert_eq!(t, tag, "report tag");
            v
        })
        .collect()
}

/// Forks and threads made under an injected storage failure.
const FORKS: usize = 5;
const THREADS: usize = 3;

/// Tries [`FORKS`] forks and [`THREADS`] threads and reports each errno,
/// then the errno of a `waitpid` for any child.
fn inject(c: Ctx) -> ! {
    for _ in 0..FORKS {
        // SAFETY: a child, if one is made, ends at once.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            exit0();
        }
        say(
            c,
            1,
            if pid < 0 {
                u64::try_from(errno()).unwrap_or(0)
            } else {
                0
            },
        );
    }
    for _ in 0..THREADS {
        let e = std::thread::Builder::new().spawn(|| {}).map_or_else(
            |e| e.raw_os_error().unwrap_or(-1),
            |t| {
                let _ = t.join();
                0
            },
        );
        say(c, 1, u64::try_from(e).unwrap_or(u64::MAX));
    }
    let mut status = 0;
    // SAFETY: asks for any child without waiting.
    let w = unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) };
    say(
        c,
        1,
        if w < 0 {
            u64::try_from(errno()).unwrap_or(0)
        } else {
            0
        },
    );
    hold(c);
    exit0()
}

/// With the storage injected to fail for the root's thread group (a test
/// build), each fork fails with ENOMEM and each thread with EAGAIN (glibc's
/// errno for the clone's ENOMEM); no child exists; every refusal is
/// counted and recorded. A second run in the same sensor forks as usual.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn an_injected_storage_failure_refuses_the_task_with_enomem_and_is_counted() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(SENSOR_TEST_OBJECT, "inject");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let root = park(inject);
    let other = park(|c| {
        let pid = fork_into(c, 1, exit0);
        let mut status = 0;
        // SAFETY: reaping the child.
        unsafe { libc::waitpid(pid, &raw mut status, 0) };
        say(c, 1, 0);
        hold(c);
        exit0()
    });
    set_tcfg(
        &mut sensor,
        T_FAIL_STORAGE,
        u64::try_from(root.pid).expect("pid"),
    );
    let enrolled: Enrolled = origins
        .enroll(1, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    origins
        .enroll(2, other.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    root.release();
    other.release();
    let got = values(&root, FORKS + THREADS + 1, 1);
    values(&other, 1, 1);
    let c1 = origins.counters(1).expect("run 1's counters");
    let c2 = origins.counters(2).expect("run 2's counters");
    let records = drain(&mut sensor);
    show(&format!("fork errnos {:?}", &got[..FORKS]));
    show(&format!("thread errnos {:?}", &got[FORKS..FORKS + THREADS]));
    show(&format!("waitpid errno {}", got[FORKS + THREADS]));
    show(&format!("run 1 counters {c1:?}; run 2 {c2:?}"));
    for r in &records {
        show(&format!("record {r:?}"));
    }
    let enomem = u64::try_from(libc::ENOMEM).expect("errno");
    let eagain = u64::try_from(libc::EAGAIN).expect("errno");
    assert_eq!(&got[..FORKS], &[enomem; FORKS], "fork errnos");
    assert_eq!(
        &got[FORKS..FORKS + THREADS],
        &[eagain; THREADS],
        "thread errnos"
    );
    assert_eq!(
        got[FORKS + THREADS],
        u64::try_from(libc::ECHILD).expect("errno"),
        "a child exists"
    );
    assert_eq!(c1.refuse_storage, (FORKS + THREADS) as u64, "{c1:?}");
    assert_eq!((c1.live, c1.loss_insert), (1, 0), "{c1:?}");
    let refused: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == K_TASK_REFUSED)
        .collect();
    assert_eq!(refused.len(), FORKS + THREADS, "{records:#?}");
    for r in refused {
        assert_eq!(
            (r.run, r.a1, r.ret, r.pidfs, r.birth),
            (
                1,
                1,
                -i64::from(libc::ENOMEM),
                inode(&root.pidfd),
                enrolled.origin().birth
            ),
            "{r:?}"
        );
    }
    // The other run was not refused: its child was made and recorded.
    assert_eq!((c2.refuse_storage, c2.loss_insert), (0, 0), "{c2:?}");
    assert!(
        records.iter().any(|r| r.kind == K_TASK_NEW && r.run == 2),
        "{records:#?}"
    );
    assert_eq!(root.finish(), 0);
    assert_eq!(other.finish(), 0);
}

/// With a live-lineage map of 64 entries (a test build), the root's 64
/// children held alive are made and the 65th is refused with ENOMEM,
/// counted as a failed insertion and recorded.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_lineage_map_of_64_entries_refuses_the_65th_live_task() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(SENSOR_TEST_OBJECT, "capacity");
    let lineage = sensor
        .ebpf()
        .map("lineage")
        .and_then(|m| match m {
            aya::maps::Map::HashMap(d) => d.info().ok(),
            _ => None,
        })
        .expect("lineage map info");
    show(&format!("lineage map: {} entries", lineage.max_entries()));
    assert_eq!(lineage.max_entries(), 64);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let root = park(|c| {
        let mut made = 0_u64;
        let mut err = 0_u64;
        for _ in 0..100 {
            // SAFETY: the child holds, then ends.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                hold(c);
                exit0();
            }
            if pid < 0 {
                err = u64::try_from(errno()).unwrap_or(0);
                break;
            }
            made += 1;
        }
        say(c, 1, made);
        say(c, 1, err);
        hold(c);
        wait_all();
        exit0()
    });
    origins
        .enroll(1, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    root.release();
    let got = values(&root, 2, 1);
    let c = origins.counters(1).expect("run 1's counters");
    let records = drain(&mut sensor);
    show(&format!(
        "children made {}, then errno {}; counters {c:?}",
        got[0], got[1]
    ));
    assert_eq!(got, [64, u64::try_from(libc::ENOMEM).expect("errno")]);
    assert_eq!(
        (c.live, c.loss_insert, c.refuse_storage),
        (65, 1, 0),
        "{c:?}"
    );
    let refused: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == K_TASK_REFUSED)
        .collect();
    assert_eq!(refused.len(), 1, "{records:#?}");
    assert_eq!((refused[0].run, refused[0].a1), (1, 2), "{:?}", refused[0]);
    assert_eq!(
        records.iter().filter(|r| r.kind == K_TASK_NEW).count(),
        64,
        "second-stage records"
    );
    assert_eq!(root.finish(), 0);
    wait_for("run 1's live count reaches 0", || {
        origins.counters(1).is_ok_and(|c| c.live == 0)
    });
    assert_eq!(gc(&sensor, G_LINEAGE_KEPT), 0);
}

/// An incident names the task by its pidfs inode, not only its PID.
fn incident_identity(r: &Record, run: u64, origin: &Origin, pidfs: u64) -> Result<(), String> {
    if r.kind != K_TASK_UNSTAGED {
        return Err(format!("not an incident: {r:?}"));
    }
    if r.run != run || r.birth != origin.birth || r.pbirth != origin.parent_birth {
        return Err(format!(
            "the incident names run {} birth {} parent birth {}, the origin {origin:?}",
            r.run, r.birth, r.pbirth
        ));
    }
    if r.pidfs != pidfs {
        return Err(format!(
            "the incident names pidfs inode {} (PID {}), the task's is {pidfs}",
            r.pidfs, r.pid
        ));
    }
    Ok(())
}

/// With the second stage skipped for the root's children (a test build),
/// a child carries its origin without the mark, and when it is freed
/// `task_free` reports it with its run, birth and pidfs inode, and counts it.
/// The same check refuses the incident with only the PID.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_task_freed_without_its_second_stage_is_reported_by_pidfs_inode() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(SENSOR_TEST_OBJECT, "unstaged");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let root = park(|c| {
        let pid = fork_into(c, 1, || {
            say(c, 1, getpid());
            hold(c);
            exit0()
        });
        hold(c);
        let mut status = 0;
        // SAFETY: reaping the child.
        unsafe { libc::waitpid(pid, &raw mut status, 0) };
        exit0()
    });
    set_tcfg(
        &mut sensor,
        T_SKIP_STAGE2,
        u64::try_from(root.pid).expect("pid"),
    );
    let enrolled = origins
        .enroll(1, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    root.release();
    let child = libc::pid_t::try_from(values(&root, 1, 1)[0]).expect("pid");
    let fd = pidfd(child, 0);
    let pidfs = inode(&fd);
    let origin = origins
        .lookup(fd.as_fd())
        .expect("look up the child")
        .expect("the child's origin");
    show(&format!("child {child} pidfs {pidfs}: origin {origin:?}"));
    assert_eq!(origin.run, 1);
    assert_eq!(origin.parent_birth, enrolled.origin().birth);
    assert_eq!(origin.flags & O_STAGE2, 0, "the second stage ran");
    assert_eq!(origin.pidfs, 0);
    assert_eq!(root.finish(), 0);
    drop(fd);
    wait_for("run 1's live count reaches 0", || {
        origins.counters(1).is_ok_and(|c| c.live == 0)
    });
    let c = origins.counters(1).expect("run 1's counters");
    let records = drain(&mut sensor);
    show(&format!("counters {c:?}"));
    for r in &records {
        show(&format!("record {r:?}"));
    }
    assert_eq!(c.stage2_missed, 1, "{c:?}");
    let incidents: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == K_TASK_UNSTAGED)
        .collect();
    assert_eq!(incidents.len(), 1, "{records:#?}");
    let incident = incidents[0];
    assert_eq!(i64::from(incident.pid), i64::from(child));
    incident_identity(incident, 1, &origin, pidfs).unwrap_or_else(|e| panic!("{e}"));
    // An incident with only the PID fails the identity check.
    let pid_only = Record {
        pidfs: 0,
        ..*incident
    };
    let err = incident_identity(&pid_only, 1, &origin, pidfs).expect_err("only a PID");
    show(&format!("an incident with only a PID: {err}"));
    assert!(err.starts_with("the incident names pidfs inode 0"), "{err}");
}

/// A task refused after `task_alloc` (here by the cgroup's pids limit) never
/// ran: `task_free` counts it out of the run and the lineage map and does not
/// report it as a missed second stage.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_task_refused_after_task_alloc_is_not_a_missed_second_stage() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(playpen::observer::load::SENSOR_OBJECT, "pidsmax");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let root = park(|c| {
        let pid = fork_into(c, 1, || {
            hold(c);
            exit0()
        });
        // SAFETY: a child, if one is made, ends at once.
        let second = unsafe { libc::fork() };
        if second == 0 {
            exit0();
        }
        say(c, 1, u64::try_from(pid).unwrap_or(0));
        say(
            c,
            1,
            if second < 0 {
                u64::try_from(errno()).unwrap_or(0)
            } else {
                0
            },
        );
        hold(c);
        wait_all();
        exit0()
    });
    let _ = std::fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+pids");
    let cg = Cgroup::new("pidsmax", root.pid);
    std::fs::write(cg.0.join("pids.max"), "2").expect("set pids.max");
    origins
        .enroll(1, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    root.release();
    let got = values(&root, 2, 1);
    show(&format!(
        "first child {}, second fork errno {}",
        got[0], got[1]
    ));
    assert_ne!(got[0], 0);
    assert_eq!(got[1], u64::try_from(libc::EAGAIN).expect("errno"));
    wait_for("run 1's live count is the root and its child", || {
        origins.counters(1).is_ok_and(|c| c.live == 2)
    });
    let c = origins.counters(1).expect("run 1's counters");
    show(&format!("counters {c:?}"));
    assert_eq!(
        (c.stage2_missed, c.loss_insert, c.refuse_storage),
        (0, 0, 0),
        "{c:?}"
    );
    assert_eq!(root.finish(), 0);
    wait_for("run 1's live count reaches 0", || {
        origins.counters(1).is_ok_and(|c| c.live == 0)
    });
    let records = drain(&mut sensor);
    for r in &records {
        show(&format!("record {r:?}"));
    }
    assert!(
        !records.iter().any(|r| r.kind == K_TASK_UNSTAGED),
        "{records:#?}"
    );
    assert_eq!(origins.counters(1).expect("counters").stage2_missed, 0);
    assert_eq!(gc(&sensor, G_LINEAGE_KEPT), 0);
}

/// Enrollment refuses a run number out of range, a root that has an origin
/// already (and gives back what it took), and a run whose slot another
/// enrollment holds; a claim is given back only by its own enrollment and
/// only once the run has no live task.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn enrollment_refuses_a_bad_run_a_second_origin_and_a_claimed_slot() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "enroll");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let parked = || {
        park(|c| {
            hold(c);
            exit0()
        })
    };
    let (root, other, third) = (parked(), parked(), parked());
    for run in [0, origin::MAX_RUN] {
        let err = origins
            .enroll(run, root.pidfd.as_fd())
            .expect_err("a bad run");
        show(&format!("run {run}: {err}"));
        assert!(
            matches!(err, origin::EnrollError::Run(r) if r == run),
            "{err}"
        );
    }
    let first = origins
        .enroll(3, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    let err = origins
        .enroll(4, root.pidfd.as_fd())
        .expect_err("a second origin");
    show(&format!("a second enrollment: {err}"));
    let origin::EnrollError::Origin(e) = &err else {
        panic!("{err}");
    };
    assert_eq!(e.raw_os_error(), Some(libc::EEXIST), "{err}");
    assert_eq!(
        origins.counters(4).expect("run 4").live,
        0,
        "run 4's live count was left set"
    );
    // The refused enrollment gave its claim on run 4 back.
    let fourth = origins
        .enroll(4, other.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("run 4 after a refused enrollment: {e}"));
    let err = origins
        .enroll(3, third.pidfd.as_fd())
        .expect_err("a claimed slot");
    show(&format!("a claimed slot: {err}"));
    assert!(matches!(err, origin::EnrollError::RunClaimed(3)), "{err}");
    assert_eq!(origins.lookup(third.pidfd.as_fd()).expect("look up"), None);
    // A release while the root lives is refused and hands the enrollment
    // back. A second release of one enrollment does not compile (the
    // compile_fail doctests on Enrolled).
    let unreleased = origins.release(first).expect_err("a live run");
    show(&format!("release while the root lives: {unreleased}"));
    assert!(
        matches!(
            unreleased.error,
            origin::EnrollError::RunLive { run: 3, live: 1 }
        ),
        "{unreleased}"
    );
    let first = unreleased.enrolled;
    root.release();
    assert_eq!(root.finish(), 0);
    wait_for("run 3's live count reaches 0", || {
        origins.counters(3).is_ok_and(|c| c.live == 0)
    });
    origins
        .release(first)
        .unwrap_or_else(|e| panic!("release run 3: {e}"));
    origins
        .enroll(3, third.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("run 3 after its release: {e}"));
    assert_eq!(fourth.origin().run, 4);
    other.release();
    third.release();
    assert_eq!(other.finish(), 0);
    assert_eq!(third.finish(), 0);
}

/// Pins the calling thread to one CPU.
fn pin_to_cpu(cpu: usize) {
    // SAFETY: a zeroed cpu_set_t is empty; CPU_SET writes within it, and
    // sched_setaffinity reads it for the calling thread.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        assert_eq!(
            libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set),
            0,
            "pin to CPU {cpu}: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Enrollments made in parallel on this many threads.
const RACERS: usize = 4;
/// Iterations of each parallel-enrollment test, one run slot each.
const RACE_ITERATIONS: u64 = 1000;

/// `RACERS` threads enroll at once, released together; returns each
/// result.
fn race(origins: &Origins, jobs: &[(u64, &OwnedFd)]) -> Vec<Result<Enrolled, origin::EnrollError>> {
    let gate = std::sync::Barrier::new(jobs.len());
    std::thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .iter()
            .map(|&(run, fd)| {
                let gate = &gate;
                scope.spawn(move || {
                    gate.wait();
                    origins.enroll(run, fd.as_fd())
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("an enrolling thread"))
            .collect()
    })
}

fn parked_roots(n: usize) -> Vec<Root> {
    (0..n)
        .map(|_| {
            park(|c| {
                hold(c);
                exit0()
            })
        })
        .collect()
}

/// Distinct parked roots enrolled into one run at once: exactly one is
/// admitted, the run's live count is 1, and the others carry no origin.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn parallel_enrollments_of_distinct_roots_into_one_run_admit_exactly_one() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "race-distinct");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    for run in 1..=RACE_ITERATIONS {
        let roots = parked_roots(RACERS);
        let jobs: Vec<(u64, &OwnedFd)> = roots.iter().map(|r| (run, &r.pidfd)).collect();
        let results = race(&origins, &jobs);
        let admitted = results.iter().filter(|r| r.is_ok()).count();
        let live = origins.counters(run).expect("counters").live;
        let carrying = roots
            .iter()
            .filter(|r| origins.lookup(r.pidfd.as_fd()).expect("look up").is_some())
            .count();
        if (admitted, live, carrying) != (1, 1, 1) {
            let errs: Vec<String> = results
                .iter()
                .filter_map(|r| r.as_ref().err().map(ToString::to_string))
                .collect();
            panic!(
                "iteration {run}: {admitted} admitted, live count {live}, {carrying} roots carry run {run}; refusals {errs:?}"
            );
        }
        for r in roots {
            r.abandon();
        }
    }
    show(&format!(
        "{RACE_ITERATIONS} iterations of {RACERS} distinct roots into one run: one admitted each time"
    ));
}

/// One parked root enrolled at once by several callers, into one run and
/// into distinct runs: it is admitted once; a refused caller's rollback
/// leaves the admitted run's live count at 1, and the other runs at 0 and
/// free again.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn parallel_enrollments_of_one_root_admit_it_once() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "race-same");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    // Same run: iterations use runs 1..=RACE_ITERATIONS / 2.
    for run in 1..=RACE_ITERATIONS / 2 {
        let root = parked_roots(1).pop().expect("a root");
        let jobs = vec![(run, &root.pidfd); RACERS];
        let results = race(&origins, &jobs);
        let admitted = results.iter().filter(|r| r.is_ok()).count();
        let live = origins.counters(run).expect("counters").live;
        let carried = origins
            .lookup(root.pidfd.as_fd())
            .expect("look up")
            .map(|o| o.run);
        assert_eq!(
            (admitted, live, carried),
            (1, 1, Some(run)),
            "same run, iteration {run}: {results:?}"
        );
        root.abandon();
    }
    // Distinct runs: each iteration uses RACERS runs above those.
    let base = RACE_ITERATIONS / 2;
    let rounds = (origin::MAX_RUN - 1 - base) / RACERS as u64;
    for i in 0..rounds {
        let root = parked_roots(1).pop().expect("a root");
        let runs: Vec<u64> = (0..RACERS as u64)
            .map(|k| base + 1 + i * RACERS as u64 + k)
            .collect();
        let jobs: Vec<(u64, &OwnedFd)> = runs.iter().map(|&r| (r, &root.pidfd)).collect();
        let results = race(&origins, &jobs);
        let admitted: Vec<u64> = results
            .iter()
            .filter_map(|r| r.as_ref().ok().map(|e| e.origin().run))
            .collect();
        let lives: Vec<u64> = runs
            .iter()
            .map(|&r| origins.counters(r).expect("counters").live)
            .collect();
        let carried = origins
            .lookup(root.pidfd.as_fd())
            .expect("look up")
            .map(|o| o.run);
        let [winner] = admitted.as_slice() else {
            panic!("distinct runs, round {i}: admitted {admitted:?}: {results:?}");
        };
        for (&r, &live) in runs.iter().zip(&lives) {
            assert_eq!(
                live,
                u64::from(r == *winner),
                "distinct runs, round {i}: run {r} live {live}, winner {winner}: {lives:?}"
            );
        }
        assert_eq!(carried, Some(*winner), "round {i}");
        root.abandon();
        // Each refused caller gave its claim back: its run is free again.
        for &r in runs.iter().filter(|&&r| r != *winner) {
            let probe = parked_roots(1).pop().expect("a root");
            let e = origins
                .enroll(r, probe.pidfd.as_fd())
                .unwrap_or_else(|e| panic!("round {i}: run {r} was left claimed: {e}"));
            assert_eq!(e.origin().run, r);
            probe.abandon();
        }
    }
    show(&format!(
        "{} iterations of one root into one run and {rounds} rounds of one root into {RACERS} runs: admitted once each time",
        RACE_ITERATIONS / 2
    ));
}

/// A run's last task, freed without its second stage while a test hook
/// slows its `task_free` (a test build), is counted and its incident is in
/// the ring before the run's live count reads 0, against a collector that
/// closes the run the moment it reads 0.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn the_live_count_reaches_0_only_after_the_last_tasks_incident() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The child outlives the root: it must be reparented to the test,
    // which reaps it, or its task_free never runs.
    // SAFETY: a prctl on this process.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
    let mut sensor = load(SENSOR_TEST_OBJECT, "fence");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let root = park(|c| {
        fork_into(c, 1, || {
            say(c, 1, getpid());
            wait_eof(c.late);
            exit0()
        });
        hold(c);
        exit0()
    });
    set_tcfg(
        &mut sensor,
        T_SKIP_STAGE2,
        u64::try_from(root.pid).expect("pid"),
    );
    let enrolled = origins
        .enroll(1, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("{e}"));
    root.release();
    let child = libc::pid_t::try_from(values(&root, 1, 1)[0]).expect("pid");
    set_tcfg(&mut sensor, T_SLOW_FREE, u64::try_from(child).expect("pid"));
    let mut late = root
        .late
        .as_ref()
        .map(|f| f.try_clone().expect("dup the late pipe"));
    assert_eq!(root.finish(), 0);
    wait_for("the root is counted out", || {
        origins.counters(1).is_ok_and(|c| c.live == 1)
    });
    // The child's task_free runs from an RCU callback on the CPU that reaped
    // it, in softirq: a collector on that CPU could not run until it ended.
    // So the reaper is pinned to CPU 0 and the collector to CPU 1.
    pin_to_cpu(0);
    // The collector: take the closure snapshot once the live count is 0.
    let collector = std::thread::scope(|scope| {
        let collector = scope.spawn(|| {
            pin_to_cpu(1);
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut polls_at_1 = 0_u64;
            loop {
                if let Some(c) = origins.closure(&enrolled).expect("closure") {
                    break (c, polls_at_1, Instant::now());
                }
                polls_at_1 += 1;
                assert!(Instant::now() < deadline, "the live count did not reach 0");
            }
        });
        drop(late.take());
        let mut status = 0;
        // SAFETY: reaping the child, reparented to this subreaper.
        assert_eq!(unsafe { libc::waitpid(child, &raw mut status, 0) }, child);
        let reaped = Instant::now();
        let (c, polls, at) = collector.join().expect("the collector");
        (c, polls, at.saturating_duration_since(reaped))
    });
    let (closed, polls_at_1, after_reap) = collector;
    // Then take what the ring holds.
    let records = drain(&mut sensor);
    // SAFETY: a prctl on this process.
    unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0) };
    show(&format!(
        "closed at {closed:?} after {polls_at_1} reads at live 1, {after_reap:?} after the reap; ring then held {records:?}"
    ));
    assert!(
        polls_at_1 > 0,
        "the slowed task_free was not seen in progress"
    );
    assert_eq!(
        closed.stage2_missed, 1,
        "the collector read live 0 before the missed second stage was counted: {closed:?}"
    );
    let incidents: Vec<&Record> = records
        .iter()
        .filter(|r| r.kind == K_TASK_UNSTAGED)
        .collect();
    assert_eq!(
        incidents.len(),
        1,
        "the collector read live 0 before the incident was in the ring: {records:?}"
    );
    assert!(
        incidents[0].seq <= closed.seq,
        "the closure snapshot's sequence counter does not include the incident: {closed:?} {:?}",
        incidents[0]
    );
}

/// One enrollment handle per sensor: a second, in this process or in
/// another, is refused while the first lives; once it is dropped, a new one
/// is made.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_second_enrollment_handle_is_refused_here_and_in_another_process() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "handle");
    let first = Origins::of(&sensor).expect("the first handle");
    let err = Origins::of(&sensor).expect_err("a second handle in this process");
    show(&format!("a second handle here: {err}"));
    assert!(matches!(err, origin::OriginsError::Held(_)), "{err}");
    // In another process: 0 when refused as held, 1 when made, 2 otherwise.
    // SAFETY: the child makes one handle attempt and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let code = match Origins::of(&sensor) {
            Err(origin::OriginsError::Held(_)) => 0,
            Ok(_) => 1,
            Err(_) => 2,
        };
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: reaping the child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    show(&format!(
        "a second handle in process {pid}: exit status {}",
        libc::WEXITSTATUS(status)
    ));
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the other process's handle was not refused as held: status {status:#x}"
    );
    drop(first);
    let again = Origins::of(&sensor).expect("a handle after the first was dropped");
    drop(again);
}

/// Enrolls a parked root in `run`, lets it exit and waits until the run's
/// live count is 0: an enrollment whose run is closed.
fn closed_enrollment(origins: &Origins, run: u64) -> Enrolled {
    let root = park(|c| {
        hold(c);
        exit0()
    });
    let enrolled = origins
        .enroll(run, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll run {run}: {e}"));
    root.release();
    assert_eq!(root.finish(), 0);
    wait_for("the run's live count reaches 0", || {
        origins.counters(run).is_ok_and(|c| c.live == 0)
    });
    enrolled
}

/// The run's claim in the sensor's `runs` map: the pidfs inode of the
/// enrolled root, or `None`.
fn claim(sensor: &Sensor, run: u32) -> Option<u64> {
    let runs: HashMap<&MapData, u32, u64> =
        HashMap::try_from(sensor.ebpf().map("runs").expect("runs map")).expect("runs");
    runs.get(&run, 0).ok()
}

/// Writes the run's counters through the sensor's own `rc` map, as a task
/// of the run would.
fn set_counters(sensor: &mut Sensor, run: u32, f: impl FnOnce(&mut RunCounters)) {
    let mut rc: Array<&mut MapData, RunCounters> =
        Array::try_from(sensor.ebpf_mut().map_mut("rc").expect("rc map")).expect("rc");
    let mut c = rc.get(&run, 0).expect("rc[run]");
    f(&mut c);
    rc.set(run, &c, 0).expect("write rc[run]");
}

/// `closure` returns the counters read after the read that showed a live
/// count of 0, not that read: a write made between the two (here by the
/// test, standing in for a producer whose last writes a torn lookup
/// missed) is in the snapshot. A torn lookup itself was not reproduced.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn the_closure_snapshot_is_read_after_the_live_count_reads_0() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(playpen::observer::load::SENSOR_OBJECT, "closure");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let run = 9_u32;
    let enrolled = closed_enrollment(&origins, u64::from(run));
    let first = origins.counters(u64::from(run)).expect("counters");
    assert_eq!((first.live, first.stage2_missed), (0, 0), "{first:?}");
    assert_ne!(first.seq, 77, "{first:?}");
    let snapshot = origins
        .closure_between(&enrolled, || {
            set_counters(&mut sensor, run, |c| {
                c.seq = 77;
                c.stage2_missed = 1;
            });
        })
        .expect("closure")
        .expect("live 0");
    show(&format!("closure snapshot {snapshot:?}"));
    assert_eq!(
        (snapshot.seq, snapshot.stage2_missed),
        (77, 1),
        "closure returned the first read: {snapshot:?}"
    );
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release: {e}"));
}

/// A live count that is 0 at the first read and not at the second (a task
/// of the run counted in between) gives no closure snapshot.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_closure_whose_second_read_shows_a_live_task_is_none() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(playpen::observer::load::SENSOR_OBJECT, "closure-live");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let run = 10_u32;
    let enrolled = closed_enrollment(&origins, u64::from(run));
    let got = origins
        .closure_between(&enrolled, || set_counters(&mut sensor, run, |c| c.live = 1))
        .expect("closure");
    show(&format!("closure with live 1 at the second read: {got:?}"));
    assert_eq!(got, None, "closure ignored the second read's live count");
    set_counters(&mut sensor, run, |c| c.live = 0);
    let got = origins.closure(&enrolled).expect("closure");
    show(&format!("closure with live 0 again: {got:?}"));
    assert!(got.is_some_and(|c| c.live == 0), "{got:?}");
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release: {e}"));
}

/// A run whose claim no longer holds the enrollment's root at the second
/// read (here the test writes another inode, standing in for a
/// re-enrollment) gives no closure snapshot.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_closure_whose_claim_changed_is_none() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(playpen::observer::load::SENSOR_OBJECT, "closure-claim");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let run = 11_u32;
    let enrolled = closed_enrollment(&origins, u64::from(run));
    let ours = enrolled.origin().pidfs;
    assert_eq!(claim(&sensor, run), Some(ours));
    let put = |sensor: &mut Sensor, holder: u64| {
        let mut runs: HashMap<&mut MapData, u32, u64> =
            HashMap::try_from(sensor.ebpf_mut().map_mut("runs").expect("runs map")).expect("runs");
        runs.insert(&run, &holder, 0).expect("write the claim");
    };
    let got = origins
        .closure_between(&enrolled, || put(&mut sensor, ours + 1))
        .expect("closure");
    show(&format!(
        "closure with the claim on inode {} not {ours}: {got:?}",
        ours + 1
    ));
    assert_eq!(got, None, "closure did not check the run's claim");
    put(&mut sensor, ours);
    let got = origins.closure(&enrolled).expect("closure");
    show(&format!("closure with the claim back: {got:?}"));
    assert!(got.is_some(), "{got:?}");
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release: {e}"));
    assert_eq!(claim(&sensor, run), None);
}

/// `closure` holds the handle's mutex: an enrollment another thread starts
/// while a closure is between its reads returns only after the closure.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn an_enrollment_waits_for_a_closure_in_progress() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "closure-serial");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let enrolled = closed_enrollment(&origins, 12);
    let other = park(|c| {
        hold(c);
        exit0()
    });
    let t0 = Instant::now();
    let (inside_tx, inside_rx) = std::sync::mpsc::channel();
    let (snapshot, seam_end, closure_end, called, second, enroll_end) =
        std::thread::scope(|scope| {
            let closer = scope.spawn(|| {
                let mut seam_end = Duration::ZERO;
                let snapshot = origins
                    .closure_between(&enrolled, || {
                        inside_tx.send(()).expect("signal");
                        std::thread::sleep(Duration::from_millis(300));
                        seam_end = t0.elapsed();
                    })
                    .expect("closure");
                (snapshot, seam_end, t0.elapsed())
            });
            inside_rx.recv().expect("the closure is between its reads");
            let called = t0.elapsed();
            let second = origins.enroll(13, other.pidfd.as_fd());
            let enroll_end = t0.elapsed();
            let (snapshot, seam_end, closure_end) = closer.join().expect("the closure");
            (snapshot, seam_end, closure_end, called, second, enroll_end)
        });
    show(&format!(
        "enroll called at {called:?}, closure between its reads until {seam_end:?}, closure returned at {closure_end:?}, enroll returned at {enroll_end:?}"
    ));
    assert!(snapshot.is_some(), "{snapshot:?}");
    let second = second.unwrap_or_else(|e| panic!("enroll run 13: {e}"));
    assert!(
        called < seam_end,
        "the enrollment was not called during the closure"
    );
    assert!(
        enroll_end >= seam_end,
        "the enrollment returned while the closure was between its reads"
    );
    other.release();
    assert_eq!(other.finish(), 0);
    wait_for("run 13's live count reaches 0", || {
        origins.counters(13).is_ok_and(|c| c.live == 0)
    });
    origins.release(second).unwrap_or_else(|e| panic!("{e}"));
    origins.release(enrolled).unwrap_or_else(|e| panic!("{e}"));
}

/// A task a run's registered helper made holds the run's slot while it
/// lives (bn-2nnh, docs/sandbox-plan.md 14.35; bn-3fix): with the run's
/// last task gone (live 0), the closure fence gives no snapshot, the
/// release is refused with `HelperLive`, and an enrollment that finds the
/// count above 0 on a slot it could claim is refused with `HelperLive`
/// and gives the claim back; once the task is freed, all three succeed.
///
/// The count is raised through real paths of the shipped sensor: the
/// test registers a helper for the run (`set_helper`, leader the broker's
/// pidfs inode), marks the broker (`mark_helper_thread`), and the broker
/// forks a child, which `task_alloc` counts. Admission's own wait does
/// not come between, so the fence and the release are reached alone.
///
/// A claim is never given back while the count is above 0 (the release
/// refuses), so for the enrollment's check the test deletes the slot's
/// claim from the sensor's `runs` map itself. That is the state a
/// release reaches when a broker of a refused registration, still marked,
/// counts a fork between the release's read of the count and its delete
/// of the claim (bn-2183). Since bn-2183 a fork counts there only if its
/// count lands before the release steps the slot's helper generation, a
/// window of a few microseconds that no test reaches on demand; a fork
/// held across the release counts nothing
/// (`a_helpers_fork_held_between_its_check_and_its_count_…`).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn a_task_the_helper_made_holds_the_fence_the_release_and_the_next_enrollment() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut sensor = load(playpen::observer::load::SENSOR_OBJECT, "helper-live");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let run = 14_u32;
    let slot = u64::from(run);
    let enrolled = closed_enrollment(&origins, slot);
    let ours = enrolled.origin().pidfs;
    // The broker: once marked, it forks a child that holds until the test
    // closes the hold pipe, reports the child's PID, and reaps it.
    let broker = park(|c| {
        let child = fork_into(c, 1, || {
            hold(c);
            exit0()
        });
        say(c, 1, u64::try_from(child).unwrap_or(0));
        let mut status = 0;
        // SAFETY: reaping the broker's own child.
        if unsafe { libc::waitpid(child, &raw mut status, 0) } != child {
            fail(c, 2);
        }
        exit0()
    });
    let leader = inode(&broker.pidfd);
    let root_dir = std::fs::metadata("/").expect("stat /");
    origins
        .set_helper(&enrolled, (root_dir.dev(), root_dir.ino()), leader)
        .unwrap_or_else(|e| panic!("register the helper: {e}"));
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|e| panic!("mark the broker: {e}")),
        "the broker was marked already"
    );
    assert_eq!(origins.counters(slot).expect("counters").helper_live, 0);
    broker.release();
    let child = broker.reports(1)[0];
    assert_eq!(child.0, 1, "{child:?}");
    // task_alloc ran in the fork, before it returned in the broker.
    let held = origins.counters(slot).expect("counters");
    show(&format!(
        "the broker's child {} made: live {} helper_live {}",
        child.1, held.live, held.helper_live
    ));
    assert_eq!(
        (held.live, held.helper_live),
        (0, 1),
        "the broker's child was not counted: {held:?}"
    );

    // The fence.
    let got = origins.closure(&enrolled).expect("closure");
    show(&format!("closure with the helper's child alive: {got:?}"));
    assert_eq!(got, None, "the fence closed a run its helper's child holds");
    let got = origins.closure_of(slot, ours).expect("closure_of");
    assert_eq!(
        got, None,
        "closure_of closed a run its helper's child holds"
    );

    // The release.
    let unreleased = origins
        .release(enrolled)
        .expect_err("a release while the helper's child lives");
    show(&format!(
        "release with the helper's child alive: {unreleased}"
    ));
    assert!(
        matches!(
            unreleased.error,
            origin::EnrollError::HelperLive { run: r, tasks: 1 } if r == slot
        ),
        "{unreleased}"
    );
    let enrolled = unreleased.enrolled;
    assert_eq!(
        claim(&sensor, run),
        Some(ours),
        "the refused release gave the claim back"
    );

    // The next enrollment, on a slot whose claim is gone.
    let next = park(|c| {
        hold(c);
        exit0()
    });
    let set_claim = |sensor: &mut Sensor, holder: Option<u64>| {
        let mut runs: HashMap<&mut MapData, u32, u64> =
            HashMap::try_from(sensor.ebpf_mut().map_mut("runs").expect("runs map")).expect("runs");
        match holder {
            Some(h) => runs.insert(&run, &h, 0).expect("write the claim"),
            None => runs.remove(&run).expect("delete the claim"),
        }
    };
    set_claim(&mut sensor, None);
    let err = origins
        .enroll(slot, next.pidfd.as_fd())
        .expect_err("an enrollment while the helper's child lives");
    show(&format!("enrollment with the helper's child alive: {err}"));
    assert!(
        matches!(err, origin::EnrollError::HelperLive { run: r, tasks: 1 } if r == slot),
        "{err}"
    );
    assert_eq!(
        claim(&sensor, run),
        None,
        "the refused enrollment kept its claim"
    );
    assert_eq!(
        origins.lookup(next.pidfd.as_fd()).expect("look up"),
        None,
        "the refused enrollment wrote the root's origin"
    );
    let after = origins.counters(slot).expect("counters");
    assert_eq!(
        (after.live, after.helper_live),
        (0, 1),
        "the refused enrollment changed the counts: {after:?}"
    );
    set_claim(&mut sensor, Some(ours));
    assert_eq!(origins.closure(&enrolled).expect("closure"), None);

    // The child ends: all three succeed.
    assert_eq!(broker.finish(), 0, "the broker or its child failed");
    wait_for("the helper's child is uncounted", || {
        origins.counters(slot).is_ok_and(|c| c.helper_live == 0)
    });
    let got = origins.closure(&enrolled).expect("closure");
    show(&format!("closure once the helper's child is gone: {got:?}"));
    assert!(
        got.is_some_and(|c| c.live == 0 && c.helper_live == 0),
        "{got:?}"
    );
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release once the helper's child is gone: {e}"));
    assert_eq!(claim(&sensor, run), None);
    let second = origins
        .enroll(slot, next.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll once the helper's child is gone: {e}"));
    assert_eq!(claim(&sensor, run), Some(inode(&next.pidfd)));
    next.release();
    assert_eq!(next.finish(), 0);
    wait_for("the next run's live count reaches 0", || {
        origins.counters(slot).is_ok_and(|c| c.live == 0)
    });
    origins
        .release(second)
        .unwrap_or_else(|e| panic!("release the next run: {e}"));
}

/// In a fork of the process that made `origins`: tries enroll (of `spare`
/// into `other_run`), closure and release (of `enrolled`), each of which
/// must return `Forked`. Returns 0, or bit 0 when release was not refused
/// as `Forked`, bit 1 for enroll, bit 2 for closure.
fn use_in_fork(origins: &Origins, enrolled: Enrolled, other_run: u64, spare: &OwnedFd) -> i32 {
    let forked = |e: &origin::OriginsError| matches!(e, origin::OriginsError::Forked { .. });
    let mut code = 0;
    let r = origins.enroll(other_run, spare.as_fd());
    show(&format!("child enroll: {r:?}"));
    if !matches!(&r, Err(origin::EnrollError::Handle(e)) if forked(e)) {
        code |= 2;
    }
    let r = origins.closure(&enrolled);
    show(&format!("child closure: {r:?}"));
    if !matches!(&r, Err(e) if forked(e)) {
        code |= 4;
    }
    match origins.release(enrolled) {
        Err(u) if matches!(&u.error, origin::EnrollError::Handle(e) if forked(e)) => {
            show(&format!("child release: {u}"));
        }
        r => {
            show(&format!("child release: {r:?}"));
            code |= 1;
        }
    }
    code
}

/// A fork of the process that made the handle shares its lock and copies
/// its enrollments, but cannot use them: its enroll, closure and release
/// return `Forked` and leave the claim alone; the parent then releases.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_forked_copy_of_the_handle_cannot_enroll_release_or_close() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "forked");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let run = 14_u32;
    let enrolled = closed_enrollment(&origins, u64::from(run));
    let ours = enrolled.origin().pidfs;
    let spare = park(|c| {
        hold(c);
        exit0()
    });
    // In the child: bit 0 when release was not refused as Forked, bit 1
    // for enroll, bit 2 for closure.
    // SAFETY: the child makes three calls and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let code = use_in_fork(&origins, enrolled, 15, &spare.pidfd);
        // SAFETY: ends the child without running the test's destructors.
        unsafe { libc::_exit(code) };
    }
    let mut status = 0;
    // SAFETY: reaping the child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    show(&format!(
        "the fork {pid}: exit status {}; run {run}'s claim {:?}, live {}",
        libc::WEXITSTATUS(status),
        claim(&sensor, run),
        origins.counters(u64::from(run)).expect("counters").live
    ));
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "the fork used the handle: status {status:#x}"
    );
    assert_eq!(
        claim(&sensor, run),
        Some(ours),
        "the fork touched the claim"
    );
    assert_eq!(claim(&sensor, 15), None, "the fork enrolled run 15");
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("the parent's release: {e}"));
    assert_eq!(claim(&sensor, run), None);
    spare.abandon();
}

/// Forks; the child runs `f` (catching a panic as 99) and ends with its
/// code. Returns the child's PID.
fn fork_with(f: impl FnOnce() -> i32) -> libc::pid_t {
    // SAFETY: the child runs only `f` and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(99);
        // SAFETY: ends the child without running the test's destructors.
        unsafe { libc::_exit(code) };
    }
    pid
}

/// Reaps `pid`; its exit code, or 128 and the signal.
fn reap(pid: libc::pid_t) -> i32 {
    let mut status = 0;
    // SAFETY: reaping our own child.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    }
}

/// Moves this process's later children into a new PID namespace.
fn unshare_pid() -> Result<(), std::io::Error> {
    // SAFETY: unshare with one flag.
    if unsafe { libc::unshare(libc::CLONE_NEWPID) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// A fork whose PID number is the same as the handle's creator's (both are
/// PID 1, of nested PID namespaces) still cannot use the handle: the
/// creator is told apart by its pidfs inode.
///
/// The test forks a process that moves its children into a new PID
/// namespace, then forks the creator, PID 1 there. The creator makes the
/// handle, enrolls a root and lets it exit, moves its own children into a
/// nested namespace and forks the fork under test, PID 1 there.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_fork_with_the_creators_pid_number_in_a_nested_namespace_cannot_use_the_handle() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "forked-ns");
    let run = 16_u32;
    let other_run = 17_u64;
    let outer = fork_with(|| {
        if let Err(e) = unshare_pid() {
            show(&format!("unshare: {e}"));
            return 10;
        }
        reap(fork_with(|| creator_in_namespace(&sensor, run, other_run)))
    });
    let code = reap(outer);
    show(&format!(
        "the creator's namespace ended with {code}; run {run}'s claim {:?}, run {other_run}'s {:?}",
        claim(&sensor, run),
        claim(&sensor, 17)
    ));
    assert_eq!(
        code, 0,
        "see the lines above: a fork used the handle (code 30 + bits) or a step failed"
    );
    assert_eq!(
        claim(&sensor, run),
        None,
        "the creator's release did not happen"
    );
    assert_eq!(claim(&sensor, 17), None, "the fork enrolled run 17");
}

/// The creator, PID 1 of a new namespace (see the test above). 0 when the
/// fork under test was refused every use and the creator then released;
/// 30 plus the fork's bits (`use_in_fork`, and 8 when the fork's PID was not
/// the creator's) when the fork was not refused; other codes for a failed
/// step.
fn creator_in_namespace(sensor: &Sensor, run: u32, other_run: u64) -> i32 {
    let me = ProcessIdShow::now();
    show(&format!("creator: {me}"));
    if me.pid != 1 {
        return 11;
    }
    let origins = match Origins::of(sensor) {
        Ok(o) => o,
        Err(e) => {
            show(&format!("creator's handle: {e}"));
            return 12;
        }
    };
    let enrolled = closed_enrollment(&origins, u64::from(run));
    let ours = enrolled.origin().pidfs;
    let spare = park(|c| {
        hold(c);
        exit0()
    });
    if let Err(e) = unshare_pid() {
        show(&format!("creator's unshare: {e}"));
        return 13;
    }
    // The fork's copy of the enrollment is moved only in the branch that
    // ends with _exit, so the creator keeps its own.
    // SAFETY: the child makes three calls and ends with _exit.
    let fork = unsafe { libc::fork() };
    if fork < 0 {
        return 16;
    }
    if fork == 0 {
        let me = ProcessIdShow::now();
        show(&format!("fork under test: {me}"));
        let mut code = use_in_fork(&origins, enrolled, other_run, &spare.pidfd);
        if me.pid != 1 {
            code |= 8;
        }
        // SAFETY: ends the child without running the test's destructors.
        unsafe { libc::_exit(code) };
    }
    let code = reap(fork);
    let held = claim(sensor, run);
    show(&format!(
        "the fork exited {code}; run {run}'s claim {held:?} (the enrollment's root {ours}), live {}",
        origins
            .counters(u64::from(run))
            .map_or(u64::MAX, |c| c.live)
    ));
    if code != 0 {
        return 30 + code;
    }
    if held != Some(ours) {
        return 14;
    }
    if let Err(e) = origins.release(enrolled) {
        show(&format!("creator's release: {e}"));
        return 15;
    }
    spare.abandon();
    0
}

/// This process's PID number and pidfs inode, for the lines the namespace
/// test shows.
struct ProcessIdShow {
    pid: u32,
    id: Result<origin::ProcessId, String>,
}

impl ProcessIdShow {
    fn now() -> Self {
        Self {
            pid: std::process::id(),
            id: origin::ProcessId::current().map_err(|e| e.to_string()),
        }
    }
}

impl std::fmt::Display for ProcessIdShow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.id {
            Ok(id) => write!(f, "getpid {}, {id}", self.pid),
            Err(e) => write!(f, "getpid {}, no pidfs inode: {e}", self.pid),
        }
    }
}

/// Forks the handle's creator gives the test, when it is reaped, before
/// the creator's fork looks for its inode in new processes.
const REUSE_FORKS: u64 = 2000;

/// The creator of a handle exits and is reaped while its fork holds a copy
/// of the handle; the fork then makes and reaps many processes, which take
/// pidfs inodes. None is given the creator's inode, and none can use the
/// handle. This is a sample, not a proof: on 7.3.6 the pidfs inodes of 2000
/// processes were all distinct, so no inode, freed or not, was given again,
/// and the test also passes with the creator's pidfd closed after the
/// handle is made. The fix is the held pidfd (see `Origins`), not this
/// test.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn no_new_process_gets_the_creators_pidfs_inode_while_a_copy_of_the_handle_lives() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // The creator's fork outlives the creator: it is reparented to the
    // test, which reaps it.
    // SAFETY: a prctl on this process.
    assert_eq!(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1) }, 0);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "reuse");
    let forks = race_attempts(REUSE_FORKS);
    let run = 18_u32;
    let (go_r, go_w) = pipe();
    let (pid_r, pid_w) = pipe();
    let creator = fork_with(|| {
        let origins = Origins::of(&sensor).expect("the creator's handle");
        let me = ProcessIdShow::now();
        show(&format!("creator: {me}"));
        let ours = me
            .id
            .as_ref()
            .map(|id| id.ino)
            .expect("the creator's inode");
        let enrolled = closed_enrollment(&origins, u64::from(run));
        let spare = park(|c| {
            hold(c);
            exit0()
        });
        // SAFETY: the fork waits for the go byte, forks and reaps, and
        // ends with _exit.
        let fork = unsafe { libc::fork() };
        assert!(fork >= 0, "fork: {}", std::io::Error::last_os_error());
        if fork == 0 {
            let code = reuse_in_fork(go_r, ours, &origins, enrolled, &spare.pidfd, forks);
            // SAFETY: ends the fork without running destructors.
            unsafe { libc::_exit(code) };
        }
        let b = fork.to_ne_bytes();
        // SAFETY: writing 4 live bytes to the pipe.
        assert_eq!(unsafe { libc::write(pid_w, b.as_ptr().cast(), 4) }, 4);
        0
    });
    assert_eq!(reap(creator), 0, "the creator failed");
    let mut b = [0_u8; 4];
    // SAFETY: reading into 4 live bytes.
    assert_eq!(unsafe { libc::read(pid_r, b.as_mut_ptr().cast(), 4) }, 4);
    let fork = libc::pid_t::from_ne_bytes(b);
    // The creator is reaped: its pidfs inode is held only by the handle
    // copy's pidfd in the fork.
    // SAFETY: writing one live byte.
    assert_eq!(unsafe { libc::write(go_w, b"g".as_ptr().cast(), 1) }, 1);
    let code = reap(fork);
    // The spare root ends when the fork's ends of its pipes close.
    wait_all();
    // SAFETY: a prctl on this process; closing the test's pipe ends.
    unsafe {
        libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0);
        for fd in [go_r, go_w, pid_r, pid_w] {
            libc::close(fd);
        }
    }
    show(&format!(
        "the creator's fork {fork} exited {code}; run {run}'s claim {:?}",
        claim(&sensor, run)
    ));
    assert_eq!(
        code, 0,
        "a new process had the creator's inode (2), and used the handle (3) or was refused (2)"
    );
    assert!(claim(&sensor, run).is_some(), "the run's claim was taken");
}

/// The creator's fork: waits for the go byte (the creator is reaped by
/// then), then makes and reaps `forks` processes ([`REUSE_FORKS`], or
/// fewer by [`race_attempts`]), reading each
/// one's pidfs inode. A process with the creator's inode `creator` tries
/// the handle. Returns 0 when none had it, 2 when one had it and was
/// refused, 3 when one used the handle.
fn reuse_in_fork(
    go: i32,
    creator: u64,
    origins: &Origins,
    enrolled: Enrolled,
    spare: &OwnedFd,
    forks: u64,
) -> i32 {
    let mut b = 0_u8;
    // SAFETY: reading into a live byte.
    if unsafe { libc::read(go, std::ptr::from_mut(&mut b).cast(), 1) } != 1 {
        return 10;
    }
    let me = ProcessIdShow::now();
    show(&format!("creator's fork: {me}"));
    let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
    let mut worst = 0;
    for _ in 0..forks {
        // SAFETY: the child reads its identity, may try the handle, and
        // ends with _exit.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return 11;
        }
        if pid == 0 {
            let code = match origin::ProcessId::current() {
                Ok(id) if id.ino == creator => {
                    show(&format!("a new process has the creator's inode: {id}"));
                    if use_in_fork(origins, enrolled, 19, spare) == 0 {
                        2
                    } else {
                        3
                    }
                }
                Ok(_) => 0,
                Err(_) => 12,
            };
            // SAFETY: ends the child without running destructors.
            unsafe { libc::_exit(code) };
        }
        let ino = inode(&pidfd(pid, 0));
        *seen.entry(ino).or_default() += 1;
        worst = worst.max(reap(pid));
    }
    let repeated = seen.values().filter(|&&n| n > 1).count();
    let most = seen.iter().max_by_key(|(_, n)| **n);
    show(&format!(
        "{forks} processes after the creator was reaped: {} distinct pidfs inodes, {repeated} given more than once, the most often {most:?}, lowest {:?}, highest {:?}; the creator's {creator} {}",
        seen.len(),
        seen.keys().next(),
        seen.keys().next_back(),
        if seen.contains_key(&creator) {
            "was given again"
        } else {
            "was not given"
        }
    ));
    worst
}

// ---- a helper's fork in flight across the release of its run (bn-2183) ----

/// Memory the test shares with the broker and its children: a page
/// mapped `MAP_SHARED` before the broker is forked.
#[repr(C)]
struct Shared {
    /// Moved by the test: a child waits until it moves from the value its
    /// fork saw.
    round: std::sync::atomic::AtomicU32,
}

fn shared() -> &'static Shared {
    // SAFETY: a new anonymous shared page, zeroed, never unmapped; Shared
    // is atomics only, for which all zero bytes are valid.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED, "mmap the shared page");
        &*p.cast::<Shared>()
    }
}

/// `tcfg` slots of the test build's hold of a helper's fork (bn-2183).
const T_HELPER_HOLD: u32 = 8;
const T_HELPER_GO: u32 = 9;
const T_HELPER_HELD: u32 = 10;

/// `bpf(2)` on an array of `u64`: `BPF_MAP_LOOKUP_ELEM` (1) or
/// `BPF_MAP_UPDATE_ELEM` (2). Its own descriptor, so a second thread can
/// write while the test's thread enrolls.
fn tcfg_op(map: &OwnedFd, cmd: libc::c_long, key: u32, value: &mut u64) {
    #[repr(C)]
    struct Attr {
        map_fd: u32,
        pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }
    let attr = Attr {
        map_fd: u32::try_from(std::os::fd::AsRawFd::as_raw_fd(map)).expect("fd"),
        pad: 0,
        key: std::ptr::from_ref(&key) as u64,
        value: std::ptr::from_mut(value) as u64,
        flags: 0,
    };
    // SAFETY: the attribute and the key and value it points to outlive the
    // call; the kernel reads or writes 8 bytes of value.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            std::ptr::from_ref(&attr),
            std::mem::size_of::<Attr>(),
        )
    };
    assert_eq!(
        r,
        0,
        "bpf {cmd} tcfg[{key}]: {}",
        std::io::Error::last_os_error()
    );
}

fn tcfg_set(map: &OwnedFd, key: u32, mut value: u64) {
    tcfg_op(map, 2, key, &mut value);
}

fn tcfg_get(map: &OwnedFd, key: u32) -> u64 {
    let mut v = 0;
    tcfg_op(map, 1, key, &mut v);
    v
}

/// A broker that forks one child for each byte the test writes to its go
/// pipe after its release, and reports the child's PID (tag 1) once the
/// fork returns, or the fork's errno (tag 2). A child waits for `round` to move from the value its
/// fork saw, then exits; the kernel reaps it.
fn one_fork_broker(sh: &'static Shared) -> Root {
    use std::sync::atomic::Ordering::SeqCst;
    park(move |c| {
        // SAFETY: the broker's children are reaped by the kernel.
        unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
        let mut b = 0_u8;
        // SAFETY: reading into a live byte from the go pipe.
        while unsafe { libc::read(0, std::ptr::from_mut(&mut b).cast(), 1) } == 1 {
            let g = sh.round.load(SeqCst);
            // SAFETY: the child only reads the shared page and sleeps.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                while sh.round.load(SeqCst) == g {
                    // SAFETY: sleeps 200 us.
                    unsafe { libc::usleep(200) };
                }
                exit0();
            }
            if pid < 0 {
                say(c, 2, u64::try_from(errno()).unwrap_or(0));
                continue;
            }
            say(c, 1, u64::try_from(pid).unwrap_or(0));
        }
        exit0()
    })
}

/// What the held forks of [`a_helpers_fork_held_between_its_check_and_its_count_neither_lands_on_the_next_run_nor_is_lost`] did.
#[derive(Debug, Default)]
struct Held {
    attempts: u64,
    /// The next enrollment refused `HelperLive`.
    refused: u64,
    /// The next run held the held fork's count while its child lived.
    landed: u64,
    /// The count wrapped once the child was freed.
    wrapped: u64,
    /// Neither: the count stayed 0.
    clean: u64,
}

/// One held fork on `slot`, whose claim `e` holds (its root ended, the
/// broker registered as its helper): the fork holds after its test of the
/// claim; the test releases `e`, and enrolls a new root in the slot with
/// the gate opened `gate` after the enrollment begins (`None`: after it
/// returns). Returns the new enrollment, unless the slot was left wedged.
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
#[allow(clippy::too_many_arguments, reason = "the test's rig, passed as it is")]
fn held_fork(
    origins: &Origins,
    tcfg: &OwnedFd,
    broker: &Root,
    sh: &'static Shared,
    slot: u64,
    e: Enrolled,
    gate: Option<Duration>,
    seen: &mut Held,
) -> Option<Enrolled> {
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering::SeqCst;
    seen.attempts += 1;
    let next = park(|c| {
        hold(c);
        exit0()
    });
    tcfg_set(tcfg, T_HELPER_GO, 0);
    tcfg_set(tcfg, T_HELPER_HELD, 0);
    tcfg_set(tcfg, T_HELPER_HOLD, u64::try_from(broker.pid).expect("pid"));
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    wait_for("the broker's fork holds in task_alloc", || {
        tcfg_get(tcfg, T_HELPER_HELD) == u64::from(T_HELPER_HOLD) + 1
    });
    let before = origins.counters(slot).expect("counters");
    assert_eq!(before.helper_live, 0, "{before:?}");
    origins
        .release(e)
        .unwrap_or_else(|u| panic!("release across the held fork: {u}"));
    let armed = &AtomicBool::new(false);
    let ready = &AtomicBool::new(gate.is_none());
    let got = std::thread::scope(|s| {
        if let Some(d) = gate {
            s.spawn(move || {
                ready.store(true, SeqCst);
                while !armed.load(SeqCst) {
                    std::hint::spin_loop();
                }
                let t = Instant::now();
                while t.elapsed() < d {
                    std::hint::spin_loop();
                }
                tcfg_set(tcfg, T_HELPER_GO, 1);
            });
        }
        while !ready.load(SeqCst) {
            std::hint::spin_loop();
        }
        armed.store(true, SeqCst);
        let got = origins.enroll(slot, next.pidfd.as_fd());
        if gate.is_none() {
            tcfg_set(tcfg, T_HELPER_GO, 1);
        }
        got
    });
    tcfg_set(tcfg, T_HELPER_HOLD, 0);
    let child = broker.reports(1)[0];
    assert_eq!(child.0, 1, "{child:?}");
    let child = pidfd(i32::try_from(child.1).expect("pid"), 0);
    let e2 = match got {
        Ok(e2) => Some(e2),
        Err(origin::EnrollError::HelperLive { .. }) => {
            seen.refused += 1;
            show(&format!(
                "attempt {} (gate {gate:?}): the next enrollment was refused",
                seen.attempts
            ));
            None
        }
        Err(err) => panic!("enroll the next run: {err}"),
    };
    // The fork has returned: its count, if kept, is in the slot now, and
    // stays while the child lives.
    let held = origins.counters(slot).expect("counters").helper_live;
    if e2.is_some() && held != 0 {
        seen.landed += 1;
        show(&format!(
            "attempt {} (gate {gate:?}): the next run holds helper_live {held}",
            seen.attempts
        ));
    }
    sh.round.fetch_add(1, SeqCst);
    let mut pfd = libc::pollfd {
        fd: std::os::fd::AsRawFd::as_raw_fd(&child),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd.
    assert_eq!(
        unsafe { libc::poll(&raw mut pfd, 1, 10_000) },
        1,
        "the child did not end"
    );
    // task_free runs after an RCU grace period: a count that reads 0
    // already (none kept, or one lost) is read for 100 ms, for a wrap.
    let settling = Instant::now();
    let mut now = origins.counters(slot).expect("counters").helper_live;
    while now < 1 << 31
        && (now != 0 || settling.elapsed() < Duration::from_millis(100))
        && settling.elapsed() < Duration::from_secs(5)
    {
        std::thread::sleep(Duration::from_millis(1));
        now = origins.counters(slot).expect("counters").helper_live;
    }
    if now >= 1 << 31 {
        seen.wrapped += 1;
        show(&format!(
            "attempt {} (gate {gate:?}): slot {slot}'s helper_live wrapped to {now:#x}",
            seen.attempts
        ));
    } else {
        assert_eq!(now, 0, "slot {slot}'s count stayed at {now}");
        if held == 0 && e2.is_some() {
            seen.clean += 1;
        }
    }
    let e2 = if let Some(e2) = e2 {
        e2
    } else {
        origins
            .enroll(slot, next.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("enroll once the child is gone: {err}"))
    };
    next.release();
    assert_eq!(next.finish(), 0);
    wait_for("the next run's live count reaches 0", || {
        origins.counters(slot).is_ok_and(|c| c.live == 0)
    });
    if now >= 1 << 31 {
        let refused = origins.release(e2).expect_err("a wrapped slot released");
        show(&format!("release of the wedged slot: {refused}"));
        return None;
    }
    Some(e2)
}

/// A broker's fork held in `task_alloc` between `helper_alloc`'s test of
/// the slot's claim and its count (the test build's `T_HELPER_HOLD`,
/// bn-2183), across the release of the broker's run and the next
/// enrollment of the slot, a run with no helper. Real timing reaches this
/// only through preemption inside the program: a broker of six nice-19
/// threads forking against four spinning ones, released across 1,514
/// times in 150 s at 357df14a, gave only refusals (evidence in
/// playpen-evidence/bn-2183), so the test build holds the fork for it.
///
/// First the gate opens after the next enrollment returned: the count
/// must not land on the next run. Then it opens a swept delay after the
/// enrollment began, so that it falls before the enrollment's read of the
/// counters, or between that read and its write: the held fork must not
/// be counted after the release (no refusal), and no count may be lost
/// (the slot's count must not wrap when the child is freed). The test
/// registers the broker again for each fork (`set_helper`). At 357df14a,
/// of 2,001 held forks 680 were refused, 1,290 landed on the next run and
/// 31 wrapped their slot. [`race_attempts`] caps the swept gates (2,000).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_helpers_fork_held_between_its_check_and_its_count_neither_lands_on_the_next_run_nor_is_lost() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(SENSOR_TEST_OBJECT, "held-fork");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let tcfg = match sensor.ebpf().map("tcfg") {
        Some(aya::maps::Map::Array(m)) => m.fd().as_fd().try_clone_to_owned().expect("dup tcfg"),
        _ => panic!("the test build's tcfg"),
    };
    let sh = shared();
    let dir = std::fs::metadata("/").expect("stat /");
    let dir = (dir.dev(), dir.ino());
    let mut seen = Held::default();
    let mut slot = 300;
    let mut wedged = Vec::new();
    // The gate after the enrollment, then swept across it.
    let gates = std::iter::once(None)
        .chain((0..race_attempts(2000)).map(|i| Some(Duration::from_nanos((i * 7919) % 40_000))));
    let mut gates = gates.peekable();
    while gates.peek().is_some() {
        let broker = one_fork_broker(sh);
        let leader = inode(&broker.pidfd);
        let mut e = closed_enrollment(&origins, slot);
        assert!(
            origins
                .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
                .unwrap_or_else(|err| panic!("mark the broker: {err}")),
            "the broker was marked already"
        );
        broker.release();
        loop {
            let Some(gate) = gates.next() else {
                origins.release(e).unwrap_or_else(|u| panic!("{u}"));
                break;
            };
            origins
                .set_helper(&e, dir, leader)
                .unwrap_or_else(|err| panic!("register the helper: {err}"));
            let Some(e2) = held_fork(&origins, &tcfg, &broker, sh, slot, e, gate, &mut seen) else {
                wedged.push(slot);
                break;
            };
            e = e2;
        }
        broker.abandon();
        slot += 1;
    }
    show(&format!("held forks: {seen:?}, wedged slots {wedged:?}"));
    assert_eq!(
        (seen.refused, seen.landed, seen.wrapped),
        (0, 0, 0),
        "a held fork was counted after the release of its run: {seen:?}"
    );
}

/// The fence's second read refuses a helper's task counted after its first
/// read (review NIT 2 of bn-3fix, with bn-2183): with the run's last task
/// gone and no helper task live, the broker forks between the two reads
/// of `closure_between`, so only the second read shows `helper_live` 1;
/// the closure is `None`. Once the child is freed it is `Some`.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_closure_whose_second_read_shows_a_helper_task_is_none() {
    use std::sync::atomic::Ordering::SeqCst;
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor = load(playpen::observer::load::SENSOR_OBJECT, "second-read-helper");
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let sh = shared();
    let slot = 16;
    let enrolled = closed_enrollment(&origins, slot);
    let broker = one_fork_broker(sh);
    let leader = inode(&broker.pidfd);
    let dir = std::fs::metadata("/").expect("stat /");
    origins
        .set_helper(&enrolled, (dir.dev(), dir.ino()), leader)
        .unwrap_or_else(|e| panic!("register the helper: {e}"));
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|e| panic!("mark the broker: {e}")),
        "the broker was marked already"
    );
    broker.release();
    let mut child = None;
    let got = origins
        .closure_between(&enrolled, || {
            nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
            child = Some(broker.reports(1)[0]);
        })
        .expect("closure");
    let child = child.expect("the broker forked between the reads");
    assert_eq!(child.0, 1, "{child:?}");
    let now = origins.counters(slot).expect("counters");
    show(&format!(
        "closure with a helper task made between its reads: {got:?}; now {now:?}"
    ));
    assert_eq!((now.live, now.helper_live), (0, 1), "{now:?}");
    assert_eq!(
        got, None,
        "the fence closed a run whose helper made a task between its reads"
    );
    sh.round.fetch_add(1, SeqCst);
    wait_for("the helper's child is uncounted", || {
        origins.counters(slot).is_ok_and(|c| c.helper_live == 0)
    });
    let got = origins.closure(&enrolled).expect("closure");
    assert!(
        got.is_some_and(|c| c.live == 0 && c.helper_live == 0),
        "{got:?}"
    );
    broker.abandon();
    origins
        .release(enrolled)
        .unwrap_or_else(|u| panic!("release once the child is gone: {u}"));
}

// ---- a helper's write in flight across the release of its run (bn-36lh) ----

/// `tcfg` slots of the test build's holds of a helper's write (bn-36lh):
/// in `helper_write` before its sequence number, in `helper_refused`
/// before its count of `helper_writes`.
const T_WRITE_HOLD: u32 = 11;
const T_PERMIT_HOLD: u32 = 12;

/// The directory the writing broker's ledger is in: tmpfs, so the device
/// `stat` gives is the superblock's.
const LEDGER_DIR: &str = "/run/playpen-held-write";

/// A broker that, for each byte the test writes to its go pipe after its
/// release, writes one line to `LEDGER_DIR/ledger` and reports the write's
/// result (tag 1), or for an `f` forks a child as [`one_fork_broker`]'s do
/// and reports its PID (tag 3).
fn writing_broker(sh: &'static Shared) -> Root {
    use std::sync::atomic::Ordering::SeqCst;
    park(move |c| {
        // SAFETY: the broker's children are reaped by the kernel.
        unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
        let path = c"/run/playpen-held-write/ledger";
        // SAFETY: opening a path from a C string literal.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            fail(c, 3);
        }
        let line = b"spend 1\n";
        let mut b = 0_u8;
        // SAFETY: reading into a live byte from the go pipe.
        while unsafe { libc::read(0, std::ptr::from_mut(&mut b).cast(), 1) } == 1 {
            if b == b'f' {
                let g = sh.round.load(SeqCst);
                // SAFETY: the child only reads the shared page and sleeps.
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    while sh.round.load(SeqCst) == g {
                        // SAFETY: sleeps 200 us.
                        unsafe { libc::usleep(200) };
                    }
                    exit0();
                }
                if pid < 0 {
                    fail(c, 5);
                }
                say(c, 3, u64::try_from(pid).unwrap_or(0));
                continue;
            }
            // SAFETY: writing a live buffer to the ledger.
            let r = unsafe { libc::write(fd, line.as_ptr().cast(), line.len()) };
            if r < 0 {
                fail(c, 4);
            }
            say(c, 1, u64::try_from(r).unwrap_or(0));
        }
        exit0()
    })
}

/// What the held writes of one hold point did, by the counter the hold
/// point precedes (`seq` or `helper_writes`).
#[derive(Debug, Default)]
struct HeldWrites {
    attempts: u64,
    /// The add landed after the next enrollment read the counters: the
    /// next run's interval holds it.
    landed: u64,
    /// The add landed between the next enrollment's read and its write,
    /// which overwrote it.
    lost: u64,
    /// The add landed before the next enrollment read the counters.
    clean: u64,
    /// Of the swept gates, those opened while `before_release` (the disarm)
    /// was still waiting [`DISARM_WAITING`] after it began, not after the
    /// release (bn-1614).
    opened_in_wait: u64,
    /// How long `before_release` (the disarm) took, at the swept gates.
    took: Took,
}

/// Durations, shown as their count, least, median, 99th percentile and
/// greatest (bn-1614: how a disarm's time compares with
/// [`DISARM_WAITING`]).
#[derive(Default)]
struct Took(Vec<Duration>);

impl std::fmt::Debug for Took {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut v = self.0.clone();
        v.sort();
        let at = |q: usize| v.get((v.len().saturating_sub(1)) * q / 100).copied();
        write!(
            f,
            "n {} min {:?} median {:?} p99 {:?} max {:?}",
            v.len(),
            v.first(),
            at(50),
            at(99),
            v.last()
        )
    }
}

/// How long after a disarm begins a swept gate is opened if the disarm has
/// not returned: a disarm that waits for the held write cannot return
/// before the gate opens, and one that does not wait returns in about
/// 110 us, its hand-off to the waiter (bn-1614).
const DISARM_WAITING: Duration = Duration::from_millis(1);

/// The counter a hold point precedes.
fn held_field(at: u32, c: &RunCounters) -> u64 {
    if at == T_WRITE_HOLD {
        c.seq
    } else {
        c.helper_writes
    }
}

/// One held write of the broker on `slot`, whose claim `e` holds (its root
/// ended, the broker registered as its helper): the write holds at `at`
/// after its test of the claim; `before_release` runs, then the test
/// releases `e` and enrolls a new root in the slot, with the gate opened
/// `gate` after `before_release` returns, when the release begins (`None`:
/// after the enrollment returns). Timed from the release, the gates fall
/// between the release and the enrollment's read and write whatever the
/// disarm before them takes (bn-1614: timed from the disarm's start, a
/// disarm's hand-off to its waiter, about 110 us, outlasted nearly every
/// gate). A disarm that waits for the write cannot return before the gate
/// opens: one still running [`DISARM_WAITING`] after it began has the gate
/// opened then, during its wait (counted in `opened_in_wait`). Returns the
/// new enrollment.
#[allow(clippy::too_many_arguments, reason = "the test's rig, passed as it is")]
fn held_write(
    origins: &Origins,
    tcfg: &OwnedFd,
    broker: &Root,
    slot: u64,
    e: Enrolled,
    at: u32,
    gate: Option<Duration>,
    before_release: &dyn Fn(&Enrolled),
    seen: &mut HeldWrites,
) -> Enrolled {
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering::SeqCst;
    seen.attempts += 1;
    let next = park(|c| {
        hold(c);
        exit0()
    });
    tcfg_set(tcfg, T_HELPER_GO, 0);
    tcfg_set(tcfg, T_HELPER_HELD, 0);
    tcfg_set(tcfg, at, u64::try_from(broker.pid).expect("pid"));
    nix::unistd::write(&broker.go, b"w").expect("ask the broker to write");
    wait_for("the broker's write holds", || {
        tcfg_get(tcfg, T_HELPER_HELD) == u64::from(at) + 1
    });
    let before = held_field(at, &origins.counters(slot).expect("counters"));
    let began = &AtomicBool::new(false);
    let armed = &AtomicBool::new(false);
    let in_wait = &AtomicBool::new(false);
    let ready = &AtomicBool::new(gate.is_none());
    let got = std::thread::scope(|s| {
        if let Some(d) = gate {
            s.spawn(move || {
                ready.store(true, SeqCst);
                while !began.load(SeqCst) {
                    std::hint::spin_loop();
                }
                let b = Instant::now();
                while !armed.load(SeqCst) {
                    if b.elapsed() >= DISARM_WAITING {
                        in_wait.store(true, SeqCst);
                        tcfg_set(tcfg, T_HELPER_GO, 1);
                        return;
                    }
                    std::hint::spin_loop();
                }
                let t = Instant::now();
                while t.elapsed() < d {
                    std::hint::spin_loop();
                }
                tcfg_set(tcfg, T_HELPER_GO, 1);
            });
        }
        while !ready.load(SeqCst) {
            std::hint::spin_loop();
        }
        began.store(true, SeqCst);
        let t = Instant::now();
        before_release(&e);
        armed.store(true, SeqCst);
        if gate.is_some() {
            seen.took.0.push(t.elapsed());
        }
        origins
            .release(e)
            .unwrap_or_else(|u| panic!("release across the held write: {u}"));
        let got = origins.enroll(slot, next.pidfd.as_fd());
        if gate.is_none() {
            tcfg_set(tcfg, T_HELPER_GO, 1);
        }
        got
    });
    seen.opened_in_wait += u64::from(in_wait.load(SeqCst));
    tcfg_set(tcfg, at, 0);
    let wrote = broker.reports(1)[0];
    assert_eq!(wrote, (1, 8), "the broker's write: {wrote:?}");
    let e2 = got.unwrap_or_else(|err| panic!("enroll the next run: {err}"));
    let start = held_field(at, e2.counters());
    let end = held_field(at, &origins.counters(slot).expect("counters"));
    match (start - before, end - before) {
        (1, 1) => seen.clean += 1,
        (0, 1) => {
            seen.landed += 1;
            show(&format!(
                "attempt {} (gate {gate:?}): the next run's interval holds the held write's add ({before} -> start {start}, now {end})",
                seen.attempts
            ));
        }
        (0, 0) => {
            seen.lost += 1;
            show(&format!(
                "attempt {} (gate {gate:?}): the next enrollment's write lost the held write's add ({before} -> start {start}, now {end})",
                seen.attempts
            ));
        }
        other => panic!("held write at {at}: before {before}, start {start}, now {end}: {other:?}"),
    }
    next.release();
    assert_eq!(next.finish(), 0);
    wait_for("the next run's live count reaches 0", || {
        origins.counters(slot).is_ok_and(|c| c.live == 0)
    });
    e2
}

/// The records of `slot` in the ring, by sequence number: how many carry
/// each number, and how many are helper records (`K_HELPER_WRITE`).
fn slot_seqs(sensor: &mut Sensor, slot: u64) -> (BTreeMap<u64, u32>, u32) {
    const K_HELPER_WRITE: u16 = 95;
    let mut rb = RingBuf::try_from(sensor.ebpf_mut().map_mut("rb").expect("rb map")).expect("ring");
    let mut out = BTreeMap::new();
    let mut helper = 0;
    while let Some(item) = rb.next() {
        let r = decode(&item);
        if r.run == slot && r.seq != 0 {
            *out.entry(r.seq).or_insert(0) += 1;
            helper += u32::from(r.kind == K_HELPER_WRITE);
        }
    }
    (out, helper)
}

/// Held writes at `at` on slots from `first`, with `before_release` run
/// before each release; the counts, and the sequence numbers more than one
/// record of a slot carries.
fn held_writes(
    sensor: &mut Loaded,
    origins: &Origins,
    tcfg: &OwnedFd,
    at: u32,
    first: u64,
    gates: impl Iterator<Item = Option<Duration>>,
    before_release: &dyn Fn(&Enrolled),
) -> (HeldWrites, Vec<(u64, u64)>) {
    std::fs::create_dir_all(LEDGER_DIR).expect("make the ledger's directory");
    let dir = std::fs::metadata(LEDGER_DIR).expect("stat the ledger's directory");
    let dir = (dir.dev(), dir.ino());
    let mut seen = HeldWrites::default();
    let mut dup = Vec::new();
    let mut slot = first;
    let mut gates = gates.peekable();
    while gates.peek().is_some() {
        let broker = writing_broker(shared());
        let leader = inode(&broker.pidfd);
        let mut e = closed_enrollment(origins, slot);
        assert!(
            origins
                .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
                .unwrap_or_else(|err| panic!("mark the broker: {err}")),
            "the broker was marked already"
        );
        broker.release();
        // A slot for each 100 writes, so the ring is drained by slot.
        for _ in 0..100 {
            let Some(gate) = gates.next() else {
                break;
            };
            origins
                .set_helper(&e, dir, leader)
                .unwrap_or_else(|err| panic!("register the helper: {err}"));
            e = held_write(
                origins,
                tcfg,
                &broker,
                slot,
                e,
                at,
                gate,
                before_release,
                &mut seen,
            );
        }
        origins.release(e).unwrap_or_else(|u| panic!("{u}"));
        broker.abandon();
        let (seqs, helper) = slot_seqs(sensor, slot);
        show(&format!(
            "slot {slot}: {} records ({helper} of the helper), numbers {:?} to {:?}",
            seqs.values().sum::<u32>(),
            seqs.keys().next(),
            seqs.keys().next_back()
        ));
        dup.extend(
            seqs.into_iter()
                .filter(|&(_, n)| n > 1)
                .map(|(s, _)| (slot, s)),
        );
        slot += 1;
    }
    (seen, dup)
}

/// The gates of a held write: after the next enrollment returns, then a
/// sweep of `n` over 0 to 40 us after `before_release` returns (each case asks
/// for 1,000, or fewer by [`race_attempts`]).
fn write_gates(n: u64) -> impl Iterator<Item = Option<Duration>> {
    std::iter::once(None).chain((0..n).map(|i| Some(Duration::from_nanos((i * 7919) % 40_000))))
}

/// The test build's sensor and its `tcfg`, through a descriptor of its own.
fn test_sensor(name: &str) -> (Loaded, Origins, OwnedFd) {
    let sensor = load(SENSOR_TEST_OBJECT, name);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let tcfg = match sensor.ebpf().map("tcfg") {
        Some(aya::maps::Map::Array(m)) => m.fd().as_fd().try_clone_to_owned().expect("dup tcfg"),
        _ => panic!("the test build's tcfg"),
    };
    (sensor, origins, tcfg)
}

/// A refused broker's write held after its test of the claim (the test
/// build's `T_WRITE_HOLD` and `T_PERMIT_HOLD`, bn-36lh), across the
/// refusal's disarm of its helper (`Origins::disarm_helper`, which
/// admission runs for a refused registration), the release of its run and
/// the next enrollment of the slot, a run with no helper. The gate opens
/// after that enrollment returns, then at 1,000 delays over 0 to 40 us
/// after the disarm returns (bn-1614). The write's sequence number and its count in
/// `helper_writes` must land before the next run's start: never in its
/// interval (at 86a5767c, with no disarm, 80 and 43 of 1,001 did), never
/// lost to the enrollment's write (9 and 7), and no sequence number given
/// to two records (9).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_refused_helpers_write_held_after_its_check_lands_on_no_next_run() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut sensor, origins, tcfg) = test_sensor("held-write");
    let disarm = |e: &Enrolled| {
        let t = Instant::now();
        origins
            .disarm_helper(e)
            .unwrap_or_else(|err| panic!("disarm the refused helper: {err}"));
        if t.elapsed() > Duration::from_millis(500) {
            show(&format!("the disarm waited {:?}", t.elapsed()));
        }
    };
    let (seq, dup) = held_writes(
        &mut sensor,
        &origins,
        &tcfg,
        T_WRITE_HOLD,
        400,
        write_gates(race_attempts(1000)),
        &disarm,
    );
    show(&format!(
        "held writes before their sequence number: {seq:?}; numbers two records were given {dup:?}"
    ));
    let (permit, _) = held_writes(
        &mut sensor,
        &origins,
        &tcfg,
        T_PERMIT_HOLD,
        450,
        write_gates(race_attempts(1000)),
        &disarm,
    );
    show(&format!("held writes before their count: {permit:?}"));
    assert_eq!(
        (seq.landed, seq.lost, permit.landed, permit.lost, dup.len()),
        (0, 0, 0, 0, 0),
        "a held write reached the next run: seq {seq:?}, helper_writes {permit:?}, duplicates {dup:?}"
    );
}

/// The same held writes with no disarm, as for a slot given back by a path
/// that does not disarm: the add may then land in the next run's interval,
/// which the disarm is for, but the next enrollment, which sets only the
/// live count (bn-36lh), never loses it, and no sequence number is given
/// to two records. At 86a5767c, whose enrollment wrote the whole counter
/// value, 9 of 1,001 sequence numbers and 7 of 1,001 counts were lost.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn an_enrollment_loses_no_add_a_helpers_write_makes_between_its_read_and_its_write() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (mut sensor, origins, tcfg) = test_sensor("held-write-undisarmed");
    let none = |_: &Enrolled| {};
    let (seq, dup) = held_writes(
        &mut sensor,
        &origins,
        &tcfg,
        T_WRITE_HOLD,
        600,
        write_gates(race_attempts(1000)),
        &none,
    );
    show(&format!(
        "undisarmed held writes before their sequence number: {seq:?}; numbers two records were given {dup:?}"
    ));
    let (permit, _) = held_writes(
        &mut sensor,
        &origins,
        &tcfg,
        T_PERMIT_HOLD,
        650,
        write_gates(race_attempts(1000)),
        &none,
    );
    show(&format!(
        "undisarmed held writes before their count: {permit:?}"
    ));
    assert_eq!(
        (seq.lost, permit.lost, dup.len()),
        (0, 0, 0),
        "the next enrollment lost a held write's add: seq {seq:?}, helper_writes {permit:?}, duplicates {dup:?}"
    );
}

/// The `tcfg` slot of the test build's hold of a helper's fork before it
/// reads the word it counts from (bn-36lh).
const T_HELPER_HOLD_EARLY: u32 = 13;

/// Whether `fd` has something to read now.
fn readable(fd: &OwnedFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: std::os::fd::AsRawFd::as_raw_fd(fd),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd, without waiting.
    unsafe { libc::poll(&raw mut pfd, 1, 0) == 1 }
}

/// Release's order (review finding 1 of bn-2183, bn-36lh): it deletes the
/// claim, then steps the slot's helper generation. A broker's fork is held
/// before it reads the word it counts from (`T_HELPER_HOLD_EARLY`); the
/// release runs to its seam between the two steps (`release_between`),
/// where the fork is let go, to read the word and test the claim, and is
/// held again after the test (`T_HELPER_HOLD`) if it passes. The release
/// then finishes, a run with no helper is enrolled in the slot, and the
/// fork is let go. With the claim deleted at the seam, the fork's test
/// fails and nothing is counted. With the step first, the fork reads the
/// stepped word and passes the test before the delete, and its count lands
/// on the next run. Every one of 20 forks must count nothing.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_helpers_fork_that_reads_the_word_at_the_release_finds_the_claim_gone() {
    use std::sync::atomic::Ordering::SeqCst;
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_sensor, origins, tcfg) = test_sensor("release-order");
    let sh = shared();
    let dir = std::fs::metadata("/").expect("stat /");
    let dir = (dir.dev(), dir.ino());
    let slot = 700;
    let broker = one_fork_broker(sh);
    let leader = inode(&broker.pidfd);
    let mut e = closed_enrollment(&origins, slot);
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("mark the broker: {err}")),
        "the broker was marked already"
    );
    broker.release();
    let pid = u64::try_from(broker.pid).expect("pid");
    let (mut landed, mut passed) = (0, 0);
    for attempt in 0..20 {
        origins
            .set_helper(&e, dir, leader)
            .unwrap_or_else(|err| panic!("register the helper: {err}"));
        let next = park(|c| {
            hold(c);
            exit0()
        });
        tcfg_set(&tcfg, T_HELPER_GO, 0);
        tcfg_set(&tcfg, T_HELPER_HELD, 0);
        tcfg_set(&tcfg, T_HELPER_HOLD, pid);
        tcfg_set(&tcfg, T_HELPER_HOLD_EARLY, pid);
        nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
        wait_for("the broker's fork holds before its read", || {
            tcfg_get(&tcfg, T_HELPER_HELD) == u64::from(T_HELPER_HOLD_EARLY) + 1
        });
        let mut at_seam = 0;
        origins
            .release_between(e, || {
                tcfg_set(&tcfg, T_HELPER_HOLD_EARLY, 0);
                wait_for("the fork holds after its test, or returns", || {
                    tcfg_get(&tcfg, T_HELPER_HELD) == u64::from(T_HELPER_HOLD) + 1
                        || readable(&broker.report)
                });
                at_seam = tcfg_get(&tcfg, T_HELPER_HELD);
            })
            .unwrap_or_else(|u| panic!("release across the held fork: {u}"));
        if at_seam == u64::from(T_HELPER_HOLD) + 1 {
            passed += 1;
        }
        let e2 = origins
            .enroll(slot, next.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("enroll the next run: {err}"));
        tcfg_set(&tcfg, T_HELPER_HOLD, 0);
        let child = broker.reports(1)[0];
        assert_eq!(child.0, 1, "{child:?}");
        let child = pidfd(i32::try_from(child.1).expect("pid"), 0);
        let held = origins.counters(slot).expect("counters").helper_live;
        if held != 0 {
            landed += 1;
            show(&format!(
                "attempt {attempt}: the fork passed the test at the seam and the next run holds helper_live {held}"
            ));
        }
        sh.round.fetch_add(1, SeqCst);
        let mut pfd = libc::pollfd {
            fd: std::os::fd::AsRawFd::as_raw_fd(&child),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd.
        assert_eq!(
            unsafe { libc::poll(&raw mut pfd, 1, 10_000) },
            1,
            "the child did not end"
        );
        wait_for("the slot's helper count reaches 0", || {
            origins.counters(slot).is_ok_and(|c| c.helper_live == 0)
        });
        next.release();
        assert_eq!(next.finish(), 0);
        wait_for("the next run's live count reaches 0", || {
            origins.counters(slot).is_ok_and(|c| c.live == 0)
        });
        e = e2;
    }
    broker.abandon();
    origins.release(e).unwrap_or_else(|u| panic!("{u}"));
    show(&format!(
        "forks let go at the release's seam: {passed} of 20 passed the claim's test, {landed} counted on the next run"
    ));
    assert_eq!(
        (passed, landed),
        (0, 0),
        "a fork that read the word at the release's seam passed the claim's test"
    );
}

/// `tcfg` slot: the thread group whose helper forks' compare-and-exchanges
/// all miss (bn-36lh).
const T_HELPER_CAS_MISS: u32 = 14;

/// `gc` slot: helper tasks refused after every compare-and-exchange of the
/// count missed (bn-36lh).
const G_HELPER_CAS_REFUSED: u32 = 6;

/// A helper's fork whose every compare-and-exchange of its slot's count
/// misses (`T_HELPER_CAS_MISS`) is refused with `ENOMEM` after 8 tries,
/// and counted in `gc[G_HELPER_CAS_REFUSED]` (review NIT 3 of bn-2183),
/// not in the run's counters; the next fork, with the misses off, is
/// counted.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_helpers_fork_refused_after_its_tries_is_counted_apart() {
    use std::sync::atomic::Ordering::SeqCst;
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (sensor, origins, tcfg) = test_sensor("cas-refused");
    let sh = shared();
    let dir = std::fs::metadata("/").expect("stat /");
    let slot = 710;
    let e = closed_enrollment(&origins, slot);
    let broker = one_fork_broker(sh);
    let leader = inode(&broker.pidfd);
    origins
        .set_helper(&e, (dir.dev(), dir.ino()), leader)
        .unwrap_or_else(|err| panic!("register the helper: {err}"));
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("mark the broker: {err}")),
        "the broker was marked already"
    );
    broker.release();
    let g0 = gc(&sensor, G_HELPER_CAS_REFUSED);
    let c0 = origins.counters(slot).expect("counters");
    tcfg_set(
        &tcfg,
        T_HELPER_CAS_MISS,
        u64::try_from(broker.pid).expect("pid"),
    );
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    let refused = broker.reports(1)[0];
    tcfg_set(&tcfg, T_HELPER_CAS_MISS, 0);
    let g1 = gc(&sensor, G_HELPER_CAS_REFUSED);
    let c1 = origins.counters(slot).expect("counters");
    show(&format!(
        "fork with every compare-and-exchange missing: {refused:?}; gc {g0} -> {g1}; counters {c0:?} -> {c1:?}"
    ));
    assert_eq!(refused, (2, u64::try_from(libc::ENOMEM).expect("errno")));
    assert_eq!(g1, g0 + 1, "the refusal is not counted");
    assert_eq!(c1, c0, "the refusal moved the run's counters");
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    let child = broker.reports(1)[0];
    assert_eq!(child.0, 1, "{child:?}");
    assert_eq!(origins.counters(slot).expect("counters").helper_live, 1);
    assert_eq!(gc(&sensor, G_HELPER_CAS_REFUSED), g1);
    sh.round.fetch_add(1, SeqCst);
    wait_for("the helper's child is uncounted", || {
        origins.counters(slot).is_ok_and(|c| c.helper_live == 0)
    });
    broker.abandon();
    origins.release(e).unwrap_or_else(|u| panic!("{u}"));
}

/// A refused broker's fork whose task storage cannot be had
/// (`T_FAIL_STORAGE`) after its run's slot went to a run with no helper is
/// refused with `ENOMEM` and counted in no run's `refuse_storage`: at
/// 86a5767c it was counted in the next run's, which then read incomplete
/// (bn-36lh). The broker's registered fork before that is counted in its
/// own run's.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_refused_brokers_storage_failure_makes_no_later_run_incomplete() {
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_sensor, origins, tcfg) = test_sensor("stale-storage");
    let sh = shared();
    let dir = std::fs::metadata("/").expect("stat /");
    let slot = 720;
    let e = closed_enrollment(&origins, slot);
    let broker = one_fork_broker(sh);
    let leader = inode(&broker.pidfd);
    let pid = u64::try_from(broker.pid).expect("pid");
    origins
        .set_helper(&e, (dir.dev(), dir.ino()), leader)
        .unwrap_or_else(|err| panic!("register the helper: {err}"));
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("mark the broker: {err}")),
        "the broker was marked already"
    );
    broker.release();
    let enomem = (2, u64::try_from(libc::ENOMEM).expect("errno"));
    tcfg_set(&tcfg, T_FAIL_STORAGE, pid);
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    assert_eq!(broker.reports(1)[0], enomem);
    tcfg_set(&tcfg, T_FAIL_STORAGE, 0);
    let own = origins.counters(slot).expect("counters").refuse_storage;
    assert_eq!(own, 1, "the registered broker's refusal in its own run");
    origins
        .disarm_helper(&e)
        .unwrap_or_else(|err| panic!("disarm: {err}"));
    origins.release(e).unwrap_or_else(|u| panic!("{u}"));
    let next = park(|c| {
        hold(c);
        exit0()
    });
    let e2 = origins
        .enroll(slot, next.pidfd.as_fd())
        .unwrap_or_else(|err| panic!("enroll the next run: {err}"));
    let start = e2.counters().refuse_storage;
    tcfg_set(&tcfg, T_FAIL_STORAGE, pid);
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    let got = broker.reports(1)[0];
    tcfg_set(&tcfg, T_FAIL_STORAGE, 0);
    let now = origins.counters(slot).expect("counters").refuse_storage;
    show(&format!(
        "the refused broker's fork without storage: {got:?}; next run's refuse_storage {start} -> {now}"
    ));
    assert_eq!(got, enomem);
    assert_eq!(now, start, "counted against the next run of the slot");
    broker.abandon();
    next.release();
    assert_eq!(next.finish(), 0);
    wait_for("the next run's live count reaches 0", || {
        origins.counters(slot).is_ok_and(|c| c.live == 0)
    });
    origins.release(e2).unwrap_or_else(|u| panic!("{u}"));
}

/// What the disarm of a refused run's helper does (bn-36lh): with the
/// broker registered, a write is counted (`helper_writes`, `seq`). A fork
/// is held after its test of the claim (`T_HELPER_HOLD`) and let go 50 ms
/// into the disarm: the disarm waits for it, and its count, read before
/// the generation's step, misses and is not made, so the refused run is
/// not held open by that child. After the disarm the slot's entry names
/// no root, the generation has stepped once, and the broker's next write
/// and fork count nowhere.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_disarmed_brokers_work_in_flight_lands_and_its_later_work_counts_nowhere() {
    use std::sync::atomic::Ordering::SeqCst;
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_sensor, origins, tcfg) = test_sensor("disarm");
    std::fs::create_dir_all(LEDGER_DIR).expect("make the ledger's directory");
    let dir = std::fs::metadata(LEDGER_DIR).expect("stat the ledger's directory");
    let sh = shared();
    let slot = 730;
    let e = closed_enrollment(&origins, slot);
    let broker = writing_broker(sh);
    let leader = inode(&broker.pidfd);
    origins
        .set_helper(&e, (dir.dev(), dir.ino()), leader)
        .unwrap_or_else(|err| panic!("register the helper: {err}"));
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("mark the broker: {err}")),
        "the broker was marked already"
    );
    broker.release();
    let c0 = origins.counters(slot).expect("counters");
    nix::unistd::write(&broker.go, b"w").expect("ask the broker to write");
    assert_eq!(broker.reports(1)[0], (1, 8));
    let c1 = origins.counters(slot).expect("counters");
    assert_eq!(
        (c1.seq - c0.seq, c1.helper_writes - c0.helper_writes),
        (1, 1),
        "the registered broker's write: {c0:?} -> {c1:?}"
    );
    tcfg_set(&tcfg, T_HELPER_GO, 0);
    tcfg_set(&tcfg, T_HELPER_HELD, 0);
    tcfg_set(
        &tcfg,
        T_HELPER_HOLD,
        u64::try_from(broker.pid).expect("pid"),
    );
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    wait_for("the broker's fork holds after its test", || {
        tcfg_get(&tcfg, T_HELPER_HELD) == u64::from(T_HELPER_HOLD) + 1
    });
    let took = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            tcfg_set(&tcfg, T_HELPER_HOLD, 0);
        });
        let t = Instant::now();
        origins
            .disarm_helper(&e)
            .unwrap_or_else(|err| panic!("disarm: {err}"));
        t.elapsed()
    });
    let child = broker.reports(1)[0];
    assert_eq!(child.0, 3, "{child:?}");
    let c2 = origins.counters(slot).expect("counters");
    let entry = origins.helper_entry(slot).expect("the helper entry");
    show(&format!(
        "disarm took {took:?}; counters {c1:?} -> {c2:?}; entry {entry:?}"
    ));
    nix::unistd::write(&broker.go, b"w").expect("ask the broker to write");
    assert_eq!(broker.reports(1)[0], (1, 8));
    nix::unistd::write(&broker.go, b"f").expect("ask the broker to fork");
    assert_eq!(broker.reports(1)[0].0, 3);
    let c3 = origins.counters(slot).expect("counters");
    show(&format!(
        "after the disarm, a write and a fork: {c2:?} -> {c3:?}"
    ));
    assert!(
        took >= Duration::from_millis(40),
        "the disarm did not wait for the held fork: {took:?}"
    );
    assert_eq!(
        c2.helper_live, 0,
        "the held fork counted against the refused run"
    );
    assert_eq!(c3, c2, "the disarmed broker's write or fork counted");
    assert_eq!(entry.root, 0, "the entry still names the claim: {entry:?}");
    assert_eq!(c2.helper_gen, c1.helper_gen + 1, "{c1:?} -> {c2:?}");
    sh.round.fetch_add(1, SeqCst);
    broker.abandon();
    origins.release(e).unwrap_or_else(|u| panic!("{u}"));
}

/// bn-1614 (finding 2 of bn-36lh's round-2 review): a failed wait is the
/// failure of the tickets it served, not of a ticket asked after it, whose
/// own wait has not run. The waiter's first wait fails
/// (`Origins::fault_disarm_waits`); its second is held in the hook, before
/// it is made. A disarm whose ticket the failed wait served reads
/// `Failed`; one asked after the failure reads `Waiting` while its wait is
/// held; once the hook lets it go, both read `Done`.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_disarm_asked_after_a_failed_wait_is_not_failed_before_its_own_wait() {
    use playpen::observer::origin::Disarm;
    use std::sync::atomic::{AtomicU32, Ordering::SeqCst};
    use std::sync::{Arc, Mutex};
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_sensor, origins, _tcfg) = test_sensor("disarm-failed-ticket");
    let ea = closed_enrollment(&origins, 780);
    let eb = closed_enrollment(&origins, 781);
    let calls = Arc::new(AtomicU32::new(0));
    let (go, gone) = std::sync::mpsc::channel::<()>();
    {
        let calls = Arc::clone(&calls);
        let gone = Mutex::new(gone);
        origins.fault_disarm_waits(Some(Box::new(move || match calls.fetch_add(1, SeqCst) {
            0 => true,
            1 => {
                let _ = gone
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .recv();
                false
            }
            _ => false,
        })));
    }
    let ta = origins
        .disarm_start(&ea)
        .unwrap_or_else(|err| panic!("disarm A: {err}"));
    wait_for("A's wait fails", || {
        matches!(origins.disarmed(ta), Disarm::Failed(_))
    });
    let tb = origins
        .disarm_start(&eb)
        .unwrap_or_else(|err| panic!("disarm B: {err}"));
    wait_for("the waiter's next wait is held in the hook", || {
        calls.load(SeqCst) >= 2
    });
    let (a_held, b_held) = (origins.disarmed(ta), origins.disarmed(tb));
    go.send(()).expect("let the held wait go");
    wait_for("both disarms are done", || {
        origins.disarmed(ta) == Disarm::Done && origins.disarmed(tb) == Disarm::Done
    });
    origins.fault_disarm_waits(None);
    show(&format!(
        "tickets {ta} and {tb}, with the second wait held: A {a_held:?}, B {b_held:?}; the hook called {} times",
        calls.load(SeqCst)
    ));
    origins.release(ea).unwrap_or_else(|u| panic!("{u}"));
    origins.release(eb).unwrap_or_else(|u| panic!("{u}"));
    assert!(
        matches!(a_held, Disarm::Failed(libc::EIO)),
        "the disarm whose wait failed: {a_held:?}"
    );
    assert_eq!(
        b_held,
        Disarm::Waiting,
        "a disarm asked after the failed wait read its failure before its own wait ran"
    );
}

/// The disarm's order (bn-36lh, finding 1 of its independent review): it
/// clears the slot's helper entry, then waits for the programs in flight.
/// At the waiter's seam after each wait (`Origins::after_disarm_waits`) the
/// broker begins a write, which is held after its test of the claim
/// (`T_WRITE_HOLD`) if it passes. The disarm returns, the run is released,
/// a run with no helper is enrolled in the slot, and the gate opens. With
/// the clear first, the write begun after the wait fails the claim's test:
/// it is not held and takes no sequence number. With the wait first, it
/// passes, is held across the release, and its number lands in the next
/// run's interval. Every one of 10 writes must reach no hold and add
/// nothing.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_origin"]
fn a_write_the_broker_begins_after_the_disarms_wait_fails_the_claims_test() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    in_guest();
    let _turn = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (_sensor, origins, tcfg) = test_sensor("disarm-order");
    std::fs::create_dir_all(LEDGER_DIR).expect("make the ledger's directory");
    let dir = std::fs::metadata(LEDGER_DIR).expect("stat the ledger's directory");
    let dir = (dir.dev(), dir.ino());
    let slot = 770;
    let broker = writing_broker(shared());
    let leader = inode(&broker.pidfd);
    let mut e = closed_enrollment(&origins, slot);
    assert!(
        origins
            .mark_helper_thread(slot, leader, broker.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("mark the broker: {err}")),
        "the broker was marked already"
    );
    broker.release();
    let pid = u64::try_from(broker.pid).expect("pid");
    // What the seam saw: T_HELPER_HELD when the write held or returned.
    let at_seam = Arc::new(AtomicU64::new(u64::MAX));
    {
        let tcfg = tcfg.try_clone().expect("dup tcfg");
        let go = broker.go.try_clone().expect("dup the go pipe");
        let report = broker.report.try_clone().expect("dup the report pipe");
        let at_seam = Arc::clone(&at_seam);
        origins.after_disarm_waits(Some(Box::new(move || {
            tcfg_set(&tcfg, T_HELPER_GO, 0);
            tcfg_set(&tcfg, T_HELPER_HELD, 0);
            tcfg_set(&tcfg, T_WRITE_HOLD, pid);
            nix::unistd::write(&go, b"w").expect("ask the broker to write");
            wait_for("the write holds after its test, or returns", || {
                tcfg_get(&tcfg, T_HELPER_HELD) == u64::from(T_WRITE_HOLD) + 1 || readable(&report)
            });
            at_seam.store(tcfg_get(&tcfg, T_HELPER_HELD), SeqCst);
        })));
    }
    let (mut held, mut landed) = (0, 0);
    for attempt in 0..10 {
        origins
            .set_helper(&e, dir, leader)
            .unwrap_or_else(|err| panic!("register the helper: {err}"));
        let next = park(|c| {
            hold(c);
            exit0()
        });
        at_seam.store(u64::MAX, SeqCst);
        origins
            .disarm_helper(&e)
            .unwrap_or_else(|err| panic!("disarm: {err}"));
        let seen = at_seam.load(SeqCst);
        assert_ne!(seen, u64::MAX, "the seam did not run");
        if seen == u64::from(T_WRITE_HOLD) + 1 {
            held += 1;
        }
        origins
            .release(e)
            .unwrap_or_else(|u| panic!("release after the disarm: {u}"));
        let e2 = origins
            .enroll(slot, next.pidfd.as_fd())
            .unwrap_or_else(|err| panic!("enroll the next run: {err}"));
        tcfg_set(&tcfg, T_HELPER_GO, 1);
        tcfg_set(&tcfg, T_WRITE_HOLD, 0);
        let wrote = broker.reports(1)[0];
        assert_eq!(wrote, (1, 8), "the broker's write: {wrote:?}");
        let now = origins.counters(slot).expect("counters");
        let start = e2.counters();
        if (now.seq, now.helper_writes) != (start.seq, start.helper_writes) {
            landed += 1;
            show(&format!(
                "attempt {attempt}: the write begun after the wait added to the next run: {start:?} -> {now:?}"
            ));
        }
        next.release();
        assert_eq!(next.finish(), 0);
        wait_for("the next run's live count reaches 0", || {
            origins.counters(slot).is_ok_and(|c| c.live == 0)
        });
        e = e2;
    }
    origins.after_disarm_waits(None);
    broker.abandon();
    origins.release(e).unwrap_or_else(|u| panic!("{u}"));
    show(&format!(
        "writes begun at the disarm's seam after its wait: {held} of 10 held after the claim's test, {landed} added to the next run"
    ));
    assert_eq!(
        (held, landed),
        (0, 0),
        "a write begun after the disarm's wait passed the claim's test"
    );
}
