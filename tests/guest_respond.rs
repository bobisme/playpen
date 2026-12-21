//! The response against a loaded sensor (bn-1yt3; docs/sandbox-plan.md
//! 9.1, 9.5, 9.6, 14.17, 19.2 LIFE-03, LIFE-04, LIFE-05). Run as root in a
//! disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_respond`.
//!
//! Each case runs the service's procedure ([`Procedure::SERVICE`]) and
//! then a planted one against the same workload, through the same check:
//! the service's must pass and the plant must fail it, which shows the
//! check catches what the plant leaves out. The ground truth is the
//! kernel's, not the sensor's: a cgroup's `populated` and `frozen` in its
//! `cgroup.events`, its `cgroup.procs`, and whether a task's pidfd says it
//! exited.
//!
//! - A violating run is frozen and every task of its origin killed, in
//!   its cgroup or not: a child moved to another cgroup (by the test: the
//!   guard refuses a task of the run any cgroup-file write), its child,
//!   and a thread. The plant kills by cgroup only (`Kill::None`): the
//!   tasks outside survive. Each task needs a row with 0, or its thread
//!   group's: the thread that is not its group's leader dies by the
//!   signal at the leader's row and may be reaped before the walk, which
//!   goes by ascending PID, comes to its own. It then has no row, and the
//!   test takes the word of the thread's own pidfd that its PID was
//!   detached by the end of that walk (bn-3add).
//! - A fork storm runs in the run's cgroup and outside it through the
//!   freeze and the kill: every task of the origin is gone. The plant
//!   signals the tasks a walk listed before the freeze (`Kill::Snapshot`):
//!   the storm's later tasks survive.
//! - A task whose signal fails (the test sensor's forced `-EBUSY`) is
//!   reported failed and never counted killed, and it is alive. The plant
//!   counts every row as killed (`count_errors`).
//! - Lineage lost (the sensor that held the run's origins is gone, as at a
//!   restart): the run's registration holds its PID namespace, and the
//!   recovery of a new load empties it, a nested namespace and a task
//!   outside the cgroup included, while a task outside it lives; the run
//!   stays incomplete (LIFE-05). The plant does not empty it.
//! - The same, with the registration's boundary recorded in another boot
//!   (its boot ID not this boot's) while this boot's live namespace has
//!   the recorded ID: nothing is signalled, and the run stays incomplete.
//!   The plant does not check the boot (`check_boot` false) and kills the
//!   live namespace.
//!
//! - A stop of the service (bn-3aka) runs [`respond::stop`] on each run it
//!   admitted. These cases give it no cgroup, as for a run admitted without
//!   its cgroup's descriptors, so only kill by origin can end the tasks:
//!   every task of the origin, in the run's cgroup or outside it, is gone,
//!   and the plant that does not respond at a stop (`OnStop::Nothing`)
//!   leaves them alive; a task whose signal fails during the stop's walk is
//!   reported failed and never counted killed (the plant counts errors);
//!   and a fork storm in and outside the cgroup, never frozen, leaves no
//!   task of the origin (the plant signals a snapshot).
//!
//! What is not shown here: the service's wiring (live detection and the
//! response through admission) is `guest_observed`'s; the launcher's
//! fallback for a refused write is `guest_observed`'s too.
//!
//! The parties are forked from the main thread, so this target has no
//! libtest harness, as `guest_observed`.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aya::maps::Array;
use playpen::observer::collect::{self, Collector, Live, Role};
use playpen::observer::evaluate::{self, Class};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;
use playpen::observer::respond::{
    self, BOUNDARY_ROW, BootId, Boundary, Kill, OnStop, Procedure, Scope, Status, TASK_ROW, Walk,
    Walker,
};

/// The sensor with `SENSOR_TEST`: its `tcfg` map forces a signal error.
static SENSOR_TEST_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_test.bpf.o"));

/// `tcfg[T_SIGNAL_FAIL]` of the test build.
const T_SIGNAL_FAIL: u32 = 3;

/// `tcfg[T_FLAGS_LATE]` of the test build (bn-wyk5).
const T_FLAGS_LATE: u32 = 4;

/// The run's slot in each case.
const SLOT: u64 = 2;

type Case = fn();

const CASES: [(&str, Case); 9] = [
    (
        "a_violation_freezes_the_run_and_kills_every_task_of_its_origin",
        positive,
    ),
    (
        "a_fork_storm_through_the_freeze_leaves_no_task_of_the_origin",
        fork_storm,
    ),
    (
        "a_signal_that_fails_is_reported_failed_and_never_counted_killed",
        signal_error,
    ),
    (
        "a_task_refused_as_exiting_after_the_walk_read_its_flags_is_counted_exiting",
        refused_exiting,
    ),
    (
        "lost_lineage_empties_the_runs_pid_namespace_at_recovery",
        lineage_lost,
    ),
    (
        "a_boundary_recorded_in_another_boot_is_not_signalled",
        other_boot,
    ),
    (
        "a_stop_kills_every_task_of_the_origin_without_a_cgroup",
        stop_positive,
    ),
    (
        "a_signal_that_fails_during_a_stop_is_reported_failed_never_killed",
        stop_signal_error,
    ),
    (
        "a_fork_storm_during_a_stop_leaves_no_task_of_the_origin",
        stop_fork_storm,
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--list") {
        for (name, _) in CASES {
            println!("{name}: test");
        }
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = CASES
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    let filtered = CASES.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_respond"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    // Orphans of the workloads come here, and are reaped.
    // SAFETY: prctl with integer arguments.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0
    );
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)) {
            Ok(()) => println!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default();
                println!("test {name} ... FAILED\n{why}\n");
            }
        }
        reap();
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        chosen.len() - failed
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

// ---- the kernel's side ----

/// A sensor loaded with its pins in a directory of the case's.
struct Loaded {
    sensor: Sensor,
    dir: PathBuf,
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
    let dir = PathBuf::from(format!("/sys/fs/bpf/playpen-respond-{name}"));
    let sensor = Sensor::load_object(object, &dir).unwrap_or_else(|e| panic!("load: {e}"));
    Loaded { sensor, dir }
}

/// A cgroup of the test's, killed and removed when dropped.
struct Cg(PathBuf);

impl Cg {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(format!("/sys/fs/cgroup/{name}"));
        if path.exists() {
            Self(path.clone()).kill_all();
            let _ = std::fs::remove_dir(&path);
        }
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn open(&self, file: &str, flags: libc::c_int) -> OwnedFd {
        let c = std::ffi::CString::new(self.0.join(file).into_os_string().into_encoded_bytes())
            .expect("a path");
        // SAFETY: open with a NUL-terminated path; checked.
        let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
        assert!(fd >= 0, "open {file}: {}", std::io::Error::last_os_error());
        // SAFETY: a new descriptor.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    fn event(&self, key: &str) -> u64 {
        let text = std::fs::read_to_string(self.0.join("cgroup.events")).unwrap_or_default();
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(' ')?.trim().parse().ok())
            .unwrap_or(u64::MAX)
    }

    fn populated(&self) -> bool {
        self.event("populated") != 0
    }

    fn procs(&self) -> Vec<i32> {
        std::fs::read_to_string(self.0.join("cgroup.procs"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    fn threads(&self) -> Vec<i32> {
        std::fs::read_to_string(self.0.join("cgroup.threads"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    fn kill_all(&self) {
        let _ = std::fs::write(self.0.join("cgroup.kill"), "1");
        let until = Instant::now() + Duration::from_secs(10);
        while self.populated() && Instant::now() < until {
            reap();
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Cg {
    fn drop(&mut self) {
        let _ = std::fs::write(self.0.join("cgroup.freeze"), "0");
        self.kill_all();
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Reaps every child that has exited, without waiting.
fn reap() {
    let mut st = 0;
    // SAFETY: waitpid with WNOHANG on any child.
    while unsafe { libc::waitpid(-1, &raw mut st, libc::WNOHANG) } > 0 {}
}

fn exit(code: i32) -> ! {
    // SAFETY: ends the process.
    unsafe { libc::_exit(code) }
}

fn sleep_forever() -> ! {
    loop {
        // SAFETY: pause takes nothing.
        unsafe { libc::pause() };
    }
}

/// Counters shared by the workload's tasks and the test: a page of
/// `MAP_SHARED` memory, inherited.
struct Shared(*mut AtomicU64);

const READY: usize = 0;
const FORKS: usize = 1;
const LIVE: usize = 2;
const POSTED: usize = 3;
const MAX_LEAVERS: usize = 8;
const MOVE_PID: usize = 8;
const MOVED: usize = MOVE_PID + MAX_LEAVERS;
const ZOMBIE: usize = MOVED + MAX_LEAVERS;

impl Shared {
    fn new() -> Self {
        // SAFETY: a new anonymous shared mapping, checked.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED, "mmap");
        Self(p.cast())
    }

    fn at(&self, i: usize) -> &AtomicU64 {
        // SAFETY: a zeroed page of AtomicU64s, mapped for the process's life.
        unsafe { &*self.0.add(i) }
    }

    fn ready(&self) {
        self.at(READY).fetch_add(1, Ordering::SeqCst);
    }
}

/// Forks a task that runs `f`.
fn spawn(f: impl FnOnce() -> !) -> libc::pid_t {
    // SAFETY: the child runs f, which never returns.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        f();
    }
    pid
}

/// Asks the test to move the calling process out of the run's cgroup,
/// and waits until it has: the guard refuses a task of the run any write
/// to a cgroup file, so the test, outside the run, moves it, as any party
/// outside could. The PID is the initial namespace's: `/proc` is its.
fn leave(shared: &Shared) {
    let Some(pid) = std::fs::read_link("/proc/self")
        .ok()
        .and_then(|p| p.to_str()?.parse::<u64>().ok())
    else {
        exit(7);
    };
    let k = usize::try_from(shared.at(POSTED).fetch_add(1, Ordering::SeqCst)).unwrap_or(0);
    if k >= MAX_LEAVERS {
        exit(7);
    }
    shared.at(MOVE_PID + k).store(pid, Ordering::SeqCst);
    while shared.at(MOVED + k).load(Ordering::SeqCst) == 0 {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Moves the `n` tasks that asked ([`leave`]) into `out`.
fn move_out(shared: &Shared, out: &Cg, n: u64) -> Result<(), String> {
    wait_for("the tasks ask to leave", Duration::from_secs(10), || {
        shared.at(POSTED).load(Ordering::SeqCst) >= n
            && (0..usize::try_from(n).unwrap_or(0))
                .all(|k| shared.at(MOVE_PID + k).load(Ordering::SeqCst) != 0)
    })?;
    for k in 0..usize::try_from(n).unwrap_or(0) {
        let pid = shared.at(MOVE_PID + k).load(Ordering::SeqCst);
        std::fs::write(out.0.join("cgroup.procs"), pid.to_string())
            .map_err(|e| format!("move {pid} out: {e}"))?;
        shared.at(MOVED + k).store(1, Ordering::SeqCst);
    }
    Ok(())
}

/// The run's root: started in a cgroup by `clone3`, waiting for its go
/// byte, then running its work.
struct Root {
    pidfd: OwnedFd,
    go: OwnedFd,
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

const CLONE_PIDFD: u64 = 0x1000;
const CLONE_NEWPID: u64 = 0x2000_0000;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;

/// `clone3` into the cgroup `cg` (and a new PID namespace with `newpid`):
/// the child's PID (0 in the child) and, in the parent, its pidfd.
fn clone_into(cg: BorrowedFd<'_>, newpid: bool) -> (libc::pid_t, Option<OwnedFd>) {
    let mut pidfd: i32 = -1;
    let args = CloneArgs {
        flags: CLONE_PIDFD | CLONE_INTO_CGROUP | if newpid { CLONE_NEWPID } else { 0 },
        pidfd: std::ptr::from_mut(&mut pidfd) as u64,
        exit_signal: libc::SIGCHLD as u64,
        cgroup: u64::try_from(cg.as_raw_fd()).expect("fd"),
        ..CloneArgs::default()
    };
    // SAFETY: clone3 with a whole clone_args; the child continues as after
    // fork in a single-threaded process.
    let r = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            std::ptr::from_ref(&args),
            std::mem::size_of::<CloneArgs>(),
        )
    };
    assert!(r >= 0, "clone3: {}", std::io::Error::last_os_error());
    if r == 0 {
        return (0, None);
    }
    // SAFETY: the pidfd clone3 wrote.
    (
        libc::pid_t::try_from(r).expect("pid"),
        Some(unsafe { OwnedFd::from_raw_fd(pidfd) }),
    )
}

impl Root {
    /// Starts the root in `cg` (as PID 1 of a new PID namespace with
    /// `newpid`) holding only the descriptors in `keep` of the test's
    /// (none of the sensor's, as a real run's root); once released it runs
    /// `work`, then reaps its children for ever.
    fn start(cg: &Cg, newpid: bool, keep: &[i32], work: impl FnOnce()) -> Self {
        let dir = cg.open(".", libc::O_RDONLY | libc::O_DIRECTORY);
        let mut p = [0_i32; 2];
        // SAFETY: pipe2 fills the array.
        assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (pid, pidfd) = clone_into(dir.as_fd(), newpid);
        if pid == 0 {
            // SAFETY: closing the write end in the child, reading the go
            // byte, and becoming the subreaper of what it starts.
            unsafe {
                for fd in 3..4096 {
                    if fd != p[0] && !keep.contains(&fd) {
                        libc::close(fd);
                    }
                }
                let mut b = 0_u8;
                if libc::read(p[0], std::ptr::from_mut(&mut b).cast(), 1) != 1 {
                    exit(2);
                }
                libc::close(p[0]);
                libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
            }
            work();
            loop {
                let mut st = 0;
                // SAFETY: reaping any child.
                if unsafe { libc::waitpid(-1, &raw mut st, 0) } < 0 {
                    // SAFETY: pause takes nothing.
                    unsafe { libc::pause() };
                }
            }
        }
        // SAFETY: the read end is the child's.
        unsafe { libc::close(p[0]) };
        Self {
            pidfd: pidfd.expect("a pidfd"),
            // SAFETY: the write end, this process's.
            go: unsafe { OwnedFd::from_raw_fd(p[1]) },
        }
    }

    fn release(&self) {
        assert_eq!(nix::unistd::write(&self.go, b"g").expect("release"), 1);
    }

    fn pidfs(&self) -> u64 {
        nix::sys::stat::fstat(self.pidfd.as_fd())
            .expect("fstat the pidfd")
            .st_ino
    }

    fn exited(&self) -> bool {
        let mut p = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one pidfd without waiting.
        unsafe { libc::poll(&raw mut p, 1, 0) == 1 }
    }
}

/// Waits up to `limit` for `done`, reaping meanwhile.
fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) -> Result<(), String> {
    let until = Instant::now() + limit;
    loop {
        reap();
        if done() {
            return Ok(());
        }
        if Instant::now() >= until {
            return Err(format!("{what}: not within {limit:?}"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The state letter of the task `pid` in `/proc`, if it has an entry.
fn state(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| {
            s.rsplit_once(')')
                .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_owned))
        })
}

/// Whether the process `pid` exists (a zombie counts as gone).
fn alive(pid: i32) -> bool {
    state(pid).is_some_and(|st| st != "Z" && st != "X")
}

/// One of the response's task rows: `walk=`, `pid=`, `tgid=`, `err=`,
/// `exiting=`.
#[derive(Debug, Clone, Copy)]
struct TaskRow {
    walk: u32,
    pid: i32,
    tgid: i32,
    err: i64,
    exiting: bool,
}

/// The response's task rows with `prefix` (`kill-task `, `pidns-task `).
fn task_rows(lines: &[String], prefix: &str) -> Vec<TaskRow> {
    lines
        .iter()
        .filter_map(|l| l.strip_prefix(prefix))
        .filter_map(|l| {
            let word = |k: &str| l.split(' ').find_map(|w| w.strip_prefix(k));
            Some(TaskRow {
                walk: word("walk=")?.parse().ok()?,
                pid: word("pid=")?.parse().ok()?,
                tgid: word("tgid=")?.parse().ok()?,
                err: word("err=")?.parse().ok()?,
                exiting: word("exiting=")? == "1",
            })
        })
        .collect()
}

/// `PIDFD_THREAD` (`O_EXCL`): a pidfd for one thread, not its group.
const PIDFD_THREAD: libc::c_uint = 0o200;

/// A task of the workload as the test sees it before the response (bn-3add):
/// its TID, its thread group, and a pidfd of its own thread.
struct Watched {
    tid: i32,
    tgid: i32,
    pidfd: OwnedFd,
}

/// What a thread pidfd says of its task (`pidfd_poll`, `fs/pidfs.c`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// Not exited.
    Live,
    /// Exited, its PID still attached (a zombie, or a thread being reaped).
    Exited,
    /// Its PID detached (`EPOLLHUP`: `pid_task(pid, PIDTYPE_PID)` is
    /// NULL). That is the very test by which the task walk passes over a
    /// PID (`task_seq_get_next` in `kernel/bpf/task_iter.c` skips a PID whose
    /// `get_pid_task(pid, PIDTYPE_PID)` is NULL), and a detached PID is
    /// never attached again: a task with no row was detached by the time
    /// the walk passed its PID.
    Detached,
}

impl Watched {
    /// Each of `tids`, with its thread group from `/proc` and a pidfd of
    /// its thread.
    fn all(tids: &[i32]) -> Result<Vec<Self>, String> {
        tids.iter()
            .map(|&tid| {
                // SAFETY: pidfd_open with a TID and a flag; checked.
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, PIDFD_THREAD) };
                if fd < 0 {
                    return Err(format!(
                        "pidfd_open {tid}: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                // SAFETY: the new descriptor.
                let pidfd =
                    unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).map_err(|e| e.to_string())?) };
                let status = std::fs::read_to_string(format!("/proc/{tid}/status"))
                    .map_err(|e| format!("/proc/{tid}/status: {e}"))?;
                let tgid = status
                    .lines()
                    .find_map(|l| l.strip_prefix("Tgid:")?.trim().parse().ok())
                    .ok_or_else(|| format!("no Tgid in /proc/{tid}/status"))?;
                Ok(Self { tid, tgid, pidfd })
            })
            .collect()
    }

    fn held(&self) -> Held {
        let mut p = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one pidfd without waiting.
        let n = unsafe { libc::poll(&raw mut p, 1, 0) };
        if n == 1 && p.revents & libc::POLLHUP != 0 {
            Held::Detached
        } else if n == 1 {
            Held::Exited
        } else {
            Held::Live
        }
    }
}

/// The response's walks, each followed by what the watched tasks' pidfds
/// say: so a task with no row is known detached, or not, by the end of
/// each walk with the signal (bn-3add).
struct Watch<'a> {
    inner: &'a mut dyn Walk,
    tasks: &'a [Watched],
    t0: Instant,
    /// After the n-th walk with the signal (`walk=n+1` of the rows).
    after_kill: Vec<Vec<Held>>,
    lines: Vec<String>,
}

impl<'a> Watch<'a> {
    fn new(inner: &'a mut dyn Walk, tasks: &'a [Watched]) -> Self {
        let mut w = Self {
            inner,
            tasks,
            t0: Instant::now(),
            after_kill: Vec::new(),
            lines: Vec::new(),
        };
        for t in tasks {
            w.lines.push(format!(
                "watch task tid={} tgid={} thread={}",
                t.tid,
                t.tgid,
                u8::from(t.tid != t.tgid)
            ));
        }
        let before = w.now();
        w.note("before", &before);
        w
    }

    fn now(&self) -> Vec<Held> {
        self.tasks.iter().map(Watched::held).collect()
    }

    fn note(&mut self, what: &str, held: &[Held]) {
        let ms = self.t0.elapsed().as_secs_f64() * 1e3;
        let each: Vec<String> = self
            .tasks
            .iter()
            .zip(held)
            .map(|(t, h)| format!("{}={h:?}", t.tid))
            .collect();
        self.lines
            .push(format!("watch {what} ms={ms:.3} {}", each.join(" ")));
    }

    /// Whether the task `tid` was detached when kill walk `walk` (1-based,
    /// as the rows' `walk=`) returned.
    fn detached_after(&self, walk: u32, tid: i32) -> bool {
        let Some(i) = self.tasks.iter().position(|t| t.tid == tid) else {
            return false;
        };
        walk.checked_sub(1)
            .and_then(|k| self.after_kill.get(usize::try_from(k).ok()?))
            .is_some_and(|held| held[i] == Held::Detached)
    }

    /// Every watched task is live: checked before the response.
    fn all_live(&self) -> Result<(), String> {
        let held = self.now();
        if held.iter().all(|h| *h == Held::Live) {
            return Ok(());
        }
        Err(format!(
            "a task of the workload is gone before the response: {held:?}"
        ))
    }
}

impl Walk for Watch<'_> {
    fn walk(&mut self, scope: Scope, kill: bool) -> std::io::Result<Vec<respond::Row>> {
        let rows = self.inner.walk(scope, kill);
        let held = self.now();
        if kill {
            let n = self.after_kill.len() + 1;
            self.note(&format!("after-kill-walk={n}"), &held);
            self.after_kill.push(held);
        }
        rows
    }
}

/// Checks that the rows reached every watched task ([`reached`]), or show
/// it gone before the walk came to it: a thread other than its group's
/// leader with no row at all, while a task of its group has a row with 0
/// in a walk with the signal by whose end its PID was detached. (`SIGKILL`
/// sent to a thread group kills each of its threads, and the kernel reaps
/// such a thread at once, `exit_notify` in `kernel/exit.c`, so the walk,
/// which goes by ascending PID, may come to its PID after it is gone,
/// bn-3add.) A thread whose own rows, in such a walk or later, all hold
/// `-ESRCH`, not exiting, by whose end its PID was detached, is shown
/// released the same way: the walk found it, and it was reaped before its
/// row's signal reached it (bn-1es7). Returns how many tasks were found
/// gone with no row, how many with `-ESRCH` rows, and one line for each.
fn every_task_reached(
    rows: &[TaskRow],
    watch: &Watch<'_>,
) -> Result<(u64, u64, Vec<String>), String> {
    let esrch = -i64::from(libc::ESRCH);
    let mut gone = 0;
    let mut released = 0;
    let mut why = Vec::new();
    let mut missed = Vec::new();
    for t in watch.tasks {
        if reached(rows, t.tid) {
            continue;
        }
        let own: Vec<&TaskRow> = rows.iter().filter(|r| r.pid == t.tid).collect();
        let by_group = |after: &dyn Fn(&TaskRow) -> bool| {
            rows.iter()
                .filter(|g| g.tgid == t.tgid && g.err == 0)
                .find(|g| after(g))
                .copied()
        };
        if t.tid == t.tgid {
            missed.push(t.tid);
        } else if own.is_empty() {
            match by_group(&|g| watch.detached_after(g.walk, t.tid)) {
                Some(g) => {
                    gone += 1;
                    why.push(format!(
                        "gone tid={} tgid={}: no row; its group signalled at pid={} walk={}, its PID detached when that walk returned",
                        t.tid, t.tgid, g.pid, g.walk
                    ));
                }
                None => missed.push(t.tid),
            }
        } else if own.iter().all(|r| r.err == esrch && !r.exiting) {
            let first = own[0].walk;
            match by_group(&|g| g.walk <= first) {
                Some(g) if own.iter().all(|r| watch.detached_after(r.walk, t.tid)) => {
                    released += 1;
                    why.push(format!(
                        "released tid={} tgid={}: its row walk={first} err={esrch}; its group signalled at pid={} walk={}, its PID detached when its row's walk returned",
                        t.tid, t.tgid, g.pid, g.walk
                    ));
                }
                _ => missed.push(t.tid),
            }
        } else {
            missed.push(t.tid);
        }
    }
    if missed.is_empty() {
        Ok((gone, released, why))
    } else {
        Err(format!(
            "no row signalled tasks {missed:?} with 0, nor shows them gone before the walk came to them: {rows:?}; {:#?}",
            watch.lines
        ))
    }
}

/// Kill by origin of the positive workload's six tasks: confirmed, none
/// failed, and each task signalled, found exiting by its group's signal,
/// gone before the walk came to it, or released before its row's signal
/// ([`every_task_reached`]), the step's `gone` being the released ones;
/// the five processes' leaders are each signalled.
fn six_tasks_killed(
    kill: &respond::Tasks,
    lines: &[String],
    watch: &Watch<'_>,
) -> Result<(), String> {
    let rows = task_rows(lines, TASK_ROW);
    let (gone, released, why) = every_task_reached(&rows, watch)?;
    for s in &why {
        println!("  {s}");
    }
    if kill.status != Status::Confirmed
        || kill.failed != 0
        || kill.gone != released
        || kill.signalled + kill.exiting + kill.gone + gone != 6
        || kill.signalled < 5
    {
        return Err(format!(
            "kill by origin: {kill:?}, {gone} gone before the walk came to them, {released} released before their rows' signal, six tasks to kill"
        ));
    }
    Ok(())
}

/// Whether the rows show `pid` sent `SIGKILL`: a row of its own with 0,
/// or, for a thread found exiting, a row with 0 for another task of its
/// thread group (the signal is sent to the whole group, so a thread walked
/// after its group was signalled is exiting already, and refused).
fn reached(rows: &[TaskRow], pid: i32) -> bool {
    rows.iter().any(|r| r.pid == pid && r.err == 0)
        || rows.iter().any(|r| {
            r.pid == pid && r.exiting && rows.iter().any(|g| g.tgid == r.tgid && g.err == 0)
        })
}

fn cgroup_of(cg: &Cg) -> [OwnedFd; 3] {
    [
        cg.open(".", libc::O_PATH | libc::O_DIRECTORY),
        cg.open("cgroup.freeze", libc::O_WRONLY),
        cg.open("cgroup.kill", libc::O_WRONLY),
    ]
}

/// Runs `check` with the service's procedure, which must pass, and with
/// `plant`, which must fail it with an error containing `caught`.
fn service_and_plant(
    plant: Procedure,
    caught: &str,
    check: impl Fn(&str, &Procedure) -> Result<String, String>,
) {
    match check("service", &Procedure::SERVICE) {
        Ok(s) => println!("service: {s}"),
        Err(e) => panic!("the service's procedure: {e}"),
    }
    match check("plant", &plant) {
        Ok(s) => panic!("the plant passed the check, which therefore catches nothing: {s}"),
        Err(e) => {
            println!("plant: caught: {e}");
            assert!(
                e.contains(caught),
                "the plant failed for another reason: {e}"
            );
        }
    }
}

// ---- the cases ----

/// The workload of the positive case: the root, a child A in the run's
/// cgroup with a second thread, a child B that moves to `out` and forks
/// B1 there, and a child C in the cgroup. Six tasks; five processes
/// report ready.
fn positive_work(shared: &Shared) {
    spawn(|| {
        std::thread::spawn(|| sleep_forever());
        shared.ready();
        sleep_forever()
    });
    spawn(|| {
        leave(shared);
        spawn(|| {
            shared.ready();
            sleep_forever()
        });
        shared.ready();
        sleep_forever()
    });
    spawn(|| {
        shared.ready();
        sleep_forever()
    });
    shared.ready();
}

fn positive() {
    service_and_plant(
        Procedure {
            kill: Kill::None,
            ..Procedure::SERVICE
        },
        "outside its cgroup survived",
        |name, p| {
            let mut l = load(SENSOR_OBJECT, &format!("pos-{name}"));
            let origins = Origins::of(&l.sensor).map_err(|e| e.to_string())?;
            let mut walker = Walker::take(&mut l.sensor)?;
            let r = Cg::new("respond-run");
            let out = Cg::new("respond-out");
            let shared = Shared::new();
            let root = Root::start(&r, false, &[], || positive_work(&shared));
            let _enrolled = origins
                .enroll(SLOT, root.pidfd.as_fd())
                .map_err(|e| e.to_string())?;
            root.release();
            move_out(&shared, &out, 1)?;
            wait_for("the workload is ready", Duration::from_secs(10), || {
                shared.at(READY).load(Ordering::SeqCst) == 5
            })?;
            let (in_r, in_out) = (r.threads(), out.threads());
            if in_r.len() != 4 || in_out.len() != 2 {
                return Err(format!(
                    "workload: {in_r:?} in the run's cgroup, {in_out:?} outside"
                ));
            }
            let tasks = Watched::all(&[in_r.as_slice(), in_out.as_slice()].concat())?;
            let fds = cgroup_of(&r);
            let mut lines = Vec::new();
            let mut watch = Watch::new(&mut walker, &tasks);
            watch.all_live()?;
            let o = respond::violation(
                p,
                &mut watch,
                SLOT,
                &respond::Cgroup {
                    dir: fds[0].as_fd(),
                    freeze: fds[1].as_fd(),
                    kill: fds[2].as_fd(),
                },
                None,
                None,
                &mut |s| lines.push(s.to_owned()),
            );
            for s in lines.iter().chain(&watch.lines) {
                println!("  {s}");
            }
            let gone = wait_for("every task gone", Duration::from_secs(2), || {
                !r.populated() && !out.populated() && root.exited()
            });
            let survivors: Vec<i32> = in_out.iter().copied().filter(|&p| alive(p)).collect();
            if !survivors.is_empty() {
                return Err(format!(
                    "tasks of the run outside its cgroup survived the response: {survivors:?}"
                ));
            }
            gone?;
            if o.freeze.status != Status::Confirmed {
                return Err(format!("the freeze was not confirmed: {:?}", o.freeze));
            }
            six_tasks_killed(&o.kill, &lines, &watch)?;
            if o.cgroup_kill.status != Status::Confirmed {
                return Err(format!(
                    "cgroup.kill was not confirmed: {:?}",
                    o.cgroup_kill
                ));
            }
            if !lines[0]
                .starts_with("revoke status=not-applicable scope=registered-brokers brokers=0")
            {
                return Err(format!(
                    "the first step is not the revocation: {}",
                    lines[0]
                ));
            }
            Ok(o.summary())
        },
    );
}

/// The live tasks the storm keeps.
const STORM_CAP: u64 = 96;

/// A storm task: forks while fewer than [`STORM_CAP`] storm tasks live;
/// at the cap it forks its replacement and exits, so the storm's tasks
/// keep changing. Each fork is counted.
fn storm(shared: &Shared) -> ! {
    loop {
        let live = shared.at(LIVE);
        let replace = live.fetch_add(1, Ordering::SeqCst) >= STORM_CAP;
        if replace {
            live.fetch_sub(1, Ordering::SeqCst);
        }
        // SAFETY: fork in a single-threaded task; the child loops here.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            shared.at(FORKS).fetch_add(1, Ordering::SeqCst);
            continue;
        }
        if pid < 0 {
            if !replace {
                live.fetch_sub(1, Ordering::SeqCst);
            }
        } else if replace {
            exit(0);
        }
        std::thread::sleep(Duration::from_micros(300));
    }
}

fn fork_storm() {
    service_and_plant(
        Procedure {
            kill: Kill::Snapshot,
            ..Procedure::SERVICE
        },
        "outside its cgroup survived",
        |name, p| {
            let mut l = load(SENSOR_OBJECT, &format!("storm-{name}"));
            let origins = Origins::of(&l.sensor).map_err(|e| e.to_string())?;
            let mut walker = Walker::take(&mut l.sensor)?;
            let r = Cg::new("respond-run");
            let out = Cg::new("respond-out");
            let shared = Shared::new();
            let root = Root::start(&r, false, &[], || {
                // Two storms in the run's cgroup, two outside it.
                for outside in [false, false, true, true] {
                    let s = &shared;
                    spawn(move || {
                        if outside {
                            leave(s);
                        }
                        storm(s)
                    });
                }
            });
            let _enrolled = origins
                .enroll(SLOT, root.pidfd.as_fd())
                .map_err(|e| e.to_string())?;
            root.release();
            move_out(&shared, &out, 2)?;
            wait_for("the storm reaches its cap", Duration::from_secs(20), || {
                shared.at(LIVE).load(Ordering::SeqCst) >= STORM_CAP
            })?;
            if out.procs().is_empty() {
                return Err("no storm outside the run's cgroup".into());
            }
            let forks_before = shared.at(FORKS).load(Ordering::SeqCst);
            let fds = cgroup_of(&r);
            let mut lines = Vec::new();
            let o = respond::violation(
                p,
                &mut walker,
                SLOT,
                &respond::Cgroup {
                    dir: fds[0].as_fd(),
                    freeze: fds[1].as_fd(),
                    kill: fds[2].as_fd(),
                },
                None,
                None,
                &mut |s| lines.push(s.to_owned()),
            );
            let forks_during = shared.at(FORKS).load(Ordering::SeqCst) - forks_before;
            for s in lines.iter().filter(|s| !s.starts_with(TASK_ROW)) {
                println!("  {s}");
            }
            println!(
                "  forks during the response: {forks_during}; rows: {}",
                lines.iter().filter(|s| s.starts_with(TASK_ROW)).count()
            );
            // Settle: anything left is not ending.
            let _ = wait_for("the storm ends", Duration::from_secs(2), || {
                !out.populated() && !r.populated()
            });
            let survivors = out.procs();
            if forks_during == 0 {
                return Err("the storm did not fork during the response".into());
            }
            if !survivors.is_empty() {
                return Err(format!(
                    "{} storm tasks outside its cgroup survived the response",
                    survivors.len()
                ));
            }
            if o.kill.status != Status::Confirmed {
                return Err(format!("kill by origin: {:?}", o.kill));
            }
            if r.populated() {
                return Err("the run's cgroup is not empty".into());
            }
            Ok(format!("{}; forks during it {forks_during}", o.summary()))
        },
    );
}

fn signal_error() {
    service_and_plant(
        Procedure {
            count_errors: true,
            ..Procedure::SERVICE
        },
        "counted killed",
        |name, p| {
            let mut l = load(SENSOR_TEST_OBJECT, &format!("sigerr-{name}"));
            let origins = Origins::of(&l.sensor).map_err(|e| e.to_string())?;
            let mut walker = Walker::take(&mut l.sensor)?;
            let r = Cg::new("respond-run");
            let out = Cg::new("respond-out");
            let shared = Shared::new();
            let root = Root::start(&r, false, &[], || {
                // A, in the cgroup, and S, outside it, whose signal fails.
                spawn(|| {
                    shared.ready();
                    sleep_forever()
                });
                spawn(|| {
                    leave(&shared);
                    shared.ready();
                    sleep_forever()
                });
            });
            let _enrolled = origins
                .enroll(SLOT, root.pidfd.as_fd())
                .map_err(|e| e.to_string())?;
            root.release();
            move_out(&shared, &out, 1)?;
            wait_for("the workload is ready", Duration::from_secs(10), || {
                shared.at(READY).load(Ordering::SeqCst) == 2
            })?;
            let [s] = out.procs()[..] else {
                return Err(format!("S is not alone outside: {:?}", out.procs()));
            };
            {
                let mut tcfg: Array<&mut aya::maps::MapData, u64> =
                    Array::try_from(l.sensor.ebpf_mut().map_mut("tcfg").ok_or("no tcfg map")?)
                        .map_err(|e| e.to_string())?;
                tcfg.set(T_SIGNAL_FAIL, &u64::try_from(s).expect("pid"), 0)
                    .map_err(|e| e.to_string())?;
            }
            let fds = cgroup_of(&r);
            let mut lines = Vec::new();
            let o = respond::violation(
                p,
                &mut walker,
                SLOT,
                &respond::Cgroup {
                    dir: fds[0].as_fd(),
                    freeze: fds[1].as_fd(),
                    kill: fds[2].as_fd(),
                },
                None,
                None,
                &mut |s| lines.push(s.to_owned()),
            );
            for s in &lines {
                println!("  {s}");
            }
            let _ = wait_for("the cgroup empties", Duration::from_secs(2), || {
                !r.populated()
            });
            let s_alive = alive(s);
            let rows = task_rows(&lines, TASK_ROW);
            if !s_alive {
                return Err(format!(
                    "S ({s}) did not survive: the forced error did not hold"
                ));
            }
            if !rows.iter().any(|r| r.pid == s) || rows.iter().any(|r| r.pid == s && r.err == 0) {
                return Err(format!("S's rows do not all hold its error: {rows:?}"));
            }
            // The ground truth: S lives, the root and A do not.
            if o.kill.signalled != 2 || o.kill.failed != 1 {
                return Err(format!(
                    "kill by origin counted killed {} and failed {}, with S alive and two tasks gone: {:?}",
                    o.kill.signalled, o.kill.failed, o.kill
                ));
            }
            if o.kill.status != Status::Failed {
                return Err(format!("kill by origin is not failed: {:?}", o.kill));
            }
            Ok(o.summary())
        },
    );
}

/// A task that began to exit after the walk read its flags (bn-wyk5): the
/// helper refuses it (`-EPERM`, `PF_EXITING`), and the sensor, reading the
/// flags again, flags its row exiting, so the service counts it exiting,
/// not failed. The workload is that of [`signal_error`], with S's child Z,
/// which exits at once and which S never reaps: a zombie, `PF_EXITING`
/// for good, its origin kept until it is freed. `tcfg[T_FLAGS_LATE]` makes
/// the walk's first read of Z's flags miss `PF_EXITING`, as a read made
/// just before Z began to exit would. Without the second read Z's row says
/// `exiting=0` and Z counts failed, a second failure beside S's.
fn refused_exiting() {
    let p = &Procedure::SERVICE;
    let mut loaded = load(SENSOR_TEST_OBJECT, "refused-exiting");
    let origins = Origins::of(&loaded.sensor).expect("origins");
    let mut walker = Walker::take(&mut loaded.sensor).expect("walker");
    let run = Cg::new("respond-run");
    let out = Cg::new("respond-out");
    let shared = Shared::new();
    let root = Root::start(&run, false, &[], || {
        // A, in the cgroup, and S, outside it, whose signal fails; S's
        // child Z exits at once, unreaped.
        spawn(|| {
            shared.ready();
            sleep_forever()
        });
        spawn(|| {
            leave(&shared);
            let z = spawn(|| exit(0));
            shared
                .at(ZOMBIE)
                .store(u64::try_from(z).unwrap_or(0), Ordering::SeqCst);
            shared.ready();
            sleep_forever()
        });
    });
    let _enrolled = origins.enroll(SLOT, root.pidfd.as_fd()).expect("enroll");
    root.release();
    move_out(&shared, &out, 1).expect("S leaves");
    wait_for("the workload is ready", Duration::from_secs(10), || {
        shared.at(READY).load(Ordering::SeqCst) == 2
    })
    .expect("ready");
    let z = i32::try_from(shared.at(ZOMBIE).load(Ordering::SeqCst)).expect("pid");
    assert!(z > 0, "S did not fork Z");
    wait_for("Z is a zombie", Duration::from_secs(10), || {
        state(z).as_deref() == Some("Z")
    })
    .expect("Z exits and stays unreaped");
    let s = out
        .procs()
        .into_iter()
        .filter(|&t| t != z)
        .collect::<Vec<_>>();
    let [s] = s[..] else {
        panic!("S is not alone outside: {:?}", out.procs());
    };
    {
        let mut tcfg: Array<&mut aya::maps::MapData, u64> = Array::try_from(
            loaded
                .sensor
                .ebpf_mut()
                .map_mut("tcfg")
                .expect("no tcfg map"),
        )
        .expect("tcfg");
        tcfg.set(T_SIGNAL_FAIL, &u64::try_from(s).expect("pid"), 0)
            .expect("tcfg set");
        tcfg.set(T_FLAGS_LATE, &u64::try_from(z).expect("pid"), 0)
            .expect("tcfg set");
    }
    let fds = cgroup_of(&run);
    let mut lines = Vec::new();
    let o = respond::violation(
        p,
        &mut walker,
        SLOT,
        &respond::Cgroup {
            dir: fds[0].as_fd(),
            freeze: fds[1].as_fd(),
            kill: fds[2].as_fd(),
        },
        None,
        None,
        &mut |s| lines.push(s.to_owned()),
    );
    for s in &lines {
        println!("  {s}");
    }
    refused_exiting_holds(&lines, &o, s, z);
}

/// The checks of [`refused_exiting`] on the response's `lines` and
/// outcome `o`, with S's PID `s` and Z's `z`.
fn refused_exiting_holds(lines: &[String], o: &respond::Outcome, s: i32, z: i32) {
    let rows = task_rows(lines, TASK_ROW);
    assert!(
        alive(s),
        "S ({s}) did not survive: the forced error did not hold"
    );
    assert_eq!(
        state(z).as_deref(),
        Some("Z"),
        "Z ({z}) is no longer an unreaped zombie"
    );
    let zr: Vec<_> = rows.iter().filter(|r| r.pid == z).collect();
    assert!(!zr.is_empty(), "the walk has no row of Z ({z}): {rows:?}");
    assert!(
        zr.iter().all(|r| r.err == -1),
        "the helper did not refuse Z ({z}) with -EPERM: {zr:?}"
    );
    assert!(
        zr.iter().all(|r| r.exiting),
        "a row of Z ({z}), refused with -EPERM, is not flagged exiting: {zr:?}"
    );
    // The ground truth: S lives, the root and A do not, Z is exiting.
    assert!(
        o.kill.signalled == 2 && o.kill.failed == 1 && o.kill.exiting == 1,
        "kill by origin counted killed {}, failed {} and exiting {}, with S alive, Z a zombie and two tasks gone: {:?}",
        o.kill.signalled,
        o.kill.failed,
        o.kill.exiting,
        o.kill
    );
    assert_eq!(
        o.kill.status,
        Status::Failed,
        "kill by origin is not failed: {:?}",
        o.kill
    );
    println!("{}", o.summary());
}

// ---- the stop (bn-3aka) ----

/// [`respond::stop`] on the run in [`SLOT`], with no cgroup (a run
/// admitted without its cgroup's descriptors); its lines, printed but the
/// task rows, and its outcome.
fn stop_response(p: &Procedure, walker: &mut dyn Walk) -> (Option<respond::Outcome>, Vec<String>) {
    let mut lines = Vec::new();
    let o = respond::stop(p, walker, SLOT, None, None, None, &mut |s| {
        lines.push(s.to_owned());
    });
    for s in lines.iter().filter(|s| !s.starts_with(TASK_ROW)) {
        println!("  {s}");
    }
    (o, lines)
}

/// The stop's steps on the cgroup, with no cgroup: each not applicable.
fn no_cgroup_steps(o: &respond::Outcome, lines: &[String]) -> Result<(), String> {
    for step in ["freeze", "cgroup-kill"] {
        let want = format!("{step} status=not-applicable reason=no-cgroup");
        if !lines.contains(&want) {
            return Err(format!("no step {want:?} in {lines:#?}"));
        }
    }
    if o.freeze.status != Status::NotApplicable || o.cgroup_kill.status != Status::NotApplicable {
        return Err(format!("a cgroup step without a cgroup: {o:?}"));
    }
    Ok(())
}

/// The positive case's workload under a stop: kill by origin alone must
/// end the six tasks, in the run's cgroup and out of it, a thread
/// included; the plant does not respond and they live.
fn stop_positive() {
    service_and_plant(
        Procedure {
            on_stop: OnStop::Nothing,
            ..Procedure::SERVICE
        },
        "survived the stop",
        |name, p| {
            let mut l = load(SENSOR_OBJECT, &format!("stop-{name}"));
            let origins = Origins::of(&l.sensor).map_err(|e| e.to_string())?;
            let mut walker = Walker::take(&mut l.sensor)?;
            let r = Cg::new("respond-run");
            let out = Cg::new("respond-out");
            let shared = Shared::new();
            let root = Root::start(&r, false, &[], || positive_work(&shared));
            let _enrolled = origins
                .enroll(SLOT, root.pidfd.as_fd())
                .map_err(|e| e.to_string())?;
            root.release();
            move_out(&shared, &out, 1)?;
            wait_for("the workload is ready", Duration::from_secs(10), || {
                shared.at(READY).load(Ordering::SeqCst) == 5
            })?;
            let (in_r, in_out) = (r.threads(), out.threads());
            if in_r.len() != 4 || in_out.len() != 2 {
                return Err(format!(
                    "workload: {in_r:?} in the run's cgroup, {in_out:?} outside"
                ));
            }
            let tasks = Watched::all(&[in_r.as_slice(), in_out.as_slice()].concat())?;
            let mut watch = Watch::new(&mut walker, &tasks);
            watch.all_live()?;
            let (o, lines) = stop_response(p, &mut watch);
            for s in &watch.lines {
                println!("  {s}");
            }
            let gone = wait_for("every task gone", Duration::from_secs(2), || {
                !r.populated() && !out.populated() && root.exited()
            });
            let survivors: Vec<i32> = in_r
                .iter()
                .chain(&in_out)
                .copied()
                .filter(|&p| alive(p))
                .collect();
            if !survivors.is_empty() {
                return Err(format!(
                    "tasks of the run survived the stop: {survivors:?} ({in_out:?} outside its cgroup)"
                ));
            }
            gone?;
            let o = o.ok_or("no response, and yet no task survived")?;
            no_cgroup_steps(&o, &lines)?;
            six_tasks_killed(&o.kill, &lines, &watch)?;
            Ok(o.summary())
        },
    );
}

/// A task outside the cgroup whose every signal fails (the test sensor's
/// forced `-EBUSY`) during the stop's walk: reported failed, never counted
/// killed, and alive; the plant counts it killed.
fn stop_signal_error() {
    service_and_plant(
        Procedure {
            count_errors: true,
            ..Procedure::SERVICE
        },
        "counted killed",
        |name, p| {
            let mut l = load(SENSOR_TEST_OBJECT, &format!("stopsig-{name}"));
            let origins = Origins::of(&l.sensor).map_err(|e| e.to_string())?;
            let mut walker = Walker::take(&mut l.sensor)?;
            let r = Cg::new("respond-run");
            let out = Cg::new("respond-out");
            let shared = Shared::new();
            let root = Root::start(&r, false, &[], || {
                spawn(|| {
                    shared.ready();
                    sleep_forever()
                });
                spawn(|| {
                    leave(&shared);
                    shared.ready();
                    sleep_forever()
                });
            });
            let _enrolled = origins
                .enroll(SLOT, root.pidfd.as_fd())
                .map_err(|e| e.to_string())?;
            root.release();
            move_out(&shared, &out, 1)?;
            wait_for("the workload is ready", Duration::from_secs(10), || {
                shared.at(READY).load(Ordering::SeqCst) == 2
            })?;
            let [s] = out.procs()[..] else {
                return Err(format!("S is not alone outside: {:?}", out.procs()));
            };
            {
                let mut tcfg: Array<&mut aya::maps::MapData, u64> =
                    Array::try_from(l.sensor.ebpf_mut().map_mut("tcfg").ok_or("no tcfg map")?)
                        .map_err(|e| e.to_string())?;
                tcfg.set(T_SIGNAL_FAIL, &u64::try_from(s).expect("pid"), 0)
                    .map_err(|e| e.to_string())?;
            }
            let (o, lines) = stop_response(p, &mut walker);
            let o = o.ok_or("no response")?;
            let _ = wait_for("the cgroup empties", Duration::from_secs(2), || {
                !r.populated()
            });
            let rows = task_rows(&lines, TASK_ROW);
            if !alive(s) {
                return Err(format!(
                    "S ({s}) did not survive: the forced error did not hold"
                ));
            }
            if !rows.iter().any(|r| r.pid == s) || rows.iter().any(|r| r.pid == s && r.err == 0) {
                return Err(format!("S's rows do not all hold its error: {rows:?}"));
            }
            if r.populated() {
                return Err("a task in the run's cgroup survived the stop".into());
            }
            // The ground truth: S lives, the root and A do not.
            if o.kill.signalled != 2 || o.kill.failed != 1 {
                return Err(format!(
                    "kill by origin counted killed {} and failed {}, with S alive and two tasks gone: {:?}",
                    o.kill.signalled, o.kill.failed, o.kill
                ));
            }
            if o.kill.status != Status::Failed {
                return Err(format!("kill by origin is not failed: {:?}", o.kill));
            }
            no_cgroup_steps(&o, &lines)?;
            Ok(o.summary())
        },
    );
}

/// Two storms in the run's cgroup and two outside it, through a stop that
/// has no cgroup to freeze or kill: kill by origin alone must leave no
/// task of them; the plant signals only a snapshot taken first.
fn stop_fork_storm() {
    service_and_plant(
        Procedure {
            kill: Kill::Snapshot,
            ..Procedure::SERVICE
        },
        "survived the stop",
        |name, p| {
            let mut l = load(SENSOR_OBJECT, &format!("stopstorm-{name}"));
            let origins = Origins::of(&l.sensor).map_err(|e| e.to_string())?;
            let mut walker = Walker::take(&mut l.sensor)?;
            let r = Cg::new("respond-run");
            let out = Cg::new("respond-out");
            let shared = Shared::new();
            let root = Root::start(&r, false, &[], || {
                for outside in [false, false, true, true] {
                    let s = &shared;
                    spawn(move || {
                        if outside {
                            leave(s);
                        }
                        storm(s)
                    });
                }
            });
            let _enrolled = origins
                .enroll(SLOT, root.pidfd.as_fd())
                .map_err(|e| e.to_string())?;
            root.release();
            move_out(&shared, &out, 2)?;
            wait_for("the storm reaches its cap", Duration::from_secs(20), || {
                shared.at(LIVE).load(Ordering::SeqCst) >= STORM_CAP
            })?;
            if out.procs().is_empty() {
                return Err("no storm outside the run's cgroup".into());
            }
            // The storm forks just before the response (review B1 of the
            // independent review of bn-3aka): two samples 10 ms apart, the
            // second larger. How many forks land during the response is
            // the guest's scheduling, so it is shown, not asserted: a walk
            // with no freeze signals every task within milliseconds.
            let sampled = shared.at(FORKS).load(Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(10));
            let forks_before = shared.at(FORKS).load(Ordering::SeqCst);
            if forks_before <= sampled {
                return Err(format!(
                    "the storm was not forking before the stop: {sampled} forks, then {forks_before} 10 ms later"
                ));
            }
            let (o, lines) = stop_response(p, &mut walker);
            let forks_during = shared.at(FORKS).load(Ordering::SeqCst) - forks_before;
            println!(
                "  forks in the 10 ms before the stop: {}; during it: {forks_during}; rows: {}",
                forks_before - sampled,
                lines.iter().filter(|s| s.starts_with(TASK_ROW)).count()
            );
            let _ = wait_for("the storm ends", Duration::from_secs(2), || {
                !out.populated() && !r.populated()
            });
            let (inside, outside) = (r.procs().len(), out.procs().len());
            if inside + outside > 0 {
                return Err(format!(
                    "storm tasks survived the stop: {inside} in the run's cgroup, {outside} outside it"
                ));
            }
            let o = o.ok_or("no response")?;
            if o.kill.status != Status::Confirmed {
                return Err(format!("kill by origin: {:?}", o.kill));
            }
            no_cgroup_steps(&o, &lines)?;
            Ok(format!("{}; forks during it {forks_during}", o.summary()))
        },
    );
}

/// The journals of a case: in `/out/respond-NAME`, the status log on
/// `/tiny`.
fn journal_config(name: &str) -> (journal::Config, PathBuf) {
    let dir = PathBuf::from(format!("/out/respond-{name}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let logs = PathBuf::from(format!("/tiny/respond-{name}"));
    let _ = std::fs::remove_dir_all(&logs);
    std::fs::create_dir(&logs).expect("make the status log's directory");
    let status = logs.join("status.log");
    (journal::Config::new(dir, status.clone()), status)
}

fn collector(cfg: &journal::Config, sensor: &Sensor) -> Result<Collector, String> {
    let j = Journals::start(cfg.clone()).map_err(|e| e.to_string())?;
    let misses = sensor.recursion_misses().map_err(|e| e.to_string())?;
    Collector::new(sensor.epoch(), j, collect::Config::default(), &misses)
        .map_err(|e| e.to_string())
}

/// The first load of the lineage cases: the run, PID 1 of a namespace of
/// its own, enrolled and registered with its boundary as of boot `boot`,
/// with a task in the cgroup, one outside it and one in a namespace below;
/// its boundary and its tasks. The load, its collector and its handles go
/// when it returns.
fn lineage_first(
    name: &str,
    cfg: &journal::Config,
    id: RunId,
    boot: BootId,
    r: &Cg,
    out: &Cg,
) -> Result<(Option<Boundary>, Vec<i32>), String> {
    let shared = Shared::new();
    let mut a = load(SENSOR_OBJECT, &format!("lineage-a-{name}"));
    let origins = Origins::of(&a.sensor).map_err(|e| e.to_string())?;
    let mut walker = Walker::take(&mut a.sensor)?;
    let mut src = Live::open(&a.sensor, &origins).map_err(|e| e.to_string())?;
    let mut c = collector(cfg, &a.sensor)?;
    let root = Root::start(r, true, &[], || {
        // A, in the cgroup; B outside it; G in a namespace
        // below the run's, outside the cgroup too.
        spawn(|| {
            shared.ready();
            sleep_forever()
        });
        spawn(|| {
            leave(&shared);
            // SAFETY: unshare with a flag; the next child is
            // PID 1 of a new namespace.
            if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
                exit(8);
            }
            spawn(|| {
                shared.ready();
                sleep_forever()
            });
            shared.ready();
            sleep_forever()
        });
    });
    let enrolled = origins
        .enroll(SLOT, root.pidfd.as_fd())
        .map_err(|e| e.to_string())?;
    let ns = walker.boundary(root.pidfs()).map_err(|e| e.to_string())?;
    let Some(n) = ns else {
        return Err("the root is not PID 1 of a namespace of its own".into());
    };
    if n.level != 1 {
        return Err(format!("the run's namespace is at level {}", n.level));
    }
    let ns = Some(Boundary { ns: n, boot });
    c.register_bounded(
        SLOT,
        id,
        Role::Run,
        enrolled.origin().pidfs,
        ns,
        false,
        enrolled.counters(),
        &mut src,
        Instant::now(),
    )
    .map_err(|e| e.to_string())?;
    root.release();
    move_out(&shared, out, 1)?;
    wait_for("the workload is ready", Duration::from_secs(10), || {
        shared.at(READY).load(Ordering::SeqCst) == 3
    })?;
    for _ in 0..20 {
        c.poll(&mut src, Instant::now());
        std::thread::sleep(Duration::from_millis(5));
    }
    let in_ns = [r.threads(), out.threads()].concat();
    if in_ns.len() != 4 {
        return Err(format!("workload: {in_ns:?}"));
    }
    let by_origin = walker
        .walk(Scope::Run(SLOT), false)
        .map_err(|e| e.to_string())?;
    if by_origin.len() != 4 {
        return Err(format!(
            "the first load sees {} tasks of the run",
            by_origin.len()
        ));
    }
    // The loss: the collector, the handles and the load go, with
    // the pins, when this returns (a restart that lost the maps, S08's
    // `restart`).
    Ok((ns, in_ns))
}

/// What the second load's recovery did to the lineage cases' run.
struct Recovered {
    /// The run's tasks still alive.
    survivors: Vec<i32>,
    /// Its tasks.
    in_ns: Vec<i32>,
    /// Whether the tasks in no run live: one in the initial namespace, and
    /// one in a namespace beside the run's.
    bystander_alive: bool,
    /// The run's response records.
    lines: Vec<String>,
    /// Its verdict.
    verdict: evaluate::Verdict,
}

/// The lineage cases: the first load registers the run with its boundary
/// as of `recorded`, its lineage is lost, and the second load, in this
/// boot, recovers it with procedure `p`.
fn lineage_recover(name: &str, p: &Procedure, recorded: BootId) -> Result<Recovered, String> {
    let boot = BootId::current().map_err(|e| e.to_string())?;
    let (cfg, status) = journal_config(name);
    let r = Cg::new("respond-run");
    let out = Cg::new("respond-out");
    let bystanders = Cg::new("respond-bystander");
    // Tasks in no run, which must outlive the response: one in the
    // initial PID namespace, and one that is PID 1 of a namespace beside
    // the run's, at the same level (1), so a walk that matched the level
    // and not the namespace's ID would signal it (review F6 of bn-1yt3).
    let bystanders_of = |newpid: bool| {
        let dir = bystanders.open(".", libc::O_RDONLY | libc::O_DIRECTORY);
        let (pid, fd) = clone_into(dir.as_fd(), newpid);
        if pid == 0 {
            sleep_forever();
        }
        drop(fd);
        pid
    };
    let bystander = bystanders_of(false);
    let sibling = bystanders_of(true);
    let level = std::fs::read_to_string(format!("/proc/{sibling}/status"))
        .map_err(|e| e.to_string())?
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or(0, |v| v.split_whitespace().count());
    if level != 2 {
        return Err(format!(
            "the sibling bystander is at level {}, not 1",
            level.saturating_sub(1)
        ));
    }
    let id = RunId(0x7e57_0000_0000_0000 | SLOT);
    let (ns, in_ns) = lineage_first(name, &cfg, id, recorded, &r, &out)?;
    let mut b = load(SENSOR_OBJECT, &format!("lineage-b-{name}"));
    let origins = Origins::of(&b.sensor).map_err(|e| e.to_string())?;
    let mut walker = Walker::take(&mut b.sensor)?;
    let src = Live::open(&b.sensor, &origins).map_err(|e| e.to_string())?;
    if !walker
        .walk(Scope::Run(SLOT), false)
        .map_err(|e| e.to_string())?
        .is_empty()
    {
        return Err("the new load sees tasks of the run by origin".into());
    }
    let mut c = collector(&cfg, &b.sensor)?;
    let mut asked = Vec::new();
    let rec = c
        .recover_with(&src, Instant::now(), &mut |run, pidns| {
            asked.push((run, pidns));
            let mut lines = Vec::new();
            respond::boundary(p, &mut walker, pidns, Some(boot), &mut |l: &str| {
                lines.push(l.to_owned());
            });
            lines
        })
        .map_err(|e| e.to_string())?;
    if rec.epoch_lost != [id] || asked != [(id, ns)] {
        return Err(format!("recovery: {rec:?}, asked {asked:?}"));
    }
    let _ = c.finish();
    let _ = wait_for("the namespace empties", Duration::from_secs(1), || {
        !r.populated() && !out.populated()
    });
    let survivors: Vec<i32> = in_ns.iter().copied().filter(|&p| alive(p)).collect();
    let bystander_alive = alive(bystander) && alive(sibling);
    if !alive(sibling) {
        println!("  the bystander in a sibling namespace at level 1 was killed");
    }
    // SAFETY: ending the bystanders.
    unsafe {
        libc::kill(bystander, libc::SIGKILL);
        libc::kill(sibling, libc::SIGKILL);
    }
    let journal =
        std::fs::read(cfg.dir.join(format!("run-{id}.journal"))).map_err(|e| e.to_string())?;
    let scan = journal::scan(&journal, id);
    let lines: Vec<String> = scan
        .records
        .iter()
        .filter(|x| x.kind == Kind::Respond)
        .map(|x| String::from_utf8_lossy(&x.payload).into_owned())
        .collect();
    for s in &lines {
        println!("  {s}");
    }
    let verdict = evaluate::evaluate_run(&cfg.dir, id, &evaluate::Status::read(&status), None);
    println!("  {}", verdict.render().replace('\n', "\n  "));
    Ok(Recovered {
        survivors,
        in_ns,
        bystander_alive,
        lines,
        verdict,
    })
}

fn lineage_lost() {
    service_and_plant(
        Procedure {
            boundary: false,
            ..Procedure::SERVICE
        },
        "survived the loss",
        |name, p| {
            let boot = BootId::current().map_err(|e| e.to_string())?;
            let got = lineage_recover(name, p, boot)?;
            if !got.survivors.is_empty() {
                return Err(format!(
                    "tasks of the run survived the loss of its lineage: {:?}",
                    got.survivors
                ));
            }
            if !got.bystander_alive {
                return Err("a task outside the run's namespace was killed".into());
            }
            let rows = task_rows(&got.lines, BOUNDARY_ROW);
            for pid in &got.in_ns {
                if !reached(&rows, *pid) {
                    return Err(format!("no boundary row signalled {pid}: {rows:?}"));
                }
            }
            let last = got.lines.last().cloned().unwrap_or_default();
            if !last.starts_with("pidns-kill status=confirmed ") {
                return Err(format!("the boundary step: {last}"));
            }
            if got.verdict.class != Class::Incomplete
                || !got
                    .verdict
                    .response
                    .iter()
                    .any(|l| l.starts_with("pidns-kill status=confirmed"))
            {
                return Err(format!("the verdict: {}", got.verdict.render()));
            }
            Ok(last)
        },
    );
}

/// The run's boundary recorded in another boot: this boot's ID with one
/// bit changed, while the namespace with the recorded ID is live in this
/// boot (it is the run's own, which stands for any namespace the ID names
/// now). Nothing of it may be signalled.
fn other_boot() {
    service_and_plant(
        Procedure {
            check_boot: false,
            ..Procedure::SERVICE
        },
        "recorded in another boot was signalled",
        |name, p| {
            let boot = BootId::current().map_err(|e| e.to_string())?;
            let got = lineage_recover(name, p, BootId(boot.0 ^ 1))?;
            if got.survivors != got.in_ns {
                return Err(format!(
                    "the namespace recorded in another boot was signalled: of {:?}, {:?} live",
                    got.in_ns, got.survivors
                ));
            }
            if !got.bystander_alive {
                return Err("a task outside the run's namespace was killed".into());
            }
            if got.lines.iter().any(|l| l.starts_with(BOUNDARY_ROW)) {
                return Err(format!("rows of a walk: {:?}", got.lines));
            }
            let want = format!(
                "pidns-kill status=unknown reason=other-boot recorded_boot={} boot={}",
                BootId(boot.0 ^ 1).hex(),
                boot.hex()
            );
            if got.lines != [want.clone()] {
                return Err(format!("the step: {:?}, not {want}", got.lines));
            }
            if got.verdict.class != Class::Incomplete || !got.verdict.response.contains(&want) {
                return Err(format!("the verdict: {}", got.verdict.render()));
            }
            Ok(want)
        },
    );
}
