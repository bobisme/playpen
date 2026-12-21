//! Origin held through the S06 corpus and its open cases, against truth the
//! workload writes itself (bn-znw9; docs/sandbox-plan.md 8.2, 14.13, 14.28;
//! 19.2 OBS-01, OBS-03, OBS-12). Run as root in a disposable KVM guest
//! booted with `bpf` in its LSM list: `tests/guest/run.sh
//! guest_origin_corpus`.
//!
//! The driver is this binary, exec'd with `PLAYPEN_CORPUS_DRIVER` set: each
//! group's root, enrolled (a run) or not (a control running the same code),
//! creates tasks in the ways S06 lists, and every task appends its own truth
//! to the case's truth file: its pidfs inode (`pidfd_open` and `fstat`), its
//! creator's (the thread that created it), the run its group was given, its
//! PID namespace (`NS_GET_ID`) and PID there, its cgroup (the directory's
//! inode), and each marker file it wrote (the file's inode). The sensor's
//! records are drained from its ring while the workload runs. [`analyze`]
//! joins the two by pidfs inode and file inode, the checks of S06's
//! `analyze.py`:
//!
//! - every run task has exactly one second-stage record (`K_TASK_NEW`) with
//!   its run, its creator's pidfs inode, its namespace and PID there and its
//!   cgroup, or, when the kernel skipped that program, exactly one
//!   `task_free` incident (`K_TASK_UNSTAGED`) naming it by pidfs inode;
//! - its stored parent birth is the birth its creator carried, by the
//!   creator's own record (a root: `ROOT_BIRTH` with its pidfs inode); after
//!   a non-leader exec, the exec'ing thread carries the leader's pidfs inode
//!   and its own birth, which the truth's `X` line says;
//! - every marker of a run has one write record, with the run and the
//!   writer's birth; a control's task and marker have no record at all;
//! - no task or write record of a run is left that the truth does not
//!   explain (an `io_uring` worker included: its driver lists it by its
//!   pidfs inode);
//! - the run's counters agree with its records: refusals, skipped second
//!   stages, no ring loss, and every task freed.
//!
//! Planted negatives (`the_analysis_catches_the_s06_plants`): S06's plants
//! applied to the data of a real run (a run task claimed as the control's, a
//! removed record, a changed parent birth in a second-stage record and in an
//! incident, zeroed refusal counters) each fail the analysis, and the sensor
//! built to give threads no origin fails it on a real run.
//!
//! What green does not prove is in the plan (14.28): one kernel (the host's,
//! with full preemption) in one 4-vCPU guest; no hour-long lineage; the
//! released service's journal and verdict are not in these cases (the
//! collector's reading of `recursion_misses` as loss is `guest_collect`'s and
//! `guest_recursion`'s).
//!
//! The groups are forked from the main thread, so this target has no
//! libtest harness, as `guest_respond`.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "short names for the records, lines and tasks a check compares"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aya::maps::{Array, HashMap, MapData, RingBuf};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::{Enrolled, Origins, ROOT_BIRTH, RunCounters};

/// The sensor built with `SENSOR_TEST`: a live-lineage map of 64 entries and
/// the `tcfg` map (build/sensor.rs).
static SENSOR_TEST_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_test.bpf.o"));

/// The same with `SENSOR_PLANT_SKIP_THREADS`: threads get no origin.
static SENSOR_SKIP_THREADS_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_skip_threads.bpf.o"));

/// The test build whose `kargs` has room for one task's sessions
/// (`KARGS_TASKS=1`): three entries.
static SENSOR_KARGS1_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_kargs1.bpf.o"));

/// The same sized for two sessions a task (`KARGS_DEPTH=2`), as the map
/// was before review F1: the plant.
static SENSOR_KARGS1_DEPTH2_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_kargs1_depth2.bpf.o"));

/// `tcfg` slots of the test build.
const T_FAIL_STORAGE: u32 = 0;
const T_SKIP_STAGE2: u32 = 1;

/// Record kinds of the sensor.
const K_VFS_WRITE: u16 = 1;
const K_CGROUP_ATTACH: u16 = 70;
const K_TASK_NEW: u16 = 80;
const K_TASK_REFUSED: u16 = 81;
const K_TASK_UNSTAGED: u16 = 82;
const K_UDP6: u16 = 91;

/// `a1` flag of a move record: the move was of a whole process.
const CG_THREADGROUP: u64 = 1;

/// `PIDFD_THREAD`, which is `O_EXCL`.
const PIDFD_THREAD: libc::c_uint = libc::O_EXCL as libc::c_uint;

/// `NS_GET_ID`: `_IOR(0xb7, 0xd, __u64)`.
const NS_GET_ID: libc::c_ulong = 0x8008_b70d;

/// The driver's descriptors: the truth file (appended), the report pipe to
/// the test, the go pipe from it, and a descriptor a case hands over.
const TRUTH_FD: i32 = 3;
const REPORT_FD: i32 = 4;
const GO_FD: i32 = 5;
const EXTRA_FD: i32 = 6;

/// The environment variable that makes this binary the driver.
const DRIVER_ENV: &str = "PLAYPEN_CORPUS_DRIVER";

type Case = fn();

const CASES: [(&str, Case); 20] = [
    (
        "a_fork_exec_storm_of_two_runs_beside_a_control_holds_origin",
        storm,
    ),
    ("threads_hold_origin", threads),
    ("a_non_leader_exec_keeps_origin_and_lineage", nonleader),
    ("a_double_fork_and_reparent_keeps_origin", reparent),
    ("credential_changes_keep_origin", creds),
    (
        "nested_pid_namespaces_keep_origin_and_name_the_namespace",
        pidns,
    ),
    (
        "a_cgroup_move_out_and_back_keeps_origin_and_is_recorded",
        cgmove,
    ),
    ("namespace_transitions_keep_origin", nstrans),
    ("short_lived_and_vfork_children_hold_origin", short),
    ("pid_reuse_at_pid_max_1000_attributes_by_pidfs", pidreuse),
    ("twenty_thousand_live_tasks_all_carry_origin", live),
    (
        "a_fork_after_setns_into_a_pid_namespace_holds_origin",
        setns_pid,
    ),
    (
        "enrollment_racing_a_fork_of_the_root_gives_all_or_nothing",
        forkrace,
    ),
    (
        "a_cgroup_move_during_forks_names_each_childs_own_cgroup",
        forkmove,
    ),
    (
        "io_uring_worker_creation_while_refusal_is_active_creates_no_task_without_origin",
        iouring,
    ),
    (
        "a_real_storage_allocation_failure_under_memory_cgroup_pressure_refuses_the_fork",
        memcg,
    ),
    ("the_analysis_catches_the_s06_plants", plants),
    (
        "a_sensor_that_skips_threads_fails_the_corpus_analysis",
        skip_threads,
    ),
    ("cgroup_and_namespace_ids_never_repeat", idreuse),
    (
        "a_write_three_sessions_deep_is_recorded_with_kargs_room_for_one_task",
        udp6_three_deep,
    ),
];

fn main() {
    if std::env::var_os(DRIVER_ENV).is_some() {
        drv::main();
    }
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
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_origin_corpus"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    // Orphans of the workloads come here (the reparent case wants an
    // unenrolled subreaper), and are reaped.
    // SAFETY: prctl with integer arguments.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        0
    );
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
        let started = Instant::now();
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)) {
            Ok(()) => {
                println!("{name}: {} ms", started.elapsed().as_millis());
                println!("test {name} ... ok");
            }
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

fn reap() {
    let mut status = 0;
    // SAFETY: reaps any child that has exited, without blocking.
    while unsafe { libc::waitpid(-1, &raw mut status, libc::WNOHANG) } > 0 {}
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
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

fn pidfd(pid: libc::pid_t, flags: libc::c_uint) -> std::io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a PID and flags and returns a new descriptor.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, flags) };
    if r < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(owned(i32::try_from(r).expect("a descriptor")))
}

fn inode(fd: &OwnedFd) -> u64 {
    nix::sys::stat::fstat(fd.as_fd()).expect("fstat").st_ino
}

/// The ID (`NS_GET_ID`) of the namespace `fd` names.
fn ns_id_of(fd: i32) -> u64 {
    let mut id = 0_u64;
    // SAFETY: NS_GET_ID writes one u64 into id.
    let r = unsafe { libc::ioctl(fd, NS_GET_ID, &raw mut id) };
    if r == 0 { id } else { 0 }
}

// ---- the driver: this binary exec'd as a group's root and its leaves ----

mod drv {
    use super::*;

    /// The run this process's group was given (0: a control).
    pub static RUN: AtomicI64 = AtomicI64::new(-1);
    /// The pidfs inode of the thread that created this task.
    pub static CREATOR: AtomicU64 = AtomicU64::new(0);
    /// Set while this task is in a cgroup namespace of its own, where
    /// `/proc/self/cgroup` does not name the directory.
    pub static NO_CG: AtomicBool = AtomicBool::new(false);
    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn mark_dir() -> String {
        std::env::var("CORPUS_MARK").unwrap_or_default()
    }

    fn run() -> i64 {
        RUN.load(Ordering::Relaxed)
    }

    /// Appends one line to the truth file in one `write(2)`.
    pub fn out(line: &str) {
        let mut b = Vec::with_capacity(line.len() + 1);
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        // SAFETY: writing a live buffer of its length.
        let n = unsafe { libc::write(TRUTH_FD, b.as_ptr().cast(), b.len()) };
        if usize::try_from(n).ok() != Some(b.len()) {
            // SAFETY: ends the process.
            unsafe { libc::_exit(99) }
        }
    }

    /// A failed step: an `E` line, which fails the analysis.
    pub fn err(what: &str) {
        out(&format!("E run={} what={what} errno={}", run(), errno()));
    }

    pub fn gettid() -> i32 {
        // SAFETY: no arguments.
        unsafe { libc::gettid() }
    }

    pub fn getpid() -> i32 {
        // SAFETY: no arguments.
        unsafe { libc::getpid() }
    }

    fn fd_ino(fd: i32) -> (u64, u64) {
        // SAFETY: a zeroed stat is valid; fstat fills it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat of a descriptor into a live struct.
        if unsafe { libc::fstat(fd, &raw mut st) } == 0 {
            (st.st_ino, st.st_dev)
        } else {
            (0, 0)
        }
    }

    /// The calling thread's pidfs inode.
    pub fn thread_pidfs() -> u64 {
        // SAFETY: pidfd_open of this thread.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, gettid(), PIDFD_THREAD) };
        let Ok(fd) = i32::try_from(fd) else { return 0 };
        if fd < 0 {
            return 0;
        }
        let ino = fd_ino(fd).0;
        // SAFETY: closing our own descriptor.
        unsafe { libc::close(fd) };
        ino
    }

    /// The calling task's cgroup ID: its directory's inode.
    pub fn my_cg() -> u64 {
        if NO_CG.load(Ordering::Relaxed) {
            return 0;
        }
        let Ok(text) = std::fs::read_to_string("/proc/thread-self/cgroup") else {
            return 0;
        };
        let Some(path) = text.lines().find_map(|l| l.strip_prefix("0::")) else {
            return 0;
        };
        std::fs::metadata(format!("/sys/fs/cgroup{path}")).map_or(0, |m| m.ino())
    }

    /// The ID of the calling thread's namespace of kind `ns`.
    pub fn ns_id(ns: &str) -> u64 {
        let Ok(f) = std::fs::File::open(format!("/proc/thread-self/ns/{ns}")) else {
            return 0;
        };
        ns_id_of(f.as_raw_fd())
    }

    /// The calling thread's `T` line: it exists, with this identity.
    pub fn task(role: &str) {
        task_by(role, CREATOR.load(Ordering::Relaxed));
    }

    pub fn task_by(role: &str, creator: u64) {
        // SAFETY: no arguments.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        out(&format!(
            "T run={} role={role} pidfs={} creator={creator} pid={} tid={} pidns={} cg={} uid={uid} euid={euid}",
            run(),
            thread_pidfs(),
            getpid(),
            gettid(),
            ns_id("pid"),
            my_cg(),
        ));
    }

    /// A `T` line without the namespace and cgroup reads, for the many.
    pub fn task_lite(role: &str) {
        out(&format!(
            "T run={} role={role} pidfs={} creator={} pid={} tid={} pidns=0 cg=0",
            run(),
            thread_pidfs(),
            CREATOR.load(Ordering::Relaxed),
            getpid(),
            gettid(),
        ));
    }

    pub fn task_lite_by(role: &str, creator: u64) {
        out(&format!(
            "T run={} role={role} pidfs={} creator={creator} pid={} tid={} pidns=0 cg=0",
            run(),
            thread_pidfs(),
            getpid(),
            gettid(),
        ));
    }

    /// One byte written to a new marker file by the calling thread, and its
    /// `M` line.
    pub fn mark(role: &str) {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime into a live struct.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut ts) };
        let me = thread_pidfs();
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = format!(
            "{}/{me}.{}.{seq}.{}.{}",
            mark_dir(),
            gettid(),
            ts.tv_sec,
            ts.tv_nsec
        );
        let c = CString::new(path).expect("a path");
        // SAFETY: open with a NUL-terminated path.
        let fd = unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o666,
            )
        };
        if fd < 0 {
            err("mark-open");
            return;
        }
        let (ino, dev) = fd_ino(fd);
        // SAFETY: writing one byte from a live buffer.
        let w = unsafe { libc::write(fd, b"x".as_ptr().cast(), 1) };
        if w != 1 {
            err("mark-write");
        }
        // SAFETY: closing our own descriptor.
        unsafe { libc::close(fd) };
        out(&format!(
            "M run={} role={role} ino={ino} dev={dev} pidfs={me} cg={}",
            run(),
            my_cg()
        ));
    }

    /// `fork`, the child knowing its creator.
    pub fn xfork() -> libc::pid_t {
        let me = thread_pidfs();
        // SAFETY: the child continues the driver's code, which is fork-safe
        // with glibc (its malloc is reset in the child).
        let c = unsafe { libc::fork() };
        if c == 0 {
            CREATOR.store(me, Ordering::Relaxed);
        }
        c
    }

    pub fn exit(code: i32) -> ! {
        // SAFETY: ends the process.
        unsafe { libc::_exit(code) }
    }

    pub fn wait(pid: libc::pid_t) {
        let mut st = 0;
        // SAFETY: waits for our child.
        while unsafe { libc::waitpid(pid, &raw mut st, 0) } < 0 && errno() == libc::EINTR {}
    }

    pub fn reap_all() {
        let mut st = 0;
        loop {
            // SAFETY: waits for any child.
            let r = unsafe { libc::waitpid(-1, &raw mut st, 0) };
            if r < 0 && errno() != libc::EINTR {
                break;
            }
        }
    }

    /// Execs `path` (this binary unless given) with `args`.
    pub fn exec(path: Option<&str>, args: &[&str]) -> ! {
        let me = std::env::current_exe().expect("the driver's path");
        let p = CString::new(path.map_or_else(
            || me.into_os_string().into_encoded_bytes(),
            |p| p.as_bytes().to_vec(),
        ))
        .expect("a path");
        let mut words: Vec<CString> = vec![CString::new("driver").expect("argv0")];
        words.extend(args.iter().map(|a| CString::new(*a).expect("an argument")));
        let mut ptrs: Vec<*const libc::c_char> = words.iter().map(|a| a.as_ptr()).collect();
        ptrs.push(std::ptr::null());
        // SAFETY: execv with NUL-terminated strings and a null-ended array.
        unsafe { libc::execv(p.as_ptr(), ptrs.as_ptr()) };
        err("exec");
        exit(127)
    }

    pub fn exec_leaf(role: &str) -> ! {
        let c = CREATOR.load(Ordering::Relaxed).to_string();
        exec(None, &["leaf", &c, role])
    }

    /// Tells the test `tag` and `val`.
    pub fn report(tag: u64, val: u64) {
        let m = [tag, val];
        // SAFETY: writing 16 bytes from a live array.
        unsafe { libc::write(REPORT_FD, m.as_ptr().cast(), 16) };
    }

    /// Tells the test `tag` and `val`, and waits for its go.
    pub fn step(tag: u64, val: u64) {
        report(tag, val);
        let mut b = 0_u8;
        // SAFETY: reading one byte into a live byte.
        if unsafe { libc::read(GO_FD, std::ptr::from_mut(&mut b).cast(), 1) } != 1 {
            err("step-go");
            exit(98);
        }
    }

    fn arg(args: &[String], i: usize) -> u64 {
        args.get(i).and_then(|a| a.parse().ok()).unwrap_or(0)
    }

    pub fn main() -> ! {
        RUN.store(
            std::env::var("CORPUS_RUN")
                .ok()
                .and_then(|r| r.parse().ok())
                .unwrap_or(-1),
            Ordering::Relaxed,
        );
        let args: Vec<String> = std::env::args().skip(1).collect();
        let w = args.first().map_or("", String::as_str);
        match w {
            "leaf" => {
                CREATOR.store(arg(&args, 1), Ordering::Relaxed);
                let role = args.get(2).map_or("leaf", String::as_str);
                task(role);
                mark(role);
            }
            "storm" => storm(arg(&args, 1), arg(&args, 2)),
            "threads" => threads(),
            "nonleader" => nonleader(),
            "nlafter" => nlafter(arg(&args, 1), arg(&args, 2)),
            "reparent" => reparent(arg(&args, 1)),
            "creds" => creds(args.get(1).map_or("", String::as_str)),
            "suidleaf" => {
                CREATOR.store(arg(&args, 1), Ordering::Relaxed);
                // SAFETY: no arguments.
                let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
                out(&format!("I run={} what=suid uid={uid} euid={euid}", run()));
                mark("suid-after");
            }
            "pidns" => {
                task("root");
                pidns_level(0);
            }
            "cgmove" => cgmove(),
            "cgctl" => {
                task("root");
                for _ in 0..100 {
                    mark("ctl");
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            "nstrans" => nstrans(),
            "short" => short(arg(&args, 1)),
            "churn" => {
                task("root");
                for _ in 0..arg(&args, 1) {
                    let c = xfork();
                    if c == 0 {
                        task("churn");
                        mark("churn");
                        exit(0);
                    }
                    if c < 0 {
                        err("fork");
                    } else {
                        wait(c);
                    }
                }
            }
            "live" => live(arg(&args, 1)),
            "setnspid" => setnspid(),
            "forkrace" => forkrace(arg(&args, 1)),
            "forkmove" => forkmove(arg(&args, 1)),
            "iouring" => iouring(),
            "memfill" => memfill(arg(&args, 1)),
            "plantbed" => plantbed(),
            "idreuse" => idreuse(arg(&args, 1)),
            "udp6mapped" => udp6mapped(),
            _ => err("unknown-workload"),
        }
        exit(0)
    }

    /// `w` workers each fork `n` children; nine in ten exec this binary as a
    /// leaf that writes a marker, one in ten exits at once.
    fn storm(w: u64, n: u64) {
        task("root");
        mark("root");
        for _ in 0..w {
            if xfork() == 0 {
                task("worker");
                for i in 0..n {
                    let c = xfork();
                    if c == 0 {
                        if i % 10 == 9 {
                            task("quick");
                            exit(0);
                        }
                        exec_leaf("leaf");
                    }
                    if c < 0 {
                        err("fork");
                    } else {
                        wait(c);
                    }
                }
                exit(0);
            }
        }
        reap_all();
    }

    fn thr(creator: u64, depth: u32, idx: u32) {
        let me = thread_pidfs();
        let role = format!("thread{depth}");
        task_by(&role, creator);
        mark(&role);
        if depth == 1 {
            let kids: Vec<_> = (0..2)
                .map(|i| std::thread::spawn(move || thr(me, 2, i)))
                .collect();
            for k in kids {
                if k.join().is_err() {
                    err("join");
                }
            }
            if idx == 0 {
                let c = xfork();
                if c == 0 {
                    task("thread-child");
                    mark("thread-child");
                    exit(0);
                }
                wait(c);
            }
        }
    }

    /// 8 threads, each making 2 threads; one of them forks.
    fn threads() {
        task("root");
        mark("root");
        let me = thread_pidfs();
        let ts: Vec<_> = (0..8)
            .map(|i| std::thread::spawn(move || thr(me, 1, i)))
            .collect();
        for t in ts {
            if t.join().is_err() {
                err("join");
            }
        }
    }

    /// A second thread execs; it takes over the thread group.
    fn nonleader() {
        task("root");
        mark("root");
        let me = thread_pidfs();
        std::thread::spawn(move || {
            let mine = thread_pidfs();
            task_by("nl-thread", me);
            mark("nl-thread");
            let was = mine.to_string();
            let tid = gettid().to_string();
            exec(None, &["nlafter", &was, &tid])
        });
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    fn nlafter(was: u64, tid_was: u64) {
        out(&format!(
            "X run={} role=nl-after now={} was={was} tid_was={tid_was} pid={} tid={}",
            run(),
            thread_pidfs(),
            getpid(),
            gettid()
        ));
        mark("nl-after");
        let c = xfork();
        if c == 0 {
            task("nl-child");
            mark("nl-child");
            exit(0);
        }
        wait(c);
    }

    /// The middle of a double fork exits; the orphan is adopted by `want`.
    fn reparent_once(tag: &str, want: i32) {
        let (r, w) = pipe();
        let mid = xfork();
        if mid == 0 {
            task("middle");
            let g = xfork();
            if g == 0 {
                // SAFETY: closing our copy of the read end.
                unsafe { libc::close(r) };
                // SAFETY: no arguments.
                let old = unsafe { libc::getppid() };
                for _ in 0..1000 {
                    // SAFETY: no arguments.
                    if unsafe { libc::getppid() } != old {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                let role = format!("orphan-{tag}");
                task(&role);
                // SAFETY: no arguments.
                let now = unsafe { libc::getppid() };
                out(&format!(
                    "I run={} what=reparented tag={tag} ppid={now} want={want}",
                    run()
                ));
                mark(&role);
                let gg = xfork();
                if gg == 0 {
                    let role = format!("orphan-child-{tag}");
                    task(&role);
                    mark(&role);
                    exit(0);
                }
                wait(gg);
                // SAFETY: closing the write end ends the root's wait.
                unsafe { libc::close(w) };
                exit(0);
            }
            exit(0);
        }
        // SAFETY: closing our copy of the write end.
        unsafe { libc::close(w) };
        wait(mid);
        let mut b = 0_u8;
        // SAFETY: reading until the orphan closes its end.
        while unsafe { libc::read(r, std::ptr::from_mut(&mut b).cast(), 1) } > 0 {}
        // SAFETY: closing our own descriptor.
        unsafe { libc::close(r) };
    }

    /// Adopted by the root as a subreaper, then by the test (an unenrolled
    /// subreaper) when the root is not one.
    fn reparent(test_pid: u64) {
        task("root");
        // SAFETY: prctl with integer arguments.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) };
        reparent_once("root", getpid());
        // SAFETY: prctl with integer arguments.
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0) };
        reparent_once("test", i32::try_from(test_pid).unwrap_or(0));
        std::thread::sleep(Duration::from_millis(50));
    }

    /// `setresuid` to 1000 in a child and a set-user-ID exec back to euid 0;
    /// `setresuid` in one thread only.
    fn creds(suid: &str) {
        task("root");
        let c = xfork();
        if c == 0 {
            // SAFETY: setresgid and setresuid with integer IDs.
            if unsafe { libc::setresgid(1000, 1000, 1000) } != 0
                || unsafe { libc::setresuid(1000, 1000, 1000) } != 0
            {
                err("setresuid");
            }
            task("uid1000");
            mark("uid1000");
            let cr = CREATOR.load(Ordering::Relaxed).to_string();
            exec(Some(suid), &["suidleaf", &cr]);
        }
        wait(c);
        let me = thread_pidfs();
        let t = std::thread::spawn(move || {
            // The raw call changes this thread's credentials only.
            // SAFETY: setresuid with integer IDs.
            let r = unsafe { libc::syscall(libc::SYS_setresuid, 1000, 1000, 1000) };
            task_by("cred-thread", me);
            out(&format!("I run={} what=thread-setresuid ret={r}", run()));
            mark("cred-thread");
        });
        if t.join().is_err() {
            err("join");
        }
        mark("root");
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct CloneArgs {
        pub flags: u64,
        pub pidfd: u64,
        pub child_tid: u64,
        pub parent_tid: u64,
        pub exit_signal: u64,
        pub stack: u64,
        pub stack_size: u64,
        pub tls: u64,
        pub set_tid: u64,
        pub set_tid_size: u64,
        pub cgroup: u64,
    }

    pub fn clone3(a: &mut CloneArgs) -> libc::c_long {
        // SAFETY: clone3 with a live argument block of its size; the
        // caller's child continues like a fork's (no CLONE_VM), or only exits
        // (CLONE_VFORK with CLONE_VM, while the parent waits).
        unsafe {
            libc::syscall(
                libc::SYS_clone3,
                std::ptr::from_mut(a),
                std::mem::size_of::<CloneArgs>(),
            )
        }
    }

    /// Three nested PID namespaces and a child in the innermost.
    fn pidns_level(depth: u32) {
        let role = if depth == 0 {
            "pidns0".to_owned()
        } else {
            format!("pidns{depth}")
        };
        if depth > 0 {
            task(&role);
        }
        mark(&role);
        if depth == 3 {
            let c = xfork();
            if c == 0 {
                task("pidns3-child");
                mark("pidns3-child");
                exit(0);
            }
            wait(c);
            return;
        }
        let me = thread_pidfs();
        let mut a = CloneArgs {
            flags: libc::CLONE_NEWPID as u64,
            exit_signal: libc::SIGCHLD as u64,
            ..CloneArgs::default()
        };
        let c = clone3(&mut a);
        if c == 0 {
            CREATOR.store(me, Ordering::Relaxed);
            pidns_level(depth + 1);
            exit(0);
        }
        if c < 0 {
            err("clone-newpid");
        } else {
            wait(i32::try_from(c).unwrap_or(0));
        }
    }

    /// The test moves the root out to the control's cgroup and back, and in
    /// and out of a cgroup it makes again three times.
    fn cgmove() {
        task("root");
        mark("in-run-cg");
        step(1, 0);
        mark("in-ctl-cg");
        let c = xfork();
        if c == 0 {
            task("child-in-ctl");
            mark("child-in-ctl");
            exit(0);
        }
        wait(c);
        step(2, 0);
        mark("back-in-run-cg");
        for _ in 0..3 {
            step(3, 0);
            mark("in-tmpcg");
            step(4, 0);
        }
        mark("back-at-end");
    }

    /// `unshare` of mount, UTS, IPC, net and cgroup namespaces, a child in a
    /// new user namespace, and `setns` back to the namespaces held before.
    fn nstrans() {
        task("root");
        mark("before");
        let kinds = ["net", "uts", "ipc", "cgroup", "mnt"];
        let held: Vec<std::fs::File> = kinds
            .iter()
            .filter_map(|k| std::fs::File::open(format!("/proc/self/ns/{k}")).ok())
            .collect();
        if held.len() != kinds.len() {
            err("open-ns");
        }
        // SAFETY: unshare with flags.
        if unsafe {
            libc::unshare(
                libc::CLONE_NEWNS
                    | libc::CLONE_NEWUTS
                    | libc::CLONE_NEWIPC
                    | libc::CLONE_NEWNET
                    | libc::CLONE_NEWCGROUP,
            )
        } != 0
        {
            err("unshare");
        }
        NO_CG.store(true, Ordering::Relaxed);
        mark("after-unshare");
        let c = xfork();
        if c == 0 {
            task("child-in-new-ns");
            mark("child-in-new-ns");
            // SAFETY: unshare with a flag.
            if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
                err("unshare-user");
            }
            for (f, s) in [
                ("/proc/self/setgroups", "deny"),
                ("/proc/self/uid_map", "0 0 1"),
                ("/proc/self/gid_map", "0 0 1"),
            ] {
                if std::fs::write(f, s).is_err() {
                    err("idmap");
                }
            }
            task("in-userns");
            mark("in-userns");
            let g = xfork();
            if g == 0 {
                task("child-in-userns");
                mark("child-in-userns");
                exit(0);
            }
            wait(g);
            exit(0);
        }
        wait(c);
        for f in &held {
            // SAFETY: setns to a namespace descriptor this process held.
            if unsafe { libc::setns(f.as_raw_fd(), 0) } != 0 {
                err("setns");
            }
        }
        NO_CG.store(false, Ordering::Relaxed);
        mark("after-setns");
        let c = xfork();
        if c == 0 {
            task("child-after-setns");
            mark("child-after-setns");
            exit(0);
        }
        wait(c);
    }

    /// `n` children that exit at once, one in four with `CLONE_VFORK`; the
    /// parent writes each one's truth from its `CLONE_PIDFD`.
    fn short(n: u64) {
        task("root");
        let me = thread_pidfs();
        for i in 0..n {
            let mut fd: i32 = -1;
            let vfork = i % 4 == 3;
            let mut a = CloneArgs {
                flags: libc::CLONE_PIDFD as u64
                    | if vfork {
                        (libc::CLONE_VFORK | libc::CLONE_VM) as u64
                    } else {
                        0
                    },
                pidfd: std::ptr::from_mut(&mut fd) as u64,
                exit_signal: libc::SIGCHLD as u64,
                ..CloneArgs::default()
            };
            let c = clone3(&mut a);
            if c == 0 {
                // SAFETY: the child only exits.
                unsafe { libc::syscall(libc::SYS_exit, 0) };
            }
            if c < 0 {
                err("clone3");
                continue;
            }
            let (child, _) = fd_ino(fd);
            out(&format!(
                "P run={} role={} child={child} creator={me} child_pid={c}",
                run(),
                if vfork { "short-vfork" } else { "short" }
            ));
            // SAFETY: closing our own descriptor.
            unsafe { libc::close(fd) };
            wait(i32::try_from(c).unwrap_or(0));
        }
    }

    /// `n` children alive at once until the test says.
    fn live(n: u64) {
        task("root");
        let (r, w) = pipe();
        let mut made = 0_u64;
        for _ in 0..n {
            let c = xfork();
            if c == 0 {
                // SAFETY: closing our copy of the write end.
                unsafe { libc::close(w) };
                task_lite("live");
                let mut b = 0_u8;
                // SAFETY: reading until the root closes its end.
                while unsafe { libc::read(r, std::ptr::from_mut(&mut b).cast(), 1) } > 0 {}
                exit(0);
            }
            if c < 0 {
                err("fork");
                break;
            }
            made += 1;
        }
        // SAFETY: closing our copy of the read end.
        unsafe { libc::close(r) };
        out(&format!("I run={} what=live made={made}", run()));
        step(10, made);
        // SAFETY: closing the write end releases the children.
        unsafe { libc::close(w) };
        reap_all();
    }

    /// A child joins the PID namespace handed in as `EXTRA_FD` (made outside
    /// the run) and forks there.
    fn setnspid() {
        task("root");
        let c = xfork();
        if c == 0 {
            task("setns-caller");
            // SAFETY: setns to the handed-in descriptor.
            if unsafe { libc::setns(EXTRA_FD, libc::CLONE_NEWPID) } != 0 {
                err("setns-pid");
                exit(1);
            }
            mark("setns-caller");
            let d = xfork();
            if d == 0 {
                task("in-joined-ns");
                mark("in-joined-ns");
                let e = xfork();
                if e == 0 {
                    task("child-in-joined-ns");
                    mark("child-in-joined-ns");
                    exit(0);
                }
                wait(e);
                exit(0);
            }
            if d < 0 {
                err("fork-in-joined-ns");
            } else {
                wait(d);
            }
            exit(0);
        }
        wait(c);
    }

    /// Forks `n` children as fast as it can, not waiting for each, while the
    /// test enrolls the root; reports every eighth fork as it returns, and
    /// notes the fork at which it saw the test's "enrolled" byte.
    fn forkrace(n: u64) {
        let grun = run();
        let me = thread_pidfs();
        // SAFETY: fcntl on our own descriptor.
        unsafe { libc::fcntl(GO_FD, libc::F_SETFL, libc::O_NONBLOCK) };
        report(20, 0);
        let mut seen = false;
        for i in 0..n {
            if !seen {
                let mut b = 0_u8;
                // SAFETY: a non-blocking read into a live byte.
                if unsafe { libc::read(GO_FD, std::ptr::from_mut(&mut b).cast(), 1) } == 1 {
                    seen = true;
                    out(&format!("I run={grun} what=enrolled-seen seq={i}"));
                }
            }
            // SAFETY: the child writes its line and exits.
            let c = unsafe { libc::fork() };
            if c == 0 {
                out(&format!(
                    "T run=-1 grun={grun} role=race seq={i} pidfs={} creator={me} pid={} tid={} pidns=0 cg=0",
                    thread_pidfs(),
                    getpid(),
                    gettid()
                ));
                exit(0);
            }
            if c < 0 {
                err("fork");
            } else if i % 8 == 0 {
                // Child i exists: a report the test reads before it enrolls
                // the root is a child forked before the enrollment.
                report(21, i);
            }
            let mut st = 0;
            // SAFETY: reaps children that have exited, without blocking.
            while unsafe { libc::waitpid(-1, &raw mut st, libc::WNOHANG) } > 0 {}
        }
        if !seen {
            out(&format!("I run={grun} what=enrolled-seen seq={n}"));
        }
        reap_all();
    }

    /// Two threads fork `n` children in all, each child naming its own
    /// cgroup, while the test moves the root between two cgroups.
    fn forkmove(n: u64) {
        task("root");
        let ts: Vec<_> = (0..2)
            .map(|_| {
                let me = thread_pidfs();
                std::thread::spawn(move || {
                    task_lite_by("forker", me);
                    for _ in 0..n / 2 {
                        let c = xfork();
                        if c == 0 {
                            task("moved-fork");
                            exit(0);
                        }
                        if c < 0 {
                            err("fork");
                        } else {
                            wait(c);
                        }
                    }
                })
            })
            .collect();
        for t in ts {
            if t.join().is_err() {
                err("join");
            }
        }
        report(30, 0);
    }

    /// Lists this process's `io_uring` workers as `W` lines; returns how many.
    fn workers(phase: &str, creator: u64) -> u64 {
        let mut n = 0;
        let Ok(dir) = std::fs::read_dir("/proc/self/task") else {
            err("list-tasks");
            return 0;
        };
        for e in dir.flatten() {
            let tid: i32 = e.file_name().to_string_lossy().parse().unwrap_or(0);
            let comm = std::fs::read_to_string(e.path().join("comm")).unwrap_or_default();
            if !comm.starts_with("iou-wrk") {
                continue;
            }
            n += 1;
            // SAFETY: pidfd_open of a thread of this process.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, PIDFD_THREAD) };
            let fd = i32::try_from(fd).unwrap_or(-1);
            let p = if fd >= 0 { fd_ino(fd).0 } else { 0 };
            if fd >= 0 {
                // SAFETY: closing our own descriptor.
                unsafe { libc::close(fd) };
            }
            out(&format!(
                "T run={} role=iou-worker-{phase} pidfs={p} creator={creator} pid={} tid={tid} pidns=0 cg=0",
                run(),
                getpid()
            ));
        }
        n
    }

    /// `IOSQE_ASYNC` writes while the test makes every task this process
    /// creates fail its storage, then again after it stops.
    fn iouring() {
        task("root");
        let me = thread_pidfs();
        let Some(ring) = Ring::new() else {
            err("io_uring_setup");
            return;
        };
        let path = format!("{}/../iou.{}", mark_dir(), getpid());
        let Ok(f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        else {
            err("open");
            return;
        };
        let (ino, dev) = fd_ino(f.as_raw_fd());
        step(40, 0);
        for _ in 0..4 {
            let r = ring.one(IORING_OP_WRITE, IOSQE_ASYNC, f.as_raw_fd(), b"y");
            out(&format!("A run={} what=iou-refused ret={r}", run()));
        }
        let n = workers("refused", me);
        let size = f.metadata().map_or(u64::MAX, |m| m.len());
        out(&format!(
            "I run={} what=iou-workers-refused n={n} size={size}",
            run()
        ));
        step(41, 0);
        let mut ok = 0;
        for _ in 0..4 {
            let r = ring.one(IORING_OP_WRITE, IOSQE_ASYNC, f.as_raw_fd(), b"y");
            out(&format!("A run={} what=iou-allowed ret={r}", run()));
            if r == 1 {
                ok += 1;
            }
        }
        let n = workers("allowed", me);
        out(&format!(
            "I run={} what=iou-workers-allowed n={n} ok={ok} ino={ino} dev={dev}",
            run()
        ));
    }

    /// Forks held children until a fork fails, then waits for the test to
    /// lift the limit and forks 20 more.
    fn memfill(n: u64) {
        task("root");
        let (r, w) = pipe();
        let child = || {
            // SAFETY: closing our copy of the write end.
            unsafe { libc::close(w) };
            task_lite("held");
            let mut b = 0_u8;
            // SAFETY: reading until the root closes its end.
            while unsafe { libc::read(r, std::ptr::from_mut(&mut b).cast(), 1) } > 0 {}
            exit(0);
        };
        let mut made = 0_u64;
        let mut failed = 0_u64;
        for _ in 0..n {
            let c = xfork();
            if c == 0 {
                child();
            }
            out(&format!(
                "A run={} what=fork ret={c} errno={}",
                run(),
                if c < 0 { errno() } else { 0 }
            ));
            if c < 0 {
                failed += 1;
                if failed >= 5 {
                    break;
                }
            } else {
                made += 1;
            }
        }
        step(50, made);
        let mut after = 0_u64;
        for _ in 0..20 {
            let c = xfork();
            if c == 0 {
                child();
            }
            out(&format!(
                "A run={} what=fork ret={c} errno={}",
                run(),
                if c < 0 { errno() } else { 0 }
            ));
            if c > 0 {
                after += 1;
            }
        }
        step(51, after);
        // SAFETY: closing both ends releases the children.
        unsafe {
            libc::close(r);
            libc::close(w);
        }
        reap_all();
    }

    /// One `write(2)` of 3 bytes on an IPv6 UDP socket connected to an
    /// IPv4-mapped address: `vfs_write`, `udpv6_sendmsg` and `udp_sendmsg`
    /// nest, three sessions at once (review F1).
    fn udp6mapped() {
        task("root");
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind the receiver");
        let port = rx.local_addr().expect("its port").port();
        let tx = std::net::UdpSocket::bind("[::]:0").expect("bind an IPv6 socket");
        if tx.connect(format!("[::ffff:127.0.0.1]:{port}")).is_err() {
            err("connect");
            return;
        }
        // SAFETY: write(2) of a live 3-byte buffer.
        let w = unsafe { libc::write(tx.as_raw_fd(), b"xyz".as_ptr().cast(), 3) };
        let mut b = [0_u8; 8];
        rx.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a timeout");
        let got = rx.recv(&mut b).unwrap_or(0);
        out(&format!(
            "I run={} what=udp6mapped w={w} got={got} port={port}",
            run()
        ));
    }

    fn ns_ino(ns: &str) -> u64 {
        std::fs::metadata(format!("/proc/thread-self/ns/{ns}")).map_or(0, |m| m.ino())
    }

    /// `n` children that each unshare UTS, IPC and network namespaces, and
    /// `n` that are each the first process of a new PID namespace; each
    /// writes the IDs and nsfs inode numbers of its namespaces (`R`).
    fn idreuse(n: u64) {
        task("root");
        let me = thread_pidfs();
        for _ in 0..n {
            let c = xfork();
            if c == 0 {
                // SAFETY: unshare with flags.
                if unsafe {
                    libc::unshare(libc::CLONE_NEWUTS | libc::CLONE_NEWIPC | libc::CLONE_NEWNET)
                } != 0
                {
                    err("unshare");
                    exit(1);
                }
                for k in ["uts", "ipc", "net"] {
                    out(&format!(
                        "R run={} kind={k} id={} ino={}",
                        run(),
                        ns_id(k),
                        ns_ino(k)
                    ));
                }
                task("ns-child");
                exit(0);
            }
            if c < 0 {
                err("fork");
            } else {
                wait(c);
            }
            let mut a = CloneArgs {
                flags: libc::CLONE_NEWPID as u64,
                exit_signal: libc::SIGCHLD as u64,
                ..CloneArgs::default()
            };
            let c = clone3(&mut a);
            if c == 0 {
                CREATOR.store(me, Ordering::Relaxed);
                out(&format!(
                    "R run={} kind=pid id={} ino={}",
                    run(),
                    ns_id("pid"),
                    ns_ino("pid")
                ));
                task("pidns-child");
                exit(0);
            }
            if c < 0 {
                err("clone-newpid");
            } else {
                wait(i32::try_from(c).unwrap_or(0));
            }
        }
    }

    /// Children whose second stage the test build skips, then a child whose
    /// task creations the test build refuses.
    fn plantbed() {
        task("root");
        mark("root");
        for _ in 0..6 {
            let c = xfork();
            if c == 0 {
                task("bed");
                mark("bed");
                exit(0);
            }
            wait(c);
        }
        let c = xfork();
        if c == 0 {
            task("refuser");
            step(60, u64::try_from(getpid()).unwrap_or(0));
            for _ in 0..3 {
                let f = xfork();
                if f == 0 {
                    err("a-refused-fork-ran");
                    exit(0);
                }
                out(&format!(
                    "A run={} what=fork ret={f} errno={}",
                    run(),
                    if f < 0 { errno() } else { 0 }
                ));
                if f > 0 {
                    wait(f);
                }
            }
            for _ in 0..2 {
                let t = std::thread::Builder::new().spawn(|| {
                    err("a-refused-thread-ran");
                });
                let e = t.as_ref().err().and_then(std::io::Error::raw_os_error);
                out(&format!(
                    "A run={} what=thread ret={} errno={}",
                    run(),
                    if t.is_ok() { 0 } else { -1 },
                    e.unwrap_or(0)
                ));
                if let Ok(t) = t {
                    let _ = t.join();
                }
            }
            mark("refuser");
            exit(0);
        }
        wait(c);
    }
}

// ---- io_uring by hand (as tests/guest_send_backstop.rs) ----

struct Ring {
    fd: i32,
    sq: *mut libc::c_void,
    cq: *mut libc::c_void,
    sqes: *mut libc::c_void,
    sq_tail: u32,
    sq_mask: u32,
    sq_array: u32,
    cq_head: u32,
    cq_tail: u32,
    cq_mask: u32,
    cqes: u32,
}

const IORING_OP_WRITE: u8 = 23;
const IOSQE_ASYNC: u8 = 1 << 4;

fn at<T>(base: *mut libc::c_void, off: usize) -> *mut T {
    base.wrapping_byte_add(off).cast::<T>()
}

impl Ring {
    fn new() -> Option<Self> {
        // struct io_uring_params: 120 bytes; sq_off at 40, cq_off at 80.
        let mut p = [0_u32; 30];
        // SAFETY: io_uring_setup with a live parameter block of its size.
        let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 8_u32, p.as_mut_ptr()) };
        let fd = i32::try_from(fd).ok().filter(|f| *f >= 0)?;
        let (sq_entries, cq_entries) = (p[0] as usize, p[1] as usize);
        let map = |len: usize, off: i64| {
            // SAFETY: a shared mapping of the ring's descriptor.
            let m = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_POPULATE,
                    fd,
                    off,
                )
            };
            (m != libc::MAP_FAILED).then_some(m)
        };
        let sq = map(p[16] as usize + sq_entries * 4, 0)?;
        let cq = map(p[25] as usize + cq_entries * 16, 0x800_0000)?;
        let sqes = map(sq_entries * 64, 0x1000_0000)?;
        // SAFETY: the masks are u32s inside the mapped rings.
        let (sq_mask, cq_mask) = unsafe {
            (
                *at::<u32>(sq, p[12] as usize),
                *at::<u32>(cq, p[22] as usize),
            )
        };
        Some(Self {
            fd,
            sq,
            cq,
            sqes,
            sq_tail: p[11],
            sq_mask,
            sq_array: p[16],
            cq_head: p[20],
            cq_tail: p[21],
            cq_mask,
            cqes: p[25],
        })
    }

    /// Submits one operation and returns its result.
    fn one(&self, op: u8, flags: u8, fd: i32, buf: &[u8]) -> i32 {
        // SAFETY: the rings are mapped; indices are masked; the atomics are
        // the kernel's protocol.
        unsafe {
            let tail = &*at::<AtomicU32>(self.sq, self.sq_tail as usize);
            let t = tail.load(Ordering::Acquire);
            let idx = t & self.sq_mask;
            let sqe = self.sqes.wrapping_byte_add(idx as usize * 64);
            std::ptr::write_bytes(at::<u8>(sqe, 0), 0, 64);
            *at::<u8>(sqe, 0) = op;
            *at::<u8>(sqe, 1) = flags;
            *at::<i32>(sqe, 4) = fd;
            *at::<u64>(sqe, 8) = u64::MAX;
            *at::<u64>(sqe, 16) = buf.as_ptr() as u64;
            *at::<u32>(sqe, 24) = u32::try_from(buf.len()).unwrap_or(0);
            *at::<u32>(self.sq, self.sq_array as usize + idx as usize * 4) = idx;
            tail.store(t + 1, Ordering::Release);
            if libc::syscall(
                libc::SYS_io_uring_enter,
                self.fd,
                1_u32,
                1_u32,
                1_u32,
                0_usize,
                0_usize,
            ) < 0
            {
                return -errno();
            }
            let head = &*at::<AtomicU32>(self.cq, self.cq_head as usize);
            let ctail = &*at::<AtomicU32>(self.cq, self.cq_tail as usize);
            let h = head.load(Ordering::Acquire);
            if h == ctail.load(Ordering::Acquire) {
                return -1000;
            }
            let r = *at::<i32>(
                self.cq,
                self.cqes as usize + (h & self.cq_mask) as usize * 16 + 8,
            );
            head.store(h + 1, Ordering::Release);
            r
        }
    }
}

// ---- records ----

/// One record of the sensor's ring (`struct ev`).
#[derive(Debug, Clone)]
struct Record {
    kind: u16,
    run: u64,
    birth: u64,
    pbirth: u64,
    pidfs: u64,
    dev: u64,
    ino: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    cgid: u64,
    /// The task's thread ID in the initial PID namespace.
    pid: u32,
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(d[at..at + 8].try_into().expect("8 bytes"))
}

fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(d[at..at + 4].try_into().expect("4 bytes"))
}

fn decode(d: &[u8]) -> Record {
    assert!(d.len() >= 152, "a record of {} bytes", d.len());
    assert_eq!(u32_at(d, 0), 0x5050_5345, "magic");
    Record {
        kind: u16::from_ne_bytes(d[4..6].try_into().expect("kind")),
        run: u64_at(d, 16),
        birth: u64_at(d, 40),
        pbirth: u64_at(d, 48),
        pidfs: u64_at(d, 56),
        dev: u64_at(d, 64),
        ino: u64_at(d, 72),
        a1: u64_at(d, 88),
        a2: u64_at(d, 96),
        a3: u64_at(d, 104),
        cgid: u64_at(d, 112),
        pid: u32_at(d, 120),
    }
}

/// The ring, drained on a thread of its own while the workload runs: a storm
/// writes more than the 16 MiB ring holds.
struct Drain {
    stop: Arc<AtomicBool>,
    thread: std::thread::JoinHandle<Vec<Record>>,
}

impl Drain {
    fn start(sensor: &mut Sensor) -> Self {
        let epoch = sensor.epoch();
        let map = sensor.ebpf_mut().take_map("rb").expect("the ring");
        let mut rb: RingBuf<MapData> = RingBuf::try_from(map).expect("a ring buffer");
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut out = Vec::new();
            loop {
                let last = flag.load(Ordering::Acquire);
                while let Some(item) = rb.next() {
                    let r = decode(&item);
                    let e = u64_at(&item, 8);
                    assert_eq!(e, epoch, "a record of another epoch: {r:?}");
                    out.push(r);
                }
                if last {
                    return out;
                }
                let mut pfd = libc::pollfd {
                    fd: rb.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: polling one live pollfd.
                unsafe { libc::poll(&raw mut pfd, 1, 5) };
            }
        });
        Self { stop, thread }
    }

    fn finish(self) -> Vec<Record> {
        self.stop.store(true, Ordering::Release);
        self.thread.join().expect("the drain thread")
    }
}

// ---- the test's side: a sensor, cgroups, groups ----

/// A sensor loaded with its pins in a directory of the case's.
struct Loaded {
    sensor: Sensor,
    dir: PathBuf,
}

impl Drop for Loaded {
    fn drop(&mut self) {
        playpen::observer::load::remove_pins(&self.dir);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn load(object: &[u8], name: &str) -> Loaded {
    let dir = PathBuf::from(format!("/sys/fs/bpf/playpen-corpus-{name}"));
    let sensor = Sensor::load_object(object, &dir).unwrap_or_else(|e| panic!("load: {e}"));
    Loaded { sensor, dir }
}

/// A cgroup of the test's, emptied and removed when dropped.
struct Cg(PathBuf);

impl Cg {
    fn new(name: &str) -> Self {
        let path = PathBuf::from(format!("/sys/fs/cgroup/corpus-{name}"));
        if path.exists() {
            Self(path.clone()).kill_all();
            let _ = std::fs::remove_dir(&path);
        }
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    fn id(&self) -> u64 {
        std::fs::metadata(&self.0).expect("stat a cgroup").ino()
    }

    /// Moves the process `pid` here; panics on failure.
    fn take(&self, pid: libc::pid_t) {
        std::fs::write(self.0.join("cgroup.procs"), pid.to_string())
            .unwrap_or_else(|e| panic!("move {pid} to {}: {e}", self.0.display()));
    }

    fn kill_all(&self) {
        let _ = std::fs::write(self.0.join("cgroup.kill"), "1");
        let until = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(self.0.join("cgroup.events"))
            .is_ok_and(|t| t.contains("populated 1"))
            && Instant::now() < until
        {
            reap();
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Cg {
    fn drop(&mut self) {
        self.kill_all();
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// One group: a root forked from the test, parked until [`Group::go`], then
/// exec'd as the driver.
struct Group {
    run: u64,
    pid: libc::pid_t,
    pidfd: OwnedFd,
    pidfs: u64,
    go: OwnedFd,
    report: OwnedFd,
    enrolled: Option<Enrolled>,
}

impl Group {
    fn go(&self) {
        assert_eq!(nix::unistd::write(&self.go, b"g").expect("a go byte"), 1);
    }

    /// The next report, within `secs` seconds.
    fn wait(&self, secs: u64) -> (u64, u64) {
        self.poll_report(secs)
            .unwrap_or_else(|| panic!("no report from the root {} within {secs} s", self.pid))
    }

    fn poll_report(&self, secs: u64) -> Option<(u64, u64)> {
        let mut pfd = libc::pollfd {
            fd: self.report.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = i32::try_from(secs * 1000).unwrap_or(i32::MAX);
        // SAFETY: polling one live pollfd.
        if unsafe { libc::poll(&raw mut pfd, 1, ms) } <= 0 {
            return None;
        }
        let mut m = [0_u64; 2];
        let got = nix::unistd::read(
            &self.report,
            // SAFETY: a view of the array as its 16 bytes.
            unsafe { std::slice::from_raw_parts_mut(m.as_mut_ptr().cast::<u8>(), 16) },
        )
        .expect("read a report");
        assert_eq!(
            got, 16,
            "a report of {got} bytes: the root {} ended",
            self.pid
        );
        Some(m.into())
    }

    /// Waits for the root to exit; returns its status.
    fn reap(&self, secs: u64) -> i32 {
        let deadline = Instant::now() + Duration::from_secs(secs);
        loop {
            let mut status = 0;
            // SAFETY: reaping our own child without blocking.
            let r = unsafe { libc::waitpid(self.pid, &raw mut status, libc::WNOHANG) };
            if r == self.pid {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "the root {} did not end within {secs} s",
                self.pid
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// The root of a group, in the data the analysis takes.
#[derive(Clone, Debug)]
struct RootInfo {
    run: u64,
    pidfs: u64,
}

/// One line of the truth file.
#[derive(Clone, Debug)]
struct Line {
    k: char,
    kv: BTreeMap<String, String>,
}

impl Line {
    fn get(&self, k: &str) -> &str {
        self.kv.get(k).map_or("", String::as_str)
    }

    fn u(&self, k: &str) -> u64 {
        self.get(k).parse().unwrap_or(0)
    }

    fn i(&self, k: &str) -> i64 {
        self.get(k).parse().unwrap_or(0)
    }
}

fn parse_truth(text: &str) -> Vec<Line> {
    text.lines()
        .filter(|l| l.len() > 2 && l.as_bytes()[1] == b' ')
        .map(|l| Line {
            k: char::from(l.as_bytes()[0]),
            kv: l[2..]
                .split(' ')
                .filter_map(|t| t.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        })
        .collect()
}

/// Everything the analysis takes: the groups' roots, the truth, the
/// sensor's records, each run's counters at the end, and the second stage's
/// recursion misses during the case.
#[derive(Clone)]
struct Data {
    roots: Vec<RootInfo>,
    truth: Vec<Line>,
    records: Vec<Record>,
    counters: BTreeMap<u64, RunCounters>,
    misses: u64,
    /// `sched_process_exit`'s recursion misses during the case: a task
    /// whose second stage and exit were both skipped has an incident
    /// without its pidfs inode.
    exit_misses: u64,
    /// The initial PID namespace's ID, in which a record's PID is.
    init_pidns: u64,
    /// The second stage was skipped on purpose (the test build's
    /// `T_SKIP_STAGE2`), so no recursion miss accounts for it.
    skips_forced: bool,
    /// The marker directory's files, and their device.
    mark_inos: BTreeSet<u64>,
    mark_dev: u64,
}

/// One case's sensor, ring drain, truth file and marker directory.
struct Bench {
    loaded: Loaded,
    origins: Origins,
    drain: Option<Drain>,
    dir: PathBuf,
    truth: std::fs::File,
    misses0: (u64, u64),
    roots: Vec<RootInfo>,
}

/// The recursion misses of the second stage (`task_newtask`) and of
/// `sched_process_exit`; also checks that a miss of either counts as loss
/// (14.22).
fn origin_misses(sensor: &Sensor) -> (u64, u64) {
    let all = sensor
        .recursion_misses()
        .unwrap_or_else(|e| panic!("recursion misses: {e}"));
    for name in ["task_newtask", "sched_process_exit"] {
        let m = all
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("{name} is not among the programs whose misses are read"));
        assert!(m.is_loss(), "a miss of {name} is not loss");
    }
    let of = |name: &str| all.iter().find(|m| m.name == name).map_or(0, |m| m.misses);
    (of("task_newtask"), of("sched_process_exit"))
}

impl Bench {
    fn new(object: &[u8], name: &str) -> Self {
        let mut loaded = load(object, name);
        let origins = Origins::of(&loaded.sensor).unwrap_or_else(|e| panic!("origins: {e}"));
        let misses0 = origin_misses(&loaded.sensor);
        let drain = Some(Drain::start(&mut loaded.sensor));
        let dir = PathBuf::from(format!("/tmp/corpus/{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("mark")).expect("the marker directory");
        std::fs::set_permissions(
            dir.join("mark"),
            std::os::unix::fs::PermissionsExt::from_mode(0o1777),
        )
        .expect("chmod the marker directory");
        let truth = std::fs::OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(dir.join("truth.log"))
            .expect("the truth file");
        Self {
            loaded,
            origins,
            drain,
            dir,
            truth,
            misses0,
            roots: Vec::new(),
        }
    }

    fn sensor(&self) -> &Sensor {
        &self.loaded.sensor
    }

    /// Forks a parked root in `cg` that will exec the driver with `args`,
    /// and enrolls it in `run` unless `run` is 0 (a control) or `enroll` is
    /// false (the case enrolls it later).
    fn group(
        &mut self,
        run: u64,
        cg: &Cg,
        args: &[&str],
        extra: Option<i32>,
        enroll: bool,
    ) -> Group {
        let exe = std::env::current_exe().expect("this binary");
        let path = CString::new(exe.into_os_string().into_encoded_bytes()).expect("a path");
        let mut words: Vec<CString> = vec![CString::new("driver").expect("argv0")];
        words.extend(args.iter().map(|a| CString::new(*a).expect("an argument")));
        let mut word_ptrs: Vec<*const libc::c_char> = words.iter().map(|a| a.as_ptr()).collect();
        word_ptrs.push(std::ptr::null());
        let env: Vec<CString> = [
            format!("{DRIVER_ENV}=1"),
            format!("CORPUS_RUN={run}"),
            format!("CORPUS_MARK={}", self.dir.join("mark").display()),
            "PATH=/usr/bin".to_owned(),
        ]
        .into_iter()
        .map(|e| CString::new(e).expect("an environment entry"))
        .collect();
        let mut envp: Vec<*const libc::c_char> = env.iter().map(|e| e.as_ptr()).collect();
        envp.push(std::ptr::null());
        let (go_r, go_w) = pipe();
        let (rep_r, rep_w) = pipe();
        let truth = self.truth.as_raw_fd();
        let extra = extra.unwrap_or(-1);
        // SAFETY: the child only moves descriptors, waits on the go pipe and
        // execs: async-signal-safe calls, in a process that has threads.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: descriptor operations, a read and execve in the child.
            unsafe {
                // The test's 0 to 2 are open, so every pipe end is above 2,
                // and the extra descriptor is moved first, above the rest.
                let ex = if extra >= 0 {
                    libc::fcntl(extra, libc::F_DUPFD, 100)
                } else {
                    -1
                };
                libc::dup2(truth, TRUTH_FD);
                libc::dup2(rep_w, REPORT_FD);
                libc::dup2(go_r, GO_FD);
                if ex >= 0 {
                    libc::dup2(ex, EXTRA_FD);
                }
                libc::syscall(libc::SYS_close_range, 7_u32, u32::MAX, 0_u32);
                let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
                libc::dup2(null, 0);
                libc::dup2(null, 1);
                let mut b = 0_u8;
                if libc::read(GO_FD, std::ptr::from_mut(&mut b).cast(), 1) != 1 {
                    libc::_exit(97);
                }
                libc::execve(path.as_ptr(), word_ptrs.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
        }
        // SAFETY: closing the child's ends in the test.
        unsafe {
            libc::close(go_r);
            libc::close(rep_w);
        }
        cg.take(pid);
        let fd = pidfd(pid, 0).expect("the root's pidfd");
        let pidfs = inode(&fd);
        let enrolled = (run > 0 && enroll).then(|| {
            self.origins
                .enroll(run, fd.as_fd())
                .unwrap_or_else(|e| panic!("enroll run {run}: {e}"))
        });
        self.roots.push(RootInfo { run, pidfs });
        Group {
            run,
            pid,
            pidfd: fd,
            pidfs,
            go: owned(go_w),
            report: owned(rep_r),
            enrolled,
        }
    }

    /// Waits for each root to exit 0 and for each run's live count to reach
    /// 0, then takes the ring's last records, the truth and the counters.
    fn finish(mut self, groups: Vec<Group>, secs: u64) -> (Data, Self) {
        for g in &groups {
            let status = g.reap(secs);
            assert_eq!(status, 0, "the root of run {} exited {status:#x}", g.run);
        }
        let runs: BTreeSet<u64> = self
            .roots
            .iter()
            .map(|r| r.run)
            .filter(|&r| r > 0)
            .collect();
        let deadline = Instant::now() + Duration::from_secs(60);
        for &run in &runs {
            while self.origins.counters(run).map_or(true, |c| c.live != 0) {
                reap();
                assert!(
                    Instant::now() < deadline,
                    "run {run}'s live count is {:?} 60 s after its root ended",
                    self.origins.counters(run)
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let counters: BTreeMap<u64, RunCounters> = runs
            .iter()
            .map(|&r| (r, self.origins.counters(r).expect("counters")))
            .collect();
        for g in groups {
            if let Some(e) = g.enrolled {
                self.origins
                    .release(e)
                    .unwrap_or_else(|e| panic!("release: {:?}", e.error));
            }
        }
        let records = self.drain.take().expect("the drain").finish();
        let (nt, ex) = origin_misses(self.sensor());
        let init_pidns =
            std::fs::File::open("/proc/1/ns/pid").map_or(0, |f| ns_id_of(f.as_raw_fd()));
        let text = std::fs::read_to_string(self.dir.join("truth.log")).expect("the truth");
        let mark_dev = std::fs::metadata(self.dir.join("mark"))
            .expect("stat")
            .dev();
        let mark_inos = std::fs::read_dir(self.dir.join("mark"))
            .expect("the marker directory")
            .filter_map(|e| Some(e.ok()?.metadata().ok()?.ino()))
            .collect();
        let data = Data {
            roots: self.roots.clone(),
            truth: parse_truth(&text),
            records,
            counters,
            misses: nt - self.misses0.0,
            exit_misses: ex - self.misses0.1,
            init_pidns,
            skips_forced: false,
            mark_inos,
            mark_dev,
        };
        (data, self)
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        if let Some(d) = self.drain.take() {
            let _ = d.finish();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- the analysis ----

/// What the analysis checked.
#[derive(Default, Debug, Clone)]
struct Tally {
    run_tasks: usize,
    control_tasks: usize,
    staged: usize,
    unstaged: usize,
    /// Incidents named by their PID, their pidfs inode lost with a skipped
    /// `sched_process_exit`.
    unstaged_by_pid: usize,
    lineage: usize,
    marks: usize,
}

/// A task of the truth.
struct Task<'a> {
    line: &'a Line,
    /// The pidfs inode whose task created this one: the truth's creator,
    /// through any non-leader exec before the line was written.
    parent: u64,
}

type ByPidfs<'a> = BTreeMap<u64, Vec<&'a Record>>;

/// The task records by pidfs inode: second-stage records, and incidents.
/// An incident whose pidfs inode is 0 (the task's exit program was skipped
/// as well as its second stage) is put under the pidfs inode of the one
/// task of the truth with its PID, in the initial PID namespace; the third
/// value maps each of those incidents to the pidfs inode it was put under.
fn task_records(d: &Data) -> (ByPidfs<'_>, ByPidfs<'_>, BTreeMap<*const Record, u64>) {
    let mut newtask: ByPidfs<'_> = BTreeMap::new();
    let mut unstaged: ByPidfs<'_> = BTreeMap::new();
    let mut by_pid = BTreeMap::new();
    let mut tids: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for l in &d.truth {
        let ns = l.u("pidns");
        if l.k == 'T' && (ns == 0 || ns == d.init_pidns) {
            tids.entry(l.u("tid")).or_default().insert(l.u("pidfs"));
        }
    }
    for r in &d.records {
        match r.kind {
            K_TASK_NEW => newtask.entry(r.pidfs).or_default().push(r),
            K_TASK_UNSTAGED if r.pidfs != 0 => unstaged.entry(r.pidfs).or_default().push(r),
            K_TASK_UNSTAGED => {
                if let Some([p]) = tids
                    .get(&u64::from(r.pid))
                    .map(|s| s.iter().copied().collect::<Vec<_>>())
                    .as_deref()
                {
                    unstaged.entry(*p).or_default().push(r);
                    by_pid.insert(std::ptr::from_ref(r), *p);
                }
            }
            _ => {}
        }
    }
    (newtask, unstaged, by_pid)
}

/// S06's checks of one case against its truth; returns every failure, each
/// beginning with its class.
#[allow(clippy::too_many_lines, reason = "S06's checks, one after another")]
fn analyze(d: &Data) -> (Vec<String>, Tally) {
    let mut bad = Vec::new();
    let mut t = Tally::default();
    let roots: BTreeMap<u64, &RootInfo> = d.roots.iter().map(|r| (r.pidfs, r)).collect();
    let runs: BTreeSet<u64> = d.roots.iter().map(|r| r.run).filter(|&r| r > 0).collect();
    let (newtask, unstaged, by_pid) = task_records(d);
    t.unstaged_by_pid = by_pid.len();
    // Each incident that lost its pidfs inode needs a skipped exit of its
    // own: the count must cover them (the count is the program's, so it
    // cannot say which task missed).
    if by_pid.len() as u64 > d.exit_misses {
        bad.push(format!(
            "identity: {} incidents without a pidfs inode, and sched_process_exit counted {} misses",
            by_pid.len(),
            d.exit_misses
        ));
    }
    // The truth, in the order it was written: a non-leader exec (`X`) makes
    // the leader's pidfs inode the exec'ing thread's from then on.
    let mut carrier: BTreeMap<u64, u64> = BTreeMap::new();
    let mut tasks: BTreeMap<u64, Task<'_>> = BTreeMap::new();
    let mut marks: Vec<(&Line, u64)> = Vec::new();
    for l in &d.truth {
        let via = |c: &BTreeMap<u64, u64>, p: u64| c.get(&p).copied().unwrap_or(p);
        match l.k {
            'E' => bad.push(format!("driver: a step failed: {:?}", l.kv)),
            'X' => {
                let was = via(&carrier, l.u("was"));
                carrier.insert(l.u("now"), was);
            }
            'T' | 'P' => {
                let p = if l.k == 'T' {
                    l.u("pidfs")
                } else {
                    l.u("child")
                };
                if p == 0 {
                    bad.push(format!("driver: a task without a pidfs inode: {:?}", l.kv));
                    continue;
                }
                if let Some(r) = roots.get(&p) {
                    if i64::try_from(r.run).ok() != Some(l.i("run")) {
                        bad.push(format!(
                            "truth: the root {p} of run {} says {:?}",
                            r.run, l.kv
                        ));
                    }
                    continue;
                }
                if let Some(prev) = tasks.get(&p) {
                    if prev.line.get("run") != l.get("run")
                        || prev.line.u("creator") != l.u("creator")
                    {
                        bad.push(format!(
                            "truth: two lines for pidfs {p} disagree: {:?} and {:?}",
                            prev.line.kv, l.kv
                        ));
                    }
                    continue;
                }
                let parent = via(&carrier, l.u("creator"));
                tasks.insert(p, Task { line: l, parent });
            }
            'M' => marks.push((l, via(&carrier, l.u("pidfs")))),
            _ => {}
        }
    }
    let birth = |p: u64| -> Option<u64> {
        if let Some(r) = roots.get(&p) {
            return (r.run > 0).then_some(ROOT_BIRTH | p);
        }
        match (
            newtask.get(&p).map(Vec::as_slice),
            unstaged.get(&p).map(Vec::as_slice),
        ) {
            (Some([r]), None) | (None, Some([r])) => Some(r.birth),
            _ => None,
        }
    };
    let mut births: BTreeMap<u64, u64> = BTreeMap::new();
    for (&p, task) in &tasks {
        let l = task.line;
        // A child of the enrollment race (run -1) may have been forked
        // before its root was enrolled: whether it should carry the run is
        // its case's to judge. One that carries it is checked as any run task.
        let race = l.i("run") < 0;
        let run = if race { l.i("grun") } else { l.i("run") };
        let role = l.get("role");
        if run == 0 {
            t.control_tasks += 1;
            let linked = unstaged
                .get(&p)
                .into_iter()
                .flatten()
                .filter(|r| by_pid.contains_key(&std::ptr::from_ref(**r)));
            for r in d
                .records
                .iter()
                .filter(|r| r.pidfs == p)
                .chain(linked.copied())
            {
                bad.push(format!(
                    "false attribution: the control's {role} {p} has the record {r:?}"
                ));
            }
            continue;
        }
        let run = run.unsigned_abs();
        let nt = newtask.get(&p).map_or(&[][..], Vec::as_slice);
        let un = unstaged.get(&p).map_or(&[][..], Vec::as_slice);
        if race && nt.is_empty() && un.is_empty() {
            continue;
        }
        t.run_tasks += 1;
        let r = match (nt, un) {
            ([r], []) => {
                t.staged += 1;
                *r
            }
            ([], [r]) => {
                t.unstaged += 1;
                *r
            }
            ([], []) => {
                bad.push(format!(
                    "missing origin: run {run}'s {role} {p} has no second-stage record and no incident"
                ));
                continue;
            }
            _ => {
                bad.push(format!(
                    "identity: run {run}'s {role} {p} has {} second-stage records and {} incidents",
                    nt.len(),
                    un.len()
                ));
                continue;
            }
        };
        if r.run != run {
            bad.push(format!(
                "false attribution: run {run}'s {role} {p} is recorded in run {}",
                r.run
            ));
        }
        if r.kind == K_TASK_NEW {
            if l.u("creator") != 0 && r.a2 != l.u("creator") {
                bad.push(format!(
                    "creator: run {run}'s {role} {p} names creator {}, the truth {}",
                    r.a2,
                    l.u("creator")
                ));
            }
            if l.u("pidns") != 0 && (r.a3 != l.u("pidns") || r.dev != l.u("tid")) {
                bad.push(format!(
                    "pid namespace: run {run}'s {role} {p} recorded namespace {} PID {}, the truth {} PID {}",
                    r.a3,
                    r.dev,
                    l.u("pidns"),
                    l.u("tid")
                ));
            }
            if l.u("cg") != 0 && r.cgid != l.u("cg") {
                bad.push(format!(
                    "cgroup: run {run}'s {role} {p} recorded cgroup {}, the truth {}",
                    r.cgid,
                    l.u("cg")
                ));
            }
        }
        match birth(task.parent) {
            Some(b) if b == r.pbirth => t.lineage += 1,
            Some(b) => bad.push(format!(
                "lineage: run {run}'s {role} {p} has parent birth {}, its creator {} carried {b}",
                r.pbirth, task.parent
            )),
            None => bad.push(format!(
                "lineage: run {run}'s {role} {p}: its creator {} has no birth in the records",
                task.parent
            )),
        }
        if let Some(q) = births.insert(r.birth, p) {
            bad.push(format!("identity: birth {} on pidfs {q} and {p}", r.birth));
        }
    }
    let writes: Vec<&Record> = d
        .records
        .iter()
        .filter(|r| r.kind == K_VFS_WRITE && r.dev == d.mark_dev && d.mark_inos.contains(&r.ino))
        .collect();
    let mut marked: BTreeSet<u64> = BTreeSet::new();
    for (m, writer) in &marks {
        t.marks += 1;
        marked.insert(m.u("ino"));
        let recs: Vec<&&Record> = writes.iter().filter(|r| r.ino == m.u("ino")).collect();
        let run = m.i("run");
        let role = m.get("role");
        if run == 0 {
            for r in recs {
                bad.push(format!(
                    "false attribution: the control's {role} marker has {r:?}"
                ));
            }
            continue;
        }
        let [r] = recs.as_slice() else {
            bad.push(format!(
                "missing origin: run {run}'s {role} marker {} has {} write records",
                m.u("ino"),
                recs.len()
            ));
            continue;
        };
        if i64::try_from(r.run).ok() != Some(run) {
            bad.push(format!(
                "false attribution: run {run}'s {role} marker is recorded in run {}",
                r.run
            ));
        }
        match birth(*writer) {
            Some(b) if b == r.birth => {}
            Some(b) => bad.push(format!(
                "writer: run {run}'s {role} marker was written by birth {}, the writer {writer} carried {b}",
                r.birth
            )),
            None => bad.push(format!(
                "writer: run {run}'s {role} marker: its writer {writer} has no birth in the records"
            )),
        }
        if m.u("cg") != 0 && r.cgid != m.u("cg") {
            bad.push(format!(
                "cgroup: run {run}'s {role} marker recorded cgroup {}, the truth {}",
                r.cgid,
                m.u("cg")
            ));
        }
    }
    // Every file in the marker directory has its truth line: a marker no
    // line names (its writer died before writing it, say) is not checked
    // by anything else when it has no record either (review F6).
    for ino in d.mark_inos.difference(&marked) {
        bad.push(format!(
            "unexplained: the marker file {ino} has no truth line"
        ));
    }
    // Every record of a run is the truth's: an io_uring worker too, which
    // its driver lists in the truth by its own pidfs inode (review
    // th-1rbptg: a name and a thread group are no identity).
    for r in d.records.iter().filter(|r| r.run > 0) {
        if let Some(p) = by_pid.get(&std::ptr::from_ref(r)) {
            // The task it was linked to by PID is checked above; its run
            // must be the record's.
            let line = tasks.get(p).map(|t| t.line);
            let run = line.map(|l| {
                if l.i("run") < 0 {
                    l.i("grun")
                } else {
                    l.i("run")
                }
            });
            if run != i64::try_from(r.run).ok() {
                bad.push(format!(
                    "false attribution: {r:?}, linked by PID to the task {p} of run {run:?}"
                ));
            }
            continue;
        }
        if !runs.contains(&r.run) {
            bad.push(format!(
                "false attribution: a record of run {}, not this case's: {r:?}",
                r.run
            ));
            continue;
        }
        if !matches!(r.kind, K_TASK_NEW | K_TASK_UNSTAGED) {
            continue;
        }
        if let Some(task) = tasks.get(&r.pidfs) {
            let run = task.line.i("run");
            if run < 0 && task.line.u("grun") != r.run {
                bad.push(format!(
                    "false attribution: {r:?} names a task of group {}",
                    task.line.get("grun")
                ));
            }
            continue;
        }
        bad.push(format!("unexplained: no task of the truth is {r:?}"));
    }
    for r in &writes {
        if r.run > 0 && !marked.contains(&r.ino) {
            bad.push(format!(
                "unexplained: a write no marker of the truth explains: {r:?}"
            ));
        }
    }
    // The counters agree with the records.
    for &run in &runs {
        let c = d.counters.get(&run).copied().unwrap_or_default();
        let refused = d
            .records
            .iter()
            .filter(|r| r.kind == K_TASK_REFUSED && r.run == run)
            .count() as u64;
        if refused != c.refuse_storage + c.loss_insert {
            bad.push(format!(
                "counters: run {run} has {refused} refusal records, its counters {} storage and {} lineage",
                c.refuse_storage, c.loss_insert
            ));
        }
        let attempts = d
            .truth
            .iter()
            .filter(|l| l.k == 'A' && l.u("run") == run)
            .filter(|l| {
                (l.get("what") == "fork" && l.i("errno") == i64::from(libc::ENOMEM))
                    || (l.get("what") == "thread" && l.i("errno") == i64::from(libc::EAGAIN))
            })
            .count() as u64;
        if attempts > 0 && attempts != refused {
            bad.push(format!(
                "counters: run {run} had {attempts} task creations refused, {refused} refusal records"
            ));
        }
        let incidents = d
            .records
            .iter()
            .filter(|r| r.kind == K_TASK_UNSTAGED && r.run == run)
            .count() as u64;
        if incidents != c.stage2_missed {
            bad.push(format!(
                "counters: run {run} has {incidents} incidents, its count of missed second stages {}",
                c.stage2_missed
            ));
        }
        if c.loss_reserve != 0 {
            bad.push(format!("loss: run {run} lost {} records", c.loss_reserve));
        }
        if c.live != 0 {
            bad.push(format!(
                "counters: run {run} still counts {} live tasks",
                c.live
            ));
        }
    }
    let skipped = d
        .records
        .iter()
        .filter(|r| r.kind == K_TASK_UNSTAGED)
        .count() as u64;
    if skipped > d.misses && !d.skips_forced {
        bad.push(format!(
            "counters: {skipped} second stages missed, the program counted {} recursion misses",
            d.misses
        ));
    }
    (bad, t)
}

/// Runs the analysis, prints it, and fails the case on any failure.
fn check(name: &str, d: &Data) -> Tally {
    let (bad, t) = analyze(d);
    println!(
        "{name}: {} records, {} truth lines, recursion misses: second stage {} exit {}; run tasks {} ({} with their second stage, {} by incident, of which {} named by PID), lineage checked {}, control tasks {}, markers {}",
        d.records.len(),
        d.truth.len(),
        d.misses,
        d.exit_misses,
        t.run_tasks,
        t.staged,
        t.unstaged,
        t.unstaged_by_pid,
        t.lineage,
        t.control_tasks,
        t.marks
    );
    for (run, c) in &d.counters {
        println!("{name}: run {run} counters {c:?}");
    }
    for b in bad.iter().take(40) {
        println!("FAIL {b}");
    }
    assert!(
        bad.is_empty(),
        "{name}: {} failures, the first {:?}",
        bad.len(),
        bad.first()
    );
    t
}

fn roles(d: &Data, run: i64, role: &str) -> usize {
    d.truth
        .iter()
        .filter(|l| l.k == 'T' && l.i("run") == run && l.get("role") == role)
        .count()
}

fn info<'a>(d: &'a Data, what: &str) -> Vec<&'a Line> {
    d.truth
        .iter()
        .filter(|l| l.k == 'I' && l.get("what") == what)
        .collect()
}

// ---- the corpus ----

/// Runs `args` as run 1 and the control (run 0) at once, in cgroups of
/// their own, under the released sensor.
fn pair(name: &str, args: &[&str], secs: u64) -> Data {
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let cg1 = Cg::new(&format!("{name}-run"));
    let cg0 = Cg::new(&format!("{name}-ctl"));
    let g1 = b.group(1, &cg1, args, None, true);
    let g0 = b.group(0, &cg0, args, None, true);
    g1.go();
    g0.go();
    let (d, _b) = b.finish(vec![g1, g0], secs);
    d
}

fn storm() {
    let name = "storm";
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let cgs: Vec<Cg> = (0..3).map(|i| Cg::new(&format!("{name}-{i}"))).collect();
    let args = ["storm", "4", "300"];
    let gs: Vec<Group> = [1, 2, 0]
        .into_iter()
        .zip(&cgs)
        .map(|(run, cg)| b.group(run, cg, &args, None, true))
        .collect();
    for g in &gs {
        g.go();
    }
    let (d, _b) = b.finish(gs, 600);
    let t = check(name, &d);
    for run in [1, 2, 0] {
        assert_eq!(roles(&d, run, "leaf"), 1080, "run {run}'s leaves");
        assert_eq!(roles(&d, run, "quick"), 120, "run {run}'s quick children");
    }
    assert_eq!(t.run_tasks, 2 * (4 + 1200), "{t:?}");
    assert_eq!(t.marks, 3 * (1 + 1080), "{t:?}");
}

fn threads() {
    let d = pair("threads", &["threads"], 120);
    let t = check("threads", &d);
    // 8 threads, 16 threads of theirs and one fork, in each group.
    assert_eq!((t.run_tasks, t.control_tasks), (25, 25), "{t:?}");
}

fn nonleader() {
    let d = pair("nonleader", &["nonleader"], 120);
    let t = check("nonleader", &d);
    let xs: Vec<&Line> = d.truth.iter().filter(|l| l.k == 'X').collect();
    assert_eq!(xs.len(), 2, "two non-leader execs");
    for x in xs {
        let root = d
            .roots
            .iter()
            .find(|r| i64::try_from(r.run).ok() == Some(x.i("run")))
            .expect("the group's root");
        assert_eq!(
            x.u("now"),
            root.pidfs,
            "the exec'ing thread takes the leader's pidfs inode"
        );
        assert_ne!(x.u("was"), root.pidfs);
    }
    // In the run, the child made after the exec has the exec'ing thread's
    // birth as its parent's, which only the X line ties to the leader's
    // pidfs inode it names as its creator.
    assert_eq!(t.run_tasks, 2, "{t:?}");
}

fn reparent() {
    // SAFETY: no arguments.
    let me = unsafe { libc::getpid() }.to_string();
    let d = pair("reparent", &["reparent", &me], 120);
    let t = check("reparent", &d);
    // Two middles, two orphans and their two children (review F6).
    assert_eq!((t.run_tasks, t.control_tasks), (6, 6), "{t:?}");
    // Plant: an orphan's child that wrote nothing and left nothing (its
    // line, record, marker line, write and file gone) passes the analysis,
    // and only the count catches it.
    let mut p = d.clone();
    let gone = p
        .truth
        .iter()
        .find(|l| l.k == 'T' && l.i("run") == 1 && l.get("role") == "orphan-child-test")
        .expect("the orphan's child")
        .u("pidfs");
    let ino = p
        .truth
        .iter()
        .find(|l| l.k == 'M' && l.u("pidfs") == gone)
        .expect("its marker")
        .u("ino");
    p.truth.retain(|l| l.u("pidfs") != gone);
    p.records.retain(|r| r.pidfs != gone && r.ino != ino);
    p.mark_inos.remove(&ino);
    let (bad, pt) = analyze(&p);
    assert!(bad.is_empty(), "{bad:?}");
    assert_ne!(
        pt.run_tasks, 6,
        "plant: the count guard catches a vanished task"
    );
    println!(
        "plant a vanished task: analysis clean, run tasks {} of 6, caught by the count",
        pt.run_tasks
    );
    let rp = info(&d, "reparented");
    assert_eq!(rp.len(), 4, "four orphans: {rp:?}");
    for l in rp {
        assert_eq!(
            l.get("ppid"),
            l.get("want"),
            "reparented as intended: {:?}",
            l.kv
        );
    }
    for run in [1, 0] {
        assert_eq!(roles(&d, run, "orphan-child-test"), 1, "run {run}");
    }
}

fn creds() {
    let dir = Path::new("/tmp/corpus-suid");
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("mkdir");
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .expect("chmod");
    let suid = dir.join("driver");
    std::fs::copy(std::env::current_exe().expect("this binary"), &suid).expect("copy the driver");
    std::fs::set_permissions(&suid, std::os::unix::fs::PermissionsExt::from_mode(0o4755))
        .expect("chmod u+s");
    let d = pair("creds", &["creds", suid.to_str().expect("a path")], 120);
    let _ = std::fs::remove_dir_all(dir);
    let t = check("creds", &d);
    // The child that changes its IDs and the thread (review F6).
    assert_eq!((t.run_tasks, t.control_tasks), (2, 2), "{t:?}");
    let s = info(&d, "suid");
    assert_eq!(s.len(), 2, "{s:?}");
    for l in s {
        assert_eq!(
            (l.u("uid"), l.u("euid")),
            (1000, 0),
            "a set-user-ID exec raised euid"
        );
    }
    for l in d
        .truth
        .iter()
        .filter(|l| l.k == 'T' && matches!(l.get("role"), "uid1000" | "cred-thread"))
    {
        assert_eq!(l.u("uid"), 1000, "{:?}", l.kv);
    }
}

fn pidns() {
    let d = pair("pidns", &["pidns"], 120);
    let t = check("pidns", &d);
    assert_eq!((t.run_tasks, t.control_tasks), (4, 4), "{t:?}");
    for l in d
        .truth
        .iter()
        .filter(|l| l.k == 'T' && matches!(l.get("role"), "pidns1" | "pidns2" | "pidns3"))
    {
        assert_ne!(l.u("pidns"), 0, "{:?}", l.kv);
        assert_eq!(l.u("tid"), 1, "PID 1 at each level: {:?}", l.kv);
    }
}

fn cgmove() {
    let name = "cgmove";
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let run_cg = Cg::new(&format!("{name}-run"));
    let ctl_cg = Cg::new(&format!("{name}-ctl"));
    let g1 = b.group(1, &run_cg, &["cgmove"], None, true);
    let g0 = b.group(0, &ctl_cg, &["cgctl"], None, true);
    g1.go();
    g0.go();
    let mut moves: Vec<(u64, u64)> = Vec::new();
    let mut tmp_ids = Vec::new();
    assert_eq!(g1.wait(60).0, 1);
    ctl_cg.take(g1.pid);
    moves.push((run_cg.id(), ctl_cg.id()));
    g1.go();
    assert_eq!(g1.wait(60).0, 2);
    run_cg.take(g1.pid);
    moves.push((ctl_cg.id(), run_cg.id()));
    g1.go();
    for _ in 0..3 {
        assert_eq!(g1.wait(60).0, 3);
        let tmp = Cg::new(&format!("{name}-tmp"));
        tmp_ids.push(tmp.id());
        tmp.take(g1.pid);
        moves.push((run_cg.id(), tmp.id()));
        g1.go();
        assert_eq!(g1.wait(60).0, 4);
        run_cg.take(g1.pid);
        moves.push((tmp.id(), run_cg.id()));
        drop(tmp);
        g1.go();
    }
    let (d, _b) = b.finish(vec![g1, g0], 120);
    let t = check(name, &d);
    // The child forked in the control's cgroup (review F6).
    assert_eq!(t.run_tasks, 1, "{t:?}");
    let ids: BTreeSet<u64> = tmp_ids.iter().copied().collect();
    assert_eq!(
        ids.len(),
        3,
        "a cgroup made again has a new ID: {tmp_ids:?}"
    );
    let recorded: Vec<(u64, u64, u64, u64)> = d
        .records
        .iter()
        .filter(|r| r.kind == K_CGROUP_ATTACH)
        .map(|r| (r.run, r.dev, r.ino, r.a1))
        .collect();
    let want: Vec<(u64, u64, u64, u64)> = moves
        .iter()
        .map(|&(s, t)| (1, s, t, CG_THREADGROUP))
        .collect();
    assert_eq!(
        recorded, want,
        "each move of the run's root, by the test, recorded with its run"
    );
    for r in d.records.iter().filter(|r| r.kind == K_CGROUP_ATTACH) {
        assert_eq!(r.a3 >> 32, 0, "the mover is outside every run: {r:?}");
    }
    let ctl = d
        .truth
        .iter()
        .filter(|l| l.k == 'M' && l.get("role") == "ctl")
        .count();
    assert_eq!(ctl, 100, "the control's markers");
    for role in ["in-ctl-cg", "child-in-ctl"] {
        let m = d
            .truth
            .iter()
            .find(|l| l.k == 'M' && l.get("role") == role)
            .unwrap_or_else(|| panic!("no {role} marker"));
        assert_eq!(
            m.u("cg"),
            ctl_cg.id(),
            "the run wrote {role} from the control's cgroup"
        );
    }
}

fn nstrans() {
    let d = pair("nstrans", &["nstrans"], 120);
    let t = check("nstrans", &d);
    // The child in new namespaces (also in its user namespace), its child,
    // and the child after setns back.
    assert_eq!((t.run_tasks, t.control_tasks), (3, 3), "{t:?}");
}

fn short() {
    let d = pair("short", &["short", "400"], 300);
    let t = check("short", &d);
    assert_eq!((t.run_tasks, t.control_tasks), (400, 400), "{t:?}");
    let vfork = d
        .truth
        .iter()
        .filter(|l| l.k == 'P' && l.get("role") == "short-vfork")
        .count();
    assert_eq!(
        vfork, 200,
        "a quarter of each group's children were CLONE_VFORK"
    );
}

fn pidreuse() {
    let path = "/proc/sys/kernel/pid_max";
    let was = std::fs::read_to_string(path).expect("pid_max");
    std::fs::write(path, "1000").expect("set pid_max");
    let result = std::panic::catch_unwind(|| pair("pidreuse", &["churn", "1500"], 600));
    std::fs::write(path, was.trim()).expect("restore pid_max");
    let d = result.unwrap_or_else(|e| std::panic::resume_unwind(e));
    let t = check("pidreuse", &d);
    assert_eq!((t.run_tasks, t.control_tasks), (1500, 1500), "{t:?}");
    let mut by_pid: BTreeMap<u64, BTreeSet<i64>> = BTreeMap::new();
    for l in d
        .truth
        .iter()
        .filter(|l| l.k == 'T' && l.get("role") == "churn")
    {
        by_pid.entry(l.u("pid")).or_default().insert(l.i("run"));
    }
    let shared = by_pid.values().filter(|s| s.len() > 1).count();
    let run_pids: BTreeSet<u64> = by_pid
        .iter()
        .filter(|(_, s)| s.contains(&1))
        .map(|(p, _)| *p)
        .collect();
    let naive = d
        .truth
        .iter()
        .filter(|l| l.k == 'T' && l.i("run") == 0 && run_pids.contains(&l.u("pid")))
        .count();
    println!(
        "pidreuse: {} distinct PIDs; {shared} held by a run task and a control task; a PID-keyed origin would have given run 1 {naive} of the control's tasks",
        by_pid.len()
    );
    assert!(
        shared > 100,
        "PIDs were reused across the run and the control"
    );
}

fn live() {
    let name = "live";
    let n: u64 = 20_000;
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let cg = Cg::new(name);
    let g = b.group(1, &cg, &["live", &n.to_string()], None, true);
    g.go();
    let (tag, made) = g.wait(600);
    assert_eq!((tag, made), (10, n), "the root made every child");
    // Every child has written its line.
    let path = b.dir.join("truth.log");
    let deadline = Instant::now() + Duration::from_secs(120);
    let lines = loop {
        let lines = parse_truth(&std::fs::read_to_string(&path).expect("the truth"));
        let held = lines
            .iter()
            .filter(|l| l.k == 'T' && l.get("role") == "live")
            .count();
        if held as u64 == n {
            break lines;
        }
        assert!(
            Instant::now() < deadline,
            "{held} of {n} children wrote their line"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let c = b.origins.counters(1).expect("counters");
    let lineage: HashMap<&MapData, u64, [u64; 3]> =
        HashMap::try_from(b.sensor().ebpf().map("lineage").expect("lineage")).expect("a hash map");
    let entries = lineage
        .iter()
        .filter_map(Result::ok)
        .filter(|(_, v)| v[0] == 1)
        .count();
    // Each live child, looked up by its pidfd now, carries the run.
    let mut without = Vec::new();
    for l in lines
        .iter()
        .filter(|l| l.k == 'T' && l.get("role") == "live")
    {
        let fd = pidfd(i32::try_from(l.u("pid")).unwrap_or(0), 0).expect("a live child's pidfd");
        assert_eq!(inode(&fd), l.u("pidfs"), "the PID is still the child's");
        match b.origins.lookup(fd.as_fd()).expect("lookup") {
            Some(o) if o.run == 1 && o.parent_birth == ROOT_BIRTH | g.pidfs => {}
            o => without.push((l.u("pid"), o)),
        }
    }
    println!(
        "live: {n} children held; live count {}; lineage entries of run 1 {entries}",
        c.live
    );
    for map in ["lineage", "kargs", "origin"] {
        let fd = match b.sensor().ebpf().map(map) {
            Some(aya::maps::Map::HashMap(m) | aya::maps::Map::Unsupported(m)) => {
                m.fd().as_fd().as_raw_fd()
            }
            _ => continue,
        };
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap_or_default();
        let keep: Vec<&str> = info
            .lines()
            .filter(|l| l.starts_with("max_entries") || l.starts_with("memlock"))
            .collect();
        println!("live: map {map}: {}", keep.join(", "));
    }
    assert!(
        without.is_empty(),
        "children without the run's origin: {:?}",
        &without[..without.len().min(10)]
    );
    assert_eq!(c.live, n + 1, "{c:?}");
    assert_eq!(entries as u64, n, "every child in the live-lineage map");
    g.go();
    let (d, _b) = b.finish(vec![g], 600);
    let t = check(name, &d);
    assert_eq!(t.run_tasks as u64, n, "{t:?}");
}

fn setns_pid() {
    let name = "setnspid";
    // A PID namespace made outside the run, held by its init.
    let (r, w) = pipe();
    // SAFETY: the child unshares, forks the namespace's init and waits; it
    // makes only system calls.
    let holder = unsafe { libc::fork() };
    assert!(holder >= 0);
    if holder == 0 {
        // SAFETY: system calls in the child.
        unsafe {
            libc::close(w);
            if libc::unshare(libc::CLONE_NEWPID) != 0 {
                libc::_exit(1);
            }
            let init = libc::fork();
            if init == 0 {
                let mut b = 0_u8;
                while libc::read(r, std::ptr::from_mut(&mut b).cast(), 1) > 0 {}
                libc::_exit(0);
            }
            let mut st = 0;
            libc::waitpid(init, &raw mut st, 0);
            libc::_exit(0);
        }
    }
    // SAFETY: closing our copy of the read end.
    unsafe { libc::close(r) };
    let w = owned(w);
    let deadline = Instant::now() + Duration::from_secs(10);
    let init = loop {
        let kids = std::fs::read_to_string(format!("/proc/{holder}/task/{holder}/children"))
            .unwrap_or_default();
        if let Some(p) = kids.split_whitespace().next() {
            break p.parse::<i32>().expect("a PID");
        }
        assert!(
            Instant::now() < deadline,
            "the namespace's init did not start"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    let ns = std::fs::File::open(format!("/proc/{init}/ns/pid")).expect("the namespace");
    let ns_id = ns_id_of(ns.as_raw_fd());
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let cg = Cg::new(name);
    let g = b.group(1, &cg, &["setnspid"], Some(ns.as_raw_fd()), true);
    g.go();
    let (d, _b) = b.finish(vec![g], 120);
    drop(w);
    // SAFETY: reaping the holder.
    unsafe { libc::waitpid(holder, std::ptr::null_mut(), 0) };
    let t = check(name, &d);
    assert_eq!(t.run_tasks, 3, "{t:?}");
    for role in ["in-joined-ns", "child-in-joined-ns"] {
        let l = d
            .truth
            .iter()
            .find(|l| l.k == 'T' && l.get("role") == role)
            .unwrap_or_else(|| panic!("no {role}"));
        assert_eq!(l.u("pidns"), ns_id, "{role} is in the joined namespace");
        assert!(
            l.u("tid") >= 2,
            "{role} has a PID of that namespace: {:?}",
            l.kv
        );
    }
}

fn forkrace() {
    let name = "forkrace";
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let cg = Cg::new(name);
    // 30,000 children in all: fewer than pid_max (32,768 here), so a PID
    // names one child of the case.
    let rounds = 10_u64;
    let n = 3000_u64;
    let mut gs = Vec::new();
    let mut before: BTreeMap<u64, Option<u64>> = BTreeMap::new();
    for round in 0..rounds {
        let run = round + 1;
        let g = b.group(run, &cg, &["forkrace", &n.to_string()], None, false);
        g.go();
        assert_eq!(g.wait(60).0, 20);
        // Enrolled after a spread of delays into the fork loop. The last
        // fork the root reported before then was made before the
        // enrollment: it and every child before it must carry nothing.
        std::thread::sleep(Duration::from_micros(200 + 300 * round));
        let mut last = None;
        while let Some((tag, seq)) = g.poll_report(0) {
            assert_eq!(tag, 21, "a fork report");
            last = Some(seq);
        }
        before.insert(run, last);
        let e = b
            .origins
            .enroll(run, g.pidfd.as_fd())
            .unwrap_or_else(|e| panic!("enroll: {e}"));
        let mut g = g;
        g.enrolled = Some(e);
        g.go();
        gs.push(g);
    }
    let (d, _b) = b.finish(gs, 600);
    let t = check(name, &d);
    let (bad, judged) = race_failures(&d, &before, n);
    for f in &bad {
        println!("FAIL {f}");
    }
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(
        t.run_tasks, judged.attributed,
        "each child with origin passed the analysis: {t:?}"
    );
    assert!(
        judged.inside >= rounds / 2 && judged.bracketed >= rounds / 2,
        "the enrollment fell inside the fork loop in {}, after a reported fork in {}, of {rounds} rounds",
        judged.inside,
        judged.bracketed
    );
    // The plant the review asked for: a child forked before the enrollment
    // began, given a record of the run (a copy of a later child's with its
    // pidfs inode), fails the race's judgement and the analysis (its birth
    // is then on two tasks).
    let run = (1..=rounds)
        .find(|r| before[r].is_some())
        .expect("a round with a reported fork");
    let early = d
        .truth
        .iter()
        .find(|l| l.k == 'T' && l.get("role") == "race" && l.u("grun") == run && l.u("seq") == 0)
        .expect("the first child")
        .u("pidfs");
    let mut p = d;
    let mut r = p
        .records
        .iter()
        .find(|r| r.kind == K_TASK_NEW && r.run == run)
        .expect("a record of the run")
        .clone();
    r.pidfs = early;
    p.records.push(r);
    let (planted, _) = race_failures(&p, &before, n);
    println!("plant pre-enrollment attribution: {:?}", planted.first());
    assert!(
        planted
            .iter()
            .any(|f| f.contains("before the enrollment began")),
        "{planted:?}"
    );
    let (planted, _) = analyze(&p);
    assert!(
        planted.iter().any(|f| f.starts_with("identity: birth")),
        "{planted:?}"
    );
}

/// What the enrollment race's judgement counted.
#[derive(Default)]
struct Race {
    attributed: usize,
    inside: u64,
    bracketed: u64,
}

/// The enrollment race's judgement of each round: a child carries the run
/// all or nothing (one task record of the run, the root as creator and
/// parent) or nothing at all; the children with origin are every child from
/// the first with origin; every child after the root saw the enrollment has
/// it, and no child the root reported before the test began to enroll it.
fn race_failures(d: &Data, before: &BTreeMap<u64, Option<u64>>, n: u64) -> (Vec<String>, Race) {
    let (newtask, unstaged, _) = task_records(d);
    let mut bad = Vec::new();
    let mut judged = Race::default();
    for (&run, &last) in before {
        let Some(root) = d.roots.iter().find(|r| r.run == run) else {
            bad.push(format!("race: no root of run {run}"));
            continue;
        };
        let Some(seen) = info(d, "enrolled-seen")
            .into_iter()
            .find(|l| l.u("run") == run)
            .map(|l| l.u("seq"))
        else {
            bad.push(format!("race: run {run}'s root did not see its enrollment"));
            continue;
        };
        let kids: Vec<&Line> = d
            .truth
            .iter()
            .filter(|l| l.k == 'T' && l.get("role") == "race" && l.u("grun") == run)
            .collect();
        if kids.len() as u64 != n {
            bad.push(format!(
                "race: run {run} has {} children of {n}",
                kids.len()
            ));
        }
        let mut with = BTreeSet::new();
        for k in &kids {
            let p = k.u("pidfs");
            let seq = k.u("seq");
            let tasks: Vec<&Record> = newtask
                .get(&p)
                .into_iter()
                .chain(unstaged.get(&p))
                .flatten()
                .copied()
                .collect();
            match tasks.as_slice() {
                [] => {
                    if d.records.iter().any(|r| r.pidfs == p) {
                        bad.push(format!(
                            "race: run {run}'s child {seq} has records but no origin"
                        ));
                    }
                }
                [r] => {
                    if r.run != run
                        || r.pbirth != ROOT_BIRTH | root.pidfs
                        || (r.kind == K_TASK_NEW && r.a2 != root.pidfs)
                    {
                        bad.push(format!("race: run {run}'s child {seq} has {r:?}"));
                    }
                    with.insert(seq);
                }
                more => bad.push(format!(
                    "race: run {run}'s child {seq} has {} task records",
                    more.len()
                )),
            }
        }
        let first = with.first().copied().unwrap_or(n);
        judged.attributed += with.len();
        if !(first..n).all(|s| with.contains(&s)) {
            bad.push(format!(
                "race: run {run}: the children with origin are not every child from {first}"
            ));
        }
        if first > seen {
            bad.push(format!(
                "race: run {run}: child {first} was the first with origin, the root saw the enrollment at {seen}"
            ));
        }
        if let Some(k) = last {
            if let Some(&e) = with.iter().find(|&&s| s <= k) {
                bad.push(format!(
                    "race: run {run}: child {e} carries the run, but child {k} was forked before the enrollment began"
                ));
            }
            judged.bracketed += 1;
        }
        println!(
            "forkrace: run {run}: last fork reported before the enrollment {last:?}, first child with origin {first}, enrollment seen by the root at {seen}, of {n}"
        );
        if first > 0 && first < n {
            judged.inside += 1;
        }
    }
    (bad, judged)
}

fn forkmove() {
    let name = "forkmove";
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let a = Cg::new(&format!("{name}-a"));
    let c = Cg::new(&format!("{name}-b"));
    let g = b.group(1, &a, &["forkmove", "1000"], None, true);
    g.go();
    let mut moves = 0_u64;
    let mut at_b = false;
    loop {
        if g.poll_report(0).is_some() {
            break;
        }
        if at_b {
            a.take(g.pid);
        } else {
            c.take(g.pid);
        }
        at_b = !at_b;
        moves += 1;
        assert!(moves < 1_000_000, "the forks did not end");
    }
    let (d, _b) = b.finish(vec![g], 120);
    let t = check(name, &d);
    assert_eq!(t.run_tasks, 1002, "1000 children and the 2 threads: {t:?}");
    let in_a = d
        .truth
        .iter()
        .filter(|l| l.k == 'T' && l.get("role") == "moved-fork" && l.u("cg") == a.id())
        .count();
    let in_b = d
        .truth
        .iter()
        .filter(|l| l.k == 'T' && l.get("role") == "moved-fork" && l.u("cg") == c.id())
        .count();
    println!("forkmove: {moves} moves; children born in a {in_a}, in b {in_b}");
    assert_eq!(
        in_a + in_b,
        1000,
        "every child names one of the two cgroups"
    );
    assert!(in_a > 0 && in_b > 0, "the moves fell among the forks");
    let recorded = d
        .records
        .iter()
        .filter(|r| r.kind == K_CGROUP_ATTACH && r.run == 1)
        .count() as u64;
    assert_eq!(
        recorded, moves,
        "each move of the root recorded with its run"
    );
}

fn iouring() {
    let name = "iouring";
    let mut b = Bench::new(SENSOR_TEST_OBJECT, name);
    let cg = Cg::new(name);
    let g = b.group(1, &cg, &["iouring"], None, true);
    g.go();
    assert_eq!(g.wait(60).0, 40);
    let set = |b: &mut Bench, v: u64| {
        let mut tcfg: Array<&mut MapData, u64> =
            Array::try_from(b.loaded.sensor.ebpf_mut().map_mut("tcfg").expect("tcfg"))
                .expect("tcfg");
        tcfg.set(T_FAIL_STORAGE, &v, 0).expect("set tcfg");
    };
    set(&mut b, u64::try_from(g.pid).unwrap_or(0));
    g.go();
    assert_eq!(g.wait(60).0, 41);
    set(&mut b, 0);
    let mid = b.origins.counters(1).expect("counters");
    g.go();
    let (d, _b) = b.finish(vec![g], 120);
    let t = check(name, &d);
    let bad = iou_failures(&d, &mid);
    assert!(bad.is_empty(), "{bad:?}");
    // Each worker listed after has its own second-stage record in the run
    // (checked by the analysis as a task of the truth).
    assert!(t.run_tasks >= 1, "{t:?}");
    // Plant (review th of round 4): a refused-phase write that completed.
    let mut p = d;
    let i = p
        .truth
        .iter()
        .position(|l| l.k == 'A' && l.get("what") == "iou-refused")
        .expect("a refused write");
    p.truth[i].kv.insert("ret".into(), "1".into());
    let planted = iou_failures(&p, &mid);
    println!("plant a write completed while refused: {planted:?}");
    assert!(!planted.is_empty(), "the plant was not caught");
    // Plant: a record of the written file in another run.
    p.truth[i]
        .kv
        .insert("ret".into(), (-i64::from(libc::ECANCELED)).to_string());
    assert!(iou_failures(&p, &mid).is_empty(), "the plant's base passes");
    let w1 = info(&p, "iou-workers-allowed")[0].clone();
    let mut r = p.records[0].clone();
    r.kind = K_VFS_WRITE;
    r.run = 2;
    r.ino = w1.u("ino");
    r.dev = w1.u("dev");
    p.records.push(r);
    let planted = iou_failures(&p, &mid);
    println!("plant a write of the file in another run: {planted:?}");
    assert!(
        planted.iter().any(|f| f.contains("not the run's")),
        "{planted:?}"
    );
}

/// The `io_uring` case's judgement: while every task the root created was
/// refused, each `IOSQE_ASYNC` write ended `-ECANCELED`, the file stayed
/// empty, no worker was listed and the refusals were counted; after, each
/// write succeeded and a worker was listed (and checked by the analysis).
/// A write that completed while refused would be a worker's without origin.
fn iou_failures(d: &Data, mid: &RunCounters) -> Vec<String> {
    let mut bad = Vec::new();
    let rets = |what: &str| -> Vec<i64> {
        d.truth
            .iter()
            .filter(|l| l.k == 'A' && l.get("what") == what)
            .map(|l| l.i("ret"))
            .collect()
    };
    let refused = rets("iou-refused");
    let allowed = rets("iou-allowed");
    let (Some(w0), Some(w1)) = (
        info(d, "iou-workers-refused").first().copied(),
        info(d, "iou-workers-allowed").first().copied(),
    ) else {
        return vec!["iouring: the driver's worker lists are missing".to_owned()];
    };
    println!(
        "iouring: while refused, results {refused:?}, workers {}, file size {}, refusals {}; after, results {allowed:?}, workers {}",
        w0.u("n"),
        w0.u("size"),
        mid.refuse_storage,
        w1.u("n")
    );
    if refused.len() != 4 || refused.iter().any(|&r| r != -i64::from(libc::ECANCELED)) {
        bad.push(format!(
            "iouring: the writes while refused ended {refused:?}, not -ECANCELED each"
        ));
    }
    if w0.u("size") != 0 {
        bad.push(format!(
            "iouring: {} bytes were written while refused",
            w0.u("size")
        ));
    }
    if w0.u("n") != 0 {
        bad.push(format!(
            "iouring: {} workers existed while refused",
            w0.u("n")
        ));
    }
    if mid.refuse_storage == 0 {
        bad.push(format!(
            "iouring: no worker's creation was refused: {mid:?}"
        ));
    }
    if allowed.len() != 4 || allowed.iter().any(|&r| r != 1) {
        bad.push(format!("iouring: the writes after ended {allowed:?}"));
    }
    if w1.u("n") == 0 {
        bad.push("iouring: no worker was made after".to_owned());
    }
    // The workers' writes: the sensor has no hook on io_uring's write path
    // (io_write calls the file's write_iter, not vfs_write), so they leave
    // no write record, and their attribution is not claimed (14.28;
    // observed-native refuses io_uring). Any record that names the file
    // must still be the run's.
    let (ino, dev) = (w1.u("ino"), w1.u("dev"));
    let named: Vec<&Record> = d
        .records
        .iter()
        .filter(|r| r.ino == ino && r.dev == dev)
        .collect();
    println!("iouring: records naming the written file: {}", named.len());
    for r in named.iter().filter(|r| r.run != 1) {
        bad.push(format!(
            "iouring: a record of the written file is not the run's: {r:?}"
        ));
    }
    bad
}

#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn memcg() {
    let name = "memcg";
    let root = Path::new("/sys/fs/cgroup");
    let ctl = std::fs::read_to_string(root.join("cgroup.subtree_control")).unwrap_or_default();
    if !ctl.split_whitespace().any(|c| c == "memory") {
        std::fs::write(root.join("cgroup.subtree_control"), "+memory").expect("enable memory");
    }
    let own = std::fs::read_to_string("/proc/self/cgroup").expect("own cgroup");
    let own = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .expect("a v2 cgroup")
        .to_owned();
    let mem = Cg::new(&format!("{name}-bpf"));
    // The sensor's maps are made here, so their memory is charged to this
    // cgroup (the map's memory cgroup, kept from its creation).
    // SAFETY: no arguments.
    mem.take(unsafe { libc::getpid() });
    let bench = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Bench::new(SENSOR_OBJECT, name)
    }));
    std::fs::write(format!("/sys/fs/cgroup{own}/cgroup.procs"), "0").expect("move back");
    let mut b = bench.unwrap_or_else(|e| std::panic::resume_unwind(e));
    let current: u64 = std::fs::read_to_string(mem.0.join("memory.current"))
        .expect("memory.current")
        .trim()
        .parse()
        .expect("a number");
    // Room for some hundreds of tasks' storage, then none.
    let limit = current.div_ceil(4096) * 4096 + (256 << 10);
    std::fs::write(mem.0.join("memory.max"), limit.to_string()).expect("set memory.max");
    println!("memcg: the sensor's memory cgroup holds {current} bytes; memory.max {limit}");
    let cg = Cg::new(&format!("{name}-run"));
    let g = b.group(1, &cg, &["memfill", "25000"], None, true);
    g.go();
    let (tag, made) = g.wait(600);
    assert_eq!(tag, 50);
    let events = std::fs::read_to_string(mem.0.join("memory.events")).unwrap_or_default();
    let now = std::fs::read_to_string(mem.0.join("memory.current")).unwrap_or_default();
    println!(
        "memcg: {made} children made before the forks failed; memory.current {}; events {}",
        now.trim(),
        events.replace('\n', " ")
    );
    let truth = parse_truth(&std::fs::read_to_string(b.dir.join("truth.log")).expect("truth"));
    let failed: Vec<&Line> = truth
        .iter()
        .filter(|l| l.k == 'A' && l.i("ret") < 0)
        .collect();
    // While the limit holds, every held child carries the run.
    let mut without = Vec::new();
    let held: Vec<&Line> = truth
        .iter()
        .filter(|l| l.k == 'T' && l.get("role") == "held")
        .collect();
    for l in &held {
        if let Ok(fd) = pidfd(i32::try_from(l.u("pid")).unwrap_or(0), 0) {
            match b.origins.lookup(fd.as_fd()).expect("lookup") {
                Some(o) if o.run == 1 => {}
                o => without.push((l.u("pid"), o)),
            }
        }
    }
    let c = b.origins.counters(1).expect("counters");
    std::fs::write(mem.0.join("memory.max"), "max").expect("lift memory.max");
    g.go();
    let (tag, after) = g.wait(120);
    assert_eq!(tag, 51);
    g.go();
    let (d, _b) = b.finish(vec![g], 600);
    let fails: Vec<String> = failed.iter().map(|l| l.get("errno").to_owned()).collect();
    println!(
        "memcg: failed forks' errnos {fails:?}; counters while held {c:?}; {after} of 20 forks after the limit was lifted"
    );
    assert!(
        without.is_empty(),
        "held children without the run's origin: {without:?}"
    );
    assert!(
        !failed.is_empty(),
        "no fork failed under the memory cgroup's limit ({made} made)"
    );
    assert!(
        made > 0 && held.len() as u64 == made,
        "children were made and held before the limit: {made}, {} lines",
        held.len()
    );
    assert!(
        failed
            .iter()
            .all(|l| l.i("errno") == i64::from(libc::ENOMEM)),
        "the forks failed with ENOMEM: {fails:?}"
    );
    assert_eq!(
        c.refuse_storage,
        failed.len() as u64,
        "each failed fork was the sensor's refusal: {c:?}"
    );
    assert_eq!(after, 20, "forks succeed again once the limit is lifted");
    let reasons: Vec<u64> = d
        .records
        .iter()
        .filter(|r| r.kind == K_TASK_REFUSED)
        .map(|r| r.a1)
        .collect();
    assert_eq!(
        reasons,
        vec![1; failed.len()],
        "each refusal for want of task storage (reason 1)"
    );
    check(name, &d);
}

/// The plants' bed: run 1's children skip the second stage (the test
/// build), and one child's task creations are refused.
fn plantbed() -> Data {
    let name = "plants";
    let mut b = Bench::new(SENSOR_TEST_OBJECT, name);
    let cg1 = Cg::new(&format!("{name}-run"));
    let cg0 = Cg::new(&format!("{name}-ctl"));
    let g1 = b.group(1, &cg1, &["plantbed"], None, true);
    let g0 = b.group(0, &cg0, &["threads"], None, true);
    let set = |b: &mut Bench, k: u32, v: u64| {
        let mut tcfg: Array<&mut MapData, u64> =
            Array::try_from(b.loaded.sensor.ebpf_mut().map_mut("tcfg").expect("tcfg"))
                .expect("tcfg");
        tcfg.set(k, &v, 0).expect("set tcfg");
    };
    set(&mut b, T_SKIP_STAGE2, u64::try_from(g1.pid).unwrap_or(0));
    g1.go();
    g0.go();
    let (tag, refuser) = g1.wait(60);
    assert_eq!(tag, 60);
    set(&mut b, T_FAIL_STORAGE, refuser);
    g1.go();
    let (mut d, _b) = b.finish(vec![g1, g0], 120);
    d.skips_forced = true;
    d
}

#[allow(clippy::too_many_lines, reason = "one plant after another")]
fn plants() {
    let d = plantbed();
    let t = check("plants", &d);
    assert!(t.unstaged >= 7, "the bed's children are incidents: {t:?}");
    let refused = d
        .records
        .iter()
        .filter(|r| r.kind == K_TASK_REFUSED)
        .count();
    assert_eq!(refused, 5, "3 forks and 2 threads refused");
    let caught = |what: &str, p: &Data, class: &str| {
        let (bad, _) = analyze(p);
        println!("plant {what}: {:?}", bad.first());
        assert!(
            bad.iter().any(|b| b.starts_with(class)),
            "plant {what} was not caught as {class}: {bad:?}"
        );
    };
    // P1: the truth says a run task is the control's.
    let mut p = d.clone();
    let i = p
        .truth
        .iter()
        .position(|l| l.k == 'T' && l.get("role") == "bed")
        .expect("a bed task");
    p.truth[i].kv.insert("run".into(), "0".into());
    caught("run task claimed as the control's", &p, "false attribution");
    // P2: a record removed: a marker's write, and a second-stage record.
    let mut p = d.clone();
    let ino = d
        .truth
        .iter()
        .find(|l| l.k == 'M' && l.u("run") == 1)
        .expect("a marker")
        .u("ino");
    p.records
        .retain(|r| !(r.kind == K_VFS_WRITE && r.ino == ino));
    caught("a marker's write removed", &p, "missing origin");
    let mut p = d.clone();
    let i = p
        .records
        .iter()
        .position(|r| r.kind == K_TASK_UNSTAGED)
        .expect("an incident");
    p.records.remove(i);
    caught("an incident removed", &p, "missing origin");
    // P3: a changed parent birth, in an incident and in a second-stage record.
    let mut p = d.clone();
    let i = p
        .records
        .iter()
        .position(|r| r.kind == K_TASK_UNSTAGED)
        .expect("an incident");
    p.records[i].pbirth = 999_999;
    caught("a parent birth changed in an incident", &p, "lineage");
    let thr = pair("plants-threads", &["threads"], 120);
    check("plants-threads", &thr);
    let mut p = thr.clone();
    let i = p
        .records
        .iter()
        .position(|r| r.kind == K_TASK_NEW && r.run == 1)
        .expect("a second-stage record");
    p.records[i].pbirth = p.records[i].birth;
    caught(
        "a parent birth changed in a second-stage record",
        &p,
        "lineage",
    );
    // An incident that lost its pidfs inode (its exit program skipped too)
    // is named by its PID, and only with that program's miss counted:
    // without the miss it is a failure, with it the task is still checked.
    let mut p = d.clone();
    let i = p
        .records
        .iter()
        .position(|r| r.kind == K_TASK_UNSTAGED)
        .expect("an incident");
    p.records[i].pidfs = 0;
    p.exit_misses = 1;
    let (bad, t) = analyze(&p);
    assert!(bad.is_empty() && t.unstaged_by_pid == 1, "{bad:?} {t:?}");
    p.exit_misses = 0;
    caught(
        "an incident without its pidfs inode and no exit miss",
        &p,
        "identity",
    );
    let mut p2 = d.clone();
    p2.records[i].pidfs = 0;
    p2.records[i].pbirth = 999_999;
    p2.exit_misses = 1;
    caught(
        "a parent birth changed in an incident named by PID",
        &p2,
        "lineage",
    );
    // Two incidents without their pidfs inode, one exit miss counted
    // (review th-1hl0i7).
    let mut p2 = d.clone();
    let two: Vec<usize> = p2
        .records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.kind == K_TASK_UNSTAGED)
        .map(|(j, _)| j)
        .take(2)
        .collect();
    assert_eq!(two.len(), 2, "two incidents");
    for &j in &two {
        p2.records[j].pidfs = 0;
    }
    p2.exit_misses = 1;
    caught("two incidents named by PID, one exit miss", &p2, "identity");
    // An incident of run 1 without a pidfs inode whose PID is a control
    // task's (review th-3tr763).
    let mut p2 = d.clone();
    let ctl = p2
        .truth
        .iter()
        .find(|l| l.k == 'T' && l.i("run") == 0 && l.get("role").starts_with("thread"))
        .expect("a control thread")
        .u("tid");
    p2.records[i].pidfs = 0;
    p2.records[i].pid = u32::try_from(ctl).expect("a PID");
    p2.exit_misses = 1;
    caught(
        "a run's incident linked by PID to a control task",
        &p2,
        "false attribution",
    );
    // A task record no truth line names, made to look like an io_uring
    // worker of the run's root (review th-1rbptg).
    let mut p2 = d.clone();
    let mut r = p2
        .records
        .iter()
        .find(|r| r.kind == K_TASK_UNSTAGED && r.run == 1)
        .expect("a record")
        .clone();
    r.kind = K_TASK_NEW;
    r.pidfs = 1;
    r.birth = 999_998;
    p2.records.push(r);
    p2.counters.get_mut(&1).expect("run 1").seq += 1;
    caught("an unexplained worker-like task record", &p2, "unexplained");
    // A marker file with neither its truth line nor its write record
    // (review F6).
    let mut p2 = d.clone();
    let m = p2
        .truth
        .iter()
        .position(|l| l.k == 'M' && l.u("run") == 1)
        .expect("a marker");
    let ino = p2.truth[m].u("ino");
    p2.truth.remove(m);
    p2.records
        .retain(|r| !(r.kind == K_VFS_WRITE && r.ino == ino));
    caught(
        "a marker file with no truth line and no record",
        &p2,
        "unexplained",
    );
    // P4: the refusals not counted.
    let mut p = d;
    for c in p.counters.values_mut() {
        c.refuse_storage = 0;
    }
    caught("refusal counters zeroed", &p, "counters");
    // P5: an incident with no recursion miss to explain it would be a sensor
    // dropping second stages: the bed's are forced by the test build, so its
    // miss count is not checked; the threads run's is.
    let mut p = thr;
    let i = p
        .records
        .iter()
        .position(|r| r.kind == K_TASK_NEW && r.run == 1)
        .expect("a record");
    p.records[i].kind = K_TASK_UNSTAGED;
    p.counters.get_mut(&1).expect("run 1").stage2_missed += 1;
    p.misses = 0;
    caught(
        "a second stage dropped without a recursion miss",
        &p,
        "counters",
    );
}

fn skip_threads() {
    let name = "skipthreads";
    let mut b = Bench::new(SENSOR_SKIP_THREADS_OBJECT, name);
    let cg1 = Cg::new(&format!("{name}-run"));
    let cg0 = Cg::new(&format!("{name}-ctl"));
    let g1 = b.group(1, &cg1, &["threads"], None, true);
    let g0 = b.group(0, &cg0, &["threads"], None, true);
    g1.go();
    g0.go();
    let (d, _b) = b.finish(vec![g1, g0], 120);
    let (bad, _) = analyze(&d);
    for b in bad.iter().take(10) {
        println!("caught: {b}");
    }
    let missing = bad
        .iter()
        .filter(|b| b.starts_with("missing origin"))
        .count();
    assert!(
        missing >= 24,
        "the threads (and their markers) have no origin: {missing} caught: {bad:?}"
    );
    assert!(
        !bad.iter().any(|b| b.starts_with("false attribution")),
        "{bad:#?}"
    );
}

/// IDs that repeat among the `R` lines of each kind: none may (S06's
/// `idreuse`, OBS-03). Also returns how often each kind's nsfs inode
/// numbers repeated, which the kernel allows.
fn id_repeats(d: &Data, n: usize) -> (Vec<String>, BTreeMap<String, usize>) {
    let mut bad = Vec::new();
    let mut ino_repeats = BTreeMap::new();
    for kind in ["cgroup", "uts", "ipc", "net", "pid"] {
        let rs: Vec<&Line> = d
            .truth
            .iter()
            .filter(|l| l.k == 'R' && l.get("kind") == kind)
            .collect();
        let ids: BTreeSet<u64> = rs.iter().map(|l| l.u("id")).collect();
        if rs.len() != n || ids.len() != n || ids.contains(&0) {
            bad.push(format!(
                "identity: {} {kind} made, {} distinct IDs{}",
                rs.len(),
                ids.len(),
                if ids.contains(&0) { ", one 0" } else { "" }
            ));
        }
        let inos: BTreeSet<u64> = rs.iter().map(|l| l.u("ino")).collect();
        ino_repeats.insert(kind.to_owned(), rs.len() - inos.len());
    }
    (bad, ino_repeats)
}

/// S06's identity reuse: 300 cgroups made and removed (by the test), and
/// 300 each of UTS, IPC, network and PID namespaces made and ended by run
/// tasks. No cgroup ID and no namespace ID (`NS_GET_ID`) repeats; the run's
/// 600 children pass the analysis.
fn idreuse() {
    let name = "idreuse";
    let n = 300;
    let mut b = Bench::new(SENSOR_OBJECT, name);
    let cg = Cg::new(name);
    let g = b.group(1, &cg, &["idreuse", &n.to_string()], None, true);
    g.go();
    let lines: Vec<String> = (0..n)
        .map(|_| {
            let c = Cg::new(&format!("{name}-again"));
            format!("R run=0 kind=cgroup id={} ino={}", c.id(), c.id())
        })
        .collect();
    let (mut d, _b) = b.finish(vec![g], 300);
    d.truth.extend(parse_truth(&lines.join("\n")));
    let t = check(name, &d);
    assert_eq!(t.run_tasks, 2 * n, "{t:?}");
    let (bad, ino_repeats) = id_repeats(&d, n);
    println!("idreuse: nsfs inode numbers repeated {ino_repeats:?}");
    assert!(bad.is_empty(), "{bad:?}");
    // Plant: one namespace ID repeated.
    let mut p = d;
    let i = p
        .truth
        .iter()
        .position(|l| l.k == 'R' && l.get("kind") == "net")
        .expect("a net line");
    let first = p
        .truth
        .iter()
        .find(|l| l.k == 'R' && l.get("kind") == "net")
        .expect("a net line")
        .clone();
    let j = p
        .truth
        .iter()
        .rposition(|l| l.k == 'R' && l.get("kind") == "net")
        .expect("a net line");
    assert_ne!(i, j);
    p.truth[j]
        .kv
        .insert("id".into(), first.get("id").to_owned());
    let (planted, _) = id_repeats(&p, n);
    println!("plant a repeated namespace ID: {planted:?}");
    assert!(planted.iter().any(|f| f.contains("net")), "{planted:?}");
}

/// Runs the three-deep write as run 1 alone under `object`.
fn udp6_run(object: &[u8], name: &str) -> Data {
    lo_up();
    let mut b = Bench::new(object, name);
    let cg = Cg::new(name);
    let g = b.group(1, &cg, &["udp6mapped"], None, true);
    g.go();
    let (d, _b) = b.finish(vec![g], 60);
    d
}

/// One run task's `write(2)` on an IPv4-mapped IPv6 UDP socket holds three
/// sessions at once (`vfs_write`, `udpv6_sendmsg`, `udp_sendmsg`). With
/// `kargs` sized for one task three deep, nothing is lost and the outer
/// `udpv6_sendmsg` writes one record naming the IPv4-mapped destination.
/// The plant, sized two deep, loses the innermost session's arguments, and
/// the run's lost records fail the analysis (review F1).
fn udp6_three_deep() {
    let d = udp6_run(SENSOR_KARGS1_OBJECT, "udp6deep");
    check("udp6deep", &d);
    let l = info(&d, "udp6mapped")[0].clone();
    assert_eq!(
        (l.i("w"), l.u("got")),
        (3, 3),
        "the datagram went out and arrived: {:?}",
        l.kv
    );
    let port = l.u("port");
    let recs: Vec<&Record> = d
        .records
        .iter()
        .filter(|r| r.kind == K_UDP6 && r.run == 1)
        .collect();
    println!("udp6deep: {} K_UDP6 records: {recs:?}", recs.len());
    let [r] = recs.as_slice() else {
        panic!("one K_UDP6 record for the write: {recs:?}");
    };
    // a1 and a2: the destination as an IPv6 address (::ffff:127.0.0.1);
    // ino: the header's family (AF_INET) << 16 | its port; a3 the length.
    assert_eq!(
        (r.a1, r.a2, r.ino, r.a3),
        (
            0,
            0xffff_7f00_0001,
            (u64::try_from(libc::AF_INET).unwrap_or(0) << 16) | port,
            3
        ),
        "{r:?}"
    );
    let c = d.counters[&1];
    assert_eq!(c.loss_reserve, 0, "{c:?}");
    // The plant: two sessions a task.
    let p = udp6_run(SENSOR_KARGS1_DEPTH2_OBJECT, "udp6deep2");
    let (bad, _) = analyze(&p);
    println!(
        "plant kargs two deep: {bad:?}; counters {:?}",
        p.counters[&1]
    );
    assert!(bad.iter().any(|f| f.starts_with("loss:")), "{bad:?}");
}

/// Brings the guest's loopback interface up: it boots down.
fn lo_up() {
    // SAFETY: a socket for the interface ioctls, closed below.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(s >= 0, "socket: {}", std::io::Error::last_os_error());
    let s = owned(s);
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(b"lo\0") {
        *d = b.cast_signed();
    }
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write a live ifreq.
    unsafe {
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut ifr),
            0
        );
        ifr.ifr_ifru.ifru_flags |= libc::c_short::try_from(libc::IFF_UP).unwrap_or(1);
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            0
        );
    }
}
