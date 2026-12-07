//! The collector against a loaded sensor: a clean run journals every write
//! and closes clean, and each forced loss or forged record leaves the runs
//! it affects incomplete while an unaffected later run is clean (bn-iei2;
//! docs/sandbox-plan.md 14.14, 14.16). Run as root in a disposable KVM
//! guest booted with `bpf` in its LSM list: `tests/guest/run.sh
//! guest_collect`.
//!
//! These are S08's `ringfull`, `mapfull`, `queue`, `decoder`, `partial`,
//! `recursion` and `counters` tests and S05's replay test. The ground truth
//! is the workload and the kernel, not the collector: each root writes a
//! known number of times to a file whose inode the test took, the forced
//! failure is checked to have happened (the sensor's own counters, the
//! programs' recursion misses, the injector's count), and each run's
//! journal is read back from disk.
//!
//! "Incomplete" is asserted from the journal itself: a `GAP` or `REJECT`
//! record with the expected reason, an `ISOLATE` request, and a `CLOSE`
//! with complete 0. The evaluator (bn-lc3j) is being written in parallel;
//! once it merges, its verdict should replace these marker checks (a
//! follow-up). Green does not prove closure or recovery: bn-2g38 does.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. The tests take turns, each with a sensor of its
//! own, removed at its end.

#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aya::maps::{Array, Map, MapData};
use aya::programs::BtfTracePoint;
use aya::{Btf, Ebpf, EbpfLoader};
use playpen::approval::Approval;
use playpen::observer::collect::{
    self, Collector, Config, Live, Reject, Role, SensorRecord, Source as _, decode_reject,
};
use playpen::observer::evaluate::{Class, evaluate};
use playpen::observer::journal::{self, Closure, Journals, Kind, Record, RunId, Scan};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, Place, PlaceKind,
};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::{Enrolled, Origins, RunCounters};

static RING4K_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_ring4k.bpf.o"));
static LINEAGE16_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_lineage16.bpf.o"));
static SLOW_STAGE2_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_slow_stage2.bpf.o"));
static INJECT_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/inject.bpf.o"));

/// `K_VFS_WRITE`.
const K_VFS_WRITE: u16 = 1;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The verdict class each run of the current test must get from the
/// evaluator, set where the test asserts the run clean or incomplete.
static EXPECTED: Mutex<Vec<(&'static str, RunId, Class)>> = Mutex::new(Vec::new());

fn expect_class(run: &Run, class: Class) {
    let mut e = EXPECTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !e.iter().any(|(_, id, _)| *id == run.id) {
        e.push((run.label, run.id, class));
    }
}

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_collect"
    );
}

fn turn() -> std::sync::MutexGuard<'static, ()> {
    let guard = ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    EXPECTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
    guard
}

/// The run's policy for the evaluator: the workloads write only their
/// files in /run, so the filesystem of /run, as a run filesystem.
fn judge() -> Judge {
    let run_fs = std::fs::metadata("/run").expect("stat /run").dev();
    // The workloads also report on a pipe the test made: the pipe
    // filesystem, granted as the run's too (a test's policy, not a real
    // run's).
    let (r, w) = pipe();
    let pipe_fs = File::from(owned(r)).metadata().expect("stat a pipe").dev();
    drop(owned(w));
    let places = [
        Place {
            path: PathBuf::from("/run"),
            kind: PlaceKind::RunFilesystem,
            access: Access::OWN,
        },
        Place {
            path: PathBuf::from("pipe:"),
            kind: PlaceKind::RunFilesystem,
            access: Access::OWN,
        },
    ];
    let files = Files::bind(&places, |p| {
        Ok(vec![Identity::Superblock(
            if p.path == std::path::Path::new("/run") {
                run_fs
            } else {
                pipe_fs
            },
        )])
    })
    .expect("bind the places");
    let network = Network::new(Approval::new(Vec::new(), None), 4_026_531_840, None)
        .expect("a network authority");
    Judge::new(
        Authorized {
            files,
            network,
            cgroups: Vec::new(),
            spend: std::collections::BTreeSet::new(),
        },
        0,
    )
}

/// Review cr-h2kbc5: ends the collector, then runs the evaluator
/// (bn-lc3j) over every journal it left and checks each run's verdict
/// class against what the test asserted of the run.
fn finish_and_judge(c: Collector, status: &std::path::Path) {
    let dir = c
        .journals()
        .path(RunId(0))
        .parent()
        .expect("the journal directory")
        .to_path_buf();
    c.finish().expect("finish");
    let expected = std::mem::take(
        &mut *EXPECTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    assert!(!expected.is_empty(), "no run was asserted");
    let registered: Vec<RunId> = expected.iter().map(|(_, id, _)| *id).collect();
    let verdicts = evaluate(&dir, status, &registered, |_| Some(judge()));
    for v in &verdicts {
        let line = v.render();
        let label = expected
            .iter()
            .find(|(_, id, _)| *id == v.run)
            .map_or("?", |(l, _, _)| *l);
        show(&format!("{label}: {}", line.trim_end()));
    }
    for (label, id, class) in &expected {
        let v = verdicts
            .iter()
            .find(|v| v.run == *id)
            .unwrap_or_else(|| panic!("{label}: no verdict"));
        assert_eq!(v.class, *class, "{label}: {}", v.render());
    }
}

// ---- the sensor, its removal, the journals ----

/// Removes a test's pins on drop, so its programs detach once the sensor
/// is dropped too.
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

fn load(object: &[u8], name: &str) -> (Sensor, Pins) {
    let dir = PathBuf::from(format!("/sys/fs/bpf/playpen-collect-{name}"));
    let sensor = Sensor::load_object(object, &dir).unwrap_or_else(|e| panic!("{e}"));
    (sensor, Pins(dir))
}

/// The test's journals: in `/out/collect-NAME` (ext4, mode 0700), the
/// status log on `/tiny` (another ext4 disk).
fn journals(name: &str) -> (Journals, PathBuf) {
    let dir = PathBuf::from(format!("/out/collect-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/collect-{name}"));
    std::fs::create_dir(&logs).expect("make the status log's directory");
    let status = logs.join("status.log");
    let cfg = journal::Config::new(dir, status.clone());
    (
        Journals::start(cfg).unwrap_or_else(|e| panic!("start the journals: {e}")),
        status,
    )
}

fn collector(name: &str, sensor: &Sensor, cfg: Config) -> (Collector, PathBuf) {
    let (j, status) = journals(name);
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    (
        Collector::new(sensor.epoch(), j, cfg, &misses).expect("collector"),
        status,
    )
}

fn misses_sum(sensor: &Sensor) -> u64 {
    sensor
        .recursion_misses()
        .unwrap_or_else(|e| panic!("{e}"))
        .iter()
        .map(|m| m.misses)
        .sum()
}

/// The sensor's `rc` map through its pin: the test writes a run's
/// counters as a task of the run would.
fn set_counters(sensor: &Sensor, slot: u32, f: impl FnOnce(&mut RunCounters)) {
    let data = MapData::from_pin(sensor.pin_dir().join("map-rc")).expect("rc pin");
    let mut rc: Array<MapData, RunCounters> =
        Array::try_from(Map::from_map_data(data).expect("rc map")).expect("rc array");
    let mut c = rc.get(&slot, 0).expect("rc[slot]");
    f(&mut c);
    rc.set(slot, &c, 0).expect("write rc[slot]");
}

// ---- workloads ----

/// A workload's ends: its report pipe, the hold pipe the test closes to
/// end it, a second one, and the file it writes.
#[derive(Clone, Copy)]
struct Ctx {
    report: i32,
    hold: i32,
    late: i32,
    file: i32,
}

fn say(c: Ctx, v: u64) {
    // SAFETY: writing 8 bytes from a live value.
    unsafe { libc::write(c.report, std::ptr::from_ref(&v).cast(), 8) };
}

/// Waits, without reading, until `fd` (a pipe's read end) is readable,
/// or, with `hangup`, until its writer is gone. The workloads never read:
/// the sensor records reads, which the evaluator (bn-lc3j) does not judge
/// yet, so a run that read anything could not be clean.
fn wait_fd(fd: i32, hangup: bool) {
    loop {
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd.
        let n = unsafe { libc::poll(&raw mut p, 1, -1) };
        if n < 0 {
            exit(3);
        }
        if p.revents & libc::POLLHUP != 0 || (!hangup && p.revents & libc::POLLIN != 0) {
            return;
        }
        if p.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            exit(3);
        }
        // Readable and not hung up: data nobody reads; wait for the end.
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn wait_eof(fd: i32) {
    wait_fd(fd, true);
}

fn exit(code: i32) -> ! {
    // SAFETY: ends the process.
    unsafe { libc::_exit(code) }
}

/// `n` one-byte writes to the workload's file; exits 1 if one fails.
fn write_n(c: Ctx, n: u64, pause: Duration) {
    for _ in 0..n {
        // SAFETY: writing one byte from a live array.
        if unsafe { libc::write(c.file, b"x".as_ptr().cast(), 1) } != 1 {
            exit(1);
        }
        if !pause.is_zero() {
            std::thread::sleep(pause);
        }
    }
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

fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
    // SAFETY: pidfd_open takes a PID and flags and returns a descriptor.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    owned(i32::try_from(r).expect("descriptor"))
}

/// A parked root: forked, waiting for its go byte.
struct Root {
    pid: libc::pid_t,
    pidfd: OwnedFd,
    go: OwnedFd,
    report: OwnedFd,
    hold: Option<OwnedFd>,
    late: Option<OwnedFd>,
    /// The file it writes, and its inode.
    ino: u64,
    status: Option<i32>,
}

/// Forks a root that waits for its go byte and then runs `work`; its file
/// is a new file in /run.
fn park(name: &str, work: impl FnOnce(Ctx) -> !) -> Root {
    let path = PathBuf::from(format!("/run/collect-{name}"));
    let file = File::create(&path).expect("create the workload's file");
    let ino = file.metadata().expect("stat the file").ino();
    let (go_r, go_w) = pipe();
    let (rep_r, rep_w) = pipe();
    let (hold_r, hold_w) = pipe();
    let (late_r, late_w) = pipe();
    let file_fd = file.as_raw_fd();
    // SAFETY: the child keeps its own ends, waits on the go pipe and runs
    // the workload, which ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: descriptor operations in the child; every end is above 4.
        unsafe {
            libc::dup2(go_r, 0);
            libc::dup2(rep_w, 1);
            libc::dup2(hold_r, 2);
            libc::dup2(late_r, 3);
            libc::dup2(file_fd, 4);
            libc::syscall(libc::SYS_close_range, 5_u32, u32::MAX, 0_u32);
        }
        let c = Ctx {
            report: 1,
            hold: 2,
            late: 3,
            file: 4,
        };
        // Released by a byte on the go pipe, left unread; a go pipe closed
        // with no byte is the test giving up.
        wait_fd(0, false);
        let mut p = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd, without waiting.
        if unsafe { libc::poll(&raw mut p, 1, 0) } != 1 || p.revents & libc::POLLIN == 0 {
            exit(2);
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
    drop(file);
    Root {
        pid,
        pidfd: pidfd_open(pid),
        go: owned(go_w),
        report: owned(rep_r),
        hold: Some(owned(hold_w)),
        late: Some(owned(late_w)),
        ino,
        status: None,
    }
}

impl Root {
    fn release(&self) {
        assert_eq!(nix::unistd::write(&self.go, b"g").expect("release"), 1);
    }

    fn pidfs(&self) -> u64 {
        nix::sys::stat::fstat(self.pidfd.as_fd())
            .expect("fstat the pidfd")
            .st_ino
    }

    /// Whether the root has exited (reaping it when it has).
    fn exited(&mut self) -> bool {
        if self.status.is_some() {
            return true;
        }
        let mut st = 0;
        // SAFETY: reaping our own child without blocking.
        let r = unsafe { libc::waitpid(self.pid, &raw mut st, libc::WNOHANG) };
        if r == self.pid {
            self.status = Some(st);
        }
        self.status.is_some()
    }

    /// A report, if one is there (non-blocking).
    fn report(&self) -> Option<u64> {
        let mut pfd = libc::pollfd {
            fd: self.report.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd.
        if unsafe { libc::poll(&raw mut pfd, 1, 0) } <= 0 {
            return None;
        }
        let mut v = 0_u64;
        // SAFETY: a view of the value as its 8 bytes.
        let b = unsafe { std::slice::from_raw_parts_mut(std::ptr::from_mut(&mut v).cast(), 8) };
        (nix::unistd::read(&self.report, b).ok() == Some(8)).then_some(v)
    }
}

/// Every task forked by the workload's root, reaped.
fn wait_children() {
    let mut st = 0;
    // SAFETY: reaps children until there are none.
    while unsafe { libc::waitpid(-1, &raw mut st, 0) } > 0 {}
}

// ---- runs ----

/// A run: its root, slot, journal and enrollment.
struct Run {
    label: &'static str,
    slot: u64,
    id: RunId,
    root: Root,
    enrolled: Option<Enrolled>,
    closure: Option<Closure>,
}

/// Parks a root, enrolls it in `slot`, registers the run with the
/// collector, and releases it.
fn start(
    label: &'static str,
    slot: u64,
    sensor: &Sensor,
    origins: &Origins,
    c: &mut Collector,
    src: &mut Live<'_>,
    work: impl FnOnce(Ctx) -> !,
) -> Run {
    let root = park(label, work);
    let enrolled = origins
        .enroll(slot, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll {label}: {e}"));
    // The run's number (A2 is 2) as well as its slot: a slot is reused by
    // a later run, which needs its own journal.
    let n: u64 = label[1..].parse().expect("a label A<n>");
    let id = RunId((sensor.epoch() & 0xffff_0000) | (n << 8) | slot);
    c.register(
        slot,
        id,
        Role::Run,
        enrolled.counters(),
        src,
        Instant::now(),
    )
    .unwrap_or_else(|e| panic!("register {label}: {e}"));
    root.release();
    Run {
        label,
        slot,
        id,
        root,
        enrolled: Some(enrolled),
        closure: None,
    }
}

/// Polls the collector every millisecond for `d`.
fn pump_for(c: &mut Collector, src: &mut Live<'_>, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end {
        c.poll(src, Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Polls the collector until `done`, within `limit`.
fn pump_until(
    c: &mut Collector,
    src: &mut Live<'_>,
    what: &str,
    limit: Duration,
    mut done: impl FnMut(&mut Collector) -> bool,
) {
    let end = Instant::now() + limit;
    loop {
        c.poll(src, Instant::now());
        if done(c) {
            return;
        }
        assert!(Instant::now() < end, "{what}: not within {limit:?}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Ends the run's hold, waits (polling) for its root to exit, takes the
/// closure fence once its live count is 0, and closes it.
fn finish(c: &mut Collector, src: &mut Live<'_>, origins: &Origins, run: &mut Run) {
    drop(run.root.hold.take());
    drop(run.root.late.take());
    pump_until(c, src, "the root exits", Duration::from_secs(60), |_| {
        run.root.exited()
    });
    let enrolled = run.enrolled.take().expect("enrolled once");
    let end = Instant::now() + Duration::from_secs(20);
    let fence = loop {
        c.poll(src, Instant::now());
        if let Some(f) = origins.closure(&enrolled).expect("closure") {
            break f;
        }
        assert!(Instant::now() < end, "{}: live count not 0", run.label);
        std::thread::sleep(Duration::from_millis(1));
    };
    let closure = c
        .close(run.slot, &fence, src, Instant::now())
        .unwrap_or_else(|e| panic!("close {}: {e}", run.label));
    show(&format!(
        "{}: root status {:?}; fence {fence:?}; {closure:?}",
        run.label, run.root.status
    ));
    run.closure = Some(closure);
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release {}: {e}", run.label));
}

// ---- reading the journals ----

/// One run's journal on disk, and what it holds.
struct Journal {
    scan: Scan,
    events: Vec<SensorRecord>,
    gaps: Vec<(u32, u64)>,
    rejects: Vec<(Reject, SensorRecord)>,
    isolates: usize,
    close: Option<journal::Close>,
}

fn read(c: &Collector, run: &Run) -> Journal {
    let scan = journal::read_journal(&c.journals().path(run.id), run.id)
        .unwrap_or_else(|e| panic!("read {}: {e}", run.label));
    assert_eq!(scan.defect, None, "{}: a bad record on disk", run.label);
    let events = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .map(|r| SensorRecord::decode(&r.payload).expect("an event decodes"))
        .collect();
    let gaps = scan
        .records
        .iter()
        .filter_map(Record::gap)
        .map(|g| (g.reason.0, g.count))
        .collect();
    let rejects = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Reject)
        .map(|r| {
            let (why, b) = decode_reject(&r.payload).expect("a reject decodes");
            (
                why,
                SensorRecord::decode(b).expect("a rejected record decodes"),
            )
        })
        .collect();
    let isolates = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Isolate)
        .count();
    let close = scan.records.last().and_then(Record::close);
    let j = Journal {
        scan,
        events,
        gaps,
        rejects,
        isolates,
        close,
    };
    show(&format!(
        "{}: {} records, {} events; gaps {:?}; rejects {:?}; isolate {}; close complete {:?}",
        run.label,
        j.scan.records.len(),
        j.events.len(),
        j.gaps,
        j.rejects
            .iter()
            .map(|(w, r)| (*w, r.run, r.seq))
            .collect::<Vec<_>>(),
        j.isolates,
        j.close.as_ref().map(|c| c.complete)
    ));
    j
}

impl Journal {
    /// The markers that make the run incomplete as its journal reads.
    fn incomplete(&self) -> Vec<String> {
        let mut m: Vec<String> = self
            .gaps
            .iter()
            .map(|(r, n)| format!("GAP {r} {n}"))
            .collect();
        m.extend(self.rejects.iter().map(|(w, _)| format!("REJECT {w:?}")));
        match &self.close {
            Some(c) if c.complete => {}
            Some(_) => m.push("CLOSE complete=0".to_owned()),
            None => m.push("no CLOSE".to_owned()),
        }
        m
    }

    fn has_gap(&self, reason: journal::GapReason) -> bool {
        self.gaps.iter().any(|&(r, n)| r == reason.0 && n > 0)
    }

    fn writes_to(&self, ino: u64) -> Vec<&SensorRecord> {
        self.events
            .iter()
            .filter(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret == 1)
            .collect()
    }
}

/// The run is clean by its journal: OPEN first, no gap, reject or
/// isolation, a complete CLOSE, `writes` writes to its file by its root,
/// and the events' numbers exactly those above its start up to the fence.
fn assert_clean(c: &Collector, run: &Run, writes: u64) {
    expect_class(run, Class::Clean);
    let j = read(c, run);
    assert_eq!(j.incomplete(), Vec::<String>::new(), "{}", run.label);
    assert_eq!(j.isolates, 0, "{}", run.label);
    assert_eq!(j.scan.records[0].kind, Kind::Open, "{}", run.label);
    let open = collect::Open::decode(&j.scan.records[0].payload).expect("OPEN");
    let pidfs = run.root.pidfs();
    let w = j.writes_to(run.root.ino);
    assert_eq!(w.len() as u64, writes, "{}: writes journaled", run.label);
    assert!(
        w.iter().all(|e| e.pidfs == pidfs && e.run == run.slot),
        "{}: a write not by its root",
        run.label
    );
    let mut seqs: Vec<u64> = j.events.iter().map(|e| e.seq).collect();
    seqs.sort_unstable();
    let fence = j
        .scan
        .records
        .iter()
        .rev()
        .find_map(|r| {
            (r.kind == Kind::Counters)
                .then(|| collect::Snapshot::decode(&r.payload))
                .flatten()
        })
        .expect("a counters snapshot");
    let want: Vec<u64> = (open.counters.seq + 1..=fence.counters.seq).collect();
    assert_eq!(seqs, want, "{}: sequence numbers", run.label);
    assert!(run.closure.is_some_and(|c| c.complete), "{}", run.label);
}

/// The run is incomplete by its journal: a CLOSE with complete 0, a gap of
/// `reason` when one is given, and one isolation request.
fn assert_incomplete(c: &Collector, run: &Run, reason: Option<journal::GapReason>) -> Journal {
    expect_class(run, Class::Incomplete);
    let j = read(c, run);
    assert!(
        j.close.as_ref().is_some_and(|c| !c.complete),
        "{}: CLOSE complete",
        run.label
    );
    if let Some(reason) = reason {
        assert!(
            j.has_gap(reason),
            "{}: no gap {} in {:?}",
            run.label,
            reason.0,
            j.gaps
        );
    }
    assert_eq!(j.isolates, 1, "{}: one isolation request", run.label);
    assert!(run.closure.is_some_and(|c| !c.complete), "{}", run.label);
    j
}

// ---- the tests ----

/// The positive control: two runs, each journals every write of its root
/// by origin, in sequence, and closes clean, with no isolation request.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_clean_control_run_journals_every_write_and_closes_clean() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "control");
    let Some(Map::RingBuf(rb)) = sensor.ebpf().map("rb") else {
        panic!("no ring")
    };
    let ring = rb.info().expect("ring info").max_entries();
    show(&format!("released sensor: ring of {ring} bytes"));
    assert_eq!(ring, 1 << 24);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let (mut c, status) = collector("control", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 200, Duration::ZERO);
        wait_eof(x.hold);
        exit(0)
    });
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 3, Duration::from_millis(5));
        wait_eof(x.hold);
        exit(0)
    });
    pump_for(&mut c, &mut src, Duration::from_millis(300));
    finish(&mut c, &mut src, &origins, &mut a1);
    finish(&mut c, &mut src, &origins, &mut a2);
    assert_eq!((a1.root.status, a2.root.status), (Some(0), Some(0)));
    assert_clean(&c, &a1, 200);
    assert_clean(&c, &a2, 3);
    assert_eq!(c.take_isolations(), Vec::<RunId>::new());
    finish_and_judge(c, &status);
}

/// S08 `ringfull`: a 4 KiB ring and 20,000 writes at full speed. The run
/// loses records to failed reservations (the sensor counts them) and is
/// incomplete; a run that starts after it is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_full_ring_leaves_the_run_incomplete_and_a_later_run_clean() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(RING4K_OBJECT, "ringfull");
    let Some(Map::RingBuf(rb)) = sensor.ebpf().map("rb") else {
        panic!("no ring")
    };
    assert_eq!(rb.info().expect("ring info").max_entries(), 4096);
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("ringfull", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 20_000, Duration::ZERO);
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut a1);
    let lost = origins.counters(1).expect("counters").loss_reserve;
    show(&format!("A1: {lost} failed reservations"));
    assert!(
        lost > 0,
        "the ring never filled: the forced failure did not happen"
    );
    let j = assert_incomplete(&c, &a1, Some(collect::gap::RING_RESERVE));
    assert!(
        (j.writes_to(a1.root.ino).len() as u64) < 20_000,
        "every write journaled"
    );
    // On A1's slot, whose counters keep A1's failed reservations (review
    // cr-h2kbc5, th-2q3ose).
    let mut a2 = start("A2", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 20, Duration::from_millis(3));
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut a2);
    assert_eq!(a2.root.status, Some(0));
    assert_clean(&c, &a2, 20);
    finish_and_judge(c, &status);
}

/// S08 `mapfull`: a live-lineage map of 16 entries; A1 tries to hold 40
/// children, and the tasks past the map are refused and counted. A1 is
/// incomplete; A2, open at the same time and forking nothing, is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_full_lineage_map_leaves_the_forking_run_incomplete_and_another_clean() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(LINEAGE16_OBJECT, "mapfull");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("mapfull", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        let mut made = 0_u64;
        for _ in 0..40 {
            // SAFETY: the child only waits and exits.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                wait_eof(x.hold);
                exit(0);
            }
            if pid > 0 {
                made += 1;
            }
        }
        say(x, made);
        wait_eof(x.hold);
        wait_children();
        exit(0)
    });
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::from_millis(2));
        wait_eof(x.hold);
        exit(0)
    });
    let mut made = None;
    pump_until(
        &mut c,
        &mut src,
        "A1's forks",
        Duration::from_secs(20),
        |_| {
            made = made.or_else(|| a1.root.report());
            made.is_some()
        },
    );
    let refused = origins.counters(1).expect("counters").loss_insert;
    show(&format!(
        "A1: {made:?} of 40 children made; {refused} refused"
    ));
    assert!(refused > 0, "no task was refused: the map never filled");
    pump_for(&mut c, &mut src, Duration::from_millis(100));
    finish(&mut c, &mut src, &origins, &mut a1);
    finish(&mut c, &mut src, &origins, &mut a2);
    assert_incomplete(&c, &a1, Some(collect::gap::LINEAGE_INSERT));
    assert_clean(&c, &a2, 10);
    finish_and_judge(c, &status);
}

/// S08 `queue`: a queue of 256 records and a consumer that takes one
/// record every 300 µs while A1 writes 5,000 times. The queue's drops go to
/// A1, which is incomplete; A2, later, with the consumer at full speed, is
/// clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn queue_drops_leave_their_run_incomplete_and_a_later_run_clean() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "queue");
    let origins = Origins::of(&sensor).expect("origin maps");
    let cfg = Config {
        queue: 256,
        ..Config::default()
    };
    let (mut c, status) = collector("queue", &sensor, cfg);
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 5000, Duration::ZERO);
        exit(0)
    });
    // The slow consumer, until A1 has exited.
    let end = Instant::now() + Duration::from_secs(60);
    while !a1.root.exited() {
        c.fill(&mut src, usize::MAX);
        c.process(&src, 1, Instant::now());
        std::thread::sleep(Duration::from_micros(300));
        assert!(Instant::now() < end, "A1 did not exit");
    }
    let drops = c.stats().queue_drops;
    show(&format!("queue drops while A1 wrote: {drops}"));
    assert!(
        drops > 0,
        "the queue never dropped: the forced failure did not happen"
    );
    finish(&mut c, &mut src, &origins, &mut a1);
    let j = assert_incomplete(&c, &a1, Some(collect::gap::QUEUE_DROP));
    assert!((j.writes_to(a1.root.ino).len() as u64) < 5000);
    // On A1's slot, after A1's queue drops (review cr-h2kbc5).
    let mut a2 = start("A2", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 50, Duration::from_millis(1));
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut a2);
    assert_clean(&c, &a2, 50);
    finish_and_judge(c, &status);
}

// ---- injected records (S08 decoder and partial, S05 replay) ----

/// The test-only injector, with the sensor's pinned ring.
fn injector(sensor: &Sensor) -> Ebpf {
    let btf = Btf::from_sys_fs().expect("kernel BTF");
    let pin = sensor.pin_dir().join("map-rb");
    let mut ebpf = EbpfLoader::new()
        .btf(&btf)
        .map_pin_path("rb", pin)
        .load(INJECT_OBJECT)
        .expect("load the injector with the sensor's ring");
    let prog: &mut BtfTracePoint = ebpf
        .program_mut("inject")
        .expect("inject")
        .try_into()
        .expect("a tp_btf program");
    prog.load("sys_enter", &btf).expect("load the injector");
    prog.attach().expect("attach the injector");
    ebpf
}

/// Puts `bytes` (48 or 152 of them) into the sensor's ring.
fn inject(ebpf: &mut Ebpf, bytes: &[u8]) {
    let mut v = [0_u8; 160];
    v[..bytes.len()].copy_from_slice(bytes);
    v[152..].copy_from_slice(&(bytes.len() as u64).to_ne_bytes());
    let mut inj: Array<&mut MapData, [u8; 160]> =
        Array::try_from(ebpf.map_mut("inj").expect("inj")).expect("inj array");
    inj.set(0, &v, 0).expect("write inj");
    let mut cfg: Array<&mut MapData, u64> =
        Array::try_from(ebpf.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
    let before = cfg.get(&1, 0).expect("inj_cfg[1]");
    cfg.set(0, &u64::from(std::process::id()), 0)
        .expect("set the injector's thread group");
    // SAFETY: getppid has no arguments; the injector runs at its entry.
    unsafe { libc::getppid() };
    cfg.set(0, &0, 0)
        .expect("clear the injector's thread group");
    assert_eq!(
        cfg.get(&1, 0).expect("inj_cfg[1]"),
        before + 1,
        "the record did not reach the ring"
    );
}

/// A run that holds until the test ends it, writing `n` times first.
fn holder(n: u64) -> impl FnOnce(Ctx) -> ! {
    move |x| {
        write_n(x, n, Duration::ZERO);
        say(x, n);
        wait_eof(x.hold);
        exit(0)
    }
}

/// The first event of a run's journal: a genuine record of this load.
fn genuine(c: &Collector, run: &Run) -> SensorRecord {
    *read(c, run)
        .events
        .iter()
        .find(|e| e.kind == K_VFS_WRITE)
        .expect("a write event")
}

/// S08 `decoder` and `partial`: a record the decoder rejects, or one of 48
/// bytes, cannot be attributed, so every open run (A1 to A3) is incomplete;
/// A4, after, is clean.
fn unattributable(name: &str, mangle: impl FnOnce(&mut Vec<u8>), reason: journal::GapReason) {
    let (sensor, _pins) = load(SENSOR_OBJECT, name);
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector(name, &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut runs: Vec<Run> = [("A1", 1), ("A2", 2), ("A3", 3)]
        .into_iter()
        .map(|(l, s)| start(l, s, &sensor, &origins, &mut c, &mut src, holder(5)))
        .collect();
    let mut reported = [false; 3];
    pump_until(
        &mut c,
        &mut src,
        "the holders' writes",
        Duration::from_secs(20),
        |_| {
            for (r, seen) in runs.iter().zip(reported.iter_mut()) {
                *seen |= r.root.report().is_some();
            }
            reported.iter().all(|&s| s)
        },
    );
    pump_for(&mut c, &mut src, Duration::from_millis(100));
    let mut bytes = genuine(&c, &runs[0]).encode().to_vec();
    mangle(&mut bytes);
    let mut inj = injector(&sensor);
    inject(&mut inj, &bytes);
    pump_for(&mut c, &mut src, Duration::from_millis(50));
    assert_eq!(c.stats().decoder_errors, 1);
    for r in &mut runs {
        finish(&mut c, &mut src, &origins, r);
    }
    for r in &runs {
        assert_incomplete(&c, r, Some(reason));
    }
    // Review th-swmka6: the same record again, in the ring while no run is
    // open; A4 registers after it, and its registration drains it as no
    // run's.
    inject(&mut inj, &bytes);
    let mut a4 = start("A4", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::ZERO);
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut a4);
    show(&format!(
        "{name}: decoder errors {}, unowned losses {}; A4 registered after the second",
        c.stats().decoder_errors,
        c.stats().unowned_losses
    ));
    assert_eq!(c.stats().decoder_errors, 2);
    assert_clean(&c, &a4, 10);
    finish_and_judge(c, &status);
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_record_the_decoder_rejects_leaves_every_open_run_incomplete() {
    in_guest();
    let _turn = turn();
    unattributable(
        "decoder",
        |b| b[4..6].copy_from_slice(&999_u16.to_ne_bytes()),
        collect::gap::DECODER,
    );
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_partial_record_leaves_every_open_run_incomplete() {
    in_guest();
    let _turn = turn();
    unattributable("partial", |b| b.truncate(48), collect::gap::PARTIAL);
}

/// S05 replay: records no sensor program wrote are rejected: one of
/// another epoch and one of an unknown run in every open run, and in the
/// run they name a duplicate, a number beyond its counter and one at its
/// start. A1 and A2 are incomplete; A3, after, is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn replayed_and_forged_records_are_rejected() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "replay");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("replay", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, holder(5));
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, holder(5));
    pump_until(
        &mut c,
        &mut src,
        "A1's writes",
        Duration::from_secs(20),
        |_| a1.root.report().is_some(),
    );
    pump_for(&mut c, &mut src, Duration::from_millis(100));
    let g = genuine(&c, &a1);
    let start_seq = collect::Open::decode(&read(&c, &a1).scan.records[0].payload)
        .expect("OPEN")
        .counters
        .seq;
    let counter = origins.counters(1).expect("counters").seq;
    let mut inj = injector(&sensor);
    let forged = [
        (
            SensorRecord {
                epoch: g.epoch ^ 1,
                ..g
            },
            "another epoch",
        ),
        (g, "a duplicate"),
        (
            SensorRecord {
                seq: counter + 1,
                ..g
            },
            "beyond the counter",
        ),
        (
            SensorRecord {
                seq: start_seq,
                ..g
            },
            "at the start",
        ),
        (SensorRecord { run: 77, ..g }, "an unknown run"),
    ];
    for (r, what) in &forged {
        show(&format!(
            "inject {what}: run {} seq {} epoch {:016x}",
            r.run, r.seq, r.epoch
        ));
        inject(&mut inj, &r.encode());
        pump_for(&mut c, &mut src, Duration::from_millis(20));
    }
    finish(&mut c, &mut src, &origins, &mut a1);
    finish(&mut c, &mut src, &origins, &mut a2);
    let j1 = assert_incomplete(&c, &a1, None);
    let why: Vec<Reject> = j1.rejects.iter().map(|(w, _)| *w).collect();
    assert_eq!(why.len(), 5, "A1's rejections: {why:?}");
    assert_eq!(why[0], Reject::Epoch);
    assert!(
        matches!(why[1], Reject::Settled | Reject::Duplicate),
        "{why:?}"
    );
    assert_eq!(
        why[2..],
        [
            Reject::BeyondCounter,
            Reject::BeforeStart,
            Reject::UnknownRun
        ]
    );
    for ((_, rec), (want, _)) in j1.rejects.iter().zip(&forged) {
        assert_eq!(rec, want, "a rejection paired with another record");
    }
    let j2 = assert_incomplete(&c, &a2, None);
    let why2: Vec<Reject> = j2.rejects.iter().map(|(w, _)| *w).collect();
    assert_eq!(why2, [Reject::Epoch, Reject::UnknownRun]);
    // Nothing forged was admitted: A1's events are its own.
    let pidfs = a1.root.pidfs();
    assert!(
        j1.events
            .iter()
            .all(|e| e.pidfs == pidfs && e.epoch == sensor.epoch())
    );
    assert_eq!(j1.writes_to(a1.root.ino).len(), 5);
    let mut a3 = start("A3", 3, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::ZERO);
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut a3);
    assert_clean(&c, &a3, 10);
    finish_and_judge(c, &status);
}

/// S08 `recursion`: a second stage slowed by an empty `bpf_loop` (a test
/// build) and a fork storm in A1 and in an unenrolled group. The kernel
/// skips the program (recursion misses), which no run can be told from:
/// A1 and A2, open during the storm with no task in it, are incomplete;
/// A3, after, is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn recursion_misses_leave_every_overlapping_run_incomplete() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SLOW_STAGE2_OBJECT, "recursion");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("recursion", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let before = misses_sum(&sensor);
    let storm = |x: Ctx| -> ! {
        for _ in 0..4 {
            // SAFETY: the worker forks children that exit at once.
            if unsafe { libc::fork() } == 0 {
                // SAFETY: a non-blocking poll of the hold pipe.
                let held = || {
                    let mut p = libc::pollfd {
                        fd: x.hold,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    (unsafe { libc::poll(&raw mut p, 1, 0) }) == 0
                };
                while held() {
                    // SAFETY: the child exits at once.
                    match unsafe { libc::fork() } {
                        0 => exit(0),
                        p if p > 0 => {
                            let mut st = 0;
                            // SAFETY: reaping our own child.
                            unsafe { libc::waitpid(p, &raw mut st, 0) };
                        }
                        _ => std::thread::sleep(Duration::from_millis(1)),
                    }
                }
                exit(0);
            }
        }
        wait_eof(x.hold);
        wait_children();
        exit(0)
    };
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, storm);
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, holder(3));
    // The unenrolled group: the same storm, no run.
    let u0 = park("U0", storm);
    u0.release();
    pump_until(
        &mut c,
        &mut src,
        "recursion misses",
        Duration::from_secs(30),
        |_| misses_sum(&sensor) > before,
    );
    pump_for(&mut c, &mut src, Duration::from_millis(500));
    let mut u0 = u0;
    drop(u0.hold.take());
    finish(&mut c, &mut src, &origins, &mut a1);
    finish(&mut c, &mut src, &origins, &mut a2);
    pump_until(
        &mut c,
        &mut src,
        "U0 exits",
        Duration::from_secs(30),
        |_| u0.exited(),
    );
    let after = misses_sum(&sensor);
    show(&format!(
        "recursion misses: {before} before the storm, {after} after"
    ));
    assert!(after > before);
    assert_incomplete(&c, &a1, Some(collect::gap::RECURSION));
    let j2 = assert_incomplete(&c, &a2, Some(collect::gap::RECURSION));
    assert_eq!(j2.writes_to(a2.root.ino).len(), 3, "A2's own writes");
    let quiet = misses_sum(&sensor);
    let mut a3 = start("A3", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::ZERO);
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut a3);
    assert_eq!(misses_sum(&sensor), quiet, "misses during A3");
    assert_clean(&c, &a3, 10);
    finish_and_judge(c, &status);
}

/// S08 `counters`: A1's sequence counter starts 5 below 2^64 and wraps; A2's
/// counters are reset to 0 while it runs; A3 is untouched. A1 and A2 are
/// incomplete (counter regressions), A3 clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_wrapped_or_reset_counter_leaves_its_run_incomplete() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "counters");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("counters", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    set_counters(&sensor, 1, |r| r.seq = u64::MAX - 5);
    let batches = |x: Ctx| -> ! {
        write_n(x, 10, Duration::from_millis(1));
        say(x, 1);
        wait_eof(x.late);
        write_n(x, 10, Duration::from_millis(1));
        wait_eof(x.hold);
        exit(0)
    };
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, batches);
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, batches);
    let mut a3 = start("A3", 3, &sensor, &origins, &mut c, &mut src, batches);
    let (mut r1, mut r2, mut r3) = (false, false, false);
    pump_until(
        &mut c,
        &mut src,
        "the first batches",
        Duration::from_secs(20),
        |_| {
            r1 |= a1.root.report().is_some();
            r2 |= a2.root.report().is_some();
            r3 |= a3.root.report().is_some();
            r1 && r2 && r3
        },
    );
    pump_for(&mut c, &mut src, Duration::from_millis(50));
    set_counters(&sensor, 2, |r| {
        r.seq = 0;
        r.loss_reserve = 0;
        r.loss_insert = 0;
        r.stage2_missed = 0;
        r.refuse_storage = 0;
    });
    for r in [&mut a1, &mut a2, &mut a3] {
        drop(r.root.late.take());
    }
    pump_for(&mut c, &mut src, Duration::from_millis(200));
    let wrapped = origins.counters(1).expect("counters").seq;
    show(&format!(
        "A1's counter now {wrapped} (started at {})",
        u64::MAX - 5
    ));
    assert!(wrapped < 100, "A1's counter did not wrap");
    for r in [&mut a1, &mut a2, &mut a3] {
        finish(&mut c, &mut src, &origins, r);
    }
    assert_incomplete(&c, &a1, Some(collect::gap::COUNTER_REGRESS));
    assert_incomplete(&c, &a2, Some(collect::gap::COUNTER_REGRESS));
    assert_clean(&c, &a3, 20);
    // The source reads what the test wrote.
    assert!(src.counters(2).expect("counters").seq < 100);
    finish_and_judge(c, &status);
}

/// Review th-3tbcrc: a producer that keeps a 4 KiB ring full the whole
/// time, with a queue of 16 records. Each poll turn returns within its
/// bound, and the run's loss (failed reservations, the ring being full) is
/// gapped and its isolation requested while the producer still writes. A
/// watchdog ends the producer after 30 s, so a turn that never returns ends
/// with a failed assertion rather than a hung guest.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_ring_kept_full_cannot_starve_the_loss_checks_or_isolation() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(RING4K_OBJECT, "sustained");
    let origins = Origins::of(&sensor).expect("origin maps");
    let cfg = Config {
        queue: 16,
        turn_records: 2048,
        check_records: 256,
        ..Config::default()
    };
    let bound = cfg.turn_time;
    let (max_read, every) = (cfg.turn_records, cfg.check_records);
    let (mut c, status) = collector("sustained", &sensor, cfg);
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        let mut n = 0_u64;
        loop {
            // SAFETY: writing one byte from a live array at offset 0.
            if unsafe { libc::pwrite(x.file, b"x".as_ptr().cast(), 1, 0) } != 1 {
                exit(1);
            }
            n += 1;
            if n.is_multiple_of(1024) {
                let mut p = libc::pollfd {
                    fd: x.hold,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: a non-blocking poll of one live pollfd.
                if unsafe { libc::poll(&raw mut p, 1, 0) } != 0 {
                    exit(0);
                }
            }
        }
    });
    let released = Instant::now();
    let hold = a1.root.hold.take().expect("the hold pipe");
    let (stop, stopped) = std::sync::mpsc::channel::<()>();
    let watchdog = std::thread::spawn(move || {
        let _ = stopped.recv_timeout(Duration::from_secs(30));
        drop(hold);
    });
    let mut turns: Vec<Duration> = Vec::new();
    let mut busy = 0_usize;
    let mut first_loss: Option<(usize, Duration)> = None;
    let mut isolated: Option<(usize, Duration)> = None;
    let deadline = Instant::now() + Duration::from_secs(20);
    while isolated.is_none() || turns.len() < 200 {
        let loss = origins.counters(1).expect("counters").loss_reserve;
        if loss > 0 && first_loss.is_none() {
            first_loss = Some((turns.len(), released.elapsed()));
        }
        let t0 = Instant::now();
        let turn = c.poll(&mut src, t0);
        let took = t0.elapsed();
        turns.push(took);
        // The turn's bounds: at most turn_records read, a check at least
        // every check_records of them. Its time is bounded only between
        // batches, and a check's fsync (a gap, an isolation) is not, so
        // the time limit here leaves a second for the disk.
        assert!(
            turn.read <= max_read && turn.checks >= turn.read / every,
            "poll turn {} read past its bounds: {turn:?}",
            turns.len()
        );
        assert!(
            took < bound + Duration::from_secs(1),
            "poll turn {} took {took:?} (bound {bound:?}): {turn:?}",
            turns.len()
        );
        busy += usize::from(!turn.drained);
        if isolated.is_none() && c.take_isolations().contains(&a1.id) {
            assert!(
                !a1.root.exited(),
                "the producer stopped before the isolation"
            );
            isolated = Some((turns.len(), released.elapsed()));
        }
        assert!(Instant::now() < deadline, "no isolation within 20 s");
    }
    let still = !a1.root.exited();
    let j = read(&c, &a1);
    let mut sorted = turns.clone();
    sorted.sort_unstable();
    show(&format!(
        "{} turns, {busy} ended by a bound; turn time median {:?} max {:?} (bound {bound:?}); \
         first loss seen before turn {:?}; isolation in turn {:?}; producer still writing: {still}",
        turns.len(),
        sorted[sorted.len() / 2],
        sorted[sorted.len() - 1],
        first_loss,
        isolated
    ));
    assert!(still, "the producer stopped while the collector polled");
    assert!(busy > 0, "the ring never stayed full through a turn");
    assert!(j.has_gap(collect::gap::RING_RESERVE), "{:?}", j.gaps);
    assert_eq!(j.isolates, 1);
    let _ = stop.send(());
    watchdog.join().expect("the watchdog");
    finish(&mut c, &mut src, &origins, &mut a1);
    assert_incomplete(&c, &a1, Some(collect::gap::RING_RESERVE));
    finish_and_judge(c, &status);
}

/// Review th-2eobun: a busy record (reserved, not committed) at the
/// consumer position, with a partial record behind it, while a run with no
/// writes closes. aya's ring gives nothing at a busy record, which is not
/// an empty ring: closure drains to the producer position it read, so it
/// waits for the commit and reads the partial record, and the run is
/// incomplete.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_busy_record_holds_closure_until_what_is_behind_it_is_read() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "busy");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("busy", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut inj = injector(&sensor);
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |_| exit(0));
    drop(a1.root.hold.take());
    drop(a1.root.late.take());
    pump_until(
        &mut c,
        &mut src,
        "A1 exits",
        Duration::from_secs(60),
        |_| a1.root.exited(),
    );
    let enrolled = a1.enrolled.take().expect("enrolled once");
    let fence = loop {
        c.poll(&mut src, Instant::now());
        if let Some(f) = origins.closure(&enrolled).expect("closure") {
            break f;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    c.poll(&mut src, Instant::now());
    let before = src.positions();
    assert!(before.empty(), "{before:?}");
    {
        let mut cfg: Array<&mut MapData, u64> =
            Array::try_from(inj.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
        cfg.set(2, &(1_u64 << 23), 0).expect("the spin rounds");
        cfg.set(0, &u64::from(std::process::id()), 0)
            .expect("set the injector's thread group");
    }
    let spinner = std::thread::spawn(|| {
        let t = Instant::now();
        // SAFETY: getpid has no arguments; the injector holds a reservation
        // at its entry.
        unsafe { libc::syscall(libc::SYS_getpid) };
        t.elapsed()
    });
    let wait = Instant::now();
    while src.positions().producer == before.producer {
        assert!(wait.elapsed() < Duration::from_secs(5), "no reservation");
        std::hint::spin_loop();
    }
    let reserved = src.positions();
    {
        // inject calls getpid itself (std::process::id): no second busy
        // record from it.
        let mut cfg: Array<&mut MapData, u64> =
            Array::try_from(inj.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
        cfg.set(0, &0, 0)
            .expect("clear the injector's thread group");
    }
    inject(&mut inj, &[0_u8; 48]);
    let behind = src.positions();
    let t0 = Instant::now();
    let closure = c
        .close(a1.slot, &fence, &mut src, Instant::now())
        .expect("close A1");
    let took = t0.elapsed();
    let spun = spinner.join().expect("the spinner");
    let committed = {
        let cfg: Array<&mut MapData, u64> =
            Array::try_from(inj.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
        cfg.get(&3, 0).expect("inj_cfg[3]")
    };
    a1.closure = Some(closure);
    origins.release(enrolled).expect("release A1");
    show(&format!(
        "positions before {before:?}, after the reservation {reserved:?}, after the partial \
         {behind:?}; the reservation held {spun:?}; closure took {took:?}; busy reads {}; \
         discarded {committed}; {closure:?}",
        c.stats().busy
    ));
    assert_incomplete(&c, &a1, Some(collect::gap::PARTIAL));
    assert_eq!(c.stats().partial, 1);
    assert_eq!(committed, 1);
    assert!(
        c.stats().busy > 0,
        "the collector never met the busy record"
    );
    finish_and_judge(c, &status);
}
