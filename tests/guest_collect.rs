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
//! follow-up).
//!
//! bn-2g38 adds closure and recovery: an empty cgroup is not closure and a
//! run closes at its fence; a record held back past CLOSE is a late event;
//! S08's `collkill` (the collector killed, the maps kept: `RESUME`), and
//! `restart` and `stale` (the loader and collector killed and the maps
//! lost: `EPOCHLOST`, nothing closed, a survivor's writes in no new run, a
//! stale record never routed by its slot). Green does not prove a crash of
//! the whole host: install-lifecycle covers reboot.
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
    self, CollectError, Collector, Config, Live, Reject, Role, SensorRecord, Source as _,
    decode_reject,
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
            spend: playpen::observer::judge::Spend::default(),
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
        // SAFETY: descriptor operations in the child. Each end is first
        // copied above 4, so no dup2 below overwrites one not yet placed
        // (the file is descriptor 3 in a process with nothing else open).
        unsafe {
            let ends =
                [go_r, rep_w, hold_r, late_r, file_fd].map(|fd| libc::fcntl(fd, libc::F_DUPFD, 5));
            if ends.iter().any(|&fd| fd < 5) {
                exit(6);
            }
            for (to, from) in (0..).zip(ends) {
                libc::dup2(from, to);
            }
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
    start_in(label, slot, None, sensor, origins, c, src, work)
}

/// The run's id: its number (A2 is 2) as well as its slot, under the
/// load's epoch, since a slot is reused by a later run, which needs its
/// own journal.
fn run_id(epoch: u64, label: &str, slot: u64) -> RunId {
    let n: u64 = label[1..].parse().expect("a label A<n>");
    let series = u64::from(label.as_bytes()[0]) << 32;
    RunId((epoch & 0xffff_0000_0000_0000) | series | (n << 8) | slot)
}

/// [`start`], with the root moved into cgroup `cg` (when given) while it
/// is parked, before its enrollment.
#[expect(clippy::too_many_arguments, reason = "start's, and the cgroup")]
fn start_in(
    label: &'static str,
    slot: u64,
    cg: Option<&Cgroup>,
    sensor: &Sensor,
    origins: &Origins,
    c: &mut Collector,
    src: &mut Live<'_>,
    work: impl FnOnce(Ctx) -> !,
) -> Run {
    let root = park(label, work);
    if let Some(cg) = cg {
        cg.admit(root.pid);
    }
    let enrolled = origins
        .enroll(slot, root.pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll {label}: {e}"));
    let id = run_id(sensor.epoch(), label, slot);
    c.register(
        slot,
        id,
        Role::Run,
        enrolled.origin().pidfs,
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

/// Ends the run's hold, waits (polling) for its root to exit, ends the
/// run, and closes it once the collector reads its live count 0.
fn finish(c: &mut Collector, src: &mut Live<'_>, origins: &Origins, run: &mut Run) {
    drop(run.root.hold.take());
    drop(run.root.late.take());
    pump_until(c, src, "the root exits", Duration::from_secs(60), |_| {
        run.root.exited()
    });
    c.end(run.slot)
        .unwrap_or_else(|e| panic!("end {}: {e}", run.label));
    close_when_live_0(c, src, run);
    if let Some(enrolled) = run.enrolled.take() {
        origins
            .release(enrolled)
            .unwrap_or_else(|e| panic!("release {}: {e}", run.label));
    }
}

/// Closes the ended run, polling while the collector refuses for a live
/// task, within 20 s.
fn close_when_live_0(c: &mut Collector, src: &mut Live<'_>, run: &mut Run) {
    let end = Instant::now() + Duration::from_secs(20);
    let closure = loop {
        match c.close(run.slot, src, Instant::now()) {
            Ok(closure) => break closure,
            Err(CollectError::Live { .. }) => {}
            Err(e) => panic!("close {}: {e}", run.label),
        }
        assert!(Instant::now() < end, "{}: live count not 0", run.label);
        c.poll(src, Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    };
    show(&format!(
        "{}: root status {:?}; {closure:?}; close detail {:?}",
        run.label,
        run.root.status,
        read(c, run)
            .close
            .map(|x| String::from_utf8_lossy(&x.detail).into_owned())
    ));
    run.closure = Some(closure);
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
                collect::decode_rejected(b)
                    .expect("a rejected record decodes")
                    .0,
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
        .map_pin_path("rc", sensor.pin_dir().join("map-rc"))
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

/// The injector's record room: a helper's record (`struct hev`), then its
/// length.
const INJ: usize = collect::HELPER_RECORD_LEN;

/// Puts `bytes` (48, 152 or a helper's 4248 of them) into the sensor's
/// ring.
fn inject(ebpf: &mut Ebpf, bytes: &[u8]) {
    inject_numbered(ebpf, bytes, 0);
}

/// [`inject`]; with `slot` nonzero, the record first takes that run
/// slot's next sequence number from the sensor's own counter (bn-285i).
fn inject_numbered(ebpf: &mut Ebpf, bytes: &[u8], slot: u64) {
    let mut v = [0_u8; INJ + 8];
    v[..bytes.len()].copy_from_slice(bytes);
    v[INJ..].copy_from_slice(&(bytes.len() as u64).to_ne_bytes());
    let mut inj: Array<&mut MapData, [u8; INJ + 8]> =
        Array::try_from(ebpf.map_mut("inj").expect("inj")).expect("inj array");
    inj.set(0, &v, 0).expect("write inj");
    let mut cfg: Array<&mut MapData, u64> =
        Array::try_from(ebpf.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
    cfg.set(5, &slot, 0).expect("set the slot to number in");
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

/// bn-285i: the sensor writes a helper's record only for the run's
/// registered helper's threads, naming its leader. A test injector puts
/// three into the ring, each numbered in its run's sequence from the
/// sensor's own counter, so that only the helper check can reject them: in
/// A1, whose helper the collector knows, one naming another leader; in A2,
/// which has no helper, one naming A1's. Each is rejected (`NotHelper`) in
/// its own run, which is incomplete. The control: one naming A1's helper
/// is admitted, as the collector cannot tell a forgery inside the sequence
/// space from the sensor's record (14.16; the guard keeps the injector
/// out); A3, after, is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
fn a_forged_helper_record_is_rejected() {
    const LEADER: u64 = 0x4242_4242;
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "helper");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("helper", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, holder(5));
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, holder(5));
    pump_until(
        &mut c,
        &mut src,
        "the holders' writes",
        Duration::from_secs(20),
        |_| a1.root.report().is_some() && a2.root.report().is_some(),
    );
    pump_for(&mut c, &mut src, Duration::from_millis(100));
    c.helper(1, LEADER).expect("A1 is open");
    let line = b"{\"hallpass_ledger\":1,\"pass_id\":\"forged\"}\n";
    let forged = |run: u64, pidfs: u64| {
        let n = line.len() as u64;
        let r = SensorRecord {
            kind: collect::K_HELPER_WRITE,
            epoch: sensor.epoch(),
            run,
            seq: 0,
            ts: 1,
            birth: 0,
            pbirth: 0,
            pidfs,
            dev: 1,
            ino: 2,
            ret: i64::try_from(n).expect("n"),
            a1: n,
            a2: n,
            a3: 0,
            cgid: 1,
            pid: 1,
            tgid: 1,
            flags: playpen::observer::origin::O_HELPER,
            mode: 0o100_600,
            comm: *b"forged\0\0\0\0\0\0\0\0\0\0",
        };
        let mut b = r.encode().to_vec();
        let mut cap = vec![0_u8; collect::HELPER_CAP];
        cap[..line.len()].copy_from_slice(line);
        b.extend_from_slice(&cap);
        b
    };
    let mut inj = injector(&sensor);
    for (run, pidfs, what) in [
        (1, LEADER + 1, "another leader, in A1"),
        (2, LEADER, "A1's leader, in A2, which has no helper"),
        (1, LEADER, "A1's leader, in A1 (the control)"),
    ] {
        show(&format!("inject a helper's record: {what}"));
        inject_numbered(&mut inj, &forged(run, pidfs), run);
        pump_for(&mut c, &mut src, Duration::from_millis(20));
    }
    finish(&mut c, &mut src, &origins, &mut a1);
    finish(&mut c, &mut src, &origins, &mut a2);
    let j1 = assert_incomplete(&c, &a1, None);
    let j2 = assert_incomplete(&c, &a2, None);
    show(&format!(
        "A1 rejects {:?}; A2 rejects {:?}",
        j1.rejects, j2.rejects
    ));
    let why = |j: &Journal| {
        j.rejects
            .iter()
            .map(|(w, r)| (*w, r.pidfs))
            .collect::<Vec<_>>()
    };
    assert_eq!(why(&j1), [(Reject::NotHelper, LEADER + 1)]);
    assert_eq!(why(&j2), [(Reject::NotHelper, LEADER)]);
    let admitted: Vec<&SensorRecord> = j1
        .events
        .iter()
        .filter(|e| e.kind == collect::K_HELPER_WRITE)
        .collect();
    assert_eq!(admitted.len(), 1, "the control is admitted");
    assert_eq!(admitted[0].pidfs, LEADER);
    assert!(
        !j2.events.iter().any(|e| e.kind == collect::K_HELPER_WRITE),
        "A2 admitted a helper's record"
    );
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
    c.end(a1.slot).expect("end A1");
    loop {
        c.poll(&mut src, Instant::now());
        if origins.closure(&enrolled).expect("closure").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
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
        .close(a1.slot, &mut src, Instant::now())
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

// ---- closure, late events and recovery (bn-2g38) ----

/// Cgroups the tests make under the guest's cgroup2 root, removed on drop
/// (once empty).
struct Cgroup(PathBuf);

impl Cgroup {
    fn new(name: &str) -> Self {
        let p = PathBuf::from(format!("/sys/fs/cgroup/collect-{name}"));
        std::fs::create_dir(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        Self(p)
    }

    /// Moves process `pid` into the cgroup.
    fn admit(&self, pid: libc::pid_t) {
        std::fs::write(self.0.join("cgroup.procs"), pid.to_string())
            .unwrap_or_else(|e| panic!("move {pid} into {}: {e}", self.0.display()));
    }

    /// Whether a task is in the cgroup, as the kernel says.
    fn populated(&self) -> bool {
        let ev = std::fs::read_to_string(self.0.join("cgroup.events")).expect("cgroup.events");
        ev.lines().any(|l| l == "populated 1")
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// The test process adopts orphans, so it can reap a survivor whose root
/// has exited: a task leaves its run's live count only once reaped.
fn subreaper() {
    // SAFETY: prctl with integer arguments.
    assert_eq!(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1_u64, 0_u64, 0_u64, 0_u64) },
        0
    );
}

/// The tag of a survivor's first report, its PID.
const SURVIVOR: u64 = 1 << 63;

/// A root whose child outlives it. The child says its PID (tagged
/// [`SURVIVOR`]) and then writes the run's file every 5 ms, saying its
/// count after each write, until the run's hold ends. The root writes `n`
/// times and exits when its late pipe ends.
fn with_survivor(n: u64) -> impl FnOnce(Ctx) -> ! {
    move |x| {
        // SAFETY: fork in the root, which runs no other thread.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            exit(4);
        }
        if pid == 0 {
            say(x, SURVIVOR | u64::from(std::process::id()));
            let mut k = 0_u64;
            loop {
                let mut p = libc::pollfd {
                    fd: x.hold,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: polling one live pollfd for 5 ms.
                if unsafe { libc::poll(&raw mut p, 1, 5) } < 0 {
                    exit(3);
                }
                if p.revents & libc::POLLHUP != 0 {
                    exit(0);
                }
                // SAFETY: writing one byte from a live array.
                if unsafe { libc::write(x.file, b"s".as_ptr().cast(), 1) } != 1 {
                    // The exit status names the error: 100 + errno.
                    exit(100 + std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
                }
                k += 1;
                say(x, k);
            }
        }
        write_n(x, n, Duration::ZERO);
        wait_eof(x.late);
        exit(0)
    }
}

/// A root that writes every 2 ms until its hold ends, then says how many
/// times it wrote and exits: the ground truth of a run the collector
/// loses records of.
fn steady() -> impl FnOnce(Ctx) -> ! {
    |x| {
        let mut k = 0_u64;
        loop {
            let mut p = libc::pollfd {
                fd: x.hold,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: polling one live pollfd for 2 ms.
            if unsafe { libc::poll(&raw mut p, 1, 2) } < 0 {
                exit(3);
            }
            if p.revents & libc::POLLHUP != 0 {
                say(x, k);
                exit(0);
            }
            // SAFETY: writing one byte from a live array.
            if unsafe { libc::write(x.file, b"x".as_ptr().cast(), 1) } != 1 {
                exit(1);
            }
            k += 1;
        }
    }
}

/// A survivor's identity and the writes it has said it made.
struct Survivor {
    pid: libc::pid_t,
    pidfs: u64,
    writes: u64,
    _pidfd: OwnedFd,
}

impl Survivor {
    /// Waits, calling `tick` between looks, for the survivor of `root` to
    /// say its PID.
    fn of(root: &Root, mut tick: impl FnMut()) -> Self {
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(v) = root.report()
                && v & SURVIVOR != 0
            {
                let pid = libc::pid_t::try_from(v & !SURVIVOR).expect("a PID");
                let handle = pidfd_open(pid);
                let pidfs = nix::sys::stat::fstat(handle.as_fd())
                    .expect("fstat the pidfd")
                    .st_ino;
                return Self {
                    pid,
                    pidfs,
                    writes: 0,
                    _pidfd: handle,
                };
            }
            assert!(Instant::now() < end, "the survivor never said its PID");
            tick();
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Reads the reports the survivor made since the last look.
    fn update(&mut self, root: &Root) -> u64 {
        while let Some(v) = root.report() {
            if v & SURVIVOR == 0 {
                self.writes = v;
            }
        }
        self.writes
    }

    /// Reaps it once its hold has ended.
    fn reap(&self) {
        let mut st = 0;
        // SAFETY: reaping a child this subreaper adopted.
        let r = unsafe { libc::waitpid(self.pid, &raw mut st, 0) };
        assert_eq!(r, self.pid, "reap the survivor");
    }
}

/// The journals of an earlier collector of the test, started again on
/// the same directories (a restarted service).
fn reopen(name: &str) -> (Journals, PathBuf) {
    let dir = PathBuf::from(format!("/out/collect-{name}"));
    let status = PathBuf::from(format!("/tiny/collect-{name}/status.log"));
    let cfg = journal::Config::new(dir, status.clone());
    (
        Journals::start(cfg).unwrap_or_else(|e| panic!("restart the journals: {e}")),
        status,
    )
}

/// Reads 8 bytes from `fd` within 30 s; `None` at end of file.
fn read_u64(fd: &OwnedFd) -> Option<u64> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd.
    let n = unsafe { libc::poll(&raw mut p, 1, 30_000) };
    assert_eq!(n, 1, "nothing within 30 s");
    let mut b = [0_u8; 8];
    (nix::unistd::read(fd, &mut b).expect("read") == 8).then(|| u64::from_ne_bytes(b))
}

/// A child process the test runs, killed and reaped on drop unless
/// [`kill`] did it: a test that fails leaves no collector holding files on
/// the results disk.
struct Child(libc::pid_t);

impl Drop for Child {
    fn drop(&mut self) {
        if self.0 > 0 {
            // SAFETY: signalling and reaping our own child.
            unsafe {
                libc::kill(self.0, libc::SIGKILL);
                libc::waitpid(self.0, std::ptr::null_mut(), 0);
            }
        }
    }
}

/// A child process: `body`, which never returns; a panic in it ends the
/// child with status 9.
fn fork_child(body: impl FnOnce() -> std::convert::Infallible) -> Child {
    // SAFETY: the child runs body and ends with _exit; the test holds
    // ONE_AT_A_TIME, so no other test's thread works meanwhile.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(body));
        exit(9);
    }
    Child(pid)
}

/// In a forked child: closes its copies of `root`'s pipe ends, so that the
/// test's closing its own ends still ends the root's waits. The pidfd is
/// kept.
fn close_ends(root: &Root) {
    let fds = [
        Some(root.go.as_raw_fd()),
        Some(root.report.as_raw_fd()),
        root.hold.as_ref().map(std::os::fd::AsRawFd::as_raw_fd),
        root.late.as_ref().map(std::os::fd::AsRawFd::as_raw_fd),
    ];
    for fd in fds.into_iter().flatten() {
        // SAFETY: closing this process's copy; the struct is never used
        // for these ends here again.
        unsafe { libc::close(fd) };
    }
}

/// SIGKILLs the child and reaps it.
fn kill(mut child: Child) {
    let pid = std::mem::replace(&mut child.0, 0);
    // SAFETY: signalling and reaping our own child.
    unsafe {
        assert_eq!(libc::kill(pid, libc::SIGKILL), 0);
        let mut st = 0;
        assert_eq!(libc::waitpid(pid, &raw mut st, 0), pid);
        assert!(libc::WIFSIGNALED(st) && libc::WTERMSIG(st) == libc::SIGKILL);
    }
}

/// The close detail of the run's journal, and its last counters snapshot.
fn fence_of(j: &Journal) -> (String, collect::Snapshot) {
    let detail = String::from_utf8(j.close.as_ref().expect("a CLOSE").detail.clone())
        .expect("an ASCII detail");
    let snap = j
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
    (detail, snap)
}

/// S08 closure: a run whose root exited and whose child left its cgroup
/// has an empty cgroup and a live task. The collector refuses to close it
/// for as long as the child lives, and closes it once the child is gone
/// and reaped, with the child's writes in it; the fence is the sequence
/// counter read then, and the last snapshot is that fence with live 0. A
/// run with no child closes clean at its fence. (A1's verdict is
/// violated: its journal holds the child's cgroup departure, which the
/// test made, a `cgroup.stay` violation, bn-g5qr.)
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn an_empty_cgroup_is_not_closure_and_a_run_closes_at_its_fence() {
    in_guest();
    let _turn = turn();
    subreaper();
    let (sensor, _pins) = load(SENSOR_OBJECT, "emptycg");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("emptycg", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let cg = Cgroup::new("emptycg-A1");
    let out = Cgroup::new("emptycg-out");
    let mut a1 = start_in(
        "A1",
        1,
        Some(&cg),
        &sensor,
        &origins,
        &mut c,
        &mut src,
        with_survivor(5),
    );
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::ZERO);
        exit(0)
    });
    let mut s = Survivor::of(&a1.root, || {
        c.poll(&mut src, Instant::now());
    });
    out.admit(s.pid);
    pump_until(
        &mut c,
        &mut src,
        "the survivor writes",
        Duration::from_secs(20),
        |_| s.update(&a1.root) >= 3,
    );
    drop(a1.root.late.take());
    pump_until(
        &mut c,
        &mut src,
        "A1's root exits",
        Duration::from_secs(20),
        |_| a1.root.exited(),
    );
    assert!(!cg.populated(), "A1's cgroup is empty");
    c.end(a1.slot).expect("end A1");
    let until = Instant::now() + Duration::from_millis(500);
    let mut refused = 0;
    while Instant::now() < until {
        match c.close(a1.slot, &mut src, Instant::now()) {
            Err(CollectError::Live { slot: 1, live }) if live >= 1 => refused += 1,
            other => panic!("A1 closed while its survivor lives, its cgroup empty: {other:?}"),
        }
        c.poll(&mut src, Instant::now());
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!cg.populated(), "A1's cgroup stayed empty");
    let alive = s.update(&a1.root);
    drop(a1.root.hold.take());
    s.reap();
    let writes = s.update(&a1.root);
    show(&format!(
        "A1: closure refused {refused} times over 500 ms with its cgroup empty; the survivor \
         wrote {alive} times by then and {writes} in all"
    ));
    assert!(refused > 0);
    close_when_live_0(&mut c, &mut src, &mut a1);
    origins
        .release(a1.enrolled.take().expect("enrolled"))
        .expect("release A1");
    finish(&mut c, &mut src, &origins, &mut a2);
    // A1: every write of root and survivor, the survivor's after the
    // root's exit among them, and a CLOSE complete at its fence.
    let j1 = read(&c, &a1);
    assert_eq!(j1.incomplete(), Vec::<String>::new(), "A1");
    let w = j1.writes_to(a1.root.ino);
    assert_eq!(
        w.len() as u64,
        5 + writes,
        "A1: root's and survivor's writes"
    );
    assert_eq!(
        w.iter().filter(|e| e.pidfs == s.pidfs).count() as u64,
        writes,
        "A1: the survivor's writes"
    );
    let (detail, snap) = fence_of(&j1);
    assert_eq!(snap.counters.live, 0, "A1's last snapshot has no live task");
    assert!(
        detail.starts_with(&format!(
            "basis=live-zero epoch={:016x} seq={} ",
            sensor.epoch(),
            snap.counters.seq
        )),
        "{detail}"
    );
    expect_class(&a1, Class::Violated);
    // A2: clean, closed at its fence.
    assert_clean(&c, &a2, 10);
    let (detail, snap) = fence_of(&read(&c, &a2));
    assert_eq!(snap.counters.live, 0);
    assert!(
        detail.starts_with(&format!(
            "basis=live-zero epoch={:016x} seq={} ",
            sensor.epoch(),
            snap.counters.seq
        )),
        "{detail}"
    );
    finish_and_judge(c, &status);
}

/// S08 `collkill`: the collector, in a process of its own, is killed
/// (`SIGKILL`) while its runs write, the sensor's maps kept. A new collector on the
/// same journals recovers: each run's journal gets `RESUME`, the runs are
/// open again, take their writes after the restart, close at their fence
/// and are incomplete for good. A run registered after recovery is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn a_collector_killed_with_the_maps_kept_resumes_and_its_runs_are_incomplete() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "collkill");
    let origins = Origins::of(&sensor).expect("origin maps");
    let roots: Vec<(&'static str, u64, Root)> = [("A1", 1), ("A2", 2)]
        .into_iter()
        .map(|(l, slot)| (l, slot, park(l, steady())))
        .collect();
    let enrolled: Vec<Enrolled> = roots
        .iter()
        .map(|(l, slot, r)| {
            origins
                .enroll(*slot, r.pidfd.as_fd())
                .unwrap_or_else(|e| panic!("enroll {l}: {e}"))
        })
        .collect();
    let ids: Vec<RunId> = roots
        .iter()
        .map(|(l, slot, _)| run_id(sensor.epoch(), l, *slot))
        .collect();
    let (ready_r, ready_w) = pipe();
    let (ready_r, ready_w) = (owned(ready_r), owned(ready_w));
    let collector_pid = fork_child(|| {
        for (_, _, r) in &roots {
            close_ends(r);
        }
        let (mut c, _) = collector("collkill", &sensor, Config::default());
        let mut src = Live::open(&sensor, &origins).expect("the ring");
        for (((_, slot, _), e), id) in roots.iter().zip(&enrolled).zip(&ids) {
            c.register(
                *slot,
                *id,
                Role::Run,
                e.origin().pidfs,
                e.counters(),
                &mut src,
                Instant::now(),
            )
            .expect("register");
        }
        assert_eq!(nix::unistd::write(&ready_w, b"r").expect("ready"), 1);
        loop {
            c.poll(&mut src, Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    drop(ready_w);
    let mut b = [0_u8; 1];
    assert_eq!(
        nix::unistd::read(&ready_r, &mut b).expect("the collector's ready byte"),
        1,
        "the collector child failed before its runs were registered"
    );
    for (_, _, r) in &roots {
        r.release();
    }
    std::thread::sleep(Duration::from_millis(700));
    kill(collector_pid);
    let killed_at = Instant::now();
    // The restarted collector, same load, same journals.
    let (j, status) = reopen("collkill");
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let mut c = Collector::new(sensor.epoch(), j, Config::default(), &misses).expect("collector");
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let rec = c.recover(&src, Instant::now()).expect("recover");
    show(&format!("collkill: recovered {rec:?}"));
    let mut want = ids.clone();
    want.sort_unstable();
    assert_eq!(rec.resumed, want);
    assert_eq!(c.take_isolations().len(), 2, "an isolation request each");
    let mut runs: Vec<Run> = roots
        .into_iter()
        .zip(enrolled)
        .zip(ids)
        .map(|(((label, slot, root), e), id)| Run {
            label,
            slot,
            id,
            root,
            enrolled: Some(e),
            closure: None,
        })
        .collect();
    pump_for(&mut c, &mut src, Duration::from_millis(300));
    let mut a3 = start("A3", 3, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::ZERO);
        exit(0)
    });
    for r in &mut runs {
        finish(&mut c, &mut src, &origins, r);
    }
    finish(&mut c, &mut src, &origins, &mut a3);
    for r in &runs {
        let truth = r.root.report().expect("the root's count");
        let j = read(&c, r);
        let resume = j
            .scan
            .records
            .iter()
            .find_map(Record::resume)
            .unwrap_or_else(|| panic!("{}: no RESUME", r.label));
        let after = j
            .scan
            .records
            .iter()
            .skip_while(|x| x.kind != Kind::Resume)
            .filter(|x| {
                x.kind == Kind::Event
                    && SensorRecord::decode(&x.payload).is_ok_and(|e| e.kind == K_VFS_WRITE)
            })
            .count();
        show(&format!(
            "{}: wrote {truth}, {} journaled ({after} after the restart, {:?} after the kill); \
             RESUME {resume:?}",
            r.label,
            j.writes_to(r.root.ino).len(),
            killed_at.elapsed()
        ));
        assert!(
            after > 0,
            "{}: nothing journaled after the restart",
            r.label
        );
        assert!(j.writes_to(r.root.ino).len() as u64 <= truth);
        assert!(
            j.close.as_ref().is_some_and(|x| !x.complete),
            "{}: CLOSE complete",
            r.label
        );
        expect_class(r, Class::Incomplete);
    }
    assert_clean(&c, &a3, 10);
    finish_and_judge(c, &status);
}

/// S08 `restart` and `stale`: the loader and collector, one process,
/// killed (`SIGKILL`) and the sensor's pins removed, so its maps are lost. A1's
/// root had exited with its cgroup empty and its child, moved out of the
/// cgroup, still writing. On a new load, recovery gives A1 and A2
/// `RESUME` and `EPOCHLOST` and closes neither, empty cgroup or not. B1,
/// on A1's slot in the new load, gets none of the survivor's writes, and a
/// stale record of A1's epoch put in the new ring before B1's own is
/// rejected, not routed to B1 by its slot. B2, on A2's slot, is clean
/// while the survivor writes on.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn a_lost_epoch_closes_nothing_and_its_survivor_never_reaches_a_new_run() {
    in_guest();
    let _turn = turn();
    subreaper();
    let cg = Cgroup::new("epochlost-A1");
    let out = Cgroup::new("epochlost-out");
    let a1_root = park("A1", with_survivor(5));
    cg.admit(a1_root.pid);
    let a2_root = park("A2", steady());
    let (ready_r, ready_w) = pipe();
    let (ready_r, ready_w) = (owned(ready_r), owned(ready_w));
    // The loader and collector of the first load: it loads the sensor,
    // enrolls and registers A1 and A2, says its epoch and collects.
    let first = fork_child(|| {
        close_ends(&a1_root);
        close_ends(&a2_root);
        let (sensor, pins) = load(SENSOR_OBJECT, "epochlost");
        std::mem::forget(pins);
        let origins = Origins::of(&sensor).expect("origin maps");
        let (mut c, _) = collector("epochlost", &sensor, Config::default());
        let mut src = Live::open(&sensor, &origins).expect("the ring");
        for (label, slot, root) in [("A1", 1, &a1_root), ("A2", 2, &a2_root)] {
            // The claim is never released: this process is killed.
            let e = origins.enroll(slot, root.pidfd.as_fd()).expect("enroll");
            c.register(
                slot,
                run_id(sensor.epoch(), label, slot),
                Role::Run,
                e.origin().pidfs,
                e.counters(),
                &mut src,
                Instant::now(),
            )
            .expect("register");
        }
        let epoch = sensor.epoch().to_ne_bytes();
        assert_eq!(nix::unistd::write(&ready_w, &epoch).expect("ready"), 8);
        loop {
            c.poll(&mut src, Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    drop(ready_w);
    let e1 = read_u64(&ready_r).expect("the first load's epoch");
    let mut a1 = Run {
        label: "A1",
        slot: 1,
        id: run_id(e1, "A1", 1),
        root: a1_root,
        enrolled: None,
        closure: None,
    };
    let mut a2 = Run {
        label: "A2",
        slot: 2,
        id: run_id(e1, "A2", 2),
        root: a2_root,
        enrolled: None,
        closure: None,
    };
    a1.root.release();
    a2.root.release();
    let mut s = Survivor::of(&a1.root, || {});
    out.admit(s.pid);
    let end = Instant::now() + Duration::from_secs(20);
    while s.update(&a1.root) < 5 {
        if Instant::now() >= end {
            let proc = |what: &str| {
                std::fs::read_to_string(format!("/proc/{}/{what}", s.pid))
                    .unwrap_or_else(|e| format!("({e})"))
            };
            panic!(
                "the survivor does not write: {} writes; stat {}; status {}; wchan {}; stack {}",
                s.writes,
                proc("stat"),
                proc("status"),
                proc("wchan"),
                proc("stack")
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(a1.root.late.take());
    while !a1.root.exited() {
        assert!(Instant::now() < end, "A1's root does not exit");
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(!cg.populated(), "A1's cgroup is empty");
    std::thread::sleep(Duration::from_millis(200));
    // The loader is killed and its pins removed: nothing holds the first
    // load's maps any more.
    kill(first);
    drop(Pins(PathBuf::from("/sys/fs/bpf/playpen-collect-epochlost")));
    let before_load = s.update(&a1.root);
    let (sensor, _pins) = load(SENSOR_OBJECT, "epochlost2");
    assert_ne!(sensor.epoch(), e1);
    let origins = Origins::of(&sensor).expect("origin maps");
    let (j, status) = reopen("epochlost");
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let mut c = Collector::new(sensor.epoch(), j, Config::default(), &misses).expect("collector");
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let rec = c.recover(&src, Instant::now()).expect("recover");
    show(&format!("epochlost: recovered {rec:?}"));
    let mut want = vec![a1.id, a2.id];
    want.sort_unstable();
    assert_eq!(rec.epoch_lost, want, "both runs of the lost epoch");
    assert!(rec.resumed.is_empty() && c.open_runs().is_empty());
    assert!(!cg.populated(), "A1's cgroup is still empty");
    assert_eq!(
        c.close(a1.slot, &mut src, Instant::now()),
        Err(CollectError::Slot(1)),
        "nothing of the lost epoch can be closed"
    );
    // A stale record of A1's epoch, numbered as B1's first: A1's genuine
    // first write.
    let stale = *read(&c, &a1)
        .events
        .iter()
        .find(|e| e.kind == K_VFS_WRITE)
        .expect("a write of A1");
    // B1 on A1's slot: released, it waits for its late pipe; the stale
    // record goes into the new ring first, then B1 writes, and only then
    // does the collector read.
    let mut b1 = start("B1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        wait_eof(x.late);
        write_n(x, 10, Duration::from_millis(2));
        say(x, 10);
        wait_eof(x.hold);
        exit(0)
    });
    let mut stale_bytes = stale;
    stale_bytes.seq = 1;
    let mut inj = injector(&sensor);
    inject(&mut inj, &stale_bytes.encode());
    let during_b1 = s.update(&a1.root);
    drop(b1.root.late.take());
    let end = Instant::now() + Duration::from_secs(20);
    while b1.root.report().is_none() {
        assert!(Instant::now() < end, "B1 does not write");
        std::thread::sleep(Duration::from_millis(1));
    }
    finish(&mut c, &mut src, &origins, &mut b1);
    let mut b2 = start("B2", 2, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 10, Duration::from_millis(5));
        exit(0)
    });
    finish(&mut c, &mut src, &origins, &mut b2);
    let after_b2 = s.update(&a1.root);
    drop(a1.root.hold.take());
    drop(a2.root.hold.take());
    s.reap();
    let total = s.update(&a1.root);
    let mut a2_exit = false;
    while !a2_exit {
        a2_exit = a2.root.exited();
        std::thread::sleep(Duration::from_millis(1));
    }
    show(&format!(
        "survivor: {before_load} writes before the new load, {during_b1} when B1 started, \
         {after_b2} after B2, {total} in all; collector {:?}",
        c.stats()
    ));
    assert!(
        after_b2 > during_b1,
        "the survivor wrote while B1 and B2 ran"
    );
    for r in [&a1, &a2] {
        let j = read(&c, r);
        let kinds: Vec<Kind> = j.scan.records.iter().map(|x| x.kind).collect();
        assert!(kinds.contains(&Kind::Resume), "{}: {kinds:?}", r.label);
        assert!(kinds.contains(&Kind::EpochLost), "{}: {kinds:?}", r.label);
        assert!(j.close.is_none(), "{}: closed", r.label);
        expect_class(r, Class::Incomplete);
    }
    let jb1 = read(&c, &b1);
    assert!(
        jb1.events.iter().all(|e| e.epoch == sensor.epoch()),
        "B1 holds an event of the lost epoch"
    );
    assert!(
        jb1.rejects
            .iter()
            .any(|(why, r)| *why == Reject::Epoch && r.epoch == e1),
        "B1: the stale record is not rejected: {:?}",
        jb1.rejects
    );
    expect_class(&b1, Class::Incomplete);
    for (r, j) in [(&b1, jb1), (&b2, read(&c, &b2))] {
        assert!(
            j.events
                .iter()
                .all(|e| e.pidfs != s.pidfs && e.pid != u32::try_from(s.pid).unwrap_or(0)),
            "{}: a write of the survivor",
            r.label
        );
        assert_eq!(j.writes_to(r.root.ino).len(), 10, "{}", r.label);
    }
    assert_clean(&c, &b2, 10);
    finish_and_judge(c, &status);
}

/// A record reserved before a run's closure and committed after it (the
/// injector holds its reservation for a test's delay, longer than the
/// close drain): the run closes incomplete, the record arrives late, the
/// journal refuses it, and the status log and a marker name the run. A run
/// that closed complete and then gets a late record is incomplete to the
/// evaluator.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn a_record_held_back_past_close_is_a_late_event() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "late");
    let origins = Origins::of(&sensor).expect("origin maps");
    let cfg = Config {
        close_drain: Duration::from_millis(1),
        ..Config::default()
    };
    let (mut c, status) = collector("late", &sensor, cfg);
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut inj = injector(&sensor);
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 3, Duration::ZERO);
        exit(0)
    });
    let mut a2 = start("A2", 2, &sensor, &origins, &mut c, &mut src, |x| {
        write_n(x, 3, Duration::ZERO);
        say(x, 3);
        wait_eof(x.hold);
        exit(0)
    });
    pump_until(
        &mut c,
        &mut src,
        "A1 exits",
        Duration::from_secs(20),
        |_| a1.root.exited(),
    );
    pump_for(&mut c, &mut src, Duration::from_millis(50));
    // The held record: A1's own first write again.
    let held = genuine(&c, &a1).encode();
    {
        let mut v = [0_u8; INJ + 8];
        v[..152].copy_from_slice(&held);
        v[INJ..].copy_from_slice(&152_u64.to_ne_bytes());
        let mut m: Array<&mut MapData, [u8; INJ + 8]> =
            Array::try_from(inj.map_mut("inj").expect("inj")).expect("inj array");
        m.set(0, &v, 0).expect("write inj");
        let mut cfg: Array<&mut MapData, u64> =
            Array::try_from(inj.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
        // 64 loops of 2^21 rounds: far longer than the close below.
        cfg.set(2, &(1_u64 << 21), 0).expect("the spin rounds");
        cfg.set(4, &1, 0).expect("commit after the spin");
        cfg.set(0, &u64::from(std::process::id()), 0)
            .expect("set the injector's thread group");
    }
    c.end(a1.slot).expect("end A1");
    let before = src.positions();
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
    {
        let mut cfg: Array<&mut MapData, u64> =
            Array::try_from(inj.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
        cfg.set(0, &0, 0)
            .expect("clear the injector's thread group");
    }
    close_when_live_0(&mut c, &mut src, &mut a1);
    let spun = spinner.join().expect("the spinner");
    let late_before = c.stats().late;
    pump_until(
        &mut c,
        &mut src,
        "the held record",
        Duration::from_secs(5),
        |c| c.stats().late > late_before,
    );
    origins
        .release(a1.enrolled.take().expect("enrolled"))
        .expect("release A1");
    show(&format!(
        "A1: the reservation was held {spun:?}; {:?}",
        c.stats()
    ));
    let j1 = read(&c, &a1);
    assert!(j1.close.as_ref().is_some_and(|x| !x.complete));
    assert!(j1.has_gap(collect::gap::CLOSE_UNDRAINED), "{:?}", j1.gaps);
    // A2 closes complete, then a copy of its own record arrives.
    finish(&mut c, &mut src, &origins, &mut a2);
    assert_clean(&c, &a2, 3);
    let copy = genuine(&c, &a2).encode();
    inject(&mut inj, &copy);
    let late_before = c.stats().late;
    pump_until(
        &mut c,
        &mut src,
        "A2's late record",
        Duration::from_secs(5),
        |c| c.stats().late > late_before,
    );
    let log = std::fs::read_to_string(&status).expect("the status log");
    for r in [&a1, &a2] {
        assert!(
            log.lines()
                .any(|l| l == format!("LATE-EVENT run={} kind=Event", r.id)),
            "{}: no LATE-EVENT line in {log}",
            r.label
        );
        assert!(
            c.journals().late_path(r.id).exists(),
            "{}: no late marker",
            r.label
        );
        // Replace what assert_clean expected: the late record makes A2
        // incomplete to the evaluator.
        EXPECTED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(_, id, _)| *id != r.id);
        expect_class(r, Class::Incomplete);
    }
    finish_and_judge(c, &status);
}

/// The class the evaluator must give `run`, replacing what an earlier
/// assertion set.
fn expect_instead(run: &Run, class: Class) {
    EXPECTED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .retain(|(_, id, _)| *id != run.id);
    expect_class(run, class);
}

/// Review th-v2c9s9: runs A1, A3, A4 and A5 take slot 1 in turn in one
/// epoch, each closing clean. A copy of a closed run's record arrives (1)
/// while the next run of the slot is open, (2) after a later run closed,
/// (3) after the collector restarts: each time it is a late event of the
/// run whose sequence interval holds it, and no other run of the slot is
/// blamed. A5, never sent a late record, stays clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_collect"]
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn a_late_record_goes_to_the_run_of_its_slot_whose_interval_holds_it() {
    in_guest();
    let _turn = turn();
    let (sensor, _pins) = load(SENSOR_OBJECT, "gens");
    let origins = Origins::of(&sensor).expect("origin maps");
    let (mut c, status) = collector("gens", &sensor, Config::default());
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut inj = injector(&sensor);
    let three = |x: Ctx| -> ! {
        write_n(x, 3, Duration::ZERO);
        exit(0)
    };
    let late_to = |c: &mut Collector, src: &mut Live<'_>, inj: &mut Ebpf, rec: SensorRecord| {
        let before = c.stats().late;
        inject(inj, &rec.encode());
        pump_until(c, src, "the late record", Duration::from_secs(5), |c| {
            c.stats().late > before
        });
        assert_eq!(c.stats().late, before + 1, "one owner");
    };
    let mut a1 = start("A1", 1, &sensor, &origins, &mut c, &mut src, three);
    finish(&mut c, &mut src, &origins, &mut a1);
    assert_clean(&c, &a1, 3);
    let rec1 = genuine(&c, &a1);
    // (1) A3 open on the slot.
    let mut a3 = start("A3", 1, &sensor, &origins, &mut c, &mut src, holder(3));
    pump_until(
        &mut c,
        &mut src,
        "A3 writes",
        Duration::from_secs(20),
        |_| a3.root.report().is_some(),
    );
    late_to(&mut c, &mut src, &mut inj, rec1);
    finish(&mut c, &mut src, &origins, &mut a3);
    assert_clean(&c, &a3, 3);
    // (2) A3's record after A4, a later run of the slot, closed.
    let mut a4 = start("A4", 1, &sensor, &origins, &mut c, &mut src, three);
    finish(&mut c, &mut src, &origins, &mut a4);
    assert_clean(&c, &a4, 3);
    let rec3 = genuine(&c, &a3);
    late_to(&mut c, &mut src, &mut inj, rec3);
    let mut a5 = start("A5", 1, &sensor, &origins, &mut c, &mut src, three);
    finish(&mut c, &mut src, &origins, &mut a5);
    assert_clean(&c, &a5, 3);
    let rec4 = genuine(&c, &a4);
    // (3) A4's record after a restart of the collector, the maps kept.
    drop(src);
    c.finish().expect("finish");
    let (j, _) = reopen("gens");
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let mut c = Collector::new(sensor.epoch(), j, Config::default(), &misses).expect("collector");
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let rec = c.recover(&src, Instant::now()).expect("recover");
    assert_eq!(rec.closed.len(), 4, "{rec:?}");
    late_to(&mut c, &mut src, &mut inj, rec4);
    let log = std::fs::read_to_string(&status).expect("the status log");
    for (r, late) in [(&a1, true), (&a3, true), (&a4, true), (&a5, false)] {
        let word = format!("run={}", r.id);
        let lines: Vec<&str> = log
            .lines()
            .filter(|l| l.split(' ').any(|w| w == word))
            .collect();
        show(&format!("{}: {lines:?}", r.label));
        if late {
            assert_eq!(
                lines,
                [format!("LATE-EVENT run={} kind=Event", r.id)],
                "{}",
                r.label
            );
            expect_instead(r, Class::Incomplete);
        } else {
            assert_eq!(lines, Vec::<&str>::new(), "{}", r.label);
        }
    }
    finish_and_judge(c, &status);
}
