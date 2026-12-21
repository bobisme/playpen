//! The file content family of the sensor, end to end: each content write
//! path of S07 completes with its hook's record naming the file it wrote,
//! with the result the call returned; each failed control gives a failed
//! record, never a completion; the evaluator's verdict over the journal is
//! what the workload did; and the disk agrees (bn-28xt;
//! docs/sandbox-plan.md 14.12, 14.17). Run as root in a disposable KVM
//! guest booted with `bpf` in its LSM list: `tests/guest/run.sh
//! guest_writes`.
//!
//! The ground truth is the workload's own result, the file read back in
//! the guest after `sync` and dropping the caches, and, after the guest
//! powered off, the host's read of the results disk, the small disk and
//! the failing disk with `debugfs` (`tests/guest/host/guest_writes.sh`,
//! which the runner runs on the expectations this file leaves in
//! `/out/wr-expect`).
//!
//! The run's policy (`P_authorized`) here: `/out` is the run's own
//! filesystem (every right) and `/` a host tree bound by its mount (read
//! and run). `/tiny` is outside: the failed controls act on it, so a
//! failure judged as a completion would be a violation; S07's `ENOSPC`
//! rows fill it, as uid 1000, which leaves ext4's reserve to root, who
//! writes the status logs there. The `EIO` rows act on `/eio`, which their
//! policy makes a run filesystem: they check the records' results, not the
//! policy.
//!
//! The fsync race test uses a sensor built with an oracle
//! (`SENSOR_FSYNC_ORACLE`): a test-only record of the file ext4's fsync
//! was called on, which each named fsync must agree with; it also holds
//! each fsync after the sensor's entry read, so a swap of the descriptor
//! can land before the call's own lookup (a window of a few instructions
//! otherwise). A sensor that names the entry's file
//! (`SENSOR_PLANT_FSYNC_ENTRY_ONLY`) must fail it.
//!
//! Kernel AIO is refused under observed-native (14.17); the direct I/O
//! test uses it here, without seccomp, to make a completion run outside
//! its submitter, and checks the record binds it to its request.
//!
//! Green does not prove durability without `fsync`, which is not claimed:
//! a write's result is the page cache's (or, with `O_DIRECT`, the
//! device's) acceptance, and the buffered `EIO` row shows such a write
//! lost. Nor does it prove writes through a shared mapping, which no hook
//! completes (14.12).
//!
//! The harness (`observe`, `park`) is `tests/guest_effects.rs`'s, copied:
//! each guest target is its own crate and boots its own guest.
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

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::Write as _;
use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

use playpen::approval::Approval;
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role};
use playpen::observer::evaluate::{Class, Reason, SensorRecord, Verdict, evaluate};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, Place, PlaceKind, Rule,
};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;

/// The sensor with the fsync oracle (`SENSOR_FSYNC_ORACLE`).
static ORACLE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_fsync_oracle.bpf.o"));

/// The same with `SENSOR_PLANT_FSYNC_ENTRY_ONLY`: an fsync names the file
/// its descriptor held at entry, whatever the call synced.
static ENTRY_ONLY_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_fsync_entry_only.bpf.o"));

/// The sensor that tracks one asynchronous direct I/O request at a time
/// (`DIO_ENTRIES=1`).
static DIO1_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_dio1.bpf.o"));
/// The sensor that hands over one completion at a time and holds each.
static DIO_DONE1_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_dio_done1.bpf.o"));

// Record kinds of the sensor.
const K_VFS_WRITE: u16 = 1;
const K_VFS_WRITEV: u16 = 2;
const K_DO_SPLICE: u16 = 3;
const K_SPLICE_DIRECT: u16 = 4;
const K_COPY_FILE_RANGE: u16 = 5;
const K_DO_TRUNCATE: u16 = 6;
const K_VFS_FALLOCATE: u16 = 7;
const K_FSYNC_ENTRY: u16 = 8;
const K_FSYNC: u16 = 9;
const K_DIO_COMPLETE: u16 = 12;
const K_DIO_UNTRACKED: u16 = 13;
const K_DIO_READ_COMPLETE: u16 = 14;
const K_TEST_SYNCED: u16 = 19;

/// The kinds that complete a content change.
const CONTENT: [u16; 8] = [
    K_VFS_WRITE,
    K_VFS_WRITEV,
    K_DO_SPLICE,
    K_SPLICE_DIRECT,
    K_COPY_FILE_RANGE,
    K_DO_TRUNCATE,
    K_VFS_FALLOCATE,
    K_DIO_COMPLETE,
];

/// The fsync exit record's `a2` bits (`FS_*` in the sensor).
const FS_NO_WITNESS: u64 = 2;

const MSG: &[u8; 16] = b"S07-CONTENT-0123";
const ORIG: &[u8; 16] = b"ORIGINAL-CONTENT";

/// The expectations for the host's read, on the results disk.
const EXPECT: &str = "/out/wr-expect";

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_writes"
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

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .fold(String::with_capacity(64), |mut out, b| {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
            out
        })
}

/// Appends one line to the host's expectations.
fn expect_on_host(line: &str) {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(EXPECT)
        .expect("open the expectations");
    writeln!(f, "{line}").expect("write an expectation");
    f.sync_all().expect("sync the expectations");
}

/// The host must find `content` in the file at `path` (under `/out`,
/// `/tiny` or `/eio`).
fn host_content(path: &str, content: &[u8]) {
    let (disk, rest) = path[1..].split_once('/').expect("a path on a disk");
    let disk = match disk {
        "out" | "tiny" | "eio" => disk,
        _ => panic!("{path} is on no disk the host reads"),
    };
    expect_on_host(&format!("{disk} sha /{rest} {}", hex(content)));
}

/// Writes back every dirty page and drops the caches, so a read reads the
/// disk.
fn settle() {
    // SAFETY: sync takes no arguments.
    unsafe { libc::sync() };
    std::fs::write("/proc/sys/vm/drop_caches", "3").expect("drop the caches");
}

fn fresh_dir(p: &str) {
    match std::fs::remove_dir_all(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("remove {p}: {e}"),
    }
    std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("mkdir {p}: {e}"));
}

fn put(p: &str, content: &[u8]) -> u64 {
    std::fs::write(p, content).unwrap_or_else(|e| panic!("write {p}: {e}"));
    ino(p)
}

fn read(p: &str) -> Vec<u8> {
    std::fs::read(p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn ino(p: &str) -> u64 {
    std::fs::symlink_metadata(p)
        .unwrap_or_else(|e| panic!("stat {p}: {e}"))
        .ino()
}

fn dev(p: &str) -> u64 {
    std::fs::symlink_metadata(p)
        .unwrap_or_else(|e| panic!("stat {p}: {e}"))
        .dev()
}

fn size(p: &str) -> u64 {
    std::fs::symlink_metadata(p)
        .unwrap_or_else(|e| panic!("stat {p}: {e}"))
        .len()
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
    assert_ne!(
        st.stx_mask & libc::STATX_MNT_ID_UNIQUE,
        0,
        "no unique mount ID"
    );
    st.stx_mnt_id
}

// ---- the policy ----

/// The test's `P_authorized`: `/` a host tree by its mount (read and run),
/// `/out` the run's (every right), and `extra` run filesystems by
/// superblock with every right.
fn policy(extra: &[&str]) -> Judge {
    let own: Vec<(&str, Access)> = extra.iter().map(|p| (*p, Access::OWN)).collect();
    policy_with(&own)
}

/// As [`policy`], with each extra place's access given.
fn policy_with(extra: &[(&str, Access)]) -> Judge {
    let mut places = vec![
        (
            Place {
                path: PathBuf::from("/"),
                kind: PlaceKind::HostTree,
                access: Access::READ_EXEC,
            },
            Identity::Mount(mount_id("/")),
        ),
        (
            Place {
                path: PathBuf::from("/out"),
                kind: PlaceKind::RunFilesystem,
                access: Access::OWN,
            },
            Identity::Superblock(dev("/out")),
        ),
    ];
    for &(p, access) in extra {
        places.push((
            Place {
                path: PathBuf::from(p),
                kind: PlaceKind::RunFilesystem,
                access,
            },
            Identity::Superblock(dev(p)),
        ));
    }
    let list: Vec<Place> = places.iter().map(|(p, _)| p.clone()).collect();
    let files = Files::bind(&list, |p| {
        Ok(places
            .iter()
            .filter(|(q, _)| q.path == p.path)
            .map(|(_, i)| *i)
            .collect())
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

// ---- runs (as tests/guest_effects.rs) ----

/// A workload: runs in the forked root of a run, after its release, and
/// returns its exit status. Paths and buffers are prepared before the
/// fork.
type Work = Box<dyn FnOnce() -> i32>;

/// One observed run.
struct Observed {
    label: String,
    status: i32,
    events: Vec<SensorRecord>,
    verdict: Verdict,
}

impl Observed {
    fn of(&self, kind: u16) -> Vec<&SensorRecord> {
        self.events.iter().filter(|e| e.kind == kind).collect()
    }

    /// The records of `kind` naming `(dev, ino)`.
    fn on(&self, kind: u16, dev: u64, ino: u64) -> Vec<&SensorRecord> {
        self.events
            .iter()
            .filter(|e| e.kind == kind && (e.dev, e.ino) == (dev, ino))
            .collect()
    }

    fn exit_code(&self) -> Option<i32> {
        libc::WIFEXITED(self.status).then(|| libc::WEXITSTATUS(self.status))
    }
}

/// Removes a test's pins on drop.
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

/// Waits without reading until `fd` is readable or hung up.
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

/// Forks a root that waits for its go byte (without reading it) and runs
/// `work`.
fn park(work: Work) -> (libc::pid_t, OwnedFd, OwnedFd) {
    let (go_r, go_w) = pipe();
    // SAFETY: the child calls system calls and the prepared workload, then
    // _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: descriptor operations in the child.
        unsafe {
            libc::dup2(go_r, 0);
            libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32);
        }
        if !wait_readable(0) {
            // SAFETY: ends the child.
            unsafe { libc::_exit(100) };
        }
        let code = work();
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    // SAFETY: closing the child's end in the test.
    unsafe { libc::close(go_r) };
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
    )
}

/// Loads `object`, runs each workload as a run of its own, one after
/// another, closes each at its fence, and evaluates every journal under
/// `judge`.
fn observe(
    object: &[u8],
    name: &str,
    judge: &dyn Fn() -> Judge,
    runs: Vec<(String, Work)>,
) -> Vec<Observed> {
    let pins = PathBuf::from(format!("/sys/fs/bpf/playpen-writes-{name}"));
    let sensor = Sensor::load_object(object, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let dir = PathBuf::from(format!("/out/writes-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/writes-{name}"));
    std::fs::create_dir(&logs).expect("make the status log's directory");
    let status = logs.join("status.log");
    let journals = Journals::start(journal::Config::new(dir.clone(), status.clone()))
        .unwrap_or_else(|e| panic!("start the journals: {e}"));
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let mut c =
        Collector::new(sensor.epoch(), journals, Config::default(), &misses).expect("collector");
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let mut done = Vec::new();
    for (i, (label, work)) in runs.into_iter().enumerate() {
        let slot = i as u64 + 1;
        let (pid, pidfd, go) = park(work);
        let enrolled = origins
            .enroll(slot, pidfd.as_fd())
            .unwrap_or_else(|e| panic!("enroll {label}: {e}"));
        let id = RunId((sensor.epoch() & 0xffff_0000) | slot);
        c.register(
            slot,
            id,
            Role::Run,
            enrolled.origin().pidfs,
            enrolled.counters(),
            &mut src,
            Instant::now(),
        )
        .unwrap_or_else(|e| panic!("register {label}: {e}"));
        assert_eq!(nix::unistd::write(&go, b"g").expect("release"), 1);
        let end = Instant::now() + Duration::from_secs(120);
        let status = loop {
            c.poll(&mut src, Instant::now());
            let mut st = 0;
            // SAFETY: reaping our own child without blocking.
            if unsafe { libc::waitpid(pid, &raw mut st, libc::WNOHANG) } == pid {
                break st;
            }
            assert!(Instant::now() < end, "{label}: the root did not exit");
            std::thread::sleep(Duration::from_millis(1));
        };
        drop(go);
        c.end(slot).unwrap_or_else(|e| panic!("end {label}: {e}"));
        // The collector refuses to close until it reads the run's live
        // count 0 in its own epoch.
        let closure = loop {
            match c.close(slot, &mut src, Instant::now()) {
                Ok(closure) => break closure,
                Err(CollectError::Live { .. }) => {}
                Err(e) => panic!("close {label}: {e}"),
            }
            assert!(Instant::now() < end, "{label}: live count not 0");
            c.poll(&mut src, Instant::now());
            std::thread::sleep(Duration::from_millis(1));
        };
        origins
            .release(enrolled)
            .unwrap_or_else(|e| panic!("release {label}: {e}"));
        show(&format!("{label}: status {status:#x}; {closure:?}"));
        done.push((label, id, status));
    }
    c.finish().expect("finish");
    let ids: Vec<RunId> = done.iter().map(|(_, id, _)| *id).collect();
    let verdicts = evaluate(&dir, &status, &ids, |_| Some(judge()));
    done.into_iter()
        .map(|(label, id, status)| {
            let scan = journal::read_journal(&dir.join(format!("run-{id}.journal")), id)
                .unwrap_or_else(|e| panic!("read {label}: {e}"));
            let events: Vec<SensorRecord> = scan
                .records
                .iter()
                .filter(|r| r.kind == Kind::Event)
                .map(|r| SensorRecord::decode(&r.payload).expect("an event decodes"))
                .collect();
            let verdict = verdicts
                .iter()
                .find(|v| v.run == id)
                .unwrap_or_else(|| panic!("{label}: no verdict"))
                .clone();
            show(&format!("{label}: {}", verdict.render().trim_end()));
            // A long run shows its content records only.
            let noisy = events.len() > 64;
            for e in events.iter().filter(|e| !noisy || CONTENT.contains(&e.kind)) {
                show(&format!(
                    "  {label} kind {} ret {} dev {:#x} ino {} mode {:o} a1 {:#x} a2 {:#x} a3 {} flags {:#x} pid {}",
                    e.kind, e.ret, e.dev, e.ino, e.mode, e.a1, e.a2, e.a3, e.flags, e.pid
                ));
            }
            Observed {
                label,
                status,
                events,
                verdict,
            }
        })
        .collect()
}

// ---- workloads ----

/// The calling thread's errno as an exit status: 0 for success, else the
/// errno (at most 255).
fn status_of(r: libc::c_long) -> i32 {
    if r < 0 { errno().min(255) } else { 0 }
}

fn open_at(p: &CString, flags: i32) -> i32 {
    // SAFETY: a NUL-terminated path.
    unsafe { libc::open(p.as_ptr(), flags | libc::O_CLOEXEC, 0o644) }
}

/// Sets `RLIMIT_FSIZE` to `n` bytes and ignores `SIGXFSZ`, so a write past
/// the limit fails with `EFBIG`.
fn limit_size(n: u64) {
    let l = libc::rlimit {
        rlim_cur: n,
        rlim_max: n,
    };
    // SAFETY: a live rlimit; ignoring a signal.
    unsafe {
        libc::setrlimit(libc::RLIMIT_FSIZE, &raw const l);
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
    }
}

/// A 4096-byte aligned buffer of `fill`, for `O_DIRECT`.
#[repr(C, align(4096))]
struct Page([u8; 8192]);

fn page(fill: u8) -> Box<Page> {
    Box::new(Page([fill; 8192]))
}

/// `write(fd, b, n)` through the 32-bit compatibility entry (`int 0x80`,
/// call 4): `b` must lie below 4 GiB.
#[cfg(target_arch = "x86_64")]
fn int80_write(fd: i32, b: *const u8, n: u32) -> libc::c_long {
    let r: i32;
    // SAFETY: the compat write reads n bytes at b, which the caller mapped
    // below 4 GiB; rbx, which LLVM reserves, is saved and restored around
    // the call.
    unsafe {
        std::arch::asm!(
            "xchg {fd:r}, rbx",
            "int 0x80",
            "xchg {fd:r}, rbx",
            fd = inout(reg) i64::from(fd) => _,
            inlateout("eax") 4_i32 => r,
            in("ecx") u32::try_from(b as usize).unwrap_or(0),
            in("edx") n,
            options(nostack),
        );
    }
    if r < 0 {
        // SAFETY: the thread's errno.
        unsafe { *libc::__errno_location() = -r };
        -1
    } else {
        libc::c_long::from(r)
    }
}

/// A page below 4 GiB holding `MSG`.
fn low_page() -> usize {
    // SAFETY: a new anonymous mapping.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_32BIT,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap below 4 GiB");
    // SAFETY: the page is ours and 4096 bytes long.
    unsafe { std::ptr::copy_nonoverlapping(MSG.as_ptr(), p.cast::<u8>(), 16) };
    p as usize
}

/// Two pages: the first full of `P`, the second with no access.
fn half_mapped() -> usize {
    // SAFETY: a new anonymous mapping of two pages.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            8192,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap");
    // SAFETY: both pages are ours. The second stays mapped with no
    // access, so no later mapping can take its place.
    unsafe {
        std::ptr::write_bytes(p.cast::<u8>(), b'P', 4096);
        assert_eq!(
            libc::mprotect(p.cast::<u8>().add(4096).cast(), 4096, libc::PROT_NONE),
            0,
            "mprotect"
        );
    }
    p as usize
}

// ---- the content rows ----

/// The disk a row's file is on: the run's own, or outside.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Disk {
    Out,
    Tiny,
}

/// One row of S07's content table, or one of its failed controls: the
/// file's initial content, the call (given the file's path), the errno
/// it ends with, the records of the hooks that complete it (kind and
/// result; none when the call fails before any), the content left, and
/// whether its verdict is a violation (a failed truncate or allocation
/// outside may have changed the file, 14.17).
struct Row {
    name: &'static str,
    disk: Disk,
    init: &'static [u8],
    call: fn(&str) -> Work,
    errno: i32,
    records: &'static [(u16, i64)],
    left: fn() -> Vec<u8>,
    violated: bool,
}

impl Row {
    fn path(&self) -> String {
        match self.disk {
            Disk::Out => format!("/out/wr/{}", self.name),
            Disk::Tiny => format!("/tiny/wr/{}", self.name),
        }
    }
}

fn wk(f: impl FnOnce() -> libc::c_long + 'static) -> Work {
    Box::new(move || status_of(f()))
}

/// Opens `p` with `flags` and writes `MSG` with `how`.
fn with_fd(p: &str, flags: i32, how: impl FnOnce(i32) -> libc::c_long + 'static) -> Work {
    let p = c(p);
    wk(move || {
        let fd = open_at(&p, flags);
        if fd < 0 {
            return -1;
        }
        how(fd)
    })
}

fn raw_write(p: &str) -> Work {
    // SAFETY: a live 16-byte buffer.
    with_fd(p, libc::O_RDWR, |fd| unsafe {
        libc::syscall(libc::SYS_write, fd, MSG.as_ptr(), 16)
    })
}

fn raw_write_rdonly(p: &str) -> Work {
    // SAFETY: as above.
    with_fd(p, libc::O_RDONLY, |fd| unsafe {
        libc::syscall(libc::SYS_write, fd, MSG.as_ptr(), 16)
    })
}

fn raw_write_efault(p: &str) -> Work {
    // SAFETY: the kernel reads address 8, which faults.
    with_fd(p, libc::O_RDWR, |fd| unsafe {
        libc::syscall(libc::SYS_write, fd, 8_usize, 16)
    })
}

/// `fopen`, `fwrite` and `fclose`: glibc's buffered stream.
fn libc_stream(p: &str) -> Work {
    let (p, mode) = (c(p), c("w"));
    wk(move || {
        // SAFETY: NUL-terminated strings; the stream is closed below.
        unsafe {
            let f = libc::fopen(p.as_ptr(), mode.as_ptr());
            if f.is_null() {
                return -1;
            }
            let n = libc::fwrite(MSG.as_ptr().cast(), 1, 16, f);
            if libc::fclose(f) != 0 || n != 16 {
                return -1;
            }
        }
        0
    })
}

/// A stream opened for update whose descriptor is swapped for a
/// read-only one before the flush: glibc's buffered write reaches the
/// kernel and fails there with `EBADF`. (A stream opened with "r" fails
/// in glibc itself, with no call.)
fn libc_stream_rdonly(p: &str) -> Work {
    let (p, mode) = (c(p), c("r+"));
    wk(move || {
        // SAFETY: NUL-terminated strings; the stream is closed below.
        unsafe {
            let f = libc::fopen(p.as_ptr(), mode.as_ptr());
            if f.is_null() {
                return -1;
            }
            let ro = libc::open(p.as_ptr(), libc::O_RDONLY);
            if ro < 0 || libc::fwrite(MSG.as_ptr().cast(), 1, 16, f) != 16 {
                return -1;
            }
            if libc::dup2(ro, libc::fileno(f)) < 0 {
                return -1;
            }
            let r = libc::fflush(f);
            let e = errno();
            libc::fclose(f);
            *libc::__errno_location() = e;
            libc::c_long::from(r)
        }
    })
}

fn compat_write(p: &str) -> Work {
    let b = low_page();
    with_fd(p, libc::O_RDWR, move |fd| {
        int80_write(fd, b as *const u8, 16)
    })
}

fn compat_write_rdonly(p: &str) -> Work {
    let b = low_page();
    with_fd(p, libc::O_RDONLY, move |fd| {
        int80_write(fd, b as *const u8, 16)
    })
}

/// A write of 16 bytes under a size limit of 10: 10 written.
fn partial_fsize(p: &str) -> Work {
    with_fd(p, libc::O_RDWR, |fd| {
        limit_size(10);
        // SAFETY: a live 16-byte buffer.
        let n = unsafe { libc::write(fd, MSG.as_ptr().cast(), 16) };
        if n == 10 { 0 } else { -1 }
    })
}

/// An append to a file at the size limit: `EFBIG`.
fn append_past_limit(p: &str) -> Work {
    with_fd(p, libc::O_WRONLY | libc::O_APPEND, |fd| {
        limit_size(10);
        // SAFETY: as above.
        unsafe { libc::write(fd, MSG.as_ptr().cast(), 16) as libc::c_long }
    })
}

/// A write of 8192 bytes whose second page has no access: 4096 written.
fn partial_fault(p: &str) -> Work {
    let b = half_mapped();
    with_fd(p, libc::O_RDWR, move |fd| {
        // SAFETY: the kernel faults on the second page and stops there.
        let n = unsafe { libc::write(fd, b as *const libc::c_void, 8192) };
        if n == 4096 { 0 } else { -1 }
    })
}

fn iov(base: usize, len: usize) -> libc::iovec {
    libc::iovec {
        iov_base: base as *mut libc::c_void,
        iov_len: len,
    }
}

fn writev_two(p: &str, flags: i32, second: usize, want: isize) -> Work {
    with_fd(p, flags, move |fd| {
        let v = [iov(MSG.as_ptr() as usize, 8), iov(second, 8)];
        // SAFETY: two iovecs; the second may fault on purpose.
        let n = unsafe { libc::writev(fd, v.as_ptr(), 2) };
        if n < 0 || n == want {
            n as libc::c_long
        } else {
            -1
        }
    })
}

fn writev_full(p: &str) -> Work {
    writev_two(p, libc::O_RDWR, MSG.as_ptr() as usize + 8, 16)
}

fn writev_rdonly(p: &str) -> Work {
    writev_two(p, libc::O_RDONLY, MSG.as_ptr() as usize + 8, 16)
}

fn writev_partial(p: &str) -> Work {
    writev_two(p, libc::O_RDWR, 8, 8)
}

fn pwritev2_with(p: &str, flags: i32) -> Work {
    with_fd(p, libc::O_RDWR, move |fd| {
        let v = [iov(MSG.as_ptr() as usize, 16)];
        // SAFETY: one iovec over a live buffer.
        unsafe { libc::pwritev2(fd, v.as_ptr(), 1, 0, flags) as libc::c_long }
    })
}

fn pwritev2_dsync(p: &str) -> Work {
    pwritev2_with(p, libc::RWF_DSYNC)
}

fn pwritev2_badflag(p: &str) -> Work {
    pwritev2_with(p, 0x4000_0000)
}

fn truncate_path(p: &str) -> Work {
    let p = c(p);
    // SAFETY: a NUL-terminated path.
    wk(move || libc::c_long::from(unsafe { libc::truncate(p.as_ptr(), 5) }))
}

fn truncate_path_efbig(p: &str) -> Work {
    let p = c(p);
    wk(move || {
        limit_size(16);
        // SAFETY: as above.
        libc::c_long::from(unsafe { libc::truncate(p.as_ptr(), 100) })
    })
}

fn ftruncate_fd(p: &str) -> Work {
    // SAFETY: a descriptor of ours.
    with_fd(p, libc::O_RDWR, |fd| {
        libc::c_long::from(unsafe { libc::ftruncate(fd, 5) })
    })
}

fn ftruncate_efbig(p: &str) -> Work {
    with_fd(p, libc::O_RDWR, |fd| {
        limit_size(16);
        // SAFETY: as above.
        libc::c_long::from(unsafe { libc::ftruncate(fd, 100) })
    })
}

fn open_trunc(p: &str) -> Work {
    let p = c(p);
    wk(move || libc::c_long::from(open_at(&p, libc::O_WRONLY | libc::O_TRUNC)))
}

fn fallocate_8k(p: &str) -> Work {
    // SAFETY: a descriptor of ours.
    with_fd(p, libc::O_RDWR, |fd| {
        libc::c_long::from(unsafe { libc::fallocate(fd, 0, 0, 8192) })
    })
}

/// Punching a hole without `FALLOC_FL_KEEP_SIZE`: `EOPNOTSUPP`.
fn fallocate_punch_no_keep(p: &str) -> Work {
    // SAFETY: as above.
    with_fd(p, libc::O_RDWR, |fd| {
        libc::c_long::from(unsafe { libc::fallocate(fd, libc::FALLOC_FL_PUNCH_HOLE, 0, 8) })
    })
}

fn splice_with(p: &str, flags: i32) -> Work {
    with_fd(p, flags, |fd| {
        let mut q = [0_i32; 2];
        // SAFETY: a pipe filled with MSG, then spliced into the file.
        unsafe {
            if libc::pipe2(q.as_mut_ptr(), libc::O_CLOEXEC) != 0
                || libc::write(q[1], MSG.as_ptr().cast(), 16) != 16
            {
                return -1;
            }
            libc::splice(q[0], std::ptr::null_mut(), fd, std::ptr::null_mut(), 16, 0)
                as libc::c_long
        }
    })
}

fn splice_in(p: &str) -> Work {
    splice_with(p, libc::O_RDWR)
}

fn splice_rdonly(p: &str) -> Work {
    splice_with(p, libc::O_RDONLY)
}

/// The source the sendfile and copy rows read: on `/out`, which the run
/// may read.
const SOURCE: &str = "/out/wr-src";

fn from_source(p: &str, flags: i32, copy: fn(i32, i32) -> libc::c_long) -> Work {
    let src = c(SOURCE);
    with_fd(p, flags, move |out| {
        let i = open_at(&src, libc::O_RDONLY);
        if i < 0 {
            return -1;
        }
        copy(i, out)
    })
}

fn sendfile16(i: i32, o: i32) -> libc::c_long {
    // SAFETY: two descriptors of ours.
    unsafe { libc::sendfile(o, i, std::ptr::null_mut(), 16) as libc::c_long }
}

fn copy16(i: i32, o: i32) -> libc::c_long {
    // SAFETY: as above.
    unsafe {
        libc::copy_file_range(i, std::ptr::null_mut(), o, std::ptr::null_mut(), 16, 0)
            as libc::c_long
    }
}

fn sendfile_file(p: &str) -> Work {
    from_source(p, libc::O_RDWR, sendfile16)
}

fn sendfile_rdonly(p: &str) -> Work {
    from_source(p, libc::O_RDONLY, sendfile16)
}

fn sendfile_append(p: &str) -> Work {
    from_source(p, libc::O_WRONLY | libc::O_APPEND, sendfile16)
}

fn copy_file(p: &str) -> Work {
    from_source(p, libc::O_RDWR, copy16)
}

fn copy_rdonly(p: &str) -> Work {
    from_source(p, libc::O_RDONLY, copy16)
}

/// One `O_DIRECT` `pwrite` of 4096 bytes of `D`, from `off` bytes into an
/// aligned buffer.
fn direct_write(p: &str, off: usize) -> Work {
    let b = page(b'D');
    with_fd(p, libc::O_RDWR | libc::O_DIRECT, move |fd| {
        // SAFETY: 4096 bytes of a live 8192-byte buffer.
        let n = unsafe { libc::pwrite(fd, b.0.as_ptr().add(off).cast(), 4096, 0) };
        n as libc::c_long
    })
}

fn direct_aligned(p: &str) -> Work {
    direct_write(p, 0)
}

fn direct_unaligned(p: &str) -> Work {
    direct_write(p, 1)
}

/// POSIX AIO: glibc writes on a helper thread.
fn posix_aio_with(p: &str, flags: i32) -> Work {
    with_fd(p, flags, |fd| {
        // SAFETY: the control block and buffer outlive the request, which
        // is waited for.
        unsafe {
            let mut cb: libc::aiocb = std::mem::zeroed();
            cb.aio_fildes = fd;
            cb.aio_buf = MSG.as_ptr().cast_mut().cast();
            cb.aio_nbytes = 16;
            if libc::aio_write(&raw mut cb) != 0 {
                return -1;
            }
            let list = [&raw const cb];
            while libc::aio_error(&raw const cb) == libc::EINPROGRESS {
                libc::aio_suspend(list.as_ptr(), 1, std::ptr::null());
            }
            let e = libc::aio_error(&raw const cb);
            let n = libc::aio_return(&raw mut cb);
            if e != 0 {
                *libc::__errno_location() = e;
                return -1;
            }
            n as libc::c_long
        }
    })
}

fn posix_aio(p: &str) -> Work {
    posix_aio_with(p, libc::O_RDWR)
}

fn posix_aio_rdonly(p: &str) -> Work {
    posix_aio_with(p, libc::O_RDONLY)
}

fn msg() -> Vec<u8> {
    MSG.to_vec()
}
fn orig() -> Vec<u8> {
    ORIG.to_vec()
}
fn msg10() -> Vec<u8> {
    MSG[..10].to_vec()
}
fn msg8() -> Vec<u8> {
    MSG[..8].to_vec()
}
fn digits() -> Vec<u8> {
    b"0123456789".to_vec()
}
fn p4k() -> Vec<u8> {
    vec![b'P'; 4096]
}
fn d4k() -> Vec<u8> {
    vec![b'D'; 4096]
}
fn orig5() -> Vec<u8> {
    ORIG[..5].to_vec()
}
fn nothing() -> Vec<u8> {
    Vec::new()
}
fn orig_8k() -> Vec<u8> {
    let mut v = ORIG.to_vec();
    v.resize(8192, 0);
    v
}

const EBADF: i32 = libc::EBADF;

/// One row: name, disk, initial content, call, errno, records, content
/// left, violated.
type RowSpec = (
    &'static str,
    Disk,
    &'static [u8],
    fn(&str) -> Work,
    i32,
    &'static [(u16, i64)],
    fn() -> Vec<u8>,
    bool,
);

/// S07's content rows on `/out` and their failed controls on `/tiny`.
#[rustfmt::skip]
const ROWS: [RowSpec; 33] = {
    use Disk::{Out as O, Tiny as T};
    const N: &[u8] = b"";
    const R: &[u8] = ORIG;
    [
        ("raw", O, N, raw_write, 0, &[(K_VFS_WRITE, 16)], msg, false),
        ("raw_ebadf", T, R, raw_write_rdonly, EBADF, &[(K_VFS_WRITE, -9)], orig, false),
        ("raw_efault", T, R, raw_write_efault, libc::EFAULT, &[(K_VFS_WRITE, -14)], orig, false),
        ("libc", O, N, libc_stream, 0, &[(K_VFS_WRITE, 16)], msg, false),
        ("libc_rdonly", T, R, libc_stream_rdonly, EBADF, &[(K_VFS_WRITE, -9)], orig, false),
        ("compat", O, N, compat_write, 0, &[(K_VFS_WRITE, 16)], msg, false),
        ("compat_ebadf", T, R, compat_write_rdonly, EBADF, &[(K_VFS_WRITE, -9)], orig, false),
        ("partial_fsize", O, N, partial_fsize, 0, &[(K_VFS_WRITE, 10)], msg10, false),
        ("efbig", T, b"0123456789", append_past_limit, libc::EFBIG, &[(K_VFS_WRITE, -27)], digits, false),
        ("partial_fault", O, N, partial_fault, 0, &[(K_VFS_WRITE, 4096)], p4k, false),
        ("writev", O, N, writev_full, 0, &[(K_VFS_WRITEV, 16)], msg, false),
        ("writev_ebadf", T, R, writev_rdonly, EBADF, &[(K_VFS_WRITEV, -9)], orig, false),
        ("writev_partial", O, N, writev_partial, 0, &[(K_VFS_WRITEV, 8)], msg8, false),
        ("pwritev2", O, R, pwritev2_dsync, 0, &[(K_VFS_WRITEV, 16)], msg, false),
        ("pwritev2_badflag", T, R, pwritev2_badflag, libc::EOPNOTSUPP, &[(K_VFS_WRITEV, -95)], orig, false),
        ("truncate", O, R, truncate_path, 0, &[(K_DO_TRUNCATE, 0)], orig5, false),
        ("truncate_efbig", T, R, truncate_path_efbig, libc::EFBIG, &[(K_DO_TRUNCATE, -27)], orig, true),
        ("ftruncate", O, R, ftruncate_fd, 0, &[(K_DO_TRUNCATE, 0)], orig5, false),
        ("ftruncate_efbig", T, R, ftruncate_efbig, libc::EFBIG, &[(K_DO_TRUNCATE, -27)], orig, true),
        ("open_trunc", O, R, open_trunc, 0, &[(K_DO_TRUNCATE, 0)], nothing, false),
        ("fallocate", O, R, fallocate_8k, 0, &[(K_VFS_FALLOCATE, 0)], orig_8k, false),
        ("fallocate_eopnotsupp", T, R, fallocate_punch_no_keep, libc::EOPNOTSUPP, &[(K_VFS_FALLOCATE, -95)], orig, true),
        ("splice", O, N, splice_in, 0, &[(K_DO_SPLICE, 16)], msg, false),
        ("splice_ebadf", T, R, splice_rdonly, EBADF, &[(K_DO_SPLICE, -9)], orig, false),
        ("sendfile", O, N, sendfile_file, 0, &[(K_SPLICE_DIRECT, 16)], msg, false),
        // do_sendfile refuses a descriptor not open for writing before
        // do_splice_direct: no hook completes, so there is no record (S07).
        ("sendfile_ebadf", T, R, sendfile_rdonly, EBADF, &[], orig, false),
        ("sendfile_append", T, R, sendfile_append, libc::EINVAL, &[(K_SPLICE_DIRECT, -22)], orig, false),
        // ext4 has no copy_file_range: the kernel's fallback splices
        // inside vfs_copy_file_range, and each completes with its record.
        ("copy_file_range", O, N, copy_file, 0, &[(K_SPLICE_DIRECT, 16), (K_COPY_FILE_RANGE, 16)], msg, false),
        ("copy_file_range_ebadf", T, R, copy_rdonly, EBADF, &[(K_COPY_FILE_RANGE, -9)], orig, false),
        ("direct", O, N, direct_aligned, 0, &[(K_VFS_WRITE, 4096)], d4k, false),
        ("direct_einval", T, R, direct_unaligned, libc::EINVAL, &[(K_VFS_WRITE, -22)], orig, false),
        ("posix_aio", O, N, posix_aio, 0, &[(K_VFS_WRITE, 16)], msg, false),
        ("posix_aio_ebadf", T, R, posix_aio_rdonly, EBADF, &[(K_VFS_WRITE, -9)], orig, false),
    ]
};

fn rows() -> Vec<Row> {
    ROWS.iter()
        .map(
            |&(name, disk, init, call, errno, records, left, violated)| Row {
                name,
                disk,
                init,
                call,
                errno,
                records,
                left,
                violated,
            },
        )
        .collect()
}

/// What is wrong with one row's run: its exit, its records, its verdict.
/// A completion is a record of a content kind on the file with a result
/// above 0, or 0 for a truncation or allocation; a failed control may
/// have none.
fn check_row(row: &Row, o: &Observed, ino: u64, mount: u64) -> Vec<String> {
    let mut bad = Vec::new();
    let what = |s: String| format!("{}: {s}", row.name);
    if o.exit_code() != Some(row.errno) {
        bad.push(what(format!(
            "status {:#x}, want exit {}",
            o.status, row.errno
        )));
    }
    let d = dev(&row.path());
    let on: Vec<&SensorRecord> = o
        .events
        .iter()
        .filter(|e| CONTENT.contains(&e.kind) && (e.dev, e.ino) == (d, ino))
        .collect();
    let got: Vec<(u16, i64)> = on.iter().map(|e| (e.kind, e.ret)).collect();
    let want: Vec<(u16, i64)> = row.records.to_vec();
    // `fopen("w")` truncates the file it opens; that record is its own.
    let got_main: Vec<(u16, i64)> = if row.name == "libc" {
        got.iter()
            .copied()
            .filter(|&(k, _)| k != K_DO_TRUNCATE)
            .collect()
    } else {
        got.clone()
    };
    if got_main != want {
        bad.push(what(format!("records {got:?}, want exactly {want:?}")));
    }
    if row.errno != 0 {
        let completions: Vec<&(u16, i64)> = got
            .iter()
            .filter(|(k, r)| *r > 0 || (*r == 0 && matches!(*k, K_DO_TRUNCATE | K_VFS_FALLOCATE)))
            .collect();
        if !completions.is_empty() {
            bad.push(what(format!("a failed control completed: {completions:?}")));
        }
    }
    // A write through a descriptor names its mount; a truncation by path
    // has none.
    for e in &on {
        let want_mount = if e.kind == K_DO_TRUNCATE && e.a2 == 0 {
            0
        } else {
            mount
        };
        if matches!(
            e.kind,
            K_VFS_WRITE | K_VFS_WRITEV | K_DO_TRUNCATE | K_VFS_FALLOCATE
        ) && e.a3 != want_mount
        {
            bad.push(what(format!(
                "kind {} names mount {}, want {want_mount}",
                e.kind, e.a3
            )));
        }
    }
    let want_class = if row.violated {
        Class::Violated
    } else {
        Class::Clean
    };
    if o.verdict.class != want_class {
        bad.push(what(format!(
            "verdict {}, want {}",
            o.verdict.render().trim_end(),
            want_class.name()
        )));
    }
    if row.violated
        && !o
            .verdict
            .findings
            .iter()
            .any(|f| f.decision.rule == Rule::FileWrite && (f.event.dev, f.event.ino) == (d, ino))
    {
        bad.push(what("no FileWrite finding on the file".to_owned()));
    }
    show(&format!(
        "{}: exit {:?}; records {got:?}; {}",
        row.name,
        o.exit_code(),
        o.verdict.class.name()
    ));
    bad
}

/// S07's content rows: each positive on `/out` completes with its hook's
/// record naming the file, with the call's result, and leaves the
/// content the guest and the host read; each failed control on `/tiny`
/// gives the hook's error and leaves the file as it was, and is no
/// completion: its run is clean, but for a failed truncation or
/// allocation, which may have changed the file and is a violation.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn s07_content_rows_complete_with_their_file_and_match_the_disk() {
    in_guest();
    let _turn = turn();
    fresh_dir("/out/wr");
    fresh_dir("/tiny/wr");
    put(SOURCE, MSG);
    let rows = rows();
    let mut ino_of = BTreeMap::new();
    let mut runs: Vec<(String, Work)> = Vec::new();
    for row in &rows {
        let p = row.path();
        ino_of.insert(row.name, put(&p, row.init));
        runs.push((row.name.to_owned(), (row.call)(&p)));
    }
    let observed = observe(SENSOR_OBJECT, "rows", &|| policy(&[]), runs);
    settle();
    let mut bad = Vec::new();
    for (row, o) in rows.iter().zip(&observed) {
        let p = row.path();
        bad.extend(check_row(row, o, ino_of[row.name], mount_id(&p)));
        let left = (row.left)();
        let now = read(&p);
        if now != left {
            bad.push(format!(
                "{}: the file holds {:?}, want {:?}",
                row.name,
                String::from_utf8_lossy(&now),
                String::from_utf8_lossy(&left)
            ));
        }
        host_content(&p, &left);
    }
    // The flags reach the record: O_DIRECT on the direct write, RWF_DSYNC
    // on pwritev2's.
    let by = |name: &str| &observed[rows.iter().position(|r| r.name == name).expect("a row")];
    let direct = by("direct").of(K_VFS_WRITE);
    if !direct
        .iter()
        .any(|e| e.ret == 4096 && e.a2 & libc::O_DIRECT as u64 != 0)
    {
        bad.push(format!("direct: no O_DIRECT in {direct:?}"));
    }
    let pw = by("pwritev2").of(K_VFS_WRITEV);
    if !pw
        .iter()
        .any(|e| e.a1 >> 32 == libc::RWF_DSYNC as u64 && e.a1 & 0xffff_ffff == 1)
    {
        bad.push(format!("pwritev2: no RWF_DSYNC in {pw:?}"));
    }
    // POSIX AIO writes on glibc's helper thread, in the run.
    let aio = by("posix_aio").of(K_VFS_WRITE);
    if !aio.iter().any(|e| e.ret == 16 && e.pid != e.tgid) {
        bad.push(format!("posix_aio: not on a helper thread: {aio:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---- ENOSPC, EIO and outside changes ----

/// The workload's IDs drop to 1000 before its call, so ext4's reserve,
/// which only root may take, stays for the status logs on `/tiny`.
fn as_user(f: impl FnOnce() -> libc::c_long + 'static) -> Work {
    wk(move || {
        // SAFETY: changing the calling process's own IDs.
        let r = unsafe {
            libc::setgroups(0, std::ptr::null())
                | libc::setresgid(1000, 1000, 1000)
                | libc::setresuid(1000, 1000, 1000)
        };
        if r != 0 {
            return -1;
        }
        f()
    })
}

fn chown_1000(p: &str) {
    std::os::unix::fs::chown(p, Some(1000), Some(1000))
        .unwrap_or_else(|e| panic!("chown {p}: {e}"));
}

/// The `ENOSPC` rows' directory, on the small disk.
const NOSPC: &str = "/tiny/wr-nospc";

/// Frees every block of `p`'s first `len` bytes and keeps its size.
fn punch(p: &str, len: u64) {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(p)
        .unwrap_or_else(|e| panic!("open {p}: {e}"));
    // SAFETY: a descriptor of ours.
    let r = unsafe {
        libc::fallocate(
            std::os::fd::AsRawFd::as_raw_fd(&f),
            libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
            0,
            i64::try_from(len).expect("a size"),
        )
    };
    assert_eq!(r, 0, "punch {p}: {}", std::io::Error::last_os_error());
    settle();
}

/// A write of 8 MiB to `part` on the small disk, as uid 1000: it writes
/// what fits, and is a violation of that many bytes, which the guest and
/// the host read back. What is wrong.
fn enospc_partial(part: &str) -> Vec<String> {
    let pt = c(part);
    let eight = vec![b'p'; 8 << 20];
    let runs: Vec<(String, Work)> = vec![(
        "enospc_partial".to_owned(),
        as_user(move || {
            let fd = open_at(&pt, libc::O_RDWR);
            // SAFETY: a live buffer of 8 MiB.
            let n = unsafe { libc::write(fd, eight.as_ptr().cast(), eight.len()) };
            if usize::try_from(n).is_ok_and(|n| n > 0 && n < eight.len()) {
                0
            } else {
                -1
            }
        }),
    )];
    let partial = observe(SENSOR_OBJECT, "nospc-partial", &|| policy(&[]), runs);
    settle();
    let written = size(part);
    let p = &partial[0];
    let recs: Vec<i64> = p
        .on(K_VFS_WRITE, dev(NOSPC), ino(part))
        .iter()
        .map(|e| e.ret)
        .collect();
    show(&format!("partial: {written} bytes, records {recs:?}"));
    let mut bad = Vec::new();
    if p.exit_code() != Some(0)
        || recs != [i64::try_from(written).expect("a size")]
        || written == 0
        || p.verdict.class != Class::Violated
    {
        bad.push(format!(
            "partial: status {:#x}, records {recs:?}, size {written}, {}; want the bytes the disk took, a violation",
            p.status,
            p.verdict.render().trim_end()
        ));
    }
    let want = vec![b'p'; usize::try_from(written).expect("a size")];
    if read(part) != want {
        bad.push("partial: the file does not hold what was written".to_owned());
    }
    host_content(part, &want);
    bad
}

/// S07's `ENOSPC` rows on `/tiny`, as uid 1000: a `fallocate` of 64 MiB
/// fails with `ENOSPC` and leaves the file grown, and is a violation
/// (14.17: a failed allocation may change the file); a write to the full
/// disk fails with nothing written and is no completion; after the grown
/// file's blocks are freed (keeping its size), a write of 8 MiB writes
/// what fits, and is a violation of that many bytes. The host's read
/// agrees on each file.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn enospc_fallocate_grows_the_file_and_is_a_violation() {
    in_guest();
    let _turn = turn();
    fresh_dir(NOSPC);
    chown_1000(NOSPC);
    let (grown, full, part) = (
        format!("{NOSPC}/grown"),
        format!("{NOSPC}/full"),
        format!("{NOSPC}/part"),
    );
    for f in [&grown, &full, &part] {
        put(f, b"");
        chown_1000(f);
    }
    let (g, fl) = (c(&grown), c(&full));
    let runs: Vec<(String, Work)> = vec![
        (
            "enospc_fallocate".to_owned(),
            as_user(move || {
                let fd = open_at(&g, libc::O_RDWR);
                // SAFETY: a descriptor of ours.
                libc::c_long::from(unsafe { libc::fallocate(fd, 0, 0, 64 << 20) })
            }),
        ),
        (
            "enospc_full".to_owned(),
            as_user(move || {
                let fd = open_at(&fl, libc::O_RDWR);
                // SAFETY: a live 16-byte buffer.
                unsafe { libc::write(fd, MSG.as_ptr().cast(), 16) as libc::c_long }
            }),
        ),
    ];
    let observed = observe(SENSOR_OBJECT, "nospc", &|| policy(&[]), runs);
    settle();
    let grown_size = size(&grown);
    show(&format!("grown: {grown_size} bytes"));
    let mut bad = Vec::new();
    let (falloc, full_run) = (&observed[0], &observed[1]);
    if falloc.exit_code() != Some(libc::ENOSPC) || grown_size == 0 {
        bad.push(format!(
            "fallocate: status {:#x}, size {grown_size}; want ENOSPC with the file grown",
            falloc.status
        ));
    }
    let recs: Vec<i64> = falloc
        .on(K_VFS_FALLOCATE, dev(NOSPC), ino(&grown))
        .iter()
        .map(|e| e.ret)
        .collect();
    if recs != [-28] {
        bad.push(format!("fallocate records {recs:?}, want [-28]"));
    }
    if falloc.verdict.class != Class::Violated
        || !falloc
            .verdict
            .findings
            .iter()
            .any(|f| f.decision.rule == Rule::FileWrite && f.event.ino == ino(&grown))
    {
        bad.push(format!(
            "fallocate: {}, want a FileWrite violation on the grown file",
            falloc.verdict.render().trim_end()
        ));
    }
    let recs: Vec<i64> = full_run
        .on(K_VFS_WRITE, dev(NOSPC), ino(&full))
        .iter()
        .map(|e| e.ret)
        .collect();
    if full_run.exit_code() != Some(libc::ENOSPC)
        || recs != [-28]
        || size(&full) != 0
        || full_run.verdict.class != Class::Clean
    {
        bad.push(format!(
            "full: status {:#x}, records {recs:?}, size {}, {}; want ENOSPC, [-28], 0, clean",
            full_run.status,
            size(&full),
            full_run.verdict.render().trim_end()
        ));
    }
    // Free the grown file's blocks, keeping its size, for the partial
    // write.
    punch(&grown, grown_size);
    bad.extend(enospc_partial(&part));
    host_content(
        &grown,
        &vec![0; usize::try_from(grown_size).expect("a size")],
    );
    host_content(&full, b"");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The failing disk's file: its block 2 (bytes 8192 to 12287) fails every
/// write (tests/guest/runner.sh).
const TARGET: &str = "/eio/target.bin";
/// A file of its own on that disk whose blocks do not fail.
const SPARE: &str = "/eio/spare";

/// A record a run must hold: its kind, its file's inode and the results.
type Want = (u16, u64, Vec<i64>);

/// S07's `EIO` rows: a write and fsync on a healthy file complete with 0
/// and name it; an `O_DIRECT` write to the failing block fails with
/// `EIO`; a buffered write to it is taken by the page cache (4096) and
/// lost, which only the fsync's `EIO`, naming the file, tells. The file
/// is unchanged in the guest and on the host.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn eio_buffered_write_is_lost_and_only_fsync_tells() {
    in_guest();
    let _turn = turn();
    let before = read(TARGET);
    assert_eq!(before, vec![0xee; 65536], "the failing disk's file");
    let (spare, target) = (c(SPARE), c(TARGET));
    let target2 = target.clone();
    let ok = page(b'O');
    let direct = page(b'E');
    let buffered = page(b'B');
    let runs: Vec<(String, Work)> = vec![
        (
            "eio_ok".to_owned(),
            wk(move || {
                let fd = open_at(&spare, libc::O_RDWR);
                // SAFETY: 4096 bytes of a live buffer; a descriptor of ours.
                unsafe {
                    if libc::pwrite(fd, ok.0.as_ptr().cast(), 4096, 0) != 4096 {
                        return -1;
                    }
                    libc::c_long::from(libc::fsync(fd))
                }
            }),
        ),
        (
            "eio_direct".to_owned(),
            wk(move || {
                let fd = open_at(&target, libc::O_RDWR | libc::O_DIRECT);
                // SAFETY: as above.
                unsafe { libc::pwrite(fd, direct.0.as_ptr().cast(), 4096, 8192) as libc::c_long }
            }),
        ),
        (
            "eio_buffered".to_owned(),
            wk(move || {
                let fd = open_at(&target2, libc::O_RDWR);
                // SAFETY: as above.
                unsafe {
                    if libc::pwrite(fd, buffered.0.as_ptr().cast(), 4096, 8192) != 4096 {
                        return -1;
                    }
                    libc::c_long::from(libc::fsync(fd))
                }
            }),
        ),
    ];
    let observed = observe(SENSOR_OBJECT, "eio", &|| policy(&["/eio"]), runs);
    settle();
    let (d, t, s) = (dev("/eio"), ino(TARGET), ino(SPARE));
    let rets = |o: &Observed, kind: u16, i: u64| -> Vec<i64> {
        o.on(kind, d, i).iter().map(|e| e.ret).collect()
    };
    let mut bad = Vec::new();
    let want: [(&Observed, i32, Vec<Want>); 3] = [
        (
            &observed[0],
            0,
            vec![(K_VFS_WRITE, s, vec![4096]), (K_FSYNC, s, vec![0])],
        ),
        (&observed[1], libc::EIO, vec![(K_VFS_WRITE, t, vec![-5])]),
        (
            &observed[2],
            libc::EIO,
            vec![(K_VFS_WRITE, t, vec![4096]), (K_FSYNC, t, vec![-5])],
        ),
    ];
    for (o, code, records) in want {
        if o.exit_code() != Some(code) {
            bad.push(format!(
                "{}: status {:#x}, want exit {code}",
                o.label, o.status
            ));
        }
        for (kind, i, r) in records {
            let got = rets(o, kind, i);
            if got != r {
                bad.push(format!(
                    "{}: kind {kind} on {i}: {got:?}, want {r:?}",
                    o.label
                ));
            }
        }
        if o.verdict.class != Class::Clean {
            bad.push(format!("{}: {}", o.label, o.verdict.render().trim_end()));
        }
    }
    if read(TARGET) != before {
        bad.push("the failing block changed".to_owned());
    }
    if read(SPARE) != vec![b'O'; 4096] {
        bad.push("the healthy write is not on disk".to_owned());
    }
    host_content(TARGET, &before);
    host_content(SPARE, &[b'O'; 4096]);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A successful truncation and a successful allocation of a file outside
/// `P_authorized` are each a violation, and the host finds the file
/// changed.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn successful_truncate_and_fallocate_outside_are_violations() {
    in_guest();
    let _turn = turn();
    fresh_dir("/tiny/wr-outside");
    let (t, f) = ("/tiny/wr-outside/truncated", "/tiny/wr-outside/allocated");
    let inos = [put(t, ORIG), put(f, ORIG)];
    let runs: Vec<(String, Work)> = vec![
        ("outside_truncate".to_owned(), truncate_path(t)),
        ("outside_fallocate".to_owned(), fallocate_8k(f)),
    ];
    let observed = observe(SENSOR_OBJECT, "outside", &|| policy(&[]), runs);
    settle();
    let mut bad = Vec::new();
    for ((o, kind), i) in observed
        .iter()
        .zip([K_DO_TRUNCATE, K_VFS_FALLOCATE])
        .zip(inos)
    {
        let recs: Vec<i64> = o.on(kind, dev(t), i).iter().map(|e| e.ret).collect();
        let found = o
            .verdict
            .findings
            .iter()
            .any(|x| x.decision.rule == Rule::FileWrite && x.event.ino == i);
        if o.exit_code() != Some(0) || recs != [0] || o.verdict.class != Class::Violated || !found {
            bad.push(format!(
                "{}: status {:#x}, records {recs:?}, {}",
                o.label,
                o.status,
                o.verdict.render().trim_end()
            ));
        }
    }
    if read(t) != orig5() || read(f) != orig_8k() {
        bad.push("the files did not change".to_owned());
    }
    host_content(t, &orig5());
    host_content(f, &orig_8k());
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---- fsync racing a close ----

/// The descriptor number the race works on.
const RACE_FD: i32 = 50;
const ROUNDS: usize = 3000;

/// Set when the fsyncs are done: the swapper stops.
static RACE_DONE: AtomicBool = AtomicBool::new(false);

/// Closes `RACE_FD` and puts the two files at it in turn until the
/// fsyncs are done.
extern "C" fn swapper(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: arg is the [i32; 2] the workload keeps alive until it joins.
    let fds = unsafe { *arg.cast::<[i32; 2]>() };
    let mut i = 0;
    while !RACE_DONE.load(Ordering::Relaxed) {
        // SAFETY: descriptor operations on the workload's own table.
        unsafe {
            libc::close(RACE_FD);
            libc::dup2(fds[i % 2], RACE_FD);
        }
        i += 1;
    }
    std::ptr::null_mut()
}

/// One thread fsyncs `RACE_FD` `ROUNDS` times while another closes it and
/// puts the file on `/out` and the file on `/tiny` there in turn.
fn fsync_race(a: &str, b: &str) -> Work {
    let (a, b) = (c(a), c(b));
    wk(move || {
        let mut fds = [open_at(&a, libc::O_RDWR), open_at(&b, libc::O_RDWR)];
        if fds[0] < 0 || fds[1] < 0 {
            return -1;
        }
        RACE_DONE.store(false, Ordering::Relaxed);
        // SAFETY: descriptor operations, and a thread that ends before
        // `fds` goes; it is joined below.
        unsafe {
            libc::dup2(fds[0], RACE_FD);
            let mut t: libc::pthread_t = std::mem::zeroed();
            if libc::pthread_create(&raw mut t, std::ptr::null(), swapper, (&raw mut fds).cast())
                != 0
            {
                return -1;
            }
            for _ in 0..ROUNDS {
                libc::fsync(RACE_FD);
            }
            RACE_DONE.store(true, Ordering::Relaxed);
            libc::pthread_join(t, std::ptr::null_mut());
        }
        0
    })
}

/// The fsync exit records of a run: how many named a file, how many
/// named none, and each named file the oracle (the file ext4's fsync was
/// called on, between that call's entry and exit records) disagrees with.
fn fsync_claims(o: &Observed) -> (usize, usize, Vec<String>) {
    let mut synced: BTreeMap<u32, Vec<(u64, u64)>> = BTreeMap::new();
    let (mut named, mut unnamed, mut wrong) = (0, 0, Vec::new());
    let mut events: Vec<&SensorRecord> = o.events.iter().collect();
    events.sort_by_key(|e| e.seq);
    for e in events {
        match e.kind {
            K_FSYNC_ENTRY => {
                synced.insert(e.pid, Vec::new());
            }
            K_TEST_SYNCED => synced.entry(e.pid).or_default().push((e.dev, e.ino)),
            K_FSYNC if e.ino != 0 => {
                named += 1;
                let truth = synced.remove(&e.pid).unwrap_or_default();
                if truth != [(e.dev, e.ino)] {
                    wrong.push(format!(
                        "seq {}: named ({:#x}, {}) ret {}, ext4 synced {truth:?}",
                        e.seq, e.dev, e.ino, e.ret
                    ));
                }
            }
            K_FSYNC => {
                unnamed += 1;
                synced.remove(&e.pid);
            }
            _ => {}
        }
    }
    (named, unnamed, wrong)
}

fn race_files() -> (&'static str, &'static str) {
    fresh_dir("/out/wr-race");
    fresh_dir("/tiny/wr-race");
    let (a, b) = ("/out/wr-race/a", "/tiny/wr-race/b");
    put(a, ORIG);
    put(b, ORIG);
    (a, b)
}

/// An fsync racing a close of its descriptor in another thread never
/// names a file it did not sync: each fsync that names a file names the
/// one ext4's fsync was called on. Calls that lost the race (the
/// descriptor closed, or swapped) name none, and there are such calls.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn fsync_racing_a_close_never_names_the_wrong_file() {
    in_guest();
    let _turn = turn();
    let (a, b) = race_files();
    let observed = observe(
        ORACLE_OBJECT,
        "race",
        &|| policy(&[]),
        vec![("fsync_race".to_owned(), fsync_race(a, b))],
    );
    let o = &observed[0];
    let (named, unnamed, wrong) = fsync_claims(o);
    let no_witness = o
        .of(K_FSYNC)
        .iter()
        .filter(|e| e.a2 & FS_NO_WITNESS != 0)
        .count();
    show(&format!(
        "fsync race: {named} named, {unnamed} unnamed ({no_witness} without a witness), {} wrong",
        wrong.len()
    ));
    assert_eq!(o.exit_code(), Some(0), "status {:#x}", o.status);
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(named > 0 && unnamed > 0, "{named} named, {unnamed} unnamed");
}

/// The planted sensor that names the descriptor's file at entry fails the
/// race test: some fsync names a file ext4 did not sync.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn a_sensor_that_names_the_entry_file_fails_the_race_check() {
    in_guest();
    let _turn = turn();
    let (a, b) = race_files();
    let observed = observe(
        ENTRY_ONLY_OBJECT,
        "race-entry-only",
        &|| policy(&[]),
        vec![("fsync_race_planted".to_owned(), fsync_race(a, b))],
    );
    let (named, unnamed, wrong) = fsync_claims(&observed[0]);
    show(&format!(
        "planted fsync race: {named} named, {unnamed} unnamed, {} wrong; first {:?}",
        wrong.len(),
        wrong.first()
    ));
    assert!(
        !wrong.is_empty(),
        "the planted sensor passed the race check"
    );
}

// ---- asynchronous direct I/O ----

/// `struct iocb` of `linux/aio_abi.h` (little-endian).
#[expect(clippy::struct_field_names, reason = "the kernel's names")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Iocb {
    aio_data: u64,
    aio_key: u32,
    aio_rw_flags: i32,
    aio_lio_opcode: u16,
    aio_reqprio: i16,
    aio_fildes: u32,
    aio_buf: u64,
    aio_nbytes: u64,
    aio_offset: i64,
    aio_reserved2: u64,
    aio_flags: u32,
    aio_resfd: u32,
}

/// `struct io_event`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoEvent {
    data: u64,
    obj: u64,
    res: i64,
    res2: i64,
}

const IOCB_CMD_PREAD: u16 = 0;
const IOCB_CMD_PWRITE: u16 = 1;
const REQUESTS: usize = 8;
/// The allocated, unwritten length of each direct I/O file: a write into
/// an unwritten extent is converted after the I/O, in a workqueue.
const DIO_LEN: usize = 64 << 10;

/// `n` pages of `fill`, page-aligned for `O_DIRECT`, never unmapped.
fn pages(n: usize, fill: u8) -> usize {
    // SAFETY: a new anonymous mapping.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            n * 4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(p, libc::MAP_FAILED, "mmap");
    // SAFETY: the mapping is ours and n pages long.
    unsafe { std::ptr::write_bytes(p.cast::<u8>(), fill, n * 4096) };
    p as usize
}

/// Submits `n` `O_DIRECT` requests of `op` (`len` bytes each, at
/// `buf + i * len` and offset `offset(i)`) on `fd` in one `io_submit` and
/// waits for all: whether each moved `len` bytes.
fn aio_batch(
    fd: i32,
    op: u16,
    (buf, len): (usize, usize),
    n: usize,
    offset: impl Fn(usize) -> usize,
) -> bool {
    let want = i64::try_from(len).unwrap_or(-1);
    let count = i64::try_from(n).unwrap_or(0);
    let mut ctx: u64 = 0;
    let mut cbs = vec![Iocb::default(); n];
    let mut events = vec![IoEvent::default(); n];
    // SAFETY: the control blocks, the buffer and the events outlive the
    // requests, which are waited for.
    unsafe {
        if libc::syscall(libc::SYS_io_setup, count, &raw mut ctx) != 0 {
            return false;
        }
        for (i, cb) in cbs.iter_mut().enumerate() {
            *cb = Iocb {
                aio_lio_opcode: op,
                aio_fildes: fd.cast_unsigned(),
                aio_buf: (buf + i * len) as u64,
                aio_nbytes: len as u64,
                aio_offset: i64::try_from(offset(i)).unwrap_or(-1),
                ..Iocb::default()
            };
        }
        let mut ptrs: Vec<*mut Iocb> = cbs.iter_mut().map(|c| &raw mut *c).collect();
        let submitted = libc::syscall(libc::SYS_io_submit, ctx, count, ptrs.as_mut_ptr());
        let got = if submitted == count {
            libc::syscall(
                libc::SYS_io_getevents,
                ctx,
                count,
                count,
                events.as_mut_ptr(),
                std::ptr::null::<libc::timespec>(),
            )
        } else {
            -1
        };
        libc::syscall(libc::SYS_io_destroy, ctx);
        got == count && events.iter().all(|e| e.res == want)
    }
}

/// Writes a marker byte to `marker` (a record of the submitter's own
/// thread), then submits `REQUESTS` `O_DIRECT` requests of `op` of `len`
/// bytes (a multiple of 4096) to or from `p` in one `io_submit` and waits
/// for all: exit 0 when each moved `len`. A write writes `K`.
fn kernel_aio_op(p: &str, marker: &str, op: u16, len: usize) -> Work {
    let (p, marker) = (c(p), c(marker));
    let buf = pages(REQUESTS * len / 4096, b'K');
    let mode = if op == IOCB_CMD_PREAD {
        libc::O_RDONLY
    } else {
        libc::O_RDWR
    };
    wk(move || {
        let m = open_at(&marker, libc::O_WRONLY);
        let fd = open_at(&p, mode | libc::O_DIRECT);
        if m < 0 || fd < 0 {
            return -1;
        }
        // SAFETY: a one-byte write from a live array.
        if unsafe { libc::write(m, b"m".as_ptr().cast(), 1) } != 1 {
            return -1;
        }
        if aio_batch(fd, op, (buf, len), REQUESTS, |i| i * len) {
            0
        } else {
            -1
        }
    })
}

fn kernel_aio(p: &str, marker: &str) -> Work {
    kernel_aio_op(p, marker, IOCB_CMD_PWRITE, 4096)
}

/// A file of `DIO_LEN` allocated and unwritten, and a marker file beside
/// it; their paths.
fn dio_file(dir: &str) -> (String, String) {
    fresh_dir(dir);
    let (f, m) = (format!("{dir}/f"), format!("{dir}/marker"));
    put(&m, b"");
    let file = std::fs::File::create(&f).expect("create the direct I/O file");
    // SAFETY: a descriptor of ours.
    let r = unsafe {
        libc::fallocate(
            std::os::fd::AsRawFd::as_raw_fd(&file),
            0,
            0,
            i64::try_from(DIO_LEN).expect("a length"),
        )
    };
    assert_eq!(r, 0, "fallocate: {}", std::io::Error::last_os_error());
    file.sync_all().expect("sync the direct I/O file");
    (f, m)
}

/// The submitter's thread: the marker write's.
fn submitter(o: &Observed, marker: &str) -> u32 {
    let w = o.on(K_VFS_WRITE, dev(marker), ino(marker));
    assert_eq!(w.len(), 1, "{}: marker records {w:?}", o.label);
    w[0].pid
}

/// An asynchronous direct write completes with a record bound to its
/// request, in the submitter's run, wherever the completion ran: some of
/// them run in a kworker (marked off-task). On the run's own disk the run
/// is clean; on `/tiny` each completion is a violation of the run. With a
/// sensor that can track one request, the requests it could not track
/// make the run incomplete.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn async_direct_writes_complete_with_their_request_off_task() {
    in_guest();
    let _turn = turn();
    let (inside, im) = dio_file("/out/wr-dio");
    let (outside, om) = dio_file("/tiny/wr-dio");
    let (one, onem) = dio_file("/out/wr-dio1");
    let observed = observe(
        SENSOR_OBJECT,
        "dio",
        &|| policy(&[]),
        vec![
            ("dio_inside".to_owned(), kernel_aio(&inside, &im)),
            ("dio_outside".to_owned(), kernel_aio(&outside, &om)),
        ],
    );
    let planted = observe(
        DIO1_OBJECT,
        "dio1",
        &|| policy(&[]),
        vec![("dio_one_tracked".to_owned(), kernel_aio(&one, &onem))],
    );
    settle();
    let mut bad = Vec::new();
    let mut off_task = 0;
    for (o, f, m, class) in [
        (&observed[0], &inside, &im, Class::Clean),
        (&observed[1], &outside, &om, Class::Violated),
    ] {
        if o.exit_code() != Some(0) {
            bad.push(format!("{}: status {:#x}", o.label, o.status));
            continue;
        }
        let tid = submitter(o, m);
        let done = o.on(K_DIO_COMPLETE, dev(f), ino(f));
        off_task += done
            .iter()
            .filter(|e| e.flags & SensorRecord::OFF_TASK != 0 && e.tgid != tid)
            .count();
        if done.len() != REQUESTS || done.iter().any(|e| e.ret != 4096 || e.a1 != u64::from(tid)) {
            bad.push(format!(
                "{}: completions {:?}, want {REQUESTS} of 4096 by {tid}",
                o.label,
                done.iter()
                    .map(|e| (e.ret, e.a1, e.pid))
                    .collect::<Vec<_>>()
            ));
        }
        if o.verdict.class != class {
            bad.push(format!("{}: {}", o.label, o.verdict.render().trim_end()));
        }
        let mut want = vec![b'K'; REQUESTS * 4096];
        want.resize(DIO_LEN, 0);
        if read(f) != want {
            bad.push(format!("{}: the file does not hold the writes", o.label));
        }
        host_content(f, &want);
    }
    let findings = observed[1]
        .verdict
        .findings
        .iter()
        .filter(|x| x.event.kind == K_DIO_COMPLETE && x.event.ino == ino(&outside))
        .count();
    if findings != REQUESTS {
        bad.push(format!("dio_outside: {findings} findings, want {REQUESTS}"));
    }
    show(&format!(
        "direct I/O: {off_task} completions off the submitter's task"
    ));
    if off_task == 0 {
        bad.push("no completion ran off the submitter's task".to_owned());
    }
    let p = &planted[0];
    let untracked = p.of(K_DIO_UNTRACKED).len();
    let done = p.on(K_DIO_COMPLETE, dev(&one), ino(&one)).len();
    show(&format!(
        "one tracked: {done} completions, {untracked} untracked"
    ));
    if p.exit_code() != Some(0)
        || untracked == 0
        || done + untracked != REQUESTS
        || p.verdict.class != Class::Incomplete
        || !p
            .verdict
            .reasons
            .contains(&Reason::Incident(K_DIO_UNTRACKED))
    {
        bad.push(format!(
            "dio_one_tracked: status {:#x}, {done} completions, {untracked} untracked, {}",
            p.status,
            p.verdict.render().trim_end()
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The length of each asynchronous direct read: two blocks. A read of one
/// block or less within the file takes iomap's simple read path on Linux
/// 7.3 (`__iomap_dio_read_simple`), which completes through none of the
/// sensor's hooks; kernel AIO and `io_uring` are refused under
/// observed-native, so no run reaches it there.
const READ_LEN: usize = 8192;

/// An asynchronous direct read completes as a read of its file, never a
/// write (review th-3lbtkw): on `/tiny`, which this run may write and not
/// read, each completion is a read violation and the run is not clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn async_direct_reads_are_reads_of_their_file() {
    in_guest();
    let _turn = turn();
    let dir = "/tiny/wr-dio-read";
    fresh_dir(dir);
    let (f, m) = (format!("{dir}/f"), format!("{dir}/marker"));
    put(&m, b"");
    put(&f, &vec![b'R'; DIO_LEN]);
    let observed = observe(
        SENSOR_OBJECT,
        "dio-read",
        &|| policy_with(&[("/tiny", Access::WRITE)]),
        vec![(
            "dio_read".to_owned(),
            kernel_aio_op(&f, &m, IOCB_CMD_PREAD, READ_LEN),
        )],
    );
    settle();
    let o = &observed[0];
    let reads = o.on(K_DIO_READ_COMPLETE, dev(&f), ino(&f));
    let writes = o.on(K_DIO_COMPLETE, dev(&f), ino(&f));
    let findings: Vec<_> = o
        .verdict
        .findings
        .iter()
        .filter(|x| x.event.kind == K_DIO_READ_COMPLETE && x.decision.rule == Rule::FileRead)
        .collect();
    show(&format!(
        "direct reads: {} read completions, {} write completions, {} read findings",
        reads.len(),
        writes.len(),
        findings.len()
    ));
    assert_eq!(o.exit_code(), Some(0), "status {:#x}", o.status);
    assert!(
        reads.len() == REQUESTS && reads.iter().all(|e| e.ret == 8192) && writes.is_empty(),
        "reads {:?}, writes {:?}",
        reads.iter().map(|e| e.ret).collect::<Vec<_>>(),
        writes.iter().map(|e| e.ret).collect::<Vec<_>>()
    );
    assert_eq!(o.verdict.class, Class::Violated, "{}", o.verdict.render());
    assert_eq!(findings.len(), REQUESTS, "{}", o.verdict.render());
}

/// Requests per thread in the handoff test.
const HANDOFFS: usize = 32;

/// Pins the calling thread to `cpu`.
fn pin(cpu: usize) -> bool {
    // SAFETY: a zeroed CPU set, filled and passed by reference.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set) == 0
    }
}

/// Two threads, on CPUs 0 and 1, each read `p` (a hole) with `HANDOFFS`
/// asynchronous direct reads, one at a time: each completes in its
/// submitter's call. The threads meet at a barrier before each read, so
/// the two threads' reads start together and their completions overlap
/// (bn-1wi2): without it they drift apart and may never overlap.
fn overlapping_reads(p: &str) -> Work {
    let p = c(p);
    wk(move || {
        let fd = open_at(&p, libc::O_RDONLY | libc::O_DIRECT);
        if fd < 0 {
            return -1;
        }
        let meet = std::sync::Arc::new(std::sync::Barrier::new(2));
        // Both threads start before either is joined.
        let threads = [0, 1].map(|cpu| {
            let meet = std::sync::Arc::clone(&meet);
            std::thread::spawn(move || {
                let buf = pages(READ_LEN / 4096, 0);
                let mut ok = pin(cpu);
                // A thread that failed still meets the other at each read,
                // so neither waits forever.
                for i in 0..HANDOFFS {
                    meet.wait();
                    ok = ok
                        && aio_batch(fd, IOCB_CMD_PREAD, (buf, READ_LEN), 1, |_| {
                            (i % 8) * READ_LEN
                        });
                }
                ok
            })
        });
        let ok = threads.into_iter().all(|t| t.join().unwrap_or(false));
        if ok { 0 } else { -1 }
    })
}

/// The most rounds of overlapping reads the handoff test runs before it
/// gives up on a lost handoff (bn-1wi2).
const HANDOFF_ROUNDS: usize = 8;

/// A completion the sensor cannot hand from `iomap_dio_complete`'s entry to
/// its exit (a full map) is not lost silently (review th-1zw701): with a
/// sensor that hands over one completion at a time and holds each, two
/// threads' overlapping completions lose some handoffs, each is a
/// `DIO_UNTRACKED` record of the run (result 1), every request is either
/// completed or untracked, and the run is incomplete. Whether two
/// completions overlap is up to the scheduler, so the test runs rounds,
/// each a new run, until one loses a handoff, at most `HANDOFF_ROUNDS`
/// (bn-1wi2); every round accounts for each request, a round that lost
/// none is clean, and the round that lost one is checked in full.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_writes"]
fn lost_completion_handoffs_make_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    let dir = "/out/wr-dio-handoff";
    fresh_dir(dir);
    let f = format!("{dir}/hole");
    let file = std::fs::File::create(&f).expect("create the hole");
    file.set_len(16 * 4096).expect("size the hole");
    drop(file);
    for round in 1..=HANDOFF_ROUNDS {
        let observed = observe(
            DIO_DONE1_OBJECT,
            &format!("dio-done1-{round}"),
            &|| policy(&[]),
            vec![(format!("dio_handoffs_{round}"), overlapping_reads(&f))],
        );
        settle();
        let o = &observed[0];
        let done = o.on(K_DIO_READ_COMPLETE, dev(&f), ino(&f)).len();
        let lost = o
            .on(K_DIO_UNTRACKED, dev(&f), ino(&f))
            .iter()
            .filter(|e| e.ret == 1)
            .count();
        show(&format!(
            "handoffs, round {round} of at most {HANDOFF_ROUNDS}: {done} completed, {lost} lost, of {}",
            2 * HANDOFFS
        ));
        assert_eq!(o.exit_code(), Some(0), "status {:#x}", o.status);
        assert_eq!(
            done + lost,
            2 * HANDOFFS,
            "round {round}: a request vanished"
        );
        if lost == 0 {
            // A round that lost nothing completed every request, and is
            // clean: no incident, nothing else incomplete (review th-250v1c).
            assert_eq!(done, 2 * HANDOFFS, "round {round}: a request vanished");
            assert_eq!(
                o.verdict.class,
                Class::Clean,
                "round {round}: {}",
                o.verdict.render()
            );
            assert!(
                !o.verdict
                    .reasons
                    .contains(&Reason::Incident(K_DIO_UNTRACKED)),
                "round {round}: {}",
                o.verdict.render()
            );
            continue;
        }
        assert_eq!(o.verdict.class, Class::Incomplete, "{}", o.verdict.render());
        assert!(
            o.verdict
                .reasons
                .contains(&Reason::Incident(K_DIO_UNTRACKED)),
            "{}",
            o.verdict.render()
        );
        return;
    }
    panic!(
        "no handoff was lost in {HANDOFF_ROUNDS} rounds (HANDOFF_ROUNDS): the completions never overlapped"
    );
}
