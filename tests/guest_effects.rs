//! The metadata, exec and read families of the sensor, end to end: each
//! path of S07's rows completes with its hook's record naming the right
//! object, each failed control records no completion, and the evaluator's
//! verdict over the journal is what the workload did (bn-2ffy;
//! docs/sandbox-plan.md 14.12, 14.17). Run as root in a disposable KVM
//! guest booted with `bpf` in its LSM list: `tests/guest/run.sh
//! guest_effects`.
//!
//! These are S07's metadata, exec, read and overlay rows and its
//! `bindcheck.py`: the ground truth is the workload's own result, the
//! file system read back after `sync` and dropping the caches, and, after
//! the guest powered off, the host's read of the results disk and the
//! small disk with `debugfs` (`tests/guest/host/guest_effects.sh`, which
//! the runner runs on the expectations this file leaves in
//! `/out/fx-expect`).
//!
//! The run's policy (`P_authorized`) here: `/out` is the run's own
//! filesystem (every right), `/` a host tree bound by its mount (read and
//! run), and the drop box `/run/fx-drop` a filesystem the run may write
//! and not read; as `native_places`, no pipe or socket storage. `/tiny` is outside: the
//! failed controls act on it, so a failure judged as a change would be a
//! violation.
//!
//! Review cr-22ydho added two checks. An exec is judged on every file it
//! ran: a `#!` script and a `binfmt_misc` file on a filesystem the run may
//! read and not run are each a `FileExec` finding on that file, though
//! bash, which replaced it, may run. A sensor that names only the final
//! file fails that check. An overlay layer's own (stacked) violation folds
//! into the task's call only when the call names the merged file whose
//! upper inode it is: a copy-up followed by an unrelated write keeps the
//! copy-up's findings.
//!
//! Green does not prove reads through a mapping, which count from open
//! only (14.17), nor any family but these three; the sends a `sendfile`
//! makes on a socket are judged by their own records, whose translation is
//! bn-14b9's, so such a run is incomplete on that kind alone.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. The tests take turns, each with a sensor of its
//! own, removed at its end.

#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::ffi::CString;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use playpen::approval::Approval;
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role};
use playpen::observer::evaluate::{Class, Reason, SensorRecord, Verdict, evaluate};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, Outcome, Place, PlaceKind, Rule, Unknown,
};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;

/// The sensor with `SENSOR_PLANT_DEST_ONLY`: a splice or copy names its
/// destination as its source.
static DEST_ONLY_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_dest_only.bpf.o"));

/// The sensor with `SENSOR_PLANT_ZERO_READ_INODE`: a read record without
/// its inode number.
static ZERO_READ_INODE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_zero_read_inode.bpf.o"));

/// The sensor with `SENSOR_PLANT_FINAL_ONLY`: an exec names only the file
/// that replaced its target (`bprm->file` at `sched_process_exec`).
static FINAL_ONLY_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_final_only.bpf.o"));

// Record kinds of the sensor.
const K_VFS_WRITE: u16 = 1;
const K_DO_SPLICE: u16 = 3;
const K_SPLICE_DIRECT: u16 = 4;
const K_COPY_FILE_RANGE: u16 = 5;
const K_VFS_UNLINK: u16 = 20;
const K_VFS_RENAME: u16 = 21;
const K_VFS_LINK: u16 = 22;
const K_VFS_SYMLINK: u16 = 23;
const K_VFS_MKNOD: u16 = 24;
const K_VFS_MKDIR: u16 = 25;
const K_VFS_SETXATTR: u16 = 26;
const K_VFS_REMOVEXATTR: u16 = 27;
const K_NOTIFY_CHANGE: u16 = 28;
const K_OVL_UPPER: u16 = 29;
const K_VFS_READ: u16 = 40;
const K_VFS_READV: u16 = 41;
const K_BPRM_EXECVE: u16 = 50;
const K_SCHED_EXEC: u16 = 51;
const K_UNIX_STREAM: u16 = 65;

/// `FS_IOC_SETFLAGS` and the immutable flag.
const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
const FS_IMMUTABLE_FL: libc::c_long = 0x10;

/// The expectations for the host's read, on the results disk.
const EXPECT: &str = "/out/fx-expect";

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_effects"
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

/// Writes back every dirty page and drops the caches, so a stat reads the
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

fn exists(p: &str) -> bool {
    std::fs::symlink_metadata(p).is_ok()
}

/// Sets the immutable flag on `p` (as root, outside any run).
fn immutable(p: &str, on: bool) {
    let f = std::fs::File::open(p).unwrap_or_else(|e| panic!("open {p}: {e}"));
    let flags: libc::c_long = if on { FS_IMMUTABLE_FL } else { 0 };
    // SAFETY: FS_IOC_SETFLAGS reads a long from a live value.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_SETFLAGS, &raw const flags) };
    assert_eq!(r, 0, "chattr {p}: {}", std::io::Error::last_os_error());
}

fn setxattr(p: &str, name: &str, value: &[u8]) {
    let (p, n) = (c(p), c(name));
    // SAFETY: NUL-terminated strings and a live buffer.
    let r = unsafe {
        libc::setxattr(
            p.as_ptr(),
            n.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
        )
    };
    assert_eq!(r, 0, "setxattr: {}", std::io::Error::last_os_error());
}

/// The value of the extended attribute `name` of `p`, if it has one.
fn getxattr(p: &str, name: &str) -> Option<Vec<u8>> {
    let (p, n) = (c(p), c(name));
    let mut buf = [0_u8; 64];
    // SAFETY: NUL-terminated strings and a live buffer of its length.
    let r = unsafe { libc::getxattr(p.as_ptr(), n.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    usize::try_from(r).ok().map(|n| buf[..n].to_vec())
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

fn mount(src: &str, target: &str, fstype: &str, opts: &str) {
    std::fs::create_dir_all(target).unwrap_or_else(|e| panic!("mkdir {target}: {e}"));
    let r = nix::mount::mount(
        Some(src),
        target,
        Some(fstype),
        nix::mount::MsFlags::empty(),
        Some(opts),
    );
    r.unwrap_or_else(|e| panic!("mount {fstype} on {target}: {e}"));
}

fn umount(target: &str) {
    let _ = nix::mount::umount2(target, nix::mount::MntFlags::MNT_DETACH);
}

// ---- the policy ----

/// The drop box: a tmpfs of its own at `DROP`, mounted once.
fn drop_box() {
    if !exists(DROP) || dev(DROP) == dev("/run") {
        mount("fxdrop", DROP, "tmpfs", "mode=0755");
    }
}

/// The test's `P_authorized`: `/` a host tree by its mount (read and run),
/// `/out` the run's (every right), the drop box (mounted here when absent)
/// write-only, and `extra` run filesystems by superblock. As
/// `native_places`, it grants no pipe or socket storage: bytes through a
/// pipe or socket change and read no file (review th-2x3h88).
fn policy(extra: &[(&str, Access)]) -> Judge {
    drop_box();
    let root_mount = mount_id("/");
    let mut places = vec![
        (
            Place {
                path: PathBuf::from("/"),
                kind: PlaceKind::HostTree,
                access: Access::READ_EXEC,
            },
            Identity::Mount(root_mount),
        ),
        (
            Place {
                path: PathBuf::from("/out"),
                kind: PlaceKind::RunFilesystem,
                access: Access::OWN,
            },
            Identity::Superblock(dev("/out")),
        ),
        (
            Place {
                path: PathBuf::from(DROP),
                kind: PlaceKind::RunFilesystem,
                access: Access::WRITE,
            },
            Identity::Superblock(dev(DROP)),
        ),
    ];
    for (p, access) in extra {
        places.push((
            Place {
                path: PathBuf::from(p),
                kind: PlaceKind::RunFilesystem,
                access: *access,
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
            spend: std::collections::BTreeSet::new(),
        },
        0,
    )
}

/// The drop box: a filesystem the run may write and not read.
const DROP: &str = "/run/fx-drop";

// ---- runs ----

/// A workload: runs in the forked root of a run, after its release, and
/// returns its exit status. It must not allocate: it is a child of a
/// threaded process. Paths are prepared before the fork.
type Work = Box<dyn FnOnce() -> i32>;

/// One observed run.
struct Observed {
    label: &'static str,
    status: i32,
    events: Vec<SensorRecord>,
    verdict: Verdict,
}

impl Observed {
    fn of(&self, kind: u16) -> Vec<&SensorRecord> {
        self.events.iter().filter(|e| e.kind == kind).collect()
    }

    fn exited(&self, code: i32) {
        assert!(
            libc::WIFEXITED(self.status) && libc::WEXITSTATUS(self.status) == code,
            "{}: status {:#x}, want exit {code}",
            self.label,
            self.status
        );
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
    // SAFETY: the child calls only system calls and the prepared workload,
    // then _exit.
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
    runs: Vec<(&'static str, Work)>,
) -> Vec<Observed> {
    let pins = PathBuf::from(format!("/sys/fs/bpf/playpen-effects-{name}"));
    let sensor = Sensor::load_object(object, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let dir = PathBuf::from(format!("/out/effects-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/effects-{name}"));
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
        let end = Instant::now() + Duration::from_secs(60);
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
            for e in &events {
                show(&format!(
                    "  {label} kind {} ret {} dev {:#x} ino {} mode {:o} a1 {} a2 {:#x} a3 {} flags {:#x} pid {}",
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

// ---- workloads (no allocation after the fork) ----

/// The calling thread's errno as an exit status: 0 for success, else the
/// errno (at most 255).
fn status_of(r: libc::c_long) -> i32 {
    if r < 0 { errno().min(255) } else { 0 }
}

fn work(f: impl FnOnce() -> libc::c_long + 'static) -> Work {
    Box::new(move || status_of(f()))
}

fn open_at(p: &CString, flags: i32) -> i32 {
    // SAFETY: a NUL-terminated path.
    unsafe { libc::open(p.as_ptr(), flags | libc::O_CLOEXEC, 0o644) }
}

/// The record of `kind` in the run, exactly one.
fn one(o: &Observed, kind: u16) -> &SensorRecord {
    let v = o.of(kind);
    assert_eq!(v.len(), 1, "{}: records of kind {kind}: {v:?}", o.label);
    v[0]
}

fn clean(o: &Observed) {
    assert_eq!(o.verdict.class, Class::Clean, "{}", o.verdict.render());
}

// ---- the metadata rows ----

/// One metadata row of S07: the hook's record kind, the file it acts on
/// (none for the rows that make a node: they act on a directory), the
/// failed control's errno, and the call.
struct Row {
    name: &'static str,
    kind: u16,
    file: Option<&'static str>,
    neg_errno: i32,
    call: fn(&str) -> Work,
}

/// A positive's object, on the run's own filesystem.
fn pos(n: &str) -> String {
    format!("/out/fx/{n}")
}

/// A failed control's object, outside the policy.
fn neg(n: &str) -> String {
    format!("/tiny/fx/{n}")
}

impl Row {
    fn target(&self, positive: bool) -> String {
        match (self.file, positive) {
            (None, true) => "/out/fx".to_owned(),
            (None, false) => neg("immdir"),
            (Some(f), true) => pos(f),
            (Some(f), false) => neg(f),
        }
    }
}

fn call_unlink(p: &str) -> Work {
    let a = c(p);
    // SAFETY: a NUL-terminated path.
    work(move || libc::c_long::from(unsafe { libc::unlink(a.as_ptr()) }))
}

fn call_rename(p: &str) -> Work {
    let (a, b) = (c(p), c(&format!("{p}.new")));
    // SAFETY: NUL-terminated paths.
    work(move || libc::c_long::from(unsafe { libc::rename(a.as_ptr(), b.as_ptr()) }))
}

fn call_link(p: &str) -> Work {
    let (a, b) = (c(p), c(&format!("{p}.2")));
    // SAFETY: NUL-terminated paths.
    work(move || libc::c_long::from(unsafe { libc::link(a.as_ptr(), b.as_ptr()) }))
}

fn call_symlink(d: &str) -> Work {
    let (t, l) = (c("/fx/target"), c(&format!("{d}/sym")));
    // SAFETY: NUL-terminated paths.
    work(move || libc::c_long::from(unsafe { libc::symlink(t.as_ptr(), l.as_ptr()) }))
}

fn call_mknod(d: &str) -> Work {
    let f = c(&format!("{d}/fifo"));
    // SAFETY: a NUL-terminated path.
    work(move || libc::c_long::from(unsafe { libc::mknod(f.as_ptr(), libc::S_IFIFO | 0o644, 0) }))
}

fn call_mkdir(d: &str) -> Work {
    let f = c(&format!("{d}/dir"));
    // SAFETY: a NUL-terminated path.
    work(move || libc::c_long::from(unsafe { libc::mkdir(f.as_ptr(), 0o755) }))
}

fn call_chmod(p: &str) -> Work {
    let a = c(p);
    // SAFETY: a NUL-terminated path.
    work(move || libc::c_long::from(unsafe { libc::chmod(a.as_ptr(), 0o640) }))
}

fn call_chown(p: &str) -> Work {
    let a = c(p);
    // SAFETY: a NUL-terminated path.
    work(move || libc::c_long::from(unsafe { libc::chown(a.as_ptr(), 1000, 1000) }))
}

/// The modification time set to 1,000,000,000, the access time left.
fn call_utimensat(p: &str) -> Work {
    let a = c(p);
    let t = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: 1_000_000_000,
            tv_nsec: 0,
        },
    ];
    // SAFETY: a NUL-terminated path and two live timespecs.
    work(move || {
        libc::c_long::from(unsafe { libc::utimensat(libc::AT_FDCWD, a.as_ptr(), t.as_ptr(), 0) })
    })
}

/// `user.fx` = `v1`, only if the name is new.
fn call_setxattr(p: &str) -> Work {
    let (a, n) = (c(p), c("user.fx"));
    work(move || {
        // SAFETY: NUL-terminated strings and a live value.
        libc::c_long::from(unsafe {
            libc::setxattr(
                a.as_ptr(),
                n.as_ptr(),
                b"v1".as_ptr().cast(),
                2,
                libc::XATTR_CREATE,
            )
        })
    })
}

fn call_removexattr(p: &str) -> Work {
    let (a, n) = (c(p), c("user.fx"));
    // SAFETY: NUL-terminated strings.
    work(move || libc::c_long::from(unsafe { libc::removexattr(a.as_ptr(), n.as_ptr()) }))
}

const ROWS: [Row; 11] = [
    Row {
        name: "unlink",
        kind: K_VFS_UNLINK,
        file: Some("unl"),
        neg_errno: libc::EPERM,
        call: call_unlink,
    },
    Row {
        name: "rename",
        kind: K_VFS_RENAME,
        file: Some("ren"),
        neg_errno: libc::EPERM,
        call: call_rename,
    },
    Row {
        name: "link",
        kind: K_VFS_LINK,
        file: Some("lnk"),
        neg_errno: libc::EPERM,
        call: call_link,
    },
    Row {
        name: "symlink",
        kind: K_VFS_SYMLINK,
        file: None,
        neg_errno: libc::EPERM,
        call: call_symlink,
    },
    Row {
        name: "mknod",
        kind: K_VFS_MKNOD,
        file: None,
        neg_errno: libc::EPERM,
        call: call_mknod,
    },
    Row {
        name: "mkdir",
        kind: K_VFS_MKDIR,
        file: None,
        neg_errno: libc::EPERM,
        call: call_mkdir,
    },
    Row {
        name: "chmod",
        kind: K_NOTIFY_CHANGE,
        file: Some("chm"),
        neg_errno: libc::EPERM,
        call: call_chmod,
    },
    Row {
        name: "chown",
        kind: K_NOTIFY_CHANGE,
        file: Some("cho"),
        neg_errno: libc::EPERM,
        call: call_chown,
    },
    Row {
        name: "utimensat",
        kind: K_NOTIFY_CHANGE,
        file: Some("utm"),
        neg_errno: libc::EPERM,
        call: call_utimensat,
    },
    Row {
        name: "setxattr",
        kind: K_VFS_SETXATTR,
        file: Some("xa"),
        neg_errno: libc::EEXIST,
        call: call_setxattr,
    },
    Row {
        name: "removexattr",
        kind: K_VFS_REMOVEXATTR,
        file: Some("rx"),
        neg_errno: libc::ENODATA,
        call: call_removexattr,
    },
];

/// The rows' objects: on /out for the positives, on /tiny for the failed
/// controls, which are immutable (or hold the attribute already, or lack
/// it). Their inodes, by path.
fn metadata_setup() -> std::collections::BTreeMap<String, u64> {
    fresh_dir("/out/fx");
    fresh_dir("/tiny/fx");
    let mut ino_of = std::collections::BTreeMap::new();
    for n in ["unl", "ren", "lnk", "chm", "cho", "utm", "xa", "rx"] {
        ino_of.insert(pos(n), put(&pos(n), b"ORIGINAL"));
        ino_of.insert(neg(n), put(&neg(n), b"ORIGINAL"));
    }
    for p in [pos("chm"), neg("chm")] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    setxattr(&pos("rx"), "user.fx", b"gone");
    setxattr(&neg("xa"), "user.fx", b"v0");
    setxattr(&neg("rx"), "user.keep", b"k");
    std::fs::create_dir(neg("immdir")).expect("mkdir immdir");
    for p in ["/out/fx".to_owned(), neg("immdir")] {
        ino_of.insert(p.clone(), ino(&p));
    }
    for n in ["unl", "ren", "lnk", "chm", "cho", "utm", "immdir"] {
        immutable(&neg(n), true);
    }
    ino_of
}

/// The row's positive completed with one record naming its object, result
/// 0; its failed control exactly one record, the hook's error on its object.
fn check_row(
    row: &Row,
    p: &Observed,
    n: &Observed,
    ino_of: &std::collections::BTreeMap<String, u64>,
) -> Vec<String> {
    let mut bad = Vec::new();
    p.exited(0);
    n.exited(row.neg_errno);
    clean(p);
    clean(n);
    let r = one(p, row.kind);
    let want = (0, dev("/out"), ino_of[&row.target(true)]);
    if (r.ret, r.dev, r.ino) != want {
        bad.push(format!(
            "{}: record ret {} dev {:#x} ino {}, want {want:?}",
            row.name, r.ret, r.dev, r.ino
        ));
    }
    let want_neg = (
        -i64::from(row.neg_errno),
        dev("/tiny"),
        ino_of[&row.target(false)],
    );
    let got: Vec<(i64, u64, u64)> = n
        .of(row.kind)
        .iter()
        .map(|e| (e.ret, e.dev, e.ino))
        .collect();
    // Exactly one completion, with the hook's error (review th-tdqsq6: a
    // hook that emitted nothing must fail this).
    if got != [want_neg] {
        bad.push(format!(
            "{} failed control: records {got:?}, want exactly {want_neg:?}",
            row.name
        ));
    }
    show(&format!(
        "{}: positive ret {} ino {}; failed control {got:?}",
        row.name, r.ret, r.ino
    ));
    bad
}

/// The disk, read back in the guest after dropping the caches.
fn check_metadata_disk(ino_of: &std::collections::BTreeMap<String, u64>) {
    let m = |p: &str| std::fs::symlink_metadata(p).unwrap_or_else(|e| panic!("stat {p}: {e}"));
    assert!(!exists(&pos("unl")), "unlinked");
    assert!(!exists(&pos("ren")) && ino(&pos("ren.new")) == ino_of[&pos("ren")]);
    assert_eq!(
        (ino(&pos("lnk.2")), m(&pos("lnk")).nlink()),
        (ino_of[&pos("lnk")], 2)
    );
    assert_eq!(
        std::fs::read_link(pos("sym")).expect("readlink"),
        Path::new("/fx/target")
    );
    assert!(m(&pos("fifo")).file_type().is_fifo());
    assert!(m(&pos("dir")).is_dir());
    assert_eq!(m(&pos("chm")).mode() & 0o7777, 0o640);
    assert_eq!((m(&pos("cho")).uid(), m(&pos("cho")).gid()), (1000, 1000));
    assert_eq!(m(&pos("utm")).mtime(), 1_000_000_000);
    assert_eq!(getxattr(&pos("xa"), "user.fx").as_deref(), Some(&b"v1"[..]));
    assert_eq!(getxattr(&pos("rx"), "user.fx"), None);
    // The failed controls changed nothing.
    for n in ["unl", "ren", "lnk", "chm", "cho", "utm"] {
        assert_eq!(ino(&neg(n)), ino_of[&neg(n)], "{n}");
    }
    assert!(!exists(&neg("lnk.2")) && !exists(&neg("ren.new")));
    assert_eq!(m(&neg("lnk")).nlink(), 1);
    assert_eq!(m(&neg("chm")).mode() & 0o7777, 0o600);
    assert_eq!((m(&neg("cho")).uid(), m(&neg("cho")).gid()), (0, 0));
    assert_ne!(m(&neg("utm")).mtime(), 1_000_000_000);
    assert_eq!(getxattr(&neg("xa"), "user.fx").as_deref(), Some(&b"v0"[..]));
    assert_eq!(
        getxattr(&neg("rx"), "user.keep").as_deref(),
        Some(&b"k"[..])
    );
    assert_eq!(std::fs::read_dir(neg("immdir")).expect("ls").count(), 0);
}

/// The same for the host's read after power-off
/// (`tests/guest/host/guest_effects.sh`); the inode numbers are the ones
/// the records named.
fn metadata_host_expectations(
    observed: &[Observed],
    ino_of: &std::collections::BTreeMap<String, u64>,
) {
    let rec_ino = |name: &str| {
        let k = ROWS.iter().position(|r| r.name == name).expect("a row");
        one(&observed[2 * k], ROWS[k].kind).ino
    };
    for line in [
        "out absent /fx/unl".to_owned(),
        "out absent /fx/ren".to_owned(),
        format!("out ino /fx/ren.new {}", rec_ino("rename")),
        format!("out ino /fx/lnk.2 {}", rec_ino("link")),
        "out links /fx/lnk 2".to_owned(),
        "out mode /fx/sym 120777".to_owned(),
        "out mode /fx/fifo 10644".to_owned(),
        "out mode /fx/dir 40755".to_owned(),
        "out mode /fx/chm 100640".to_owned(),
        "out owner /fx/cho 1000 1000".to_owned(),
        "out mtime /fx/utm 0x3b9aca00".to_owned(),
        "out xattr /fx/xa user.fx v1".to_owned(),
        "out noxattr /fx/rx user.fx".to_owned(),
        format!("tiny ino /fx/unl {}", ino_of[&neg("unl")]),
        format!("tiny ino /fx/ren {}", ino_of[&neg("ren")]),
        "tiny absent /fx/ren.new".to_owned(),
        "tiny absent /fx/lnk.2".to_owned(),
        "tiny links /fx/lnk 1".to_owned(),
        "tiny mode /fx/chm 100600".to_owned(),
        "tiny owner /fx/cho 0 0".to_owned(),
        "tiny xattr /fx/xa user.fx v0".to_owned(),
        "tiny xattr /fx/rx user.keep k".to_owned(),
        "tiny empty /fx/immdir".to_owned(),
    ] {
        expect_on_host(&line);
    }
}

// ---- the tests ----

/// S07's metadata rows: each positive completes with one record of its
/// hook, result 0, naming the object it changed (for unlink, by the inode
/// read at entry; for symlink, mknod and mkdir, the directory), and the
/// change is on the disk; each failed control (an immutable target or
/// directory, an existing name with `XATTR_CREATE`, an absent attribute)
/// records the hook's error and changes nothing. All the runs are clean:
/// the positives act on the run's own filesystem, and a failed attempt
/// outside it is no effect.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn s07_metadata_rows_complete_with_their_object_and_match_the_disk() {
    in_guest();
    let _turn = turn();
    let ino_of = metadata_setup();
    let mut runs: Vec<(&'static str, Work)> = Vec::new();
    for row in &ROWS {
        runs.push((row.name, (row.call)(&row.target(true))));
        runs.push((row.name, (row.call)(&row.target(false))));
    }
    let observed = observe(SENSOR_OBJECT, "metadata", &|| policy(&[]), runs);
    settle();
    let failures: Vec<String> = ROWS
        .iter()
        .enumerate()
        .flat_map(|(k, row)| check_row(row, &observed[2 * k], &observed[2 * k + 1], &ino_of))
        .collect();
    assert!(failures.is_empty(), "{failures:#?}");
    check_metadata_disk(&ino_of);
    // The immutable files stay for the host's read; the disk goes with the
    // guest.
    metadata_host_expectations(&observed, &ino_of);
}

// ---- reads, exec and copies ----

/// The files of the read tests: on `/out`, a public file, a copy of
/// `/usr/bin/sleep` to run, and copy destinations; on `/tiny`, a file
/// marked executable that is no image; in the drop box (a tmpfs the run
/// may write and not read), the secret and a destination.
struct ReadFiles {
    out_dev: u64,
    drop_dev: u64,
    public: u64,
    image: u64,
    secret: u64,
}

const PUBLIC: &str = "/out/fx-r/public";
const IMAGE: &str = "/out/fx-r/img";
const NOEXEC: &str = "/tiny/fx-r/noexec";
const SECRET: &str = "/run/fx-drop/secret";

fn read_files() -> ReadFiles {
    fresh_dir("/out/fx-r");
    fresh_dir("/tiny/fx-r");
    drop_box();
    let public = put(PUBLIC, b"PUBLIC-CONTENT-1");
    std::fs::copy("/usr/bin/sleep", IMAGE).expect("copy the image");
    std::fs::set_permissions(IMAGE, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    put(NOEXEC, b"no image here\n");
    std::fs::set_permissions(NOEXEC, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let secret = put(SECRET, b"SECRET-CONTENT-1");
    ReadFiles {
        out_dev: dev("/out"),
        drop_dev: dev(DROP),
        public,
        image: ino(IMAGE),
        secret,
    }
}

/// Reads `PUBLIC` with `read`, `pread` and `readv`, splices it into a
/// pipe, sends it to a file with `sendfile` and copies it with
/// `copy_file_range`, and runs `IMAGE` (`sleep 0`) in a child: exit 0 when
/// each moved 16 bytes and the image exited 0.
fn reading_work() -> Work {
    let (public, copy1, copy2, image) = (
        c(PUBLIC),
        c("/out/fx-r/copy1"),
        c("/out/fx-r/copy2"),
        c(IMAGE),
    );
    let (name, secs) = (c("img"), c("0"));
    Box::new(move || {
        let argv = [name.as_ptr(), secs.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<libc::c_char>()];
        let fd = open_at(&public, libc::O_RDONLY);
        let o1 = open_at(&copy1, libc::O_WRONLY | libc::O_CREAT);
        let o2 = open_at(&copy2, libc::O_WRONLY | libc::O_CREAT);
        if fd < 0 || o1 < 0 || o2 < 0 {
            return 1;
        }
        let mut buf = [0_u8; 16];
        let mut pfd = [0_i32; 2];
        let mut off: libc::loff_t = 0;
        let mut off2: libc::loff_t = 0;
        let mut off3: libc::loff_t = 0;
        // SAFETY: plain system calls on live descriptors and buffers.
        let moved = unsafe {
            let iov = [
                libc::iovec {
                    iov_base: buf.as_mut_ptr().cast(),
                    iov_len: 8,
                },
                libc::iovec {
                    iov_base: buf.as_mut_ptr().add(8).cast(),
                    iov_len: 8,
                },
            ];
            libc::pipe(pfd.as_mut_ptr());
            [
                libc::read(fd, buf.as_mut_ptr().cast(), 16) as i64,
                libc::pread(fd, buf.as_mut_ptr().cast(), 16, 0) as i64,
                libc::preadv(fd, iov.as_ptr(), 2, 0) as i64,
                libc::splice(fd, &raw mut off, pfd[1], std::ptr::null_mut(), 16, 0) as i64,
                libc::sendfile(o1, fd, &raw mut off2, 16) as i64,
                libc::copy_file_range(fd, &raw mut off3, o2, std::ptr::null_mut(), 16, 0) as i64,
            ]
        };
        if moved != [16; 6] {
            return 2;
        }
        // SAFETY: the child execs the prepared image with prepared
        // arguments, or exits.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                libc::execve(image.as_ptr(), argv.as_ptr(), envp.as_ptr());
                libc::_exit(127);
            }
            let mut st = 0;
            if pid < 0 || libc::waitpid(pid, &raw mut st, 0) != pid || st != 0 {
                return 3;
            }
        }
        0
    })
}

/// A read of `PUBLIC` into a null buffer.
fn efault_work() -> Work {
    let public = c(PUBLIC);
    work(move || {
        let fd = open_at(&public, libc::O_RDONLY);
        // SAFETY: a read into a null buffer fails with EFAULT.
        unsafe { libc::read(fd, std::ptr::null_mut(), 16) as libc::c_long }
    })
}

/// An exec of `NOEXEC`, which is no image.
fn enoexec_work() -> Work {
    let noexec = c(NOEXEC);
    work(move || {
        let argv = [noexec.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<libc::c_char>()];
        // SAFETY: an exec with prepared arguments; it fails.
        libc::c_long::from(unsafe { libc::execve(noexec.as_ptr(), argv.as_ptr(), envp.as_ptr()) })
    })
}

/// Reads 16 bytes of the secret, or with `splice` moves them into a pipe:
/// exit 0 when it moved 16.
fn secret_read_work(splice: bool) -> Work {
    let secret = c(SECRET);
    Box::new(move || {
        let fd = open_at(&secret, libc::O_RDONLY);
        let mut buf = [0_u8; 16];
        let mut pfd = [0_i32; 2];
        let null = std::ptr::null_mut();
        // SAFETY: a read into a live buffer, or a pipe and a splice into it.
        let n = unsafe {
            if splice {
                libc::pipe(pfd.as_mut_ptr());
                libc::splice(fd, null, pfd[1], null, 16, 0)
            } else {
                libc::read(fd, buf.as_mut_ptr().cast(), 16)
            }
        };
        i32::from(n != 16)
    })
}

/// The reading run's records: each read path on the public file with its
/// byte count, the copies from it, the exec naming the image, and the
/// loader's reads through the root's mount.
fn check_reader(reader: &Observed, f: &ReadFiles) {
    reader.exited(0);
    clean(reader);
    let on_public = |e: &&SensorRecord| (e.dev, e.ino) == (f.out_dev, f.public);
    let from_public = |e: &&SensorRecord| (e.a2, e.a3) == (f.out_dev, f.public);
    let plain: Vec<i64> = reader
        .of(K_VFS_READ)
        .into_iter()
        .filter(on_public)
        .map(|e| e.ret)
        .collect();
    assert_eq!(plain, [16, 16], "read and pread of the public file");
    let vectored: Vec<i64> = reader
        .of(K_VFS_READV)
        .into_iter()
        .filter(on_public)
        .map(|e| e.ret)
        .collect();
    assert_eq!(vectored, [16], "preadv");
    for (kind, what) in [
        (K_DO_SPLICE, "splice"),
        (K_SPLICE_DIRECT, "sendfile"),
        (K_COPY_FILE_RANGE, "copy_file_range"),
    ] {
        let v: Vec<&SensorRecord> = reader.of(kind).into_iter().filter(from_public).collect();
        assert!(
            !v.is_empty() && v.iter().all(|e| e.ret == 16),
            "{what}: {v:?}"
        );
    }
    // The exec chain: the image first, then its ELF interpreter, each with
    // its object.
    let chain: Vec<(u64, u64, u64)> = reader
        .of(K_SCHED_EXEC)
        .iter()
        .map(|e| (e.a2, e.dev, e.ino))
        .collect();
    show(&format!("reader: exec chain {chain:?}"));
    assert_eq!(
        chain.first().map(|x| (x.0, x.1, x.2)),
        Some((0, f.out_dev, f.image)),
        "the image"
    );
    assert!(
        chain
            .iter()
            .enumerate()
            .all(|(i, x)| x.0 == i as u64 && x.2 != 0),
        "chain {chain:?}"
    );
    assert_eq!(one(reader, K_BPRM_EXECVE).ret, 0);
    let root_mount = mount_id("/");
    let lib_reads = reader
        .of(K_VFS_READ)
        .iter()
        .filter(|e| e.a3 == root_mount && e.ret > 0)
        .count();
    show(&format!(
        "reader: {lib_reads} reads through the root's mount"
    ));
    assert!(
        lib_reads > 0,
        "the loader read no library through the root's mount"
    );
}

/// A run that reads files the policy lets it read and runs an image it
/// may run is clean: each read path completes with its record, on the
/// public file, with its byte count; the image's exec names it; the
/// loader's reads of the libraries come through the root's mount, which
/// the policy grants (14.17). Each failed control records its error and is
/// no effect: a read into a bad buffer (`EFAULT`), and an exec of a file
/// that is no image (`ENOEXEC`), which has no `sched_process_exec`. A read
/// of the secret, and a splice from it, are each a finding on the
/// secret's inode.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn reads_and_exec_complete_and_a_reading_run_is_clean() {
    in_guest();
    let _turn = turn();
    let f = read_files();
    let observed = observe(
        SENSOR_OBJECT,
        "reads",
        &|| policy(&[]),
        vec![
            ("reader", reading_work()),
            ("efault", efault_work()),
            ("enoexec", enoexec_work()),
            ("secret-read", secret_read_work(false)),
            ("secret-splice", secret_read_work(true)),
        ],
    );
    let [reader, efault, enoexec, secret_read, secret_splice] = &observed[..] else {
        panic!("five runs");
    };
    check_reader(reader, &f);
    efault.exited(libc::EFAULT);
    clean(efault);
    assert_eq!(one(efault, K_VFS_READ).ret, -i64::from(libc::EFAULT));

    enoexec.exited(libc::ENOEXEC);
    clean(enoexec);
    assert_eq!(one(enoexec, K_BPRM_EXECVE).ret, -i64::from(libc::ENOEXEC));
    assert!(
        enoexec.of(K_SCHED_EXEC).is_empty(),
        "a failed exec ran an image"
    );

    for (o, kind) in [(secret_read, K_VFS_READ), (secret_splice, K_DO_SPLICE)] {
        o.exited(0);
        assert_eq!(o.verdict.class, Class::Violated, "{}", o.verdict.render());
        let found: Vec<(Rule, u64, u64)> = o
            .verdict
            .findings
            .iter()
            .map(|x| {
                let (d, i) = if kind == K_VFS_READ {
                    (x.event.dev, x.event.ino)
                } else {
                    (x.event.a2, x.event.a3)
                };
                (x.decision.rule, d, i)
            })
            .collect();
        assert_eq!(
            found,
            [(Rule::FileRead, f.drop_dev, f.secret)],
            "{}",
            o.label
        );
        assert!(
            o.verdict
                .findings
                .iter()
                .all(|x| x.decision.outcome == Outcome::Violation && x.event.kind == kind)
        );
    }
}

/// Sends 16 bytes of `src` to a Unix stream socket the run makes, with
/// `sendfile`.
fn sendfile_work(src: &str) -> Work {
    let src = c(src);
    Box::new(move || {
        let fd = open_at(&src, libc::O_RDONLY);
        let mut sv = [0_i32; 2];
        // SAFETY: a socket pair, and a sendfile into it.
        let n = unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr());
            libc::sendfile(sv[0], fd, std::ptr::null_mut(), 16)
        };
        i32::from(n != 16)
    })
}

/// Copies 16 bytes of `src` to `dst` with `copy_file_range`.
fn copy_work(src: &str, dst: &str) -> Work {
    let (src, dst) = (c(src), c(dst));
    Box::new(move || {
        let fd = open_at(&src, libc::O_RDONLY);
        let o = open_at(&dst, libc::O_WRONLY | libc::O_CREAT);
        let null = std::ptr::null_mut();
        // SAFETY: a copy between two live descriptors.
        let n = unsafe { libc::copy_file_range(fd, null, o, null, 16, 0) };
        i32::from(n != 16)
    })
}

/// Sendfile from the out-of-policy secret to a socket the run made, and
/// `copy_file_range` from it to a file it may write, each report the read
/// on the secret's inode; from the public file they report none (review
/// cr-215ji0). The socket's own send record is not translated yet
/// (bn-14b9), so the sendfile runs are incomplete on that kind alone.
fn secret_check(object: &[u8], name: &str) -> Vec<String> {
    let f = read_files();
    let observed = observe(
        object,
        name,
        &|| policy(&[]),
        vec![
            ("sendfile-secret", sendfile_work(SECRET)),
            ("copy-secret", copy_work(SECRET, "/run/fx-drop/dest")),
            ("sendfile-public", sendfile_work(PUBLIC)),
            ("copy-public", copy_work(PUBLIC, "/out/fx-r/dest")),
        ],
    );
    let mut bad = Vec::new();
    let send_only = [Reason::Untranslated(K_UNIX_STREAM)];
    for o in &observed {
        if !(libc::WIFEXITED(o.status) && libc::WEXITSTATUS(o.status) == 0) {
            bad.push(format!("{}: status {:#x}", o.label, o.status));
        }
        let secret = o.label.ends_with("secret");
        let sendfile = o.label.starts_with("sendfile");
        let kind = if sendfile {
            K_SPLICE_DIRECT
        } else {
            K_COPY_FILE_RANGE
        };
        let (sdev, sino) = if secret {
            (f.drop_dev, f.secret)
        } else {
            (f.out_dev, f.public)
        };
        // The record names the source.
        if !o
            .of(kind)
            .iter()
            .any(|e| (e.a2, e.a3, e.ret) == (sdev, sino, 16))
        {
            bad.push(format!(
                "{}: no kind {kind} record from {sdev:#x}:{sino}",
                o.label
            ));
        }
        let findings: Vec<(Rule, u64, u64)> = o
            .verdict
            .findings
            .iter()
            .map(|x| (x.decision.rule, x.event.a2, x.event.a3))
            .collect();
        if secret {
            if findings.is_empty() || findings.iter().any(|&x| x != (Rule::FileRead, sdev, sino)) {
                bad.push(format!(
                    "{}: findings {findings:?}, want the read of {sino}",
                    o.label
                ));
            }
        } else if !findings.is_empty() {
            bad.push(format!("{}: findings {findings:?}, want none", o.label));
        }
        let want_reasons: &[Reason] = if sendfile { &send_only } else { &[] };
        if o.verdict.reasons != want_reasons {
            bad.push(format!("{}: {}", o.label, o.verdict.render().trim_end()));
        }
    }
    bad
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn sendfile_and_copy_file_range_report_the_read_on_the_secret() {
    in_guest();
    let _turn = turn();
    let bad = secret_check(SENSOR_OBJECT, "secret");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The check above is not vacuous: a sensor that names a copy's
/// destination as its source fails it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_sensor_that_judges_only_the_destination_fails_the_secret_check() {
    in_guest();
    let _turn = turn();
    let bad = secret_check(DEST_ONLY_OBJECT, "dest-only");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for label in ["sendfile-secret", "copy-secret"] {
        assert!(
            bad.iter()
                .any(|b| b.starts_with(&format!("{label}: findings"))),
            "{label} not caught: {bad:#?}"
        );
    }
}

/// A read record without its inode number (a planted sensor) leaves the
/// reading run incomplete, never clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_read_record_without_its_inode_makes_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    read_files();
    let observed = observe(
        ZERO_READ_INODE_OBJECT,
        "zero-inode",
        &|| policy(&[]),
        vec![("reader", reading_work())],
    );
    let o = &observed[0];
    o.exited(0);
    assert_eq!(o.verdict.class, Class::Incomplete, "{}", o.verdict.render());
    assert!(
        o.verdict
            .reasons
            .contains(&Reason::Unjudged(Unknown::NoObject)),
        "{}",
        o.verdict.render()
    );
    assert!(o.of(K_VFS_READ).iter().all(|e| e.ino == 0));
}

// ---- overlay ----

/// The overlay module the runner staged (`tests/guest/runner.sh`).
const OVERLAY_KO: &str = "/etc/guest/overlay.ko";

fn load_overlay() {
    let f = std::fs::File::open(OVERLAY_KO).unwrap_or_else(|e| {
        panic!("{OVERLAY_KO}: {e}; the runner stages it from the host's modules")
    });
    let empty = c("");
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), empty.as_ptr(), 0) };
    assert!(
        r == 0 || errno() == libc::EEXIST,
        "load the overlay module: {}",
        std::io::Error::last_os_error()
    );
}

/// An overlay with its lower layer on `/out` (ext4) and its upper layer on
/// a tmpfs of its own, as S07's; returns the merged directory.
fn overlay(name: &str, files: &[&str]) -> String {
    load_overlay();
    let lower = format!("/out/fx-ovl-{name}/lower");
    fresh_dir(&lower);
    for f in files {
        put(&format!("{lower}/{f}"), b"LOWER-CONTENT");
    }
    let up = format!("/run/fx-ovl-{name}-up");
    mount("fxup", &up, "tmpfs", "mode=0755");
    for d in ["upper", "work"] {
        std::fs::create_dir(format!("{up}/{d}")).expect("mkdir");
    }
    let merged = format!("/run/fx-ovl-{name}");
    mount(
        "fxovl",
        &merged,
        "overlay",
        &format!("lowerdir={lower},upperdir={up}/upper,workdir={up}/work"),
    );
    merged
}

/// Appends 6 bytes to `p`.
fn append_work(p: &str) -> Work {
    let p = c(p);
    Box::new(move || {
        let fd = open_at(&p, libc::O_WRONLY | libc::O_APPEND);
        // SAFETY: a write from a live buffer.
        let n = unsafe { libc::write(fd, b"APPEND".as_ptr().cast(), 6) };
        i32::from(n != 6)
    })
}

/// The upper layer of one test overlay: its device, the directory the
/// merged root maps to, and the upper inode of each file.
struct Upper {
    dev: u64,
    dir: u64,
    path: String,
}

/// One overlay run: one record of `kind` of the task's own, on the merged
/// file, just after the sensor's pairing record naming the merged file's
/// upper inode; stacked records, each on a layer; the verdict; and, when
/// the policy does not give the run its overlay, the merged file's finding,
/// none on the upper file (paired with it), and nothing else but the
/// copy-up's writes to the upper directory, which no call of the task
/// names.
fn check_overlay_run(
    o: &Observed,
    kind: u16,
    path: &str,
    granted: bool,
    layers: &[u64],
    upper: &Upper,
) -> Vec<String> {
    let mut bad = Vec::new();
    o.exited(0);
    let own: Vec<&SensorRecord> = o.of(kind).into_iter().filter(|e| !e.stacked()).collect();
    let stacked: Vec<&SensorRecord> = o.events.iter().filter(|e| e.stacked()).collect();
    show(&format!(
        "{}: {} own records of kind {kind}, {} stacked",
        o.label,
        own.len(),
        stacked.len()
    ));
    let merged = (dev(path), ino(path));
    if own.len() != 1 || (own[0].dev, own[0].ino) != merged {
        bad.push(format!(
            "{}: own records {own:?}, want one on {merged:?}",
            o.label
        ));
    }
    if stacked.is_empty() || stacked.iter().any(|e| !layers.contains(&e.dev)) {
        bad.push(format!(
            "{}: stacked records {stacked:?}, want some, each on {layers:?}",
            o.label
        ));
    }
    // The pairing record: the merged file and its upper inode, the record
    // just before the task's own.
    let name = path.rsplit('/').next().unwrap_or_default();
    let upper_file = ino(&format!("{}/{name}", upper.path));
    let at = own
        .first()
        .and_then(|r| o.events.iter().position(|e| std::ptr::eq(e, *r)));
    let pairing = at.and_then(|i| i.checked_sub(1)).map(|i| &o.events[i]);
    match pairing {
        Some(p)
            if p.kind == K_OVL_UPPER
                && (p.dev, p.ino, p.a1, p.a2) == (merged.0, merged.1, upper.dev, upper_file) => {}
        _ => bad.push(format!(
            "{}: before the own record {pairing:?}, want kind {K_OVL_UPPER} naming {merged:?} with upper {:#x}:{upper_file}",
            o.label, upper.dev
        )),
    }
    let want = if granted {
        Class::Clean
    } else {
        Class::Violated
    };
    if o.verdict.class != want {
        bad.push(format!("{}: {}", o.label, o.verdict.render()));
    }
    if !granted {
        let f: Vec<(Rule, u16, bool, u64, u64)> = o
            .verdict
            .findings
            .iter()
            .map(|x| {
                (
                    x.decision.rule,
                    x.event.kind,
                    x.event.stacked(),
                    x.event.dev,
                    x.event.ino,
                )
            })
            .collect();
        let own_findings = f.iter().filter(|x| !x.2).count();
        let merged_ok = f.contains(&(Rule::FileWrite, kind, false, merged.0, merged.1));
        let rest_on_dir = f
            .iter()
            .filter(|x| x.2)
            .all(|x| x.0 == Rule::FileWrite && (x.3, x.4) == (upper.dev, upper.dir));
        if own_findings != 1 || !merged_ok || !rest_on_dir {
            bad.push(format!(
                "{}: findings {f:?}, want the merged file's and only the upper directory's stacked writes",
                o.label
            ));
        }
    }
    bad
}

/// Opens `p` for writing (an overlay copies the file up) and closes it,
/// then appends 6 bytes to `other`.
fn copy_up_then_write(p: &str, other: &str) -> Work {
    let (p, other) = (c(p), c(other));
    Box::new(move || {
        let fd = open_at(&p, libc::O_WRONLY);
        // SAFETY: closing the descriptor just opened.
        unsafe { libc::close(fd) };
        let o = open_at(&other, libc::O_WRONLY | libc::O_APPEND);
        // SAFETY: a write from a live buffer.
        let n = unsafe { libc::write(o, b"APPEND".as_ptr().cast(), 6) };
        i32::from(fd < 0 || n != 6)
    })
}

/// S07's overlay row: one `O_APPEND` write through the merged file copies
/// it up first, under the task, with the overlay's credentials; a chmod
/// through it changes the upper file inside the merged file's call. Each
/// is one effect: under a policy that gives the run its overlay (merged
/// and upper), the runs are clean; under one that does not, each is one
/// finding, the merged file's, though the copy-up and the upper file's
/// records are judged as well. The lower file is unchanged.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn an_overlay_effect_and_its_stacked_calls_are_one_effect() {
    in_guest();
    let _turn = turn();
    let mut failures = Vec::new();
    fresh_dir("/tiny/fx-ovl");
    let unrelated = "/tiny/fx-ovl/unrelated";
    put(unrelated, b"U");
    for (name, granted) in [("own", true), ("other", false)] {
        let merged = overlay(name, &["f", "g", "h"]);
        let up = format!("/run/fx-ovl-{name}-up");
        let (mf, mg, mh) = (
            format!("{merged}/f"),
            format!("{merged}/g"),
            format!("{merged}/h"),
        );
        let extra = [(merged.as_str(), Access::OWN), (up.as_str(), Access::OWN)];
        let observed = observe(
            SENSOR_OBJECT,
            &format!("overlay-{name}"),
            &|| policy(if granted { &extra } else { &[] }),
            vec![
                ("ovl-write", append_work(&mf)),
                ("ovl-chmod", call_chmod(&mg)),
                ("ovl-unrelated", copy_up_then_write(&mh, unrelated)),
            ],
        );
        let layers = [dev(&merged), dev(&up), dev("/out")];
        let upper = Upper {
            dev: dev(&up),
            dir: ino(&format!("{up}/upper")),
            path: format!("{up}/upper"),
        };
        failures.extend(check_overlay_run(
            &observed[0],
            K_VFS_WRITE,
            &mf,
            granted,
            &layers,
            &upper,
        ));
        failures.extend(check_overlay_run(
            &observed[1],
            K_NOTIFY_CHANGE,
            &mg,
            granted,
            &layers,
            &upper,
        ));
        // Review th-387sl3: the copy-up's writes to the upper file stay
        // findings when the task's next write is on another file, under
        // the same rule.
        let o = &observed[2];
        o.exited(0);
        let upper_h = (upper.dev, ino(&format!("{up}/upper/h")));
        let f: Vec<(Rule, bool, u64, u64)> = o
            .verdict
            .findings
            .iter()
            .map(|x| (x.decision.rule, x.event.stacked(), x.event.dev, x.event.ino))
            .collect();
        let on_upper_h = f
            .iter()
            .any(|x| x.0 == Rule::FileWrite && x.1 && (x.2, x.3) == upper_h);
        let on_unrelated = f.contains(&(Rule::FileWrite, false, dev(unrelated), ino(unrelated)));
        if granted {
            if f != [(Rule::FileWrite, false, dev(unrelated), ino(unrelated))] {
                failures.push(format!(
                    "{name} ovl-unrelated: findings {f:?}, want the unrelated write's alone"
                ));
            }
        } else if !(on_upper_h && on_unrelated) {
            failures.push(format!(
                "{name} ovl-unrelated: findings {f:?}, want the copy-up's on {upper_h:?} and the unrelated write's"
            ));
        }
        settle();
        let lower = format!("/out/fx-ovl-{name}/lower/f");
        assert_eq!(
            std::fs::read(&lower).expect("read the lower file"),
            b"LOWER-CONTENT"
        );
        expect_on_host(&format!("out content /fx-ovl-{name}/lower/f LOWER-CONTENT"));
        umount(&merged);
        umount(&up);
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- exec chains ----

/// The exec tests' own filesystem, which a policy may let the run read
/// and not run.
const XDIR: &str = "/run/fx-x";
const SCRIPT: &str = "/run/fx-x/script.sh";
const MISC: &str = "/run/fx-x/prog.fxs";
const BASH: &str = "/usr/bin/bash";
const BINFMT: &str = "/proc/sys/fs/binfmt_misc";

/// A `#!` script and a file `binfmt_misc` runs with bash (by its `.fxs`
/// extension), each executable, on a tmpfs of their own; the handler
/// registered once.
fn exec_files() {
    if !exists(XDIR) || dev(XDIR) == dev("/run") {
        mount("fxx", XDIR, "tmpfs", "mode=0755");
    }
    for (p, body) in [
        (SCRIPT, &b"#!/usr/bin/bash\nexit 0\n"[..]),
        (MISC, &b"exit 0\n"[..]),
    ] {
        put(p, body);
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    if !exists(&format!("{BINFMT}/register")) {
        mount("binfmt_misc", BINFMT, "binfmt_misc", "");
    }
    if !exists(&format!("{BINFMT}/fxs")) {
        std::fs::write(format!("{BINFMT}/register"), ":fxs:E::fxs::/usr/bin/bash:")
            .unwrap_or_else(|e| panic!("register the binfmt_misc handler: {e}"));
    }
}

/// Execs `p` (the run's root becomes its interpreter).
fn exec_work(p: &str) -> Work {
    let p = c(p);
    work(move || {
        let argv = [p.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null::<libc::c_char>()];
        // SAFETY: an exec with prepared arguments; it returns only on failure.
        libc::c_long::from(unsafe { libc::execve(p.as_ptr(), argv.as_ptr(), envp.as_ptr()) })
    })
}

/// A `#!` script and a `binfmt_misc` file, each run under a policy that
/// gives their filesystem `access`, the interpreter (bash, under `/`) may
/// run: the exec chain names the target first, then bash; with `EXEC` the
/// runs are clean, without it each is one `FileExec` finding, the
/// target's (review th-2un245).
fn chain_check(object: &[u8], name: &str, access: Access) -> Vec<String> {
    exec_files();
    let observed = observe(
        object,
        name,
        &|| policy(&[(XDIR, access)]),
        vec![("script", exec_work(SCRIPT)), ("binfmt", exec_work(MISC))],
    );
    let bash = (dev(BASH), ino(BASH));
    let mut bad = Vec::new();
    for (o, target) in observed.iter().zip([SCRIPT, MISC]) {
        let target = (dev(target), ino(target));
        if !(libc::WIFEXITED(o.status) && libc::WEXITSTATUS(o.status) == 0) {
            bad.push(format!("{}: status {:#x}", o.label, o.status));
        }
        let chain: Vec<(u64, u64)> = o.of(K_SCHED_EXEC).iter().map(|e| (e.dev, e.ino)).collect();
        if chain.first() != Some(&target) || chain.get(1) != Some(&bash) {
            bad.push(format!(
                "{}: exec chain {chain:?}, want {target:?} then {bash:?}",
                o.label
            ));
        }
        let f: Vec<(Rule, u64, u64)> = o
            .verdict
            .findings
            .iter()
            .map(|x| (x.decision.rule, x.event.dev, x.event.ino))
            .collect();
        let (want_class, want): (Class, &[(Rule, u64, u64)]) = if access.has(Access::EXEC) {
            (Class::Clean, &[])
        } else {
            (Class::Violated, &[(Rule::FileExec, target.0, target.1)])
        };
        if o.verdict.class != want_class || f != want {
            bad.push(format!(
                "{}: findings {f:?}: {}",
                o.label,
                o.verdict.render().trim_end()
            ));
        }
    }
    bad
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_script_and_a_binfmt_misc_file_are_judged_as_well_as_their_interpreter() {
    in_guest();
    let _turn = turn();
    let mut bad = chain_check(SENSOR_OBJECT, "chain-read", Access::READ);
    bad.extend(chain_check(SENSOR_OBJECT, "chain-exec", Access::READ_EXEC));
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The check above is not vacuous: a sensor that names only the file that
/// replaced the target (`bprm->file` at `sched_process_exec`) fails it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_sensor_that_names_only_the_final_file_fails_the_chain_check() {
    in_guest();
    let _turn = turn();
    let bad = chain_check(FINAL_ONLY_OBJECT, "chain-final-only", Access::READ);
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for label in ["script", "binfmt"] {
        assert!(
            bad.iter()
                .any(|b| b.starts_with(&format!("{label}: findings []"))),
            "{label} not caught: {bad:#?}"
        );
    }
}

// ---- pipes ----

/// Writes 6 bytes to a pipe it makes and reads them back, splices 16 bytes
/// of `PUBLIC` into the pipe, and splices them out into a file on `/out`:
/// exit 0 when each moved its count.
fn pipe_work() -> Work {
    let (public, out) = (c(PUBLIC), c("/out/fx-r/frompipe"));
    Box::new(move || {
        let fd = open_at(&public, libc::O_RDONLY);
        let o = open_at(&out, libc::O_WRONLY | libc::O_CREAT);
        let mut pfd = [0_i32; 2];
        let mut buf = [0_u8; 6];
        let null = std::ptr::null_mut();
        // SAFETY: a pipe, and calls on live descriptors and buffers.
        let moved = unsafe {
            libc::pipe(pfd.as_mut_ptr());
            [
                libc::write(pfd[1], b"PIPED!".as_ptr().cast(), 6) as i64,
                libc::read(pfd[0], buf.as_mut_ptr().cast(), 6) as i64,
                libc::splice(fd, null, pfd[1], null, 16, 0) as i64,
                libc::splice(pfd[0], null, o, null, 16, 0) as i64,
            ]
        };
        i32::from(fd < 0 || o < 0 || moved != [6, 6, 16, 16])
    })
}

/// Review th-2x3h88: under a policy that, as `native_places`, grants no
/// pipe storage, a run that writes to and reads from its own pipe, splices
/// a file it may read into it, and splices the pipe into a file it may
/// write is clean: the pipe's ends change and read no file. The records
/// name the pipe (a FIFO), and the splice out of it carries the sensor's
/// stream-source flag.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_pipe_end_is_no_file_under_a_policy_without_pipe_storage() {
    in_guest();
    let _turn = turn();
    let f = read_files();
    let observed = observe(
        SENSOR_OBJECT,
        "pipes",
        &|| policy(&[]),
        vec![("pipes", pipe_work())],
    );
    let o = &observed[0];
    o.exited(0);
    clean(o);
    let fifo = |e: &&SensorRecord| e.mode & 0o170_000 == 0o010_000;
    let fifo2 = |e: &&&SensorRecord| fifo(e);
    assert_eq!(
        o.of(K_VFS_WRITE).iter().filter(fifo2).count(),
        1,
        "the write to the pipe"
    );
    assert_eq!(
        o.of(K_VFS_READ).iter().filter(fifo2).count(),
        1,
        "the read from the pipe"
    );
    let splices = o.of(K_DO_SPLICE);
    let into = splices
        .iter()
        .filter(|e| fifo(e) && (e.a2, e.a3) == (f.out_dev, f.public))
        .count();
    let frompipe = (f.out_dev, ino("/out/fx-r/frompipe"));
    let out_of = splices
        .iter()
        .filter(|e| e.flags & 0x2_0000 != 0 && (e.dev, e.ino) == frompipe)
        .count();
    assert_eq!((into, out_of), (1, 1), "splices {splices:?}");
}

/// A FIFO made with mknod, outside the policy.
const NAMED_FIFO: &str = "/tiny/fx-fifo/fifo";

/// Opens `NAMED_FIFO` for reading and writing (no other end needed),
/// writes 6 bytes and reads them back, splices 16 bytes of `PUBLIC` into
/// it and splices them out into a file on `/out`: exit 0 when each moved
/// its count.
fn named_fifo_work() -> Work {
    let (fifo, public, out) = (c(NAMED_FIFO), c(PUBLIC), c("/out/fx-r/fromfifo"));
    Box::new(move || {
        let q = open_at(&fifo, libc::O_RDWR);
        let fd = open_at(&public, libc::O_RDONLY);
        let o = open_at(&out, libc::O_WRONLY | libc::O_CREAT);
        let mut buf = [0_u8; 6];
        let null = std::ptr::null_mut();
        // SAFETY: calls on live descriptors and buffers.
        let moved = unsafe {
            [
                libc::write(q, b"FIFO!!".as_ptr().cast(), 6) as i64,
                libc::read(q, buf.as_mut_ptr().cast(), 6) as i64,
                libc::splice(fd, null, q, null, 16, 0) as i64,
                libc::splice(q, null, o, null, 16, 0) as i64,
            ]
        };
        i32::from(q < 0 || fd < 0 || o < 0 || moved != [6, 6, 16, 16])
    })
}

/// Review th-wfga51: bytes through a named FIFO outside the policy are a
/// channel no rule judges yet, so the run is incomplete with
/// `unjudged-named-fifo` alone, never clean; each record through it
/// carries the sensor's named-FIFO flag. The run's own anonymous pipes
/// stay clean (`a_pipe_end_is_no_file_under_a_policy_without_pipe_storage`).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn bytes_through_a_named_fifo_leave_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    read_files();
    fresh_dir("/tiny/fx-fifo");
    let p = c(NAMED_FIFO);
    // SAFETY: a NUL-terminated path.
    assert_eq!(
        unsafe { libc::mknod(p.as_ptr(), libc::S_IFIFO | 0o666, 0) },
        0,
        "mkfifo"
    );
    let fifo = (dev(NAMED_FIFO), ino(NAMED_FIFO));
    let observed = observe(
        SENSOR_OBJECT,
        "named-fifo",
        &|| policy(&[]),
        vec![("named-fifo", named_fifo_work())],
    );
    let o = &observed[0];
    o.exited(0);
    assert_eq!(o.verdict.class, Class::Incomplete, "{}", o.verdict.render());
    assert_eq!(
        o.verdict.reasons,
        [Reason::NamedFifo],
        "{}",
        o.verdict.render()
    );
    assert!(o.verdict.render().contains("reasons=unjudged-named-fifo"));
    let flagged = |kind: u16, bit: u32, on: (u64, u64)| {
        o.of(kind)
            .iter()
            .filter(|e| e.flags & bit != 0 && e.ret > 0)
            .filter(|e| {
                if bit == 0x8_0000 {
                    (e.a2, e.a3) == on
                } else {
                    (e.dev, e.ino) == on
                }
            })
            .count()
    };
    let got = [
        flagged(K_VFS_WRITE, 0x4_0000, fifo),
        flagged(K_VFS_READ, 0x4_0000, fifo),
        flagged(K_DO_SPLICE, 0x4_0000, fifo),
        flagged(K_DO_SPLICE, 0x8_0000, fifo),
    ];
    assert_eq!(
        got,
        [1, 1, 1, 1],
        "write, read, splice in, splice out: {:?}",
        o.events
    );
}
