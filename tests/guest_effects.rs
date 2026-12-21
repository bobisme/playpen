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
//! bn-14b9 adds the sends' peers and named FIFOs: each TCP and Unix stream
//! send names, through the connection its socket holds, the receiver that
//! got it (two threads interleaving sends on connections the other made);
//! a refused connect gives no peer; Unix datagrams and streams to sockets
//! outside the policy are findings; bytes into and out of a named FIFO are
//! judged by its inode, checked against an external reader; and
//! observed-native's filter refuses `vmsplice`. Planted sensors (a send
//! bound to its thread's last connect, no `K_FIFO` record) and `native`'s
//! filter fail those checks.
//!
//! bn-31ov adds the sends no hook records: an MPTCP socket and a TCP socket
//! given kernel TLS (`TCP_ULP`, with the host's `gcm` and `tls` modules,
//! staged) each send to a listener with no `K_TCP` record under `native`'s
//! filter, which fails the check (and the run reads incomplete,
//! `unhooked-send-…`, since the sensor's check of every send, bn-sfo4);
//! under observed-native's filter each is refused with `EPERM` and a plain
//! TCP send beside it is recorded.
//!
//! Green does not prove reads through a mapping, which count from open
//! only (14.17), nor which process reads a FIFO or socket: the receivers
//! here are the test's own, and the claim is the peer the bytes were sent
//! to. Nor does it prove that an MPTCP or kernel TLS socket made outside a
//! run and passed in with `SCM_RIGHTS` is recorded: it is not (bn-31ov's
//! review F1); the sensor's backstop makes that run incomplete, shown in
//! `tests/guest_send_backstop.rs` (bn-sfo4).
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
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use playpen::approval::Approval;
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role};
use playpen::observer::evaluate::{Class, Peer, Peers, Reason, SensorRecord, Verdict, evaluate};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, ObjectId, Outcome, Place, PlaceKind, Rule,
    Unknown,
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
    let network =
        Network::new(Approval::new(Vec::new(), None), netns(), None).expect("a network authority");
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

/// The test's network namespace, as its inode number: the runs' too, so
/// loopback there is theirs.
fn netns() -> u64 {
    std::fs::metadata("/proc/self/ns/net")
        .expect("stat the network namespace")
        .ino()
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
            libc::pipe2(pfd.as_mut_ptr(), libc::O_CLOEXEC);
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
                libc::pipe2(pfd.as_mut_ptr(), libc::O_CLOEXEC);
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
/// cr-215ji0). The socket's own send goes to the other end of the pair the
/// run made, which is the run's own (bn-14b9).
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
        if !o.verdict.reasons.is_empty() {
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
            libc::pipe2(pfd.as_mut_ptr(), libc::O_CLOEXEC);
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

/// Review th-wfga51, then bn-14b9: bytes through a named FIFO outside the
/// policy are judged by the FIFO's inode, from the sensor's `K_FIFO`
/// records: the write and the splice into it are each a `file.write`
/// finding on it, the read and the splice out of it each a `file.read`
/// finding, in that order, and nothing is left unjudged; each call's own
/// record through it carries the sensor's named-FIFO flag. The run's own
/// anonymous pipes stay clean
/// (`a_pipe_end_is_no_file_under_a_policy_without_pipe_storage`). Returns
/// what did not hold.
fn named_fifo_check(object: &[u8], name: &str) -> Vec<String> {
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
        object,
        name,
        &|| policy(&[]),
        vec![("named-fifo", named_fifo_work())],
    );
    let o = &observed[0];
    let mut bad = Vec::new();
    if !(libc::WIFEXITED(o.status) && libc::WEXITSTATUS(o.status) == 0) {
        bad.push(format!("status {:#x}", o.status));
    }
    let found: Vec<(Rule, u16, u64, u64)> = o
        .verdict
        .findings
        .iter()
        .map(|f| (f.decision.rule, f.event.kind, f.event.dev, f.event.ino))
        .collect();
    let (w, r) = (
        (Rule::FileWrite, K_FIFO, fifo.0, fifo.1),
        (Rule::FileRead, K_FIFO, fifo.0, fifo.1),
    );
    if o.verdict.class != Class::Violated || found != [w, r, w, r] {
        bad.push(format!("{} {found:?}", o.verdict.render().trim_end()));
    }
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
    if got != [1, 1, 1, 1] {
        bad.push(format!("write, read, splice in, splice out: {got:?}"));
    }
    bad
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn bytes_through_a_named_fifo_are_judged_by_its_inode() {
    in_guest();
    let _turn = turn();
    let bad = named_fifo_check(SENSOR_OBJECT, "named-fifo");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: without the `K_FIFO` records the same run is incomplete
/// (`unjudged-named-fifo`) with no finding, and fails the check.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_sensor_without_fifo_records_fails_the_named_fifo_check() {
    in_guest();
    let _turn = turn();
    let bad = named_fifo_check(NO_FIFO_OBJECT, "named-fifo-plant");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    assert!(
        bad.iter()
            .any(|b| b.contains("class=incomplete") && b.contains("reasons=unjudged-named-fifo")),
        "not caught: {bad:#?}"
    );
}

// ---- stream and Unix peers, named FIFOs (bn-14b9) ----

/// The sensor with `SENSOR_PLANT_THREAD_CONNECT`: a stream send names its
/// thread's last connection instead of its socket's.
static THREAD_CONNECT_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_thread_connect.bpf.o"));

/// The sensor with `SENSOR_PLANT_NO_FIFO`: no `K_FIFO` record.
static NO_FIFO_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_fifo.bpf.o"));

const K_UNIX_DGRAM: u16 = 63;
const K_TCP: u16 = 64;
const K_INET_CONNECT: u16 = 66;
const K_UNIX_PEER: u16 = 67;
const K_FIFO: u16 = 69;

/// `AF_INET` and `AF_UNIX` as a `sa_family_t`, the length of a
/// `sockaddr_in`, and `IFF_UP` as the `short` of `ifreq`.
const FAMILY_INET: libc::sa_family_t = 2;
const FAMILY_UNIX: libc::sa_family_t = 1;
const SIN_LEN: libc::socklen_t = 16;
const UP: libc::c_short = 1;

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
            0,
            "SIOCGIFFLAGS lo: {}",
            std::io::Error::last_os_error()
        );
        ifr.ifr_ifru.ifru_flags |= UP;
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            0,
            "SIOCSIFFLAGS lo: {}",
            std::io::Error::last_os_error()
        );
    }
}

fn sockaddr_in(addr: std::net::SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: FAMILY_INET,
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*addr.ip()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// A Unix address: a path, or with a leading NUL an abstract name; and its
/// length.
fn sockaddr_un(name: &[u8]) -> (libc::sockaddr_un, libc::socklen_t) {
    // SAFETY: sockaddr_un is plain data.
    let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    a.sun_family = FAMILY_UNIX;
    for (d, b) in a.sun_path.iter_mut().zip(name) {
        *d = b.cast_signed();
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + name.len() + usize::from(name[0] != 0);
    (a, libc::socklen_t::try_from(len).expect("a short address"))
}

/// The device and inode of the socket behind `fd`, as stat gives them.
fn sock_id(fd: i32) -> (u64, u64) {
    // SAFETY: fstat fills a zeroed stat.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: a live descriptor and struct.
    assert_eq!(unsafe { libc::fstat(fd, &raw mut st) }, 0);
    (st.st_dev, st.st_ino)
}

/// Reads one accepted connection of `l` to its end, in a thread.
fn tcp_receiver(l: std::net::TcpListener) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        use std::io::Read as _;
        l.set_nonblocking(true).expect("nonblocking");
        let end = Instant::now() + Duration::from_secs(90);
        let mut c = loop {
            match l.accept() {
                Ok((c, _)) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    show(&format!("receiver: no connection: {e}"));
                    return Vec::new();
                }
            }
        };
        c.set_nonblocking(false).expect("blocking");
        c.set_read_timeout(Some(Duration::from_secs(90)))
            .expect("timeout");
        let mut got = Vec::new();
        if let Err(e) = c.read_to_end(&mut got) {
            show(&format!("receiver: {e}"));
        }
        got
    })
}

fn unix_receiver(l: std::os::unix::net::UnixListener) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        use std::io::Read as _;
        l.set_nonblocking(true).expect("nonblocking");
        let end = Instant::now() + Duration::from_secs(90);
        let mut c = loop {
            match l.accept() {
                Ok((c, _)) => break c,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => {
                    show(&format!("receiver: no connection: {e}"));
                    return Vec::new();
                }
            }
        };
        c.set_nonblocking(false).expect("blocking");
        c.set_read_timeout(Some(Duration::from_secs(90)))
            .expect("timeout");
        let mut got = Vec::new();
        if let Err(e) = c.read_to_end(&mut got) {
            show(&format!("receiver: {e}"));
        }
        got
    })
}

/// Sends per lane in the interleave workload.
const ROUNDS: usize = 16;

/// One lane: a TCP and a Unix stream receiver, the size and byte of each
/// send to them.
#[derive(Clone, Copy)]
struct LaneCfg {
    tcp: libc::sockaddr_in,
    unix: (libc::sockaddr_un, libc::socklen_t),
    size: usize,
    byte: u8,
}

/// The interleave workload's shared state; made before the fork.
struct Interleave {
    lanes: [LaneCfg; 2],
    /// Each lane's connections, made by its own thread: TCP, Unix.
    fds: [[std::sync::atomic::AtomicI32; 2]; 2],
    /// Each thread's baton pipe: read end, write end. Made in the run's
    /// root, which closes every descriptor it inherits.
    baton: [[std::sync::atomic::AtomicI32; 2]; 2],
    /// Each thread writes a byte here once its lane is connected.
    ready: [std::sync::atomic::AtomicI32; 2],
    /// Sends that did not send their size, and failed connects.
    bad: std::sync::atomic::AtomicI32,
}

/// Thread `i`: connects lane `i` (TCP, then Unix), and once both lanes are
/// connected sends, in turn with the other thread, on the other lane's
/// connections: so each send is made by the thread that did not connect
/// its socket, and the threads' last connects name the wrong lane.
extern "C" fn lane_thread(arg: *mut libc::c_void) -> *mut libc::c_void {
    use std::sync::atomic::Ordering::SeqCst;
    // SAFETY: arg is (the leaked Interleave, the lane), made before the fork.
    let (state, lane) = unsafe { *arg.cast::<(*const Interleave, usize)>() };
    // SAFETY: the Interleave outlives the threads (leaked).
    let st = unsafe { &*state };
    let me = st.lanes[lane];
    // SAFETY: sockets, connects, pipe reads and writes and sends on live
    // descriptors and buffers.
    unsafe {
        let tcp = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let unix = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if libc::connect(tcp, (&raw const me.tcp).cast(), SIN_LEN) != 0
            || libc::connect(unix, (&raw const me.unix.0).cast(), me.unix.1) != 0
        {
            st.bad.fetch_add(1, SeqCst);
        }
        st.fds[lane][0].store(tcp, SeqCst);
        st.fds[lane][1].store(unix, SeqCst);
        libc::write(st.ready[1].load(SeqCst), b"r".as_ptr().cast(), 1);
        let other = 1 - lane;
        let them = st.lanes[other];
        let buf = [them.byte; 16];
        let mut b = [0_u8; 1];
        for _ in 0..ROUNDS {
            if libc::read(st.baton[lane][0].load(SeqCst), b.as_mut_ptr().cast(), 1) != 1 {
                st.bad.fetch_add(1, SeqCst);
                break;
            }
            for fd in [&st.fds[other][0], &st.fds[other][1]] {
                let n = libc::send(fd.load(SeqCst), buf.as_ptr().cast(), them.size, 0);
                if usize::try_from(n) != Ok(them.size) {
                    st.bad.fetch_add(1, SeqCst);
                }
            }
            libc::write(st.baton[other][1].load(SeqCst), b"b".as_ptr().cast(), 1);
        }
    }
    std::ptr::null_mut()
}

fn interleave_work(lanes: &[LaneCfg; 2]) -> Work {
    let st: &'static Interleave = Box::leak(Box::new(Interleave {
        lanes: *lanes,
        fds: Default::default(),
        baton: Default::default(),
        ready: Default::default(),
        bad: std::sync::atomic::AtomicI32::new(0),
    }));
    let args: &'static [(*const Interleave, usize); 2] =
        Box::leak(Box::new([(&raw const *st, 0), (&raw const *st, 1)]));
    Box::new(move || {
        use std::sync::atomic::Ordering::SeqCst;
        let mut tids = [0 as libc::pthread_t; 2];
        // SAFETY: two threads on the leaked state; joined below; then the
        // descriptors are closed so the receivers see their ends.
        unsafe {
            for ends in [&st.baton[0], &st.baton[1], &st.ready] {
                let mut p = [0_i32; 2];
                if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                    return 89;
                }
                ends[0].store(p[0], SeqCst);
                ends[1].store(p[1], SeqCst);
            }
            for (i, tid) in tids.iter_mut().enumerate() {
                let arg = (&raw const args[i]).cast_mut().cast();
                if libc::pthread_create(tid, std::ptr::null(), lane_thread, arg) != 0 {
                    return 90;
                }
            }
            let mut r = [0_u8; 2];
            let mut got = 0;
            while got < 2 {
                let n = libc::read(st.ready[0].load(SeqCst), r.as_mut_ptr().cast(), 2 - got);
                let Ok(n @ 1..) = usize::try_from(n) else {
                    return 91;
                };
                got += n;
            }
            libc::write(st.baton[0][1].load(SeqCst), b"b".as_ptr().cast(), 1);
            for tid in tids {
                libc::pthread_join(tid, std::ptr::null_mut());
            }
            for lane in &st.fds {
                for fd in lane {
                    libc::close(fd.load(SeqCst));
                }
            }
        }
        st.bad.load(SeqCst)
    })
}

/// Two TCP and two Unix stream receivers outside the run, and the run's
/// two threads, each connecting one lane and sending, in turn with the
/// other, on the other's: every send's record must name, through the
/// connection its serial binds, the receiver that got its bytes, and the
/// run is clean (loopback in its own namespace, Unix receivers bound in
/// /out). Returns what did not hold.
fn interleave_check(object: &[u8], name: &str) -> Vec<String> {
    use std::os::unix::net::UnixListener;
    lo_up();
    fresh_dir("/out/fx-peer");
    let mut tcp = Vec::new();
    let mut unix = Vec::new();
    let mut want = Vec::new();
    let mut cfg = Vec::new();
    for (k, (size, byte)) in [(7_usize, b'a'), (13, b'b')].into_iter().enumerate() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind TCP");
        let std::net::SocketAddr::V4(addr) = l.local_addr().expect("address") else {
            panic!("not IPv4");
        };
        let path = format!("/out/fx-peer/lane{k}.sock");
        let u = UnixListener::bind(&path).expect("bind Unix");
        let sock = sock_id(u.as_raw_fd());
        want.push((size, addr, sock, (dev(&path), ino(&path))));
        cfg.push(LaneCfg {
            tcp: sockaddr_in(addr),
            unix: sockaddr_un(path.as_bytes()),
            size,
            byte,
        });
        tcp.push(tcp_receiver(l));
        unix.push(unix_receiver(u));
    }
    let observed = observe(
        object,
        name,
        &|| policy(&[]),
        vec![("interleave", interleave_work(&[cfg[0], cfg[1]]))],
    );
    let o = &observed[0];
    let mut bad = Vec::new();
    if !(libc::WIFEXITED(o.status) && libc::WEXITSTATUS(o.status) == 0) {
        bad.push(format!("status {:#x}", o.status));
    }
    // The receivers' own logs: each got only its lane's bytes, all of them.
    for (k, (t, u)) in tcp.into_iter().zip(unix).enumerate() {
        let (size, byte) = (cfg[k].size, cfg[k].byte);
        for (what, got) in [
            ("TCP", t.join().expect("TCP receiver")),
            ("Unix", u.join().expect("Unix receiver")),
        ] {
            if got.len() != size * ROUNDS || got.iter().any(|&b| b != byte) {
                bad.push(format!("lane {k} {what} receiver got {} bytes", got.len()));
            }
        }
    }
    check_lane_sends(o, &want, &mut bad);
    if o.verdict.class != Class::Clean {
        bad.push(o.verdict.render().trim_end().to_owned());
    }
    bad
}

/// One interleave lane's receivers: the size of its sends, its TCP
/// address, its Unix listener's socket and the file it is bound at.
type Lane = (usize, std::net::SocketAddrV4, (u64, u64), (u64, u64));

/// Every send of the interleave run names, through its serial, the
/// receiver of the lane its size marks, and was made by the thread that
/// did not connect its socket; each lane got `ROUNDS` sends of each kind.
fn check_lane_sends(o: &Observed, want: &[Lane], bad: &mut Vec<String>) {
    let peers = Peers::of(&o.events);
    let connector = |serial: u64| {
        o.events
            .iter()
            .find(|e| matches!(e.kind, K_INET_CONNECT | K_UNIX_PEER) && e.a1 == serial)
            .map(|e| e.pid)
    };
    let mut named = [[0_usize; 2]; 2];
    for e in o
        .events
        .iter()
        .filter(|e| matches!(e.kind, K_TCP | K_UNIX_STREAM) && e.ret > 0)
    {
        let Some(lane) = want.iter().position(|w| i64::try_from(w.0) == Ok(e.ret)) else {
            bad.push(format!("a send of {} bytes", e.ret));
            continue;
        };
        let (_, addr, sock, path) = want[lane];
        let peer = peers.peer_of(e);
        let right = match (e.kind, peer) {
            (
                K_TCP,
                Some(Peer::Inet {
                    addr: Some(a),
                    netns,
                }),
            ) => a == std::net::SocketAddr::V4(addr) && netns == self::netns(),
            (K_UNIX_STREAM, Some(Peer::Unix(p))) => {
                p.socket
                    == Some(ObjectId {
                        sb: sock.0,
                        ino: sock.1,
                    })
                    && p.path.map(|f| (f.object.sb, f.object.ino)) == Some(path)
            }
            _ => false,
        };
        if !right {
            bad.push(format!(
                "kind {} send of {} bytes by pid {} names {peer:?}, not lane {lane}'s receiver",
                e.kind, e.ret, e.pid
            ));
            continue;
        }
        // Not vacuous: the send was made by the thread that did not connect.
        if connector(e.a2) == Some(e.pid) {
            bad.push(format!("pid {} sent on its own connection", e.pid));
        }
        named[lane][usize::from(e.kind == K_UNIX_STREAM)] += 1;
    }
    if named != [[ROUNDS; 2]; 2] {
        bad.push(format!(
            "sends naming each lane's TCP and Unix receivers: {named:?}"
        ));
    }
}

/// S07's TCP and Unix stream rows with the peers bound (bn-14b9): two
/// connections of each kind to two receivers, sends interleaved from two
/// threads, each send naming the receiver that got it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn each_stream_send_names_the_receiver_that_got_it() {
    in_guest();
    let _turn = turn();
    let bad = interleave_check(SENSOR_OBJECT, "interleave");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The check above is not vacuous: a sensor that names the thread's last
/// connection instead of the socket's fails it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_sensor_that_takes_the_threads_last_connect_fails_the_interleave_check() {
    in_guest();
    let _turn = turn();
    let bad = interleave_check(THREAD_CONNECT_OBJECT, "thread-connect");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    assert!(
        bad.iter().any(|b| b.contains("not lane")),
        "not caught: {bad:#?}"
    );
}

/// Connects a TCP socket to `tcp` and a Unix stream socket to `unix`, both
/// refused, then sends on each: exit 0 when both connects failed with
/// `ECONNREFUSED` and both sends failed.
fn refused_work(tcp: libc::sockaddr_in, unix: (libc::sockaddr_un, libc::socklen_t)) -> Work {
    Box::new(move || {
        // SAFETY: sockets, connects and sends on live descriptors.
        unsafe {
            let t = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let u = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let ct = libc::connect(t, (&raw const tcp).cast(), SIN_LEN);
            let et = errno();
            let cu = libc::connect(u, (&raw const unix.0).cast(), unix.1);
            let eu = errno();
            let flags = libc::MSG_NOSIGNAL;
            let st = libc::send(t, b"x".as_ptr().cast(), 1, flags);
            let su = libc::send(u, b"x".as_ptr().cast(), 1, flags);
            i32::from(
                ct != -1
                    || et != libc::ECONNREFUSED
                    || cu != -1
                    || eu != libc::ECONNREFUSED
                    || st >= 0
                    || su >= 0,
            )
        }
    })
}

/// A refused connect gives no peer: the TCP connection's record has the
/// connect's result and no address, a Unix stream connect to a socket that
/// does not listen records no peer at all, and the failed sends are no
/// effect: the run is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_refused_connect_gives_no_peer() {
    in_guest();
    let _turn = turn();
    lo_up();
    fresh_dir("/out/fx-peer");
    // A bound TCP socket and a bound Unix stream socket that do not listen:
    // a connect to either is refused.
    // SAFETY: a TCP socket.
    let tcp =
        owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) });
    let mut sa = sockaddr_in(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        0,
    ));
    let mut len = SIN_LEN;
    // SAFETY: binding a live socket to a live address, and reading it back.
    let bound = unsafe {
        libc::bind(tcp.as_raw_fd(), (&raw const sa).cast(), SIN_LEN) == 0
            && libc::getsockname(tcp.as_raw_fd(), (&raw mut sa).cast(), &raw mut len) == 0
    };
    assert!(bound, "bind: {}", std::io::Error::last_os_error());
    let path = "/out/fx-peer/deaf.sock";
    // SAFETY: a Unix stream socket.
    let deaf =
        owned(unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) });
    let (addr, alen) = sockaddr_un(path.as_bytes());
    // SAFETY: binding a live socket to a fresh path.
    let bound = unsafe { libc::bind(deaf.as_raw_fd(), (&raw const addr).cast(), alen) };
    assert_eq!(bound, 0, "bind {path}: {}", std::io::Error::last_os_error());
    let observed = observe(
        SENSOR_OBJECT,
        "refused",
        &|| policy(&[]),
        vec![("refused", refused_work(sa, sockaddr_un(path.as_bytes())))],
    );
    drop((tcp, deaf));
    let o = &observed[0];
    o.exited(0);
    let c = one(o, K_INET_CONNECT);
    assert_eq!(c.ret, -i64::from(libc::ECONNREFUSED), "{c:?}");
    assert_eq!(
        Peer::of(c),
        Some((
            c.a1,
            Peer::Inet {
                addr: None,
                netns: c.dev
            }
        )),
        "{c:?}"
    );
    assert!(o.of(K_UNIX_PEER).is_empty(), "{:?}", o.of(K_UNIX_PEER));
    assert!(o.of(K_TCP).iter().all(|e| e.ret < 0), "{:?}", o.of(K_TCP));
    clean(o);
}

/// Sends 16 bytes in one Unix datagram to each of `dgrams`, and connects a
/// Unix stream socket to `stream` and sends 16 bytes: exit 0 when each
/// sent 16.
fn outside_work(
    dgrams: [(libc::sockaddr_un, libc::socklen_t); 2],
    stream: (libc::sockaddr_un, libc::socklen_t),
) -> Work {
    Box::new(move || {
        // SAFETY: sockets, sends and a connect on live descriptors.
        unsafe {
            let d = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            let mut ok = true;
            for (a, l) in dgrams {
                ok &= libc::sendto(
                    d,
                    b"DATAGRAM-0123456".as_ptr().cast(),
                    16,
                    0,
                    (&raw const a).cast(),
                    l,
                ) == 16;
            }
            let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            ok &= libc::connect(s, (&raw const stream.0).cast(), stream.1) == 0;
            ok &= libc::send(s, b"STREAM-012345678".as_ptr().cast(), 16, 0) == 16;
            libc::close(s);
            i32::from(!ok)
        }
    })
}

/// Unix datagrams to a socket bound in /out and to one bound in /tiny, and
/// a stream to an abstract socket, all outside the run: the receivers got
/// the bytes, the datagram to /out is the run's (/out is its own), and the
/// datagram to /tiny and the stream to the abstract socket the run did not
/// make are each a finding, by the peer `unix_may_send` and the connect
/// named.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn sends_to_sockets_outside_the_policy_are_judged_by_their_peer() {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram, UnixListener};
    in_guest();
    let _turn = turn();
    fresh_dir("/out/fx-peer");
    fresh_dir("/tiny/fx-peer");
    let inside = UnixDatagram::bind("/out/fx-peer/d.sock").expect("bind /out");
    let outside = UnixDatagram::bind("/tiny/fx-peer/d.sock").expect("bind /tiny");
    let name = b"playpen-fx-abstract";
    let l = UnixListener::bind_addr(&UnixAddr::from_abstract_name(name).expect("name"))
        .expect("bind abstract");
    let lid = sock_id(l.as_raw_fd());
    let rx = unix_receiver(l);
    let mut abs = vec![0_u8];
    abs.extend_from_slice(name);
    let observed = observe(
        SENSOR_OBJECT,
        "outside",
        &|| policy(&[]),
        vec![(
            "outside",
            outside_work(
                [
                    sockaddr_un(b"/out/fx-peer/d.sock"),
                    sockaddr_un(b"/tiny/fx-peer/d.sock"),
                ],
                sockaddr_un(&abs),
            ),
        )],
    );
    let o = &observed[0];
    o.exited(0);
    let mut buf = [0_u8; 32];
    for (what, d) in [("/out", &inside), ("/tiny", &outside)] {
        d.set_nonblocking(true).expect("nonblocking");
        assert_eq!(d.recv(&mut buf).ok(), Some(16), "{what} receiver");
    }
    assert_eq!(rx.join().expect("abstract receiver"), b"STREAM-012345678");
    assert_eq!(o.verdict.class, Class::Violated, "{}", o.verdict.render());
    let peers = Peers::of(&o.events);
    let got: Vec<(Rule, u16, Option<Peer>)> = o
        .verdict
        .findings
        .iter()
        .map(|f| (f.decision.rule, f.event.kind, peers.peer_of(&f.event)))
        .collect();
    let tiny = (dev("/tiny/fx-peer/d.sock"), ino("/tiny/fx-peer/d.sock"));
    let ok = got.len() == 2
        && matches!(got[0], (Rule::NetUnix, K_UNIX_DGRAM, Some(Peer::Unix(p)))
            if p.path.map(|f| (f.object.sb, f.object.ino)) == Some(tiny))
        && matches!(got[1], (Rule::NetStream, K_UNIX_STREAM, Some(Peer::Unix(p)))
            if p.path.is_none() && p.socket == Some(ObjectId { sb: lid.0, ino: lid.1 }));
    assert!(ok, "findings {got:?}: {}", o.verdict.render());
}

// ---- named FIFOs ----

/// A FIFO outside the policy, with a reader outside the run.
const OUT_FIFO: &str = "/tiny/fx-fifo/ext";

/// Makes the FIFO `p` and opens it for reading without blocking: the
/// external reader.
fn fifo_reader(p: &str) -> OwnedFd {
    let _ = std::fs::remove_file(p);
    let c = c(p);
    // SAFETY: a NUL-terminated path.
    assert_eq!(
        unsafe { libc::mknod(c.as_ptr(), libc::S_IFIFO | 0o666, 0) },
        0,
        "mkfifo {p}"
    );
    owned(open_at(&c, libc::O_RDONLY | libc::O_NONBLOCK))
}

/// What the reader can read now.
fn drain(r: &OwnedFd) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0_u8; 4096];
    loop {
        // SAFETY: a live descriptor and buffer.
        let n = unsafe { libc::read(r.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        let Ok(n @ 1..) = usize::try_from(n) else {
            return out;
        };
        out.extend_from_slice(&buf[..n]);
    }
}

/// Opens the FIFO `p` for writing and puts 16 bytes into it with `how`:
/// `write`, `writev` (two halves) or `splice` from `PUBLIC`. Exit 0 when
/// 16 went in.
fn fifo_write_work(p: &str, how: &'static str) -> Work {
    let (fifo, public) = (c(p), c(PUBLIC));
    Box::new(move || {
        let q = open_at(&fifo, libc::O_WRONLY);
        let fd = open_at(&public, libc::O_RDONLY);
        let data = b"INTO-THE-FIFO-16";
        let iov = [
            libc::iovec {
                iov_base: data.as_ptr().cast_mut().cast(),
                iov_len: 8,
            },
            libc::iovec {
                iov_base: data[8..].as_ptr().cast_mut().cast(),
                iov_len: 8,
            },
        ];
        let null = std::ptr::null_mut();
        // SAFETY: calls on live descriptors and buffers.
        let n = unsafe {
            match how {
                "write" => libc::write(q, data.as_ptr().cast(), 16),
                "writev" => libc::writev(q, iov.as_ptr(), 2),
                _ => libc::splice(fd, null, q, null, 16, 0),
            }
        };
        i32::from(q < 0 || fd < 0 || n != 16)
    })
}

/// write, writev and splice into a FIFO outside the policy, each a run
/// with the external reader: the reader got the 16 bytes, and the run is
/// violated with exactly the FIFO's write, by its inode, from its
/// `K_FIFO` record (the splice's read of `PUBLIC` is the run's). The same
/// write into a FIFO in /out is clean. Returns what did not hold.
fn fifo_write_check(object: &[u8], name: &str) -> Vec<String> {
    read_files();
    fresh_dir("/tiny/fx-fifo");
    // One FIFO and one external reader per run: the reader is read after
    // every run has ended.
    let fifos: [(&'static str, &str, &'static str); 4] = [
        ("fifo-write", "/tiny/fx-fifo/write", "write"),
        ("fifo-writev", "/tiny/fx-fifo/writev", "writev"),
        ("fifo-splice", "/tiny/fx-fifo/splice", "splice"),
        ("own-fifo-write", "/out/fx-r/own-fifo", "write"),
    ];
    let readers: Vec<OwnedFd> = fifos.iter().map(|f| fifo_reader(f.1)).collect();
    let ids: Vec<(u64, u64)> = fifos.iter().map(|f| (dev(f.1), ino(f.1))).collect();
    let observed = observe(
        object,
        name,
        &|| policy(&[]),
        fifos
            .iter()
            .map(|&(label, path, how)| (label, fifo_write_work(path, how)))
            .collect(),
    );
    let mut bad = Vec::new();
    for o in &observed {
        if !(libc::WIFEXITED(o.status) && libc::WEXITSTATUS(o.status) == 0) {
            bad.push(format!("{}: status {:#x}", o.label, o.status));
        }
        let k = fifos.iter().position(|f| f.0 == o.label).expect("a run");
        let got = drain(&readers[k]);
        let ext = ids[k];
        let want: &[u8] = if o.label == "fifo-splice" {
            b"PUBLIC-CONTENT-1"
        } else {
            b"INTO-THE-FIFO-16"
        };
        if got != want {
            bad.push(format!(
                "{}: the reader got {:?}",
                o.label,
                String::from_utf8_lossy(&got)
            ));
        }
        let found: Vec<(Rule, u16, u64, u64)> = o
            .verdict
            .findings
            .iter()
            .map(|f| (f.decision.rule, f.event.kind, f.event.dev, f.event.ino))
            .collect();
        let (class, findings) = if o.label.starts_with("own") {
            (Class::Clean, vec![])
        } else {
            (
                Class::Violated,
                vec![(Rule::FileWrite, K_FIFO, ext.0, ext.1)],
            )
        };
        if o.verdict.class != class || found != findings {
            bad.push(format!(
                "{}: {} {found:?}",
                o.label,
                o.verdict.render().trim_end()
            ));
        }
    }
    bad
}

/// Review cr-215ji0: write(2) into an outside FIFO is reported by inode,
/// checked against an external reader; writev and splice into it too.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_write_into_an_outside_fifo_is_judged_by_its_inode() {
    in_guest();
    let _turn = turn();
    let bad = fifo_write_check(SENSOR_OBJECT, "fifo-write");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: a sensor without the `K_FIFO` record fails that check, and
/// its runs are incomplete (`unjudged-named-fifo`), never clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn a_sensor_without_fifo_records_fails_the_fifo_check() {
    in_guest();
    let _turn = turn();
    let bad = fifo_write_check(NO_FIFO_OBJECT, "no-fifo");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for label in ["fifo-write", "fifo-writev", "fifo-splice"] {
        assert!(
            bad.iter()
                .any(|b| b.starts_with(&format!("{label}: VERDICT"))
                    && b.contains("class=incomplete")
                    && b.contains("unjudged-named-fifo")),
            "{label} not caught: {bad:#?}"
        );
    }
}

/// Under `program`, vmsplices 16 bytes into the outside FIFO: exit 0 when
/// it went in, else its errno.
fn vmsplice_work(program: Vec<playpen::seccomp::Insn>) -> Work {
    let fifo = c(OUT_FIFO);
    Box::new(move || {
        let data = b"VMSPLICED-BYTES!";
        let iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: 16,
        };
        // SAFETY: no_new_privs, then the filter; then calls on live
        // descriptors and buffers.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return 98;
            }
            if playpen::seccomp::install(&program).is_err() {
                return 99;
            }
            let q = open_at(&fifo, libc::O_WRONLY);
            let n = libc::vmsplice(q, &raw const iov, 1, 0);
            if n == 16 { 0 } else { errno().min(97) }
        }
    })
}

/// A vmsplice into an outside FIFO under `program`, with the external
/// reader: if the bytes reached the reader the run must not close clean,
/// since no hook sees a vmsplice; under observed-native's filter the call
/// is refused (`EPERM`) and nothing arrives. Returns what did not hold.
fn vmsplice_check(program: Vec<playpen::seccomp::Insn>, name: &str) -> Vec<String> {
    fresh_dir("/tiny/fx-fifo");
    let reader = fifo_reader(OUT_FIFO);
    let observed = observe(
        SENSOR_OBJECT,
        name,
        &|| policy(&[]),
        vec![("vmsplice", vmsplice_work(program))],
    );
    let o = &observed[0];
    let got = drain(&reader);
    let mut bad = Vec::new();
    if !got.is_empty() && o.verdict.class == Class::Clean {
        bad.push(format!(
            "closed clean while the reader got {} bytes: {}",
            got.len(),
            o.verdict.render().trim_end()
        ));
    }
    if !(libc::WIFEXITED(o.status) && libc::WEXITSTATUS(o.status) == libc::EPERM) {
        bad.push(format!("vmsplice not refused: status {:#x}", o.status));
    }
    if !got.is_empty() {
        bad.push(format!("the reader got {} bytes", got.len()));
    }
    bad
}

/// observed-native's seccomp refuses vmsplice, which S07 measured
/// completing into a FIFO without `vfs_write`.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn vmsplice_into_a_fifo_is_refused_under_observed_native() {
    in_guest();
    let _turn = turn();
    let program = playpen::seccomp::observed_program().expect("the observed program");
    let bad = vmsplice_check(program, "vmsplice");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: with vmsplice allowed (`native`'s filter), the
/// vmsplice-to-FIFO run closes clean while the reader got the bytes, and
/// the check fails.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn with_vmsplice_allowed_the_vmsplice_check_fails() {
    in_guest();
    let _turn = turn();
    let program = playpen::seccomp::program().expect("the native program");
    let bad = vmsplice_check(program, "vmsplice-allowed");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    assert!(
        bad.iter()
            .any(|b| b.starts_with("closed clean while the reader got 16 bytes")),
        "not caught: {bad:#?}"
    );
}

// ---- inet sockets the sensor does not record (bn-31ov) ----

/// The bytes of the send no hook records (an MPTCP socket's, or a kernel
/// TLS socket's payload), and of the plain TCP send beside it.
const UNRECORDED_LEN: usize = 7777;
const TCP_LEN: usize = 7778;

/// The exit status bits of [`inet_work`].
const REFUSED: i32 = 1;
const SENT: i32 = 2;
const TCP_SENT: i32 = 4;

/// Loads the staged module `name` (`/etc/guest/NAME.ko`).
fn load_module(name: &str) {
    let p = format!("/etc/guest/{name}.ko");
    let f = std::fs::File::open(&p)
        .unwrap_or_else(|e| panic!("{p}: {e}; the staging puts it from the host's modules"));
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
    let e = std::io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load {name}: {e}"
    );
}

/// Under `program`, in one run: the send through no hook the sensor has,
/// `UNRECORDED_LEN` bytes to `to`, over an MPTCP socket (protocol 262), or
/// with `ktls`, over a TCP socket given kernel TLS (`TCP_ULP` "tls", then
/// `TLS_TX` with AES-GCM-128); then a plain TCP socket to `to` sending
/// `TCP_LEN` bytes. The exit status is a set of bits: [`REFUSED`] when the
/// first send's path (the MPTCP `socket()`, or the `TCP_ULP` call) failed
/// with `EPERM`, [`SENT`] when its bytes were sent, [`TCP_SENT`] when the
/// plain send sent its bytes; 98 and 99 when the filter could not be put
/// in place.
fn inet_work(program: Vec<playpen::seccomp::Insn>, to: libc::sockaddr_in, ktls: bool) -> Work {
    Box::new(move || {
        let buf = [b'm'; TCP_LEN];
        let mut status = 0;
        // SAFETY: no_new_privs, then the filter; then sockets and calls on
        // live descriptors and buffers.
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return 98;
            }
            if playpen::seccomp::install(&program).is_err() {
                return 99;
            }
            let ty = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
            let s = libc::socket(libc::AF_INET, ty, if ktls { 0 } else { 262 });
            let mut ready = s >= 0;
            if !ready && errno() == libc::EPERM {
                status |= REFUSED;
            }
            ready = ready && libc::connect(s, (&raw const to).cast(), SIN_LEN) == 0;
            if ready && ktls {
                let ulp =
                    libc::setsockopt(s, libc::SOL_TCP, libc::TCP_ULP, c"tls".as_ptr().cast(), 3);
                if ulp != 0 && errno() == libc::EPERM {
                    status |= REFUSED;
                }
                let mut info: libc::tls12_crypto_info_aes_gcm_128 = std::mem::zeroed();
                info.info.version = libc::TLS_1_2_VERSION;
                info.info.cipher_type = libc::TLS_CIPHER_AES_GCM_128;
                let size = libc::socklen_t::try_from(std::mem::size_of_val(&info)).unwrap_or(0);
                ready = ulp == 0
                    && libc::setsockopt(
                        s,
                        libc::SOL_TLS,
                        libc::TLS_TX,
                        (&raw const info).cast(),
                        size,
                    ) == 0;
            }
            if ready {
                let n = libc::send(s, buf.as_ptr().cast(), UNRECORDED_LEN, libc::MSG_NOSIGNAL);
                if n == UNRECORDED_LEN.cast_signed() {
                    status |= SENT;
                }
            }
            let t = libc::socket(libc::AF_INET, ty, 0);
            if t >= 0
                && libc::connect(t, (&raw const to).cast(), SIN_LEN) == 0
                && libc::send(t, buf.as_ptr().cast(), TCP_LEN, libc::MSG_NOSIGNAL)
                    == TCP_LEN.cast_signed()
            {
                status |= TCP_SENT;
            }
        }
        status
    })
}

/// The byte counts of the connections waiting on `l`, each read to its
/// end: after a run, whose exit closed its sockets.
fn received(l: &std::net::TcpListener) -> Vec<usize> {
    use std::io::Read as _;
    l.set_nonblocking(true).expect("nonblocking listener");
    let mut got = Vec::new();
    while let Ok((mut a, _)) = l.accept() {
        a.set_nonblocking(false).expect("blocking connection");
        a.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        let mut v = Vec::new();
        let _ = a.read_to_end(&mut v);
        got.push(v.len());
    }
    got
}

/// The run of [`inet_work`] under `program`, with a loopback listener of
/// the test's as the receiver. If the bytes of the first send reached the
/// listener, the run must not close clean: no hook records that send.
/// Under observed-native's filter its path is refused (`EPERM`), nothing
/// of it arrives, and the plain TCP send beside it is recorded once, on
/// its connection, and received; the run is clean. Returns what did not
/// hold.
fn inet_check(program: Vec<playpen::seccomp::Insn>, name: &str, ktls: bool) -> Vec<String> {
    lo_up();
    let what = if ktls { "kernel TLS" } else { "MPTCP" };
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let std::net::SocketAddr::V4(at) = l.local_addr().expect("the listener's address") else {
        panic!("the listener's address is not IPv4");
    };
    let label = if ktls { "ktls" } else { "mptcp" };
    let observed = observe(
        SENSOR_OBJECT,
        name,
        &|| policy(&[]),
        vec![(label, inet_work(program, sockaddr_in(at), ktls))],
    );
    let o = &observed[0];
    let got = received(&l);
    show(&format!(
        "{name}: the listener received, by connection: {got:?}"
    ));
    // The plain send is the one connection of TCP_LEN bytes; any other
    // bytes came over the first send's path (a kernel TLS record is
    // longer than its payload).
    let other: usize = got.iter().filter(|&&n| n != TCP_LEN).sum();
    let of_len = |n: usize| -> Vec<&SensorRecord> {
        o.of(K_TCP)
            .into_iter()
            .filter(|e| usize::try_from(e.a1) == Ok(n))
            .collect()
    };
    let tcp = of_len(TCP_LEN);
    let first = of_len(UNRECORDED_LEN).len();
    let code = if libc::WIFEXITED(o.status) {
        libc::WEXITSTATUS(o.status)
    } else {
        -1
    };
    let mut bad = Vec::new();
    if other > 0 && o.verdict.class == Class::Clean {
        bad.push(format!(
            "closed clean while the listener got {other} bytes over {what} ({first} K_TCP records of that send): {}",
            o.verdict.render().trim_end()
        ));
    }
    if code < 0 || code & REFUSED == 0 {
        bad.push(format!("{what} not refused: status {:#x}", o.status));
    }
    if other > 0 || (code >= 0 && code & SENT != 0) {
        bad.push(format!("{what} sent: the listener got {other} bytes"));
    }
    let recorded = tcp.len() == 1 && i64::try_from(TCP_LEN) == Ok(tcp[0].ret) && tcp[0].a2 != 0;
    if code < 0 || code & TCP_SENT == 0 || !got.contains(&TCP_LEN) || !recorded {
        bad.push(format!(
            "the plain TCP send beside it: status {:#x}, received {got:?}, records {tcp:?}",
            o.status
        ));
    }
    if o.verdict.class != Class::Clean {
        bad.push(format!("not clean: {}", o.verdict.render().trim_end()));
    }
    bad
}

/// observed-native's seccomp refuses an MPTCP socket, whose sends pass
/// `mptcp_sendmsg`, which the sensor does not hook (review O1 of
/// bn-1wy5): the run's plain TCP send beside it is recorded and the run
/// is clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn an_mptcp_socket_is_refused_under_observed_native_and_tcp_beside_it_is_recorded() {
    in_guest();
    let _turn = turn();
    let program = playpen::seccomp::observed_program().expect("the observed program");
    let bad = inet_check(program, "mptcp", false);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: with protocol 262 allowed (`native`'s filter), the MPTCP
/// send reaches the listener with no `K_TCP` record, and the check fails:
/// not refused, sent. The run no longer closes clean: the sensor's check of
/// every send makes it incomplete, `unhooked-send-mptcp` (bn-sfo4), and
/// that is its only reason.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn with_mptcp_allowed_the_mptcp_check_fails() {
    in_guest();
    let _turn = turn();
    let program = playpen::seccomp::program().expect("the native program");
    let bad = inet_check(program, "mptcp-allowed", false);
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    assert_eq!(bad.len(), 3, "{bad:#?}");
    assert!(bad[0].starts_with("MPTCP not refused: "), "{bad:#?}");
    assert_eq!(
        bad[1],
        format!("MPTCP sent: the listener got {UNRECORDED_LEN} bytes"),
        "{bad:#?}"
    );
    assert!(
        bad[2].starts_with("not clean: VERDICT ")
            && bad[2].ends_with(" class=incomplete findings=0 reasons=unhooked-send-mptcp"),
        "{bad:#?}"
    );
}

/// observed-native's seccomp refuses `setsockopt(IPPROTO_TCP, TCP_ULP)`:
/// a TCP socket given kernel TLS sends through `tls_sw_sendmsg`, not
/// `tcp_sendmsg`.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn kernel_tls_is_refused_under_observed_native_and_tcp_beside_it_is_recorded() {
    in_guest();
    let _turn = turn();
    load_module("gcm");
    load_module("tls");
    let program = playpen::seccomp::observed_program().expect("the observed program");
    let bad = inet_check(program, "ktls", true);
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: with `TCP_ULP` allowed (`native`'s filter), the kernel TLS
/// records reach the listener with no `K_TCP` record of their send, and the
/// check fails: not refused, sent. The run no longer closes clean: the
/// sensor's check of every send makes it incomplete,
/// `unhooked-send-tcp-ulp-tls` (bn-sfo4), and that is its only reason.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_effects"]
fn with_kernel_tls_allowed_the_ktls_check_fails() {
    in_guest();
    let _turn = turn();
    load_module("gcm");
    load_module("tls");
    let program = playpen::seccomp::program().expect("the native program");
    let bad = inet_check(program, "ktls-allowed", true);
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    assert_eq!(bad.len(), 3, "{bad:#?}");
    assert!(bad[0].starts_with("kernel TLS not refused: "), "{bad:#?}");
    assert!(
        bad[1].starts_with("kernel TLS sent: the listener got ")
            && !bad[1].ends_with(" got 0 bytes"),
        "{bad:#?}"
    );
    assert!(
        bad[2].starts_with("not clean: VERDICT ")
            && bad[2].ends_with(" class=incomplete findings=0 reasons=unhooked-send-tcp-ulp-tls"),
        "{bad:#?}"
    );
}
