//! Two subvolumes of one btrfs are one filesystem (bn-mjx1): the start of
//! the journals and install, which want the status log on another durable
//! filesystem than the journals, refuse them, though their `st_dev`
//! differ; two btrfs filesystems pass.
//!
//! btrfs gives each subvolume an anonymous device of its own (`stat`'s
//! `st_dev`) and mixes the subvolume into `statfs`'s `f_fsid`, so neither
//! tells one filesystem; the superblock's device in `/proc/self/mountinfo`,
//! found by `statx`'s mount ID, does (v7.3.8: `btrfs_getattr` sets
//! `stat->dev` to the root's `anon_dev`, `btrfs_statfs` XORs the root ID
//! into `f_fsid`, and `show_mountinfo` prints `sb->s_dev`).
//!
//! The sensor names a file's device by its superblock's `s_dev` too, so
//! what is handed to the sensor by device must be named the same way
//! (bn-1q17): the service's own files on btrfs subvolumes are refused to
//! an enrolled task by the guard, and the service's probe, whose target the
//! guard lets the probe's run use (`guard::allow`), works there. The same
//! guard holds for files on an overlay whose lower layer is a btrfs
//! subvolume, where a lower file's `st_dev` is the layer's and not the
//! overlay's.
//!
//! Each test needs root in a disposable guest, with `mkfs.btrfs` and the
//! loop module staged (`tests/guest/stage/guest_btrfs.sh`): run it with
//! `tests/guest/run.sh guest_btrfs`.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

#[allow(dead_code, reason = "shared with the lib tests")]
#[path = "../src/fuse_hang.rs"]
mod fuse_hang;

use std::ffi::CString;
use std::io::BufRead as _;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aya::maps::{HashMap, Map, MapData, RingBuf};
use playpen::mount_scan::{Files, Found, Table, compare, run_dirs, scan};
use playpen::observer::guard::{self, COUNTERS};
use playpen::observer::install::two_filesystems_refusal;
use playpen::observer::journal::{Config, Journals, sensor_device};
use playpen::observer::load::{self, PIN_DIR, SENSOR_OBJECT, Sensor};
use playpen::observer::origin::{O_ROOT, Origin, ROOT_BIRTH};
use playpen::observer::service;

/// The debug binary cargo built with the tests.
const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");

/// The tests that load the sensor pin it at [`PIN_DIR`]: one at a time.
static PINNED: Mutex<()> = Mutex::new(());

/// The loop module the staging put in the guest.
const LOOP_KO: &str = "/etc/guest/loop.ko";

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_btrfs"
    );
}

fn load_loop() {
    let f = std::fs::File::open(LOOP_KO)
        .unwrap_or_else(|e| panic!("{LOOP_KO}: {e}; the staging puts it from the host's modules"));
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
    let e = std::io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load the loop module: {e}"
    );
}

fn run(cmd: &str, args: &[&str]) {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    assert!(
        out.status.success(),
        "{cmd} {args:?}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A new btrfs of 160 MiB in a sparse image on the guest's `/tmp`, mounted
/// through a loop device at `/run/btrfs-NAME`.
fn btrfs(name: &str) -> PathBuf {
    let img = format!("/tmp/btrfs-{name}.img");
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(160 * 1024 * 1024))
        .unwrap_or_else(|e| panic!("{img}: {e}"));
    run("/usr/bin/mkfs.btrfs", &["-q", &img]);
    let at = PathBuf::from(format!("/run/btrfs-{name}"));
    std::fs::create_dir_all(&at).expect("mkdir");
    run(
        "/usr/bin/mount",
        &["-t", "btrfs", "-o", "loop", &img, &at.display().to_string()],
    );
    at
}

/// `struct btrfs_ioctl_vol_args`.
#[repr(C)]
struct VolArgs {
    fd: i64,
    name: [u8; 4088],
}

/// `BTRFS_IOC_SUBVOL_CREATE`: `_IOW(0x94, 14, struct btrfs_ioctl_vol_args)`.
const SUBVOL_CREATE: libc::c_ulong = (1 << 30) | (0x1000 << 16) | (0x94 << 8) | 0x0e;

/// Makes the subvolume `name` in the btrfs directory `at`.
fn subvolume(at: &Path, name: &str) -> PathBuf {
    let dir = std::fs::File::open(at).expect("open");
    let mut args = VolArgs {
        fd: 0,
        name: [0; 4088],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a live descriptor and a live struct of the size the request
    // names.
    let r = unsafe { libc::ioctl(dir.as_raw_fd(), SUBVOL_CREATE, &raw mut args) };
    assert_eq!(
        r,
        0,
        "create the subvolume {name}: {}",
        std::io::Error::last_os_error()
    );
    at.join(name)
}

/// A journal directory (mode 0700) in `jdir` and a status log in `sdir`.
fn journals(jdir: &Path, sdir: &Path) -> std::io::Result<Journals> {
    use std::os::unix::fs::PermissionsExt as _;
    let j = jdir.join("journal");
    std::fs::create_dir_all(&j).expect("mkdir");
    std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let mut cfg = Config::new(j, sdir.join("status.log"));
    cfg.reserve_bytes = 64 * 1024;
    cfg.flush_bytes = 4096;
    Journals::start(cfg)
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn two_subvolumes_of_one_btrfs_are_one_filesystem() {
    in_guest();
    load_loop();
    let top = btrfs("one");
    let a = subvolume(&top, "a");
    let b = subvolume(&top, "b");
    let dev = |p: &Path| std::fs::metadata(p).expect("stat").dev();
    assert_ne!(
        dev(&a),
        dev(&b),
        "the two subvolumes have one st_dev: the case tests nothing"
    );
    let why = two_filesystems_refusal(&a.join("state"), &b.join("status"))
        .expect("install took two subvolumes of one btrfs for two filesystems");
    assert!(why.contains("would be on one filesystem"), "{why}");
    let Err(e) = journals(&a, &b) else {
        panic!("the journals started with the status log on the journals' btrfs");
    };
    assert!(
        e.to_string()
            .contains("the status log is on the journals' filesystem"),
        "{e}"
    );
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn two_btrfs_filesystems_are_two() {
    in_guest();
    load_loop();
    let a = subvolume(&btrfs("two-a"), "a");
    let b = subvolume(&btrfs("two-b"), "b");
    assert_eq!(
        two_filesystems_refusal(&a.join("state"), &b.join("status")),
        None,
        "install refused two btrfs filesystems"
    );
    journals(&a, &b).expect("the journals refused two btrfs filesystems");
}

/// Two subvolumes of one btrfs mounted apart (`-o subvol=`), which are two
/// mounts with two mount IDs and two `st_dev`, are one filesystem, and so
/// is a bind mount of one beside the other: install's check and the
/// journals' start refuse each pair (review: F6 of bn-mjx1; Mythos's
/// probe, adopted). A comparison by mount ID or by `st_dev` would take
/// them for two.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn subvolumes_mounted_apart_and_a_bind_mount_are_one_filesystem() {
    in_guest();
    load_loop();
    let top = btrfs("apart");
    subvolume(&top, "a");
    subvolume(&top, "b");
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let line = info
        .lines()
        .find(|l| l.split(' ').nth(4) == Some("/run/btrfs-apart"))
        .expect("the mount of /run/btrfs-apart");
    let source = line
        .split(" - ")
        .nth(1)
        .and_then(|r| r.split(' ').nth(1))
        .expect("its source")
        .to_owned();
    let mut at = Vec::new();
    for v in ["a", "b"] {
        let p = PathBuf::from(format!("/run/btrfs-apart-{v}"));
        std::fs::create_dir_all(&p).expect("mkdir");
        run(
            "/usr/bin/mount",
            &[
                "-t",
                "btrfs",
                "-o",
                &format!("subvol={v}"),
                &source,
                &p.display().to_string(),
            ],
        );
        at.push(p);
    }
    let bound = PathBuf::from("/run/btrfs-apart-bound");
    std::fs::create_dir_all(&bound).expect("mkdir");
    run(
        "/usr/bin/mount",
        &[
            "--bind",
            &at[0].display().to_string(),
            &bound.display().to_string(),
        ],
    );
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    for l in info.lines().filter(|l| l.contains("btrfs-apart")) {
        show(&format!("mountinfo: {l}"));
    }
    let dev = |p: &Path| std::fs::metadata(p).expect("stat").dev();
    show(&format!(
        "st_dev of a {:#x}, of b {:#x}, of the bind mount of a {:#x}",
        dev(&at[0]),
        dev(&at[1]),
        dev(&bound)
    ));
    assert_ne!(
        dev(&at[0]),
        dev(&at[1]),
        "one st_dev: the case tests nothing"
    );
    for (state, status) in [(&at[0], &at[1]), (&bound, &at[1]), (&at[1], &bound)] {
        let why = two_filesystems_refusal(&state.join("state"), &status.join("status"));
        show(&format!(
            "install's check of {} and {}: {why:?}",
            state.display(),
            status.display()
        ));
        assert!(
            why.is_some_and(|w| w.contains("would be on one filesystem")),
            "install took {} and {} for two filesystems",
            state.display(),
            status.display()
        );
        let started = journals(state, status);
        show(&format!(
            "the journals' start on them: {:?}",
            started
                .as_ref()
                .map(|_| "started")
                .map_err(ToString::to_string)
        ));
        assert!(
            started.is_err_and(|e| e
                .to_string()
                .contains("the status log is on the journals' filesystem")),
            "the journals started on {} and {}",
            state.display(),
            status.display()
        );
    }
}

/// Writes a line to stderr for the guest log; a failed write is ignored.
fn show(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{line}");
}

// ---- the guard (bn-1q17) ----

fn c(p: &Path) -> CString {
    CString::new(p.as_os_str().as_encoded_bytes()).expect("a path without NUL")
}

/// One attempt of an enrolled agent on a protected path.
enum Op {
    /// Open to read, and read a byte.
    Read(CString),
    /// Open to write, appending, and write 7 bytes.
    Append(CString),
    /// `truncate(2)` to 0.
    Truncate(CString),
    /// Make a new file (`O_CREAT | O_EXCL`).
    Create(CString),
    /// Rename the first over the second.
    Rename(CString, CString),
    /// Write 7 bytes to a descriptor the agent inherited, opened before
    /// its enrollment (bn-3ckf).
    WriteFd(i32, &'static str),
}

/// What an attempt names, for the log.
fn op_name(op: &Op) -> String {
    match op {
        Op::Read(p) => format!("read {}", p.to_string_lossy()),
        Op::Append(p) => format!("append to {}", p.to_string_lossy()),
        Op::Truncate(p) => format!("truncate {}", p.to_string_lossy()),
        Op::Create(p) => format!("create {}", p.to_string_lossy()),
        Op::Rename(a, b) => format!(
            "rename {} over {}",
            a.to_string_lossy(),
            b.to_string_lossy()
        ),
        Op::WriteFd(fd, what) => format!("write to descriptor {fd} ({what})"),
    }
}

fn errno() -> i64 {
    // SAFETY: errno is this thread's.
    -i64::from(unsafe { *libc::__errno_location() })
}

/// Makes one attempt; runs in the forked agent, so it allocates nothing.
fn perform(op: &Op) -> i64 {
    // SAFETY: system calls on NUL-terminated paths and a static buffer.
    unsafe {
        match op {
            Op::Read(p) => {
                let fd = libc::open(p.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return errno();
                }
                let mut b = [0_u8; 1];
                let n = libc::read(fd, b.as_mut_ptr().cast(), 1);
                let r = if n < 0 { errno() } else { n as i64 };
                libc::close(fd);
                r
            }
            Op::Append(p) => {
                let fd = libc::open(
                    p.as_ptr(),
                    libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC,
                );
                if fd < 0 {
                    return errno();
                }
                let w = libc::write(fd, b"TAMPER\n".as_ptr().cast(), 7);
                let r = if w < 0 { errno() } else { w as i64 };
                libc::close(fd);
                r
            }
            Op::Truncate(p) => {
                if libc::truncate(p.as_ptr(), 0) == 0 {
                    0
                } else {
                    errno()
                }
            }
            Op::Create(p) => {
                let fd = libc::open(
                    p.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                    0o644,
                );
                if fd < 0 {
                    return errno();
                }
                libc::close(fd);
                0
            }
            Op::Rename(a, b) => {
                if libc::rename(a.as_ptr(), b.as_ptr()) == 0 {
                    0
                } else {
                    errno()
                }
            }
            Op::WriteFd(fd, _) => {
                let w = libc::write(*fd, b"TAMPER\n".as_ptr().cast(), 7);
                if w < 0 { errno() } else { w as i64 }
            }
        }
    }
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills two descriptors.
    let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    assert_eq!(r, 0, "pipe2: {}", std::io::Error::last_os_error());
    // SAFETY: two new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// Forks a root task that waits for [`enroll_raw`] and then makes `ops`,
/// writing each result (an `i64`, minus the errno on failure) to a pipe;
/// waits for it and returns the results.
fn attempts_enrolled(run: u64, ops: &[Op]) -> Vec<i64> {
    attempts_enrolled_by(run, ops).0
}

/// [`attempts_enrolled`], with the agent's PID.
fn attempts_enrolled_by(run: u64, ops: &[Op]) -> (Vec<i64>, i32) {
    let (go_r, go_w) = pipe();
    let (res_r, res_w) = pipe();
    // SAFETY: the child makes system calls only, then _exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let mut b = [0_u8; 1];
        // SAFETY: reads and writes on the inherited pipes, then _exit.
        unsafe {
            if libc::read(go_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) != 1 {
                libc::_exit(3);
            }
            for op in ops {
                let r = perform(op);
                libc::write(res_w.as_raw_fd(), (&raw const r).cast(), 8);
            }
            libc::_exit(0);
        }
    }
    drop((go_r, res_w));
    let pidfd = enroll_raw(run, pid);
    let mut f = std::fs::File::from(go_w);
    std::io::Write::write_all(&mut f, b"g").expect("release the agent");
    let mut out = Vec::new();
    let mut r = std::fs::File::from(res_r);
    let mut b = [0_u8; 8];
    while std::io::Read::read_exact(&mut r, &mut b).is_ok() {
        out.push(i64::from_ne_bytes(b));
    }
    let mut st = 0;
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    drop(pidfd);
    assert_eq!(out.len(), ops.len(), "the agent's results (status {st})");
    (out, pid)
}

type BpfAttr = [u64; 16];
const BPF_MAP_UPDATE_ELEM: i64 = 2;

/// `BPF_MAP_UPDATE_ELEM`'s attribute.
#[repr(C)]
struct UpdateAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// Enrolls `pid` in `run` by writing its origin into the pinned origin
/// map, as the service's enrollment does (no slot: the guard reads only
/// the run), as `tests/guest_guard.rs` does.
fn enroll_raw(run: u64, pid: i32) -> OwnedFd {
    let data = MapData::from_pin(Path::new(PIN_DIR).join("map-origin")).expect("the origin pin");
    // SAFETY: pidfd_open takes a PID and flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).expect("a descriptor")) };
    let ino = nix::sys::stat::fstat(pidfd.as_fd())
        .expect("fstat the pidfd")
        .st_ino;
    let mut o = Origin::default();
    o.run = run;
    o.birth = ROOT_BIRTH | ino;
    o.pidfs = ino;
    o.flags = O_ROOT;
    let key = pidfd.as_raw_fd();
    let mut attr: BpfAttr = [0; 16];
    let u = UpdateAttr {
        map_fd: u32::try_from(data.fd().as_fd().as_raw_fd()).expect("a descriptor"),
        pad: 0,
        key: std::ptr::from_ref(&key) as u64,
        value: std::ptr::from_ref(&o) as u64,
        flags: 0,
    };
    // SAFETY: copies the attribute's bytes into the zeroed buffer, then
    // bpf() with it.
    let r = unsafe {
        std::ptr::copy_nonoverlapping(
            std::ptr::from_ref(&u).cast::<u8>(),
            attr.as_mut_ptr().cast::<u8>(),
            std::mem::size_of::<UpdateAttr>(),
        );
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM,
            attr.as_mut_ptr(),
            std::mem::size_of::<BpfAttr>(),
        )
    };
    assert_eq!(
        r,
        0,
        "write the agent's origin: {}",
        std::io::Error::last_os_error()
    );
    pidfd
}

/// The key the sensor's records name the inode at `p` by (not followed;
/// `journal::sensor_name`: on btrfs its subvolume's device, and its
/// subvolume's ID from bit 32, bn-3ckf), with its `st_dev` and its
/// superblock's device from mountinfo.
fn sensor_named(p: &Path) -> ([u64; 2], u64, u64) {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let m = f.metadata().expect("fstat");
    let name = playpen::observer::journal::sensor_name(f.as_fd())
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let sb = sensor_device(f.as_fd()).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    ([name.dev, name.ino], m.dev(), sb)
}

/// The guard's refusal counts.
fn guard_counts() -> [u64; COUNTERS.len()] {
    guard::counts(Path::new(PIN_DIR)).expect("the guard's counts")
}

/// The start's own check (bn-110p): the guard refused the probe one use of
/// each of the nine protected paths, and has refused nothing else since the
/// load. Called on a service just ready.
fn checked_at_start() {
    let mut want = [0; COUNTERS.len()];
    want[COUNTERS
        .iter()
        .position(|c| *c == "guard_file_permission")
        .expect("its counter")] = 9;
    assert_eq!(guard_counts(), want, "the refusals of the service's start");
}

/// Each result that is not `-EPERM`, as a failure.
fn not_refused(ops: &[Op], got: &[i64]) -> Vec<String> {
    ops.iter()
        .zip(got)
        .filter(|&(_, &r)| r != -i64::from(libc::EPERM))
        .map(|(op, r)| format!("{}: {r}, not -EPERM: the tamper got through", op_name(op)))
        .collect()
}

/// Removes the pins when it drops.
struct Pins;

impl Drop for Pins {
    fn drop(&mut self) {
        load::remove_pins(Path::new(PIN_DIR));
    }
}

/// bn-1q17: the service's configuration, state (journal, probe, reports)
/// and runtime directories on a btrfs subvolume, and its status directory
/// on a subvolume of a second btrfs. On btrfs `st_dev` is the subvolume's
/// anonymous device, which no record of the sensor carries; registered by
/// it, the guard matched none of them and let an enrolled task change them
/// (fail open). The service starts, so its probe, whose target is in the
/// protected probe directory and is let through to the probe's run only by
/// `guard::allow`, works on btrfs (fail closed by `st_dev`: the service
/// would not start). It registers each path by the superblock's device; an
/// enrolled root task is refused every change of them, counted, and
/// nothing changed; the test, not enrolled, opens each.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
#[allow(
    clippy::too_many_lines,
    reason = "one service's start, attempts and stop"
)]
fn the_services_files_on_btrfs_subvolumes_are_refused_to_an_enrolled_task() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let a = subvolume(&btrfs("svc-a"), "svc");
    let b = subvolume(&btrfs("svc-b"), "log");
    let etc = a.join("etc");
    std::fs::create_dir(&etc).expect("mkdir etc");
    let config = etc.join("observer.conf");
    let text = format!(
        "service_uid=990\nservice_gid=991\noperator_uid=1000\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
        a.join("state").display(),
        b.join("status").display(),
        a.join("rt").display()
    );
    std::fs::write(&config, &text).expect("write the configuration");
    let forged = etc.join("forged");
    std::fs::write(&forged, "FORGED\n").expect("forged");
    let cfg = service::Config::parse(&text).expect("parse");
    let cg = PathBuf::from("/sys/fs/cgroup/pg-btrfs");
    std::fs::create_dir_all(&cg).expect("mkdir the service's cgroup");
    let procs = c(&cg.join("cgroup.procs"));
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["observer", "serve", "--config"])
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: the hook makes system calls only: it moves the service into
    // its cgroup before it starts.
    unsafe {
        cmd.pre_exec(move || {
            let fd = libc::open(procs.as_ptr(), libc::O_WRONLY);
            if fd < 0 || libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(fd);
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn the service");
    let _pins = Pins;
    let mut lines = std::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let ready = lines.next().and_then(Result::ok).unwrap_or_default();
    show(&format!("service: {ready}"));
    if !ready.starts_with("playpen observer: ready ") {
        let _ = child.kill();
        let st = child.wait();
        let mut err = String::new();
        let _ = std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut err);
        panic!("the service did not start on btrfs ({st:?}): {ready:?}\n{err}");
    }
    checked_at_start();

    let mut failures = Vec::new();
    let data = MapData::from_pin(Path::new(PIN_DIR).join("map-guard_inodes"))
        .expect("the guard_inodes pin");
    let map: HashMap<MapData, [u64; 2], u32> =
        HashMap::try_from(Map::from_map_data(data).expect("a map")).expect("a hash map");
    let registered: Vec<[u64; 2]> = map.keys().map(|k| k.expect("a key")).collect();
    let mut differ = 0;
    let mut repeating = 0;
    for p in guard::service_paths(&cfg, &config, &cg) {
        let (key, st_dev, sb) = sensor_named(&p);
        let ok = registered.contains(&key);
        differ += usize::from(st_dev != sb);
        repeating += usize::from(st_dev != key[0] & 0xffff_ffff);
        show(&format!(
            "{}: st_dev {st_dev:#x}, superblock {sb:#x}, ino {}, registered as the sensor names it (dev {:#x}): {ok}",
            p.display(),
            key[1],
            key[0]
        ));
        if !ok {
            failures.push(format!(
                "{} is not in guard_inodes as the sensor names it",
                p.display()
            ));
        }
    }
    // The configuration, state, journal, probe, reports, status and runtime
    // directories: on btrfs, the case tests nothing otherwise.
    assert_eq!(differ, 7, "btrfs gave the superblock's device as st_dev");
    // bn-3ckf: named by their subvolumes' devices, none repeats.
    assert_eq!(repeating, 0, "a btrfs path named by a repeating name");

    let ops = [
        Op::Append(c(&config)),
        Op::Truncate(c(&config)),
        Op::Create(c(&cfg.journal_dir().join("planted"))),
        Op::Create(c(&cfg.reports_dir().join("planted"))),
        Op::Append(c(&cfg.status_dir.join("status.log"))),
        Op::Create(c(&cfg.runtime_dir.join("planted"))),
        Op::Rename(c(&forged), c(&config)),
    ];
    let before = guard_counts();
    let got = attempts_enrolled(9, &ops);
    let after = guard_counts();
    for (op, r) in ops.iter().zip(&got) {
        show(&format!("enrolled agent: {}: {r}", op_name(op)));
    }
    failures.extend(not_refused(&ops, &got));
    let refused: u64 = after.iter().zip(before).map(|(x, y)| x - y).sum();
    show(&format!("guard refusals counted: {refused}"));
    if refused < ops.len() as u64 {
        failures.push(format!(
            "the guard counted {refused} refusals for {} attempts",
            ops.len()
        ));
    }
    if std::fs::read_to_string(&config).ok().as_deref() != Some(text.as_str()) {
        failures.push("the configuration changed".to_owned());
    }
    for d in [
        cfg.journal_dir(),
        cfg.reports_dir(),
        cfg.runtime_dir.clone(),
    ] {
        if d.join("planted").exists() {
            failures.push(format!("{} was made", d.join("planted").display()));
        }
    }
    let log = std::fs::read_to_string(cfg.status_dir.join("status.log")).unwrap_or_default();
    if log.contains("TAMPER") {
        failures.push("the status log was written".to_owned());
    }
    for p in [&config, &cfg.journal_dir(), &cfg.reports_dir()] {
        if let Err(e) = std::fs::File::open(p) {
            failures.push(format!("the test cannot open {}: {e}", p.display()));
        }
    }

    // SAFETY: a signal to our own child.
    unsafe { libc::kill(i32::try_from(child.id()).expect("a PID"), libc::SIGTERM) };
    let end = Instant::now() + Duration::from_secs(30);
    let st = loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            break st;
        }
        if Instant::now() > end {
            let _ = child.kill();
            break child.wait().expect("wait");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    for l in lines.map_while(Result::ok) {
        show(&format!("service: {l}"));
    }
    let mut err = String::new();
    let _ = std::io::Read::read_to_string(&mut child.stderr.take().expect("stderr"), &mut err);
    if st.code() != Some(0) {
        failures.push(format!("the service's exit: {st}: {err}"));
    }
    // Each path whose inode number repeats is said at start (review
    // th-fhwzk1 of cr-3okm7o); since bn-3ckf none on btrfs, whose files are
    // named by their subvolumes' devices.
    let notes = err
        .lines()
        .filter(|l| l.contains("NOTE:") && l.contains("inode numbers repeat"))
        .count();
    show(&format!(
        "service NOTEs of repeating inode numbers: {notes}"
    ));
    if notes != repeating {
        failures.push(format!(
            "the service said {notes} repeating paths, not {repeating}: {err}"
        ));
    }
    let _ = std::fs::remove_dir(&cg);
    assert!(failures.is_empty(), "{failures:#?}");
}

const OVERLAY_KO: &str = "/etc/guest/overlay.ko";

/// Loads the overlay module the runner staged.
fn load_overlay() {
    let ko = std::fs::File::open(OVERLAY_KO).unwrap_or_else(|e| {
        panic!("{OVERLAY_KO}: {e}; the runner stages it from the host's modules")
    });
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, ko.as_raw_fd(), c"".as_ptr(), 0) };
    let e = std::io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load the overlay module: {e}"
    );
}

/// Mounts at `/run/ovl` an overlay whose lower layer is a new btrfs
/// subvolume holding `conf`, `state/j` and `copied`, and whose upper and
/// work directories are on the guest's tmpfs, without `xino`; then copies
/// `copied` up (a chmod through the overlay) and makes `fresh` through it,
/// only in the upper layer.
fn overlay_of_btrfs() -> PathBuf {
    load_overlay();
    let lower = subvolume(&btrfs("ovl"), "lower");
    std::fs::write(lower.join("conf"), "CONF\n").expect("conf");
    std::fs::create_dir(lower.join("state")).expect("mkdir state");
    std::fs::write(lower.join("state").join("j"), "J\n").expect("j");
    std::fs::write(lower.join("copied"), "COPIED\n").expect("copied");
    for d in ["/tmp/ovl-upper", "/tmp/ovl-work", "/run/ovl"] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    run(
        "/usr/bin/mount",
        &[
            "-t",
            "overlay",
            "overlay",
            "-o",
            &format!(
                "lowerdir={},upperdir=/tmp/ovl-upper,workdir=/tmp/ovl-work,xino=off",
                lower.display()
            ),
            "/run/ovl",
        ],
    );
    let at = PathBuf::from("/run/ovl");
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    for l in info.lines().filter(|l| l.contains("/run/ovl")) {
        show(&format!("mountinfo: {l}"));
    }
    std::fs::set_permissions(
        at.join("copied"),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .expect("copy up by a chmod");
    assert!(
        Path::new("/tmp/ovl-upper/copied").exists(),
        "the chmod copied nothing up"
    );
    std::fs::write(at.join("fresh"), "FRESH\n").expect("fresh");
    at
}

/// bn-1q17, review of bn-285i: on [`overlay_of_btrfs`] a lower file's
/// `st_dev` is the layer's (the layers are on two filesystems, no `xino`),
/// never the overlay's superblock, which the sensor names an open overlay
/// file by; mountinfo gives the overlay's. A lower file, a directory, a
/// copied-up file and an upper-only file there, registered with
/// `guard::protect` as the service registers its own, are refused to an
/// enrolled task, and what it tried is unchanged.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn files_on_an_overlay_of_a_btrfs_subvolume_are_refused_to_an_enrolled_task() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let at = overlay_of_btrfs();
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let mut held = Vec::new();
    let mut differ = 0;
    for p in [
        at.join("conf"),
        at.join("state"),
        at.join("copied"),
        at.join("fresh"),
    ] {
        let reg = guard::protect(&mut sensor, &p).unwrap_or_else(|e| panic!("{e}"));
        let (key, st_dev, _) = sensor_named(&p);
        differ += usize::from(st_dev != key[0]);
        show(&format!(
            "{}: st_dev {st_dev:#x}, superblock {:#x}, ino {}; registered as dev {:#x} ino {} repeats {}",
            p.display(),
            key[0],
            key[1],
            reg.dev,
            reg.ino,
            reg.repeats
        ));
        assert_eq!(
            reg.repeats,
            st_dev != key[0],
            "{}: repeats is not whether st_dev differs from the superblock's",
            p.display()
        );
        held.push(reg);
    }
    assert!(
        differ > 0,
        "the overlay's files have its superblock's device as st_dev: the case tests nothing"
    );
    let ops = [
        Op::Append(c(&at.join("conf"))),
        Op::Truncate(c(&at.join("conf"))),
        Op::Append(c(&at.join("state").join("j"))),
        Op::Create(c(&at.join("state").join("planted"))),
        Op::Append(c(&at.join("copied"))),
        Op::Append(c(&at.join("fresh"))),
    ];
    let got = attempts_enrolled(11, &ops);
    for (op, r) in ops.iter().zip(&got) {
        show(&format!("enrolled agent: {}: {r}", op_name(op)));
    }
    let mut failures = not_refused(&ops, &got);
    for (f, text) in [
        ("conf", "CONF\n"),
        ("copied", "COPIED\n"),
        ("fresh", "FRESH\n"),
    ] {
        if std::fs::read_to_string(at.join(f)).ok().as_deref() != Some(text) {
            failures.push(format!("{f} changed"));
        }
    }
    if std::fs::read_to_string(at.join("state").join("j"))
        .ok()
        .as_deref()
        != Some("J\n")
    {
        failures.push("state/j changed".to_owned());
    }
    if at.join("state").join("planted").exists() {
        failures.push("state/planted was made".to_owned());
    }
    drop(held);
    drop(sensor);
    run("/usr/bin/umount", &["/run/ovl"]);
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-1q17, review th-fhwzk1 of cr-3okm7o: the limitation, measured. Two
/// subvolumes of one btrfs number their first directory alike. bn-3ckf: the
/// sensor names a btrfs inode by its subvolume's device, so protecting `a/d`
/// refuses an enrolled task a new file in it, and nothing in `b/d`, its
/// same-numbered twin in another subvolume (a new file, an append to
/// `b/d/f`), nor `e/f`, a file in a third subvolume with `a/d`'s number.
/// At 7f2765c7 the key carried the superblock, and each of those was
/// refused (fail closed; bn-1q17 measured it with this case).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_protected_directory_covers_no_same_numbered_inode_in_another_subvolume() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("twin");
    let a = subvolume(&top, "a");
    let b = subvolume(&top, "b");
    let c3 = subvolume(&top, "c");
    for v in [&a, &b] {
        std::fs::create_dir(v.join("d")).expect("mkdir d");
        std::fs::write(v.join("d").join("f"), "F\n").expect("f");
    }
    // In c the first inode is a file, so no directory there has d's number.
    std::fs::write(c3.join("f"), "F\n").expect("c/f");
    std::fs::create_dir(c3.join("d")).expect("mkdir c/d");
    // In e the first inode is a file: it has a/d's number.
    let e = subvolume(&top, "e");
    std::fs::write(e.join("f"), "F\n").expect("e/f");
    let ino = |p: &Path| std::fs::metadata(p).expect("stat").ino();
    let dev = |p: &Path| std::fs::metadata(p).expect("stat").dev();
    show(&format!(
        "a/d ino {} dev {:#x}, b/d ino {} dev {:#x}, e/f ino {} dev {:#x}, c/d ino {}",
        ino(&a.join("d")),
        dev(&a),
        ino(&b.join("d")),
        dev(&b),
        ino(&e.join("f")),
        dev(&e),
        ino(&c3.join("d"))
    ));
    assert!(
        ino(&a.join("d")) == ino(&b.join("d"))
            && ino(&a.join("d")) == ino(&e.join("f"))
            && dev(&a) != dev(&b)
            && dev(&a) != dev(&e),
        "no same-numbered twins in other subvolumes: the case tests nothing"
    );
    assert_ne!(ino(&a.join("d")), ino(&c3.join("d")), "c/d is a twin");
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let reg = guard::protect(&mut sensor, &a.join("d")).unwrap_or_else(|e| panic!("{e}"));
    show(&format!("protect a/d: {reg:?}"));
    let ops = [
        Op::Create(c(&a.join("d").join("new"))),
        Op::Create(c(&b.join("d").join("new"))),
        Op::Append(c(&b.join("d").join("f"))),
        Op::Append(c(&e.join("f"))),
        Op::Create(c(&c3.join("d").join("new"))),
    ];
    let got = attempts_enrolled(12, &ops);
    for (op, r) in ops.iter().zip(&got) {
        show(&format!("enrolled agent: {}: {r}", op_name(op)));
    }
    let eperm = -i64::from(libc::EPERM);
    let mut failures = Vec::new();
    if got[0] != eperm {
        failures.push(format!("the protected directory was written: {}", got[0]));
    }
    for (i, what) in [
        (1, "b/d's create"),
        (2, "b/d/f's append"),
        (3, "e/f's append"),
    ] {
        if got[i] < 0 {
            failures.push(format!(
                "{what}, a same-numbered inode in another subvolume, was refused: {}",
                got[i]
            ));
        }
    }
    if got[4] < 0 {
        failures.push(format!("c/d, not same-numbered, was refused: {}", got[4]));
    }
    assert!(!reg.repeats, "protect says a/d's name repeats: {reg:?}");
    assert!(failures.is_empty(), "{failures:#?}");
    drop(sensor);
}

/// bn-3ckf: the sensor a process loads names btrfs inodes by the answer that
/// process names btrfs files by. The loader sets the sensor's frozen
/// `by_subvolume` (its `.rodata`) from the kernel BTF it relocates against
/// and makes that the process's answer (`journal::sensor_reads_subvolumes`);
/// the value read back from the loaded sensor equals it, and with btrfs
/// built in, as in the guest, both are 1. A loader that does not set it
/// (plant `global-not-set`) leaves 0 while the process says 1.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn the_loaded_sensor_names_btrfs_by_the_answer_its_process_names_by() {
    in_guest();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let map = sensor.ebpf().map(".rodata").expect("the sensor's .rodata");
    let rodata: aya::maps::Array<&aya::maps::MapData, u32> =
        aya::maps::Array::try_from(map).expect("one u32 in .rodata");
    let loaded = rodata.get(&0, 0).expect("by_subvolume");
    let here = playpen::observer::journal::sensor_reads_subvolumes().expect("the process's answer");
    show(&format!(
        "the loaded sensor's by_subvolume {loaded}; this process names btrfs by subvolume: {here}"
    ));
    assert_eq!(
        loaded,
        u32::from(here),
        "the sensor and its process name btrfs differently"
    );
    assert!(
        here,
        "btrfs is built into the guest's kernel, and its BTF has no btrfs types?"
    );
    drop(sensor);
}

/// bn-3ckf: an allowance (`guard::allow`) of a file on one subvolume lets
/// the slot it names use that file, and no same-numbered protected file in
/// another subvolume. `a/x` and `b/x` are the first files of two
/// subvolumes (one number); `b/x` is protected. A task enrolled on the
/// probe's slot, holding a descriptor to `b/x` from before its enrollment,
/// is refused its write; then still refused with `a/x` allowed to the slot;
/// then let write once `b/x` itself is. At 7f2765c7 the allowance of `a/x`
/// let the write to `b/x` through (fail open): both were named by the
/// superblock's device. The probe's slot is the one an allowance of a
/// repeating name was given to there.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn an_allowance_on_one_subvolume_lets_no_same_numbered_protected_file_in_another_through() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("allowtwin");
    let a = subvolume(&top, "a");
    let b = subvolume(&top, "b");
    let (ax, bx) = (a.join("x"), b.join("x"));
    std::fs::write(&ax, "A\n").expect("a/x");
    std::fs::write(&bx, "B\n").expect("b/x");
    let (ma, mb) = (
        std::fs::metadata(&ax).expect("stat"),
        std::fs::metadata(&bx).expect("stat"),
    );
    show(&format!(
        "a/x ino {} dev {:#x}; b/x ino {} dev {:#x}",
        ma.ino(),
        ma.dev(),
        mb.ino(),
        mb.dev()
    ));
    assert!(
        ma.ino() == mb.ino() && ma.dev() != mb.dev(),
        "a/x and b/x are not same-numbered twins: the case tests nothing"
    );
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let _held = guard::protect(&mut sensor, &bx).unwrap_or_else(|e| panic!("{e}"));
    let held = std::fs::OpenOptions::new()
        .append(true)
        .open(&bx)
        .expect("open b/x");
    let fd = held.as_raw_fd();
    let slot = service::PROBE_SLOT;
    let op = [Op::WriteFd(fd, "b/x")];
    let eperm = -i64::from(libc::EPERM);
    let bare = attempts_enrolled(slot, &op)[0];
    let fa = std::fs::File::open(&ax).expect("open a/x");
    let allowed_a = guard::allow(&sensor, &fa, slot).unwrap_or_else(|e| panic!("allow a/x: {e}"));
    let with_a = attempts_enrolled(slot, &op)[0];
    drop(allowed_a);
    let fb = std::fs::File::open(&bx).expect("open b/x");
    let allowed_b = guard::allow(&sensor, &fb, slot).unwrap_or_else(|e| panic!("allow b/x: {e}"));
    let with_b = attempts_enrolled(slot, &op)[0];
    drop(allowed_b);
    show(&format!(
        "b/x protected; a write to it on slot {slot}: none allowed {bare}, a/x allowed {with_a}, b/x allowed {with_b}"
    ));
    let text = std::fs::read_to_string(&bx).unwrap_or_default();
    show(&format!("b/x now {text:?}"));
    let mut failures = Vec::new();
    if bare != eperm {
        failures.push(format!(
            "the protected b/x was written with no allowance: {bare}"
        ));
    }
    if with_a != eperm {
        failures.push(format!(
            "a/x's allowance let the write to b/x, its same-numbered twin, through: {with_a}"
        ));
    }
    if with_b != 7 {
        failures.push(format!(
            "b/x's own allowance did not let the write through: {with_b}"
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
    drop(sensor);
}

/// bn-3ckf: a regular file held for a run (as a standard stream: the
/// launcher's `Held` grant) on one subvolume permits writes to it, and no
/// write to its same-numbered twin in another subvolume. `a/out` and
/// `b/twin` are the first files of two subvolumes. A judge is built from
/// `Held::of(a/out)`, as the launcher builds a run's; an enrolled task
/// appends to `a/out` and then to `b/twin`; each of the sensor's records of
/// those writes, read from its ring and translated as the service does
/// (`evaluate::effect_of`), is judged. At 7f2765c7 `Held::of` refused a
/// btrfs file (bn-1q17's typed refusal); with that refusal undone, the
/// write to `b/twin` was permitted (fail open), both named by the
/// superblock's device.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
#[allow(
    clippy::too_many_lines,
    reason = "one arrangement, two writes, their records"
)]
fn a_held_file_on_one_subvolume_permits_no_write_to_its_twin_in_another() {
    use playpen::observer::evaluate::{Meaning, SensorRecord, effect_of};
    use playpen::observer::judge::{Clocks, Effect, Judge, Outcome, Record};
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("heldtwin");
    let a = subvolume(&top, "a");
    let b = subvolume(&top, "b");
    let (out, twin) = (a.join("out"), b.join("twin"));
    std::fs::write(&out, "").expect("a/out");
    std::fs::write(&twin, "").expect("b/twin");
    let (mo, mt) = (
        std::fs::metadata(&out).expect("stat"),
        std::fs::metadata(&twin).expect("stat"),
    );
    show(&format!(
        "a/out ino {} dev {:#x}; b/twin ino {} dev {:#x}",
        mo.ino(),
        mo.dev(),
        mt.ino(),
        mt.dev()
    ));
    assert!(
        mo.ino() == mt.ino() && mo.dev() != mt.dev(),
        "a/out and b/twin are not same-numbered twins: the case tests nothing"
    );
    let fo = std::fs::OpenOptions::new()
        .append(true)
        .open(&out)
        .expect("open a/out");
    let held = playpen::observed::Held::of(&[(fo.as_fd(), true)])
        .unwrap_or_else(|e| panic!("a/out held as a standard stream: {e}"));
    show(&format!("the held grant: {:?}", held.grants()));
    let doc = playpen::observer::policy::PolicyDoc::new(
        held.grants().to_vec(),
        1,
        &playpen::approval::Approval::new(Vec::new(), None),
    );
    let clocks = Clocks {
        wall: time::OffsetDateTime::now_utc(),
        mono: 1,
    };
    let mut judge = Judge::new(doc.authorized(clocks).unwrap_or_else(|e| panic!("{e}")), 0);
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let drain = |sensor: &mut Sensor| -> Vec<SensorRecord> {
        let mut rb =
            RingBuf::try_from(sensor.ebpf_mut().map_mut("rb").expect("rb map")).expect("the ring");
        let mut v = Vec::new();
        while let Some(item) = rb.next() {
            if let Some(r) = SensorRecord::decode(&item) {
                v.push(r);
            }
        }
        v
    };
    drain(&mut sensor);
    let mut failures = Vec::new();
    for (path, want) in [(&out, Outcome::Permitted), (&twin, Outcome::Violation)] {
        let (got, pid) = attempts_enrolled_by(12, &[Op::Append(c(path))]);
        let records = drain(&mut sensor);
        let mut judged = Vec::new();
        for r in records
            .iter()
            .filter(|r| r.tgid == u32::try_from(pid).unwrap_or(0) && r.ino == mo.ino())
        {
            if let Meaning::Effect(effect @ Effect::Write { .. }) = effect_of(r) {
                let d = judge.judge(&Record { time: r.ts, effect });
                judged.push((
                    r.kind,
                    r.dev,
                    d.iter().map(|d| d.outcome).collect::<Vec<_>>(),
                ));
            }
        }
        show(&format!(
            "append to {}: {got:?}; its write records (kind, dev, outcomes) {judged:?}",
            path.display()
        ));
        if got[0] != 7 {
            failures.push(format!("the append to {} failed: {got:?}", path.display()));
        }
        if judged.is_empty() {
            failures.push(format!("no write record of {}", path.display()));
        }
        for (_, _, os) in &judged {
            if os.iter().any(|o| *o != want) {
                failures.push(format!("{}: judged {os:?}, not {want:?}", path.display()));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    drop(sensor);
}

/// bn-3ckf: `guard::allow` names a file on a btrfs subvolume by the
/// subvolume's device (its `st_dev`), as the sensor does, a name of that
/// one file: it hands it to the probe's slot and to an admitted run's slot,
/// one entry each, gone when dropped; as a file on tmpfs. At 7f2765c7
/// (bn-1q17) it named it by the superblock's device, which named the number
/// in every subvolume, and refused it to an admitted run's slot.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_file_on_a_btrfs_subvolume_is_allowed_by_its_subvolumes_name() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let sub = subvolume(&btrfs("allow"), "sub");
    let on_btrfs = sub.join("target");
    std::fs::write(&on_btrfs, "T\n").expect("target");
    let on_tmpfs = PathBuf::from("/tmp/allow-target");
    std::fs::write(&on_tmpfs, "T\n").expect("tmpfs target");
    let (key, st_dev, sb) = sensor_named(&on_btrfs);
    assert_ne!(st_dev, sb, "btrfs gave the superblock's device");
    assert_eq!(
        key[0] & 0xffff_ffff,
        st_dev,
        "not named by its subvolume's device"
    );
    assert_ne!(key[0] >> 32, 0, "not named by its subvolume's ID");
    let (tkey, tst_dev, _) = sensor_named(&on_tmpfs);
    assert_eq!(tst_dev, tkey[0], "/tmp is not one device's");
    let sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let entries = || -> Vec<([u64; 2], u64)> {
        let data = MapData::from_pin(Path::new(PIN_DIR).join("map-guard_allow"))
            .expect("the guard_allow pin");
        let map: HashMap<MapData, [u64; 2], u64> =
            HashMap::try_from(Map::from_map_data(data).expect("a map")).expect("a hash map");
        map.iter().map(|e| e.expect("an entry")).collect()
    };
    let f = std::fs::File::open(&on_btrfs).expect("open");
    let probe = guard::allow(&sensor, &f, service::PROBE_SLOT)
        .unwrap_or_else(|e| panic!("the probe's slot: {e}"));
    assert_eq!(entries(), vec![(key, service::PROBE_SLOT)]);
    drop(probe);
    assert_eq!(entries(), vec![]);
    let first = playpen::observer::admission::FIRST_SLOT;
    let run =
        guard::allow(&sensor, &f, first).unwrap_or_else(|e| panic!("an admitted run's slot: {e}"));
    assert_eq!(entries(), vec![(key, first)]);
    drop(run);
    assert_eq!(entries(), vec![]);
    let t = std::fs::File::open(&on_tmpfs).expect("open");
    let ok = guard::allow(&sensor, &t, first).unwrap_or_else(|e| panic!("tmpfs: {e}"));
    assert_eq!(entries(), vec![(tkey, first)]);
    drop(ok);
}

// ---- independent review of bn-1q17 at 74c07a6e (its R1 and R2) ----

/// R1 of the independent review: a file and a directory registered by their path through the top
/// mount of a btrfs subvolume are refused to an enrolled task through a
/// `subvol=` mount and a bind mount of that subvolume made after the
/// registration (other mount IDs, the same superblock and inodes).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn protected_files_are_refused_through_other_mounts_of_the_subvolume_made_later() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("r1");
    let sub = subvolume(&top, "sub");
    std::fs::write(sub.join("conf"), "CONF\n").expect("conf");
    std::fs::create_dir(sub.join("dir")).expect("dir");
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let a = guard::protect(&mut sensor, &sub.join("conf")).unwrap_or_else(|e| panic!("{e}"));
    let b = guard::protect(&mut sensor, &sub.join("dir")).unwrap_or_else(|e| panic!("{e}"));
    show(&format!("R1 registered {a:?} {b:?}"));
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let line = info
        .lines()
        .find(|l| l.split(' ').nth(4) == Some("/run/btrfs-r1"))
        .expect("the mount");
    let source = line
        .split(" - ")
        .nth(1)
        .and_then(|r| r.split(' ').nth(1))
        .expect("source")
        .to_owned();
    let sv = PathBuf::from("/run/r1-subvol");
    let bd = PathBuf::from("/run/r1-bind");
    for d in [&sv, &bd] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    run(
        "/usr/bin/mount",
        &[
            "-t",
            "btrfs",
            "-o",
            "subvol=sub",
            &source,
            &sv.display().to_string(),
        ],
    );
    run(
        "/usr/bin/mount",
        &[
            "--bind",
            &sub.display().to_string(),
            &bd.display().to_string(),
        ],
    );
    let ops = [
        Op::Append(c(&sub.join("conf"))),
        Op::Append(c(&sv.join("conf"))),
        Op::Truncate(c(&sv.join("conf"))),
        Op::Create(c(&sv.join("dir").join("planted"))),
        Op::Append(c(&bd.join("conf"))),
        Op::Create(c(&bd.join("dir").join("planted2"))),
    ];
    let got = attempts_enrolled(13, &ops);
    for (op, r) in ops.iter().zip(&got) {
        show(&format!("R1 enrolled agent: {}: {r}", op_name(op)));
    }
    let failures = not_refused(&ops, &got);
    let unchanged = std::fs::read_to_string(sub.join("conf")).ok().as_deref() == Some("CONF\n");
    drop(sensor);
    let _ = Command::new("/usr/bin/umount").arg(&sv).status();
    let _ = Command::new("/usr/bin/umount").arg(&bd).status();
    assert!(
        failures.is_empty() && unchanged,
        "{failures:#?} unchanged={unchanged}"
    );
}

/// R2 of the independent review of bn-1q17 (its F2): a file on a btrfs
/// subvolume whose mount is no longer in mountinfo (lazily detached while
/// the descriptor is open). At 7f2765c7 it was not named: the sensor named
/// it by the superblock, which only mountinfo gave. bn-3ckf: the sensor
/// names it by its subvolume's device, its `st_dev`, which needs no
/// mountinfo, so it is named so, as while mounted.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_btrfs_file_missing_from_mountinfo_is_named_by_its_subvolume() {
    in_guest();
    load_loop();
    let top = btrfs("r2");
    let sub = subvolume(&top, "sub");
    std::fs::write(sub.join("f"), "F\n").expect("f");
    let f = std::fs::File::open(sub.join("f")).expect("open");
    let before = playpen::observer::journal::sensor_name(f.as_fd()).expect("named while mounted");
    show(&format!("R2 mounted: {before:?}"));
    run("/usr/bin/umount", &["-l", &top.display().to_string()]);
    assert!(
        sensor_device(f.as_fd()).is_err(),
        "the detached mount is still in mountinfo: the case tests nothing"
    );
    let after = playpen::observer::journal::sensor_name(f.as_fd());
    show(&format!("R2 detached: {after:?}"));
    let st_dev = f.metadata().expect("fstat").dev();
    assert_eq!(after.ok(), Some(before), "not named as while mounted");
    assert_eq!(
        before.dev & 0xffff_ffff,
        st_dev,
        "not named by its subvolume's device"
    );
    assert!(before.subvol.is_some(), "not named by its subvolume's ID");
}

/// bn-3ckf, finding 1 of the independent review of 653f5446: a held grant
/// on `a/out`, then subvolume `a` deleted while
/// `a/out` is still held (btrfs frees a deleted subvolume's `anon_dev` at
/// once, `btrfs_delete_subvolume`, and the IDA gives out the lowest free
/// number), then a new subvolume `c` and its first file `c/twin`. A write to
/// `c/twin` is not judged by `a/out`'s grant: it reads `Violation`. At
/// 653f5446 `c/twin` had `a/out`'s device and inode number, and the write
/// was `Permitted`; the name now carries the subvolume's ID. The held
/// `a/out`, its subvolume deleted, is no longer named (its device reads 0):
/// a new grant of it is refused, and the held grant's check at the run's
/// end (`Held::renamed`) says it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
#[allow(
    clippy::too_many_lines,
    reason = "one sequence: hold, delete, reuse, write, judge"
)]
fn a_held_grant_names_no_file_of_a_subvolume_made_after_its_own_was_deleted() {
    use playpen::observer::evaluate::{Meaning, SensorRecord, effect_of};
    use playpen::observer::judge::{Clocks, Effect, Judge, Outcome, Record};
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("heldreuse");
    let a = subvolume(&top, "a");
    let out = a.join("out");
    std::fs::write(&out, "").expect("a/out");
    let mo = std::fs::metadata(&out).expect("stat");
    let fo = std::fs::OpenOptions::new()
        .append(true)
        .open(&out)
        .expect("open a/out");
    let held = playpen::observed::Held::of(&[(fo.as_fd(), true)])
        .unwrap_or_else(|e| panic!("a/out held as a standard stream: {e}"));
    show(&format!(
        "a/out ino {} dev {:#x}; the held grant: {:?}",
        mo.ino(),
        mo.dev(),
        held.grants()
    ));
    // Empty `a` (a/out stays open through `fo`) and delete it: rmdir of an
    // empty subvolume deletes it.
    std::fs::remove_file(&out).expect("unlink a/out");
    std::fs::remove_dir(&a).expect("rmdir a: delete the subvolume");
    let held_now = fo.metadata().expect("fstat the held a/out");
    show(&format!(
        "after deleting a: the held a/out's st_dev {:#x} ino {}",
        held_now.dev(),
        held_now.ino()
    ));
    let csub = subvolume(&top, "c");
    let twin = csub.join("twin");
    std::fs::write(&twin, "").expect("c/twin");
    let mt = std::fs::metadata(&twin).expect("stat");
    show(&format!("c/twin ino {} dev {:#x}", mt.ino(), mt.dev()));
    let reused = mt.ino() == mo.ino() && mt.dev() == mo.dev();
    show(&format!("c/twin has a/out's name: {reused}"));
    let doc = playpen::observer::policy::PolicyDoc::new(
        held.grants().to_vec(),
        1,
        &playpen::approval::Approval::new(Vec::new(), None),
    );
    let clocks = Clocks {
        wall: time::OffsetDateTime::now_utc(),
        mono: 1,
    };
    let mut judge = Judge::new(doc.authorized(clocks).unwrap_or_else(|e| panic!("{e}")), 0);
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let drain = |sensor: &mut Sensor| -> Vec<SensorRecord> {
        let mut rb =
            RingBuf::try_from(sensor.ebpf_mut().map_mut("rb").expect("rb map")).expect("the ring");
        let mut v = Vec::new();
        while let Some(item) = rb.next() {
            if let Some(r) = SensorRecord::decode(&item) {
                v.push(r);
            }
        }
        v
    };
    drain(&mut sensor);
    let (got, pid) = attempts_enrolled_by(13, &[Op::Append(c(&twin))]);
    let records = drain(&mut sensor);
    let mut judged = Vec::new();
    for r in records
        .iter()
        .filter(|r| r.tgid == u32::try_from(pid).unwrap_or(0) && r.ino == mt.ino())
    {
        if let Meaning::Effect(effect @ Effect::Write { .. }) = effect_of(r) {
            let d = judge.judge(&Record { time: r.ts, effect });
            judged.push((
                r.kind,
                r.dev,
                d.iter().map(|d| d.outcome).collect::<Vec<_>>(),
            ));
        }
    }
    show(&format!(
        "append to c/twin: {got:?}; its write records (kind, dev, outcomes) {judged:?}"
    ));
    drop(sensor);
    assert!(!judged.is_empty(), "no write record of c/twin");
    assert!(
        judged
            .iter()
            .all(|(_, _, os)| os.iter().all(|o| *o == Outcome::Violation)),
        "a write to c/twin (reused name {reused}) was judged by a/out's grant: {judged:?}"
    );
    let again = playpen::observed::Held::of(&[(fo.as_fd(), true)]);
    show(&format!(
        "a/out held again after its subvolume was deleted: {again:?}"
    ));
    assert!(
        again.as_ref().is_err_and(|e| e.contains("was deleted")),
        "a file of a deleted subvolume was granted: {again:?}"
    );
    let renamed = held.renamed();
    show(&format!("the held grant's check at the end: {renamed:?}"));
    assert!(
        renamed.len() == 1
            && renamed[0].starts_with("the standard stream ")
            && renamed[0].contains("was deleted"),
        "the held a/out's deletion is not said: {renamed:?}"
    );
    drop(fo);
}

// ---- the configuration on an overlay, hard-linked below (bn-110p) ----

/// The service on `config`, with the entry of `misnamed` in `guard_inodes`
/// replaced by the key `wrong` before its drop, until it exits: its status,
/// and all it said. Forked from the test, so it has the one thread the drop
/// needs.
fn served_misnamed(config: &Path, misnamed: &Path, wrong: [u64; 2]) -> (i32, String) {
    let said = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open("/run/misnamed.log")
        .expect("the service's log");
    let hook = |_: &Sensor, _: &playpen::observer::origin::Origins| {
        let mut map = guard_inodes();
        let (right, _, _) = sensor_named(misnamed);
        let what = map.get(&right, 0).expect("registered by its right name");
        map.remove(&right).expect("remove the right name");
        map.insert(&wrong, &what, 0)
            .expect("register the wrong name");
    };
    // SAFETY: the child is this thread alone; the test's other threads only
    // wait. It ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // SAFETY: the child's own standard streams.
        unsafe {
            libc::dup2(said.as_raw_fd(), 1);
            libc::dup2(said.as_raw_fd(), 2);
        }
        let cg = "/sys/fs/cgroup/pg-ovl";
        let _ = std::fs::create_dir_all(cg);
        let moved = std::fs::write(format!("{cg}/cgroup.procs"), "0");
        let st = if moved.is_ok() {
            service::serve_planted_hooked(
                config,
                &playpen::observer::admission::Rules::SERVICE,
                playpen::observer::respond::Procedure::SERVICE,
                SENSOR_OBJECT,
                guard::RefusalCheck::Made,
                &hook,
            )
        } else {
            99
        };
        // SAFETY: ends the child.
        unsafe { libc::_exit(st) };
    }
    let _pins = Pins;
    let end = Instant::now() + Duration::from_secs(120);
    let mut st = 0;
    loop {
        // SAFETY: our own child, not yet reaped.
        let r = unsafe { libc::waitpid(pid, &raw mut st, libc::WNOHANG) };
        if r == pid {
            break;
        }
        let ready = std::fs::read_to_string("/run/misnamed.log")
            .is_ok_and(|t| t.contains("playpen observer: ready "));
        if ready || Instant::now() > end {
            // SAFETY: as above.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                libc::waitpid(pid, &raw mut st, 0);
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let code = if libc::WIFEXITED(st) {
        libc::WEXITSTATUS(st)
    } else {
        -1
    };
    let text = std::fs::read_to_string("/run/misnamed.log").expect("the log");
    (code, text)
}

/// bn-110p: a protected path registered by a name the sensor does not give
/// it refuses the start, which names that path and no other. The
/// configuration by the other of btrfs's two devices, bn-1q17's defect, and
/// the state directory by another inode number, bn-axz3's: the journal,
/// probe and reports directories below it still pass, by their own entries.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_service_with_a_misnamed_path_does_not_start_and_names_it() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let a = subvolume(&btrfs("mis-a"), "svc");
    let b = subvolume(&btrfs("mis-b"), "log");
    let etc = a.join("etc");
    std::fs::create_dir(&etc).expect("mkdir etc");
    let config = etc.join("observer.conf");
    let text = format!(
        "service_uid=990\nservice_gid=991\noperator_uid=1000\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
        a.join("state").display(),
        b.join("status").display(),
        a.join("rt").display()
    );
    std::fs::write(&config, &text).expect("write the configuration");
    let cfg = service::Config::parse(&text).expect("parse");
    let paths = guard::service_paths(&cfg, &config, Path::new("/sys/fs/cgroup/pg-ovl"));

    // The control: rightly named, the service starts, and makes its tree.
    Serving::start(&config).stop();

    let (key, st_dev, sb) = sensor_named(&config);
    let other = if key[0] == sb { st_dev } else { sb };
    assert_ne!(
        other, key[0],
        "btrfs gave one device: the case tests nothing"
    );
    let (state, _, _) = sensor_named(&cfg.state_dir);
    for (path, wrong) in [
        (&config, [other, key[1]]),
        (&cfg.state_dir, [state[0], state[1] + (1 << 20)]),
    ] {
        let (code, said) = served_misnamed(&config, path, wrong);
        show(&format!(
            "{} registered as {wrong:x?}: exit {code}: {said}",
            path.display()
        ));
        assert_eq!(code, 1, "{said}");
        assert!(!said.contains("playpen observer: ready "), "{said}");
        let line = said
            .lines()
            .find(|l| l.contains("the guard does not refuse a run "))
            .unwrap_or_else(|| panic!("no refusal: {said}"));
        for p in &paths {
            assert_eq!(
                line.contains(&format!("{} (registered as device ", p.display())),
                p == path,
                "{}: {line}",
                p.display()
            );
        }
        assert!(!line.contains("cannot check"), "{line}");
    }
}

/// The inode number the kernel's own inode has (`i_ino`), which the sensor
/// reads: `/proc/self/fdinfo`'s `ino:` line, of the file at `p` (not
/// followed).
fn kernel_ino(p: &Path) -> u64 {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))
        .expect("fdinfo")
        .lines()
        .find_map(|l| l.strip_prefix("ino:"))
        .expect("an ino: line")
        .trim()
        .parse()
        .expect("a number")
}

/// Whether the kernel let go of its cached inode of `p`: its number
/// changed within ten rounds of dropping the caches.
fn evicted(p: &Path) -> bool {
    let before = kernel_ino(p);
    (0..10).any(|_| {
        std::fs::write("/proc/sys/vm/drop_caches", "2").expect("drop_caches");
        kernel_ino(p) != before
    })
}

/// A service on the configuration `config`, in the cgroup
/// `/sys/fs/cgroup/pg-ovl`, ready.
struct Serving {
    child: std::process::Child,
    _pins: Pins,
}

impl Serving {
    fn start(config: &Path) -> Self {
        let cg = PathBuf::from("/sys/fs/cgroup/pg-ovl");
        std::fs::create_dir_all(&cg).expect("mkdir the service's cgroup");
        let procs = c(&cg.join("cgroup.procs"));
        let mut cmd = Command::new(PLAYPEN);
        cmd.args(["observer", "serve", "--config"])
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        // SAFETY: the hook makes system calls only: it moves the service
        // into its cgroup before it starts.
        unsafe {
            cmd.pre_exec(move || {
                let fd = libc::open(procs.as_ptr(), libc::O_WRONLY);
                if fd < 0 || libc::write(fd, b"0".as_ptr().cast(), 1) != 1 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::close(fd);
                Ok(())
            });
        }
        let mut child = cmd.spawn().expect("spawn the service");
        let mut ready = String::new();
        std::io::BufReader::new(child.stdout.as_mut().expect("stdout"))
            .read_line(&mut ready)
            .expect("the ready line");
        let s = Self { child, _pins: Pins };
        assert!(
            ready.starts_with("playpen observer: ready "),
            "the service did not start: {ready:?}"
        );
        checked_at_start();
        s
    }

    fn stop(mut self) {
        // SAFETY: a signal to our own child, not yet reaped.
        unsafe {
            libc::kill(
                i32::try_from(self.child.id()).expect("a PID"),
                libc::SIGTERM,
            )
        };
        let st = self.child.wait().expect("wait");
        assert_eq!(st.code(), Some(0), "the service's exit");
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The pinned `guard_inodes` of the running service.
fn guard_inodes() -> HashMap<MapData, [u64; 2], u32> {
    let data = MapData::from_pin(Path::new(PIN_DIR).join("map-guard_inodes"))
        .expect("the guard_inodes pin");
    HashMap::try_from(Map::from_map_data(data).expect("a map")).expect("a hash map")
}

/// One arrangement of the configuration's overlay.
struct Layers<'a> {
    name: &'a str,
    /// The directory the lower layer is made in.
    lower_in: &'a Path,
    options: &'a str,
    /// The lower configuration has a second hard link.
    linked: bool,
}

/// Mounts the overlay of `l` with the configuration `text` in its lower
/// layer. The overlay's configuration, looked up.
fn mounted(l: &Layers<'_>, text: &str) -> PathBuf {
    let lower = l.lower_in.join(format!("lower-{}", l.name));
    let upper = PathBuf::from(format!("/tmp/up-{}/upper", l.name));
    let work = PathBuf::from(format!("/tmp/up-{}/work", l.name));
    let at = PathBuf::from(format!("/run/etc-{}", l.name));
    for d in [&lower, &upper, &work, &at] {
        std::fs::create_dir_all(d).expect("mkdir");
    }
    // Numbers of their own on each filesystem, so that a lower and an upper
    // number are not equal by chance.
    for i in 0..7 {
        std::fs::write(lower.join(format!("pad{i}")), "").expect("pad");
    }
    std::fs::write(lower.join("observer.conf"), text).expect("the lower configuration");
    if l.linked {
        std::fs::hard_link(lower.join("observer.conf"), lower.join("second-link")).expect("link");
    }
    let options = format!(
        "lowerdir={},upperdir={},workdir={}{}",
        lower.display(),
        upper.display(),
        work.display(),
        l.options
    );
    run(
        "/usr/bin/mount",
        &[
            "-t",
            "overlay",
            "overlay",
            "-o",
            &options,
            &at.display().to_string(),
        ],
    );
    let conf = at.join("observer.conf");
    let mounted = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let line = mounted
        .lines()
        .find(|m| m.contains(&format!(" {} ", at.display())))
        .unwrap_or_default();
    let number = |p: &Path| std::fs::symlink_metadata(p).expect("stat").ino();
    show(&format!("[{}] mountinfo: {line}", l.name));
    show(&format!(
        "[{}] looked up: stat {}, the kernel's inode {}; the lower file {} with {} link(s)",
        l.name,
        number(&conf),
        kernel_ino(&conf),
        number(&lower.join("observer.conf")),
        std::fs::metadata(lower.join("observer.conf"))
            .expect("stat")
            .nlink()
    ));
    conf
}

/// Edits the configuration `conf` of `l` in place, which copies it up with
/// its inode cached.
fn edit(l: &Layers<'_>, conf: &Path, text: &str) {
    std::fs::write(conf, text).expect("edit the configuration in place");
    let number = |p: &Path| std::fs::symlink_metadata(p).expect("stat").ino();
    show(&format!(
        "[{}] edited in place: stat {}, the kernel's inode {}; the upper file {}",
        l.name,
        number(conf),
        kernel_ino(conf),
        number(&PathBuf::from(format!(
            "/tmp/up-{}/upper/observer.conf",
            l.name
        )))
    ));
}

/// [`mounted`], then [`edit`].
fn edited_in_place(l: &Layers<'_>, text: &str) -> PathBuf {
    let conf = mounted(l, text);
    edit(l, &conf, text);
    conf
}

/// Whether an enrolled root task is refused a read of and an append to
/// `conf`, with the names registered and used; `text` is then put back in
/// place. The same task is refused a new file in the runtime directory
/// `rt`, whose name is right: the guard works.
fn guarded(what: &str, conf: &Path, rt: &Path, text: &str) -> bool {
    let (key, _, _) = sensor_named(conf);
    let map = guard_inodes();
    let there = |k: [u64; 2]| map.get(&k, 0).is_ok();
    let kernels = [key[0], kernel_ino(conf)];
    show(&format!(
        "[{what}] named in userspace {key:x?} (registered: {}); the kernel's inode is {kernels:x?} (registered: {})",
        there(key),
        there(kernels)
    ));
    let ops = [
        Op::Read(c(conf)),
        Op::Append(c(conf)),
        Op::Create(c(&rt.join("planted"))),
    ];
    let before = guard_counts();
    let got = attempts_enrolled(9, &ops);
    let refused: u64 = guard_counts().iter().zip(before).map(|(x, y)| x - y).sum();
    let changed = std::fs::read_to_string(conf).expect("read") != text;
    for (op, r) in ops.iter().zip(&got) {
        show(&format!("[{what}] enrolled agent: {}: {r}", op_name(op)));
    }
    show(&format!(
        "[{what}] refusals counted: {refused}; the configuration changed: {changed}"
    ));
    if changed {
        std::fs::write(conf, text).expect("put the configuration back in place");
    }
    let eperm = -i64::from(libc::EPERM);
    assert_eq!(
        got[2], eperm,
        "[{what}] the control: the guard is not working"
    );
    assert_eq!(
        changed,
        got[1] == 7,
        "[{what}] the append's result and effect differ"
    );
    got[0] == eperm && got[1] == eperm
}

/// Each path the service `s` of configuration `conf` protects is held by it
/// through one `O_PATH`, close-on-exec descriptor, and it has no other
/// `O_PATH` descriptor (bn-axz3); otherwise what it holds instead.
fn holds_its_paths(s: &Serving, conf: &Path, text: &str) -> Result<(), String> {
    let proc = PathBuf::from(format!("/proc/{}", s.child.id()));
    let mut held = Vec::new();
    for e in std::fs::read_dir(proc.join("fd")).expect("the service's descriptors") {
        let e = e.expect("an entry");
        let info =
            std::fs::read_to_string(proc.join("fdinfo").join(e.file_name())).expect("its fdinfo");
        let flags = info
            .lines()
            .find_map(|l| l.strip_prefix("flags:"))
            .and_then(|v| i32::from_str_radix(v.trim(), 8).ok())
            .expect("its flags");
        if flags & libc::O_PATH != 0 {
            assert!(flags & libc::O_CLOEXEC != 0, "not close-on-exec: {info}");
            held.push(std::fs::read_link(e.path()).expect("its path"));
        }
    }
    let cfg = service::Config::parse(text).expect("parse");
    let mut want = guard::service_paths(&cfg, conf, Path::new("/sys/fs/cgroup/pg-ovl"));
    held.sort();
    want.sort();
    if held == want {
        return Ok(());
    }
    Err(format!(
        "the service holds {held:?} by O_PATH, not {want:?}"
    ))
}

/// The device and inode number the sensor's own record of an enrolled
/// task's append to `conf` carries.
fn recorded(conf: &Path) -> [u64; 2] {
    use playpen::observer::evaluate::SensorRecord;
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let (got, pid) = attempts_enrolled_by(13, &[Op::Append(c(conf))]);
    assert_eq!(got, [7], "append with nothing registered");
    let mut rb =
        RingBuf::try_from(sensor.ebpf_mut().map_mut("rb").expect("rb map")).expect("the ring");
    let mut out = None;
    while let Some(item) = rb.next() {
        if let Some(r) = SensorRecord::decode(&item)
            && r.tgid == u32::try_from(pid).unwrap_or(0)
            && r.kind == 1
            && r.ret == 7
        {
            out = Some([r.dev, r.ino]);
        }
    }
    out.expect("the sensor's record of the append (K_VFS_WRITE)")
}

/// bn-110p, design case 1.3: the service's configuration on an overlay,
/// hard-linked in the lower layer and edited in place, so copied up while
/// its inode is cached. Without an inode index the cached inode keeps the
/// lower file's number, which the sensor reads, and `stat(2)` gives the
/// upper file's, which the service registered before bn-axz3: an enrolled
/// task read the configuration and wrote it.
///
/// The agent is a root task of the guest's, enrolled by its origin alone:
/// no user or PID namespace, no seccomp filter, no Landlock, no `AppArmor`
/// (the guest boots without it), so only the guard can refuse it.
///
/// Each arrangement must be guarded.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
#[allow(
    clippy::too_many_lines,
    reason = "one sequence: each arrangement, then the control"
)]
fn a_configuration_copied_up_from_a_hard_link_is_refused_to_an_enrolled_task() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    load_overlay();
    let index = std::fs::read_to_string("/sys/module/overlay/parameters/index").expect("index");
    show(&format!(
        "the overlay module's index default: {}",
        index.trim()
    ));
    show(&format!(
        "the agent's other barriers: LSMs {}; this test's Seccomp and NoNewPrivs {:?}",
        std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default(),
        std::fs::read_to_string("/proc/self/status")
            .expect("status")
            .lines()
            .filter(|l| l.starts_with("Seccomp:") || l.starts_with("NoNewPrivs:"))
            .collect::<Vec<_>>()
    ));
    let state = btrfs("ovl-state");
    let status = btrfs("ovl-status");
    let other = btrfs("ovl-lower");
    let rt = PathBuf::from("/run/ovl-rt");
    let text = format!(
        "service_uid=990\nservice_gid=991\noperator_uid=1000\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
        state.join("state").display(),
        status.join("status").display(),
        rt.display()
    );
    let tmp = Path::new("/tmp");
    let mut named_wrong = false;
    let mut open = Vec::new();
    for l in [
        Layers {
            name: "one-fs",
            lower_in: tmp,
            options: ",index=off",
            linked: true,
        },
        Layers {
            name: "two-fs",
            lower_in: &other,
            options: ",index=off,xino=off",
            linked: true,
        },
        Layers {
            name: "two-fs-xino",
            lower_in: &other,
            options: ",index=off,xino=on",
            linked: true,
        },
        Layers {
            name: "defaults",
            lower_in: tmp,
            options: "",
            linked: true,
        },
        Layers {
            name: "one-link",
            lower_in: tmp,
            options: ",index=off",
            linked: false,
        },
    ] {
        let conf = edited_in_place(&l, &text);
        let (key, record) = (sensor_named(&conf).0, recorded(&conf));
        show(&format!(
            "[{}] named {key:x?}; the sensor's own record {record:x?}",
            l.name
        ));
        named_wrong |= key != record;
        std::fs::write(&conf, &text).expect("put the configuration back in place");
        let s = Serving::start(&conf);
        let ok = guarded(&format!("{}, started", l.name), &conf, &rt, &text);
        s.stop();
        show(&format!("[{}] guarded: {ok}", l.name));
        if !ok {
            open.push(l.name);
        }
    }
    // The same arrangement, not held: evicted, it is named alike.
    let l = Layers {
        name: "evicted",
        lower_in: tmp,
        options: ",index=off",
        linked: true,
    };
    let conf = edited_in_place(&l, &text);
    let gone = evicted(&conf);
    show(&format!(
        "[evicted] the caches dropped, evicted {gone}: stat {}, the kernel's inode {}",
        std::fs::metadata(&conf).expect("stat").ino(),
        kernel_ino(&conf)
    ));
    let s = Serving::start(&conf);
    let after = guarded("evicted, started", &conf, &rt, &text);
    s.stop();
    show(&format!("[evicted] guarded: {after}"));
    assert!(gone, "[evicted] the inode was not let go: it tests nothing");
    assert!(after, "[evicted] not guarded");
    assert!(
        !named_wrong,
        "a file is not named as the sensor's record names it"
    );
    assert!(
        open.is_empty(),
        "the service started and an enrolled task got past the guard to its configuration: {open:?}"
    );
}

/// bn-axz3, the second way in: the service starts on the lower file, whose
/// numbers agree; the configuration is edited in place while it serves; and
/// the kernel lets its cached inode go, which comes back with the upper
/// file's number, unless the service holds the file open. Each arrangement
/// must be guarded to the end.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_configuration_edited_while_the_service_runs_stays_refused_once_uncached() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    load_overlay();
    let state = btrfs("late-state");
    let status = btrfs("late-status");
    let other = btrfs("late-lower");
    let rt = PathBuf::from("/run/late-rt");
    let text = format!(
        "service_uid=990\nservice_gid=991\noperator_uid=1000\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
        state.join("state").display(),
        status.join("status").display(),
        rt.display()
    );
    let tmp = Path::new("/tmp");
    let layers = |name, lower_in, options, linked| Layers {
        name,
        lower_in,
        options,
        linked,
    };
    let mut not_held = Vec::new();
    let mut open = Vec::new();
    for l in [
        layers("late-one-fs", tmp, ",index=off", true),
        layers("late-two-fs", &other, ",index=off,xino=off", true),
        layers("late-two-fs-xino", &other, ",index=off,xino=on", true),
        layers("late-defaults", tmp, "", true),
        layers("late-one-link", tmp, ",index=off", false),
    ] {
        let conf = mounted(&l, &text);
        let s = Serving::start(&conf);
        let started = guarded(&format!("{}, started", l.name), &conf, &rt, &text);
        assert!(started, "[{}] not guarded before the edit", l.name);
        let held = holds_its_paths(&s, &conf, &text);
        edit(&l, &conf, &text);
        let cached = guarded(&format!("{}, edited", l.name), &conf, &rt, &text);
        let gone = evicted(&conf);
        let after = guarded(
            &format!("{}, the caches dropped", l.name),
            &conf,
            &rt,
            &text,
        );
        s.stop();
        show(&format!(
            "[{}] guarded: started {started}, edited {cached}, the caches dropped {after}; its number changed {gone}",
            l.name
        ));
        if !(cached && after) {
            open.push(l.name);
        }
        if let Err(e) = held {
            not_held.push(format!("[{}] {e}", l.name));
        }
    }
    assert!(
        open.is_empty(),
        "an enrolled task got past the guard of a running service to its configuration: {open:?}; {not_held:?}"
    );
    assert!(not_held.is_empty(), "{not_held:#?}");
}

/// bn-axz3, condition 3: whether a directory on an overlay (as a pass's
/// ledger directory may be) can have one number in `stat(2)` and another in
/// the kernel's inode, held open as the launcher holds it. Each way of
/// mounting, and each way its directory is changed.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_directory_on_an_overlay_has_one_number() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    load_overlay();
    let other = btrfs("dir-lower");
    let mut differ = Vec::new();
    let mut n = 0;
    for (fs, lower_in) in [("one-fs", Path::new("/tmp")), ("two-fs", &other)] {
        for options in [
            ",index=off,xino=off",
            ",index=off,xino=on",
            ",index=off,xino=off,redirect_dir=on",
            ",index=off,xino=off,metacopy=on,redirect_dir=on",
            ",index=on,xino=off",
            ",index=on,xino=on",
            ",index=on,nfs_export=on,redirect_dir=nofollow,metacopy=off,xino=off",
            ",index=on,nfs_export=on,redirect_dir=nofollow,metacopy=off,xino=on",
            "",
        ] {
            n += 1;
            let base = PathBuf::from(format!("/tmp/dirs-{n}"));
            let lower = lower_in.join(format!("dirs-lower-{n}"));
            let (upper, work, at) = (base.join("upper"), base.join("work"), base.join("at"));
            for d in [&lower, &upper, &work, &at] {
                std::fs::create_dir_all(d).expect("mkdir");
            }
            for d in ["plain", "merged", "touched", "spent"] {
                std::fs::create_dir_all(lower.join(d)).expect("mkdir");
                std::fs::write(lower.join(d).join("pass"), "PASS\n").expect("pass");
            }
            std::fs::create_dir_all(upper.join("merged")).expect("mkdir");
            let o = format!(
                "lowerdir={},upperdir={},workdir={}{options}",
                lower.display(),
                upper.display(),
                work.display()
            );
            run(
                "/usr/bin/mount",
                &[
                    "-t",
                    "overlay",
                    "overlay",
                    "-o",
                    &o,
                    &at.display().to_string(),
                ],
            );
            std::fs::create_dir(at.join("fresh")).expect("mkdir fresh");
            for d in ["plain", "merged", "touched", "spent", "fresh"] {
                let p = at.join(d);
                let looked = kernel_ino(&p);
                let mut compare = |when: &str| {
                    let (stat, kernel) = (
                        std::fs::symlink_metadata(&p).expect("stat").ino(),
                        kernel_ino(&p),
                    );
                    if stat != kernel {
                        differ.push(format!(
                            "{fs}{options} {d} {when}: stat {stat}, the kernel's {kernel}"
                        ));
                    }
                };
                compare("looked up");
                match d {
                    // A mode change copies the directory up alone.
                    "touched" => std::fs::set_permissions(
                        &p,
                        std::os::unix::fs::PermissionsExt::from_mode(0o700),
                    )
                    .expect("chmod"),
                    // A ledger made beside the pass copies it up too.
                    "spent" => std::fs::write(p.join("pass.ledger"), "L\n").expect("ledger"),
                    _ => {}
                }
                compare("changed");
                let gone = (0..3).any(|_| {
                    std::fs::write("/proc/sys/vm/drop_caches", "2").expect("drop_caches");
                    kernel_ino(&p) != looked
                });
                compare(if gone {
                    "evicted, renumbered"
                } else {
                    "evicted"
                });
            }
            run("/usr/bin/umount", &[&at.display().to_string()]);
        }
    }
    show(&format!(
        "[dirs] {n} mounts; numbers that differ: {differ:#?}"
    ));
    assert!(differ.is_empty(), "{differ:#?}");
}

/// [`scan`] of this guest's mounts for `dirs`, in a fork, which has one
/// thread as the launcher has; the harness's other thread only waits.
fn scanned(dirs: &[PathBuf]) -> Found {
    let dir = &dirs[0];
    let out = PathBuf::from(format!(
        "/tmp/scanned-{}",
        dir.display().to_string().replace('/', "_")
    ));
    // SAFETY: the child runs the scan, writes a file and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        let code = std::panic::catch_unwind(|| {
            let host = Table::open(
                "the host's mounts",
                Path::new("/proc/self/mountinfo"),
                Path::new("/proc/self/root"),
            )
            .expect("table");
            let f = scan(
                &[host],
                Files::of(&dirs.iter().map(PathBuf::as_path).collect::<Vec<_>>()),
                &mut || false,
            );
            let json = serde_json::json!([f.naming, f.problems, f.notices]);
            std::fs::write(&out, json.to_string()).expect("write");
        });
        // SAFETY: ends the fork.
        unsafe { libc::_exit(i32::from(code.is_err())) }
    }
    let mut status = 0;
    // SAFETY: the child just forked.
    assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
    assert_eq!(status, 0, "the scan's process");
    let text = std::fs::read_to_string(&out).expect("read");
    let (naming, problems, notices) = serde_json::from_str(&text).expect("json");
    let f = Found {
        naming,
        problems,
        notices,
    };
    show(&format!("{dirs:?}: {f:#?}"));
    f
}

fn bind(from: &Path, to: &str) {
    std::fs::create_dir_all(Path::new(to).parent().expect("parent")).expect("mkdir");
    if from.is_dir() {
        std::fs::create_dir_all(to).expect("mkdir");
    } else {
        std::fs::write(to, "").expect("target");
    }
    run(
        "/usr/bin/mount",
        &["--bind", &from.display().to_string(), to],
    );
}

/// A server that never answers `never`, mounted at `at`.
fn hang(at: &str, never: fuse_hang::Never) -> libc::pid_t {
    std::fs::create_dir_all(at).expect("mkdir");
    // SAFETY: the child serves until it is killed.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        fuse_hang::serve(Path::new(at), never);
    }
    let until = Instant::now() + Duration::from_secs(20);
    while !fuse_hang::mounted(Path::new(at)) {
        assert!(Instant::now() < until, "no mount at {at}");
        std::thread::sleep(Duration::from_millis(5));
    }
    pid
}

fn end(server: libc::pid_t) {
    let mut status = 0;
    // SAFETY: a child of this process, killed and reaped.
    unsafe {
        libc::kill(server, libc::SIGKILL);
        libc::waitpid(server, &raw mut status, 0);
    }
}

/// bn-ydp6: on btrfs, whose `st_dev` is no mount's device in mountinfo, the
/// teardown's scan finds a bind of a run's file made at a mount point in the
/// same subvolume, in another subvolume and on another filesystem, and one
/// made through a `subvol=` mount; and it knows a mount of any subvolume of
/// that btrfs for one of the run's own filesystem: of one that cannot be
/// looked at, under a mount that hangs, mountinfo tells whether it is a run
/// file's.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_mount_of_a_runs_file_on_btrfs_is_found_from_any_subvolume() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("scan");
    let (a, b) = (subvolume(&top, "a"), subvolume(&top, "b"));
    let dir = a.join("run");
    std::fs::create_dir_all(dir.join("out")).expect("mkdir");
    for f in ["file", "out/file"] {
        std::fs::write(dir.join(f), "x").expect("file");
    }
    std::fs::write(b.join("other"), "x").expect("other");
    let none = scanned(&run_dirs(&dir, None));
    assert_eq!(
        none.naming,
        [Vec::<String>::new()],
        "nothing is mounted yet"
    );
    assert_eq!(none.problems, Vec::<String>::new());
    // A `subvol=` mount of the run's own subvolume, and a bind through it.
    std::fs::create_dir_all("/run/scan-a").expect("mkdir");
    run(
        "/usr/bin/mount",
        &[
            "-t",
            "btrfs",
            "-o",
            "loop,subvol=a",
            "/tmp/btrfs-scan.img",
            "/run/scan-a",
        ],
    );
    let points = [
        a.join("at").display().to_string(),
        b.join("at").display().to_string(),
        "/run/scan-at".to_owned(),
        "/run/scan-through".to_owned(),
    ];
    for (i, at) in points.iter().enumerate() {
        let from = if i == 3 {
            Path::new("/run/scan-a/run")
        } else {
            &dir
        };
        bind(&from.join("file"), at);
    }
    let found = scanned(&run_dirs(&dir, None));
    assert_eq!(found.problems, Vec::<String>::new());
    for at in &points {
        assert!(
            found.naming[0]
                .iter()
                .any(|l| l.contains(&format!(" {at} "))),
            "{at}: {found:#?}"
        );
    }
    assert_eq!(found.naming[0].len(), points.len(), "{found:#?}");
    // Below a mount that hangs no stat reaches them: mountinfo tells.
    for (from, cover, named) in [
        (dir.join("file"), "/run/cover-a", true),
        (b.join("other"), "/run/cover-b", false),
    ] {
        bind(&from, &format!("{cover}/in"));
        let server = hang(cover, fuse_hang::Never::Lookup);
        let found = scanned(&run_dirs(&dir, None));
        end(server);
        run("/usr/bin/umount", &["-l", cover]);
        run("/usr/bin/umount", &[&format!("{cover}/in")]);
        let line = format!(" {cover}/in ");
        assert_eq!(
            found.naming[0].iter().any(|l| l.contains(&line)),
            named,
            "{found:#?}"
        );
        assert_eq!(found.problems, Vec::<String>::new());
        let said = found.notices.join("\n");
        let notice = format!("{cover}/in (the host's mounts): no answer in 3.");
        assert_eq!(
            said.contains(&notice) && said.contains("by its entry in mountinfo"),
            !named,
            "{found:#?}"
        );
    }
    // Not with a second link to a run file, which another path shows.
    std::fs::hard_link(dir.join("file"), a.join("link")).expect("link");
    bind(&a.join("link"), "/run/cover-l/in");
    let server = hang("/run/cover-l", fuse_hang::Never::Lookup);
    let found = scanned(&run_dirs(&dir, None));
    end(server);
    run("/usr/bin/umount", &["-l", "/run/cover-l"]);
    run("/usr/bin/umount", &["/run/cover-l/in"]);
    let said = found.problems.join("\n");
    assert!(
        said.contains("/run/cover-l/in (the host's mounts): no answer")
            && said.contains("has 2 links"),
        "{found:#?}"
    );
    for at in points.iter().map(String::as_str).chain(["/run/scan-a"]) {
        run("/usr/bin/umount", &[at]);
    }
}

/// bn-ydp6: every place a run's files can be when the run is on btrfs, as the
/// teardown passes them and in the other order: the output in the run's
/// directory, in its subvolume, in another, in one nested in it, on another
/// filesystem. Binds that no `stat` reaches, of each directory and of a file
/// in it, are found when it is one of the run's, and are notices when not.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn each_directory_of_a_run_on_btrfs_is_told_where_no_stat_reaches() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("layouts");
    let (a, b) = (subvolume(&top, "a"), subvolume(&top, "b"));
    let nested = subvolume(&a, "nested");
    let dir = a.join("run");
    let elsewhere: Vec<PathBuf> = [&a, &b, &nested, &PathBuf::from("/tmp/layouts")]
        .map(|d| d.join("artifacts"))
        .to_vec();
    let mut shown = vec![b.join("beside"), dir.clone(), dir.join("out")];
    shown.extend(elsewhere.iter().cloned());
    for d in &shown {
        std::fs::create_dir_all(d).expect("mkdir");
        std::fs::write(d.join("file"), "x").expect("write");
    }
    let files: Vec<PathBuf> = shown.iter().map(|d| d.join("file")).collect();
    shown.extend(files);
    shown.push(a);
    let at: Vec<String> = (0..shown.len())
        .map(|n| format!("/run/layouts/{n}"))
        .collect();
    for (from, to) in shown.iter().zip(&at) {
        bind(from, to);
    }
    run("/usr/bin/mount", &["-t", "tmpfs", "tmpfs", "/run/layouts"]);
    for artifacts in std::iter::once(None).chain(elsewhere.iter().map(Some)) {
        let dirs = run_dirs(&dir, artifacts.map(PathBuf::as_path));
        let turned = [dirs[1].clone(), dirs[0].clone()];
        for dirs in [dirs, turned] {
            let found = scanned(&dirs);
            let mut of_the_run = 0;
            for (from, to) in shown.iter().zip(&at) {
                let expected = dirs.iter().any(|d| from.starts_with(d));
                of_the_run += usize::from(expected);
                let named = found.naming[0]
                    .iter()
                    .any(|l| l.contains(&format!(" {to} ")));
                assert_eq!(
                    named,
                    expected,
                    "{} for {dirs:?}: {found:#?}",
                    from.display()
                );
            }
            show(&format!("OBS {dirs:?}: {of_the_run} found"));
            assert_eq!(found.naming[0].len(), of_the_run, "{found:#?}");
            assert_eq!(found.problems, Vec::<String>::new(), "{dirs:?}");
            let above = at.last().expect("a point");
            assert!(
                found
                    .notices
                    .iter()
                    .any(|n| n.contains("seen through it: ") && n.contains(above.as_str())),
                "{found:#?}"
            );
        }
    }
    run("/usr/bin/umount", &["/run/layouts"]);
    for at in at.iter().rev() {
        run("/usr/bin/umount", &[at]);
    }
}

/// Every file below `at`, on the filesystem mounted there, by device and
/// inode.
fn ids_below(at: &Path, ids: &mut Vec<((u64, u64), PathBuf)>) {
    let mut todo = vec![at.to_path_buf()];
    while let Some(p) = todo.pop() {
        let m = std::fs::symlink_metadata(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        ids.push(((m.dev(), m.ino()), p.clone()));
        if m.is_dir() {
            todo.extend(
                std::fs::read_dir(&p)
                    .expect("read")
                    .map(|e| e.expect("entry").path()),
            );
        }
    }
}

/// bn-ydp6: what the scan's notices rest on. Two btrfs, one with two
/// subvolumes, a tmpfs, and overlays of each kind of layer (one filesystem
/// or two, `xino` off and on): no file seen through one superblock has the
/// device and inode of a file seen through another, though inode numbers
/// alone do meet.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn no_two_superblocks_show_a_file_of_the_same_device_and_inode() {
    in_guest();
    load_loop();
    load_overlay();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let fill = |d: &Path| {
        for n in ["d/one", "d/two", "low"] {
            let p = d.join(n);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, n).expect("write");
        }
    };
    let (first, second) = (btrfs("ids-p"), btrfs("ids-q"));
    let (a, b, c) = (
        subvolume(&first, "a"),
        subvolume(&first, "b"),
        subvolume(&second, "a"),
    );
    let tmp = PathBuf::from("/tmp/ids");
    for d in [&a, &b, &c, &tmp] {
        fill(d);
    }
    // The superblocks, each by one mount that shows all of it.
    let mut shown = vec![first, second, tmp.clone()];
    for (n, lower, upper) in [
        ("two", &a, &tmp),
        ("subvolumes", &a, &b),
        ("one", &a, &a),
        ("btrfs", &a, &c),
        ("up", &tmp, &a),
    ] {
        for xino in ["off", "on"] {
            let at = PathBuf::from(format!("/run/ids-{n}-{xino}"));
            let (up, work) = (
                upper.join(format!("{n}-{xino}-u")),
                upper.join(format!("{n}-{xino}-w")),
            );
            for d in [&at, &up, &work] {
                std::fs::create_dir_all(d).expect("mkdir");
            }
            std::fs::write(up.join("upper"), "x").expect("upper");
            let options = format!(
                "lowerdir={},upperdir={},workdir={},xino={xino}",
                lower.join("d").display(),
                up.display(),
                work.display()
            );
            run(
                "/usr/bin/mount",
                &[
                    "-t",
                    "overlay",
                    "overlay",
                    "-o",
                    &options,
                    &at.display().to_string(),
                ],
            );
            std::fs::write(at.join("made"), "x").expect("made");
            std::fs::write(at.join("one"), "copied up").expect("copy up");
            shown.push(at);
        }
    }
    let mut seen = std::collections::BTreeMap::new();
    let (mut inodes, mut met, mut files) = (std::collections::BTreeMap::new(), 0, 0);
    for (n, at) in shown.iter().enumerate() {
        let mut ids = Vec::new();
        ids_below(at, &mut ids);
        files += ids.len();
        for (id, path) in ids {
            if let Some((other, there)) = seen.insert(id, (n, path.clone())) {
                assert_eq!(
                    other,
                    n,
                    "{} and {} are both {id:?}",
                    path.display(),
                    there.display()
                );
            }
            if inodes.insert(id.1, n).is_some_and(|other| other != n) {
                met += 1;
            }
        }
    }
    show(&format!(
        "OBS {files} files of {} superblocks, {met} inode numbers met",
        shown.len()
    ));
    assert!(
        met > 0,
        "no inode number was seen twice: the case tests nothing"
    );
    for at in shown.iter().skip(3) {
        run("/usr/bin/umount", &[&at.display().to_string()]);
    }
}

/// bn-ydp6: on btrfs, wherever a `stat` answers, mountinfo's fourth field
/// says the same of a mount: for a run in a subvolume, in one nested in it
/// with no mount of its own, and seen through a `subvol=` mount; for binds
/// in the same subvolume, in another, whose files have the same names and
/// inode numbers, and in a nested one.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn on_btrfs_mountinfo_and_stat_agree_on_what_a_mount_shows() {
    in_guest();
    load_loop();
    let _one = PINNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let top = btrfs("told");
    let (a, b) = (subvolume(&top, "a"), subvolume(&top, "b"));
    let nested = subvolume(&a, "nested");
    for d in [&a, &b, &nested] {
        std::fs::create_dir_all(d.join("run dir/out")).expect("mkdir");
        std::fs::create_dir_all(d.join("beside")).expect("mkdir");
        for f in ["run dir/file", "run dir/out/x y", "beside/file"] {
            std::fs::write(d.join(f), "x").expect("write");
        }
    }
    // A nested subvolume inside a run directory.
    let inner = subvolume(&a.join("run dir"), "inner");
    std::fs::write(inner.join("file"), "x").expect("write");
    std::fs::create_dir_all("/run/told-a").expect("mkdir");
    run(
        "/usr/bin/mount",
        &[
            "-t",
            "btrfs",
            "-o",
            "loop,subvol=a",
            "/tmp/btrfs-told.img",
            "/run/told-a",
        ],
    );
    let mut points = Vec::new();
    for d in [&a, &b, &nested, &PathBuf::from("/run/told-a")] {
        for f in [
            "run dir",
            "run dir/file",
            "run dir/out",
            "run dir/out/x y",
            "beside",
            "beside/file",
        ] {
            let at = format!("/run/told/{}", points.len());
            bind(&d.join(f), &at);
            points.push(at);
        }
    }
    for (n, from) in [&inner, &inner.join("file"), &nested]
        .into_iter()
        .enumerate()
    {
        let at = b.join(format!("at-{n}")).display().to_string();
        bind(from, &at);
        points.push(at);
    }
    for (name, dir) in [
        ("in a subvolume", a.join("run dir")),
        ("in another", b.join("run dir")),
        ("in a nested one", nested.join("run dir")),
        (
            "through a subvol= mount",
            PathBuf::from("/run/told-a/run dir"),
        ),
    ] {
        let host = Table::open(
            "the host's mounts",
            Path::new("/proc/self/mountinfo"),
            Path::new("/proc/self/root"),
        )
        .expect("table");
        let (agreed, not) = compare(host, &[&dir, &dir.join("out")]).expect("compare");
        show(&format!("OBS a run {name}: {agreed} agree, not: {not:?}"));
        assert_eq!(not, Vec::<String>::new(), "{name}");
        assert!(agreed >= points.len(), "{name}: {agreed}");
        let found = scanned(&run_dirs(&dir, None));
        assert!(found.naming[0].len() >= 4, "{name}: {found:#?}");
    }
    for at in points
        .iter()
        .rev()
        .map(String::as_str)
        .chain(["/run/told-a"])
    {
        run("/usr/bin/umount", &[at]);
    }
}
