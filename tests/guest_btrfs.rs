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

use aya::maps::{HashMap, Map, MapData};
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
    /// Open to write, appending, and write 7 bytes.
    Append(CString),
    /// `truncate(2)` to 0.
    Truncate(CString),
    /// Make a new file (`O_CREAT | O_EXCL`).
    Create(CString),
    /// Rename the first over the second.
    Rename(CString, CString),
}

/// What an attempt names, for the log.
fn op_name(op: &Op) -> String {
    match op {
        Op::Append(p) => format!("append to {}", p.to_string_lossy()),
        Op::Truncate(p) => format!("truncate {}", p.to_string_lossy()),
        Op::Create(p) => format!("create {}", p.to_string_lossy()),
        Op::Rename(a, b) => format!(
            "rename {} over {}",
            a.to_string_lossy(),
            b.to_string_lossy()
        ),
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
    out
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

/// The key the sensor's records name the inode at `p` by (not followed):
/// its superblock's device from mountinfo and its inode number; with its
/// `st_dev`, for the log.
fn sensor_named(p: &Path) -> ([u64; 2], u64) {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
        .open(p)
        .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    let m = f.metadata().expect("fstat");
    let dev = sensor_device(f.as_fd()).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    ([dev, m.ino()], m.dev())
}

/// The guard's refusal counts.
fn guard_counts() -> [u64; COUNTERS.len()] {
    guard::counts(Path::new(PIN_DIR)).expect("the guard's counts")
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

    let mut failures = Vec::new();
    let data = MapData::from_pin(Path::new(PIN_DIR).join("map-guard_inodes"))
        .expect("the guard_inodes pin");
    let map: HashMap<MapData, [u64; 2], u32> =
        HashMap::try_from(Map::from_map_data(data).expect("a map")).expect("a hash map");
    let registered: Vec<[u64; 2]> = map.keys().map(|k| k.expect("a key")).collect();
    let mut differ = 0;
    for p in guard::service_paths(&cfg, &config, &cg) {
        let (key, st_dev) = sensor_named(&p);
        let ok = registered.contains(&key);
        differ += usize::from(st_dev != key[0]);
        show(&format!(
            "{}: st_dev {st_dev:#x}, superblock {:#x}, ino {}, registered by the superblock: {ok}",
            p.display(),
            key[0],
            key[1]
        ));
        if !ok {
            failures.push(format!(
                "{} is not in guard_inodes by its superblock's device",
                p.display()
            ));
        }
    }
    // The configuration, state, journal, probe, reports, status and runtime
    // directories: on btrfs, the case tests nothing otherwise.
    assert_eq!(differ, 7, "btrfs gave the superblock's device as st_dev");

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
    // Each path whose inode number repeats on its btrfs is said at start
    // (review th-fhwzk1 of cr-3okm7o): the guard also refuses runs its
    // same-numbered files in other subvolumes.
    let notes = err
        .lines()
        .filter(|l| l.contains("NOTE:") && l.contains("inode numbers repeat"))
        .count();
    show(&format!(
        "service NOTEs of repeating inode numbers: {notes}"
    ));
    if notes != differ {
        failures.push(format!(
            "the service said {notes} repeating paths, not {differ}: {err}"
        ));
    }
    let _ = std::fs::remove_dir(&cg);
    assert!(failures.is_empty(), "{failures:#?}");
}

const OVERLAY_KO: &str = "/etc/guest/overlay.ko";

/// Mounts at `/run/ovl` an overlay whose lower layer is a new btrfs
/// subvolume holding `conf`, `state/j` and `copied`, and whose upper and
/// work directories are on the guest's tmpfs, without `xino`; then copies
/// `copied` up (a chmod through the overlay) and makes `fresh` through it,
/// only in the upper layer.
fn overlay_of_btrfs() -> PathBuf {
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
    let mut differ = 0;
    for p in [
        at.join("conf"),
        at.join("state"),
        at.join("copied"),
        at.join("fresh"),
    ] {
        let reg = guard::protect(&mut sensor, &p).unwrap_or_else(|e| panic!("{e}"));
        let (key, st_dev) = sensor_named(&p);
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
    drop(sensor);
    run("/usr/bin/umount", &["/run/ovl"]);
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-1q17, review th-fhwzk1 of cr-3okm7o: the limitation, measured. Two
/// subvolumes of one btrfs number their first directory alike, and the
/// sensor's key carries the superblock, not the subvolume: protecting
/// `a/d` also refuses an enrolled task a new file in `b/d` and an append to
/// `b/d/f` (fail closed), and `guard::protect` says so (`repeats`), which the
/// service prints at start. A file of the same name in a subvolume where the
/// number is not a protected one's is not refused. When bn-3ckf tells
/// subvolumes apart, the `b/d` attempts are to succeed and this case flips.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_protected_directory_also_covers_its_same_numbered_twin_in_another_subvolume() {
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
    let (ka, _) = sensor_named(&a.join("d"));
    let (kb, _) = sensor_named(&b.join("d"));
    let (kc, _) = sensor_named(&c3.join("d"));
    show(&format!("a/d {ka:?}, b/d {kb:?}, c/d {kc:?}"));
    assert_eq!(
        ka, kb,
        "the twins do not share a key: the case tests nothing"
    );
    assert_ne!(ka, kc, "c/d shares the key");
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let reg = guard::protect(&mut sensor, &a.join("d")).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        reg.repeats,
        "protect did not say the number repeats: {reg:?}"
    );
    let ops = [
        Op::Create(c(&a.join("d").join("new"))),
        Op::Create(c(&b.join("d").join("new"))),
        Op::Append(c(&b.join("d").join("f"))),
        Op::Create(c(&c3.join("d").join("new"))),
    ];
    let got = attempts_enrolled(12, &ops);
    for (op, r) in ops.iter().zip(&got) {
        show(&format!("enrolled agent: {}: {r}", op_name(op)));
    }
    let eperm = -i64::from(libc::EPERM);
    assert_eq!(got[0], eperm, "the protected directory was written");
    assert_eq!(
        got[1], eperm,
        "b/d's create: the limitation is gone (bn-3ckf?)"
    );
    assert_eq!(
        got[2], eperm,
        "b/d/f's append: the limitation is gone (bn-3ckf?)"
    );
    assert!(
        got[3] >= 0,
        "c/d, not same-numbered, was refused: {}",
        got[3]
    );
    drop(sensor);
}

/// bn-1q17, review th-3zfmja of cr-3okm7o: `guard::allow` names a file by
/// its superblock's device, which on a btrfs subvolume names the inode
/// number in every subvolume. It hands such a file to the probe's slot
/// (which no workload is enrolled on; the service on btrfs starts by it),
/// and refuses it to an admitted run's slot, leaving no entry; a file on
/// tmpfs, whose name is one file's, it hands to an admitted run's slot.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_file_on_a_btrfs_subvolume_is_allowed_to_the_probe_only() {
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
    let (key, st_dev) = sensor_named(&on_btrfs);
    assert_ne!(st_dev, key[0], "btrfs gave the superblock's device");
    let (tkey, tst_dev) = sensor_named(&on_tmpfs);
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
    let e = guard::allow(&sensor, &f, first).expect_err("an admitted run's slot was allowed");
    show(&format!("allow to slot {first}: {e}"));
    assert!(e.to_string().contains("repeats"), "{e}");
    assert_eq!(entries(), vec![], "a refused allow left an entry");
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

/// R2 of the independent review (its F2): a file on a btrfs subvolume whose
/// mount is no longer in mountinfo (lazily detached while the descriptor is
/// open) is not named: its `st_dev` is the subvolume's, never the sensor's,
/// so a name by it would fail open in `protect`. Plant RP1 (btrfs in the
/// `st_dev` fallback's list) fails it.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn a_btrfs_file_missing_from_mountinfo_is_not_named() {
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
    assert!(after.is_err(), "a detached btrfs file was named: {after:?}");
}
