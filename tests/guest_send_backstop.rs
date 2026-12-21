//! The sensor's backstop for sends through no hooked function (bn-sfo4;
//! docs/sandbox-plan.md 14.21), end to end: a run that sends on a socket
//! whose send the sensor's protocol hooks do not see reads incomplete,
//! naming the protocol, however the socket reached it. Run as root in a
//! disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_send_backstop`.
//!
//! The cases are the routes the Mythos review of bn-31ov found reading
//! clean (F1, F2), each with the listener's byte count as ground truth:
//!
//! - an MPTCP socket and a TCP socket given kernel TLS, each made outside
//!   the run (by the test) and passed in with `SCM_RIGHTS`, written on by
//!   the run; a plain TCP socket passed in the same way is the control;
//! - a host BPF program on `update_socket_protocol` that turns the run's
//!   `socket(AF_INET, SOCK_STREAM, 0)` into MPTCP;
//! - a TCP socket passed in whose upper-layer protocol the test sets to
//!   espintcp while the run's write is between the sensor's check and the
//!   protocol's dispatch (the test build's `T_SLOW_SEND` holds the write
//!   there): the check saw TCP, the bytes went through espintcp;
//! - a route netlink socket connected by the test to its own netlink
//!   socket's port, or to a group, and passed in: a send to a connected
//!   destination is not checked again by the kernel (review th-s2lqjj of
//!   cr-oy7mo7); and one the test connects to its peer while the run's
//!   write is held in the check, which saw the kernel as its destination.
//!
//! And the routes the Mythos review of bn-sfo4 found (F1 to F5):
//!
//! - a bare `AF_XDP` socket passed in, which the run sets up and transmits
//!   on by `poll`, with no send (F1);
//! - `sendmmsg`, whose later messages with the last one's address the
//!   kernel sends past the LSM hook: three on an MPTCP socket, and two on
//!   the run's own TCP connection with espintcp set between them (the test
//!   build's `T_SLOW_MMSG` holds the second) (F2);
//! - the espintcp race followed by a plain send of the same task, whose
//!   entry of `tcp_sendmsg` would clear the mark (F3);
//! - a TCP socket with an upper-layer protocol that keeps `tcp_prot`, from
//!   a test module the staging builds (F5).
//!
//! And descriptors that put packets on a network with no send (bn-1bh9):
//!
//! - a tun descriptor handed in and written by the run (the interface
//!   receives the packet), with its device number granted as `playpen run`
//!   grants a standard stream that is a device node, and without; and the
//!   same named through the loader's table of built-in drivers;
//! - `/dev/vhost-net` and a tap handed in, which the run drives from its
//!   own memory (the tap receives the frame);
//! - an RDMA device's uverbs descriptor (soft iWARP on `lo`) on which the
//!   run opens a verbs context by `ioctl`;
//! - a PPP unit descriptor written by the run.
//!
//! Each runs on the released sensor (the races on the test build, for its
//! knob) and reads incomplete, and on a planted sensor and reads clean
//! while the listener got the bytes: `SENSOR_PLANT_NO_BACKSTOP` for the
//! MPTCP, kernel TLS, `mptcpify` and connected netlink cases,
//! `SENSOR_PLANT_NO_PENDING` for the two races, `SENSOR_PLANT_NO_XDP`,
//! `SENSOR_PLANT_NO_MMSG` (whose MPTCP run takes one record for three
//! messages), `SENSOR_PLANT_NO_NEXT_CHECK` and `SENSOR_PLANT_ULP_IGNORED`
//! for the review's, `SENSOR_PLANT_NO_DEVICE` and
//! `SENSOR_PLANT_DEVICE_NO_OWNER` (with an empty table) for the devices.
//!
//! The other side: a run that sends on its own TCP, UDP (IPv4 and IPv6)
//! and Unix sockets by every path the spike of 14.21 measured (write,
//! writev, send, sendmsg, sendfile, splice, `io_uring`'s send inline and in a
//! worker, and its write, and `sendmmsg` with a repeated address), and asks
//! route netlink, takes no `K_SEND_UNHOOKED` record, and reads incomplete
//! only for its use of `io_uring`, whose reads and writes reach no hook
//! (`unhooked-io-uring-made`, `-mapped`, `-submitted`, and `-unmapped`
//! for the ring's mapping torn down at its exit; bn-3r89).
//!
//! No run here installs a seccomp filter: the backstop must hold whatever
//! seccomp allows. The kernel TLS case needs the running kernel's `gcm` and
//! `tls` modules, the device cases its tun, vhost, RDMA and PPP modules,
//! which the staging script puts at `/etc/guest/` (the guest has no other
//! module), and the ULP case the test module it builds there; without them
//! each fails naming the file.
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
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aya::maps::Array;
use playpen::approval::Approval;
use playpen::observed;
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role};
use playpen::observer::evaluate::{Class, Reason, SensorRecord, Verdict, evaluate};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, Place, PlaceKind,
};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;

/// The test build (`SENSOR_TEST`): its `tcfg` map holds `T_SLOW_SEND`.
static SENSOR_TEST_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_test.bpf.o"));
/// `SENSOR_PLANT_NO_BACKSTOP`: `lsm/socket_sendmsg` writes nothing.
static NO_BACKSTOP_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_backstop.bpf.o"));
/// `SENSOR_PLANT_NO_PENDING`: no pending mark, so a send that the check let
/// through as TCP and that reached another function goes unrecorded.
static NO_PENDING_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_pending.bpf.o"));
/// `SENSOR_PLANT_NO_NEXT_CHECK`: a send does not look for the mark of the
/// task's last send.
static NO_NEXT_CHECK_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_next_check.bpf.o"));
/// `SENSOR_PLANT_NO_MMSG`: no check at the entry of `____sys_sendmsg`.
static NO_MMSG_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_mmsg.bpf.o"));
/// `SENSOR_PLANT_ULP_IGNORED`: a TCP socket's upper-layer protocol is not
/// looked at.
static ULP_IGNORED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_ulp_ignored.bpf.o"));
/// `SENSOR_PLANT_NO_XDP`: the `AF_XDP` entries write nothing.
static NO_XDP_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_xdp.bpf.o"));

/// `tcfg[T_SLOW_SEND]` of the test build.
const T_SLOW_SEND: u32 = 5;
/// `tcfg[T_SLOW_MMSG]` of the test build.
const T_SLOW_MMSG: u32 = 6;

// Record kinds of the sensor.
const K_TCP: u16 = 64;
const K_INET_CONNECT: u16 = 66;
const K_SEND_UNHOOKED: u16 = 93;

/// The bytes each run writes on the socket under test.
const LEN: usize = 7777;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_send_backstop"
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
    assert!(fd >= 0, "a descriptor: {}", std::io::Error::last_os_error());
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

fn fresh_dir(p: &str) {
    match std::fs::remove_dir_all(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("remove {p}: {e}"),
    }
    std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("mkdir {p}: {e}"));
}

fn dev(p: &str) -> u64 {
    std::fs::symlink_metadata(p)
        .unwrap_or_else(|e| panic!("stat {p}: {e}"))
        .dev()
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
    st.stx_mnt_id
}

/// Loads `/etc/guest/NAME.ko`, which the staging script put there.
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

/// Brings the guest's loopback interface up: it boots down.
fn lo_up() {
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) });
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
        ifr.ifr_ifru.ifru_flags |= 1;
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            0
        );
    }
}

/// A device number `policy` grants read and write, as `playpen run` grants
/// a standard stream that is a device node (`observed::Held`); 0 for none.
static GRANTED_DEVICE: AtomicU64 = AtomicU64::new(0);
/// Whether `policy` grants `anon_inodefs`, as `observed-native` does
/// (`observed::anonymous_grant`): the run's own eventfds.
static GRANT_ANON: AtomicBool = AtomicBool::new(false);

/// The test's `P_authorized`: `/` a host tree by its mount (read and run),
/// `/out` the run's (every right); the network authority approves nothing,
/// and loopback in the test's network namespace (the runs' too) is theirs.
fn policy() -> Judge {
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
    if GRANT_ANON.load(Ordering::SeqCst) {
        let anon = observed::anonymous_grant().unwrap_or_else(|e| panic!("{e}"));
        places.push((
            Place {
                path: PathBuf::from("anon_inodefs"),
                kind: anon.kind,
                access: anon.access,
            },
            anon.identity,
        ));
    }
    let granted = GRANTED_DEVICE.load(Ordering::SeqCst);
    if granted != 0 {
        places.push((
            Place {
                path: PathBuf::from("/dev"),
                kind: PlaceKind::Devices,
                access: Access::READ_WRITE,
            },
            Identity::Device(granted),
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
    let netns = std::fs::metadata("/proc/self/ns/net")
        .expect("stat the network namespace")
        .ino();
    let network =
        Network::new(Approval::new(Vec::new(), None), netns, None).expect("a network authority");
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

// ---- runs ----

/// A workload: runs in the forked root of a run, after its release, and
/// returns its exit status. It must not allocate: it is a child of a
/// threaded process. Every descriptor above 2 is closed before it runs.
type Work = Box<dyn FnOnce() -> i32>;

/// One observed run.
struct Observed {
    status: i32,
    events: Vec<SensorRecord>,
    verdict: Verdict,
}

impl Observed {
    fn of(&self, kind: u16) -> Vec<&SensorRecord> {
        self.events.iter().filter(|e| e.kind == kind).collect()
    }

    fn unhooked(&self) -> Vec<String> {
        self.verdict
            .reasons
            .iter()
            .filter_map(|r| match r {
                Reason::UnhookedSend(p) => Some(p.clone()),
                _ => None,
            })
            .collect()
    }

    fn exit(&self) -> i32 {
        if libc::WIFEXITED(self.status) {
            libc::WEXITSTATUS(self.status)
        } else {
            -1
        }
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
    (
        pid,
        owned(i32::try_from(pidfd).expect("descriptor")),
        owned(go_w),
    )
}

/// Holds each run's release for `PLAYPEN_TEST_HOLD_RELEASE_MS` (read when
/// the test is built; the guest has no host environment): a slow sensor
/// load under host load, between the test's connect and the run's send.
/// Unset, no hold.
fn hold_release() {
    if let Some(ms) = option_env!("PLAYPEN_TEST_HOLD_RELEASE_MS") {
        let ms: u64 = ms
            .parse()
            .expect("PLAYPEN_TEST_HOLD_RELEASE_MS: milliseconds");
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// Loads `object`, runs `work` as one run (after `setup` on the sensor and
/// the root's PID), closes it at its fence and evaluates its journal.
fn observe(
    object: &[u8],
    name: &str,
    setup: &dyn Fn(&mut Sensor, libc::pid_t),
    work: Work,
) -> Observed {
    let pins = PathBuf::from(format!("/sys/fs/bpf/playpen-backstop-{name}"));
    let mut sensor = Sensor::load_object(object, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let dir = PathBuf::from(format!("/out/backstop-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/backstop-{name}"));
    std::fs::create_dir(&logs).expect("make the status log's directory");
    let status = logs.join("status.log");
    let journals = Journals::start(journal::Config::new(dir.clone(), status.clone()))
        .unwrap_or_else(|e| panic!("start the journals: {e}"));
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let mut col =
        Collector::new(sensor.epoch(), journals, Config::default(), &misses).expect("collector");
    let (pid, pidfd, go) = park(work);
    setup(&mut sensor, pid);
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let slot = 1;
    let enrolled = origins
        .enroll(slot, pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll {name}: {e}"));
    let id = RunId((sensor.epoch() & 0xffff_0000) | slot);
    col.register(
        slot,
        id,
        Role::Run,
        enrolled.origin().pidfs,
        enrolled.counters(),
        &mut src,
        Instant::now(),
    )
    .unwrap_or_else(|e| panic!("register {name}: {e}"));
    hold_release();
    assert_eq!(nix::unistd::write(&go, b"g").expect("release"), 1);
    let end = Instant::now() + Duration::from_secs(90);
    let st = loop {
        col.poll(&mut src, Instant::now());
        let mut st = 0;
        // SAFETY: reaping our own child without blocking.
        if unsafe { libc::waitpid(pid, &raw mut st, libc::WNOHANG) } == pid {
            break st;
        }
        assert!(Instant::now() < end, "{name}: the root did not exit");
        std::thread::sleep(Duration::from_millis(1));
    };
    drop(go);
    col.end(slot).unwrap_or_else(|e| panic!("end {name}: {e}"));
    let closure = loop {
        match col.close(slot, &mut src, Instant::now()) {
            Ok(closure) => break closure,
            Err(CollectError::Live { .. }) => {}
            Err(e) => panic!("close {name}: {e}"),
        }
        assert!(Instant::now() < end, "{name}: live count not 0");
        col.poll(&mut src, Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    };
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release {name}: {e}"));
    show(&format!("{name}: status {st:#x}; {closure:?}"));
    col.finish().expect("finish");
    let verdict = evaluate(&dir, &status, &[id], |_| Some(policy()))
        .into_iter()
        .find(|v| v.run == id)
        .unwrap_or_else(|| panic!("{name}: no verdict"));
    let scan = journal::read_journal(&dir.join(format!("run-{id}.journal")), id)
        .unwrap_or_else(|e| panic!("read {name}: {e}"));
    let events: Vec<SensorRecord> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .map(|r| SensorRecord::decode(&r.payload).expect("an event decodes"))
        .collect();
    show(&format!("{name}: {}", verdict.render().trim_end()));
    for e in &events {
        show(&format!(
            "  {name} kind {} ret {} dev {:#x} ino {} mode {:o} a1 {:#x} a2 {:#x} a3 {:#x} flags {:#x} pid {}",
            e.kind, e.ret, e.dev, e.ino, e.mode, e.a1, e.a2, e.a3, e.flags, e.pid
        ));
    }
    Observed {
        status: st,
        events,
        verdict,
    }
}

fn no_setup(_: &mut Sensor, _: libc::pid_t) {}

// ---- sockets and listeners ----

const SIN_LEN: libc::socklen_t = 16;

fn sockaddr_in(addr: std::net::SocketAddrV4) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET"),
        sin_port: addr.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*addr.ip()).to_be(),
        },
        sin_zero: [0; 8],
    }
}

fn sockaddr_un(path: &str) -> (libc::sockaddr_un, libc::socklen_t) {
    // SAFETY: sockaddr_un is plain data.
    let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    a.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).expect("AF_UNIX");
    for (d, b) in a.sun_path.iter_mut().zip(path.as_bytes()) {
        *d = b.cast_signed();
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + path.len() + 1;
    (a, libc::socklen_t::try_from(len).expect("a short address"))
}

/// A loopback TCP listener and its address.
fn tcp_listener() -> (std::net::TcpListener, std::net::SocketAddrV4) {
    lo_up();
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    let std::net::SocketAddr::V4(at) = l.local_addr().expect("the listener's address") else {
        panic!("the listener's address is not IPv4");
    };
    (l, at)
}

/// A thread that accepts connections on a listener and reads each, with no
/// window of time: it keeps the listener open and reads until
/// [`Receiver::bytes`] says every sender is gone, then reads each
/// connection to its end.
struct Receiver {
    over: std::sync::Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Vec<usize>>>,
}

impl Receiver {
    /// Call once every sender is gone (the run's tasks have all exited, and
    /// the test's copies of its sockets are closed). Returns the bytes each
    /// connection brought, each read to its end.
    fn bytes(mut self) -> Vec<usize> {
        self.over.store(true, Ordering::SeqCst);
        self.thread
            .take()
            .expect("the receiver's thread")
            .join()
            .expect("the receiver")
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.over.store(true, Ordering::SeqCst);
    }
}

/// Starts a [`Receiver`] on `l`.
fn receiver(l: std::net::TcpListener) -> Receiver {
    let over = std::sync::Arc::new(AtomicBool::new(false));
    let seen = std::sync::Arc::clone(&over);
    let thread = std::thread::spawn(move || {
        l.set_nonblocking(true).expect("nonblocking");
        let mut conns: Vec<(std::net::TcpStream, usize, bool)> = Vec::new();
        let mut buf = vec![0_u8; 65536];
        // A hang guard, not a window: it starts when every sender is gone,
        // so each connection should end at once.
        let mut stuck: Option<Instant> = None;
        loop {
            // Read before the sweep: a sweep that starts after the senders
            // are gone finds every connection they made.
            let over = seen.load(Ordering::SeqCst);
            while let Ok((s, _)) = l.accept() {
                s.set_nonblocking(true).expect("nonblocking");
                conns.push((s, 0, false));
            }
            for (s, n, ended) in conns.iter_mut().filter(|c| !c.2) {
                loop {
                    match s.read(&mut buf) {
                        Ok(0) => *ended = true,
                        Ok(k) => {
                            *n += k;
                            continue;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(e) => {
                            show(&format!("receiver: {e} after {n} bytes"));
                            *ended = true;
                        }
                    }
                    break;
                }
            }
            if over && conns.iter().all(|c| c.2) {
                break;
            }
            if over {
                let since = *stuck.get_or_insert_with(Instant::now);
                if since.elapsed() > Duration::from_secs(90) {
                    show("receiver: a connection did not end 90 s after its senders");
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        conns.into_iter().map(|c| c.1).collect()
    });
    Receiver {
        over,
        thread: Some(thread),
    }
}

/// A connected TCP-family socket of `protocol` to `to`, made by the test
/// (outside every run); with `ktls`, given kernel TLS (AES-GCM-128 for TLS
/// 1.2, transmit side).
fn outside_socket(to: libc::sockaddr_in, protocol: i32, ktls: bool) -> OwnedFd {
    // SAFETY: socket calls on a live descriptor and plain-data values.
    unsafe {
        let s = owned(libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            protocol,
        ));
        assert_eq!(
            libc::connect(s.as_raw_fd(), (&raw const to).cast(), SIN_LEN),
            0,
            "connect: {}",
            std::io::Error::last_os_error()
        );
        if ktls {
            let ulp = c"tls";
            assert_eq!(
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_TCP,
                    libc::TCP_ULP,
                    ulp.as_ptr().cast(),
                    3
                ),
                0,
                "TCP_ULP tls: {}",
                std::io::Error::last_os_error()
            );
            let mut info: libc::tls12_crypto_info_aes_gcm_128 = std::mem::zeroed();
            info.info.version = libc::TLS_1_2_VERSION;
            info.info.cipher_type = libc::TLS_CIPHER_AES_GCM_128;
            let size = libc::socklen_t::try_from(std::mem::size_of_val(&info)).expect("size");
            assert_eq!(
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::SOL_TLS,
                    libc::TLS_TX,
                    (&raw const info).cast(),
                    size
                ),
                0,
                "TLS_TX: {}",
                std::io::Error::last_os_error()
            );
        }
        s
    }
}

/// Sends one byte and `fd` (`SCM_RIGHTS`) over the Unix socket `over`.
fn send_fd(over: i32, fd: i32) {
    let mut data = *b"x";
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0_u64; 4];
    // SAFETY: a message of one byte and one control message, in live buffers.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
        let cm = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cm).cmsg_level = libc::SOL_SOCKET;
        (*cm).cmsg_type = libc::SCM_RIGHTS;
        (*cm).cmsg_len = libc::CMSG_LEN(4) as usize;
        std::ptr::copy_nonoverlapping((&raw const fd).cast::<u8>(), libc::CMSG_DATA(cm), 4);
        let n = libc::sendmsg(over, &raw const msg, libc::MSG_NOSIGNAL);
        assert_eq!(
            n,
            1,
            "sendmsg SCM_RIGHTS: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// In a thread of the test, outside every run: accepts one connection on
/// `ul`, passes `sock` over it (`SCM_RIGHTS`), runs `then` on its own copy
/// of `sock`, and waits for the run to close the connection; returns what
/// `then` returned.
fn hand_over(
    ul: std::os::unix::net::UnixListener,
    sock: OwnedFd,
    then: impl FnOnce(i32) -> i32 + Send + 'static,
) -> std::thread::JoinHandle<i32> {
    std::thread::spawn(move || {
        ul.set_nonblocking(true).expect("nonblocking");
        let end = Instant::now() + Duration::from_secs(90);
        let mut cn = loop {
            match ul.accept() {
                Ok((cn, _)) => break cn,
                Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(1)),
                Err(e) => panic!("no connection to pass a socket over: {e}"),
            }
        };
        cn.set_nonblocking(false).expect("blocking");
        send_fd(cn.as_raw_fd(), sock.as_raw_fd());
        let r = then(sock.as_raw_fd());
        let mut b = [0_u8; 1];
        let _ = cn.read(&mut b);
        drop(sock);
        r
    })
}

/// In the run: connects to the Unix socket at `at`, receives one
/// descriptor over it (`SCM_RIGHTS`) and writes `LEN` bytes on it with one
/// `write`. Exit 0 when all were written; 90 to 92 name the step that
/// failed, 93 a short or failed write.
fn handed_work(at: (libc::sockaddr_un, libc::socklen_t)) -> Work {
    Box::new(move || {
        let buf = [b'h'; LEN];
        // SAFETY: socket calls on live descriptors and buffers.
        unsafe {
            let u = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if u < 0 || libc::connect(u, (&raw const at.0).cast(), at.1) != 0 {
                return 90;
            }
            let mut data = [0_u8; 1];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut cbuf = [0_u64; 4];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = 32;
            if libc::recvmsg(u, &raw mut msg, 0) != 1 {
                return 91;
            }
            let cm = libc::CMSG_FIRSTHDR(&raw const msg);
            if cm.is_null() || (*cm).cmsg_type != libc::SCM_RIGHTS {
                return 92;
            }
            let mut fd = -1_i32;
            std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cm), (&raw mut fd).cast::<u8>(), 4);
            // write, not send with flags: a kernel TLS or espintcp socket takes few.
            if libc::write(fd, buf.as_ptr().cast(), LEN) == LEN.cast_signed() {
                0
            } else {
                93
            }
        }
    })
}

/// One run on `object` that receives a socket the test made (protocol
/// `protocol`, with `ktls` kernel TLS) and writes `LEN` bytes on it; after
/// passing it, the test runs `then` on its own copy. Returns the run, what
/// `then` returned, and the bytes the listener got.
fn handed(
    object: &[u8],
    name: &str,
    protocol: i32,
    ktls: bool,
    setup: &dyn Fn(&mut Sensor, libc::pid_t),
    then: impl FnOnce(i32) -> i32 + Send + 'static,
) -> (Observed, i32, usize) {
    let (l, at) = tcp_listener();
    let rx = receiver(l);
    let dir = format!("/out/backstop-{name}-sock");
    fresh_dir(&dir);
    let path = format!("{dir}/s.sock");
    let ul = std::os::unix::net::UnixListener::bind(&path).expect("bind the Unix listener");
    let sock = outside_socket(sockaddr_in(at), protocol, ktls);
    let hand = hand_over(ul, sock, then);
    let o = observe(object, name, setup, handed_work(sockaddr_un(&path)));
    let r = hand.join().expect("the handing thread");
    let got: usize = rx.bytes().iter().sum();
    show(&format!(
        "{name}: exit {}; the listener got {got} bytes; K_TCP {}; K_SEND_UNHOOKED {}; then {r}",
        o.exit(),
        o.of(K_TCP).len(),
        o.of(K_SEND_UNHOOKED).len()
    ));
    (o, r, got)
}

fn nothing(_: i32) -> i32 {
    0
}

/// The run wrote all its bytes, the listener got them (and `extra` framing
/// bytes), and no `K_TCP` record covers any: the sensor's protocol hooks
/// did not see the send.
fn sent_unseen(name: &str, o: &Observed, got: usize, extra: usize) {
    assert_eq!(o.exit(), 0, "{name}: the run's write");
    assert_eq!(got, LEN + extra, "{name}: the listener's bytes");
    assert!(
        o.of(K_TCP).iter().all(|e| e.ret <= 0),
        "{name}: a K_TCP record covers the send"
    );
}

/// The released sensor makes the run incomplete, naming `protocol`, with
/// one `K_SEND_UNHOOKED` record of `LEN` bytes asked for on the socket.
fn backstopped(name: &str, o: &Observed, protocol: &str) {
    assert_eq!(
        o.verdict.class,
        Class::Incomplete,
        "{name}: {}",
        o.verdict.render()
    );
    assert_eq!(o.unhooked(), [protocol], "{name}: {}", o.verdict.render());
    let recs = o.of(K_SEND_UNHOOKED);
    assert_eq!(recs.len(), 1, "{name}: {recs:?}");
    assert_eq!(recs[0].ret, i64::try_from(LEN).expect("LEN"), "{name}");
    assert_eq!(
        recs[0].mode & 0o170_000,
        0o140_000,
        "{name}: the object is the socket"
    );
}

/// An MPTCP socket made outside the run and passed in with `SCM_RIGHTS`
/// (F1): seccomp saw no `socket()`, and its sends pass `mptcp_sendmsg`,
/// which the sensor does not hook. The released sensor reads the run
/// incomplete (`unhooked-send-mptcp`); without the backstop it reads clean
/// although the listener got every byte.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_handed_in_mptcp_socket_reads_incomplete_and_clean_without_the_backstop() {
    in_guest();
    let _turn = turn();
    let (o, _, got) = handed(SENSOR_OBJECT, "mptcp", 262, false, &no_setup, nothing);
    sent_unseen("mptcp", &o, got, 0);
    backstopped("mptcp", &o, "mptcp");
    let (p, _, got) = handed(
        NO_BACKSTOP_OBJECT,
        "mptcp-plant",
        262,
        false,
        &no_setup,
        nothing,
    );
    sent_unseen("mptcp-plant", &p, got, 0);
    assert_eq!(
        p.verdict.class,
        Class::Clean,
        "the plant: {}",
        p.verdict.render()
    );
    assert_eq!(p.of(K_SEND_UNHOOKED).len(), 0, "the plant wrote a record");
}

/// A TCP socket given kernel TLS outside the run and passed in (F1):
/// seccomp saw no `TCP_ULP`, and its sends pass `tls_sw_sendmsg`. The
/// released sensor reads the run incomplete (`unhooked-send-tcp-ulp-tls`);
/// without the backstop it reads clean although the listener got the
/// record (the bytes, a 5-byte header, an 8-byte nonce and a 16-byte tag).
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_handed_in_kernel_tls_socket_reads_incomplete_and_clean_without_the_backstop() {
    in_guest();
    let _turn = turn();
    load_module("gcm");
    load_module("tls");
    let (o, _, got) = handed(SENSOR_OBJECT, "ktls", 0, true, &no_setup, nothing);
    sent_unseen("ktls", &o, got, 29);
    backstopped("ktls", &o, "tcp-ulp-tls");
    let (p, _, got) = handed(
        NO_BACKSTOP_OBJECT,
        "ktls-plant",
        0,
        true,
        &no_setup,
        nothing,
    );
    sent_unseen("ktls-plant", &p, got, 29);
    assert_eq!(
        p.verdict.class,
        Class::Clean,
        "the plant: {}",
        p.verdict.render()
    );
}

/// The control: a plain TCP socket passed in the same way sends through
/// `tcp_sendmsg`. Its send is recorded with no connection of the run, so
/// the run reads incomplete for that (as before this bone), and the
/// backstop writes nothing.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_handed_in_plain_tcp_socket_is_recorded_and_not_backstopped() {
    in_guest();
    let _turn = turn();
    let (o, _, got) = handed(SENSOR_OBJECT, "tcp", 0, false, &no_setup, nothing);
    assert_eq!(o.exit(), 0);
    assert_eq!(got, LEN);
    let tcp = o.of(K_TCP);
    assert_eq!(tcp.len(), 1, "{tcp:?}");
    assert_eq!(tcp[0].ret, i64::try_from(LEN).expect("LEN"));
    assert_eq!(o.of(K_SEND_UNHOOKED).len(), 0, "a backstop record");
    assert!(o.unhooked().is_empty(), "{}", o.verdict.render());
    assert_eq!(o.verdict.class, Class::Incomplete, "{}", o.verdict.render());
}

/// A TCP socket passed in whose upper-layer protocol the test sets to
/// espintcp while the run's write is held (`T_SLOW_SEND`, about half a
/// second) between the sensor's check and the protocol's dispatch: the
/// check saw plain TCP, and the bytes went through `espintcp_sendmsg`
/// (with its 2-byte length prefix). The pending mark the check left is
/// found when the run's task is freed: the run reads incomplete
/// (`unhooked-send-tcp-unreached`). The test build without the mark
/// (`SENSOR_PLANT_NO_PENDING`) reads clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_protocol_changed_between_the_check_and_the_send_reads_incomplete() {
    in_guest();
    let _turn = turn();
    let slow = |s: &mut Sensor, pid: libc::pid_t| {
        let mut tcfg: Array<&mut aya::maps::MapData, u64> =
            Array::try_from(s.ebpf_mut().map_mut("tcfg").expect("the test build's tcfg"))
                .expect("tcfg");
        tcfg.set(T_SLOW_SEND, &u64::try_from(pid).expect("pid"), 0)
            .expect("set T_SLOW_SEND");
    };
    // After the hand-over the run writes at once; 150 ms later, inside the
    // held check, the test sets espintcp on its own copy of the socket.
    let espintcp = |fd: i32| {
        std::thread::sleep(Duration::from_millis(150));
        // SAFETY: a socket option on a live descriptor.
        let r = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_TCP,
                libc::TCP_ULP,
                c"espintcp".as_ptr().cast(),
                8,
            )
        };
        if r == 0 { 0 } else { errno() }
    };
    for (object, name, planted) in [
        (SENSOR_TEST_OBJECT, "race", false),
        (NO_PENDING_OBJECT, "race-plant", true),
    ] {
        let (o, set, got) = handed(object, name, 0, false, &slow, espintcp);
        assert_eq!(set, 0, "{name}: TCP_ULP espintcp");
        sent_unseen(name, &o, got, 2);
        if planted {
            assert_eq!(
                o.verdict.class,
                Class::Clean,
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(
                o.of(K_SEND_UNHOOKED).len(),
                0,
                "{name}: the plant wrote a record"
            );
        } else {
            assert_eq!(
                o.verdict.class,
                Class::Incomplete,
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(
                o.unhooked(),
                ["tcp-unreached"],
                "{name}: {}",
                o.verdict.render()
            );
            let recs = o.of(K_SEND_UNHOOKED);
            assert_eq!(recs.len(), 1, "{name}: {recs:?}");
            assert_eq!(
                recs[0].flags & SensorRecord::SEND_UNREACHED,
                SensorRecord::SEND_UNREACHED
            );
            assert_eq!(
                recs[0].a1,
                2 | 1 << 16 | 6 << 32,
                "{name}: inet, stream, TCP"
            );
            assert_eq!(
                recs[0].cgid, 0,
                "{name}: written at task_free, after the task's cgroups are released, so none is named"
            );
        }
    }
}

// ---- route netlink to a user peer (review th-s2lqjj of cr-oy7mo7) ----

/// The route netlink group the group case sends to (`RTNLGRP_LINK`).
const NL_GROUP: u32 = 1;

/// A route netlink socket of the test's, bound with the groups `groups`;
/// its port, which the kernel gave it.
fn nl_socket(groups: u32) -> (OwnedFd, u32) {
    // SAFETY: socket calls on a descriptor owned below and plain data.
    unsafe {
        let s = owned(libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        ));
        let mut a: libc::sockaddr_nl = std::mem::zeroed();
        a.nl_family = libc::sa_family_t::try_from(libc::AF_NETLINK).expect("AF_NETLINK");
        a.nl_groups = groups;
        let len = libc::socklen_t::try_from(std::mem::size_of_val(&a)).expect("short");
        assert_eq!(
            libc::bind(s.as_raw_fd(), (&raw const a).cast(), len),
            0,
            "bind a route netlink socket: {}",
            std::io::Error::last_os_error()
        );
        let mut got: libc::sockaddr_nl = std::mem::zeroed();
        let mut gl = len;
        assert_eq!(
            libc::getsockname(s.as_raw_fd(), (&raw mut got).cast(), &raw mut gl),
            0
        );
        (s, got.nl_pid)
    }
}

/// Connects the route netlink socket `fd` to `port` and the group
/// `group` (a number, 0 for none); 0 or the errno.
fn nl_connect(fd: i32, port: u32, group: u32) -> i32 {
    // SAFETY: connect with a live sockaddr_nl.
    unsafe {
        let mut a: libc::sockaddr_nl = std::mem::zeroed();
        a.nl_family = libc::sa_family_t::try_from(libc::AF_NETLINK).expect("AF_NETLINK");
        a.nl_pid = port;
        a.nl_groups = if group == 0 { 0 } else { 1 << (group - 1) };
        let len = libc::socklen_t::try_from(std::mem::size_of_val(&a)).expect("short");
        if libc::connect(fd, (&raw const a).cast(), len) == 0 {
            0
        } else {
            errno()
        }
    }
}

/// The run's bytes the test's route netlink socket `peer` holds: the sum of
/// its messages of `LEN` bytes of the run's (`h`), read without waiting.
fn nl_received(peer: &OwnedFd) -> usize {
    let mut buf = vec![0_u8; 2 * LEN];
    let mut got = 0;
    loop {
        // SAFETY: a receive into a live buffer of its length.
        let n = unsafe {
            libc::recv(
                peer.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        let Ok(n) = usize::try_from(n) else {
            break;
        };
        if n == LEN && buf[..n].iter().all(|&b| b == b'h') {
            got += n;
        }
    }
    got
}

/// One run on `object` that receives a route netlink socket the test made,
/// connected first to the test's peer (`to_peer`), to the group
/// [`NL_GROUP`] (`to_group`), or to neither, and writes `LEN` bytes on it;
/// after passing it, the test runs `then` on its own copy with its peer's
/// port. The peer is in the group when `to_group` or `subscribed`. Returns
/// the run, what `then` returned, and the bytes the peer got.
fn handed_nl(
    object: &[u8],
    name: &str,
    to_peer: bool,
    to_group: bool,
    subscribed: bool,
    setup: &dyn Fn(&mut Sensor, libc::pid_t),
    then: impl FnOnce(i32, u32) -> i32 + Send + 'static,
) -> (Observed, i32, usize) {
    let (peer, port) = nl_socket(if to_group || subscribed {
        1 << (NL_GROUP - 1)
    } else {
        0
    });
    let (sock, _) = nl_socket(0);
    let set = nl_connect(
        sock.as_raw_fd(),
        if to_peer { port } else { 0 },
        if to_group { NL_GROUP } else { 0 },
    );
    assert_eq!(set, 0, "{name}: connect the route netlink socket");
    let dir = format!("/out/backstop-{name}-sock");
    fresh_dir(&dir);
    let path = format!("{dir}/s.sock");
    let ul = std::os::unix::net::UnixListener::bind(&path).expect("bind the Unix listener");
    let hand = hand_over(ul, sock, move |fd| then(fd, port));
    let o = observe(object, name, setup, handed_work(sockaddr_un(&path)));
    let r = hand.join().expect("the handing thread");
    let got = nl_received(&peer);
    show(&format!(
        "{name}: exit {}; the peer got {got} bytes; K_SEND_UNHOOKED {}; then {r}",
        o.exit(),
        o.of(K_SEND_UNHOOKED).len()
    ));
    (o, r, got)
}

/// A route netlink socket connected outside the run to a user peer (the
/// test's socket, by its port) or to a group, and passed in: the kernel
/// does not check the sender again at a send to a connected destination,
/// so the run's write reaches the peer, through no hooked function. The
/// released sensor reads the run incomplete (`unhooked-send-netlink-0`),
/// one record naming the port or the group; without the backstop it reads
/// clean although the peer got the bytes.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_handed_in_route_netlink_socket_connected_to_a_peer_or_group_reads_incomplete() {
    in_guest();
    let _turn = turn();
    for (to_peer, to_group, what) in [(true, false, "peer"), (false, true, "group")] {
        for (object, planted) in [(SENSOR_OBJECT, false), (NO_BACKSTOP_OBJECT, true)] {
            let name = format!("nl-{what}{}", if planted { "-plant" } else { "" });
            let (o, _, got) =
                handed_nl(object, &name, to_peer, to_group, false, &no_setup, |_, _| 0);
            assert_eq!(o.exit(), 0, "{name}: the run's write");
            assert_eq!(got, LEN, "{name}: the peer's bytes");
            let recs = o.of(K_SEND_UNHOOKED);
            if planted {
                assert_eq!(
                    o.verdict.class,
                    Class::Clean,
                    "{name}: {}",
                    o.verdict.render()
                );
                assert_eq!(recs.len(), 0, "{name}: the plant wrote a record");
                continue;
            }
            assert_eq!(
                o.verdict.class,
                Class::Incomplete,
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(
                o.unhooked(),
                ["netlink-0"],
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(recs.len(), 1, "{name}: {recs:?}");
            assert_eq!(recs[0].ret, i64::try_from(LEN).expect("LEN"), "{name}");
            if to_group {
                assert_eq!((recs[0].a2, recs[0].a3), (0, u64::from(NL_GROUP)), "{name}");
            } else {
                assert_ne!(recs[0].a2, 0, "{name}: the record names the peer's port");
            }
        }
    }
}

/// A route netlink socket passed in unconnected, which the test connects to
/// its peer, or to the group [`NL_GROUP`], while the run's write is held
/// (`T_SLOW_SEND`) between the sensor's check and the send: the check saw
/// the kernel as the destination, and the bytes went to the peer. The entry
/// of `netlink_unicast` (to the peer's port) or of `netlink_broadcast` (to
/// the group, before the kernel's copy at port 0) finds the task's mark and
/// records the send (`unhooked-send-netlink-0-unreached`). The test build
/// without the mark (`SENSOR_PLANT_NO_PENDING`) reads it clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_route_netlink_socket_connected_between_the_check_and_the_send_reads_incomplete() {
    in_guest();
    let _turn = turn();
    let slow = |s: &mut Sensor, pid: libc::pid_t| {
        let mut tcfg: Array<&mut aya::maps::MapData, u64> =
            Array::try_from(s.ebpf_mut().map_mut("tcfg").expect("the test build's tcfg"))
                .expect("tcfg");
        tcfg.set(T_SLOW_SEND, &u64::try_from(pid).expect("pid"), 0)
            .expect("set T_SLOW_SEND");
    };
    for (object, name, planted, group) in [
        (SENSOR_TEST_OBJECT, "nl-race", false, false),
        (NO_PENDING_OBJECT, "nl-race-plant", true, false),
        (SENSOR_TEST_OBJECT, "nl-race-group", false, true),
        (NO_PENDING_OBJECT, "nl-race-group-plant", true, true),
    ] {
        let connect_late = move |fd: i32, port: u32| {
            std::thread::sleep(Duration::from_millis(150));
            if group {
                nl_connect(fd, 0, NL_GROUP)
            } else {
                nl_connect(fd, port, 0)
            }
        };
        let (o, set, got) = handed_nl(object, name, false, false, group, &slow, connect_late);
        assert_eq!(set, 0, "{name}: connect the route netlink socket");
        assert_eq!(o.exit(), 0, "{name}: the run's write");
        assert_eq!(got, LEN, "{name}: the peer's bytes");
        let recs = o.of(K_SEND_UNHOOKED);
        if planted {
            assert_eq!(
                o.verdict.class,
                Class::Clean,
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(recs.len(), 0, "{name}: the plant wrote a record");
        } else {
            assert_eq!(
                o.verdict.class,
                Class::Incomplete,
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(
                o.unhooked(),
                ["netlink-0-unreached"],
                "{name}: {}",
                o.verdict.render()
            );
            assert_eq!(recs.len(), 1, "{name}: {recs:?}");
            assert_eq!(
                recs[0].flags & SensorRecord::SEND_UNREACHED,
                SensorRecord::SEND_UNREACHED
            );
            if group {
                assert_eq!((recs[0].a2, recs[0].a3), (0, u64::from(NL_GROUP)), "{name}");
            } else {
                assert_ne!(recs[0].a2, 0, "{name}: the record names the peer's port");
            }
        }
    }
}

// ---- a host that makes TCP sockets MPTCP (F2) ----

/// Loads and attaches, with the bpf system call, an
/// `fmod_ret/update_socket_protocol` program that answers `IPPROTO_MPTCP`
/// (262) for an `AF_INET` or `AF_INET6` stream socket of protocol 0 or TCP:
/// what the kernel's `mptcpify` selftest does, the documented way a host
/// makes its TCP sockets MPTCP without changing programs. Returns the
/// program and its link; closing both detaches. From the Mythos review of
/// bn-31ov (its probe `mptcpify`).
fn mptcpify() -> (OwnedFd, OwnedFd) {
    let btf = aya::Btf::from_sys_fs().expect("the kernel's BTF");
    let id = btf
        .id_by_type_name_kind("update_socket_protocol", aya_obj::btf::BtfKind::Func)
        .expect("update_socket_protocol in the kernel's BTF");
    let insn = |code: u8, dst: u8, src: u8, off: i16, imm: i32| -> [u8; 8] {
        let mut b = [0_u8; 8];
        b[0] = code;
        b[1] = (src << 4) | dst;
        b[2..4].copy_from_slice(&off.to_le_bytes());
        b[4..].copy_from_slice(&imm.to_le_bytes());
        b
    };
    let prog: Vec<u8> = [
        insn(0x79, 2, 1, 0, 0),   // r2 = family
        insn(0x79, 3, 1, 8, 0),   // r3 = type
        insn(0x79, 0, 1, 16, 0),  // r0 = protocol
        insn(0x54, 3, 0, 0, 0xf), // w3 &= SOCK_TYPE_MASK
        insn(0x56, 3, 0, 5, 1),   // if w3 != SOCK_STREAM goto exit
        insn(0x16, 2, 0, 1, 2),   // if w2 == AF_INET goto +1
        insn(0x56, 2, 0, 3, 10),  // if w2 != AF_INET6 goto exit
        insn(0x16, 0, 0, 1, 0),   // if w0 == 0 goto +1
        insn(0x56, 0, 0, 1, 6),   // if w0 != IPPROTO_TCP goto exit
        insn(0xb7, 0, 0, 0, 262), // r0 = IPPROTO_MPTCP
        insn(0x95, 0, 0, 0, 0),   // exit
    ]
    .concat();
    let license = c"GPL";
    let mut log = vec![0_u8; 65536];
    // union bpf_attr for BPF_PROG_LOAD, its first 152 bytes, by offset.
    let mut attr = [0_u8; 152];
    let put32 =
        |a: &mut [u8], off: usize, v: u32| a[off..off + 4].copy_from_slice(&v.to_ne_bytes());
    let put64 =
        |a: &mut [u8], off: usize, v: u64| a[off..off + 8].copy_from_slice(&v.to_ne_bytes());
    put32(&mut attr, 0, 26); // BPF_PROG_TYPE_TRACING
    put32(&mut attr, 4, 11);
    put64(&mut attr, 8, prog.as_ptr() as u64);
    put64(&mut attr, 16, license.as_ptr() as u64);
    put32(&mut attr, 24, 1);
    put32(&mut attr, 28, 65536);
    put64(&mut attr, 32, log.as_mut_ptr() as u64);
    put32(&mut attr, 68, 26); // BPF_MODIFY_RETURN
    put32(&mut attr, 108, id);
    // SAFETY: BPF_PROG_LOAD (5) with a live attribute block.
    let fd = unsafe { libc::syscall(libc::SYS_bpf, 5, attr.as_mut_ptr(), 152_u32) };
    let text = String::from_utf8_lossy(&log);
    assert!(
        fd >= 0,
        "load the program: {}; the verifier said: {}",
        std::io::Error::last_os_error(),
        text.trim_end_matches('\0')
    );
    let prog_fd = owned(i32::try_from(fd).expect("descriptor"));
    // BPF_RAW_TRACEPOINT_OPEN's attribute: a null name, then the program.
    let mut open = [0_u8; 24];
    put32(&mut open, 8, prog_fd.as_raw_fd().cast_unsigned());
    // SAFETY: BPF_RAW_TRACEPOINT_OPEN (17) attaches a tracing program.
    let link = unsafe { libc::syscall(libc::SYS_bpf, 17, open.as_mut_ptr(), 24_u32) };
    assert!(
        link >= 0,
        "attach the program: {}",
        std::io::Error::last_os_error()
    );
    (prog_fd, owned(i32::try_from(link).expect("descriptor")))
}

/// In the run: `socket(AF_INET, SOCK_STREAM, 0)`, connect to `to`, and one
/// `send` of `LEN` bytes. Exit status bits: 1 the socket's `SO_PROTOCOL`
/// is MPTCP (262), 2 every byte was sent; 90 and 91 the socket or the
/// connect failed.
fn own_tcp_work(to: libc::sockaddr_in) -> Work {
    Box::new(move || {
        let buf = [b'r'; LEN];
        let mut status = 0;
        // SAFETY: socket calls on a live descriptor and buffers.
        unsafe {
            let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return 90;
            }
            let mut proto: libc::c_int = 0;
            let mut len: libc::socklen_t = 4;
            libc::getsockopt(
                s,
                libc::SOL_SOCKET,
                libc::SO_PROTOCOL,
                (&raw mut proto).cast(),
                &raw mut len,
            );
            if proto == 262 {
                status |= 1;
            }
            if libc::connect(s, (&raw const to).cast(), SIN_LEN) != 0 {
                return 91;
            }
            if libc::send(s, buf.as_ptr().cast(), LEN, libc::MSG_NOSIGNAL) == LEN.cast_signed() {
                status |= 2;
            }
        }
        status
    })
}

/// On a host whose program on `update_socket_protocol` makes the run's
/// `socket(AF_INET, SOCK_STREAM, 0)` an MPTCP socket (F2), the run's send
/// passes no hooked function: the released sensor reads the run incomplete
/// (`unhooked-send-mptcp`), and without the backstop it reads clean
/// although the listener got every byte.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_host_that_makes_tcp_sockets_mptcp_reads_incomplete_and_clean_without_the_backstop() {
    in_guest();
    let _turn = turn();
    let rewrite = mptcpify();
    for (object, name, planted) in [
        (SENSOR_OBJECT, "mptcpify", false),
        (NO_BACKSTOP_OBJECT, "mptcpify-plant", true),
    ] {
        let (l, at) = tcp_listener();
        let rx = receiver(l);
        let o = observe(object, name, &no_setup, own_tcp_work(sockaddr_in(at)));
        let got: usize = rx.bytes().iter().sum();
        show(&format!(
            "{name}: exit {}; the listener got {got} bytes",
            o.exit()
        ));
        assert_eq!(o.exit(), 3, "{name}: an MPTCP socket that sent every byte");
        assert_eq!(got, LEN, "{name}");
        assert_eq!(
            o.of(K_INET_CONNECT).len(),
            1,
            "{name}: the connect is recorded"
        );
        assert!(o.of(K_TCP).is_empty(), "{name}: no K_TCP record");
        if planted {
            assert_eq!(
                o.verdict.class,
                Class::Clean,
                "{name}: {}",
                o.verdict.render()
            );
        } else {
            backstopped(name, &o, "mptcp");
        }
    }
    drop(rewrite);
}

// ---- the hooked sends stay clean ----

/// `io_uring` by hand: one ring of 8 entries, one operation at a time.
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
const IORING_OP_SEND: u8 = 26;
const IOSQE_ASYNC: u8 = 1 << 4;

/// The `T` at byte `off` of a mapping the kernel laid out (its offsets
/// keep each field aligned).
fn at<T>(base: *mut libc::c_void, off: usize) -> *mut T {
    base.wrapping_byte_add(off).cast::<T>()
}

impl Ring {
    /// Sets the ring up and maps it, without allocating; `None` on failure.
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
            *at::<u64>(sqe, 8) = if op == IORING_OP_WRITE { u64::MAX } else { 0 };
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

/// In the run, on its own sockets: a loopback TCP connection to `tcp`, sent
/// on by write, writev, send, sendmsg, sendfile from `file`, splice from a
/// pipe, `io_uring` send (inline and in a worker) and `io_uring` write; one
/// datagram each to the UDP receivers `udp4` and `udp6`; a Unix stream and
/// a Unix datagram pair; a route netlink request; and a `sendmmsg` of three
/// messages with one address each on the TCP connection and to `udp4`,
/// whose later two the kernel sends past the LSM hook. Exit 0 when every
/// step sent its bytes, else 1 plus the number of the first step that did
/// not (0 to 15, in that order); 255 when the TCP connection failed.
#[expect(
    clippy::too_many_lines,
    reason = "one step per way of sending, in the order the exit status counts them"
)]
fn hooked_work(
    tcp: libc::sockaddr_in,
    udp4: libc::sockaddr_in,
    udp6: libc::sockaddr_in6,
    file: CString,
) -> Work {
    Box::new(move || {
        let buf = [b'k'; 100];
        let mut failed = 0_i32;
        let mut ok = |i: i32, r: isize| {
            if r != 100 && failed == 0 {
                failed = i + 1;
            }
        };
        // SAFETY: socket and file calls on live descriptors and buffers.
        unsafe {
            let t = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if t < 0 || libc::connect(t, (&raw const tcp).cast(), SIN_LEN) != 0 {
                return 255;
            }
            let mut iov = libc::iovec {
                iov_base: buf.as_ptr().cast_mut().cast(),
                iov_len: 100,
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            ok(0, libc::write(t, buf.as_ptr().cast(), 100));
            ok(1, libc::writev(t, &raw const iov, 1));
            ok(
                2,
                libc::send(t, buf.as_ptr().cast(), 100, libc::MSG_NOSIGNAL),
            );
            ok(3, libc::sendmsg(t, &raw const msg, libc::MSG_NOSIGNAL));
            let f = libc::open(file.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            let mut off: libc::off_t = 0;
            ok(4, libc::sendfile(t, f, &raw mut off, 100));
            let mut p = [-1_i32; 2];
            let null = std::ptr::null_mut::<libc::loff_t>();
            ok(
                5,
                if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) == 0
                    && libc::write(p[1], buf.as_ptr().cast(), 100) == 100
                {
                    libc::splice(p[0], null, t, null, 100, 0)
                } else {
                    -1
                },
            );
            match Ring::new() {
                Some(ring) => {
                    ok(6, ring.one(IORING_OP_SEND, 0, t, &buf) as isize);
                    ok(7, ring.one(IORING_OP_SEND, IOSQE_ASYNC, t, &buf) as isize);
                    ok(8, ring.one(IORING_OP_WRITE, 0, t, &buf) as isize);
                }
                None => ok(6, -1),
            }
            let u = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            ok(
                9,
                libc::sendto(
                    u,
                    buf.as_ptr().cast(),
                    100,
                    0,
                    (&raw const udp4).cast(),
                    SIN_LEN,
                ),
            );
            let u6 = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            let l6 = libc::socklen_t::try_from(std::mem::size_of_val(&udp6)).unwrap_or(0);
            ok(
                10,
                libc::sendto(
                    u6,
                    buf.as_ptr().cast(),
                    100,
                    0,
                    (&raw const udp6).cast(),
                    l6,
                ),
            );
            let mut sv = [-1_i32; 2];
            let pair = |ty: i32, sv: &mut [i32; 2]| {
                libc::socketpair(libc::AF_UNIX, ty | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) == 0
            };
            ok(
                11,
                if pair(libc::SOCK_STREAM, &mut sv) {
                    libc::write(sv[0], buf.as_ptr().cast(), 100)
                } else {
                    -1
                },
            );
            ok(
                12,
                if pair(libc::SOCK_DGRAM, &mut sv) {
                    libc::send(sv[0], buf.as_ptr().cast(), 100, 0)
                } else {
                    -1
                },
            );
            let nl = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0);
            // struct nlmsghdr (16 bytes) and struct rtgenmsg: RTM_GETLINK,
            // NLM_F_REQUEST | NLM_F_DUMP.
            let mut req = [0_u8; 20];
            req[0] = 20;
            req[4] = 18;
            req[6] = 0x01;
            req[7] = 0x03;
            let asked = libc::send(nl, req.as_ptr().cast(), 20, 0) == 20;
            ok(13, if asked { 100 } else { -1 });
            let three = |fd: i32, to: &libc::sockaddr_in| {
                let mut iov = [libc::iovec {
                    iov_base: buf.as_ptr().cast_mut().cast(),
                    iov_len: 100,
                }; 3];
                let mut mm: [libc::mmsghdr; 3] = std::mem::zeroed();
                for (m, v) in mm.iter_mut().zip(iov.iter_mut()) {
                    m.msg_hdr.msg_name = std::ptr::from_ref(to).cast_mut().cast();
                    m.msg_hdr.msg_namelen = SIN_LEN;
                    m.msg_hdr.msg_iov = v;
                    m.msg_hdr.msg_iovlen = 1;
                }
                if libc::sendmmsg(fd, mm.as_mut_ptr(), 3, libc::MSG_NOSIGNAL) == 3 {
                    100
                } else {
                    -1
                }
            };
            ok(14, three(t, &tcp));
            ok(15, three(u, &udp4));
        }
        failed
    })
}

/// A run that sends on its own TCP, UDP and Unix sockets by every path the
/// spike measured, and by `sendmmsg` with a repeated address, and asks route
/// netlink: the backstop writes no record for a send a hooked function
/// records, and none for route netlink. Until bn-3r89 the run read clean;
/// its `io_uring` sends and write now make it incomplete for that use
/// alone (the ring made, mapped, submitted on, and its mapping removed at
/// the run's exit), since no `io_uring` read or write reaches a hook, and
/// for nothing else.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn hooked_sends_by_every_path_take_no_backstop_record() {
    in_guest();
    let _turn = turn();
    let (l, at) = tcp_listener();
    let rx = receiver(l);
    let u4 = std::net::UdpSocket::bind("127.0.0.1:0").expect("a UDP receiver");
    let std::net::SocketAddr::V4(a4) = u4.local_addr().expect("its address") else {
        panic!("not IPv4");
    };
    let u6 = std::net::UdpSocket::bind("[::1]:0").expect("an IPv6 UDP receiver");
    let p6 = u6.local_addr().expect("its address").port();
    // SAFETY: plain data.
    let mut a6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    a6.sin6_family = libc::sa_family_t::try_from(libc::AF_INET6).expect("AF_INET6");
    a6.sin6_port = p6.to_be();
    a6.sin6_addr.s6_addr = std::net::Ipv6Addr::LOCALHOST.octets();
    fresh_dir("/out/backstop-hooked-src");
    std::fs::write("/out/backstop-hooked-src/f", [b'f'; 100]).expect("the sendfile source");
    let o = observe(
        SENSOR_OBJECT,
        "hooked",
        &no_setup,
        hooked_work(
            sockaddr_in(at),
            sockaddr_in(a4),
            a6,
            c("/out/backstop-hooked-src/f"),
        ),
    );
    let got: usize = rx.bytes().iter().sum();
    show(&format!(
        "hooked: exit {}; the TCP listener got {got} bytes",
        o.exit()
    ));
    assert_eq!(
        o.exit(),
        0,
        "every step sent its bytes (else 1 + the first that did not)"
    );
    assert_eq!(got, 1200, "twelve TCP sends of 100 bytes");
    assert!(o.of(K_SEND_UNHOOKED).is_empty(), "no backstop record");
    assert_eq!(o.of(K_TCP).iter().filter(|e| e.ret == 100).count(), 12);
    assert_eq!(o.verdict.class, Class::Incomplete, "{}", o.verdict.render());
    let mut why: Vec<String> = o.verdict.reasons.iter().map(ToString::to_string).collect();
    why.sort();
    assert_eq!(
        why,
        [
            "unhooked-io-uring-made",
            "unhooked-io-uring-mapped",
            "unhooked-io-uring-submitted",
            "unhooked-io-uring-unmapped"
        ],
        "{}",
        o.verdict.render()
    );
    assert!(o.verdict.findings.is_empty(), "{}", o.verdict.render());
}

// ---- the Mythos review of bn-sfo4: F1, F2, F3, F5 ----

/// The loopback port of the listener a run connects to on its own, set
/// before the fork.
static TO_PORT: AtomicU16 = AtomicU16::new(0);

fn to_listener() -> libc::sockaddr_in {
    sockaddr_in(std::net::SocketAddrV4::new(
        std::net::Ipv4Addr::LOCALHOST,
        TO_PORT.load(Ordering::SeqCst),
    ))
}

/// Sets the test build's knob `k` to the run's root.
fn set_knob(s: &mut Sensor, k: u32, pid: libc::pid_t) {
    let mut tcfg: Array<&mut aya::maps::MapData, u64> =
        Array::try_from(s.ebpf_mut().map_mut("tcfg").expect("the test build's tcfg"))
            .expect("tcfg");
    tcfg.set(k, &u64::try_from(pid).expect("pid"), 0)
        .expect("set the knob");
}

/// After 150 ms, sets espintcp on `fd` (inside a held check); 0 or the
/// error number.
fn espintcp_later(fd: i32) -> i32 {
    std::thread::sleep(Duration::from_millis(150));
    // SAFETY: a socket option on a live descriptor.
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_ULP,
            c"espintcp".as_ptr().cast(),
            8,
        )
    };
    if r == 0 { 0 } else { errno() }
}

/// In the run: receives one descriptor over the Unix socket at `at`
/// (`SCM_RIGHTS`) and runs `op` on it. 90 to 92 name the step of the
/// receive that failed; else `op`'s status.
fn handed_op_work(at: (libc::sockaddr_un, libc::socklen_t), op: fn(i32) -> i32) -> Work {
    Box::new(move || {
        // SAFETY: socket calls on live descriptors and buffers.
        unsafe {
            let u = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if u < 0 || libc::connect(u, (&raw const at.0).cast(), at.1) != 0 {
                return 90;
            }
            let mut data = [0_u8; 1];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut cbuf = [0_u64; 4];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = 32;
            if libc::recvmsg(u, &raw mut msg, 0) != 1 {
                return 91;
            }
            let cm = libc::CMSG_FIRSTHDR(&raw const msg);
            if cm.is_null() || (*cm).cmsg_type != libc::SCM_RIGHTS {
                return 92;
            }
            let mut fd = -1_i32;
            std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cm), (&raw mut fd).cast::<u8>(), 4);
            op(fd)
        }
    })
}

/// One run on `object` that receives `sock` (made by the test) and runs
/// `op` on it; after passing it, the test runs `then` on its own copy.
/// Returns the run and what `then` returned.
fn handed_op(
    object: &[u8],
    name: &str,
    sock: OwnedFd,
    setup: &dyn Fn(&mut Sensor, libc::pid_t),
    op: fn(i32) -> i32,
    then: impl FnOnce(i32) -> i32 + Send + 'static,
) -> (Observed, i32) {
    let dir = format!("/out/backstop-{name}-sock");
    fresh_dir(&dir);
    let path = format!("{dir}/s.sock");
    let ul = std::os::unix::net::UnixListener::bind(&path).expect("bind the Unix listener");
    let hand = hand_over(ul, sock, then);
    let o = observe(object, name, setup, handed_op_work(sockaddr_un(&path), op));
    let r = hand.join().expect("the handing thread");
    (o, r)
}

/// No `K_SEND_UNHOOKED` record and a clean run: what a plant reads.
fn planted_clean(name: &str, o: &Observed) {
    assert_eq!(
        o.verdict.class,
        Class::Clean,
        "{name}: {}",
        o.verdict.render()
    );
    assert_eq!(
        o.of(K_SEND_UNHOOKED).len(),
        0,
        "{name}: the plant wrote a record"
    );
}

/// The raced write of the race case, then a plain TCP send of 100 bytes on
/// a connection of the run's own, before the task exits. 93 to 95 name the
/// step that failed.
fn race_then_send(fd: i32) -> i32 {
    let buf = [b'h'; LEN];
    // SAFETY: socket calls on live descriptors and buffers.
    unsafe {
        if libc::write(fd, buf.as_ptr().cast(), LEN) != LEN.cast_signed() {
            return 93;
        }
        let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let to = to_listener();
        if s < 0 || libc::connect(s, (&raw const to).cast(), SIN_LEN) != 0 {
            return 94;
        }
        if libc::write(s, buf.as_ptr().cast(), 100) != 100 {
            return 95;
        }
    }
    0
}

/// F3: the race of `a_protocol_changed_between_the_check_and_the_send_reads_incomplete`,
/// but the run's task sends again, a plain TCP send that `tcp_sendmsg`
/// records, before it exits. That send's entry of `tcp_sendmsg` would clear
/// the raced send's mark: the mark is found at the second send's check, and
/// written there (with the task's cgroup, which a record at `task_free`
/// does not name), before the second send's own record. The run reads
/// incomplete (`unhooked-send-tcp-unreached`); without the check at the next
/// send (`SENSOR_PLANT_NO_NEXT_CHECK`) it reads clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_raced_send_followed_by_another_send_reads_incomplete() {
    in_guest();
    let _turn = turn();
    let slow = |s: &mut Sensor, pid: libc::pid_t| set_knob(s, T_SLOW_SEND, pid);
    for (object, name, planted) in [
        (SENSOR_TEST_OBJECT, "race-then-send", false),
        (NO_NEXT_CHECK_OBJECT, "race-then-send-plant", true),
    ] {
        let (l, at) = tcp_listener();
        TO_PORT.store(at.port(), Ordering::SeqCst);
        let rx = receiver(l);
        let sock = outside_socket(sockaddr_in(at), 0, false);
        let (o, set) = handed_op(object, name, sock, &slow, race_then_send, espintcp_later);
        let got: usize = rx.bytes().iter().sum();
        show(&format!(
            "{name}: exit {}; espintcp {set}; the listener got {got} bytes",
            o.exit()
        ));
        assert_eq!(o.exit(), 0, "{name}: both sends");
        assert_eq!(set, 0, "{name}: TCP_ULP espintcp");
        assert_eq!(got, LEN + 2 + 100, "{name}: espintcp's frame, then 100");
        let tcp: Vec<usize> = o
            .events
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == K_TCP && e.ret == 100)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(tcp.len(), 1, "{name}: the second send is recorded");
        assert!(
            o.of(K_TCP).iter().all(|e| e.ret == 100),
            "{name}: a K_TCP record covers the raced send"
        );
        if planted {
            planted_clean(name, &o);
            continue;
        }
        assert_eq!(
            o.verdict.class,
            Class::Incomplete,
            "{name}: {}",
            o.verdict.render()
        );
        assert_eq!(o.unhooked(), ["tcp-unreached"], "{name}");
        let at: Vec<(usize, &SensorRecord)> = o
            .events
            .iter()
            .enumerate()
            .filter(|(_, e)| e.kind == K_SEND_UNHOOKED)
            .collect();
        assert_eq!(at.len(), 1, "{name}: {at:?}");
        let (i, r) = at[0];
        assert_eq!(
            r.flags & SensorRecord::SEND_UNREACHED,
            SensorRecord::SEND_UNREACHED
        );
        assert_eq!(r.a1, 2 | 1 << 16 | 6 << 32, "{name}: inet, stream, TCP");
        assert!(
            i < tcp[0],
            "{name}: written at the second send's check, before its record"
        );
        assert_ne!(
            r.cgid, 0,
            "{name}: written by a live task, not at task_free"
        );
    }
}

/// In the run: `sendmmsg` of three messages of `LEN` bytes on `fd`, each
/// with the listener's address; exit 0 when all three were sent, else 94.
fn three_named(fd: i32) -> i32 {
    let buf = [b'n'; LEN];
    let to = to_listener();
    // SAFETY: one sendmmsg on a live descriptor with live buffers.
    unsafe {
        let mut iov = [libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast(),
            iov_len: LEN,
        }; 3];
        let mut mm: [libc::mmsghdr; 3] = std::mem::zeroed();
        for (m, v) in mm.iter_mut().zip(iov.iter_mut()) {
            m.msg_hdr.msg_name = (&raw const to).cast_mut().cast();
            m.msg_hdr.msg_namelen = SIN_LEN;
            m.msg_hdr.msg_iov = v;
            m.msg_hdr.msg_iovlen = 1;
        }
        let n = libc::sendmmsg(fd, mm.as_mut_ptr(), 3, libc::MSG_NOSIGNAL);
        if n == 3 && mm.iter().all(|m| m.msg_len as usize == LEN) {
            0
        } else {
            94
        }
    }
}

/// In the run, on a TCP connection of its own to `to`: a child of the run
/// sets espintcp on the socket 150 ms after the fork, while the root sends
/// two messages of `LEN` bytes with one `sendmmsg`, each with `to`'s
/// address. The second message passes the LSM hook (the kernel's
/// `sock_sendmsg_nosec`), and the test build holds it before its check
/// (`T_SLOW_MMSG`). Exit 0 when both were sent and the child's option was
/// set; 90 to 93 name the step that failed.
fn mmsg_race_work(to: libc::sockaddr_in) -> Work {
    Box::new(move || {
        let buf = [b'r'; LEN];
        // SAFETY: socket and process calls on live descriptors and buffers.
        unsafe {
            let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 || libc::connect(s, (&raw const to).cast(), SIN_LEN) != 0 {
                return 90;
            }
            let child = libc::fork();
            if child < 0 {
                return 91;
            }
            if child == 0 {
                libc::usleep(150_000);
                let r = libc::setsockopt(
                    s,
                    libc::SOL_TCP,
                    libc::TCP_ULP,
                    c"espintcp".as_ptr().cast(),
                    8,
                );
                libc::_exit(i32::from(r != 0));
            }
            let mut iov = [libc::iovec {
                iov_base: buf.as_ptr().cast_mut().cast(),
                iov_len: LEN,
            }; 2];
            let mut mm: [libc::mmsghdr; 2] = std::mem::zeroed();
            for (m, v) in mm.iter_mut().zip(iov.iter_mut()) {
                m.msg_hdr.msg_name = (&raw const to).cast_mut().cast();
                m.msg_hdr.msg_namelen = SIN_LEN;
                m.msg_hdr.msg_iov = v;
                m.msg_hdr.msg_iovlen = 1;
            }
            // No flags: espintcp_sendmsg refuses any but MSG_DONTWAIT.
            let n = libc::sendmmsg(s, mm.as_mut_ptr(), 2, 0);
            let mut st = 0;
            libc::waitpid(child, &raw mut st, 0);
            if n != 2 {
                return 92;
            }
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                return 93;
            }
        }
        0
    })
}

/// F2: every message of a `sendmmsg` is checked, though the kernel sends a
/// later message with the last one's address past the LSM hook.
///
/// - An MPTCP socket passed in, three messages with one address: three
///   records of `LEN` bytes. Without the entry's check
///   (`SENSOR_PLANT_NO_MMSG`), one.
/// - The run's own TCP connection, two messages with one address, the
///   second held before its check while a child of the run sets espintcp:
///   the first is recorded by `tcp_sendmsg`, the second went through
///   espintcp (with its 2-byte prefix). The run reads incomplete
///   (`unhooked-send-tcp-ulp-espintcp`); with the plant, clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn every_message_of_a_sendmmsg_is_checked() {
    in_guest();
    let _turn = turn();
    for (object, name, planted) in [
        (SENSOR_TEST_OBJECT, "mmsg-mptcp", false),
        (NO_MMSG_OBJECT, "mmsg-mptcp-plant", true),
    ] {
        let (l, at) = tcp_listener();
        TO_PORT.store(at.port(), Ordering::SeqCst);
        let rx = receiver(l);
        let sock = outside_socket(sockaddr_in(at), 262, false);
        let (o, _) = handed_op(object, name, sock, &no_setup, three_named, nothing);
        let got: usize = rx.bytes().iter().sum();
        show(&format!(
            "{name}: exit {}; the listener got {got} bytes",
            o.exit()
        ));
        assert_eq!(o.exit(), 0, "{name}: three messages sent");
        assert_eq!(got, 3 * LEN, "{name}");
        assert_eq!(o.unhooked(), ["mptcp"], "{name}: {}", o.verdict.render());
        let recs = o.of(K_SEND_UNHOOKED);
        let want = if planted { 1 } else { 3 };
        assert_eq!(recs.len(), want, "{name}: {recs:?}");
        assert!(
            recs.iter()
                .all(|r| r.ret == i64::try_from(LEN).expect("LEN")
                    && r.a1 == 2 | 1 << 16 | 262 << 32),
            "{name}: {recs:?}"
        );
    }
    let slow = |s: &mut Sensor, pid: libc::pid_t| set_knob(s, T_SLOW_MMSG, pid);
    for (object, name, planted) in [
        (SENSOR_TEST_OBJECT, "mmsg-race", false),
        (NO_MMSG_OBJECT, "mmsg-race-plant", true),
    ] {
        let (l, at) = tcp_listener();
        let rx = receiver(l);
        let o = observe(object, name, &slow, mmsg_race_work(sockaddr_in(at)));
        let got: usize = rx.bytes().iter().sum();
        show(&format!(
            "{name}: exit {}; the listener got {got} bytes",
            o.exit()
        ));
        assert_eq!(o.exit(), 0, "{name}: both messages, and espintcp set");
        assert_eq!(got, 2 * LEN + 2, "{name}: the second through espintcp");
        let tcp = o.of(K_TCP);
        assert_eq!(tcp.len(), 1, "{name}: {tcp:?}");
        assert_eq!(tcp[0].ret, i64::try_from(LEN).expect("LEN"), "{name}");
        assert_eq!(
            o.of(K_INET_CONNECT).len(),
            1,
            "{name}: the run's connection"
        );
        if planted {
            planted_clean(name, &o);
            continue;
        }
        backstopped(name, &o, "tcp-ulp-espintcp");
    }
}

/// In the run, on a TCP connection of its own to the listener: sets the
/// test's upper-layer protocol, then writes `LEN` bytes. 90 to 92 name the
/// step that failed.
fn test_ulp_work(to: libc::sockaddr_in) -> Work {
    Box::new(move || {
        let buf = [b'u'; LEN];
        // SAFETY: socket calls on a live descriptor and buffers.
        unsafe {
            let s = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 || libc::connect(s, (&raw const to).cast(), SIN_LEN) != 0 {
                return 90;
            }
            let ulp = c"playpen_test";
            if libc::setsockopt(s, libc::SOL_TCP, libc::TCP_ULP, ulp.as_ptr().cast(), 12) != 0 {
                return 91;
            }
            if libc::write(s, buf.as_ptr().cast(), LEN) != LEN.cast_signed() {
                return 92;
            }
        }
        0
    })
}

/// F5: a TCP socket with an upper-layer protocol that keeps `tcp_prot`
/// (the test module `playpen_test`, the staging's build of
/// `tests/guest/modules/playpen_test_ulp.c`) sends through `tcp_sendmsg`;
/// only the sort's ULP term makes it unhooked. The run reads incomplete
/// (`unhooked-send-tcp-ulp-playpen_test`); with the term ignored
/// (`SENSOR_PLANT_ULP_IGNORED`), clean. On the reference kernel the ULPs a
/// run can set (kernel TLS, espintcp) also replace `sk_prot`, so no other
/// case here tells the term from the `sk_prot` comparison.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_tcp_socket_with_an_upper_layer_protocol_that_keeps_tcp_prot_reads_incomplete() {
    in_guest();
    let _turn = turn();
    load_module("playpen_test_ulp");
    for (object, name, planted) in [
        (SENSOR_OBJECT, "test-ulp", false),
        (ULP_IGNORED_OBJECT, "test-ulp-plant", true),
    ] {
        let (l, at) = tcp_listener();
        let rx = receiver(l);
        let o = observe(object, name, &no_setup, test_ulp_work(sockaddr_in(at)));
        let got: usize = rx.bytes().iter().sum();
        show(&format!(
            "{name}: exit {}; the listener got {got} bytes",
            o.exit()
        ));
        assert_eq!(o.exit(), 0, "{name}: the ULP set and the bytes written");
        assert_eq!(got, LEN, "{name}");
        let tcp = o.of(K_TCP);
        assert_eq!(tcp.len(), 1, "{name}: tcp_sendmsg saw the send: {tcp:?}");
        assert_eq!(tcp[0].ret, i64::try_from(LEN).expect("LEN"), "{name}");
        if planted {
            planted_clean(name, &o);
            continue;
        }
        backstopped(name, &o, "tcp-ulp-playpen_test");
    }
}

// AF_XDP (F1): the review's probe 9.
const SOL_XDP: i32 = 283;
const XDP_MMAP_OFFSETS: i32 = 1;
const XDP_TX_RING: i32 = 3;
const XDP_UMEM_REG: i32 = 4;
const XDP_UMEM_FILL_RING: i32 = 5;
const XDP_UMEM_COMPLETION_RING: i32 = 6;
const XDP_PGOFF_TX_RING: i64 = 0x8000_0000;
const XDP_COPY: u16 = 1 << 1;
const XDP_PAYLOAD: usize = 100;
const XDP_FRAME: usize = 14 + 20 + 8 + XDP_PAYLOAD;

/// An Ethernet frame for the loopback device: UDP from 192.0.2.2:40000 to
/// 192.0.2.1:9, `XDP_PAYLOAD` bytes of 'X', no UDP checksum.
fn xdp_frame() -> [u8; XDP_FRAME] {
    let mut f = [0_u8; XDP_FRAME];
    f[12] = 0x08;
    let ip = &mut f[14..34];
    ip[0] = 0x45;
    let tot = u16::try_from(20 + 8 + XDP_PAYLOAD).expect("a short frame");
    ip[2..4].copy_from_slice(&tot.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[192, 0, 2, 2]);
    ip[16..20].copy_from_slice(&[192, 0, 2, 1]);
    let mut sum = 0_u32;
    for i in (0..20).step_by(2) {
        sum += u32::from(u16::from_be_bytes([ip[i], ip[i + 1]]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !u16::try_from(sum).expect("folded");
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    let udp = &mut f[34..42];
    udp[0..2].copy_from_slice(&40000_u16.to_be_bytes());
    udp[2..4].copy_from_slice(&9_u16.to_be_bytes());
    udp[4..6].copy_from_slice(&u16::try_from(8 + XDP_PAYLOAD).expect("short").to_be_bytes());
    for b in &mut f[42..] {
        *b = b'X';
    }
    f
}

/// In the run, on a bare `AF_XDP` socket received, with every capability
/// dropped first: registers memory of its own, makes the fill, completion
/// and transmit rings, maps the transmit ring, binds to the loopback device
/// (copy mode), queues one frame, transmits it with `poll`, then calls
/// `recv` once. Exit 0 when the kernel took the frame (the transmit ring's
/// consumer moved to 1); else 80 plus the step that failed (0 capset, 1 the
/// memory, 2 `UMEM_REG`, 3 the rings, 4 the offsets, 5 the mapping, 6 bind,
/// 7 poll, 8 the consumer).
fn xdp_by_poll(fd: i32) -> i32 {
    // SAFETY: system calls on a live descriptor and on memory this function maps.
    unsafe {
        let hdr: [u32; 2] = [0x2008_0522, 0];
        let data = [0_u32; 6];
        if libc::syscall(libc::SYS_capset, hdr.as_ptr(), data.as_ptr()) != 0 {
            return 80;
        }
        let len = 16 * 4096_usize;
        let umem = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if umem == libc::MAP_FAILED {
            return 81;
        }
        // struct xdp_umem_reg, its first version: addr, len, chunk_size, headroom.
        let reg: [u64; 3] = [umem as u64, len as u64, 4096];
        if libc::setsockopt(fd, SOL_XDP, XDP_UMEM_REG, reg.as_ptr().cast(), 24) != 0 {
            return 82;
        }
        let n: u32 = 64;
        for opt in [XDP_UMEM_FILL_RING, XDP_UMEM_COMPLETION_RING, XDP_TX_RING] {
            if libc::setsockopt(fd, SOL_XDP, opt, (&raw const n).cast(), 4) != 0 {
                return 83;
            }
        }
        // struct xdp_mmap_offsets: rx, tx, fr, cr; each producer, consumer, desc, flags.
        let mut off = [0_u64; 16];
        let mut ol: libc::socklen_t = 128;
        if libc::getsockopt(
            fd,
            SOL_XDP,
            XDP_MMAP_OFFSETS,
            off.as_mut_ptr().cast(),
            &raw mut ol,
        ) != 0
        {
            return 84;
        }
        let (Ok(tx_prod), Ok(tx_cons), Ok(tx_desc)) = (
            usize::try_from(off[4]),
            usize::try_from(off[5]),
            usize::try_from(off[6]),
        ) else {
            return 84;
        };
        let tx = libc::mmap(
            std::ptr::null_mut(),
            tx_desc + 64 * 16,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_POPULATE,
            fd,
            XDP_PGOFF_TX_RING,
        );
        if tx == libc::MAP_FAILED {
            return 85;
        }
        // struct sockaddr_xdp: family, flags, ifindex, queue, shared UMEM descriptor.
        let lo = libc::if_nametoindex(c"lo".as_ptr());
        let mut sa = [0_u8; 16];
        sa[0..2].copy_from_slice(&44_u16.to_ne_bytes());
        sa[2..4].copy_from_slice(&XDP_COPY.to_ne_bytes());
        sa[4..8].copy_from_slice(&lo.to_ne_bytes());
        if libc::bind(fd, sa.as_ptr().cast(), 16) != 0 {
            return 86;
        }
        let frame = xdp_frame();
        std::ptr::copy_nonoverlapping(frame.as_ptr(), umem.cast::<u8>(), frame.len());
        // One descriptor: addr 0, len, options 0; then the producer index.
        let Ok(frame_len) = u32::try_from(XDP_FRAME) else {
            return 86;
        };
        at::<u64>(tx, tx_desc).write_volatile(0);
        at::<u32>(tx, tx_desc + 8).write_volatile(frame_len);
        at::<u32>(tx, tx_desc + 12).write_volatile(0);
        std::sync::atomic::fence(Ordering::SeqCst);
        at::<u32>(tx, tx_prod).write_volatile(1);
        std::sync::atomic::fence(Ordering::SeqCst);
        let mut p = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        if libc::poll(&raw mut p, 1, 200) < 0 {
            return 87;
        }
        libc::usleep(100_000);
        if at::<u32>(tx, tx_cons).read_volatile() != 1 {
            return 88;
        }
        let mut b = [0_u8; 1];
        libc::recv(fd, b.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT);
    }
    0
}

/// The frames waiting on the packet socket `fd` that carry the frame's
/// payload.
fn xdp_frames_seen(fd: i32) -> usize {
    let mut buf = vec![0_u8; 4096];
    let mut got = 0;
    loop {
        // SAFETY: a receive into a live buffer.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        let Ok(n) = usize::try_from(n) else { break };
        if n == 0 {
            break;
        }
        if n == XDP_FRAME && buf[42..n].iter().all(|b| *b == b'X') {
            got += 1;
        }
    }
    got
}

/// F1: a bare `AF_XDP` socket passed in (only its `socket()` needs
/// `CAP_NET_RAW`), which the run, with no capability, sets up and
/// transmits on by `poll`, with no send. A packet socket on the loopback
/// device sees the frame. The run reads incomplete (`unhooked-send-xdp`),
/// with one record for each of its mapping, bind, poll and receive, each
/// naming the socket; without the `AF_XDP` entries
/// (`SENSOR_PLANT_NO_XDP`) it reads clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn an_af_xdp_socket_that_transmits_by_poll_reads_incomplete() {
    in_guest();
    let _turn = turn();
    lo_up();
    for (object, name, planted) in [
        (SENSOR_OBJECT, "xdp", false),
        (NO_XDP_OBJECT, "xdp-plant", true),
    ] {
        // SAFETY: socket calls on a live descriptor and plain data.
        let sniff = unsafe {
            let all = i32::from(0x0003_u16.to_be());
            let s = owned(libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                all,
            ));
            let mut ll: libc::sockaddr_ll = std::mem::zeroed();
            ll.sll_family = u16::try_from(libc::AF_PACKET).expect("AF_PACKET");
            ll.sll_protocol = 0x0003_u16.to_be();
            ll.sll_ifindex = i32::try_from(libc::if_nametoindex(c"lo".as_ptr())).expect("lo");
            let size = libc::socklen_t::try_from(std::mem::size_of_val(&ll)).expect("size");
            assert_eq!(libc::bind(s.as_raw_fd(), (&raw const ll).cast(), size), 0);
            s
        };
        // SAFETY: a socket call.
        let xdp = owned(unsafe { libc::socket(44, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) });
        let (o, _) = handed_op(object, name, xdp, &no_setup, xdp_by_poll, nothing);
        std::thread::sleep(Duration::from_millis(200));
        let frames = xdp_frames_seen(sniff.as_raw_fd());
        show(&format!(
            "{name}: exit {}; frames seen on lo {frames}",
            o.exit()
        ));
        assert_eq!(
            o.exit(),
            0,
            "{name}: the kernel took the frame (80 + the failed step)"
        );
        assert_eq!(frames, 1, "{name}: the frame went out on lo");
        if planted {
            planted_clean(name, &o);
            continue;
        }
        assert_eq!(
            o.verdict.class,
            Class::Incomplete,
            "{name}: {}",
            o.verdict.render()
        );
        assert_eq!(o.unhooked(), ["xdp"], "{name}");
        let calls: Vec<String> = o
            .of(K_SEND_UNHOOKED)
            .iter()
            .map(|r| {
                assert_eq!(r.a1 & 0xffff, 44, "{name}: AF_XDP");
                assert_eq!(
                    r.mode & 0o170_000,
                    0o140_000,
                    "{name}: the object is the socket"
                );
                String::from_utf8_lossy(&r.a2.to_le_bytes())
                    .trim_end_matches('\0')
                    .to_owned()
            })
            .collect();
        show(&format!("{name}: calls recorded {calls:?}"));
        // A poll the kernel repeats (not ready at first) records each time.
        let mut once = calls.clone();
        once.dedup();
        assert_eq!(
            once,
            ["mmap", "bind", "poll", "recvmsg"],
            "{name}: {calls:?}"
        );
    }
}

// ---- devices that transmit with no send (bn-1bh9) ----

const IFF_TUN: i16 = 0x0001;
const IFF_TAP: i16 = 0x0002;
const IFF_NO_PI: i16 = 0x1000;
const IFF_VNET_HDR: i16 = 0x4000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const VHOST_SET_OWNER: libc::c_ulong = 0xaf01;
const VHOST_SET_FEATURES: libc::c_ulong = 0x4008_af00;
const VHOST_SET_MEM_TABLE: libc::c_ulong = 0x4008_af03;
const VHOST_SET_VRING_NUM: libc::c_ulong = 0x4008_af10;
const VHOST_SET_VRING_ADDR: libc::c_ulong = 0x4028_af11;
const VHOST_SET_VRING_BASE: libc::c_ulong = 0x4008_af12;
const VHOST_SET_VRING_KICK: libc::c_ulong = 0x4008_af20;
const VHOST_SET_VRING_CALL: libc::c_ulong = 0x4008_af21;
const VHOST_NET_SET_BACKEND: libc::c_ulong = 0x4008_af30;
/// The bytes of a `struct virtio_net_hdr` (no merged buffers, no version 1).
const VNET_HDR: usize = 10;

/// The guest has no module but overlay: loads `names` from `/etc/guest/`.
fn load_modules(names: &[&str]) {
    for n in names {
        load_module(n);
    }
}

/// Brings the interface `name` up.
fn if_up(name: &str) {
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = owned(unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) });
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(name.as_bytes()) {
        *d = b.cast_signed();
    }
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write a live ifreq.
    unsafe {
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut ifr),
            0,
            "SIOCGIFFLAGS {name}: {}",
            std::io::Error::last_os_error()
        );
        ifr.ifr_ifru.ifru_flags |= 1;
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            0,
            "SIOCSIFFLAGS {name}: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Opens the device node at `path` read and write (devtmpfs makes it when
/// its driver registers).
fn open_node(path: &str) -> OwnedFd {
    let p = c(path);
    // SAFETY: open of a NUL-terminated path.
    let fd = unsafe { libc::open(p.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    assert!(fd >= 0, "open {path}: {}", std::io::Error::last_os_error());
    owned(fd)
}

/// A new tun or tap interface `name` of `flags`, up, and its descriptor.
fn tun_iface(name: &str, flags: i16) -> OwnedFd {
    let fd = open_node("/dev/net/tun");
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(name.as_bytes()) {
        *d = b.cast_signed();
    }
    ifr.ifr_ifru.ifru_flags = flags;
    // SAFETY: TUNSETIFF reads a live ifreq.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &raw mut ifr) };
    assert_eq!(
        r,
        0,
        "TUNSETIFF {name}: {}",
        std::io::Error::last_os_error()
    );
    if_up(name);
    fd
}

/// A packet socket that sees every frame the interface `name` receives.
fn sniffer(name: &str) -> OwnedFd {
    let n = c(name);
    // SAFETY: socket calls on a live descriptor and plain data.
    unsafe {
        let all = i32::from(0x0003_u16.to_be());
        let s = owned(libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            all,
        ));
        let mut ll: libc::sockaddr_ll = std::mem::zeroed();
        ll.sll_family = u16::try_from(libc::AF_PACKET).expect("AF_PACKET");
        ll.sll_protocol = 0x0003_u16.to_be();
        ll.sll_ifindex = i32::try_from(libc::if_nametoindex(n.as_ptr())).expect("ifindex");
        assert!(ll.sll_ifindex > 0, "no interface {name}");
        let size = libc::socklen_t::try_from(std::mem::size_of_val(&ll)).expect("size");
        assert_eq!(libc::bind(s.as_raw_fd(), (&raw const ll).cast(), size), 0);
        s
    }
}

/// The packets waiting on `fd` that end in the frame's payload.
fn payloads_seen(fd: i32) -> usize {
    let mut buf = vec![0_u8; 4096];
    let mut got = 0;
    loop {
        // SAFETY: a receive into a live buffer.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        let Ok(n) = usize::try_from(n) else { break };
        if n == 0 {
            break;
        }
        if n >= XDP_PAYLOAD && buf[n - XDP_PAYLOAD..n].iter().all(|b| *b == b'X') {
            got += 1;
        }
    }
    got
}

/// The interface's counters, for the log.
fn if_stats(name: &str) -> String {
    ["rx_packets", "rx_dropped", "tx_packets", "tx_dropped"]
        .iter()
        .map(|k| {
            let v = std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{k}"))
                .unwrap_or_else(|e| e.to_string());
            format!("{k} {}", v.trim())
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Drops every capability of the calling task; false when it could not.
fn drop_caps() -> bool {
    let hdr: [u32; 2] = [0x2008_0522, 0];
    let data = [0_u32; 6];
    // SAFETY: capset reads the two live arrays.
    unsafe { libc::syscall(libc::SYS_capset, hdr.as_ptr(), data.as_ptr()) == 0 }
}

/// Sends one byte and `fds` (`SCM_RIGHTS`) over the Unix socket `over`.
fn send_fds(over: i32, fds: &[i32]) {
    let mut data = *b"x";
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut cbuf = [0_u64; 8];
    let bytes = u32::try_from(4 * fds.len()).expect("few descriptors");
    // SAFETY: a message of one byte and one control message, in live buffers.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(bytes) as usize;
        let cm = libc::CMSG_FIRSTHDR(&raw const msg);
        (*cm).cmsg_level = libc::SOL_SOCKET;
        (*cm).cmsg_type = libc::SCM_RIGHTS;
        (*cm).cmsg_len = libc::CMSG_LEN(bytes) as usize;
        std::ptr::copy_nonoverlapping(
            fds.as_ptr().cast::<u8>(),
            libc::CMSG_DATA(cm),
            4 * fds.len(),
        );
        let n = libc::sendmsg(over, &raw const msg, libc::MSG_NOSIGNAL);
        assert_eq!(
            n,
            1,
            "sendmsg SCM_RIGHTS: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// In the run: receives one or two descriptors over the Unix socket at
/// `at` (`SCM_RIGHTS`) and runs `op` on them (-1 for one not sent). 90 to
/// 92 name the step of the receive that failed; else `op`'s status.
fn handed_fds_work(at: (libc::sockaddr_un, libc::socklen_t), op: fn(i32, i32) -> i32) -> Work {
    Box::new(move || {
        // SAFETY: socket calls on live descriptors and buffers.
        unsafe {
            let u = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if u < 0 || libc::connect(u, (&raw const at.0).cast(), at.1) != 0 {
                return 90;
            }
            let mut data = [0_u8; 1];
            let mut iov = libc::iovec {
                iov_base: data.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut cbuf = [0_u64; 8];
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = 64;
            if libc::recvmsg(u, &raw mut msg, 0) != 1 {
                return 91;
            }
            let cm = libc::CMSG_FIRSTHDR(&raw const msg);
            if cm.is_null() || (*cm).cmsg_type != libc::SCM_RIGHTS {
                return 92;
            }
            let mut fds = [-1_i32; 2];
            let n = ((*cm).cmsg_len - libc::CMSG_LEN(0) as usize).min(8);
            std::ptr::copy_nonoverlapping(libc::CMSG_DATA(cm), fds.as_mut_ptr().cast::<u8>(), n);
            op(fds[0], fds[1])
        }
    })
}

/// One run on `object` (after `setup`) that receives `fds` (made by the
/// test) and runs `op` on them. The test keeps its copies until the run
/// closes the connection.
fn handed_fds(
    object: &[u8],
    name: &str,
    fds: Vec<OwnedFd>,
    setup: &dyn Fn(&mut Sensor, libc::pid_t),
    op: fn(i32, i32) -> i32,
) -> Observed {
    let dir = format!("/out/backstop-{name}-sock");
    fresh_dir(&dir);
    let path = format!("{dir}/s.sock");
    let ul = std::os::unix::net::UnixListener::bind(&path).expect("bind the Unix listener");
    let hand = std::thread::spawn(move || {
        ul.set_nonblocking(true).expect("nonblocking");
        let end = Instant::now() + Duration::from_secs(90);
        let mut cn = loop {
            match ul.accept() {
                Ok((cn, _)) => break cn,
                Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(1)),
                Err(e) => panic!("no connection to pass descriptors over: {e}"),
            }
        };
        cn.set_nonblocking(false).expect("blocking");
        let raw: Vec<i32> = fds.iter().map(std::os::fd::AsRawFd::as_raw_fd).collect();
        send_fds(cn.as_raw_fd(), &raw);
        let mut b = [0_u8; 1];
        let _ = cn.read(&mut b);
        drop(fds);
    });
    let o = observe(object, name, setup, handed_fds_work(sockaddr_un(&path), op));
    hand.join().expect("the handing thread");
    o
}

/// In the run, with no capability: writes the frame's IPv4 packet to the
/// tun descriptor `fd`. 0 when all of it was written; 70 the capabilities,
/// 71 the write.
fn tun_write(fd: i32, _: i32) -> i32 {
    if !drop_caps() {
        return 70;
    }
    let f = xdp_frame();
    let ip = &f[14..];
    // SAFETY: a write from a live buffer.
    if unsafe { libc::write(fd, ip.as_ptr().cast(), ip.len()) } == ip.len().cast_signed() {
        0
    } else {
        71
    }
}

/// In the run, with no capability: drives the vhost-net descriptor `vh`
/// with the tap descriptor `tap` as its transmit backend, from memory of
/// its own: one split ring of 8 on the transmit queue (1), one descriptor
/// naming a `virtio_net_hdr` and the frame, then a kick. 0 when the device
/// used the descriptor; else 60 plus the step that failed.
fn vhost_transmit(vh: i32, tap: i32) -> i32 {
    // SAFETY: ioctls on live descriptors with live arguments, and memory
    // this function maps.
    unsafe {
        if !drop_caps() {
            return 60;
        }
        let page = 4096_usize;
        let mem = libc::mmap(
            std::ptr::null_mut(),
            4 * page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
            -1,
            0,
        );
        if mem == libc::MAP_FAILED {
            return 61;
        }
        let base = mem as u64;
        let pg = page as u64;
        // Page 3: the header and the frame.
        let f = xdp_frame();
        std::ptr::copy_nonoverlapping(f.as_ptr(), at::<u8>(mem, 3 * page + VNET_HDR), f.len());
        if libc::ioctl(vh, VHOST_SET_OWNER, 0) != 0 {
            return 62;
        }
        let features = 0_u64;
        if libc::ioctl(vh, VHOST_SET_FEATURES, &raw const features) != 0 {
            return 63;
        }
        // struct vhost_memory: nregions, padding; one region: guest address,
        // size, user address, flags. Guest addresses are the run's own.
        let table: [u64; 5] = [1, base, 4 * pg, base, 0];
        if libc::ioctl(vh, VHOST_SET_MEM_TABLE, table.as_ptr()) != 0 {
            return 64;
        }
        let num: [u32; 2] = [1, 8];
        if libc::ioctl(vh, VHOST_SET_VRING_NUM, num.as_ptr()) != 0 {
            return 65;
        }
        let first: [u32; 2] = [1, 0];
        if libc::ioctl(vh, VHOST_SET_VRING_BASE, first.as_ptr()) != 0 {
            return 66;
        }
        // struct vhost_vring_addr: index, flags; the descriptor table, used
        // and available rings; the log.
        let addr: [u64; 5] = [1, base, base + 2 * pg, base + pg, 0];
        if libc::ioctl(vh, VHOST_SET_VRING_ADDR, addr.as_ptr()) != 0 {
            return 67;
        }
        let kick = libc::eventfd(0, libc::EFD_CLOEXEC);
        let call = libc::eventfd(0, libc::EFD_CLOEXEC);
        if kick < 0 || call < 0 {
            return 68;
        }
        if libc::ioctl(vh, VHOST_SET_VRING_KICK, [1_i32, kick].as_ptr()) != 0
            || libc::ioctl(vh, VHOST_SET_VRING_CALL, [1_i32, call].as_ptr()) != 0
        {
            return 69;
        }
        // struct vring_desc: address, length, flags, next.
        at::<u64>(mem, 0).write_volatile(base + 3 * pg);
        at::<u32>(mem, 8).write_volatile(u32::try_from(VNET_HDR + f.len()).expect("short"));
        at::<u32>(mem, 12).write_volatile(0);
        // The available ring: flags, index, ring[0] = descriptor 0.
        at::<u16>(mem, page + 4).write_volatile(0);
        std::sync::atomic::fence(Ordering::SeqCst);
        at::<u16>(mem, page + 2).write_volatile(1);
        std::sync::atomic::fence(Ordering::SeqCst);
        if libc::ioctl(vh, VHOST_NET_SET_BACKEND, [1_i32, tap].as_ptr()) != 0 {
            return 70;
        }
        let one = 1_u64;
        if libc::write(kick, (&raw const one).cast(), 8) != 8 {
            return 71;
        }
        for _ in 0..200 {
            std::sync::atomic::fence(Ordering::SeqCst);
            if at::<u16>(mem, 2 * page + 2).read_volatile() == 1 {
                return 0;
            }
            libc::usleep(10_000);
        }
        72
    }
}

/// Adds the soft-iWARP device `siw0` on `lo` with an RDMA netlink request.
fn siw_link() -> i32 {
    fn attr(buf: &mut Vec<u8>, ty: u16, val: &[u8]) {
        let len = u16::try_from(4 + val.len()).expect("short");
        buf.extend_from_slice(&len.to_ne_bytes());
        buf.extend_from_slice(&ty.to_ne_bytes());
        buf.extend_from_slice(val);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }
    let mut m = vec![0_u8; 16];
    attr(&mut m, 2, b"siw0\0");
    attr(&mut m, 65, b"siw\0");
    attr(&mut m, 51, b"lo\0");
    let len = u32::try_from(m.len()).expect("short");
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&((5_u16 << 10) | 3).to_ne_bytes());
    m[6..8].copy_from_slice(&(0x1_u16 | 0x4).to_ne_bytes());
    // SAFETY: a netlink socket; send and receive in live buffers.
    unsafe {
        let s = owned(libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            20,
        ));
        if libc::send(s.as_raw_fd(), m.as_ptr().cast(), m.len(), 0) < 0 {
            return errno();
        }
        let mut r = [0_u8; 256];
        let n = libc::recv(s.as_raw_fd(), r.as_mut_ptr().cast(), r.len(), 0);
        if n < 20 {
            return -1;
        }
        -i32::from_ne_bytes([r[16], r[17], r[18], r[19]])
    }
}

/// `RDMA_VERBS_IOCTL`.
const RDMA_VERBS_IOCTL: libc::c_ulong = 0xc018_1b01;

/// In the run, with no capability: `UVERBS_METHOD_GET_CONTEXT` of the
/// device object on the uverbs descriptor `fd`, by `ioctl`, with its
/// number of completion vectors as the one attribute. 0 when the device
/// took it; 50 the capabilities, else 100 plus the errno.
fn verbs_context_ioctl(fd: i32, _: i32) -> i32 {
    if !drop_caps() {
        return 50;
    }
    let mut vectors = 0_u32;
    let mut uhw = [0_u32; 2];
    // struct ib_uverbs_ioctl_hdr (length, object 0, method 3, two
    // attributes; reserved; the driver, RDMA_DRIVER_SIW; reserved), then two struct
    // ib_uverbs_attr (id, length, flags, reserved; the pointer): the
    // number of completion vectors, and the driver's response
    // (UVERBS_ATTR_UHW_OUT; soft iWARP's is 8 bytes).
    let msg: [u64; 7] = [
        0x38 | (3 << 32) | (2 << 48),
        0,
        18,
        4 << 16,
        (&raw mut vectors) as u64,
        0x1001 | (8 << 16),
        uhw.as_mut_ptr() as u64,
    ];
    // SAFETY: an ioctl reading a live buffer and writing a live u32.
    let r = unsafe { libc::ioctl(fd, RDMA_VERBS_IOCTL, msg.as_ptr()) };
    if r == 0 { 0 } else { 100 + errno() }
}

/// `SENSOR_PLANT_NO_DEVICE`: no packet-device record (bn-1bh9).
static NO_DEVICE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_device.bpf.o"));
/// `SENSOR_PLANT_DEVICE_NO_OWNER`: a driver is named only by the loader's
/// table of built-in drivers' operations, not by its module.
static DEVICE_NO_OWNER_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_device_no_owner.bpf.o"));

/// The `K_SEND_UNHOOKED` records of packet devices, each as (the call in
/// `a1`'s low byte, the high 32 bits of `a1`, the driver); each names a
/// character device as its object.
fn device_records(name: &str, o: &Observed) -> Vec<(u64, u64, String)> {
    o.of(K_SEND_UNHOOKED)
        .iter()
        .map(|r| {
            assert_ne!(
                r.flags & SensorRecord::SEND_DEVICE,
                0,
                "{name}: a record not of a device: {r:?}"
            );
            assert_eq!(
                r.mode & 0o170_000,
                0o020_000,
                "{name}: the object is the device node"
            );
            let mut b = [0_u8; 16];
            b[..8].copy_from_slice(&r.a2.to_le_bytes());
            b[8..].copy_from_slice(&r.a3.to_le_bytes());
            let driver = String::from_utf8_lossy(&b)
                .trim_end_matches('\0')
                .to_owned();
            (r.a1 & 0xff, r.a1 >> 32, driver)
        })
        .collect()
}

/// The released sensor makes the run incomplete for `driver` alone.
fn device_incomplete(name: &str, o: &Observed, class: Class, driver: &str) {
    assert_eq!(o.verdict.class, class, "{name}: {}", o.verdict.render());
    assert_eq!(
        o.unhooked(),
        [format!("device-{driver}")],
        "{name}: {}",
        o.verdict.render()
    );
}

/// The address `/proc/kallsyms` gives `sym` (the guest's root reads them).
fn kallsyms_addr(sym: &str) -> u64 {
    let text = std::fs::read_to_string("/proc/kallsyms").expect("read /proc/kallsyms");
    let line = text
        .lines()
        .find(|l| l.split_whitespace().nth(2) == Some(sym))
        .unwrap_or_else(|| panic!("{sym} not in /proc/kallsyms"));
    let addr = u64::from_str_radix(line.split_whitespace().next().expect("an address"), 16)
        .expect("a hex address");
    assert_ne!(addr, 0, "/proc/kallsyms hides {sym}");
    addr
}

/// One run of `tun_write` on a new tun interface handed in, on `object`
/// with `setup`, the tun device's number granted or not: the run, and the
/// packets the interface received that carry the payload.
fn tun_run(
    object: &[u8],
    name: &str,
    granted: bool,
    setup: &dyn Fn(&mut Sensor, libc::pid_t),
) -> (Observed, usize) {
    let rdev = std::fs::metadata("/dev/net/tun")
        .expect("/dev/net/tun")
        .rdev();
    GRANTED_DEVICE.store(if granted { rdev } else { 0 }, Ordering::SeqCst);
    let tun = tun_iface("pptun0", IFF_TUN | IFF_NO_PI);
    // The interface lives while a descriptor of it does.
    let keep = tun.try_clone().expect("dup the tun descriptor");
    let sniff = sniffer("pptun0");
    let o = handed_fds(object, name, vec![tun], setup, tun_write);
    GRANTED_DEVICE.store(0, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(200));
    let seen = payloads_seen(sniff.as_raw_fd());
    show(&format!(
        "{name}: exit {}; packets the interface received {seen}; {}",
        o.exit(),
        if_stats("pptun0")
    ));
    drop(keep);
    assert_eq!(
        o.exit(),
        0,
        "{name}: the run's write (70 + the failed step)"
    );
    assert_eq!(seen, 1, "{name}: the interface received the packet");
    (o, seen)
}

/// A tun descriptor made outside the run and handed in with `SCM_RIGHTS`,
/// on which the run, with no capability, writes one IPv4 packet: the tun
/// interface receives it, and the sensor records a file write and no send.
/// With the device's number granted, as `playpen run` grants a standard
/// stream that is a device node (`observed::Held`), the write is permitted;
/// the released sensor reads the run incomplete
/// (`unhooked-send-device-tun`), with one record of the write, and the
/// build without the record (`SENSOR_PLANT_NO_DEVICE`) reads it clean.
/// Without the grant the write is a finding too, which the incomplete run
/// keeps. And a tun device built into the kernel is named by the loader's
/// table of operations: the build that ignores the module
/// (`SENSOR_PLANT_DEVICE_NO_OWNER`) reads the run incomplete with the
/// module's `tun_fops` in the table, clean without.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_handed_in_tun_descriptor_written_by_the_run_reads_incomplete() {
    in_guest();
    let _turn = turn();
    load_modules(&["tun"]);
    let (o, _) = tun_run(SENSOR_OBJECT, "tun", true, &no_setup);
    device_incomplete("tun", &o, Class::Incomplete, "tun");
    assert_eq!(
        device_records("tun", &o),
        [(1, 0, "tun".to_owned())],
        "tun: one record, of the write"
    );
    // Without the grant the write is also a finding, which an incomplete
    // run keeps.
    let (o, _) = tun_run(SENSOR_OBJECT, "tun-ungranted", false, &no_setup);
    device_incomplete("tun-ungranted", &o, Class::Incomplete, "tun");
    assert_eq!(
        o.verdict.findings.len(),
        1,
        "tun-ungranted: {}",
        o.verdict.render()
    );
    let (p, _) = tun_run(NO_DEVICE_OBJECT, "tun-plant", true, &no_setup);
    planted_clean("tun-plant", &p);
    let fops = kallsyms_addr("tun_fops");
    let (o, _) = tun_run(
        DEVICE_NO_OWNER_OBJECT,
        "tun-builtin",
        true,
        &move |s: &mut Sensor, _| {
            s.set_builtin_devices(&[(fops, "tun")])
                .unwrap_or_else(|e| panic!("{e}"));
        },
    );
    device_incomplete("tun-builtin", &o, Class::Incomplete, "tun");
    let (p, _) = tun_run(DEVICE_NO_OWNER_OBJECT, "tun-builtin-plant", true, &no_setup);
    planted_clean("tun-builtin-plant", &p);
}

/// One run of `vhost_transmit` with `/dev/vhost-net` and a new tap handed
/// in, on `object`: the run, and the frames the tap received that carry
/// the payload.
fn vhost_run(object: &[u8], name: &str) -> (Observed, usize) {
    let tap = tun_iface("pptap0", IFF_TAP | IFF_NO_PI | IFF_VNET_HDR);
    let keep = tap.try_clone().expect("dup the tap descriptor");
    let sniff = sniffer("pptap0");
    let vh = open_node("/dev/vhost-net");
    GRANT_ANON.store(true, Ordering::SeqCst);
    let o = handed_fds(object, name, vec![vh, tap], &no_setup, vhost_transmit);
    GRANT_ANON.store(false, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(200));
    let seen = payloads_seen(sniff.as_raw_fd());
    show(&format!(
        "{name}: exit {}; frames the tap received {seen}; {}",
        o.exit(),
        if_stats("pptap0")
    ));
    drop(keep);
    assert_eq!(
        o.exit(),
        0,
        "{name}: the device used the descriptor (60 + the failed step)"
    );
    assert_eq!(seen, 1, "{name}: the tap received the frame");
    (o, seen)
}

/// `/dev/vhost-net` and a tap descriptor handed in; the run, with no
/// capability, makes itself the device's owner, gives it a ring in its own
/// memory with the tap as its transmit backend, and kicks it: the tap
/// receives the frame, sent by the vhost worker (a thread of the run)
/// through the tap's `sendmsg`, past `lsm/socket_sendmsg`, and the run
/// writes only to its own eventfd (`anon_inodefs` granted, as
/// `observed-native` grants it). The released sensor reads the run
/// incomplete (`unhooked-send-device-vhost_net`), its first record the
/// `VHOST_SET_OWNER` ioctl; without the record it reads clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_vhost_net_device_driven_by_the_run_reads_incomplete() {
    in_guest();
    let _turn = turn();
    load_modules(&["tun", "tap", "vhost_iotlb", "vhost", "vhost_net"]);
    let (o, _) = vhost_run(SENSOR_OBJECT, "vhost");
    device_incomplete("vhost", &o, Class::Incomplete, "vhost_net");
    let recs = device_records("vhost", &o);
    show(&format!("vhost: records {recs:?}"));
    assert_eq!(
        recs.first(),
        Some(&(2, 0xaf01, "vhost_net".to_owned())),
        "vhost: the first record is VHOST_SET_OWNER"
    );
    assert!(
        recs.iter()
            .all(|(call, _, d)| *call == 2 && d == "vhost_net"),
        "vhost: every record an ioctl of vhost_net: {recs:?}"
    );
    let (p, _) = vhost_run(NO_DEVICE_OBJECT, "vhost-plant");
    planted_clean("vhost-plant", &p);
}

/// An RDMA device (soft iWARP on `lo`, made by the test) whose uverbs
/// descriptor is handed in; the run, with no capability, opens a verbs
/// context by `ioctl` (a handed-in descriptor's `write` commands are
/// refused: `ib_safe_file_access`). No transmit is made: a queue pair's
/// send needs its queues mapped from the device, and soft iWARP a
/// connection by the RDMA connection manager. The released sensor reads
/// the run incomplete (`unhooked-send-device-ib_uverbs`) at that first
/// command; without the record it reads clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn an_rdma_device_driven_by_the_run_reads_incomplete() {
    in_guest();
    let _turn = turn();
    lo_up();
    load_modules(&["ib_core", "ib_uverbs_support", "ib_uverbs", "siw"]);
    if !std::path::Path::new("/dev/infiniband/uverbs0").exists() {
        assert_eq!(siw_link(), 0, "add the soft iWARP device on lo");
    }
    for (object, name, planted) in [
        (SENSOR_OBJECT, "rdma", false),
        (NO_DEVICE_OBJECT, "rdma-plant", true),
    ] {
        let fd = open_node("/dev/infiniband/uverbs0");
        let o = handed_fds(object, name, vec![fd], &no_setup, verbs_context_ioctl);
        show(&format!("{name}: exit {}", o.exit()));
        assert_eq!(o.exit(), 0, "{name}: the context (100 + the errno)");
        if planted {
            planted_clean(name, &o);
            continue;
        }
        device_incomplete(name, &o, Class::Incomplete, "ib_uverbs");
        assert_eq!(
            device_records(name, &o),
            [(2, RDMA_VERBS_IOCTL, "ib_uverbs".to_owned())],
            "{name}: one record, of the ioctl"
        );
    }
}

/// `PPPIOCNEWUNIT`.
const PPPIOCNEWUNIT: libc::c_ulong = 0xc004_743e;

/// In the run, with no capability: writes one PPP frame (protocol IPv4,
/// the frame's packet) to the PPP unit descriptor `fd`. 0 when the unit
/// took it all; 70 the capabilities, 71 the write.
fn ppp_write(fd: i32, _: i32) -> i32 {
    if !drop_caps() {
        return 70;
    }
    let f = xdp_frame();
    let mut frame = [0_u8; XDP_FRAME - 12];
    frame[..2].copy_from_slice(&0x0021_u16.to_be_bytes());
    frame[2..].copy_from_slice(&f[14..]);
    // SAFETY: a write from a live buffer.
    if unsafe { libc::write(fd, frame.as_ptr().cast(), frame.len()) } == frame.len().cast_signed() {
        0
    } else {
        71
    }
}

/// A PPP unit descriptor (`/dev/ppp`, `PPPIOCNEWUNIT`) handed in, its
/// device's number granted; the run, with no capability, writes a frame
/// to it. The unit has no channel, so nothing leaves; with one (a `PPPoE`
/// channel, say) the frame would. The released sensor reads the run
/// incomplete (`unhooked-send-device-ppp_generic`); without the record it
/// reads clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_send_backstop"]
fn a_ppp_unit_written_by_the_run_reads_incomplete() {
    in_guest();
    let _turn = turn();
    load_modules(&["slhc", "ppp_generic"]);
    let rdev = std::fs::metadata("/dev/ppp").expect("/dev/ppp").rdev();
    for (object, name, planted) in [
        (SENSOR_OBJECT, "ppp", false),
        (NO_DEVICE_OBJECT, "ppp-plant", true),
    ] {
        let fd = open_node("/dev/ppp");
        let mut unit = -1_i32;
        // SAFETY: PPPIOCNEWUNIT reads and writes a live int.
        let r = unsafe { libc::ioctl(fd.as_raw_fd(), PPPIOCNEWUNIT, &raw mut unit) };
        assert_eq!(r, 0, "PPPIOCNEWUNIT: {}", std::io::Error::last_os_error());
        GRANTED_DEVICE.store(rdev, Ordering::SeqCst);
        let o = handed_fds(object, name, vec![fd], &no_setup, ppp_write);
        GRANTED_DEVICE.store(0, Ordering::SeqCst);
        show(&format!("{name}: exit {}; unit {unit}", o.exit()));
        assert_eq!(
            o.exit(),
            0,
            "{name}: the run's write (70 + the failed step)"
        );
        if planted {
            planted_clean(name, &o);
            continue;
        }
        device_incomplete(name, &o, Class::Incomplete, "ppp_generic");
        assert_eq!(
            device_records(name, &o),
            [(1, 0, "ppp_generic".to_owned())],
            "{name}: one record, of the write"
        );
    }
}
