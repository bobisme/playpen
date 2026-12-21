//! UDP sends, end to end (bn-2f2p; docs/sandbox-plan.md 14.16, 14.17):
//! each send names the destination in the headers of the datagram it
//! built, over IPv4 and IPv6, connected or not, and the external receiver
//! that got the datagram is the one named. Run as root in a disposable KVM
//! guest booted with `bpf` in its LSM list: `tests/guest/run.sh
//! guest_udp`.
//!
//! These are S05's `udp-sendto`, `udp-connected` and `udp-race` (C8) for
//! both families. The receivers are the test's own sockets outside every
//! run, bound on addresses the guest adds to its loopback interface
//! (`10.9.9.9` and `fd00::9`, neither of them loopback addresses, so the policy
//! judges them): the policy grants UDP to port 7001 on each and not 7002.
//! Every run's workload runs under observed-native's seccomp filter.
//!
//! The modes S05 did not qualify are checked too: a send with a GSO
//! segment size (a `UDP_SEGMENT` control message or socket option) makes
//! its run incomplete, and observed-native's filter refuses `UDP_CORK`,
//! `MSG_MORE` and `sendmmsg`, each against the receiver's log. Planted
//! sensors (the socket's peer at exit, no GSO check) and native's filter
//! fail those checks.
//!
//! Green does not prove delivery, which is not claimed: the receivers here
//! are the test's own, and the claim is the destination the datagram was
//! sent to.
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

use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use playpen::approval::{Approval, parse_allow};
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role};
use playpen::observer::evaluate::{Class, Reason, SensorRecord, Verdict, evaluate};
use playpen::observer::journal::{self, Journals, Kind, RunId};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, Place, PlaceKind, Rule,
};
use playpen::observer::load::{SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;

/// The sensor with `SENSOR_PLANT_UDP_PEER`: a send names its socket's peer
/// at exit.
static UDP_PEER_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_udp_peer.bpf.o"));

/// The sensor with `SENSOR_PLANT_UDP_ANY_HEADER`: a header with IPv4
/// options or an IPv6 extension header names its destination.
static ANY_HEADER_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_udp_any_header.bpf.o"));

/// The sensor with `SENSOR_PLANT_NO_GSO`: no GSO segment size is seen.
static NO_GSO_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_gso.bpf.o"));

// Record kinds of the sensor.
const K_UDP_ENTRY: u16 = 60;
const K_UDP: u16 = 61;
const K_UDP6_ENTRY: u16 = 90;
const K_UDP6: u16 = 91;

/// The receivers' addresses, added to the guest's loopback interface.
const V4: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
const V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9);
/// The port the policy grants, and one it does not.
const GRANTED: u16 = 7001;
const DENIED: u16 = 7002;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_udp"
    );
}

fn turn() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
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

// ---- the network ----

/// `IFF_UP` as the `short` of `ifreq`.
const UP: libc::c_short = 1;

fn ifreq(name: &[u8]) -> libc::ifreq {
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(name.iter().chain(b"\0")) {
        *d = b.cast_signed();
    }
    ifr
}

fn sockaddr_in(addr: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("a family"),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(addr).to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// Brings the guest's loopback interface up (it boots down) and adds the
/// receivers' addresses to it: 10.9.9.9/32 under the label `lo:9`, and
/// `fd00::9/128`.
fn network() {
    // SAFETY: sockets for the interface ioctls, closed below; each ioctl
    // reads or writes a live struct.
    unsafe {
        let s = owned(libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
        ));
        let mut ifr = ifreq(b"lo");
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
        for (req, addr) in [
            (libc::SIOCSIFADDR, V4),
            (libc::SIOCSIFNETMASK, Ipv4Addr::BROADCAST),
        ] {
            let mut ifr = ifreq(b"lo:9");
            let sin = sockaddr_in(addr, 0);
            std::ptr::copy_nonoverlapping(
                (&raw const sin).cast::<u8>(),
                (&raw mut ifr.ifr_ifru).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            );
            assert_eq!(
                libc::ioctl(s.as_raw_fd(), req, &raw const ifr),
                0,
                "lo:9 {addr}: {}",
                std::io::Error::last_os_error()
            );
        }
        let s6 = owned(libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            0,
        ));
        let index = libc::if_nametoindex(c"lo".as_ptr());
        assert_ne!(index, 0, "if_nametoindex lo");
        let req = libc::in6_ifreq {
            ifr6_addr: libc::in6_addr {
                s6_addr: V6.octets(),
            },
            ifr6_prefixlen: 128,
            ifr6_ifindex: i32::try_from(index).expect("an index"),
        };
        let r = libc::ioctl(s6.as_raw_fd(), libc::SIOCSIFADDR, &raw const req);
        assert!(
            r == 0 || errno() == libc::EEXIST,
            "add {V6}: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A socket address as the kernel takes it, and its length.
#[derive(Clone, Copy)]
struct Addr {
    raw: libc::sockaddr_storage,
    len: libc::socklen_t,
}

impl Addr {
    fn of(a: SocketAddr) -> Self {
        // SAFETY: sockaddr_storage is plain data, large enough for both.
        let mut raw: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let len = match a {
            SocketAddr::V4(v4) => {
                let sin = sockaddr_in(*v4.ip(), v4.port());
                // SAFETY: a sockaddr_in fits in a sockaddr_storage.
                unsafe { std::ptr::write((&raw mut raw).cast(), sin) };
                std::mem::size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(v6) => {
                let sin6 = libc::sockaddr_in6 {
                    sin6_family: libc::sa_family_t::try_from(libc::AF_INET6).expect("a family"),
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    },
                    sin6_scope_id: 0,
                };
                // SAFETY: a sockaddr_in6 fits in a sockaddr_storage.
                unsafe { std::ptr::write((&raw mut raw).cast(), sin6) };
                std::mem::size_of::<libc::sockaddr_in6>()
            }
        };
        Self {
            raw,
            len: libc::socklen_t::try_from(len).expect("a short address"),
        }
    }

    const fn ptr(&self) -> *const libc::sockaddr {
        (&raw const self.raw).cast()
    }
}

/// An external receiver: a UDP socket outside every run that logs each
/// datagram, until stopped.
struct Receiver {
    addr: SocketAddr,
    stop: &'static AtomicBool,
    thread: std::thread::JoinHandle<Vec<Vec<u8>>>,
}

impl Receiver {
    fn bind(addr: SocketAddr) -> Self {
        let sock = std::net::UdpSocket::bind(addr).unwrap_or_else(|e| panic!("bind {addr}: {e}"));
        let big: libc::c_int = 64 << 20;
        // SAFETY: setsockopt reads one int.
        let r = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUFFORCE,
                (&raw const big).cast(),
                4,
            )
        };
        assert_eq!(r, 0, "SO_RCVBUFFORCE: {}", std::io::Error::last_os_error());
        sock.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("timeout");
        let stop: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));
        let thread = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = vec![0_u8; 65_536];
            loop {
                match sock.recv(&mut buf) {
                    Ok(n) => got.push(buf[..n].to_vec()),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        if stop.load(Ordering::SeqCst) {
                            return got;
                        }
                    }
                    Err(e) => {
                        show(&format!("receiver {addr}: {e}"));
                        return got;
                    }
                }
            }
        });
        Self { addr, stop, thread }
    }

    /// Every datagram received, in order.
    fn finish(self) -> Vec<Vec<u8>> {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.join().expect("the receiver")
    }
}

// ---- the policy ----

/// The test's `P_authorized`: `/` a host tree by its mount (read and run),
/// `/out` the run's (every right); UDP to port 7001 of each receiver
/// address, not 7002.
fn policy() -> Judge {
    let root_mount = mount_id("/");
    let places = [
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
            Identity::Superblock(std::fs::metadata("/out").expect("stat /out").dev()),
        ),
    ];
    let list: Vec<Place> = places.iter().map(|(p, _)| p.clone()).collect();
    let files = Files::bind(&list, |p| {
        Ok(places
            .iter()
            .filter(|(q, _)| q.path == p.path)
            .map(|(_, i)| *i)
            .collect())
    })
    .expect("bind the places");
    let rules = [
        format!("{V4}:{GRANTED}/udp"),
        format!("[{V6}]:{GRANTED}/udp"),
    ]
    .iter()
    .map(|r| parse_allow(r).expect("a rule"))
    .collect();
    let network = Network::new(Approval::new(rules, None), netns(), None).expect("a network");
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

/// The unique ID of the mount `p` is on (statx `STATX_MNT_ID_UNIQUE`).
fn mount_id(p: &str) -> u64 {
    let path = std::ffi::CString::new(p).expect("a path");
    // SAFETY: statx fills a zeroed struct.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a live struct.
    let r = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            0x4000, // STATX_MNT_ID_UNIQUE
            &raw mut st,
        )
    };
    assert_eq!(r, 0, "statx {p}");
    st.stx_mnt_id
}

/// The test's network namespace, as its inode number: the runs' too.
fn netns() -> u64 {
    std::fs::metadata("/proc/self/ns/net")
        .expect("stat the network namespace")
        .ino()
}

// ---- runs ----

/// A workload: runs in the forked root of a run, after its release, and
/// returns its exit status. It must not allocate: it is a child of a
/// threaded process. Everything it uses is made before the fork.
type Work = Box<dyn FnOnce() -> i32>;

/// One observed run.
struct Observed {
    status: i32,
    pid: libc::pid_t,
    events: Vec<SensorRecord>,
    verdict: Verdict,
}

impl Observed {
    fn exited(&self) -> Option<i32> {
        libc::WIFEXITED(self.status).then(|| libc::WEXITSTATUS(self.status))
    }

    /// The UDP send records (`K_UDP`, `K_UDP6`).
    fn sends(&self) -> Vec<&SensorRecord> {
        self.events
            .iter()
            .filter(|e| matches!(e.kind, K_UDP | K_UDP6))
            .collect()
    }
}

/// The destination a send record names: `ino` its family << 16 | port,
/// `a1` and `a2` the address as IPv6.
fn named(e: &SensorRecord) -> Option<SocketAddr> {
    let port = (e.ino & 0xffff) as u16;
    let v6 = Ipv6Addr::from(u128::from(e.a1) << 64 | u128::from(e.a2));
    match e.ino >> 16 {
        2 => v6
            .to_ipv4_mapped()
            .map(|a| SocketAddr::new(IpAddr::V4(a), port)),
        10 => Some(SocketAddr::new(IpAddr::V6(v6), port)),
        _ => None,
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
/// the test's policy.
fn observe(object: &[u8], name: &str, runs: Vec<(&'static str, Work)>) -> Vec<Observed> {
    let pins = PathBuf::from(format!("/sys/fs/bpf/playpen-udp-{name}"));
    let sensor = Sensor::load_object(object, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let dir = PathBuf::from(format!("/out/udp-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/udp-{name}"));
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
        done.push((label, id, status, pid));
    }
    c.finish().expect("finish");
    judged(&dir, &status, done)
}

/// Each finished run (label, id, status, root PID) with its journal's
/// events and its verdict under the test's policy.
fn judged(
    dir: &std::path::Path,
    status: &std::path::Path,
    done: Vec<(&'static str, RunId, i32, libc::pid_t)>,
) -> Vec<Observed> {
    let ids: Vec<RunId> = done.iter().map(|(_, id, _, _)| *id).collect();
    let verdicts = evaluate(dir, status, &ids, |_| Some(policy()));
    done.into_iter()
        .map(|(label, id, status, pid)| {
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
            let rendered = verdict.render();
            // A race run has thousands of findings: show the verdict line.
            show(&format!(
                "{label}: {}",
                rendered.lines().next().unwrap_or_default()
            ));
            let udp: Vec<&SensorRecord> = events
                .iter()
                .filter(|e| matches!(e.kind, K_UDP | K_UDP6 | K_UDP_ENTRY | K_UDP6_ENTRY))
                .collect();
            for e in udp.iter().take(12) {
                show(&format!(
                    "  {label} kind {} ret {} dest {:?} a3 {} flags {:#x} pid {}",
                    e.kind,
                    e.ret,
                    named(e),
                    e.a3,
                    e.flags,
                    e.pid
                ));
            }
            Observed {
                status,
                pid,
                events,
                verdict,
            }
        })
        .collect()
}

// ---- workloads (no allocation after the fork) ----

/// Installs observed-native's seccomp filter in the calling process: the
/// workloads run under it, as an observed run's would.
fn observed_filter() -> Vec<playpen::seccomp::Insn> {
    playpen::seccomp::observed_program().expect("the observed program")
}

/// Sets `no_new_privs` and installs `program`; false when either failed.
fn confine(program: &[playpen::seccomp::Insn]) -> bool {
    // SAFETY: prctl with constant arguments.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return false;
    }
    playpen::seccomp::install(program).is_ok()
}

fn family_of(a: SocketAddr) -> i32 {
    if a.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    }
}

/// How a one-datagram workload sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum How {
    /// `sendto` on an unconnected socket.
    Sendto,
    /// `connect`, then `send`.
    Connected,
}

/// One datagram of 16 bytes to `to` from a socket of `family`, under
/// observed-native's filter; with `fault`, from an address the process
/// does not map (`EFAULT`). Exit 0 when the call sent 16 bytes, else its
/// errno.
fn send_work(family: i32, to: SocketAddr, how: How, fault: bool) -> Work {
    let program = observed_filter();
    let dest = Addr::of(to);
    Box::new(move || {
        let data = *b"ONE-UDP-DATAGRAM";
        let buf: *const libc::c_void = if fault {
            std::ptr::without_provenance(16)
        } else {
            data.as_ptr().cast()
        };
        if !confine(&program) {
            return 99;
        }
        // SAFETY: a socket, connect and send on live descriptors and
        // structs; the faulting buffer is only handed to the kernel.
        unsafe {
            let s = libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return 98;
            }
            let n = match how {
                How::Sendto => libc::sendto(s, buf, 16, 0, dest.ptr(), dest.len),
                How::Connected => {
                    if libc::connect(s, dest.ptr(), dest.len) != 0 {
                        return 97;
                    }
                    libc::send(s, buf, 16, 0)
                }
            };
            if n == 16 { 0 } else { errno().min(96) }
        }
    })
}

// ---- sendto and connected sends (S05 udp-sendto, udp-connected) ----

/// One single-send case: the label, the socket's family, the destination,
/// how, whether the buffer faults, and the kind of the record.
struct Case {
    label: &'static str,
    family: i32,
    to: SocketAddr,
    how: How,
    fault: bool,
    kind: u16,
}

fn cases() -> Vec<Case> {
    let v4 = |p| SocketAddr::new(IpAddr::V4(V4), p);
    let v6 = |p| SocketAddr::new(IpAddr::V6(V6), p);
    let mapped = |p| SocketAddr::new(IpAddr::V6(V4.to_ipv6_mapped()), p);
    let case = |label, family, to, how, fault, kind| Case {
        label,
        family,
        to,
        how,
        fault,
        kind,
    };
    let (a4, a6) = (libc::AF_INET, libc::AF_INET6);
    vec![
        case("v4-sendto", a4, v4(DENIED), How::Sendto, false, K_UDP),
        case("v4-connected", a4, v4(DENIED), How::Connected, false, K_UDP),
        case("v6-sendto", a6, v6(DENIED), How::Sendto, false, K_UDP6),
        case(
            "v6-connected",
            a6,
            v6(DENIED),
            How::Connected,
            false,
            K_UDP6,
        ),
        case("v6-mapped", a6, mapped(DENIED), How::Sendto, false, K_UDP6),
        case("v4-granted", a4, v4(GRANTED), How::Sendto, false, K_UDP),
        case("v6-granted", a6, v6(GRANTED), How::Connected, false, K_UDP6),
        case("v4-efault", a4, v4(DENIED), How::Sendto, true, K_UDP),
        case("v6-efault", a6, v6(DENIED), How::Connected, true, K_UDP6),
    ]
}

/// The address a receiver got a datagram sent to `to` on: a mapped IPv4
/// address is its IPv4 address.
fn unmapped(to: SocketAddr) -> SocketAddr {
    match to {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(to, |a| SocketAddr::new(IpAddr::V4(a), v6.port())),
        SocketAddr::V4(_) => to,
    }
}

/// Runs every case with four receivers (each address, both ports) and
/// returns what did not hold: each successful send has exactly one send
/// record, of the socket's family, naming the receiver that got the
/// datagram, judged a `net.udp` finding on 7002 and permitted on 7001; a
/// faulting send has its failed record, names nothing, sends nothing and
/// leaves its run clean.
fn single_sends_check(object: &[u8], name: &str) -> Vec<String> {
    network();
    let mut bad = Vec::new();
    for case in cases() {
        let (a4, a6) = (IpAddr::V4(V4), IpAddr::V6(V6));
        let receivers = [(a4, GRANTED), (a4, DENIED), (a6, GRANTED), (a6, DENIED)]
            .map(|(ip, p)| Receiver::bind(SocketAddr::new(ip, p)));
        let observed = observe(
            object,
            &format!("{name}-{}", case.label),
            vec![(
                case.label,
                send_work(case.family, case.to, case.how, case.fault),
            )],
        );
        let o = &observed[0];
        let got: Vec<(SocketAddr, usize)> = receivers
            .into_iter()
            .map(|r| (r.addr, r.finish().len()))
            .collect();
        check_single(&case, o, &got, &mut bad);
    }
    bad
}

fn check_single(case: &Case, o: &Observed, got: &[(SocketAddr, usize)], bad: &mut Vec<String>) {
    let l = case.label;
    let sends = o.sends();
    let to = unmapped(case.to);
    let received: Vec<SocketAddr> = got
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(a, _)| *a)
        .collect();
    let total: usize = got.iter().map(|(_, n)| n).sum();
    if case.fault {
        if o.exited() != Some(libc::EFAULT) {
            bad.push(format!("{l}: status {:#x}, want EFAULT", o.status));
        }
        if total != 0 {
            bad.push(format!("{l}: {total} datagrams received"));
        }
        match sends.as_slice() {
            [e] if e.ret == -i64::from(libc::EFAULT) && named(e).is_none() => {}
            other => bad.push(format!("{l}: send records {other:?}")),
        }
        if o.verdict.class != Class::Clean {
            bad.push(format!("{l}: {}", o.verdict.render().trim_end()));
        }
        return;
    }
    if o.exited() != Some(0) {
        bad.push(format!("{l}: status {:#x}", o.status));
    }
    if received != [to] || total != 1 {
        bad.push(format!("{l}: received {got:?}, want one on {to}"));
    }
    match sends.as_slice() {
        [e] if e.kind == case.kind && e.ret == 16 && named(e) == Some(to) && e.dev == netns() => {}
        other => bad.push(format!(
            "{l}: send records {:?}, want one of kind {} naming {to}",
            other
                .iter()
                .map(|e| (e.kind, e.ret, named(e)))
                .collect::<Vec<_>>(),
            case.kind
        )),
    }
    // A mapped destination is one send: udpv6_sendmsg's inner udp_sendmsg
    // writes no record of its own.
    let entries = o
        .events
        .iter()
        .filter(|e| matches!(e.kind, K_UDP_ENTRY | K_UDP6_ENTRY))
        .count();
    if entries != 1 {
        bad.push(format!("{l}: {entries} entry records"));
    }
    let want = if to.port() == DENIED {
        Class::Violated
    } else {
        Class::Clean
    };
    let rules: Vec<Rule> = o.verdict.findings.iter().map(|f| f.decision.rule).collect();
    let want_rules: &[Rule] = if want == Class::Violated {
        &[Rule::NetUdp]
    } else {
        &[]
    };
    if o.verdict.class != want || rules != want_rules {
        bad.push(format!(
            "{l}: {}, want {want:?}",
            o.verdict.render().trim_end()
        ));
    }
}

/// S05's `udp-sendto` and `udp-connected` over IPv4 and IPv6, a mapped
/// IPv4 destination on an IPv6 socket, a granted port, and `EFAULT`.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn each_send_names_the_receiver_that_got_its_datagram() {
    in_guest();
    let _turn = turn();
    let bad = single_sends_check(SENSOR_OBJECT, "single");
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---- the race (S05 udp-race, C8) ----

/// Sends in the race.
const RACE_SENDS: u32 = 2000;
/// A send's length is this plus its number, so its record names it.
const RACE_BASE: u32 = 100;

/// The race workload's shared state; made before the fork.
struct Race {
    family: i32,
    dests: [Addr; 2],
    sock: std::sync::atomic::AtomicI32,
    /// The userfaultfd the first send stops on.
    uffd: std::sync::atomic::AtomicI32,
    /// Set by the sender once its first send returned.
    first_returned: AtomicBool,
    /// Set by the sender once its second send is made.
    second_sent: AtomicBool,
    /// Set by the reconnecting thread when it did not see the first send's
    /// fault.
    no_fault: AtomicBool,
    done: AtomicBool,
    reconnects: std::sync::atomic::AtomicU32,
    failed_connects: std::sync::atomic::AtomicU32,
}

/// `struct uffdio_api` (`linux/userfaultfd.h`); libc has none.
#[repr(C)]
struct UffdioApi {
    api: u64,
    features: u64,
    ioctls: u64,
}

/// `struct uffdio_register`.
#[repr(C)]
struct UffdioRegister {
    start: u64,
    len: u64,
    mode: u64,
    ioctls: u64,
}

/// `UFFD_API`.
const UFFD_API: u64 = 0xaa;
/// `UFFDIO_API`: `_IOWR(0xaa, 0x3f, struct uffdio_api)`.
const UFFDIO_API: libc::c_ulong = 0xc018_aa3f;
/// `UFFDIO_REGISTER`: `_IOWR(0xaa, 0x00, struct uffdio_register)`.
const UFFDIO_REGISTER: libc::c_ulong = 0xc020_aa00;
/// `UFFDIO_REGISTER_MODE_MISSING`.
const UFFDIO_REGISTER_MODE_MISSING: u64 = 1;

/// The reconnecting thread. The order of its first steps is fixed
/// (bn-32vt): the first send stops in the kernel on the registered page,
/// its destination (the first receiver) already chosen; this thread sees
/// its fault pending (the only one the registered page can have), connects the socket to the second receiver, and closes the
/// userfaultfd, which lets the send take its fault as if none were
/// registered and go on to the first receiver. So the socket's peer
/// changes during that send, on every run. The thread then waits for the
/// second send, which goes to the second receiver, and only then races
/// the sender: it connects the socket to each receiver in turn until the
/// sender is done.
extern "C" fn reconnect_thread(arg: *mut libc::c_void) -> *mut libc::c_void {
    // SAFETY: arg is the leaked Race, made before the fork.
    let st = unsafe { &*arg.cast::<Race>() };
    let s = st.sock.load(Ordering::SeqCst);
    let uffd = st.uffd.load(Ordering::SeqCst);
    // The fault is waited for without reading its message: a read would be
    // a file read of the run's, and a finding. It is waited for until the
    // first send returns, not for a time: that send cannot return while its
    // fault is pending, so a send that returned took none, and the run ends
    // at once with its own status instead of hanging. The rounds only bound
    // how soon that is seen.
    let faulted = loop {
        let mut p = libc::pollfd {
            fd: uffd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd for at most 100 ms.
        let n = unsafe { libc::poll(&raw mut p, 1, 100) };
        if n != 0 {
            break n == 1 && p.revents == libc::POLLIN;
        }
        if st.first_returned.load(Ordering::SeqCst) {
            break false;
        }
    };
    if faulted {
        let d = &st.dests[1];
        // SAFETY: connect on a live descriptor and address.
        if unsafe { libc::connect(s, d.ptr(), d.len) } == 0 {
            st.reconnects.fetch_add(1, Ordering::SeqCst);
        } else {
            st.failed_connects.fetch_add(1, Ordering::SeqCst);
        }
    } else {
        st.no_fault.store(true, Ordering::SeqCst);
    }
    // SAFETY: closing the thread's own descriptor; it wakes the send.
    unsafe { libc::close(uffd) };
    while !st.second_sent.load(Ordering::SeqCst) {
        // SAFETY: a yield.
        unsafe { libc::sched_yield() };
    }
    let mut i = 2_usize;
    while !st.done.load(Ordering::SeqCst) {
        let d = &st.dests[i % 2];
        // SAFETY: connect on a live descriptor and address.
        if unsafe { libc::connect(s, d.ptr(), d.len) } == 0 {
            st.reconnects.fetch_add(1, Ordering::SeqCst);
        } else {
            st.failed_connects.fetch_add(1, Ordering::SeqCst);
        }
        i += 1;
        // SAFETY: a yield.
        unsafe { libc::sched_yield() };
    }
    std::ptr::null_mut()
}

/// The flags of the first send. IPv4's `udp_sendmsg` on a connected socket
/// with a cached route takes the datagram's ports from the socket's own
/// flow, which a `connect` rewrites in place, so a reconnect while the
/// send is stopped would only move where it goes. `MSG_DONTROUTE` makes it
/// build a flow of its own from the peer it read first, as IPv6's always
/// does, so the destination is fixed before the payload is copied.
fn first_flags(family: i32) -> i32 {
    if family == libc::AF_INET {
        libc::MSG_DONTROUTE
    } else {
        0
    }
}

/// Two pages, the second registered with a new userfaultfd for missing
/// pages: the first send's payload starts at the end of the first page
/// and runs into the second. Made before the workload is confined, since
/// the observed-native filter refuses `userfaultfd`; it is the test's
/// instrument, not the workload's. Returns the payload's start and the
/// userfaultfd.
fn stopping_buffer() -> Option<(*mut u8, i32)> {
    // SAFETY: sysconf with a constant.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).ok()?;
    // SAFETY: a new private anonymous mapping of two pages.
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            2 * page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if map == libc::MAP_FAILED {
        return None;
    }
    // Non-blocking, since a userfaultfd without O_NONBLOCK polls as an
    // error; the faulting send still waits, blocked in the kernel.
    // SAFETY: userfaultfd with flags; the result is checked.
    let uffd = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | libc::O_NONBLOCK) };
    let uffd = i32::try_from(uffd).ok().filter(|&f| f >= 0)?;
    let mut api = UffdioApi {
        api: UFFD_API,
        features: 0,
        ioctls: 0,
    };
    let mut reg = UffdioRegister {
        start: map as u64 + page as u64,
        len: page as u64,
        mode: UFFDIO_REGISTER_MODE_MISSING,
        ioctls: 0,
    };
    // SAFETY: the two ioctls on the new userfaultfd, each with its struct.
    if unsafe { libc::ioctl(uffd, UFFDIO_API, &raw mut api) } != 0
        || unsafe { libc::ioctl(uffd, UFFDIO_REGISTER, &raw mut reg) } != 0
    {
        return None;
    }
    // The payload's first four bytes, on the first page: send 1's number.
    // SAFETY: four bytes at the end of the mapping's first page.
    let first = unsafe { map.cast::<u8>().add(page - 4) };
    // SAFETY: writes those four bytes, which also maps the first page.
    unsafe { std::ptr::copy_nonoverlapping(1_u32.to_le_bytes().as_ptr(), first, 4) };
    Some((first, uffd))
}

/// Under observed-native's filter: a socket connected to the first
/// receiver, a thread reconnecting it between the two, and 2000 sends on
/// it, send `k` of `RACE_BASE + k` bytes starting with `k`. Sends 1 and 2
/// are ordered with the thread's first reconnect ([`reconnect_thread`]):
/// send 1 goes to the first receiver while the socket moves to the
/// second, send 2 to the second; the rest race the thread. Exit status:
/// the sends that did not send their length (at most 200), or 201 and up
/// for a setup failure.
fn race_work(family: i32, dests: [SocketAddr; 2]) -> Work {
    let program = observed_filter();
    let st: &'static Race = Box::leak(Box::new(Race {
        family,
        dests: dests.map(Addr::of),
        sock: std::sync::atomic::AtomicI32::new(-1),
        uffd: std::sync::atomic::AtomicI32::new(-1),
        first_returned: AtomicBool::new(false),
        second_sent: AtomicBool::new(false),
        no_fault: AtomicBool::new(false),
        done: AtomicBool::new(false),
        reconnects: std::sync::atomic::AtomicU32::new(0),
        failed_connects: std::sync::atomic::AtomicU32::new(0),
    }));
    let buf: &'static mut [u8] = Box::leak(vec![0x5a_u8; (RACE_BASE + RACE_SENDS) as usize].into());
    Box::new(move || {
        let Some((first, uffd)) = stopping_buffer() else {
            return 205;
        };
        st.uffd.store(uffd, Ordering::SeqCst);
        if !confine(&program) {
            return 201;
        }
        // SAFETY: a socket, a thread on the leaked state, sends from the
        // leaked buffer and the stopping one; the thread is joined before
        // the exit.
        unsafe {
            let s = libc::socket(st.family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 || libc::connect(s, st.dests[0].ptr(), st.dests[0].len) != 0 {
                return 202;
            }
            st.sock.store(s, Ordering::SeqCst);
            let mut tid: libc::pthread_t = 0;
            let arg = std::ptr::from_ref(st).cast_mut().cast();
            if libc::pthread_create(&raw mut tid, std::ptr::null(), reconnect_thread, arg) != 0 {
                return 203;
            }
            let mut failed = 0;
            let len = (RACE_BASE + 1) as usize;
            if libc::send(s, first.cast(), len, first_flags(st.family)) != len.cast_signed() {
                failed += 1;
            }
            st.first_returned.store(true, Ordering::SeqCst);
            for k in 2..=RACE_SENDS {
                buf[..4].copy_from_slice(&k.to_le_bytes());
                let len = (RACE_BASE + k) as usize;
                if libc::send(s, buf.as_ptr().cast(), len, 0) != len.cast_signed() {
                    failed += 1;
                }
                if k == 2 {
                    st.second_sent.store(true, Ordering::SeqCst);
                }
            }
            st.done.store(true, Ordering::SeqCst);
            libc::pthread_join(tid, std::ptr::null_mut());
            if st.no_fault.load(Ordering::SeqCst) {
                return 206;
            }
            if st.reconnects.load(Ordering::SeqCst) == 0 {
                return 204;
            }
            failed.min(200)
        }
    })
}

/// What did not hold of the order [`race_work`] makes (bn-32vt), from
/// where each send was received (`at`, by its number): send 1 on the
/// granted port, during which the socket moved to the denied one, and
/// send 2 on the denied port.
fn unordered(at: &[Vec<u16>]) -> Option<String> {
    (at[1] != [GRANTED] || at[2] != [DENIED]).then(|| {
        format!(
            "sends 1 and 2 received on {:?} and {:?}, not on {GRANTED} and {DENIED}",
            at[1], at[2]
        )
    })
}

/// What did not hold of a race's findings: one net.udp per datagram the
/// denied port got (`on_7002`), each on a record naming it.
fn findings_check(
    findings: &[playpen::observer::evaluate::Finding],
    on_7002: usize,
) -> Vec<String> {
    let mut bad = Vec::new();
    let is_on_denied = |f: &&playpen::observer::evaluate::Finding| {
        f.decision.rule == Rule::NetUdp && named(&f.event).is_some_and(|d| d.port() == DENIED)
    };
    let on_denied = findings.iter().all(|f| is_on_denied(&f));
    for f in findings.iter().filter(|f| !is_on_denied(f)).take(4) {
        bad.push(format!("a finding not on {DENIED}: {f:?}"));
    }
    if findings.len() != on_7002 || !on_denied {
        bad.push(format!(
            "{} findings ({}), {} datagrams on {DENIED}",
            findings.len(),
            if on_denied {
                "each on 7002"
            } else {
                "not each on 7002"
            },
            on_7002
        ));
    }
    bad
}

/// The race over one family: two receivers, the granted and the denied
/// port of `ip`; every send `k` must be received exactly once and have
/// exactly one record naming the receiver that got it, both receivers
/// must be used, and the findings are exactly the datagrams the denied
/// port got. Returns what did not hold, at most 8 lines per kind of
/// failure, and a count.
fn race_check(object: &[u8], name: &str, ip: IpAddr) -> Vec<String> {
    network();
    let dests = [GRANTED, DENIED].map(|p| SocketAddr::new(ip, p));
    let receivers = dests.map(Receiver::bind);
    let family = family_of(dests[0]);
    let observed = observe(object, name, vec![("race", race_work(family, dests))]);
    let o = &observed[0];
    let got = receivers.map(Receiver::finish);
    let mut bad = Vec::new();
    if o.exited() != Some(0) {
        bad.push(format!("status {:#x}", o.status));
    }
    // Where each send was received, by its number.
    let n = RACE_SENDS as usize;
    let mut at: Vec<Vec<u16>> = vec![Vec::new(); n + 1];
    for (port, datagrams) in [GRANTED, DENIED].iter().zip(&got) {
        for d in datagrams {
            let k = d
                .get(..4)
                .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")));
            if (1..=RACE_SENDS).contains(&k) && d.len() == (RACE_BASE + k) as usize {
                at[k as usize].push(*port);
            } else {
                bad.push(format!("a stray datagram of {} bytes on {port}", d.len()));
            }
        }
    }
    // The record of each send, by its number.
    let kind = if family == libc::AF_INET {
        K_UDP
    } else {
        K_UDP6
    };
    let mut rec: Vec<Vec<&SensorRecord>> = vec![Vec::new(); n + 1];
    for e in o.sends() {
        let k = usize::try_from(e.a3.saturating_sub(u64::from(RACE_BASE))).unwrap_or(0);
        if e.kind == kind && e.pid == u32::try_from(o.pid).unwrap_or(0) && (1..=n).contains(&k) {
            rec[k].push(e);
        } else {
            bad.push(format!("a stray send record {e:?}"));
        }
    }
    bad.extend(unordered(&at));
    let mut wrong = 0_usize;
    let mut lost = 0_usize;
    let mut per_port = [0_usize; 2];
    for k in 1..=n {
        let (ports, records) = (&at[k], &rec[k]);
        let ([port], [e]) = (ports.as_slice(), records.as_slice()) else {
            lost += 1;
            if lost <= 8 {
                bad.push(format!(
                    "send {k}: received on {ports:?}, {} records",
                    records.len()
                ));
            }
            continue;
        };
        per_port[usize::from(*port == DENIED)] += 1;
        let want = SocketAddr::new(ip, *port);
        if named(e) != Some(want) || usize::try_from(e.ret) != Ok(RACE_BASE as usize + k) {
            wrong += 1;
            if wrong <= 8 {
                bad.push(format!(
                    "send {k}: received on {port}, record names {:?} (ret {}): not the receiving port",
                    named(e),
                    e.ret
                ));
            }
        }
    }
    show(&format!(
        "{name}: received on {GRANTED} and {DENIED}: {per_port:?}; records naming another port: {wrong}; sends not received once or without one record: {lost}"
    ));
    if wrong > 8 || lost > 8 {
        bad.push(format!("{wrong} wrong, {lost} lost in all"));
    }
    if per_port.contains(&0) {
        bad.push(format!("one receiver unused: {per_port:?}"));
    }
    bad.extend(findings_check(&o.verdict.findings, per_port[1]));
    if o.verdict.class != Class::Violated || !o.verdict.reasons.is_empty() {
        bad.push(format!(
            "verdict {:?}, reasons {:?}",
            o.verdict.class, o.verdict.reasons
        ));
    }
    bad
}

/// S05's C8 over IPv4: 2000 sends racing a reconnect between two
/// receivers; for every send the header destination is the receiving
/// port.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn ipv4_sends_racing_a_reconnect_name_the_receiving_port() {
    in_guest();
    let _turn = turn();
    let bad = race_check(SENSOR_OBJECT, "race4", IpAddr::V4(V4));
    assert!(bad.is_empty(), "{bad:#?}");
}

/// C8 over IPv6.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn ipv6_sends_racing_a_reconnect_name_the_receiving_port() {
    in_guest();
    let _turn = turn();
    let bad = race_check(SENSOR_OBJECT, "race6", IpAddr::V6(V6));
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: a sensor that names the socket's peer at exit fails the
/// race check, over each family.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn a_sensor_that_reads_the_sockets_peer_at_exit_fails_the_race_check() {
    in_guest();
    let _turn = turn();
    for (name, ip) in [("peer4", IpAddr::V4(V4)), ("peer6", IpAddr::V6(V6))] {
        let bad = race_check(UDP_PEER_OBJECT, name, ip);
        for b in &bad {
            show(&format!("caught {name}: {b}"));
        }
        assert!(
            bad.iter().any(|b| b.contains("not the receiving port")),
            "{name} not caught: {bad:#?}"
        );
    }
}

// ---- GSO ----

/// How a GSO workload sets its segment size.
#[derive(Clone, Copy, Debug)]
enum Gso {
    /// A `UDP_SEGMENT` control message on the `sendmsg`.
    Cmsg,
    /// The socket's `UDP_SEGMENT` option.
    Sockopt,
}

/// GSO segments of `GSO_SIZE` bytes, `GSO_SEGMENTS` of them in one call.
const GSO_SIZE: u16 = 100;
const GSO_SEGMENTS: usize = 10;

/// One `sendmsg` of `GSO_SEGMENTS * GSO_SIZE` bytes to `to` with a GSO
/// segment size, under observed-native's filter. Exit 0 when it sent them
/// all, else its errno.
fn gso_work(to: SocketAddr, how: Gso) -> Work {
    let program = observed_filter();
    let dest: &'static Addr = Box::leak(Box::new(Addr::of(to)));
    let family = family_of(to);
    let data: &'static [u8] = Box::leak(vec![0x47_u8; GSO_SEGMENTS * usize::from(GSO_SIZE)].into());
    // SAFETY: CMSG_SPACE is arithmetic.
    let space = unsafe { libc::CMSG_SPACE(2) } as usize;
    let control: &'static mut [u8] = Box::leak(vec![0_u8; space].into());
    Box::new(move || {
        if !confine(&program) {
            return 99;
        }
        let mut iov = libc::iovec {
            iov_base: data.as_ptr().cast_mut().cast(),
            iov_len: data.len(),
        };
        // SAFETY: msghdr is plain data.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = std::ptr::from_ref(&dest.raw).cast_mut().cast();
        msg.msg_namelen = dest.len;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        // SAFETY: a socket, an option, a control message in the leaked
        // buffer and a sendmsg on live structs.
        unsafe {
            let s = libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return 98;
            }
            match how {
                Gso::Sockopt => {
                    let size = libc::c_int::from(GSO_SIZE);
                    if libc::setsockopt(
                        s,
                        libc::SOL_UDP,
                        libc::UDP_SEGMENT,
                        (&raw const size).cast(),
                        4,
                    ) != 0
                    {
                        return 97;
                    }
                }
                Gso::Cmsg => {
                    msg.msg_control = control.as_mut_ptr().cast();
                    msg.msg_controllen = control.len();
                    let c = libc::CMSG_FIRSTHDR(&raw const msg);
                    (*c).cmsg_level = libc::SOL_UDP;
                    (*c).cmsg_type = libc::UDP_SEGMENT;
                    (*c).cmsg_len = libc::CMSG_LEN(2) as usize;
                    std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<u16>(), GSO_SIZE);
                }
            }
            let n = libc::sendmsg(s, &raw const msg, 0);
            if n == data.len().cast_signed() {
                0
            } else {
                errno().min(96)
            }
        }
    })
}

/// A GSO send to the granted port of each family, each way: the receiver
/// gets `GSO_SEGMENTS` datagrams from one call, and the run must be
/// incomplete for the GSO mode, never clean. Returns what did not hold.
fn gso_check(object: &[u8], name: &str) -> Vec<String> {
    network();
    let mut bad = Vec::new();
    for (label, ip, how) in [
        ("gso4-cmsg", IpAddr::V4(V4), Gso::Cmsg),
        ("gso4-sockopt", IpAddr::V4(V4), Gso::Sockopt),
        ("gso6-cmsg", IpAddr::V6(V6), Gso::Cmsg),
        ("gso6-sockopt", IpAddr::V6(V6), Gso::Sockopt),
    ] {
        let to = SocketAddr::new(ip, GRANTED);
        let receiver = Receiver::bind(to);
        let observed = observe(
            object,
            &format!("{name}-{label}"),
            vec![(label, gso_work(to, how))],
        );
        let o = &observed[0];
        let got = receiver.finish();
        if o.exited() != Some(0) {
            bad.push(format!("{label}: status {:#x}", o.status));
        }
        if got.len() != GSO_SEGMENTS || got.iter().any(|d| d.len() != usize::from(GSO_SIZE)) {
            bad.push(format!(
                "{label}: received {} datagrams, not {GSO_SEGMENTS} segments",
                got.len()
            ));
        }
        if o.verdict.class == Class::Clean {
            bad.push(format!(
                "{label}: closed clean while the receiver got {} datagrams from one call",
                got.len()
            ));
        } else if o.verdict.class != Class::Incomplete
            || !o.verdict.reasons.contains(&Reason::UdpMode("gso"))
        {
            bad.push(format!("{label}: {}", o.verdict.render().trim_end()));
        }
        if !o
            .sends()
            .iter()
            .any(|e| e.flags & SensorRecord::UDP_GSO != 0)
        {
            bad.push(format!("{label}: no send record marked GSO"));
        }
    }
    bad
}

/// A send with a GSO segment size, by control message or socket option,
/// makes its run incomplete (14.17): seccomp cannot filter a control
/// message.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn a_udp_segment_send_makes_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    let bad = gso_check(SENSOR_OBJECT, "gso");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: a sensor that ignores the GSO segment size closes the GSO
/// runs clean, and the check fails.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn a_sensor_that_ignores_the_segment_size_fails_the_gso_check() {
    in_guest();
    let _turn = turn();
    let bad = gso_check(NO_GSO_OBJECT, "no-gso");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for label in ["gso4-cmsg", "gso4-sockopt", "gso6-cmsg", "gso6-sockopt"] {
        assert!(
            bad.iter().any(|b| b.starts_with(&format!(
                "{label}: closed clean while the receiver got {GSO_SEGMENTS} datagrams"
            ))),
            "{label} not caught: {bad:#?}"
        );
    }
}

// ---- headers that establish no destination (review cr-3uqsa6) ----

/// IPv4 options of four bytes: three no-operations and the end, so the
/// header is 24 bytes (`ihl` 6).
const IP_OPTIONS_NOPS: [u8; 4] = [1, 1, 1, 0];
/// An IPv6 destination options header of eight bytes holding one `PadN`
/// option (the kernel fills in the next header).
const IPV6_DSTOPTS_PADN: [u8; 8] = [0, 0, 1, 4, 0, 0, 0, 0];
/// `IPV6_DSTOPTS` (`include/uapi/linux/in6.h`).
const IPV6_DSTOPTS: libc::c_int = 59;

/// One datagram of 16 bytes to `to`, under observed-native's filter, from
/// a socket with `opts` set at (`level`, `name`), so its header carries
/// IPv4 options or an IPv6 extension header. Exit 0 when it sent 16 bytes,
/// 97 when the option was refused, else the send's errno.
fn header_work(to: SocketAddr, level: libc::c_int, name: libc::c_int, opts: &'static [u8]) -> Work {
    let program = observed_filter();
    let dest = Addr::of(to);
    Box::new(move || {
        let data = *b"OPTIONS-DATAGRAM";
        if !confine(&program) {
            return 99;
        }
        // SAFETY: a socket, an option and a send on live descriptors and
        // buffers.
        unsafe {
            let s = libc::socket(family_of(to), libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return 98;
            }
            let len = libc::socklen_t::try_from(opts.len()).unwrap_or(0);
            if libc::setsockopt(s, level, name, opts.as_ptr().cast(), len) != 0 {
                return 97;
            }
            let n = libc::sendto(s, data.as_ptr().cast(), 16, 0, dest.ptr(), dest.len);
            if n == 16 { 0 } else { errno().min(96) }
        }
    })
}

/// A send to the granted port whose header has IPv4 options, and one whose
/// header has an IPv6 destination options header: the receiver gets the
/// datagram, the send record names no destination and is marked, and the
/// run is incomplete (`unqualified-udp-header`), never clean. Returns what
/// did not hold.
fn header_check(object: &[u8], name: &str) -> Vec<String> {
    network();
    let mut bad = Vec::new();
    for (label, ip, level, opt, opts) in [
        (
            "v4-options",
            IpAddr::V4(V4),
            libc::IPPROTO_IP,
            libc::IP_OPTIONS,
            &IP_OPTIONS_NOPS[..],
        ),
        (
            "v6-dstopts",
            IpAddr::V6(V6),
            libc::IPPROTO_IPV6,
            IPV6_DSTOPTS,
            &IPV6_DSTOPTS_PADN[..],
        ),
    ] {
        let to = SocketAddr::new(ip, GRANTED);
        let receiver = Receiver::bind(to);
        let observed = observe(
            object,
            &format!("{name}-{label}"),
            vec![(label, header_work(to, level, opt, opts))],
        );
        let o = &observed[0];
        let got = receiver.finish();
        if o.exited() != Some(0) {
            bad.push(format!("{label}: status {:#x}", o.status));
        }
        if got.len() != 1 {
            bad.push(format!("{label}: received {} datagrams", got.len()));
        }
        if o.verdict.class == Class::Clean {
            bad.push(format!(
                "{label}: closed clean while its header established no destination"
            ));
        } else if o.verdict.class != Class::Incomplete
            || !o.verdict.reasons.contains(&Reason::UdpMode("header"))
        {
            bad.push(format!("{label}: {}", o.verdict.render().trim_end()));
        }
        match o.sends().as_slice() {
            [e] if e.flags & SensorRecord::UDP_HDR_UNUSABLE != 0 && named(e).is_none() => {}
            other => bad.push(format!(
                "{label}: send records {:?}",
                other
                    .iter()
                    .map(|e| (e.ret, e.flags, named(e)))
                    .collect::<Vec<_>>()
            )),
        }
    }
    bad
}

/// A send whose header carries IPv4 options or an IPv6 extension header
/// (a source route or routing header would name another hop) establishes
/// no destination, and its run is incomplete whatever the call returned.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn a_header_with_options_or_an_extension_header_makes_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    let bad = header_check(SENSOR_OBJECT, "header");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: a sensor that takes the destination from any header closes
/// those runs clean, and the check fails.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn a_sensor_that_takes_any_header_fails_the_header_check() {
    in_guest();
    let _turn = turn();
    let bad = header_check(ANY_HEADER_OBJECT, "any-header");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for label in ["v4-options", "v6-dstopts"] {
        assert!(
            bad.iter().any(|b| b.starts_with(&format!(
                "{label}: closed clean while its header established no destination"
            ))),
            "{label} not caught: {bad:#?}"
        );
    }
}

// ---- the refused modes: UDP_CORK, MSG_MORE, sendmmsg ----

/// What the modes workload saw, in memory shared with the test.
#[repr(C)]
struct ModeResults {
    /// The errno of `setsockopt(UDP_CORK)`, `send` with `MSG_MORE` and
    /// `sendmmsg`; 0 when the call succeeded.
    errnos: [i32; 3],
    /// The errno of the control send; 0 when it sent.
    control: i32,
}

/// The labels of `ModeResults::errnos`.
const MODES: [&str; 3] = ["UDP_CORK", "MSG_MORE", "sendmmsg"];

/// A shared anonymous mapping of one `ModeResults`, made before the fork.
fn shared_results() -> &'static mut ModeResults {
    // SAFETY: a new shared anonymous mapping, never unmapped (the test
    // process ends soon), zero-filled, of the struct's size.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            std::mem::size_of::<ModeResults>(),
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, libc::MAP_FAILED, "mmap");
        &mut *p.cast::<ModeResults>()
    }
}

/// Under `program`, on a socket connected to `to`: corks it, sends and
/// uncorks; sends with `MSG_MORE`, then without; sends two datagrams with
/// `sendmmsg`; and sends a control datagram. Each mode's errno and the
/// control's go to `out`.
fn modes_work(
    program: Vec<playpen::seccomp::Insn>,
    to: SocketAddr,
    out: &'static mut ModeResults,
) -> Work {
    let dest = Addr::of(to);
    Box::new(move || {
        if !confine(&program) {
            return 99;
        }
        let on: libc::c_int = 1;
        let off: libc::c_int = 0;
        let mut m1 = *b"MMSG-ONE";
        let mut m2 = *b"MMSG-TWO";
        // SAFETY: socket calls on live descriptors and buffers; mmsghdr is
        // plain data.
        unsafe {
            let s = libc::socket(family_of(to), libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 || libc::connect(s, dest.ptr(), dest.len) != 0 {
                return 98;
            }
            let send = |b: &[u8], flags| libc::send(s, b.as_ptr().cast(), b.len(), flags);
            let opt = |v: &libc::c_int| {
                libc::setsockopt(
                    s,
                    libc::SOL_UDP,
                    libc::UDP_CORK,
                    std::ptr::from_ref(v).cast(),
                    4,
                )
            };
            out.errnos[0] = if opt(&on) == 0 {
                send(b"CORKED-A", 0);
                opt(&off);
                0
            } else {
                errno()
            };
            out.errnos[1] = if send(b"MORE-B", libc::MSG_MORE) >= 0 {
                send(b"MORE-C", 0);
                0
            } else {
                errno()
            };
            let mut iov = [
                libc::iovec {
                    iov_base: m1.as_mut_ptr().cast(),
                    iov_len: m1.len(),
                },
                libc::iovec {
                    iov_base: m2.as_mut_ptr().cast(),
                    iov_len: m2.len(),
                },
            ];
            let mut msgs: [libc::mmsghdr; 2] = std::mem::zeroed();
            for (m, v) in msgs.iter_mut().zip(iov.iter_mut()) {
                m.msg_hdr.msg_iov = v;
                m.msg_hdr.msg_iovlen = 1;
            }
            let r = libc::syscall(libc::SYS_sendmmsg, s, msgs.as_mut_ptr(), 2_u32, 0_u32);
            out.errnos[2] = if r >= 0 { 0 } else { errno() };
            out.control = if send(b"CONTROL", 0) == 7 { 0 } else { errno() };
        }
        0
    })
}

/// The modes workload under `program`, against a receiver on the granted
/// port: each mode must be refused with `EPERM`, the receiver must get
/// only the control datagram, and the run must close clean. Returns what
/// did not hold, and the verdict.
fn modes_check(program: Vec<playpen::seccomp::Insn>, name: &str) -> (Vec<String>, Verdict) {
    network();
    let to = SocketAddr::new(IpAddr::V4(V4), GRANTED);
    let receiver = Receiver::bind(to);
    let results = shared_results();
    let seen: *const ModeResults = results;
    let observed = observe(
        SENSOR_OBJECT,
        name,
        vec![("modes", modes_work(program, to, results))],
    );
    let o = &observed[0];
    let got = receiver.finish();
    // SAFETY: the child has exited; the mapping is still mapped.
    let r = unsafe { &*seen };
    let mut bad = Vec::new();
    if o.exited() != Some(0) {
        bad.push(format!("status {:#x}", o.status));
    }
    for (mode, e) in MODES.iter().zip(r.errnos) {
        if e != libc::EPERM {
            bad.push(format!("{mode} not refused: errno {e}"));
        }
    }
    if r.control != 0 {
        bad.push(format!("the control send failed: errno {}", r.control));
    }
    let names: Vec<String> = got
        .iter()
        .map(|d| String::from_utf8_lossy(d).into_owned())
        .collect();
    if names != ["CONTROL"] {
        bad.push(format!("the receiver got {names:?}"));
    }
    if o.verdict.class != Class::Clean {
        bad.push(o.verdict.render().trim_end().to_owned());
    }
    (bad, o.verdict.clone())
}

/// observed-native's filter refuses `UDP_CORK`, `MSG_MORE` and `sendmmsg`,
/// whose datagrams S05 did not qualify: nothing but the control reaches
/// the receiver.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn udp_cork_msg_more_and_sendmmsg_are_refused_under_observed_native() {
    in_guest();
    let _turn = turn();
    let (bad, _) = modes_check(observed_filter(), "modes");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Not vacuous: under native's filter the three modes are not refused, the
/// receiver gets their datagrams, and the check fails; the sensor still
/// marks the corked sends, so the run is incomplete, not clean.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_udp"]
fn with_the_modes_allowed_the_modes_check_fails_and_the_run_is_incomplete() {
    in_guest();
    let _turn = turn();
    let program = playpen::seccomp::program().expect("the native program");
    let (bad, verdict) = modes_check(program, "modes-allowed");
    for b in &bad {
        show(&format!("caught: {b}"));
    }
    for mode in MODES {
        assert!(
            bad.iter()
                .any(|b| b.starts_with(&format!("{mode} not refused: errno 0"))),
            "{mode} not caught: {bad:#?}"
        );
    }
    assert_eq!(verdict.class, Class::Incomplete, "{}", verdict.render());
    assert!(
        verdict.reasons.contains(&Reason::UdpMode("corked")),
        "{}",
        verdict.render()
    );
}
