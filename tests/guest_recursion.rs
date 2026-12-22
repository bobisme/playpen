//! The sensor's programs are not skipped for a run's own tasks
//! (docs/sandbox-plan.md 14.22, bn-1jih). Run as root in a disposable KVM
//! guest: `tests/guest/run.sh guest_recursion`.
//!
//! A tracing program's recursion guard is one counter per program per CPU,
//! held while the program runs, and a trampoline program runs preemptible:
//! a task preempted inside one made the kernel skip that program for every
//! other task on the CPU until it ran again. A busy Go program read
//! incomplete in almost every run that way and an enrolled build in some.
//! The sensor's hottest hooks are now kprobe kinds, which run with
//! preemption off.
//!
//! Each run loads the released sensor, enrolls a forked root, runs the
//! workload, closes the run, evaluates its journal against a policy that
//! grants what the workload does, and reads each program's misses over the
//! run, with the sensor's own reading and apart from it. At the bench's
//! load (nothing else running in the guest) every run must read clean with
//! no program skipped. With eight CPU-bound threads beside the run on the
//! guest's four vCPUs, no kprobe program may be skipped, and a run in
//! which a program that is still a tracing program was skipped must read
//! incomplete. The plant makes the kprobe programs skip on purpose, and
//! every run that skipped must read incomplete. And the same calls under a
//! test build whose hot programs are trampoline programs again must leave
//! the same records as under the released sensor.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::ffi::CString;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use playpen::approval::{Approval, parse_allow};
use playpen::observed;
use playpen::observer::collect::{CollectError, Collector, Config, Live, Role, SensorRecord};
use playpen::observer::evaluate::{Class, Reason, Verdict, evaluate};
use playpen::observer::journal::{self, Journals, RunId};
use playpen::observer::judge::{
    Access, Authorized, Files, Identity, Judge, Network, Place, PlaceKind,
};
use playpen::observer::load::{self, SENSOR_OBJECT, Sensor};
use playpen::observer::origin::Origins;

/// The sensor with `SENSOR_TEST`: its `tcfg` map takes test settings.
static TEST_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_test.bpf.o"));
/// `tcfg[T_NO_RET_STACK]` of the test build: a thread group whose new
/// tasks and execs read as having no function-graph return stack.
const T_NO_RET_STACK: u32 = 7;

const GO: &str = "/usr/bin/playpen-go-busy";
const BUILD_SRC: &str = "/out/rec-src";
const UNITS: usize = 48;
/// The servers' address, on `lo` under the label `lo:9`. The host's
/// loopback cannot be approved, so the workload talks to this one.
const HOST: Ipv4Addr = Ipv4Addr::new(10, 9, 9, 9);
/// The IPv6 sink's address, `fd00::9/128` on `lo`, for the comparison's
/// `udpv6_sendmsg` calls.
const HOST6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 9);
const HTTP_PORT: u16 = 7101;
const UDP_PORT: u16 = 7102;
/// CPU-bound threads beside each run in the contention tests, on the
/// guest's four vCPUs: the load at which the released sensor missed in 10
/// of 10 Go runs and 2 of 10 builds (14.22).
const HOGS: usize = 8;
const RUNS: usize = 40;
/// The programs that record a run's every read, write and send, which the
/// sensor runs as kprobe programs (14.22): none of them may be skipped,
/// whatever kind the object gives them.
const HOT: [&str; 16] = [
    "x_vfs_write",
    "x_vfs_writev",
    "x_vfs_read",
    "x_vfs_readv",
    "n_unix_dgram_sendmsg",
    "x_unix_dgram_sendmsg",
    "n_tcp_sendmsg",
    "x_tcp_sendmsg",
    "n_unix_stream_sendmsg",
    "x_unix_stream_sendmsg",
    "n_udp_sendmsg",
    "ip_send_skb",
    "x_udp_sendmsg",
    "n_udpv6_sendmsg",
    "ip6_send_skb",
    "x_udpv6_sendmsg",
];

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_recursion"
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

fn owned(fd: i64) -> OwnedFd {
    assert!(fd >= 0, "a descriptor: {}", std::io::Error::last_os_error());
    // SAFETY: fd is a descriptor this process opened and owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).expect("a descriptor")) }
}

fn pipe() -> (i32, i32) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    p.into()
}

fn fresh_dir(p: &str) {
    match std::fs::remove_dir_all(p) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("remove {p}: {e}"),
    }
    std::fs::create_dir_all(p).unwrap_or_else(|e| panic!("mkdir {p}: {e}"));
}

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

fn ifreq(name: &[u8]) -> libc::ifreq {
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(name) {
        *d = b.cast_signed();
    }
    ifr
}

/// Brings `lo` up (the guest boots it down) and adds [`HOST`]/32 to it
/// under the label `lo:9`.
fn network() {
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = owned(i64::from(unsafe {
        libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    }));
    let mut ifr = ifreq(b"lo");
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
    for (req, addr) in [
        (libc::SIOCSIFADDR, HOST),
        (libc::SIOCSIFNETMASK, Ipv4Addr::BROADCAST),
    ] {
        let mut ifr = ifreq(b"lo:9");
        let sin = libc::sockaddr_in {
            sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("a family"),
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(addr).to_be(),
            },
            sin_zero: [0; 8],
        };
        // SAFETY: the sockaddr_in fits in the ifreq's union, and the ioctl
        // reads a live ifreq.
        let r = unsafe {
            std::ptr::copy_nonoverlapping(
                (&raw const sin).cast::<u8>(),
                (&raw mut ifr.ifr_ifru).cast::<u8>(),
                std::mem::size_of::<libc::sockaddr_in>(),
            );
            libc::ioctl(s.as_raw_fd(), req, &raw const ifr)
        };
        assert_eq!(r, 0, "lo:9 {addr}: {}", std::io::Error::last_os_error());
    }
    // SAFETY: a socket for the IPv6 address ioctl, owned below.
    let s6 = owned(i64::from(unsafe {
        libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0)
    }));
    // SAFETY: a NUL-terminated name.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    assert_ne!(index, 0, "if_nametoindex lo");
    let req = libc::in6_ifreq {
        ifr6_addr: libc::in6_addr {
            s6_addr: HOST6.octets(),
        },
        ifr6_prefixlen: 128,
        ifr6_ifindex: i32::try_from(index).expect("an index"),
    };
    // SAFETY: SIOCSIFADDR reads a live in6_ifreq.
    let r = unsafe { libc::ioctl(s6.as_raw_fd(), libc::SIOCSIFADDR, &raw const req) };
    assert!(
        r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST),
        "add {HOST6}: {}",
        std::io::Error::last_os_error()
    );
}

/// What the workloads do, granted: `/` a host tree to read and run, `/out`
/// the run's own, `/proc` and `/sys` to read, `/dev/null` to read and
/// write; HTTP and UDP to the test's servers and DNS to its resolver.
///
/// And `anon_inodefs`, as `observed-native` grants it
/// ([`observed::anonymous_grant`]): Go's runtime wakes its network poller
/// through an eventfd of its own, which without the grant reads as an
/// out-of-policy read and write.
fn policy() -> Judge {
    let null = std::fs::metadata("/dev/null").expect("stat /dev/null");
    assert!(null.file_type().is_char_device(), "/dev/null a device");
    let anon = observed::anonymous_grant().unwrap_or_else(|e| panic!("{e}"));
    let places = [
        (
            Place {
                path: PathBuf::from("anon_inodefs"),
                kind: anon.kind,
                access: anon.access,
            },
            anon.identity,
        ),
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
                path: PathBuf::from("/proc"),
                kind: PlaceKind::HostTree,
                access: Access::READ,
            },
            Identity::Mount(mount_id("/proc")),
        ),
        (
            Place {
                path: PathBuf::from("/sys"),
                kind: PlaceKind::HostTree,
                access: Access::READ,
            },
            Identity::Mount(mount_id("/sys")),
        ),
        (
            Place {
                path: PathBuf::from("/dev/null"),
                kind: PlaceKind::Devices,
                access: Access::READ_WRITE,
            },
            Identity::Device(null.rdev()),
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
        format!("{HOST}:{HTTP_PORT}/tcp"),
        format!("{HOST}:{UDP_PORT}/udp"),
        format!("{HOST}:53/udp"),
        format!("[{HOST6}]:{UDP_PORT}/udp"),
    ]
    .iter()
    .map(|r| parse_allow(r).unwrap_or_else(|e| panic!("{e}")))
    .collect();
    let netns = std::fs::metadata("/proc/self/ns/net")
        .expect("stat the network namespace")
        .ino();
    let network =
        Network::new(Approval::new(rules, None), netns, None).expect("a network authority");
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

type Work = Box<dyn FnOnce() -> i32>;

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

/// Forks a child that waits for a byte on the returned pipe, then runs
/// `work` and exits with its code.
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
    (pid, owned(pidfd), owned(i64::from(go_w)))
}

/// One observed run.
struct Observed {
    /// The root's wait status.
    status: i32,
    verdict: Verdict,
    /// Each program the kernel skipped over the run, as the sensor reports
    /// it: name and misses.
    missed: Vec<(String, u64)>,
    /// The skips read here, apart from the sensor's own reading: every
    /// program's `recursion_misses` and every kprobe.multi link's `missed`.
    read_here: u64,
    /// Of those, the kprobe programs' (a program with a kprobe.multi link).
    kprobe_skips: u64,
    /// The programs the status log's `RECURSION` lines name (bn-1rik).
    named: Vec<String>,
    /// The sensor's records in the run's journal.
    records: Vec<SensorRecord>,
}

/// Before the run's root is released: the sensor and the root's PID.
type Arm<'a> = &'a dyn Fn(&mut Sensor, libc::pid_t);

/// The collector's settings: the service's, but 20 s to drain the ring at
/// close, not 2 s. Here the collector is the test's debug build, sharing
/// the four vCPUs with the workload and, in the contention tests, eight
/// CPU-bound threads: there two of 40 Go runs closed undrained after 2 s,
/// with no program skipped (bn-1jih's perm2 run). An undrained close still
/// reads incomplete.
fn collector_config() -> Config {
    Config {
        close_drain: Duration::from_secs(20),
        ..Config::default()
    }
}

/// The programs the `RECURSION` lines of the status log at `status` name for
/// the run `id` alone (bn-1rik), sorted, each as often as it is named.
fn named_in(status: &Path, id: RunId, name: &str) -> Vec<String> {
    let log = std::fs::read_to_string(status).expect("the status log");
    let mut named: Vec<String> = log
        .lines()
        .filter_map(|l| l.strip_prefix("RECURSION programs="))
        .filter_map(|l| l.strip_suffix(&format!(" runs={id}")))
        .flat_map(|l| l.split(','))
        .map(|p| p.split_once(":+").expect("a rise").0.to_owned())
        .collect();
    named.sort();
    if !named.is_empty() {
        show(&format!("{name}: the status log names {named:?}"));
    }
    named
}

fn observe(name: &str, work: Work, object: &[u8], arm: Arm<'_>) -> Observed {
    let pins = PathBuf::from(format!("/sys/fs/bpf/playpen-rec-{name}"));
    let mut sensor = Sensor::load_object(object, &pins).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins(pins.clone());
    let (pid, pidfd, go) = park(work);
    arm(&mut sensor, pid);
    let origins = Origins::of(&sensor).expect("the sensor's origin maps");
    let dir = PathBuf::from(format!("/out/rec-{name}"));
    std::fs::create_dir(&dir).expect("make the journal directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod the journal directory");
    let logs = PathBuf::from(format!("/tiny/rec-{name}"));
    std::fs::create_dir(&logs).expect("make the status log's directory");
    let status = logs.join("status.log");
    let journals = Journals::start(journal::Config::new(dir.clone(), status.clone()))
        .unwrap_or_else(|e| panic!("start the journals: {e}"));
    let before = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let (here_before, kp_before) = skips_read_here(&pins, &before);
    let mut col =
        Collector::new(sensor.epoch(), journals, collector_config(), &before).expect("collector");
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
    assert_eq!(nix::unistd::write(&go, b"g").expect("release"), 1);
    let end = Instant::now() + Duration::from_secs(600);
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
    loop {
        match col.close(slot, &mut src, Instant::now()) {
            Ok(_) => break,
            Err(CollectError::Live { .. }) => {}
            Err(e) => panic!("close {name}: {e}"),
        }
        assert!(Instant::now() < end, "{name}: live count not 0");
        col.poll(&mut src, Instant::now());
        std::thread::sleep(Duration::from_millis(1));
    }
    origins
        .release(enrolled)
        .unwrap_or_else(|e| panic!("release {name}: {e}"));
    let after = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    let (here_after, kp_after) = skips_read_here(&pins, &after);
    col.finish().expect("finish");
    let scan = journal::read_journal(&dir.join(format!("run-{id}.journal")), id)
        .unwrap_or_else(|e| panic!("read the journal of {name}: {e}"));
    assert_eq!(scan.defect, None, "{name}: a bad record on disk");
    let records = scan
        .records
        .iter()
        .filter(|r| r.kind == journal::Kind::Event)
        .map(|r| SensorRecord::decode(&r.payload).expect("an event decodes"))
        .collect();
    let verdict = evaluate(&dir, &status, &[id], |_| Some(policy()))
        .into_iter()
        .find(|v| v.run == id)
        .unwrap_or_else(|| panic!("{name}: no verdict"));
    let named = named_in(&status, id, name);
    let missed = after
        .iter()
        .zip(&before)
        .filter(|(a, b)| a.misses != b.misses)
        .map(|(a, b)| (a.name.clone(), a.misses - b.misses))
        .collect();
    Observed {
        status: st,
        verdict,
        missed,
        read_here: here_after - here_before,
        kprobe_skips: kp_after - kp_before,
        named,
        records,
    }
}

fn sys_bpf(cmd: u32, attr: &mut [u8; 128]) -> i64 {
    // SAFETY: attr is a zero-padded bpf_attr of 128 bytes for cmd.
    unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), 128_usize) }
}

/// `BPF_OBJ_GET_INFO_BY_FD` into `info`.
fn info_of(fd: &OwnedFd, info: &mut [u64]) {
    let mut attr = [0_u8; 128];
    let len = u32::try_from(std::mem::size_of_val(info)).expect("a small struct");
    attr[0..4].copy_from_slice(&u32::try_from(fd.as_raw_fd()).expect("fd").to_ne_bytes());
    attr[4..8].copy_from_slice(&len.to_ne_bytes());
    attr[8..16].copy_from_slice(&(info.as_mut_ptr() as u64).to_ne_bytes());
    assert!(
        sys_bpf(15, &mut attr) >= 0,
        "object info: {}",
        std::io::Error::last_os_error()
    );
}

/// The sensor's skips read with the kernel's own calls, not with
/// [`Sensor::recursion_misses`]: each program's `recursion_misses`
/// (`bpf_prog_info` offset 208), by ID, and the `missed` of each pinned
/// kprobe.multi link (`bpf_link_info` type 8, offset 32). Returns all of
/// them and the kprobe programs' alone.
fn skips_read_here(pins: &Path, programs: &[playpen::observer::load::Misses]) -> (u64, u64) {
    let mut total = 0;
    let mut kprobes = 0;
    for p in programs {
        let mut attr = [0_u8; 128];
        attr[0..4].copy_from_slice(&p.id.to_ne_bytes());
        let fd = owned(sys_bpf(13, &mut attr)); // BPF_PROG_GET_FD_BY_ID
        let mut info = [0_u64; 40];
        info_of(&fd, &mut info);
        let own = info[208 / 8];
        total += own;
        let link = c(pins
            .join(format!("link-{}", p.name))
            .to_str()
            .expect("a UTF-8 path"));
        let mut attr = [0_u8; 128];
        attr[0..8].copy_from_slice(&(link.as_ptr() as u64).to_ne_bytes());
        let fd = sys_bpf(7, &mut attr); // BPF_OBJ_GET
        if fd < 0 {
            continue;
        }
        let fd = owned(fd);
        let mut info = [0_u64; 16];
        info_of(&fd, &mut info);
        if info[0] & 0xffff_ffff == 8 {
            total += info[32 / 8];
            kprobes += own + info[32 / 8];
        }
    }
    (total, kprobes)
}

/// In the run: `argv` with output appended to `out`.
fn exec_work(out: &str, argv: &[&str], tmp: &str) -> Work {
    let out = c(out);
    let argv: Vec<CString> = argv.iter().map(|a| c(a)).collect();
    let envp: Vec<CString> = [
        "PATH=/usr/bin".to_owned(),
        format!("HOME={tmp}"),
        format!("TMPDIR={tmp}"),
        "LANG=C".to_owned(),
        "GODEBUG=netdns=go".to_owned(),
    ]
    .iter()
    .map(|a| c(a))
    .collect();
    Box::new(move || {
        let mut a: [*const libc::c_char; 16] = [std::ptr::null(); 16];
        for (d, s) in a.iter_mut().zip(argv.iter()).take(15) {
            *d = s.as_ptr();
        }
        let mut e: [*const libc::c_char; 8] = [std::ptr::null(); 8];
        for (d, s) in e.iter_mut().zip(envp.iter()).take(7) {
            *d = s.as_ptr();
        }
        // SAFETY: file calls and an exec with NUL-terminated strings.
        unsafe {
            let f = libc::open(
                out.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_APPEND | libc::O_CLOEXEC,
                0o600,
            );
            if f < 0 {
                return 126;
            }
            libc::dup2(f, 1);
            libc::dup2(f, 2);
            libc::execve(a[0], a.as_ptr(), e.as_ptr());
        }
        127
    })
}

/// Calls through each hooked function in [`calls_work`].
const CALLS: usize = 100;

fn sockaddr_in(a: Ipv4Addr, port: u16) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("a family"),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(a).to_be(),
        },
        sin_zero: [0; 8],
    }
}

/// In the run, from the forked root itself (no exec, so nothing else runs
/// in it): [`CALLS`] calls through each function the sensor hooks with a
/// kprobe program (14.22), each of a length the comparison names: `write`
/// of 1 byte and `writev` of 3 in 2 vectors to a file in `tmp`, `read` of
/// 1 and `readv` of 3 in 2 vectors of it, UDP datagrams of 8 bytes to
/// [`HOST`] and [`HOST6`], sends of 5 bytes on a TCP connection to the
/// HTTP server, and of 7 and 9 bytes on a Unix stream and a Unix datagram
/// socket pair, each read back. Exits 0, or with the step that failed.
fn calls_work(tmp: &str) -> Work {
    let file = c(&format!("{tmp}/calls"));
    let udp = sockaddr_in(HOST, UDP_PORT);
    let tcp = sockaddr_in(HOST, HTTP_PORT);
    let udp6 = libc::sockaddr_in6 {
        sin6_family: libc::sa_family_t::try_from(libc::AF_INET6).expect("a family"),
        sin6_port: UDP_PORT.to_be(),
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: HOST6.octets(),
        },
        sin6_scope_id: 0,
    };
    Box::new(move || {
        // SAFETY: system calls on the calls' own descriptors, buffers and
        // addresses; nothing allocates in the forked child.
        unsafe {
            match file_calls(&file) {
                0 => socket_calls(&udp, &udp6, &tcp),
                step => step,
            }
        }
    })
}

/// A buffer as the system calls take it.
fn buf(s: &[u8]) -> *mut libc::c_void {
    s.as_ptr().cast_mut().cast()
}

/// The length of a socket address of type `T`.
const fn addr_len<T>() -> libc::socklen_t {
    #[allow(clippy::cast_possible_truncation, reason = "a socket address is small")]
    let n = size_of::<T>() as libc::socklen_t;
    n
}

/// [`calls_work`]'s file calls: 0, or the step that failed.
///
/// # Safety
///
/// System calls only.
unsafe fn file_calls(file: &CString) -> i32 {
    let data = *b"0123";
    let mut one = [0_u8; 1];
    let mut two = [0_u8; 2];
    // SAFETY: the caller's; each call gets live buffers of the lengths it is given.
    unsafe {
        let fd = libc::open(
            file.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC,
            0o600,
        );
        if fd < 0 {
            return 1;
        }
        let out = [
            libc::iovec {
                iov_base: buf(&data[..1]),
                iov_len: 1,
            },
            libc::iovec {
                iov_base: buf(&data[1..3]),
                iov_len: 2,
            },
        ];
        for _ in 0..CALLS {
            if libc::write(fd, buf(&data), 1) != 1 {
                return 2;
            }
            if libc::writev(fd, out.as_ptr(), 2) != 3 {
                return 3;
            }
        }
        if libc::lseek(fd, 0, libc::SEEK_SET) != 0 {
            return 4;
        }
        let back = [
            libc::iovec {
                iov_base: one.as_mut_ptr().cast(),
                iov_len: 1,
            },
            libc::iovec {
                iov_base: two.as_mut_ptr().cast(),
                iov_len: 2,
            },
        ];
        for _ in 0..CALLS {
            if libc::read(fd, one.as_mut_ptr().cast(), 1) != 1 {
                return 5;
            }
            if libc::readv(fd, back.as_ptr(), 2) != 3 {
                return 6;
            }
        }
        libc::close(fd);
    }
    0
}

/// [`calls_work`]'s socket calls: 0, or the step that failed.
///
/// # Safety
///
/// System calls only.
unsafe fn socket_calls(
    udp: &libc::sockaddr_in,
    udp6: &libc::sockaddr_in6,
    tcp: &libc::sockaddr_in,
) -> i32 {
    let data = *b"0123456789";
    let mut back = [0_u8; 16];
    // SAFETY: the caller's; each call gets live buffers and addresses of
    // the lengths it is given.
    unsafe {
        let v4 = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        let v6 = libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if v4 < 0 || v6 < 0 {
            return 7;
        }
        for _ in 0..CALLS {
            let to = std::ptr::from_ref(udp).cast::<libc::sockaddr>();
            if libc::sendto(v4, buf(&data), 8, 0, to, addr_len::<libc::sockaddr_in>()) != 8 {
                return 8;
            }
            let to = std::ptr::from_ref(udp6).cast::<libc::sockaddr>();
            if libc::sendto(v6, buf(&data), 8, 0, to, addr_len::<libc::sockaddr_in6>()) != 8 {
                return 9;
            }
        }
        let conn = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        let to = std::ptr::from_ref(tcp).cast::<libc::sockaddr>();
        if conn < 0 || libc::connect(conn, to, addr_len::<libc::sockaddr_in>()) != 0 {
            return 10;
        }
        for _ in 0..CALLS {
            if libc::send(conn, buf(&data), 5, libc::MSG_NOSIGNAL) != 5 {
                return 11;
            }
        }
        libc::close(conn);
        for (ty, len, step) in [(libc::SOCK_STREAM, 7, 12), (libc::SOCK_DGRAM, 9, 14)] {
            let mut pair = [0_i32; 2];
            if libc::socketpair(libc::AF_UNIX, ty | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) != 0 {
                return step;
            }
            for _ in 0..CALLS {
                if libc::send(pair[0], buf(&data), len, libc::MSG_NOSIGNAL) != len.cast_signed() {
                    return step + 1;
                }
                let got = libc::recv(pair[1], back.as_mut_ptr().cast(), len, libc::MSG_WAITALL);
                if got != len.cast_signed() {
                    return step + 1;
                }
            }
        }
    }
    0
}

fn http_server(l: std::net::TcpListener, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        l.set_nonblocking(true).expect("nonblocking");
        let mut served = 0;
        while !stop.load(Ordering::SeqCst) {
            match l.accept() {
                Ok((mut s, _)) => {
                    served += 1;
                    std::thread::spawn(move || {
                        let _ = s.set_nonblocking(false);
                        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0_u8; 4096];
                        let mut seen = Vec::new();
                        while let Ok(k) = s.read(&mut buf) {
                            if k == 0 {
                                break;
                            }
                            seen.extend_from_slice(&buf[..k]);
                            if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        if seen.starts_with(b"GET") {
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n",
                            );
                        } else {
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            while let Ok(k) = s.read(&mut buf) {
                                if k == 0 {
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(_) => std::thread::sleep(Duration::from_millis(2)),
            }
        }
        served
    })
}

/// Answers A queries with [`HOST`] and every other query with no data.
fn dns_server(u: std::net::UdpSocket, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        u.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("a read timeout");
        let mut answered = 0;
        let mut buf = [0_u8; 1500];
        while !stop.load(Ordering::SeqCst) {
            let Ok((n, from)) = u.recv_from(&mut buf) else {
                continue;
            };
            if n < 17 {
                continue;
            }
            let mut i = 12;
            while i < n && buf[i] != 0 {
                i += 1 + buf[i] as usize;
            }
            if i + 5 > n {
                continue;
            }
            let qtype = u16::from_be_bytes([buf[i + 1], buf[i + 2]]);
            let qend = i + 5;
            let mut r = Vec::with_capacity(qend + 16);
            r.extend_from_slice(&buf[..2]);
            r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(qtype == 1), 0, 0, 0, 0]);
            r.extend_from_slice(&buf[12..qend]);
            if qtype == 1 {
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(&HOST.octets());
            }
            let _ = u.send_to(&r, from);
            answered += 1;
        }
        answered
    })
}

/// A UDP sink drained by a thread of its own.
fn udp_sink(u: std::net::UdpSocket, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        u.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("a read timeout");
        let mut got = 0;
        let mut buf = [0_u8; 2048];
        while !stop.load(Ordering::SeqCst) {
            if let Ok(n) = u.recv(&mut buf) {
                got += n;
            }
        }
        got
    })
}

/// 48 C units of 40 functions each and a Makefile that builds them into
/// `$(O)`, as the bench's build does.
fn write_build() {
    let d = Path::new(BUILD_SRC);
    std::fs::create_dir_all(d).expect("the build's directory");
    let put = |name: &str, text: &str| std::fs::write(d.join(name), text).expect("a source");
    for i in 0..UNITS {
        let mut f = String::from(
            "#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n",
        );
        for j in 0..40 {
            let _ = write!(
                f,
                "\nstatic double helper_{i}_{j}(double x, int k) {{\n    double acc = 0; char buf[64];\n    for (int t = 0; t < k; t++) {{ acc += sin(x * t) / (1 + t); snprintf(buf, sizeof buf, \"%d\", t); acc += strlen(buf); }}\n    return acc;\n}}\n"
            );
        }
        let _ = writeln!(f, "double unit_{i}(double x) {{ double s = 0;");
        for j in 0..40 {
            let _ = writeln!(f, "  s += helper_{i}_{j}(x + {j}, {});", j % 7 + 3);
        }
        f.push_str("  return s; }\n");
        put(&format!("u{i}.c"), &f);
    }
    let mut m = String::from("#include <stdio.h>\n");
    for i in 0..UNITS {
        let _ = writeln!(m, "double unit_{i}(double);");
    }
    m.push_str("int main(void) { double s = 0;\n");
    for i in 0..UNITS {
        let _ = writeln!(m, "  s += unit_{i}(1.5);");
    }
    m.push_str("  printf(\"%f\\n\", s); return 0; }\n");
    put("main.c", &m);
    let objs: Vec<String> = (0..UNITS).map(|i| format!("$(O)/u{i}.o")).collect();
    put(
        "Makefile",
        &format!(
            "all: $(O)/prog\n$(O)/prog: {} $(O)/main.o\n\tgcc -o $@ $^ -lm\n$(O)/%.o: %.c | $(O)\n\tgcc -O2 -c -o $@ $<\n$(O):\n\tmkdir -p $@\n",
            objs.join(" ")
        ),
    );
}

/// The test's servers, its CPU-bound threads and, for the plant, threads
/// that call the BPF map system call in a loop; all stopped on drop.
struct Bench {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<usize>>,
}

impl Bench {
    fn start(hogs: usize, map_callers: usize) -> Self {
        network();
        let stop = Arc::new(AtomicBool::new(false));
        let at = |p| SocketAddr::new(IpAddr::V4(HOST), p);
        let http = std::net::TcpListener::bind(at(HTTP_PORT)).expect("an HTTP listener");
        let dns = std::net::UdpSocket::bind(at(53)).expect("a DNS socket on port 53");
        let sink = std::net::UdpSocket::bind(at(UDP_PORT)).expect("a UDP sink");
        let sink6 = std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V6(HOST6), UDP_PORT))
            .expect("an IPv6 UDP sink");
        let mut threads = vec![
            http_server(http, stop.clone()),
            dns_server(dns, stop.clone()),
            udp_sink(sink, stop.clone()),
            udp_sink(sink6, stop.clone()),
        ];
        for _ in 0..hogs {
            let stop = stop.clone();
            threads.push(std::thread::spawn(move || {
                let mut x = 0_usize;
                while !stop.load(Ordering::Relaxed) {
                    x = std::hint::black_box(x.wrapping_add(1));
                }
                x
            }));
        }
        for cpu in 0..map_callers {
            threads.push(map_caller(cpu, stop.clone()));
        }
        Self { stop, threads }
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// A thread on `cpu` that looks up a one-entry array map of its own with
/// the BPF system call in a loop. The kernel holds `bpf_prog_active`
/// across each lookup with preemption on (`bpf_disable_instrumentation`),
/// so a kprobe program that fires on the CPU while the thread is preempted
/// there is skipped and counted (14.22).
fn map_caller(cpu: usize, stop: Arc<AtomicBool>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        // SAFETY: a zeroed cpu_set_t with one CPU set, for this thread.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            libc::CPU_SET(cpu, &mut set);
            libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set);
        }
        let mut attr = [0_u8; 128];
        attr[0..4].copy_from_slice(&2_u32.to_ne_bytes()); // BPF_MAP_TYPE_ARRAY
        attr[4..8].copy_from_slice(&4_u32.to_ne_bytes());
        attr[8..12].copy_from_slice(&8_u32.to_ne_bytes());
        attr[12..16].copy_from_slice(&1_u32.to_ne_bytes());
        let map = owned(sys_bpf(0, &mut attr)); // BPF_MAP_CREATE
        let key = 0_u32;
        let mut value = 0_u64;
        let mut calls = 0;
        while !stop.load(Ordering::Relaxed) {
            let mut attr = [0_u8; 128];
            attr[0..4].copy_from_slice(&u32::try_from(map.as_raw_fd()).expect("fd").to_ne_bytes());
            attr[8..16].copy_from_slice(&(std::ptr::from_ref(&key) as u64).to_ne_bytes());
            attr[16..24].copy_from_slice(&(std::ptr::from_mut(&mut value) as u64).to_ne_bytes());
            assert_eq!(sys_bpf(1, &mut attr), 0, "BPF_MAP_LOOKUP_ELEM");
            calls += 1;
        }
        calls
    })
}

/// One run of `work` ("go" or "build") under the released sensor,
/// observed and reported.
fn run(work: &str, name: &str) -> (Observed, String) {
    run_with(work, name, SENSOR_OBJECT, &|_, _| {})
}

fn run_with(work: &str, name: &str, object: &[u8], arm: Arm<'_>) -> (Observed, String) {
    let out = format!("/out/rec-w/{name}.out");
    let tmp = format!("/out/rec-t-{name}");
    let obj = format!("/out/rec-b-{name}");
    fresh_dir(&tmp);
    let host = HOST.to_string();
    let (hp, up) = (HTTP_PORT.to_string(), UDP_PORT.to_string());
    let w = match work {
        "go" => exec_work(&out, &[GO, &host, &hp, &up, "4"], &tmp),
        "calls" => calls_work(&tmp),
        _ => exec_work(
            &out,
            &[
                "/usr/bin/make",
                "-s",
                "-j4",
                "-C",
                BUILD_SRC,
                &format!("O={obj}"),
            ],
            &tmp,
        ),
    };
    let t = Instant::now();
    let o = observe(name, w, object, arm);
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    let reasons: Vec<String> = o.verdict.reasons.iter().map(ToString::to_string).collect();
    let missed: Vec<String> = o.missed.iter().map(|(n, k)| format!("{n}={k}")).collect();
    show(&format!(
        "run {name}: status {:#x} {:.1}s class {:?} reasons [{}] misses [{}] read here {} (kprobe programs {})",
        o.status,
        t.elapsed().as_secs_f64(),
        o.verdict.class,
        reasons.join(","),
        missed.join(","),
        o.read_here,
        o.kprobe_skips
    ));
    for f in o.verdict.findings.iter().take(12) {
        show(&format!("  finding {name}: {:?} {:?}", f.event, f.decision));
    }
    if o.verdict.findings.len() > 12 {
        show(&format!(
            "  finding {name}: and {} more",
            o.verdict.findings.len() - 12
        ));
    }
    if o.status != 0 || o.verdict.class != Class::Clean {
        let cut: String = text.chars().take(800).collect();
        show(&format!("  out {name}: {}", cut.replace('\n', " | ")));
    }
    for p in [tmp, obj] {
        let _ = std::fs::remove_dir_all(p);
    }
    let _ = std::fs::remove_dir_all(format!("/out/rec-{name}"));
    (o, text)
}

/// Runs `work` [`RUNS`] times at the bench's load (nothing else running
/// in the guest) and wants every run to exit 0 and read clean, with no
/// program skipped.
fn every_run_clean(work: &str) {
    in_guest();
    let _turn = turn();
    fresh_dir("/out/rec-w");
    if work == "build" {
        write_build();
    }
    let bench = Bench::start(0, 0);
    let mut bad = Vec::new();
    for i in 0..RUNS {
        let name = format!("{work}-{i}");
        let (o, text) = run(work, &name);
        let ok = o.status == 0
            && o.verdict.class == Class::Clean
            && o.missed.is_empty()
            && o.read_here == 0
            && (work != "go" || text.contains("go ok"));
        if !ok {
            bad.push(name);
        }
    }
    drop(bench);
    show(&format!(
        "summary {work}: {} of {RUNS} runs clean with no miss",
        RUNS - bad.len()
    ));
    assert!(bad.is_empty(), "runs not clean or with misses: {bad:?}");
}

/// Runs `work` [`RUNS`] times beside [`HOGS`] CPU-bound threads. No
/// program of [`HOT`] and no kprobe program may be skipped, every run must
/// exit 0, and each run must read clean, or incomplete for recursion misses
/// when a program the sensor still runs as a tracing program was skipped
/// (14.22: the connect and accept exits, among others, need socket
/// storage).
fn under_contention(work: &str) {
    in_guest();
    let _turn = turn();
    fresh_dir("/out/rec-w");
    if work == "build" {
        write_build();
    }
    let bench = Bench::start(HOGS, 0);
    let mut bad = Vec::new();
    let mut skipped = 0;
    for i in 0..RUNS {
        let name = format!("{work}-hogs-{i}");
        let (o, text) = run(work, &name);
        let read = if o.read_here == 0 {
            o.verdict.class == Class::Clean && o.missed.is_empty()
        } else {
            skipped += 1;
            o.verdict.class == Class::Incomplete
                && o.verdict.reasons.contains(&Reason::RecursionMisses)
                && !o.missed.is_empty()
        };
        let hot = o.missed.iter().any(|(n, _)| HOT.contains(&n.as_str()));
        if !(read && !hot && o.kprobe_skips == 0 && o.status == 0)
            || (work == "go" && !text.contains("go ok"))
        {
            bad.push(name);
        }
    }
    drop(bench);
    show(&format!(
        "summary {work} beside {HOGS} CPU-bound threads: {} of {RUNS} runs as wanted, {skipped} with a tracing program skipped (incomplete), {} clean",
        RUNS - bad.len(),
        RUNS - skipped
    ));
    assert!(
        bad.is_empty(),
        "runs with a hot or kprobe program skipped, or not read as their skips say: {bad:?}"
    );
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn a_busy_go_program_reads_clean() {
    every_run_clean("go");
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn enrolled_builds_read_clean() {
    every_run_clean("build");
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn a_busy_go_program_under_contention_skips_no_kprobe_program() {
    under_contention("go");
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn enrolled_builds_under_contention_skip_no_kprobe_program() {
    under_contention("build");
}

/// The plant: threads that hold `bpf_prog_active` preemptibly on every
/// vCPU, so the sensor's kprobe programs are skipped for the run's tasks.
/// Every run in which a kprobe program was skipped, as read here apart
/// from the sensor, reads incomplete with the reason recursion-misses, and
/// the status log names programs the kernel skipped, each once (bn-1rik); at
/// least one run must have been skipped, or the plant planted nothing.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn a_skipped_kprobe_program_leaves_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    fresh_dir("/out/rec-w");
    let cpus = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let bench = Bench::start(HOGS, cpus);
    let mut skipped = 0;
    let mut clean_with_skips = Vec::new();
    let mut misnamed = Vec::new();
    for i in 0..10 {
        let name = format!("plant-{i}");
        let (o, _) = run("go", &name);
        if o.kprobe_skips == 0 {
            continue;
        }
        skipped += 1;
        // Skips after the run closed are in `missed` and not named, so the
        // names are some of `missed`'s, not all.
        let mut once = o.named.clone();
        once.dedup();
        if o.named.is_empty()
            || once != o.named
            || !o.named.iter().all(|n| o.missed.iter().any(|(m, _)| m == n))
        {
            misnamed.push((name.clone(), o.named.clone(), o.missed.clone()));
        }
        if o.verdict.class != Class::Incomplete
            || !o.verdict.reasons.contains(&Reason::RecursionMisses)
            || o.missed.is_empty()
        {
            clean_with_skips.push(name);
        }
    }
    drop(bench);
    show(&format!(
        "summary plant: {skipped} of 10 runs skipped a program, {} of them not incomplete",
        clean_with_skips.len()
    ));
    assert!(
        clean_with_skips.is_empty(),
        "runs with skips that did not read incomplete for recursion misses: {clean_with_skips:?}"
    );
    assert!(
        misnamed.is_empty(),
        "runs whose skipped programs the status log does not name: {misnamed:?}"
    );
    assert!(
        skipped > 0,
        "the plant made no kprobe program miss in 10 runs"
    );
}

/// A run task without a function-graph return stack gets no session
/// program at all, and the tracer counts nothing: the sensor counts such a
/// task as lost records of its run when it is born or execs. The test
/// build reads the root's thread group as having none (`T_NO_RET_STACK`):
/// the run reads incomplete for lost records. The same run under the same
/// build without the setting reads clean, so the check reads a real stack
/// as one.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn a_run_task_without_a_return_stack_leaves_the_run_incomplete() {
    in_guest();
    let _turn = turn();
    fresh_dir("/out/rec-w");
    let bench = Bench::start(0, 0);
    let (plain, _) = run_with("go", "stack-0", TEST_OBJECT, &|_, _| {});
    let (none, _) = run_with("go", "stack-1", TEST_OBJECT, &|s, pid| {
        let mut tcfg: aya::maps::Array<&mut aya::maps::MapData, u64> = aya::maps::Array::try_from(
            s.ebpf_mut().map_mut("tcfg").expect("the test build's tcfg"),
        )
        .expect("tcfg");
        tcfg.set(T_NO_RET_STACK, &u64::try_from(pid).expect("a PID"), 0)
            .expect("set tcfg");
    });
    drop(bench);
    assert_eq!(plain.status, 0, "the plain run's root failed");
    assert_eq!(
        plain.verdict.class,
        Class::Clean,
        "the plain run: {:?}",
        plain.verdict.reasons
    );
    assert_eq!(
        none.verdict.class,
        Class::Incomplete,
        "the run without stacks: {:?}",
        none.verdict.reasons
    );
    assert!(
        none.verdict
            .reasons
            .iter()
            .any(|r| r.to_string() == "gap-ring-reserve"),
        "the run without stacks, for lost records: {:?}",
        none.verdict.reasons
    );
}

/// The sensor build whose hot programs are the `fentry` and `fexit`
/// programs they were before 14.22, with the TCP and Unix stream serials
/// read from socket storage as before.
static TRAMPOLINE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_hot_trampoline.bpf.o"));

// The kinds of the records the moved programs write (sensor.bpf.c).
const K_VFS_WRITE: u16 = 1;
const K_VFS_WRITEV: u16 = 2;
const K_VFS_READ: u16 = 40;
const K_VFS_READV: u16 = 41;
const K_UDP_ENTRY: u16 = 60;
const K_UDP: u16 = 61;
const K_UNIX_DGRAM: u16 = 63;
const K_TCP: u16 = 64;
const K_UNIX_STREAM: u16 = 65;
const K_UDP6_ENTRY: u16 = 90;
const K_UDP6: u16 = 91;
const MOVED_KINDS: [u16; 11] = [
    K_VFS_WRITE,
    K_VFS_WRITEV,
    K_VFS_READ,
    K_VFS_READV,
    K_UDP_ENTRY,
    K_UDP,
    K_UNIX_DGRAM,
    K_TCP,
    K_UNIX_STREAM,
    K_UDP6_ENTRY,
    K_UDP6,
];

/// A record of a moved kind with what differs from run to run taken out:
/// its time, sequence, task, and the inode of its file or socket (each run
/// makes new ones); for a connection's send, whether it named a serial,
/// not the serial. Everything else (kind, result, arguments, device, mount,
/// mode, flags; for UDP the destination and port) must be the same.
type Key = (u16, i64, u64, u64, u64, u64, u64, u32, u32);

fn key(r: &SensorRecord) -> Key {
    let conn = matches!(r.kind, K_TCP | K_UNIX_STREAM | K_UNIX_DGRAM);
    let udp = matches!(r.kind, K_UDP | K_UDP6 | K_UDP_ENTRY | K_UDP6_ENTRY);
    (
        r.kind,
        r.ret,
        r.a1,
        if conn { u64::from(r.a2 != 0) } else { r.a2 },
        r.a3,
        r.dev,
        if udp { r.ino } else { 0 },
        r.mode,
        r.flags,
    )
}

fn moved(o: &Observed) -> std::collections::BTreeMap<Key, usize> {
    let mut m = std::collections::BTreeMap::new();
    for r in o.records.iter().filter(|r| MOVED_KINDS.contains(&r.kind)) {
        *m.entry(key(r)).or_insert(0) += 1;
    }
    m
}

/// The comparison is of the two kinds: each build's [`HOT`] programs are
/// the kind it is meant to have, `fentry` or `fexit` in the trampoline
/// build and kprobe.multi or kprobe.session in the released one.
fn each_build_has_its_kinds() {
    let kinds = |object: &[u8]| {
        let specs = load::programs(object).unwrap_or_else(|e| panic!("{e}"));
        HOT.map(|name| {
            specs
                .iter()
                .find(|s| s.name == name)
                .unwrap_or_else(|| panic!("no program {name}"))
                .kind
        })
    };
    for (name, (old, new)) in HOT.iter().zip(
        kinds(TRAMPOLINE_OBJECT)
            .into_iter()
            .zip(kinds(SENSOR_OBJECT)),
    ) {
        assert!(
            matches!(
                (old, new),
                (load::Kind::FEntry, load::Kind::KProbe)
                    | (load::Kind::FExit, load::Kind::KSession)
            ),
            "{name}: {old:?} in the trampoline build, {new:?} in the released one"
        );
    }
}

/// The moved programs record what the trampoline programs recorded: the
/// same calls ([`calls_work`]) run under the build whose hot programs are
/// `fentry` and `fexit` programs and under the released sensor, at the
/// bench's load, and the records of the moved kinds must be the same, key
/// for key and count for count, with [`CALLS`] records of each call's
/// length in each and every TCP send naming its connection. A pair in
/// which either run had a program skipped is not compared (a skip is loss,
/// and reads incomplete, 14.22) and is run again, up to 3 times.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_recursion"]
fn the_kprobe_programs_record_what_the_trampoline_programs_recorded() {
    in_guest();
    let _turn = turn();
    each_build_has_its_kinds();
    fresh_dir("/out/rec-w");
    let bench = Bench::start(0, 0);
    let mut pair = None;
    for i in 0..3 {
        let (old, _) = run_with(
            "calls",
            &format!("calls-fexit-{i}"),
            TRAMPOLINE_OBJECT,
            &|_, _| {},
        );
        let (new, _) = run("calls", &format!("calls-kprobe-{i}"));
        if old.read_here == 0 && new.read_here == 0 {
            pair = Some((old, new));
            break;
        }
        show(&format!("pair {i}: a program was skipped; run again"));
    }
    drop(bench);
    let (old, new) = pair.expect("3 pairs, each with a program skipped");
    for (o, which) in [(&old, "trampoline"), (&new, "kprobe")] {
        assert_eq!(
            o.status, 0,
            "the {which} run's root failed: {:#x}",
            o.status
        );
        assert_ne!(
            o.verdict.class,
            Class::Incomplete,
            "the {which} run: {:?}",
            o.verdict.reasons
        );
    }
    assert_eq!(old.verdict.class, new.verdict.class, "the classes");
    let (a, b) = (moved(&old), moved(&new));
    for k in [
        K_VFS_WRITE,
        K_VFS_WRITEV,
        K_VFS_READ,
        K_VFS_READV,
        K_UDP,
        K_UDP6,
        K_TCP,
        K_UNIX_STREAM,
        K_UNIX_DGRAM,
    ] {
        let n = |m: &std::collections::BTreeMap<Key, usize>| -> usize {
            m.iter().filter(|(x, _)| x.0 == k).map(|(_, c)| c).sum()
        };
        show(&format!("kind {k}: trampoline {} kprobe {}", n(&a), n(&b)));
    }
    let only = |x: &std::collections::BTreeMap<Key, usize>,
                y: &std::collections::BTreeMap<Key, usize>| {
        x.iter()
            .filter(|(k, c)| y.get(*k) != Some(*c))
            .map(|(k, c)| format!("{k:?} x{c} (other: {})", y.get(k).copied().unwrap_or(0)))
            .collect::<Vec<_>>()
    };
    assert!(
        a == b,
        "records differ.\n trampoline only or more: {:?}\n kprobe only or more: {:?}",
        only(&a, &b),
        only(&b, &a)
    );
    let count = |kind: u16, ret: i64| -> usize {
        b.iter()
            .filter(|(k, _)| k.0 == kind && k.1 == ret)
            .map(|(_, c)| c)
            .sum()
    };
    for (kind, ret) in [
        (K_VFS_WRITE, 1),
        (K_VFS_WRITEV, 3),
        (K_VFS_READ, 1),
        (K_VFS_READV, 3),
        (K_UDP, 8),
        (K_UDP6, 8),
        (K_TCP, 5),
        (K_UNIX_STREAM, 7),
        (K_UNIX_DGRAM, 9),
    ] {
        assert_eq!(
            count(kind, ret),
            CALLS,
            "records of kind {kind} with result {ret}"
        );
    }
    assert!(
        b.keys().filter(|k| k.0 == K_TCP).all(|k| k.3 == 1),
        "a TCP send that named no connection: {b:?}"
    );
    // R_UDP_UNTRACKED (sensor.bpf.c): the return found no headers that
    // ip_send_skb or ip6_send_skb kept for the call.
    assert!(
        b.keys()
            .filter(|k| matches!(k.0, K_UDP | K_UDP6))
            .all(|k| k.8 & 0x0100_0000 == 0 && k.3 != 0),
        "a UDP send without its datagram's headers: {b:?}"
    );
}
