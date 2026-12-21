//! What the observer's sensor and guard cost (bn-30fg; docs/sandbox-plan.md
//! §19.3). Run as root in a disposable KVM guest booted with `bpf` in its
//! LSM list: `tests/guest/run.sh guest_sensor_bench`. Its staging script
//! (`tests/guest/stage/guest_sensor_bench.sh`) puts the static release
//! binary and the host's C toolchain in the guest, so build the binary
//! first: `cargo build --offline --release --target
//! x86_64-unknown-linux-musl`. A run takes about ten minutes.
//!
//! The service is the static release binary, started as root, with its
//! sensor (every program), guard and journals, exactly as installed. "Off"
//! is no service and no sensor program loaded; "on" is the service ready.
//! Blocks alternate off, on, on, off, … ([`BLOCKS`]); each starts or stops
//! the service, and in each every workload runs once to warm up and then
//! [`REPS`] times, interleaved, so drift falls on every workload alike.
//!
//! The workloads, each under the operator's UID 1000:
//!
//! - unrelated to any run (the cost every process on the host pays): a
//!   `getppid` loop; 64-byte `pwrite` and `pread` on one tmpfs file; 64-byte
//!   writes and reads through one pipe (the path of `lsm/file_permission`
//!   and the `vfs_read`/`vfs_write` exits); one `io_uring` NOP submitted and
//!   waited for per iteration (the path of `fentry/io_submit_sqes`,
//!   bn-3r89); S07's `sysloop` (open, `pwrite`,
//!   `pread`, `fstat`, close and `getppid` per iteration, on tmpfs); and a
//!   build (`make -j4` of 48 generated C files and a link, as S07 built);
//! - enrolled (admitted by the service on the operator's socket, its
//!   events journaled): the same build, and the tmpfs read/write loop.
//!
//! A loop pins itself to vCPU 1 and times only its loop. The figure judged
//! is CPU time, not wall time: the guest's scheduler leaves out the time
//! its vCPU was not running on the host (paravirtual steal time), so other
//! work on the host counts less in it. For an "on" sample the service's own
//! CPU time over the sample (until the run's journal closed, when enrolled)
//! is added: the service draining the ring is part of the cost. Wall time
//! is reported beside it. The guest's steal time and load are printed, and
//! the host's load is not visible here: record it beside the run.
//!
//! The thresholds are §19.3's investigation thresholds: a median overhead
//! above 5% for a build, above 20% for a syscall-heavy loop. Overhead is
//! the median of "on" over the median of "off", less one; p95 (nearest
//! rank) is reported beside it. Any workload past its threshold fails the
//! test, naming each. So does an enrolled run whose journal closed
//! incomplete (the sensor or collector lost records): its time is not that
//! of a whole observation. Its timing is still kept and reported.
//!
//! A complete journal is not enough either: a sensor that silently skipped
//! some events would close its runs complete and look faster. So each
//! enrolled run's events are decoded and held to what the workload must
//! have caused (th-3kezs1): the read/write loop exactly one 64-byte
//! `K_VFS_WRITE` and one 64-byte `K_VFS_READ` of its file per iteration;
//! the build at least the execs of make (1), gcc (50), cc1 and as (49
//! each), collect2 and ld (1 each), reads covering each of its 49 sources,
//! a write of each of its 49 objects, and a write of the program.
//! A complete run short of any of these fails the test, named apart from
//! the incomplete ones. Green does not prove the cost on a real host: the
//! guest has four vCPUs, its disk is a file on the host, and the host's
//! other work is not controlled.
//!
//! After the verdict, untimed, the kernel's BPF run-time statistics
//! attribute the "on" cost of each unrelated loop to the sensor programs
//! that ran, per call, and of a loop of metadata calls and sends
//! (bn-2u2m), run several times: the fexit programs that build an object
//! for their record, which a task outside every run must skip. Then of a
//! loop that makes and closes sockets (bn-1wy5), outside every run and
//! enrolled: the cost of each socket's destruction. Then of a loop of
//! sends on a Unix stream pair, a Unix datagram pair, a loopback TCP
//! connection and a UDP socket, a route netlink request and a `sendmmsg`
//! of two datagrams (bn-sfo4), outside every run and enrolled: the cost of
//! the check of each send (`lsm/socket_sendmsg`), of the entries of
//! `netlink_unicast` and of `____sys_sendmsg`.
//!
//! The target has no libtest harness: `main` runs the case in the guest,
//! and on the host lists it as ignored, as the runner requires of a guest
//! target. The same binary is the workloads' processes (`--loop`, `--root`,
//! `--ask`).

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]
#![allow(
    clippy::cast_precision_loss,
    reason = "nanosecond counts far below 2^52, turned into ratios"
)]

use std::fmt::Write as _;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission::{self, Reply};
use playpen::observer::collect::SensorRecord;
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::load::{self, PIN_DIR, SENSOR_OBJECT};

const NAME: &str = "the_sensor_and_guard_cost_on_unrelated_and_enrolled_work_is_within_19_3";

/// The static release binary the staging script put in the guest.
const RELEASE: &str = "/etc/guest/playpen-release";
const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR: u32 = 1000;

/// Blocks, alternating off, on, on, off, …: half of them on.
const BLOCKS: usize = 8;
/// Timed runs of each workload in a block, after one warm-up run.
const REPS: usize = 5;
/// The vCPU a loop pins itself to.
const LOOP_CPU: usize = 1;
/// Where the build's sources are written, and where it builds.
const BUILD_SRC: &str = "/tmp/bench-src";
const BUILD_OUT: &str = "/tmp/bench-out";
/// Translation units of the build (S07's genbuild.py).
const UNITS: usize = 48;

/// §19.3: "Ordinary CPU-heavy build/test runtime: investigate median
/// overhead below 5%".
const BUILD_LIMIT: f64 = 0.05;
/// §19.3: "Syscall/metadata-heavy workload: … investigate sustained
/// regressions above 20%".
const SYSCALL_LIMIT: f64 = 0.20;

/// Sensor record kinds (src/observer/bpf/sensor.bpf.c).
const K_VFS_WRITE: u16 = 1;
const K_VFS_WRITEV: u16 = 2;
const K_VFS_READ: u16 = 40;
const K_SCHED_EXEC: u16 = 51;
/// The bytes each loop call reads or writes.
const LOOP_BYTES: i64 = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    /// `--loop KIND N`.
    Loop(&'static str, u64),
    Build,
}

struct Spec {
    name: &'static str,
    work: Work,
    enrolled: bool,
    limit: f64,
}

const SPECS: [Spec; 8] = [
    Spec {
        name: "getppid x1M",
        work: Work::Loop("getppid", 1_000_000),
        enrolled: false,
        limit: SYSCALL_LIMIT,
    },
    Spec {
        name: "tmpfs rw x200k",
        work: Work::Loop("rw", 200_000),
        enrolled: false,
        limit: SYSCALL_LIMIT,
    },
    Spec {
        name: "pipe rw x200k",
        work: Work::Loop("pipe", 200_000),
        enrolled: false,
        limit: SYSCALL_LIMIT,
    },
    Spec {
        name: "io_uring nop x200k",
        work: Work::Loop("uring", 200_000),
        enrolled: false,
        limit: SYSCALL_LIMIT,
    },
    Spec {
        name: "S07 sysloop x100k",
        work: Work::Loop("sysloop", 100_000),
        enrolled: false,
        limit: SYSCALL_LIMIT,
    },
    Spec {
        name: "build",
        work: Work::Build,
        enrolled: false,
        limit: BUILD_LIMIT,
    },
    Spec {
        name: "enrolled build",
        work: Work::Build,
        enrolled: true,
        limit: BUILD_LIMIT,
    },
    Spec {
        name: "enrolled tmpfs rw x50k",
        work: Work::Loop("rw", 50_000),
        enrolled: true,
        limit: SYSCALL_LIMIT,
    },
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--loop") => std::process::exit(run_loop(&args[1..])),
        Some("--root") => root(&args[1..]),
        Some("--ask") => std::process::exit(ask(&args[1..])),
        _ => {}
    }
    if args.iter().any(|a| a == "--list") {
        println!("{NAME}: test");
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen = filters.is_empty() || filters.iter().any(|f| NAME.contains(f.as_str()));
    println!("\nrunning {} tests", usize::from(chosen));
    if !chosen {
        println!("\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out");
        return;
    }
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        println!(
            "test {NAME} ... ignored, a benchmark that needs root in a disposable guest: tests/guest/run.sh guest_sensor_bench"
        );
        println!("\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out");
        return;
    }
    // The io_uring loop runs as the operator (bn-3r89).
    if let Err(e) = std::fs::write("/proc/sys/kernel/io_uring_disabled", "0") {
        println!("io_uring_disabled: {e}");
    }
    match bench() {
        Ok(()) => {
            println!("test {NAME} ... ok");
            println!(
                "\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
            );
        }
        Err(why) => {
            println!("test {NAME} ... FAILED\n{why}\n");
            println!(
                "\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
            );
            std::process::exit(101);
        }
    }
}

// ---- the workloads' processes ----

fn cpu_now() -> Duration {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills the timespec it is given.
    if unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &raw mut ts) } != 0 {
        return Duration::ZERO;
    }
    Duration::new(
        u64::try_from(ts.tv_sec).unwrap_or(0),
        u32::try_from(ts.tv_nsec).unwrap_or(0),
    )
}

fn errno_line(what: &str) -> i32 {
    eprintln!("{what}: {}", std::io::Error::last_os_error());
    1
}

/// `--loop KIND N`: pins itself to [`LOOP_CPU`], runs the loop and prints
/// `LOOP <cpu ns> <wall ns>` for the loop alone.
fn run_loop(args: &[String]) -> i32 {
    let (Some(kind), Some(n)) = (
        args.first(),
        args.get(1).and_then(|n| n.parse::<u64>().ok()),
    ) else {
        eprintln!("usage: --loop KIND N");
        return 2;
    };
    let mut set = nix::sched::CpuSet::new();
    if set.set(LOOP_CPU).is_err()
        || nix::sched::sched_setaffinity(nix::unistd::Pid::from_raw(0), &set).is_err()
    {
        return errno_line("sched_setaffinity");
    }
    let path = format!("/tmp/bench-loop-{}.dat", std::process::id());
    let cpath = std::ffi::CString::new(path.clone()).unwrap_or_default();
    let buf = [b'x'; 64];
    let mut rb = [0_u8; 64];
    let mut fds = [-1_i32; 2];
    let fd = match kind.as_str() {
        "getppid" | "sysloop" | "meta" | "sockets" | "sends" | "uring" | "threads" | "spawn" => -1,
        // SAFETY: open with a valid C string.
        "rw" => unsafe { libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o644) },
        "pipe" => {
            // SAFETY: pipe2 fills the two-element array.
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return errno_line("pipe2");
            }
            0
        }
        _ => {
            eprintln!("no loop {kind}");
            return 2;
        }
    };
    if fd < 0 && kind == "rw" {
        return errno_line("open");
    }
    let (cpu0, t0) = (cpu_now(), Instant::now());
    // SAFETY: plain system calls on descriptors this process owns and on
    // buffers of the lengths given.
    let ok = unsafe {
        match kind.as_str() {
            "getppid" => {
                for _ in 0..n {
                    libc::getppid();
                }
                true
            }
            "rw" => (0..n).all(|_| {
                libc::pwrite(fd, buf.as_ptr().cast(), 64, 0) == 64
                    && libc::pread(fd, rb.as_mut_ptr().cast(), 64, 0) == 64
            }),
            "pipe" => (0..n).all(|_| {
                libc::write(fds[1], buf.as_ptr().cast(), 64) == 64
                    && libc::read(fds[0], rb.as_mut_ptr().cast(), 64) == 64
            }),
            "sockets" | "sends" | "uring" | "meta" | "threads" | "spawn" => {
                let r = match kind.as_str() {
                    "sockets" => sockets_loop(n),
                    "sends" => sends_loop(n),
                    "uring" => uring_loop(n),
                    "threads" => threads_loop(n),
                    "spawn" => spawn_loop(n),
                    _ => meta_loop(n, &path),
                };
                r.map_err(|e| eprintln!("loop {kind}: {e}")).is_ok()
            }
            _ => (0..n).all(|_| {
                let f = libc::open(cpath.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o644);
                let mut st: libc::stat = std::mem::zeroed();
                let good = f >= 0
                    && libc::pwrite(f, buf.as_ptr().cast(), 64, 0) == 64
                    && libc::pread(f, rb.as_mut_ptr().cast(), 64, 0) == 64
                    && libc::fstat(f, &raw mut st) == 0;
                if f >= 0 {
                    libc::close(f);
                }
                libc::getppid();
                good
            }),
        }
    };
    let (cpu, wall) = (cpu_now().saturating_sub(cpu0), t0.elapsed());
    if !ok {
        return errno_line(&format!("loop {kind}"));
    }
    // The file's device and inode, as stat gives them, for the check of an
    // enrolled run's journal; 0 0 for a loop on no file.
    let (dev, ino) = std::fs::metadata(&path).map_or((0, 0), |m| (m.dev(), m.ino()));
    let (dev, ino) = if kind == "rw" { (dev, ino) } else { (0, 0) };
    let _ = std::fs::remove_file(&path);
    println!("LOOP {} {} {dev} {ino}", cpu.as_nanos(), wall.as_nanos());
    0
}

/// `--loop sockets`, for the attribution only (bn-1wy5): per iteration, a
/// Unix stream pair made and closed, and a loopback TCP connection made,
/// accepted and closed (the accepted end first). Every call must succeed.
fn sockets_loop(iterations: u64) -> Result<(), String> {
    let lst = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("a loopback TCP listener: {e}"))?;
    let addr = lst.local_addr().map_err(|e| e.to_string())?;
    for i in 0..iterations {
        let pair = UnixStream::pair().map_err(|e| format!("iteration {i}: a Unix pair: {e}"))?;
        drop(pair);
        let c = std::net::TcpStream::connect(addr)
            .map_err(|e| format!("iteration {i}: a loopback TCP connect: {e}"))?;
        let (a, _) = lst
            .accept()
            .map_err(|e| format!("iteration {i}: a loopback TCP accept: {e}"))?;
        drop(a);
        drop(c);
    }
    Ok(())
}

/// `--loop threads`, for the attribution only (bn-3r89, the independent
/// review's finding 4): per iteration, one thread made with
/// `pthread_create` and joined; each is a task made sharing its maker's
/// memory (`CLONE_VM`), whose maker the sensor looks up for a watch at
/// `tp_btf/task_newtask`. Every call must succeed.
fn threads_loop(iterations: u64) -> Result<(), String> {
    extern "C" fn nothing(_: *mut libc::c_void) -> *mut libc::c_void {
        std::ptr::null_mut()
    }
    for i in 0..iterations {
        let mut t: libc::pthread_t = 0;
        // SAFETY: pthread_create of a function that returns at once, joined
        // below.
        let r = unsafe {
            libc::pthread_create(&raw mut t, std::ptr::null(), nothing, std::ptr::null_mut())
        };
        if r != 0 {
            return Err(format!("iteration {i}: pthread_create {r}"));
        }
        // SAFETY: joining the thread just made.
        let r = unsafe { libc::pthread_join(t, std::ptr::null_mut()) };
        if r != 0 {
            return Err(format!("iteration {i}: pthread_join {r}"));
        }
    }
    Ok(())
}

/// The program [`spawn_loop`] runs: the guest has no `true`, and `env` with
/// the empty environment the loop passes prints nothing and exits 0.
const SPAWNED: &str = "/usr/bin/env";

/// `--loop spawn`, for the attribution only (bn-3r89, the independent
/// review's finding 4): per iteration, `posix_spawn` of [`SPAWNED`] (which
/// the C library makes with `CLONE_VM` and `CLONE_VFORK`) and its wait.
/// Every spawn must succeed and exit 0.
fn spawn_loop(iterations: u64) -> Result<(), String> {
    let path = std::ffi::CString::new(SPAWNED).map_err(|e| e.to_string())?;
    let argv = [path.as_ptr().cast_mut(), std::ptr::null_mut()];
    let envp = [std::ptr::null_mut::<libc::c_char>()];
    for i in 0..iterations {
        let mut pid: libc::pid_t = 0;
        // SAFETY: posix_spawn of a path and argument list that live across
        // the call, with no file actions or attributes.
        let r = unsafe {
            libc::posix_spawn(
                &raw mut pid,
                path.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                argv.as_ptr(),
                envp.as_ptr(),
            )
        };
        if r != 0 {
            return Err(format!("iteration {i}: posix_spawn {SPAWNED}: {r}"));
        }
        let mut st = 0;
        // SAFETY: waiting for the child just spawned.
        if unsafe { libc::waitpid(pid, &raw mut st, 0) } != pid || st != 0 {
            return Err(format!("iteration {i}: {SPAWNED} wait status {st:#x}"));
        }
    }
    Ok(())
}

/// The `io_uring` loop (bn-3r89): one ring of 8 entries, set up and mapped
/// once, then `iterations` times one `IORING_OP_NOP` submitted and waited
/// for by `io_uring_enter`: each call reaches `io_submit_sqes`, whose
/// entry the sensor now has (`fentry/io_submit_sqes`), and which a task
/// outside every run passes at the cost of finding no origin. Every
/// completion must be 0.
fn uring_loop(iterations: u64) -> Result<(), String> {
    use std::sync::atomic::{AtomicU32, Ordering};
    let os = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    // struct io_uring_params: 120 bytes; sq_off at 40, cq_off at 80.
    let mut p = [0_u32; 30];
    // SAFETY: io_uring_setup with a live parameter block of its size.
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 8_u32, p.as_mut_ptr()) };
    if fd < 0 {
        return Err(os("io_uring_setup"));
    }
    let fd = i32::try_from(fd).map_err(|e| e.to_string())?;
    let map = |len: usize, off: i64| -> Result<*mut libc::c_void, String> {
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
        if m == libc::MAP_FAILED {
            Err(os("mmap the ring"))
        } else {
            Ok(m)
        }
    };
    let sq = map(p[16] as usize + p[0] as usize * 4, 0)?;
    let cq = map(p[25] as usize + p[1] as usize * 16, 0x800_0000)?;
    let sqes = map(p[0] as usize * 64, 0x1000_0000)?;
    // The kernel lays each field out aligned.
    let at = |b: *mut libc::c_void, off: u32| b.wrapping_byte_add(off as usize);
    // SAFETY: the rings are mapped; indices are masked; the atomics are the
    // kernel's protocol.
    unsafe {
        let sq_tail = &*at(sq, p[11]).cast::<AtomicU32>();
        let sq_mask = *at(sq, p[12]).cast::<u32>();
        let cq_head = &*at(cq, p[20]).cast::<AtomicU32>();
        let cq_tail = &*at(cq, p[21]).cast::<AtomicU32>();
        let cq_mask = *at(cq, p[22]).cast::<u32>();
        for _ in 0..iterations {
            let t = sq_tail.load(Ordering::Acquire);
            let idx = t & sq_mask;
            std::ptr::write_bytes(sqes.wrapping_byte_add(idx as usize * 64), 0, 64); // IORING_OP_NOP
            *at(sq, p[16] + idx * 4).cast::<u32>() = idx;
            sq_tail.store(t + 1, Ordering::Release);
            if libc::syscall(
                libc::SYS_io_uring_enter,
                fd,
                1_u32,
                1_u32,
                1_u32,
                0_usize,
                0_usize,
            ) != 1
            {
                return Err(os("io_uring_enter"));
            }
            let h = cq_head.load(Ordering::Acquire);
            if h == cq_tail.load(Ordering::Acquire) {
                return Err("no completion".to_owned());
            }
            let res = *at(cq, p[25] + (h & cq_mask) * 16 + 8).cast::<i32>();
            cq_head.store(h + 1, Ordering::Release);
            if res != 0 {
                return Err(format!("a NOP completed with {res}"));
            }
        }
        libc::close(fd);
    }
    Ok(())
}

/// `--loop sends`, for the attribution only (bn-sfo4): per iteration, 64
/// bytes sent and read back on a Unix stream pair, a Unix datagram pair, a
/// loopback TCP connection and a loopback UDP socket: four sends, each
/// checked by `lsm/socket_sendmsg` and recorded by its protocol's program;
/// a route netlink `NLMSG_NOOP` asking for an ack, read back (one check,
/// and two calls of `netlink_unicast`, the request's and the kernel's
/// ack); and a `sendmmsg` of two 64-byte UDP datagrams to one address,
/// read back (two calls of `____sys_sendmsg`'s entry, the second of which
/// checks the message the kernel sends past the LSM hook). Every call must
/// succeed.
fn sends_loop(iterations: u64) -> Result<(), String> {
    use std::io::{Read as _, Write as _};
    let stream = UnixStream::pair().map_err(|e| format!("a Unix stream pair: {e}"))?;
    let dgram = std::os::unix::net::UnixDatagram::pair()
        .map_err(|e| format!("a Unix datagram pair: {e}"))?;
    let lst = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("a loopback TCP listener: {e}"))?;
    let mut c = std::net::TcpStream::connect(lst.local_addr().map_err(|e| e.to_string())?)
        .map_err(|e| format!("a loopback TCP connect: {e}"))?;
    let (mut a, _) = lst
        .accept()
        .map_err(|e| format!("a loopback TCP accept: {e}"))?;
    let urx = std::net::UdpSocket::bind("127.0.0.1:0")
        .map_err(|e| format!("a loopback UDP receiver: {e}"))?;
    let utx = std::net::UdpSocket::bind("127.0.0.1:0")
        .map_err(|e| format!("a loopback UDP sender: {e}"))?;
    let to = urx.local_addr().map_err(|e| e.to_string())?;
    let std::net::SocketAddr::V4(to4) = to else {
        return Err("the UDP receiver is not IPv4".to_owned());
    };
    let to_in = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).map_err(|e| e.to_string())?,
        sin_port: to4.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(*to4.ip()).to_be(),
        },
        sin_zero: [0; 8],
    };
    // SAFETY: a socket call; the descriptor is owned below.
    let nl = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if nl < 0 {
        return Err(format!(
            "a route netlink socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor this process owns.
    let nl = unsafe { OwnedFd::from_raw_fd(nl) };
    // struct nlmsghdr: length 16, NLMSG_NOOP (1), NLM_F_REQUEST | NLM_F_ACK.
    let mut noop = [0_u8; 16];
    noop[0] = 16;
    noop[4] = 1;
    noop[6] = 0x05;
    let mut ack = [0_u8; 256];
    let (mut s0, mut s1) = (&stream.0, &stream.1);
    let buf = [b's'; 64];
    let mut rb = [0_u8; 64];
    let mut iov = [libc::iovec {
        iov_base: buf.as_ptr().cast_mut().cast(),
        iov_len: 64,
    }; 2];
    // SAFETY: plain data.
    let mut mm: [libc::mmsghdr; 2] = unsafe { std::mem::zeroed() };
    for (m, v) in mm.iter_mut().zip(iov.iter_mut()) {
        m.msg_hdr.msg_name = (&raw const to_in).cast_mut().cast();
        m.msg_hdr.msg_namelen = 16;
        m.msg_hdr.msg_iov = v;
        m.msg_hdr.msg_iovlen = 1;
    }
    let utx_fd = std::os::fd::AsRawFd::as_raw_fd(&utx);
    let nl_fd = std::os::fd::AsRawFd::as_raw_fd(&nl);
    for i in 0..iterations {
        let step = |what: &str, r: std::io::Result<usize>| match r {
            Ok(64) => Ok(()),
            Ok(k) => Err(format!("iteration {i}: {what}: {k} bytes, not 64")),
            Err(e) => Err(format!("iteration {i}: {what}: {e}")),
        };
        step("unix stream send", s0.write(&buf))?;
        step("unix stream read", s1.read(&mut rb))?;
        step("unix datagram send", dgram.0.send(&buf))?;
        step("unix datagram read", dgram.1.recv(&mut rb))?;
        step("tcp send", c.write(&buf))?;
        step("tcp read", a.read(&mut rb))?;
        step("udp send", utx.send_to(&buf, to))?;
        step("udp read", urx.recv(&mut rb))?;
        // SAFETY: a send and a receive on a live descriptor and buffers.
        let (sent, got) = unsafe {
            (
                libc::send(nl_fd, noop.as_ptr().cast(), 16, 0),
                libc::recv(nl_fd, ack.as_mut_ptr().cast(), ack.len(), 0),
            )
        };
        if sent != 16 || got <= 0 {
            return Err(format!(
                "iteration {i}: route netlink noop: sent {sent}, ack {got}: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: one sendmmsg of two messages whose buffers and address live.
        let n = unsafe { libc::sendmmsg(utx_fd, mm.as_mut_ptr(), 2, 0) };
        if n != 2 {
            return Err(format!(
                "iteration {i}: sendmmsg sent {n}: {}",
                std::io::Error::last_os_error()
            ));
        }
        step("udp sendmmsg read 1", urx.recv(&mut rb))?;
        step("udp sendmmsg read 2", urx.recv(&mut rb))?;
    }
    Ok(())
}

/// `--loop meta`, for the attribution only (bn-2u2m): per iteration, on
/// tmpfs, each metadata call and each send whose fexit program builds an
/// object (rename twice, link, symlink, mkdir, a FIFO's mknod and their
/// unlinks, ftruncate, fallocate, fchmod, an xattr set and removed, fsync,
/// fdatasync, `copy_file_range`, sendfile, splice into and out of a pipe) and
/// a 64-byte write and read through a Unix stream pair, a Unix datagram
/// pair and a loopback TCP connection. Every call must succeed.
fn meta_loop(iterations: u64, path: &str) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    let os = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    let cstr = |s: &str| std::ffi::CString::new(s).map_err(|e| format!("{s}: {e}"));
    let names = [
        cstr(path)?,
        cstr(&format!("{path}.b"))?,
        cstr(&format!("{path}.l"))?,
        cstr(&format!("{path}.s"))?,
        cstr(&format!("{path}.d"))?,
        cstr(&format!("{path}.f"))?,
        cstr("user.bench")?,
    ];
    let dst = format!("{path}.dst");
    let cdst = cstr(&dst)?;
    let flags = libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC;
    // SAFETY: open with valid C strings; each descriptor is owned below.
    let (fd, out) = unsafe {
        (
            libc::open(names[0].as_ptr(), flags, 0o644),
            libc::open(cdst.as_ptr(), flags, 0o644),
        )
    };
    if fd < 0 || out < 0 {
        return Err(os("open"));
    }
    // SAFETY: new descriptors this process owns.
    let (file, outf) = unsafe { (OwnedFd::from_raw_fd(fd), OwnedFd::from_raw_fd(out)) };
    let (fd, out) = (file.as_raw_fd(), outf.as_raw_fd());
    let buf = [b'x'; 64];
    let mut rb = [0_u8; 64];
    let mut ends = [-1_i32; 2];
    // SAFETY: a write of the buffer's 64 bytes; pipe2 fills the array.
    if unsafe { libc::write(fd, buf.as_ptr().cast(), 64) } != 64
        || unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } != 0
    {
        return Err(os("the file or the pipe"));
    }
    // SAFETY: new descriptors this process owns.
    let pipe = unsafe { [OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])] };
    let us = UnixStream::pair().map_err(|e| format!("a Unix stream pair: {e}"))?;
    let ud = std::os::unix::net::UnixDatagram::pair()
        .map_err(|e| format!("a Unix datagram pair: {e}"))?;
    let lst = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("a loopback TCP listener: {e}"))?;
    let tc = std::net::TcpStream::connect(lst.local_addr().map_err(|e| e.to_string())?)
        .map_err(|e| format!("a loopback TCP connect: {e}"))?;
    let (ts, _) = lst
        .accept()
        .map_err(|e| format!("a loopback TCP accept: {e}"))?;
    let send = |to: i32, from: i32, rb: &mut [u8; 64]| {
        // SAFETY: a write and a read of 64 bytes with buffers of 64.
        unsafe {
            libc::write(to, buf.as_ptr().cast(), 64) == 64
                && libc::recv(from, rb.as_mut_ptr().cast(), 64, libc::MSG_WAITALL) == 64
        }
    };
    for i in 0..iterations {
        let ok = |what: &str, good: bool| {
            if good {
                Ok(())
            } else {
                Err(os(&format!("iteration {i}: {what}")))
            }
        };
        meta_files(i, &names, fd, out, &pipe)?;
        ok(
            "unix stream",
            send(us.0.as_raw_fd(), us.1.as_raw_fd(), &mut rb),
        )?;
        ok(
            "unix datagram",
            send(ud.0.as_raw_fd(), ud.1.as_raw_fd(), &mut rb),
        )?;
        ok("tcp", send(tc.as_raw_fd(), ts.as_raw_fd(), &mut rb))?;
    }
    let _ = std::fs::remove_file(&dst);
    Ok(())
}

/// One iteration of [`meta_loop`]'s file calls: `names` are the file, its
/// rename's target, the hard link, the symlink, the directory, the FIFO and
/// the xattr; `fd` is the file open, `out` the copies' destination.
fn meta_files(
    i: u64,
    names: &[std::ffi::CString; 7],
    fd: i32,
    out: i32,
    pipe: &[OwnedFd; 2],
) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    let [file_a, file_b, hard, soft, dir, fifo, xattr] = names;
    let ok = |what: &str, good: bool| {
        if good {
            Ok(())
        } else {
            Err(format!(
                "iteration {i}: {what}: {}",
                std::io::Error::last_os_error()
            ))
        }
    };
    let buf = [b'x'; 1];
    let null = std::ptr::null_mut::<libc::loff_t>();
    let (mut off_in, mut off_out): (libc::loff_t, libc::loff_t) = (0, 0);
    // SAFETY: plain system calls on paths and descriptors this process
    // owns, with buffers and offsets that live across each call.
    unsafe {
        ok(
            "rename",
            libc::rename(file_a.as_ptr(), file_b.as_ptr()) == 0,
        )?;
        ok(
            "rename back",
            libc::rename(file_b.as_ptr(), file_a.as_ptr()) == 0,
        )?;
        ok("link", libc::link(file_a.as_ptr(), hard.as_ptr()) == 0)?;
        ok("unlink", libc::unlink(hard.as_ptr()) == 0)?;
        ok(
            "symlink",
            libc::symlink(file_a.as_ptr(), soft.as_ptr()) == 0,
        )?;
        ok("unlink", libc::unlink(soft.as_ptr()) == 0)?;
        ok("mkdir", libc::mkdir(dir.as_ptr(), 0o755) == 0)?;
        ok("rmdir", libc::rmdir(dir.as_ptr()) == 0)?;
        ok(
            "mknod",
            libc::mknod(fifo.as_ptr(), libc::S_IFIFO | 0o644, 0) == 0,
        )?;
        ok("unlink", libc::unlink(fifo.as_ptr()) == 0)?;
        ok("ftruncate", libc::ftruncate(fd, 64) == 0)?;
        ok("fallocate", libc::fallocate(fd, 0, 0, 64) == 0)?;
        ok("fchmod", libc::fchmod(fd, 0o644) == 0)?;
        ok(
            "fsetxattr",
            libc::fsetxattr(fd, xattr.as_ptr(), buf.as_ptr().cast(), 1, 0) == 0,
        )?;
        ok("fremovexattr", libc::fremovexattr(fd, xattr.as_ptr()) == 0)?;
        ok("fsync", libc::fsync(fd) == 0)?;
        ok("fdatasync", libc::fdatasync(fd) == 0)?;
        ok(
            "copy_file_range",
            libc::copy_file_range(fd, &raw mut off_in, out, &raw mut off_out, 64, 0) == 64,
        )?;
        off_in = 0;
        ok(
            "sendfile",
            libc::sendfile(out, fd, &raw mut off_in, 64) == 64,
        )?;
        off_in = 0;
        ok(
            "splice in",
            libc::splice(fd, &raw mut off_in, pipe[1].as_raw_fd(), null, 64, 0) == 64,
        )?;
        ok(
            "splice out",
            libc::splice(pipe[0].as_raw_fd(), null, out, &raw mut off_out, 64, 0) == 64,
        )?;
    }
    Ok(())
}

/// `--root CMD...`: says `parked`, waits for one byte on stdin, then
/// becomes CMD. A single-threaded group leader, as admission wants of a
/// run's root.
fn root(cmd: &[String]) -> ! {
    println!("parked");
    let _ = std::io::stdout().flush();
    let mut b = [0_u8; 1];
    if std::io::stdin().read_exact(&mut b).is_err() {
        std::process::exit(3);
    }
    let err = Command::new(&cmd[0]).args(&cmd[1..]).exec();
    eprintln!("exec {}: {err}", cmd[0]);
    std::process::exit(127);
}

/// `--ask SOCKET PID LABEL`: asks the service on SOCKET to admit PID as a
/// run's root and prints the reply.
fn ask(args: &[String]) -> i32 {
    let (Some(sock), Some(pid), Some(label)) = (
        args.first(),
        args.get(1).and_then(|p| p.parse::<i32>().ok()),
        args.get(2),
    ) else {
        eprintln!("usage: --ask SOCKET PID LABEL");
        return 2;
    };
    // SAFETY: pidfd_open takes a PID and flags and returns a new descriptor.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if r < 0 {
        return errno_line("pidfd_open");
    }
    // SAFETY: a new descriptor this process owns.
    let pidfd = unsafe { OwnedFd::from_raw_fd(i32::try_from(r).unwrap_or(-1)) };
    let reply = UnixStream::connect(sock).and_then(|s| {
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        admission::request(&s, label, pidfd.as_fd())
    });
    match reply {
        Ok(r) => {
            print!("{}", r.encode());
            0
        }
        Err(e) => {
            eprintln!("ask: {e}");
            1
        }
    }
}

// ---- the build's sources ----

/// Writes S07's build: [`UNITS`] translation units of 40 helpers each, a
/// `main.c` and a Makefile that builds them with `gcc -O2` and links.
fn write_build() -> Result<(), String> {
    let d = Path::new(BUILD_SRC);
    std::fs::create_dir_all(d).map_err(|e| format!("{BUILD_SRC}: {e}"))?;
    let put = |name: &str, text: &str| {
        std::fs::write(d.join(name), text).map_err(|e| format!("{BUILD_SRC}/{name}: {e}"))
    };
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
        put(&format!("u{i}.c"), &f)?;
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
    put("main.c", &m)?;
    let objs: Vec<String> = (0..UNITS).map(|i| format!("$(O)/u{i}.o")).collect();
    put(
        "Makefile",
        &format!(
            "all: $(O)/prog\n$(O)/prog: {} $(O)/main.o\n\tgcc -o $@ $^ -lm\n$(O)/%.o: %.c | $(O)\n\tgcc -O2 -c -o $@ $<\n$(O):\n\tmkdir -p $@\n",
            objs.join(" ")
        ),
    )?;
    let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755));
    Ok(())
}

// ---- measurements ----

/// The CPU time (ns) of every thread of `pid`, from `schedstat`.
fn task_cpu_ns(pid: u32) -> u64 {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return 0;
    };
    tasks
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("schedstat")).ok())
        .filter_map(|s| s.split_whitespace().next()?.parse::<u64>().ok())
        .sum()
}

/// The guest's steal and total time (`/proc/stat`, clock ticks).
fn steal_total() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
    let v: Vec<u64> = stat
        .lines()
        .next()
        .unwrap_or("")
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse().ok())
        .collect();
    (v.get(7).copied().unwrap_or(0), v.iter().take(8).sum())
}

fn loadavg() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .map_or_else(|e| format!("unreadable: {e}"), |s| s.trim().to_owned())
}

/// The space left on `/out`, the results disk (256 MiB) that holds the
/// service's journals: a run whose journal cannot be written is killed.
fn out_free() -> String {
    // SAFETY: statvfs fills a zeroed struct for a NUL-terminated path.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::statvfs(c"/out".as_ptr(), &raw mut st) } != 0 {
        return format!("unknown ({})", std::io::Error::last_os_error());
    }
    format!("{} MiB", st.f_bavail * st.f_frsize / (1 << 20))
}

/// The sensor's programs loaded in the kernel, by name (the kernel keeps
/// 15 bytes of a name).
fn sensor_programs_loaded(names: &[String]) -> Result<usize, String> {
    let mut n = 0;
    for p in aya::programs::loaded_programs() {
        let p = p.map_err(|e| format!("list loaded programs: {e}"))?;
        let name = p.name_as_str().unwrap_or("");
        if !name.is_empty() && names.iter().any(|s| s.get(..15).unwrap_or(s) == name) {
            n += 1;
        }
    }
    Ok(n)
}

#[derive(Clone, Copy, Default)]
struct Sample {
    /// The workload's CPU time; plus the service's over the sample, on.
    judged: u64,
    wall: u64,
    service: u64,
    /// Events in the run's journal (enrolled, on).
    events: u64,
    /// The run's journal closed incomplete (enrolled, on).
    incomplete: bool,
    /// The run's journal closed complete but lacks events the workload
    /// must have caused (enrolled, on).
    short: bool,
}

/// A running service; killed, and its pins removed, if dropped.
struct Svc {
    child: Option<Child>,
    pid: u32,
    out: PathBuf,
    err: PathBuf,
    socket: PathBuf,
    journal_dir: PathBuf,
}

impl Drop for Svc {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        load::remove_pins(Path::new(PIN_DIR));
    }
}

/// Starts the release service with a configuration of its own for block
/// `b` (state on `/out`, status on `/tiny`) and waits for its ready line.
fn start_service(b: usize) -> Result<Svc, String> {
    let dir = PathBuf::from(format!("/run/bench-{b}"));
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755));
    let config = dir.join("observer.conf");
    let state = PathBuf::from(format!("/out/bench-{b}/state"));
    let runtime = dir.join("rt");
    std::fs::write(
        &config,
        format!(
            "service_uid={SERVICE_UID}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir=/tiny/bench-{b}/status\nruntime_dir={}\n",
            state.display(),
            runtime.display()
        ),
    )
    .map_err(|e| format!("{}: {e}", config.display()))?;
    let _ = std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o644));
    let out = dir.join("stdout");
    let err = dir.join("stderr");
    let file = |p: &Path| std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()));
    let child = Command::new(RELEASE)
        .args(["observer", "serve", "--config"])
        .arg(&config)
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(file(&out)?)
        .stderr(file(&err)?)
        .spawn()
        .map_err(|e| format!("spawn {RELEASE}: {e}"))?;
    let mut svc = Svc {
        pid: child.id(),
        child: Some(child),
        out,
        err,
        socket: runtime
            .join("operator")
            .join(OPERATOR.to_string())
            .join(admission::SOCKET),
        journal_dir: state.join("journal"),
    };
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let o = std::fs::read_to_string(&svc.out).unwrap_or_default();
        if o.lines().any(|l| l.starts_with("playpen observer: ready ")) {
            return Ok(svc);
        }
        if let Some(st) = svc.child.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
            return Err(format!(
                "the service exited ({st}) before ready: {}",
                std::fs::read_to_string(&svc.err).unwrap_or_default()
            ));
        }
        if Instant::now() > end {
            return Err("the service was not ready in 120 s".to_owned());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Stops the service with `SIGTERM` (it must exit 0 within 60 s), removes
/// its pins and its block's state.
fn stop_service(mut svc: Svc, b: usize) -> Result<(), String> {
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(i32::try_from(svc.pid).unwrap_or(0)),
        nix::sys::signal::Signal::SIGTERM,
    )
    .map_err(|e| format!("SIGTERM the service: {e}"))?;
    let mut child = svc.child.take().ok_or("no service child")?;
    let end = Instant::now() + Duration::from_secs(60);
    let st = loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            break st;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            return Err("the service did not exit within 60 s of SIGTERM".to_owned());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if st.code() != Some(0) {
        return Err(format!(
            "the service exited {st}: {}",
            std::fs::read_to_string(&svc.err).unwrap_or_default()
        ));
    }
    drop(svc); // removes the pins
    for d in [format!("/out/bench-{b}"), format!("/tiny/bench-{b}")] {
        std::fs::remove_dir_all(&d).map_err(|e| format!("remove {d}: {e}"))?;
    }
    Ok(())
}

/// Waits until `run`'s journal ends with `CLOSE`; its sensor events, and
/// whether it closed incomplete (then printing why).
fn closed_events(dir: &Path, run: RunId) -> Result<(Vec<SensorRecord>, bool), String> {
    let path = dir.join(format!("run-{run}.journal"));
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        if let Ok(scan) = journal::read_journal(&path, run)
            && let Some(close) = scan.records.last().and_then(journal::Record::close)
        {
            if let Some(d) = scan.defect {
                return Err(format!("run {run}: a bad record in its journal: {d:?}"));
            }
            let events = scan
                .records
                .iter()
                .filter(|r| r.kind == Kind::Event)
                .map(|r| SensorRecord::decode(&r.payload))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("run {run}: an event does not decode: {e:?}"))?;
            if !close.complete {
                let mut kinds = std::collections::BTreeMap::new();
                for r in &scan.records {
                    *kinds.entry(format!("{:?}", r.kind)).or_insert(0_u64) += 1;
                }
                let gaps: Vec<String> = scan
                    .records
                    .iter()
                    .filter(|r| r.kind == Kind::Gap)
                    .take(8)
                    .map(|r| format!("{:02x?}", r.payload))
                    .collect();
                println!(
                    "  INCOMPLETE run {run}: dropped {}, detail {:?}; records by kind {kinds:?}; first gaps (reason u32, count u64) {gaps:?}",
                    close.dropped,
                    String::from_utf8_lossy(&close.detail)
                );
            }
            return Ok((events, !close.complete));
        }
        if Instant::now() > end {
            return Err(format!("run {run} did not close in 120 s"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The operator asks `svc` to admit `pid` as a run's root; the run.
fn admit(me: &Path, svc: &Svc, pid: u32) -> Result<RunId, String> {
    let o = Command::new(me)
        .arg("--ask")
        .arg(&svc.socket)
        .arg(pid.to_string())
        .arg("bench")
        .uid(OPERATOR)
        .gid(OPERATOR)
        .output()
        .map_err(|e| format!("spawn the operator: {e}"))?;
    if let Some(Reply::Admitted { run, .. }) = Reply::parse(&o.stdout) {
        Ok(run)
    } else {
        Err(format!(
            "the operator's request was not admitted: {} {}",
            String::from_utf8_lossy(&o.stdout).trim_end(),
            String::from_utf8_lossy(&o.stderr).trim_end()
        ))
    }
}

/// Reaps the root `pid`, which must exit 0; its rusage (with its reaped
/// descendants') and the time since `t0`.
fn reap(
    pid: u32,
    t0: Instant,
    name: &str,
    output: &str,
) -> Result<(libc::rusage, Duration), String> {
    let mut status = 0;
    // SAFETY: an all-zero rusage is valid; wait4 fills it.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: reaping our own child, with valid pointers.
    let r = unsafe {
        libc::wait4(
            i32::try_from(pid).unwrap_or(0),
            &raw mut status,
            0,
            &raw mut ru,
        )
    };
    let wall = t0.elapsed();
    if r != i32::try_from(pid).unwrap_or(0) {
        return Err(format!("wait4: {}", std::io::Error::last_os_error()));
    }
    if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
        return Err(format!(
            "{name} exited with wait status {status:#x}; output: {output}"
        ));
    }
    Ok((ru, wall))
}

/// Counts the reads and writes of the loop's file `(dev, ino)` in `run`'s
/// events: each of the `n` iterations made one 64-byte `pwrite` and one
/// 64-byte `pread`, so exactly `n` of each, with ret and length 64, must
/// be there. Prints the counts; false, naming the shortfall, when they are
/// not.
fn expected_loop(run: RunId, records: &[SensorRecord], n: u64, dev: u64, ino: u64) -> bool {
    let on_file = |k: u16| {
        records
            .iter()
            .filter(|e| e.kind == k && e.dev == dev && e.ino == ino)
            .collect::<Vec<_>>()
    };
    let (writes, reads) = (on_file(K_VFS_WRITE), on_file(K_VFS_READ));
    let whole = |v: &[&SensorRecord]| {
        v.iter()
            .filter(|e| e.ret == LOOP_BYTES && e.a1 == LOOP_BYTES.unsigned_abs())
            .count() as u64
    };
    let (w, r) = (whole(&writes), whole(&reads));
    println!(
        "  expected run {run}: file {dev}:{ino}: {w} of {n} 64-byte writes ({} write records on it), {r} of {n} 64-byte reads ({} read records on it); {} events in all",
        writes.len(),
        reads.len(),
        records.len()
    );
    let mut why = Vec::new();
    for (what, got, all) in [
        ("K_VFS_WRITE", w, writes.len()),
        ("K_VFS_READ", r, reads.len()),
    ] {
        if got != n || all as u64 != n {
            why.push(format!(
                "{what} of the loop's file: {got} of 64 bytes and {all} in all, want exactly {n} (short by {})",
                n.saturating_sub(got)
            ));
        }
    }
    if !why.is_empty() {
        println!("  SHORT run {run}: {}", why.join("; "));
    }
    why.is_empty()
}

/// The device and inode of `path`.
fn dev_ino(path: &Path) -> Result<(u64, u64), String> {
    std::fs::metadata(path)
        .map(|m| (m.dev(), m.ino()))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The guest's `cc1`: under the staged GCC's directory.
fn cc1() -> Result<PathBuf, String> {
    let base = Path::new("/usr/lib/gcc/x86_64-pc-linux-gnu");
    std::fs::read_dir(base)
        .map_err(|e| format!("{}: {e}", base.display()))?
        .flatten()
        .map(|d| d.path().join("cc1"))
        .find(|p| p.exists())
        .ok_or_else(|| format!("no cc1 under {}", base.display()))
}

/// Checks `run`'s events against what the build must have done, each a
/// lower bound derived from the Makefile: execs (target file, chain index
/// 0) of make (1), gcc (one per unit and main.c, and the link: 50), cc1
/// and as (one per compile: 49), collect2 and ld (1 each); a read of each
/// of the 49 sources whose bytes sum to at least its size; a successful
/// write of each of the 49 objects (not of all its bytes: the assembler
/// seeks over padding it never writes); a write of the program. Prints the counts; false, naming every shortfall, when one is
/// short.
fn expected_build(run: RunId, records: &[SensorRecord]) -> Result<bool, String> {
    let compiles = (UNITS + 1) as u64;
    let mut why = Vec::new();
    let mut seen = Vec::new();
    let execs = [
        (PathBuf::from("/usr/bin/make"), 1),
        (PathBuf::from("/usr/bin/gcc"), compiles + 1),
        (cc1()?, compiles),
        (PathBuf::from("/usr/bin/as"), compiles),
        (cc1()?.with_file_name("collect2"), 1),
        (PathBuf::from("/usr/bin/ld"), 1),
    ];
    for (exe, want) in &execs {
        let (dev, ino) = dev_ino(exe)?;
        let got = records
            .iter()
            .filter(|e| e.kind == K_SCHED_EXEC && e.a2 == 0 && e.dev == dev && e.ino == ino)
            .count() as u64;
        let name = exe
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        seen.push(format!("exec {name} {got}"));
        if got < *want {
            why.push(format!(
                "K_SCHED_EXEC of {name}: {got}, want at least {want} (short by {})",
                want - got
            ));
        }
    }
    // Bytes the run read from (kinds) or wrote to (kinds) `path`.
    let bytes = |path: &Path, kinds: &[u16]| -> Result<(u64, u64, u64), String> {
        let (dev, ino) = dev_ino(path)?;
        let size = std::fs::metadata(path).map_err(|e| e.to_string())?.len();
        let mut n = 0;
        let mut sum = 0;
        for e in records
            .iter()
            .filter(|e| kinds.contains(&e.kind) && e.dev == dev && e.ino == ino)
        {
            n += 1;
            sum += u64::try_from(e.ret).unwrap_or(0);
        }
        Ok((n, sum, size))
    };
    let names: Vec<String> = (0..UNITS)
        .map(|i| format!("u{i}"))
        .chain(std::iter::once("main".to_owned()))
        .collect();
    let (mut src_ok, mut obj_ok) = (0, 0);
    for name in &names {
        let (n, sum, size) = bytes(
            &Path::new(BUILD_SRC).join(format!("{name}.c")),
            &[K_VFS_READ],
        )?;
        if n > 0 && sum >= size {
            src_ok += 1;
        } else {
            why.push(format!(
                "K_VFS_READ of {name}.c: {n} records, {sum} of its {size} bytes"
            ));
        }
        let (n, sum, size) = bytes(
            &Path::new(BUILD_OUT).join(format!("{name}.o")),
            &[K_VFS_WRITE, K_VFS_WRITEV],
        )?;
        // Not its size: as seeks over alignment padding, which it never
        // writes (on the host, strace showed 2,238 bytes written to a
        // 2,248-byte object), and ld does the same.
        if n > 0 && sum > 0 {
            obj_ok += 1;
        } else {
            why.push(format!(
                "K_VFS_WRITE(V) of {name}.o: {n} records, {sum} bytes (file {size} bytes)"
            ));
        }
    }
    let (prog_n, prog_sum, prog_size) = bytes(
        &Path::new(BUILD_OUT).join("prog"),
        &[K_VFS_WRITE, K_VFS_WRITEV],
    )?;
    if prog_n == 0 {
        why.push("K_VFS_WRITE(V) of prog: none".to_owned());
    }
    let reads = records.iter().filter(|e| e.kind == K_VFS_READ).count();
    let writes = records
        .iter()
        .filter(|e| e.kind == K_VFS_WRITE || e.kind == K_VFS_WRITEV)
        .count();
    println!(
        "  expected run {run}: {}; sources read whole {src_ok} of {compiles}; objects written {obj_ok} of {compiles}; prog {prog_n} writes, {prog_sum} of {prog_size} bytes; {reads} reads, {writes} writes, {} events in all",
        seen.join(", "),
        records.len()
    );
    if !why.is_empty() {
        println!("  SHORT run {run}: {}", why.join("; "));
    }
    Ok(why.is_empty())
}

/// A loop's `LOOP <cpu ns> <wall ns> <dev> <ino>` line in `out`.
fn loop_line(out: &str, name: &str) -> Result<[u64; 4], String> {
    let f: Vec<u64> = out
        .lines()
        .find_map(|l| l.strip_prefix("LOOP "))
        .ok_or_else(|| format!("{name}: no LOOP line in {out:?}"))?
        .split(' ')
        .filter_map(|x| x.parse().ok())
        .collect();
    f.try_into()
        .map_err(|_| format!("{name}: a bad LOOP line in {out:?}"))
}

/// One run of `spec`: on `svc` when it is given.
fn sample(spec: &Spec, svc: Option<&Svc>) -> Result<Sample, String> {
    let me = std::env::current_exe().map_err(|e| format!("this binary: {e}"))?;
    let mut cmd = Command::new(&me);
    cmd.arg("--root").current_dir("/tmp");
    match spec.work {
        Work::Loop(kind, n) => {
            cmd.arg(&me).args(["--loop", kind, &n.to_string()]);
        }
        Work::Build => {
            match std::fs::remove_dir_all(BUILD_OUT) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("remove {BUILD_OUT}: {e}")),
            }
            cmd.args(["/usr/bin/make", "-s", "-j4", "-C", BUILD_SRC])
                .arg(format!("O={BUILD_OUT}"));
        }
    }
    let mut root = cmd
        .uid(OPERATOR)
        .gid(OPERATOR)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("spawn the root: {e}"))?;
    let pid = root.id();
    let mut out = BufReader::new(root.stdout.take().ok_or("no stdout")?);
    let mut line = String::new();
    out.read_line(&mut line)
        .map_err(|e| format!("the root's first line: {e}"))?;
    if line != "parked\n" {
        let _ = root.kill();
        let _ = root.wait();
        return Err(format!("the root said {line:?}, not parked"));
    }
    let run = match (spec.enrolled, svc) {
        (true, Some(svc)) => match admit(&me, svc, pid) {
            Ok(run) => Some(run),
            Err(e) => {
                let _ = root.kill();
                let _ = root.wait();
                return Err(e);
            }
        },
        _ => None,
    };
    let svc0 = svc.map_or(0, |s| task_cpu_ns(s.pid));
    let t0 = Instant::now();
    let mut stdin = root.stdin.take().ok_or("no stdin")?;
    stdin
        .write_all(b"g")
        .map_err(|e| format!("release the root: {e}"))?;
    drop(stdin);
    let mut rest = String::new();
    out.read_to_string(&mut rest)
        .map_err(|e| format!("the workload's output: {e}"))?;
    let (ru, wall) = reap(pid, t0, spec.name, &rest)?;
    let (records, incomplete) = match (run, svc) {
        (Some(run), Some(s)) => closed_events(&s.journal_dir, run)?,
        _ => (Vec::new(), false),
    };
    let events = records.len() as u64;
    let service = svc.map_or(0, |s| task_cpu_ns(s.pid).saturating_sub(svc0));
    let tv = |t: libc::timeval| {
        u64::try_from(t.tv_sec).unwrap_or(0) * 1_000_000_000
            + u64::try_from(t.tv_usec).unwrap_or(0) * 1000
    };
    let (cpu, wall, short) = match spec.work {
        Work::Loop(kind, n) => {
            let [c, w, dev, ino] = loop_line(&rest, spec.name)?;
            // The socket and send loops are the attribution's only, with no file.
            let short = !matches!(kind, "sockets" | "sends")
                && run.is_some_and(|r| !expected_loop(r, &records, n, dev, ino));
            (c, w, short)
        }
        Work::Build => (
            tv(ru.ru_utime) + tv(ru.ru_stime),
            u64::try_from(wall.as_nanos()).unwrap_or(u64::MAX),
            match run {
                Some(r) => !expected_build(r, &records)?,
                None => false,
            },
        ),
    };
    Ok(Sample {
        judged: cpu + service,
        wall,
        service,
        events,
        incomplete,
        short: short && !incomplete,
    })
}

/// The median and the nearest-rank p95 of `v`, which it sorts.
fn median_p95(v: &mut [u64]) -> (u64, u64) {
    v.sort_unstable();
    let n = v.len();
    if n == 0 {
        return (0, 0);
    }
    let median = if n.is_multiple_of(2) {
        u64::midpoint(v[n / 2 - 1], v[n / 2])
    } else {
        v[n / 2]
    };
    (median, v[(n * 95).div_ceil(100) - 1])
}

fn ms(ns: u64) -> String {
    format!("{:.2} ms", ns as f64 / 1e6)
}

fn pct(x: f64) -> String {
    format!("{:+.1}%", x * 100.0)
}

/// Whether block `b` of the off, on, on, off, … order is on.
const fn is_on(b: usize) -> bool {
    matches!(b % 4, 1 | 2)
}

fn bench() -> Result<(), String> {
    let names: Vec<String> = load::programs(SENSOR_OBJECT)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|s| s.name)
        .collect();
    write_build()?;
    std::fs::create_dir_all(BUILD_OUT).map_err(|e| format!("{BUILD_OUT}: {e}"))?;
    let _ = std::fs::remove_dir(BUILD_OUT);
    let cpus = std::thread::available_parallelism().map_or(0, std::num::NonZero::get);
    println!("sensor benchmark (§19.3), bn-30fg");
    println!(
        "guest: {} vCPUs; kernel {}; LSM {}",
        cpus,
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim(),
        std::fs::read_to_string(load::LSM_LIST)
            .unwrap_or_default()
            .trim()
    );
    println!(
        "{BLOCKS} blocks alternating off/on (off,on,on,off,...), {REPS} timed runs of each workload per block after one warm-up; the sensor has {} programs",
        names.len()
    );
    let load_before = loadavg();
    let (steal0, total0) = steal_total();
    let mut samples: Vec<[Vec<Sample>; 2]> = SPECS.iter().map(|_| [vec![], vec![]]).collect();
    let mut steal_by_state = [(0_u64, 0_u64); 2];
    for b in 0..BLOCKS {
        let on = is_on(b);
        let (s0, t0) = steal_total();
        let started = Instant::now();
        let svc = if on { Some(start_service(b)?) } else { None };
        let start_took = started.elapsed();
        let want = if on { names.len() } else { 0 };
        // The kernel frees a detached program after its last reference
        // goes, not at once: wait up to 30 s for the count.
        let settle = Instant::now();
        let mut loaded = sensor_programs_loaded(&names)?;
        while loaded != want && settle.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
            loaded = sensor_programs_loaded(&names)?;
        }
        if loaded != want {
            return Err(format!(
                "block {b} ({}): {loaded} sensor programs loaded, not {want}",
                if on { "on" } else { "off" }
            ));
        }
        println!(
            "block {b} {}: {loaded} sensor programs loaded{}; guest load {}",
            if on { "on " } else { "off" },
            if on {
                format!(", service ready in {} ms", start_took.as_millis())
            } else {
                String::new()
            },
            loadavg()
        );
        for rep in 0..=REPS {
            for (i, spec) in SPECS.iter().enumerate() {
                let s = sample(spec, svc.as_ref())?;
                if rep > 0 {
                    println!(
                        "  sample block={b} state={} rep={rep} workload={:?} judged_ns={} wall_ns={} service_ns={} events={} incomplete={} short={}",
                        if on { "on" } else { "off" },
                        spec.name,
                        s.judged,
                        s.wall,
                        s.service,
                        s.events,
                        s.incomplete,
                        s.short
                    );
                    samples[i][usize::from(on)].push(s);
                }
            }
        }
        if let Some(svc) = svc {
            stop_service(svc, b)?;
        }
        let (s1, t1) = steal_total();
        let st = &mut steal_by_state[usize::from(on)];
        st.0 += s1 - s0;
        st.1 += t1 - t0;
    }
    let (steal1, total1) = steal_total();
    println!("guest load average before: {load_before}");
    println!("guest load average after:  {}", loadavg());
    let frac = |s: u64, t: u64| if t == 0 { 0.0 } else { s as f64 / t as f64 };
    println!(
        "guest steal time (vCPU time the host ran something else): {:.1}% overall, {:.1}% in off blocks, {:.1}% in on blocks",
        100.0 * frac(steal1 - steal0, total1 - total0),
        100.0 * frac(steal_by_state[0].0, steal_by_state[0].1),
        100.0 * frac(steal_by_state[1].0, steal_by_state[1].1)
    );
    let verdict = report(&samples);
    attribute(&names)?;
    verdict
}

/// Per-program run time and count of the sensor's loaded programs,
/// by kernel name.
fn program_stats(
    names: &[String],
) -> Result<std::collections::BTreeMap<String, (u64, u64)>, String> {
    let mut m = std::collections::BTreeMap::new();
    for p in aya::programs::loaded_programs() {
        let p = p.map_err(|e| format!("list loaded programs: {e}"))?;
        let name = p.name_as_str().unwrap_or("").to_owned();
        if !name.is_empty() && names.iter().any(|s| s.get(..15).unwrap_or(s) == name) {
            let e = m.entry(name).or_insert((0, 0));
            e.0 += u64::try_from(p.run_time().as_nanos()).unwrap_or(u64::MAX);
            e.1 += p.run_count();
        }
    }
    Ok(m)
}

/// The metadata loop of the attribution (bn-2u2m), not timed for the
/// verdict: its limit is not judged.
const META: Spec = Spec {
    name: "metadata and sends x20k",
    work: Work::Loop("meta", 20_000),
    enrolled: false,
    limit: SYSCALL_LIMIT,
};
/// Runs of [`META`] in the attribution, each reported on its own.
const META_RUNS: usize = 5;

/// The socket loop of the attribution (bn-1wy5), outside every run, not
/// timed for the verdict.
const SOCKETS: Spec = Spec {
    name: "sockets x20k",
    work: Work::Loop("sockets", 20_000),
    enrolled: false,
    limit: SYSCALL_LIMIT,
};
/// The same loop, enrolled: each socket destroyed writes its release.
const SOCKETS_ENROLLED: Spec = Spec {
    name: "enrolled sockets x20k",
    work: Work::Loop("sockets", 20_000),
    enrolled: true,
    limit: SYSCALL_LIMIT,
};
/// Runs of each socket loop in the attribution.
const SOCKET_RUNS: usize = 3;

/// The thread loop of the attribution (bn-3r89), outside every run, not
/// timed for the verdict.
const THREADS: Spec = Spec {
    name: "threads x20k",
    work: Work::Loop("threads", 20_000),
    enrolled: false,
    limit: SYSCALL_LIMIT,
};

/// The `posix_spawn` loop of the attribution (bn-3r89), outside every run,
/// not timed for the verdict.
const SPAWNS: Spec = Spec {
    name: "posix_spawn x5k",
    work: Work::Loop("spawn", 5_000),
    enrolled: false,
    limit: SYSCALL_LIMIT,
};

/// The send loop of the attribution (bn-sfo4), outside every run, not timed
/// for the verdict: each send's check finds no origin. 10k iterations: at
/// 20k each enrolled run's journal took about 42 MiB of the 256 MiB `/out`,
/// and the service killed the third, whose journal could not be written.
const SENDS: Spec = Spec {
    name: "sends x10k",
    work: Work::Loop("sends", 10_000),
    enrolled: false,
    limit: SYSCALL_LIMIT,
};
/// The same loop, enrolled: each send is checked, marked and recorded.
const SENDS_ENROLLED: Spec = Spec {
    name: "enrolled sends x10k",
    work: Work::Loop("sends", 10_000),
    enrolled: true,
    limit: SYSCALL_LIMIT,
};

/// After the timed blocks, untimed: the service on and the kernel's BPF
/// run-time statistics enabled (`BPF_ENABLE_STATS`), one run of each
/// unrelated read/write loop and [`META_RUNS`] of [`META`]; prints, for
/// each sensor program that ran, its calls and its own time per call and
/// per loop iteration. The statistics time a program's body, not the
/// trampoline or LSM dispatch around it: the loop's added time less their
/// sum is that dispatch. Reported only; nothing is judged on it.
fn attribute(names: &[String]) -> Result<(), String> {
    lo_up()?; // META's TCP connection is on loopback, which the guest boots down
    let svc = start_service(BLOCKS)?;
    let stats = aya::sys::enable_stats(aya::sys::Stats::RunTime)
        .map_err(|e| format!("enable BPF run-time statistics: {e}"))?;
    println!("attribution (BPF_ENABLE_STATS on, service on, untimed for the verdict):");
    let loops = SPECS
        .iter()
        .filter(|s| !s.enrolled && matches!(s.work, Work::Loop(k, _) if k != "getppid"))
        .map(|s| (s, String::new()))
        .chain((1..=META_RUNS).map(|r| (&META, format!(" (run {r} of {META_RUNS})"))))
        .chain(
            [
                &SOCKETS,
                &SOCKETS_ENROLLED,
                &SENDS,
                &SENDS_ENROLLED,
                &THREADS,
                &SPAWNS,
            ]
            .into_iter()
            .flat_map(|spec| {
                (1..=SOCKET_RUNS).map(move |r| (spec, format!(" (run {r} of {SOCKET_RUNS})")))
            }),
        );
    for (spec, run) in loops {
        let Work::Loop(_, n) = spec.work else {
            continue;
        };
        let before = program_stats(names)?;
        println!(
            "  {}{run}: /out free before the loop {}",
            spec.name,
            out_free()
        );
        let s = sample(spec, Some(&svc))?;
        let after = program_stats(names)?;
        let mut rows: Vec<(String, u64, u64)> = after
            .iter()
            .filter_map(|(k, &(t, c))| {
                let (t0, c0) = before.get(k).copied().unwrap_or((0, 0));
                (c > c0).then(|| (k.clone(), t - t0, c - c0))
            })
            .collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.1));
        let total: u64 = rows.iter().map(|r| r.1).sum();
        println!(
            "  {}{run}: loop CPU {} ({:.1} ns per iteration, with stats on); sensor programs' own time {:.1} ns per iteration; guest load {}",
            spec.name,
            ms(s.judged),
            s.judged as f64 / n as f64,
            total as f64 / n as f64,
            loadavg()
        );
        for (name, t, c) in rows {
            println!(
                "    {name:<16} calls {c:>8} ({:.2} per iteration)  {:>7.1} ns per call  {:>7.1} ns per iteration",
                c as f64 / n as f64,
                t as f64 / c as f64,
                t as f64 / n as f64
            );
        }
    }
    drop(stats);
    stop_service(svc, BLOCKS)
}

/// Brings the guest's loopback interface up (it boots down), as
/// `tests/guest_effects.rs` does.
fn lo_up() -> Result<(), String> {
    let os = |what: &str| format!("{what}: {}", std::io::Error::last_os_error());
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if s < 0 {
        return Err(os("socket for lo"));
    }
    // SAFETY: a new descriptor this process owns.
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(b"lo\0") {
        *d = b.cast_signed();
    }
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write a live ifreq.
    unsafe {
        use std::os::fd::AsRawFd as _;
        if libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut ifr) != 0 {
            return Err(os("SIOCGIFFLAGS lo"));
        }
        ifr.ifr_ifru.ifru_flags |= 1; // IFF_UP
        if libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr) != 0 {
            return Err(os("SIOCSIFFLAGS lo"));
        }
    }
    Ok(())
}

/// Prints the table and judges each workload against its threshold.
fn report(samples: &[[Vec<Sample>; 2]]) -> Result<(), String> {
    println!(
        "judged = CPU time (the loop's, or the build's with its children's) plus, on, the service's over the sample; overhead = median(on)/median(off) - 1"
    );
    println!(
        "{:<24} {:>3} {:>11} {:>11} {:>11} {:>11} {:>8} {:>8} {:>11} {:>11} {:>10} {:>9}  verdict",
        "workload",
        "n",
        "off median",
        "off p95",
        "on median",
        "on p95",
        "median",
        "p95",
        "wall off",
        "wall on",
        "service",
        "events"
    );
    let mut exceeded = Vec::new();
    let mut incomplete = Vec::new();
    let mut short = Vec::new();
    for (spec, [off, on]) in SPECS.iter().zip(samples) {
        let pick = |v: &[Sample], f: fn(&Sample) -> u64| v.iter().map(f).collect::<Vec<u64>>();
        let (off_m, off_p) = median_p95(&mut pick(off, |s| s.judged));
        let (on_m, on_p) = median_p95(&mut pick(on, |s| s.judged));
        let (woff_m, _) = median_p95(&mut pick(off, |s| s.wall));
        let (won_m, _) = median_p95(&mut pick(on, |s| s.wall));
        let (svc_m, _) = median_p95(&mut pick(on, |s| s.service));
        let (ev_m, _) = median_p95(&mut pick(on, |s| s.events));
        let thin = on.iter().filter(|s| s.short).count();
        if thin > 0 {
            short.push(format!(
                "{}: {thin} of {} runs closed complete but short of the events the workload must cause (see the SHORT lines)",
                spec.name,
                on.len()
            ));
        }
        let lost = on.iter().filter(|s| s.incomplete).count();
        if lost > 0 {
            incomplete.push(format!(
                "{}: {lost} of {} runs closed incomplete (their journals miss records; see the INCOMPLETE lines)",
                spec.name,
                on.len()
            ));
        }
        let over = on_m as f64 / off_m as f64 - 1.0;
        let over_p = on_p as f64 / off_p as f64 - 1.0;
        let verdict = if over > spec.limit {
            exceeded.push(format!(
                "{}: median overhead {} is past the §19.3 threshold of {} by {:.1} points (off median {}, on median {}; p95 {})",
                spec.name,
                pct(over),
                pct(spec.limit),
                (over - spec.limit) * 100.0,
                ms(off_m),
                ms(on_m),
                pct(over_p)
            ));
            format!("EXCEEDED (threshold {})", pct(spec.limit))
        } else {
            format!("within (threshold {})", pct(spec.limit))
        };
        println!(
            "{:<24} {:>3} {:>11} {:>11} {:>11} {:>11} {:>8} {:>8} {:>11} {:>11} {:>10} {:>9}  {verdict}",
            spec.name,
            off.len().min(on.len()),
            ms(off_m),
            ms(off_p),
            ms(on_m),
            ms(on_p),
            pct(over),
            pct(over_p),
            ms(woff_m),
            ms(won_m),
            ms(svc_m),
            ev_m
        );
    }
    verdict(&exceeded, &short, &incomplete)
}

/// The test's outcome from the thresholds exceeded, the runs short of
/// expected events and the runs closed incomplete.
fn verdict(exceeded: &[String], short: &[String], incomplete: &[String]) -> Result<(), String> {
    let mut why = Vec::new();
    if !exceeded.is_empty() {
        why.push(format!(
            "past §19.3's investigation thresholds:\n  {}",
            exceeded.join("\n  ")
        ));
    }
    if !short.is_empty() {
        why.push(format!(
            "enrolled runs whose journals lack expected events:\n  {}",
            short.join("\n  ")
        ));
    }
    if !incomplete.is_empty() {
        why.push(format!(
            "enrolled runs not observed whole:\n  {}",
            incomplete.join("\n  ")
        ));
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(why.join("\n"))
    }
}
