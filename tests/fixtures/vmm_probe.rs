//! The stand-in VMM of tests/vmm_jail.rs (bn-1svk): what a process in the
//! VMM's jail sees and may do, as it reports it. The test compiles it as a
//! static musl program, since the jail's root holds no C library, and
//! checks what it can from outside the jail as well: a jailed program's
//! own report is not evidence on its own.
//!
//! Arguments, in any order; each prints `PROBE` lines:
//!   threads=N   start N threads that wait, as a VMM's vCPU and other
//!               threads would
//!   id          IDs, groups, capability sets, no_new_privs, seccomp mode,
//!               PID, and a listing of `/`
//!   mkreg=DIR   create a regular file in DIR (and remove it again)
//!   mksock=DIR  bind a Unix socket in DIR (and remove it again)
//!   tun=NAME    attach to the TAP NAME as Firecracker does, then
//!               TUNSETPERSIST 0, then the same through x32's ioctl
//!   udp         make a UDP socket, then connect it and send from it to
//!               192.0.2.1:9
//!   abort       abort (SIGABRT, which dumps core) once its standard input
//!               ends
//!   pdeathsig   try to clear its parent-death signal (0), then to set it
//!               to SIGCHLD, which PID 1 ignores; then read it back
//!   orphan      become a child subreaper, then fork a child that calls
//!               setsid and forks a grandchild, which waits forever with
//!               no parent-death signal; the child exits
//! Then it prints `PROBE ready` and waits for the end of its standard
//! input.

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::OpenOptionsExt as _;

unsafe extern "C" {
    fn getresuid(r: *mut u32, e: *mut u32, s: *mut u32) -> i32;
    fn getresgid(r: *mut u32, e: *mut u32, s: *mut u32) -> i32;
    fn getgroups(size: i32, list: *mut u32) -> i32;
    fn prctl(op: i32, ...) -> i32;
    fn syscall(n: i64, ...) -> i64;
    // musl declares the request as an int.
    fn ioctl(fd: i32, request: i32, ...) -> i32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn connect(fd: i32, addr: *const u8, len: u32) -> i32;
    fn sendto(fd: i32, buf: *const u8, len: usize, flags: i32, addr: *const u8, alen: u32) -> isize;
}

/// x32's `ioctl`: 514 with the x32 bit.
const SYS_X32_IOCTL: i64 = 0x4000_0000 | 514;

const SYS_CAPGET: i64 = 125;
const PR_GET_SECCOMP: i32 = 21;
const PR_CAPBSET_READ: i32 = 23;
const PR_GET_NO_NEW_PRIVS: i32 = 39;
const PR_CAP_AMBIENT: i32 = 47;
const PR_CAP_AMBIENT_IS_SET: i32 = 1;
const TUNSETIFF: i32 = 0x4004_54CA;
const TUNSETPERSIST: i32 = 0x4004_54CB;
const IFF_TAP: u16 = 0x0002;
const IFF_NO_PI: u16 = 0x1000;
const IFF_VNET_HDR: u16 = 0x4000;

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn id() {
    let (mut r, mut e, mut s) = (0, 0, 0);
    // SAFETY: three valid pointers to u32.
    unsafe { getresuid(&mut r, &mut e, &mut s) };
    println!("PROBE uids {r} {e} {s}");
    // SAFETY: as above.
    unsafe { getresgid(&mut r, &mut e, &mut s) };
    println!("PROBE gids {r} {e} {s}");
    // SAFETY: size 0 only counts.
    let n = unsafe { getgroups(0, std::ptr::null_mut()) };
    println!("PROBE groups {n}");
    let mut header = [0x2008_0522u32, 0];
    let mut data = [0u32; 6];
    // SAFETY: a version 3 header and room for two data structs.
    let rc = unsafe { syscall(SYS_CAPGET, header.as_mut_ptr(), data.as_mut_ptr()) };
    let (mut bounding, mut ambient) = (0u64, 0u64);
    for cap in 0..64 {
        // SAFETY: plain prctl calls with integer arguments.
        let b = unsafe { prctl(PR_CAPBSET_READ, cap, 0, 0, 0) };
        if b < 0 {
            break;
        }
        // SAFETY: as above.
        let a = unsafe { prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0) };
        bounding |= u64::from(b == 1) << cap;
        ambient |= u64::from(a == 1) << cap;
    }
    println!(
        "PROBE caps capget={rc} effective={:x}{:08x} permitted={:x}{:08x} inheritable={:x}{:08x} bounding={bounding:x} ambient={ambient:x}",
        data[3], data[0], data[4], data[1], data[5], data[2]
    );
    // SAFETY: plain prctl calls.
    let nnp = unsafe { prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    // SAFETY: as above.
    let seccomp = unsafe { prctl(PR_GET_SECCOMP, 0, 0, 0, 0) };
    println!("PROBE nnp {nnp}");
    println!("PROBE seccomp {seccomp}");
    println!("PROBE pid {}", std::process::id());
    match std::fs::read_dir("/") {
        Ok(d) => {
            let mut names: Vec<String> = d
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            println!("PROBE root {}", names.join(" "));
        }
        Err(e) => println!("PROBE root refused errno={}", e.raw_os_error().unwrap_or(0)),
    }
}

fn mkreg(dir: &str) {
    let path = format!("{dir}/probe-regular-file");
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&path);
            println!("PROBE mkreg created");
        }
        Err(e) => println!("PROBE mkreg refused errno={}", e.raw_os_error().unwrap_or(0)),
    }
}

fn mksock(dir: &str) {
    let path = format!("{dir}/probe.sock");
    match std::os::unix::net::UnixListener::bind(&path) {
        Ok(_) => {
            let removed = std::fs::remove_file(&path).is_ok();
            println!("PROBE mksock created removed={removed}");
        }
        Err(e) => println!("PROBE mksock refused errno={}", e.raw_os_error().unwrap_or(0)),
    }
}

fn tun(name: &str) {
    let f = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
    {
        Ok(f) => f,
        Err(e) => {
            println!("PROBE tun open errno={}", e.raw_os_error().unwrap_or(0));
            return;
        }
    };
    // struct ifreq: the name, then the flags.
    let mut ifr = [0u8; 40];
    ifr[..name.len().min(15)].copy_from_slice(&name.as_bytes()[..name.len().min(15)]);
    ifr[16..18].copy_from_slice(&(IFF_TAP | IFF_NO_PI | IFF_VNET_HDR).to_ne_bytes());
    // SAFETY: a 40-byte ifreq for the kernel to read and write.
    if unsafe { ioctl(f.as_raw_fd(), TUNSETIFF, ifr.as_mut_ptr()) } != 0 {
        println!("PROBE tun attach errno={}", errno());
        return;
    }
    // SAFETY: TUNSETPERSIST takes an integer argument.
    let rc = unsafe { ioctl(f.as_raw_fd(), TUNSETPERSIST, 0usize) };
    let e = if rc == 0 { 0 } else { errno() };
    println!("PROBE tun attached TUNSETPERSIST rc={rc} errno={e}");
    // SAFETY: x32's ioctl, with an integer argument.
    let rc = unsafe { syscall(SYS_X32_IOCTL, f.as_raw_fd(), i64::from(TUNSETPERSIST), 0i64) };
    let e = if rc == 0 { 0 } else { errno() };
    println!("PROBE tun_x32 TUNSETPERSIST rc={rc} errno={e}");
    drop(f);
}

fn udp() {
    // SAFETY: plain socket call.
    let fd = unsafe { socket(2, 2 | 0o2_000_000, 0) };
    if fd < 0 {
        println!("PROBE udp socket errno={}", errno());
        return;
    }
    // struct sockaddr_in for 192.0.2.1:9.
    let mut sa = [0u8; 16];
    sa[..2].copy_from_slice(&2u16.to_ne_bytes());
    sa[2..4].copy_from_slice(&9u16.to_be_bytes());
    sa[4..8].copy_from_slice(&[192, 0, 2, 1]);
    // SAFETY: a 16-byte sockaddr_in.
    let send = unsafe { sendto(fd, b"x".as_ptr(), 1, 0, sa.as_ptr(), 16) };
    let send_e = if send < 0 { errno() } else { 0 };
    // SAFETY: as above.
    let conn = unsafe { connect(fd, sa.as_ptr(), 16) };
    let conn_e = if conn < 0 { errno() } else { 0 };
    println!("PROBE udp socket=ok sendto errno={send_e} connect errno={conn_e}");
}

const PR_SET_PDEATHSIG: i32 = 1;
const PR_GET_PDEATHSIG: i32 = 2;
const PR_SET_CHILD_SUBREAPER: i32 = 36;

unsafe extern "C" {
    fn fork() -> i32;
    fn setsid() -> i32;
    fn pause() -> i32;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn _exit(code: i32) -> !;
}

fn pdeathsig() {
    // SAFETY: prctl with integer arguments, and a valid out pointer.
    let (clear, clear_e) = (unsafe { prctl(PR_SET_PDEATHSIG, 0u64) }, errno());
    let (chld, chld_e) = (unsafe { prctl(PR_SET_PDEATHSIG, 17u64) }, errno());
    let mut sig = -1i32;
    let get = unsafe { prctl(PR_GET_PDEATHSIG, &raw mut sig) };
    println!(
        "PROBE pdeathsig clear rc={clear} errno={} sigchld rc={chld} errno={} get rc={get} sig={sig}",
        if clear < 0 { clear_e } else { 0 },
        if chld < 0 { chld_e } else { 0 }
    );
}

fn orphan() {
    // SAFETY: prctl with integer arguments; fork in a process with no
    // other threads here (orphan comes before threads= in the test), and
    // the children make only async-signal-safe calls before _exit/pause.
    let sub = unsafe { prctl(PR_SET_CHILD_SUBREAPER, 1u64) };
    let child = unsafe { fork() };
    if child == 0 {
        unsafe {
            setsid();
            if fork() == 0 {
                loop {
                    pause();
                }
            }
            _exit(0);
        }
    }
    let mut status = 0;
    unsafe { waitpid(child, &raw mut status, 0) };
    println!("PROBE orphan subreaper rc={sub} child={child}");
}

fn main() {
    for arg in std::env::args().skip(1) {
        match arg.split_once('=') {
            Some(("threads", n)) => {
                for _ in 0..n.parse::<u32>().unwrap_or(0) {
                    std::thread::spawn(|| {
                        loop {
                            std::thread::park();
                        }
                    });
                }
            }
            None if arg == "id" => id(),
            Some(("mkreg", dir)) => mkreg(dir),
            Some(("mksock", dir)) => mksock(dir),
            Some(("tun", name)) => tun(name),
            None if arg == "udp" => udp(),
            None if arg == "pdeathsig" => pdeathsig(),
            None if arg == "orphan" => orphan(),
            None if arg == "abort" => {}
            _ => println!("PROBE unknown {arg}"),
        }
    }
    println!("PROBE ready");
    let _ = std::io::stdout().flush();
    let mut rest = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut rest);
    if std::env::args().any(|a| a == "abort") {
        std::process::abort();
    }
}
