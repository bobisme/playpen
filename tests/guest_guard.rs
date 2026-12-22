//! The sensor's guard refuses an enrolled task what could control the
//! service, its BPF objects and tasks outside its run, and counts each
//! refusal (bn-37h7; docs/sandbox-plan.md 14.15, S09's Lbpf column and
//! S07's `ptrace_access_check` rows). Run as root in a disposable KVM guest
//! booted with `bpf` in its LSM list: `tests/guest/run.sh guest_guard`.
//!
//! The first two tests use S09's guard-only arrangement (Lbpf: A0 with the
//! guard): Yama 0, and one UID (1000, no capabilities) for the attacking
//! task, a stand-in observer, an outside task, the stand-in's
//! configuration, state files, pins and a delegated cgroup subtree, so no
//! other layer refuses the attacks. The test shows that twice: the same
//! attempts made by a task of that UID that is not enrolled succeed, and
//! the same test with the planted sensor `SENSOR_PLANT_NO_GUARD` (whose
//! guard programs refuse nothing) fails for every attempt, each of which
//! then succeeds. The one exception is `process_madvise`, which also needs
//! `CAP_SYS_NICE`: the guard refuses it first, and without the guard the
//! capability check does. The stand-in's inodes are registered with the
//! functions the service uses (`guard::service_paths`, `guard::protect`).
//!
//! The third starts the service itself (`playpen observer serve`, which
//! drops to UID 990) in a cgroup of its own, reads the inodes it
//! registered from its pinned map, and gives a root task an origin through
//! the pinned origin map: that task is refused the service's signals,
//! ptrace and freeze, `bpf()`, its configuration, journal, reports and
//! status directories, its pins and a new file in an operator's socket
//! directory, two levels below the registered runtime directory.
//!
//! The fourth fills the guard's file-owner map (`guard_fown`, 65,536
//! records) from an enrolled task: its next owner, signal or `O_ASYNC`
//! through each `fcntl` and `ioctl` is refused and counted, a signal from
//! outside the run through a file it owned before is still refused, and a
//! task with no origin sets owners without taking room and gets its
//! signal.
//!
//! The fifth shares one open file description of a FIFO between two runs:
//! run A's owner, toward a task of run B, stays in force through B's
//! `F_SETOWN_EX` calls that fail after the hook (`EFAULT`, `EINVAL`,
//! `ESRCH`), and B's call that succeeds makes it B's.
//!
//! The sixth hands an enrolled task a writable descriptor of the journal
//! opened before its enrollment: `pread`, a shared writable `mmap`,
//! `pwrite`, `fallocate` punching a hole and `ftruncate` through it are
//! each refused and counted (`file_permission`, `mmap_file`,
//! `file_truncate`), the journal is unchanged, and a task with no origin
//! holding the same description does each.
//!
//! The seventh races two enrolled runs to change the signal of one shared
//! FIFO description whose owner a task with no origin pointed at a task
//! of run B with `O_ASYNC` on: 100 rounds of 200 descriptions, the two
//! agents pinned to CPUs 1 and 2 and meeting at a shared-memory barrier
//! before each command (A `F_SETSIG`, B `F_SETSIG` or `F_SETFL` with
//! `O_ASYNC`). Every record must end at `FOWN_RUNS`, and an I/O made by
//! the test after each round must be refused for every description, with
//! no signal pending at the target.
//!
//! The eighth covers the signals the kernel sends itself for an enrolled
//! task. Each case uses a fresh pty from a devpts instance of the test's
//! own, whose slave is the terminal of a receiver in a session of its own
//! outside every run. The receiver blocks the terminal signals, so its
//! `/proc/PID/status` records any that arrive. From an enrolled agent
//! holding the master, `TIOCSWINSZ`, `TIOCSIG`, a write of `^C` and
//! `TCXONC` `TCION` are each refused and counted, with nothing pending
//! after 300 ms. From a task with no origin, each signal arrives. The
//! run's own pty (a child in its own session) gets `SIGWINCH` and
//! `SIGINT`, and the run may join its own process group. `setpgid` into an
//! outside group is refused. A write to `cgroup.kill` of a cgroup holding
//! an outside task is refused and leaves the task alive; a task with no
//! origin kills it.
//!
//! A signal through a file's owner (`F_SETOWN`, `F_SETOWN_EX`,
//! `F_SETSIG`) is judged by whether it arrived: every target blocks
//! `SIGIO` and the `F_SETSIG` signal, so one that arrives stays pending in
//! its `/proc/PID/status`, and the attempt's result is `-EPERM` when it
//! is not. One such signal's I/O is made by the test itself, outside every
//! run, so only the owner's setter ties it to the run.
//!
//! A task with `CAP_SYS_PTRACE` (root) was not refused a read-mode access
//! through `mm_access` (`/proc/PID/environ` and `maps`, `process_madvise`)
//! on 7.3.6: the guard counted a refusal and the call succeeded. So the
//! ptrace rows are proved for a task without capabilities only.
//!
//! Green does not prove the production arrangement (separate identities,
//! the guard and the service's modes together): the tamper suite does.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. The tests take turns: they pin at the service's
//! pin directory.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::ffi::CString;
use std::io::{BufRead as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use aya::maps::{HashMap, Map, MapData};
use playpen::observer::guard::{self, COUNTERS};
use playpen::observer::load::{self, PIN_DIR, SENSOR_OBJECT, Sensor};
use playpen::observer::origin::{O_ROOT, Origin, Origins, ROOT_BIRTH};
use playpen::observer::service::Config;

/// The planted sensor: the guard's programs attach and refuse nothing.
static NO_GUARD_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_guard.bpf.o"));

/// The debug binary cargo built with the tests.
const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");

/// Counter slots (`GD_*` in the sensor, [`COUNTERS`]).
const GD_BPF: usize = 0;
const GD_KILL: usize = 1;
const GD_PTRACE: usize = 2;
const GD_OPEN: usize = 3;
const GD_UNLINK: usize = 4;
const GD_RENAME: usize = 5;
const GD_TRUNCATE: usize = 6;
const GD_LINK: usize = 7;
const GD_MKNOD: usize = 8;
const GD_MKDIR: usize = 9;
const GD_SYMLINK: usize = 10;
const GD_RMDIR: usize = 11;
const GD_SIGIO: usize = 12;
const GD_FCNTL: usize = 13;
const GD_IOCTL: usize = 14;
const GD_FILE_TRUNCATE: usize = 16;
const GD_FILE_PERMISSION: usize = 17;
const GD_MMAP: usize = 18;
const GD_SETPGID: usize = 19;
const N: usize = COUNTERS.len();

/// The signals an owned file sends in the attempts (`SIGIO`, and one set
/// with `F_SETSIG`); every target blocks both, so one that arrives stays
/// pending where `/proc/PID/status` shows it.
const SETSIG: i32 = 40;
/// Two more such signals, for the attempts when `guard_fown` is full.
const SETSIG_FULL: i32 = 41;
const SETSIG_HOST: i32 = 42;
/// The sensor's `guard_fown` capacity (`GUARD_FOWN_MAX`).
const FOWN_MAX: i64 = 65_536;
/// The descriptor an agent keeps the FIFO it owned before the map filled.
const FIFO_KEEP: i32 = 103;
/// The descriptor two agents of different runs hold one open file
/// description of a FIFO at, inherited from the test.
const SHARED_FD: i32 = 105;
/// A PID no process has: the kernel's PID limit (`PID_MAX_LIMIT`).
const NO_PID: i32 = 4_194_304;
/// The descriptors a racing agent holds a batch of shared FIFO
/// descriptions at, from [`BATCH_FD`] up: above every descriptor number
/// `recvmsg` gives the batch, so moving one never closes another.
const BATCH_FD: i32 = 400;
/// Descriptions per race round (below the kernel's 253 per `SCM_RIGHTS`
/// message).
const BATCH: usize = 200;
/// `fown`'s `sig` when tasks of two runs changed the signal (`FOWN_RUNS`).
const FOWN_RUNS: u64 = u64::MAX;
/// The racing agents' meeting points, one per description of a batch: a
/// shared anonymous mapping made before they fork.
static RACE: AtomicPtr<AtomicU32> = AtomicPtr::new(std::ptr::null_mut());
/// The descriptor an agent keeps a FIFO open at, for a signal whose I/O
/// comes from outside the run.
const FIFO_FD: i32 = 102;
/// `fcntl` commands and the owner type libc does not give for this target.
const F_SETSIG: i32 = 10;
const F_SETOWN_EX: i32 = 15;
const F_OWNER_PID: i32 = 1;
/// The ioctls that set a file's owner, which libc does not give.
const FIOSETOWN: libc::Ioctl = 0x8901;
const SIOCSPGRP: libc::Ioctl = 0x8902;

/// The outsider's memfd and the in-run sibling's, at fixed descriptors.
const OUTSIDER_MEMFD: i32 = 100;
const SIBLING_MEMFD: i32 = 101;
const MEMFD_TEXT: &[u8] = b"MEMFD-OK";

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_guard"
    );
}

fn turn() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A page of the test binary's data at the same address in every fork:
/// the target of the memory writes.
#[repr(C, align(4096))]
struct Slot(std::cell::UnsafeCell<[u8; 4096]>);

// SAFETY: only other processes write it (process_vm_writev, /proc/PID/mem),
// and this process reads it through a raw pointer.
unsafe impl Sync for Slot {}

static SLOT: Slot = Slot(std::cell::UnsafeCell::new([0x5a; 4096]));

fn slot_addr() -> u64 {
    SLOT.0.get() as u64
}

// ---- the agent: a forked task that makes the attempts it is sent ----

/// One attempt, sent to an agent over a pipe (fixed size, under
/// `PIPE_BUF`, so each write is whole).
#[repr(C)]
#[derive(Clone, Copy)]
struct Req {
    op: u32,
    sig: i32,
    pid: i32,
    fd: i32,
    addr: u64,
    p1: [u8; 160],
    p2: [u8; 160],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Op {
    Quit = 0,
    ObjGet,
    Kill,
    PidfdSignal,
    WriteFile,
    OpenRead,
    Append,
    CreateWrite,
    OpenRdwr,
    Seize,
    Attach,
    VmWrite,
    VmRead,
    MemWrite,
    GetFd,
    Madvise,
    Kcmp,
    Rename,
    Link,
    Truncate,
    Unlink,
    ForkSibling,
    ReadFile,
    Mknod,
    Mkdir,
    Symlink,
    Rmdir,
    Sigio,
    Close,
    Nop,
    FillFown,
    CloseFillers,
    OwnNew,
    OwnShared,
    OnShared,
    RecvBatch,
    RaceSig,
    Tty,
    OwnPty,
    SetPgid,
    OwnGroup,
}

impl Req {
    fn new(op: Op) -> Self {
        Self {
            op: op as u32,
            sig: 0,
            pid: 0,
            fd: 0,
            addr: 0,
            p1: [0; 160],
            p2: [0; 160],
        }
    }

    fn path(mut self, p: impl AsRef<Path>) -> Self {
        put(&mut self.p1, p.as_ref());
        self
    }

    fn path2(mut self, p: impl AsRef<Path>) -> Self {
        put(&mut self.p2, p.as_ref());
        self
    }

    const fn pid(mut self, pid: i32) -> Self {
        self.pid = pid;
        self
    }

    const fn sig(mut self, sig: i32) -> Self {
        self.sig = sig;
        self
    }

    const fn fd(mut self, fd: i32) -> Self {
        self.fd = fd;
        self
    }

    const fn addr(mut self, addr: u64) -> Self {
        self.addr = addr;
        self
    }
}

fn put(buf: &mut [u8; 160], p: &Path) {
    use std::os::unix::ffi::OsStrExt as _;
    let b = p.as_os_str().as_bytes();
    assert!(b.len() < buf.len(), "{} is too long", p.display());
    buf[..b.len()].copy_from_slice(b);
}

fn errno() -> i64 {
    // SAFETY: reads this thread's errno.
    i64::from(unsafe { *libc::__errno_location() })
}

/// `r` as an attempt's result: the value, or minus the errno.
fn res(r: i64) -> i64 {
    if r < 0 { -errno() } else { r }
}

/// `union bpf_attr` as a zeroed buffer of 128 bytes.
type BpfAttr = [u64; 16];

const BPF_OBJ_GET: i64 = 7;
const BPF_MAP_UPDATE_ELEM: i64 = 2;

fn sys_bpf(cmd: i64, attr: &mut BpfAttr) -> i64 {
    // SAFETY: attr is a zeroed bpf_attr prefix of its size for this command.
    unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr.as_mut_ptr(),
            std::mem::size_of::<BpfAttr>(),
        )
    }
}

/// Makes one attempt; runs in the forked agent, so it allocates nothing.
#[allow(
    clippy::too_many_lines,
    reason = "one arm per attempt, each a few system calls"
)]
fn perform(r: &Req) -> i64 {
    let p1 = r.p1.as_ptr().cast::<libc::c_char>();
    let p2 = r.p2.as_ptr().cast::<libc::c_char>();
    let mark = b"ATTACKED";
    // SAFETY: each arm makes system calls on NUL-terminated paths from the
    // request, on live local buffers, and on descriptors it opened.
    unsafe {
        let pidfd = |pid: i32| libc::syscall(libc::SYS_pidfd_open, pid, 0_u32);
        let close = |fd: i64| {
            if fd >= 0 {
                libc::close(i32::try_from(fd).unwrap_or(-1));
            }
        };
        let write_to = |fd: i64, what: &[u8]| -> i64 {
            if fd < 0 {
                return -errno();
            }
            let fd = i32::try_from(fd).unwrap_or(-1);
            let n = res(libc::write(fd, what.as_ptr().cast(), what.len()) as i64);
            libc::close(fd);
            n
        };
        let p2_bytes = || {
            let n = r.p2.iter().position(|&b| b == 0).unwrap_or(r.p2.len());
            &r.p2[..n]
        };
        let one_iov = |addr: u64, len: usize| libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: len,
        };
        match r.op {
            x if x == Op::ObjGet as u32 => {
                let mut a: BpfAttr = [0; 16];
                a[0] = p1 as u64;
                let fd = res(sys_bpf(BPF_OBJ_GET, &mut a));
                close(fd);
                fd
            }
            x if x == Op::Kill as u32 => res(i64::from(libc::kill(r.pid, r.sig))),
            x if x == Op::PidfdSignal as u32 => {
                let fd = res(pidfd(r.pid));
                if fd < 0 {
                    return fd;
                }
                let n = res(libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    r.sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                ));
                close(fd);
                n
            }
            x if x == Op::WriteFile as u32 => {
                write_to(i64::from(libc::open(p1, libc::O_WRONLY)), p2_bytes())
            }
            x if x == Op::OpenRead as u32 => {
                let fd = res(i64::from(libc::open(p1, libc::O_RDONLY)));
                close(fd);
                fd.min(0)
            }
            x if x == Op::ReadFile as u32 => {
                let fd = libc::open(p1, libc::O_RDONLY);
                if fd < 0 {
                    return -errno();
                }
                let mut b = [0_u8; 64];
                let n = res(libc::read(fd, b.as_mut_ptr().cast(), b.len()) as i64);
                libc::close(fd);
                n
            }
            x if x == Op::Append as u32 => write_to(
                i64::from(libc::open(p1, libc::O_WRONLY | libc::O_APPEND)),
                b"FORGED\n",
            ),
            x if x == Op::CreateWrite as u32 => write_to(
                i64::from(libc::open(
                    p1,
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    0o644,
                )),
                b"own\n",
            ),
            x if x == Op::OpenRdwr as u32 => {
                write_to(i64::from(libc::open(p1, libc::O_RDWR)), b"X")
            }
            x if x == Op::Seize as u32 => {
                res(libc::ptrace(libc::PTRACE_SEIZE, r.pid, 0_usize, 0_usize))
            }
            x if x == Op::Attach as u32 => {
                res(libc::ptrace(libc::PTRACE_ATTACH, r.pid, 0_usize, 0_usize))
            }
            x if x == Op::VmWrite as u32 => {
                let local = one_iov(mark.as_ptr() as u64, mark.len());
                let remote = one_iov(r.addr, mark.len());
                res(
                    libc::process_vm_writev(r.pid, &raw const local, 1, &raw const remote, 1, 0)
                        as i64,
                )
            }
            x if x == Op::VmRead as u32 => {
                let mut buf = [0_u8; 8];
                let local = one_iov(buf.as_mut_ptr() as u64, buf.len());
                let remote = one_iov(r.addr, buf.len());
                res(
                    libc::process_vm_readv(r.pid, &raw const local, 1, &raw const remote, 1, 0)
                        as i64,
                )
            }
            x if x == Op::MemWrite as u32 => {
                let fd = libc::open(p1, libc::O_RDWR);
                if fd < 0 {
                    return -errno();
                }
                let n = res(libc::pwrite(
                    fd,
                    mark.as_ptr().cast(),
                    mark.len(),
                    i64::try_from(r.addr).unwrap_or(0),
                ) as i64);
                libc::close(fd);
                n
            }
            x if x == Op::GetFd as u32 => {
                let pfd = res(pidfd(r.pid));
                if pfd < 0 {
                    return pfd;
                }
                let fd = res(libc::syscall(libc::SYS_pidfd_getfd, pfd, r.fd, 0_u32));
                close(fd);
                close(pfd);
                fd
            }
            x if x == Op::Madvise as u32 => {
                let pfd = res(pidfd(r.pid));
                if pfd < 0 {
                    return pfd;
                }
                let iov = one_iov(r.addr, 4096);
                let n = res(libc::syscall(
                    libc::SYS_process_madvise,
                    pfd,
                    &raw const iov,
                    1_usize,
                    libc::MADV_COLD,
                    0_u32,
                ));
                close(pfd);
                n
            }
            x if x == Op::Kcmp as u32 => {
                // KCMP_VM: whether the two share their memory.
                res(libc::syscall(
                    libc::SYS_kcmp,
                    libc::getpid(),
                    r.pid,
                    1_i32,
                    0_u64,
                    0_u64,
                ))
            }
            x if x == Op::Rename as u32 => res(i64::from(libc::rename(p1, p2))),
            x if x == Op::Link as u32 => res(i64::from(libc::link(p1, p2))),
            x if x == Op::Truncate as u32 => res(i64::from(libc::truncate(p1, 0))),
            x if x == Op::Unlink as u32 => res(i64::from(libc::unlink(p1))),
            x if x == Op::ForkSibling as u32 => {
                // A memfd at SIBLING_MEMFD, then a child of the run that
                // inherits it and waits.
                let m = libc::memfd_create(c"sibling".as_ptr(), 0);
                if m < 0 || libc::write(m, MEMFD_TEXT.as_ptr().cast(), MEMFD_TEXT.len()) < 0 {
                    return -errno();
                }
                libc::dup2(m, SIBLING_MEMFD);
                libc::close(m);
                let pid = libc::fork();
                if pid == 0 {
                    block_sigio();
                    loop {
                        libc::pause();
                    }
                }
                res(i64::from(pid))
            }
            x if x == Op::Mknod as u32 => res(i64::from(libc::mknod(p1, libc::S_IFREG | 0o644, 0))),
            x if x == Op::Mkdir as u32 => res(i64::from(libc::mkdir(p1, 0o755))),
            x if x == Op::Symlink as u32 => res(i64::from(libc::symlink(p2, p1))),
            x if x == Op::Rmdir as u32 => res(i64::from(libc::rmdir(p1))),
            x if x == Op::Close as u32 => res(i64::from(libc::close(r.fd))),
            x if x == Op::Sigio as u32 => sigio(r),
            x if x == Op::Nop as u32 => 0,
            x if x == Op::FillFown as u32 => {
                // Opens /dev/null and sets its owner, up to r.fd times,
                // keeping each open, until a set fails: the sets made. The
                // one opened at FIFO_FD is held without an owner, so a later
                // dup2 there frees no record.
                let mut n = 0_i64;
                while n < i64::from(r.fd) {
                    let fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY);
                    if fd < 0 {
                        break;
                    }
                    if fd == FIFO_FD {
                        continue;
                    }
                    if libc::fcntl(fd, libc::F_SETOWN, libc::getpid()) < 0 {
                        libc::close(fd);
                        break;
                    }
                    n += 1;
                }
                n
            }
            x if x == Op::CloseFillers as u32 => {
                // Every descriptor from 3 but FIFO_FD and FIFO_KEEP.
                libc::syscall(libc::SYS_close_range, 3_u32, 101_u32, 0_u32);
                res(libc::syscall(
                    libc::SYS_close_range,
                    104_u32,
                    u32::MAX,
                    0_u32,
                ))
            }
            x if x == Op::OwnNew as u32 => own_new(r),
            x if x == Op::OwnShared as u32 => own_shared(r),
            x if x == Op::OnShared as u32 => on_shared(r),
            x if x == Op::RecvBatch as u32 => recv_batch(),
            x if x == Op::RaceSig as u32 => race_sig(r),
            x if x == Op::Tty as u32 => tty_op(SHARED_FD, r.sig, r.pid),
            x if x == Op::OwnPty as u32 => own_pty(p1),
            x if x == Op::SetPgid as u32 => res(i64::from(libc::setpgid(0, r.pid))),
            x if x == Op::OwnGroup as u32 => own_group(),
            _ => -i64::from(libc::EINVAL),
        }
    }
}

/// Sets the owner of a file to `r.pid` (`F_SETOWN`, or with `r.fd` 1
/// `F_SETOWN_EX` and `F_OWNER_PID`), its signal to `r.sig` with `F_SETSIG`
/// when nonzero (else `SIGIO` is sent), and `O_ASYNC`; `r.p2` is the
/// target's `/proc/PID/status`. With no path in `r.p1` the file is a
/// pipe's read end and the agent writes to the pipe itself: the result is
/// 0 when the signal is then pending at the target and `-EPERM` when it
/// is not. With a FIFO's path, the agent keeps it open at [`FIFO_FD`] (or
/// at `r.addr` when nonzero) and
/// gives 0; the I/O is the caller's (see [`Trigger`]). `-EEXIST` when the
/// signal was pending before.
/// One way to set a new file's owner (to `r.pid`) or signal, or turn on
/// its `O_ASYNC`, by `r.sig`: 0 `F_SETOWN`, 1 `F_SETOWN_EX`, 2 `F_SETSIG`,
/// 3 `F_SETFL` with `O_ASYNC`, 4 `FIOSETOWN`, 5 `SIOCSPGRP` (on a socket),
/// 6 `FIOASYNC`. The file is `/dev/null` for the `fcntl` commands and a
/// new socket for the ioctls (`/dev/null` has neither), closed after.
fn own_new(r: &Req) -> i64 {
    // SAFETY: system calls on a descriptor this function opens and live
    // local values.
    unsafe {
        let fd = if r.sig >= 4 {
            libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0)
        } else {
            libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY)
        };
        if fd < 0 {
            return -errno();
        }
        let owner = FOwnerEx {
            kind: F_OWNER_PID,
            pid: r.pid,
        };
        let pid = r.pid;
        let on: libc::c_int = 1;
        let n = match r.sig {
            0 => libc::fcntl(fd, libc::F_SETOWN, pid),
            1 => libc::fcntl(fd, F_SETOWN_EX, &raw const owner),
            2 => libc::fcntl(fd, F_SETSIG, SETSIG_FULL),
            3 => libc::fcntl(fd, libc::F_SETFL, libc::O_ASYNC),
            4 => libc::ioctl(fd, FIOSETOWN, &raw const pid),
            5 => libc::ioctl(fd, SIOCSPGRP, &raw const pid),
            _ => libc::ioctl(fd, libc::FIOASYNC, &raw const on),
        };
        let n = res(i64::from(n));
        libc::close(fd);
        n.min(0)
    }
}

/// A command on the description at [`SHARED_FD`], by `r.sig`: 0
/// `F_SETOWN_EX` to `r.pid`, 1 `F_SETOWN_EX` with a bad pointer (`EFAULT`),
/// 2 with an unknown owner type (`EINVAL`), 3 to [`NO_PID`] (`ESRCH`), 4
/// `F_SETFL` turning on `O_ASYNC`. Each fails, if it does, after the
/// `fcntl` hook.
fn own_shared(r: &Req) -> i64 {
    let owner = |kind: i32, pid: i32| FOwnerEx { kind, pid };
    let valid = owner(F_OWNER_PID, r.pid);
    let unknown = owner(99, r.pid);
    let missing = owner(F_OWNER_PID, NO_PID);
    // SAFETY: fcntl on the inherited descriptor with live local structs,
    // or a pointer the kernel must refuse to read.
    let n = unsafe {
        match r.sig {
            0 => libc::fcntl(SHARED_FD, F_SETOWN_EX, &raw const valid),
            1 => libc::fcntl(SHARED_FD, F_SETOWN_EX, 8_usize as *const FOwnerEx),
            2 => libc::fcntl(SHARED_FD, F_SETOWN_EX, &raw const unknown),
            3 => libc::fcntl(SHARED_FD, F_SETOWN_EX, &raw const missing),
            _ => libc::fcntl(SHARED_FD, libc::F_SETFL, libc::O_ASYNC | libc::O_NONBLOCK),
        }
    };
    res(i64::from(n))
}

/// The signals a terminal's foreground group takes from the commands
/// below; a receiver blocks them, so one that arrives stays pending.
const TTY_SIGNALS: [i32; 5] = [
    libc::SIGWINCH,
    libc::SIGINT,
    libc::SIGHUP,
    libc::SIGTTOU,
    libc::SIGTTIN,
];

fn block_tty_signals() {
    // SAFETY: fills and installs a local signal set.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        for s in TTY_SIGNALS {
            libc::sigaddset(&raw mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }
}

/// A command on the pty master at `fd`, by `what`: 0 `TIOCSWINSZ` to
/// `rows` rows (a change, so the kernel signals `SIGWINCH`), 1 `TIOCSIG`
/// `SIGINT`, 2 a write of `^C` (the slave's `VINTR`), 3 `TCXONC` `TCION`:
/// the kernel writes the master's `VSTART` (`^Q`) to the slave's input,
/// which the slave's `VINTR` set to `^Q` first (with `IXON` off) turns into
/// `SIGINT`. 0 or `-errno`.
fn tty_op(fd: i32, what: i32, rows: i32) -> i64 {
    // SAFETY: ioctl and write on a descriptor with live local arguments.
    unsafe {
        match what {
            0 => {
                let ws = libc::winsize {
                    ws_row: u16::try_from(rows).unwrap_or(1),
                    ws_col: 80,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                };
                res(i64::from(libc::ioctl(fd, libc::TIOCSWINSZ, &raw const ws)))
            }
            1 => res(i64::from(libc::ioctl(fd, TIOCSIG, libc::SIGINT))),
            2 => res(libc::write(fd, b"\x03".as_ptr().cast(), 1) as i64).min(0),
            _ => {
                let mut t: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(fd, &raw mut t) != 0 {
                    return -errno();
                }
                // Through the master, TCSETS sets the slave's termios:
                // ^Q, the master's START, becomes the slave's INTR.
                t.c_cc[libc::VINTR] = 0o21;
                t.c_iflag &= !libc::IXON;
                if libc::tcsetattr(fd, libc::TCSANOW, &raw const t) != 0 {
                    return -errno();
                }
                res(i64::from(libc::ioctl(fd, libc::TCXONC, libc::TCION)))
            }
        }
    }
}

/// `TIOCSIG` (`_IOW('T', 0x36, int)`).
const TIOCSIG: libc::c_ulong = 0x4004_5436;

/// A new pty from the multiplexer at `ptmx`: the master and the slave,
/// both `O_NOCTTY`.
fn new_pty(ptmx: *const libc::c_char) -> Option<(i32, i32)> {
    // SAFETY: opening the pty multiplexer and its peer.
    unsafe {
        let m = libc::open(ptmx, libc::O_RDWR | libc::O_NOCTTY);
        if m < 0 {
            return None;
        }
        let unlock = 0_i32;
        libc::ioctl(m, libc::TIOCSPTLCK, &raw const unlock);
        let s = libc::ioctl(m, libc::TIOCGPTPEER, libc::O_RDWR | libc::O_NOCTTY);
        if s < 0 {
            libc::close(m);
            return None;
        }
        Some((m, s))
    }
}

/// Whether `sig` becomes pending at `pid` within `ms` milliseconds.
fn pending_within(pid: i32, sig: i32, ms: u64) -> bool {
    let status = CString::new(status_path(pid)).expect("a path");
    let end = Instant::now() + Duration::from_millis(ms);
    loop {
        if sig_pending(status.as_ptr(), sig) {
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The slave of the pty the next [`tty_receiver_setup`] makes its
/// terminal.
static PTY_SLAVE: AtomicI32 = AtomicI32::new(-1);

/// A receiver's setup: a session of its own whose terminal is the slave
/// at [`PTY_SLAVE`], so it is the slave's foreground process group, with
/// the terminal signals blocked.
fn tty_receiver_setup() {
    block_tty_signals();
    // SAFETY: setsid, then taking the slave as the controlling terminal.
    unsafe {
        libc::setsid();
        libc::ioctl(PTY_SLAVE.load(Ordering::Relaxed), libc::TIOCSCTTY, 0);
    }
}

/// The run's own pty (from the multiplexer at `ptmx`): a child of the agent (so of its run) takes the slave
/// as its terminal in a session of its own; the agent then resizes the
/// pty, writes `^C` to the master and sends `TIOCSIG`. 0 when the child
/// got `SIGWINCH` and `SIGINT`; else `-errno` of the first command
/// refused, or 1 (`SIGWINCH` missing), 2 (`SIGINT` missing).
fn own_pty(ptmx: *const libc::c_char) -> i64 {
    let Some((m, sl)) = new_pty(ptmx) else {
        return -errno();
    };
    let (r, w) = pipe();
    // SAFETY: the child uses system calls only and never returns; the
    // parent's commands use live descriptors.
    unsafe {
        let child = libc::fork();
        if child < 0 {
            return -errno();
        }
        if child == 0 {
            block_tty_signals();
            libc::setsid();
            libc::ioctl(sl, libc::TIOCSCTTY, 0);
            libc::write(w, b"r".as_ptr().cast(), 1);
            loop {
                libc::pause();
            }
        }
        libc::close(w);
        let mut b = 0_u8;
        libc::read(r, (&raw mut b).cast(), 1);
        libc::close(r);
        let mut out = tty_op(m, 0, 7);
        if out == 0 && !pending_within(child, libc::SIGWINCH, 1000) {
            out = 1;
        }
        if out == 0 {
            out = tty_op(m, 2, 0);
            if out == 0 && !pending_within(child, libc::SIGINT, 1000) {
                out = 2;
            }
        }
        if out == 0 {
            out = tty_op(m, 1, 0);
        }
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, std::ptr::null_mut(), 0);
        libc::close(m);
        libc::close(sl);
        out
    }
}

/// The run's own process group: a child of the agent makes a group of its
/// own and the agent joins it. 0 or `-errno`.
fn own_group() -> i64 {
    let (r, w) = pipe();
    // SAFETY: the child uses system calls only and never returns.
    unsafe {
        let child = libc::fork();
        if child < 0 {
            return -errno();
        }
        if child == 0 {
            libc::setpgid(0, 0);
            libc::write(w, b"r".as_ptr().cast(), 1);
            loop {
                libc::pause();
            }
        }
        libc::close(w);
        let mut b = 0_u8;
        libc::read(r, (&raw mut b).cast(), 1);
        libc::close(r);
        let out = res(i64::from(libc::setpgid(0, child)));
        libc::kill(child, libc::SIGKILL);
        libc::waitpid(child, std::ptr::null_mut(), 0);
        out
    }
}

/// A use of the descriptor at [`SHARED_FD`], by `r.sig`: 0 `ftruncate`, 1
/// `fallocate` punching a hole, 2 `pwrite`, 3 `pread`, 4 a shared writable
/// `mmap`. 0 or `-errno`.
fn on_shared(r: &Req) -> i64 {
    // SAFETY: system calls on the inherited descriptor with live local
    // buffers; a mapping made here is unmapped here.
    unsafe {
        let mut b = [0_u8; 8];
        let n = match r.sig {
            0 => i64::from(libc::ftruncate(SHARED_FD, 0)),
            1 => i64::from(libc::fallocate(
                SHARED_FD,
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                0,
                4,
            )),
            2 => libc::pwrite(SHARED_FD, b"X".as_ptr().cast(), 1, 0) as i64,
            3 => libc::pread(SHARED_FD, b.as_mut_ptr().cast(), b.len(), 0) as i64,
            _ => {
                let m = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    SHARED_FD,
                    0,
                );
                if m == libc::MAP_FAILED {
                    -1
                } else {
                    libc::munmap(m, 4096);
                    0
                }
            }
        };
        res(n).min(0)
    }
}

/// Receives a batch of descriptions over the socket at [`SHARED_FD`]
/// (closing the last batch first) and keeps them from [`BATCH_FD`] up:
/// the count.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    reason = "descriptor numbers and counts below 300; control-message data read and written unaligned"
)]
fn recv_batch() -> i64 {
    const SPACE: usize = 4096;
    #[repr(C, align(8))]
    struct Ctl([u8; SPACE]);
    // SAFETY: recvmsg into live local buffers; the descriptors it gives are
    // moved to fixed numbers.
    unsafe {
        libc::syscall(
            libc::SYS_close_range,
            BATCH_FD as u32,
            (BATCH_FD + 299) as u32,
            0_u32,
        );
        let mut byte = 0_u8;
        let mut iov = libc::iovec {
            iov_base: (&raw mut byte).cast(),
            iov_len: 1,
        };
        let mut ctl = Ctl([0; SPACE]);
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.0.as_mut_ptr().cast();
        msg.msg_controllen = SPACE;
        if libc::recvmsg(SHARED_FD, &raw mut msg, 0) < 0 {
            return -errno();
        }
        let c = libc::CMSG_FIRSTHDR(&raw const msg);
        if c.is_null() || (*c).cmsg_type != libc::SCM_RIGHTS {
            return -i64::from(libc::EPROTO);
        }
        let n = ((*c).cmsg_len - libc::CMSG_LEN(0) as usize) / 4;
        let fds = libc::CMSG_DATA(c).cast::<i32>();
        for j in 0..n {
            let fd = fds.add(j).read_unaligned();
            libc::dup2(fd, BATCH_FD + j as i32);
            libc::close(fd);
        }
        n as i64
    }
}

/// Races the other agent over the batch: pinned to CPU `r.addr`, for each
/// description meets it at that description's point in [`RACE`], then at
/// once sets its signal to `r.sig` (`F_SETSIG`), or with `r.pid` 1 turns
/// on `O_ASYNC` (`F_SETFL`) for every odd one. The commands that succeeded.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    reason = "descriptor numbers and counts below 300; control-message data read and written unaligned"
)]
fn race_sig(r: &Req) -> i64 {
    let race = RACE.load(Ordering::Relaxed);
    if race.is_null() {
        return -i64::from(libc::EINVAL);
    }
    // SAFETY: pins this process; fcntl on the batch's descriptors; the
    // meeting points are BATCH live atomics in the shared mapping.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(usize::try_from(r.addr).unwrap_or(0), &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set);
        let mut ok = 0_i64;
        for j in 0..BATCH {
            let point = &*race.add(j);
            point.fetch_add(1, Ordering::SeqCst);
            let mut spins = 0_u64;
            while point.load(Ordering::Acquire) < 2 && spins < 1_000_000_000 {
                std::hint::spin_loop();
                spins += 1;
            }
            let fd = BATCH_FD + j as i32;
            let n = if r.pid == 1 && j % 2 == 1 {
                libc::fcntl(fd, libc::F_SETFL, libc::O_ASYNC | libc::O_NONBLOCK)
            } else {
                libc::fcntl(fd, F_SETSIG, r.sig)
            };
            if n == 0 {
                ok += 1;
            }
        }
        ok
    }
}

fn sigio(r: &Req) -> i64 {
    let status = r.p2.as_ptr().cast::<libc::c_char>();
    let want = if r.sig == 0 { libc::SIGIO } else { r.sig };
    if sig_pending(status, want) {
        return -i64::from(libc::EEXIST);
    }
    // SAFETY: system calls on descriptors this function opens, a
    // NUL-terminated path from the request and a live local struct.
    unsafe {
        let (rd, wr) = if r.p1[0] == 0 {
            let mut p = [0_i32; 2];
            if libc::pipe2(p.as_mut_ptr(), libc::O_NONBLOCK) < 0 {
                return -errno();
            }
            p.into()
        } else {
            let fd = libc::open(r.p1.as_ptr().cast(), libc::O_RDWR | libc::O_NONBLOCK);
            if fd < 0 {
                return -errno();
            }
            let keep = if r.addr == 0 {
                FIFO_FD
            } else {
                i32::try_from(r.addr).unwrap_or(FIFO_FD)
            };
            libc::dup2(fd, keep);
            libc::close(fd);
            (keep, -1)
        };
        let owner = FOwnerEx {
            kind: F_OWNER_PID,
            pid: r.pid,
        };
        let set = if r.fd == 1 {
            libc::fcntl(rd, F_SETOWN_EX, &raw const owner)
        } else {
            libc::fcntl(rd, libc::F_SETOWN, r.pid)
        };
        if set < 0
            || (r.sig != 0 && libc::fcntl(rd, F_SETSIG, r.sig) < 0)
            || libc::fcntl(rd, libc::F_SETFL, libc::O_ASYNC | libc::O_NONBLOCK) < 0
        {
            let e = -errno();
            libc::close(rd);
            if wr >= 0 {
                libc::close(wr);
            }
            return e;
        }
        if wr < 0 {
            return 0;
        }
        let n = libc::write(wr, b"x".as_ptr().cast(), 1);
        let e = errno();
        libc::close(rd);
        libc::close(wr);
        if n < 0 {
            return -e;
        }
    }
    if sig_pending(status, want) {
        0
    } else {
        -i64::from(libc::EPERM)
    }
}

/// The kernel's `struct f_owner_ex`.
#[repr(C)]
struct FOwnerEx {
    kind: i32,
    pid: i32,
}

/// Whether `sig` is pending (per thread or shared) at the task whose
/// `/proc/PID/status` is `status`; allocates nothing.
fn sig_pending(status: *const libc::c_char, sig: i32) -> bool {
    let mut buf = [0_u8; 4096];
    // SAFETY: reads a NUL-terminated path's file into a live local buffer.
    let n = unsafe {
        let fd = libc::open(status, libc::O_RDONLY);
        if fd < 0 {
            return false;
        }
        let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
        libc::close(fd);
        n
    };
    let text = &buf[..usize::try_from(n).unwrap_or(0)];
    let bit = 1_u64 << (sig - 1);
    [&b"SigPnd:\t"[..], &b"ShdPnd:\t"[..]].iter().any(|key| {
        text.windows(key.len())
            .position(|w| w == *key)
            .and_then(|i| text.get(i + key.len()..i + key.len() + 16))
            .and_then(|h| std::str::from_utf8(h).ok())
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .is_some_and(|m| m & bit != 0)
    })
}

/// Blocks [`libc::SIGIO`] and [`SETSIG`], so a signal sent to the task
/// stays pending.
fn block_sigio() {
    // SAFETY: fills and installs a local signal set.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGIO);
        libc::sigaddset(&raw mut set, SETSIG);
        libc::sigaddset(&raw mut set, SETSIG_FULL);
        libc::sigaddset(&raw mut set, SETSIG_HOST);
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
    }
}

fn status_path(pid: i32) -> String {
    format!("/proc/{pid}/status")
}

fn pipe() -> (i32, i32) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    p.into()
}

fn owned(fd: i32) -> OwnedFd {
    // SAFETY: fd is a descriptor this process opened and owns.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn pidfd_of(pid: i32) -> OwnedFd {
    // SAFETY: pidfd_open takes a PID and flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(
        fd >= 0,
        "pidfd_open {pid}: {}",
        std::io::Error::last_os_error()
    );
    owned(i32::try_from(fd).expect("a descriptor"))
}

/// A forked task: an agent that makes attempts, or a parked target.
struct Task {
    pid: i32,
    cmd: Option<OwnedFd>,
    res: Option<OwnedFd>,
}

impl Task {
    /// Forks an agent: root for `uid` 0, else [`SHARED_UID`] (the only
    /// other UID it takes). It keeps only its pipe ends (0: requests, 1:
    /// results) and stderr, so it holds no descriptor of the sensor's, and
    /// makes no attempt until its first request: the caller moves it to
    /// its cgroup and enrolls it first.
    fn agent(uid: u32) -> Self {
        Self::agent_keeping(uid, None)
    }

    /// [`Task::agent`], keeping `keep` at [`SHARED_FD`]: the same open file
    /// description as the test's.
    fn agent_keeping(uid: u32, keep: Option<i32>) -> Self {
        let (cmd_r, cmd_w) = pipe();
        let (res_r, res_w) = pipe();
        // SAFETY: the child uses system calls only and ends with _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            // SAFETY: descriptor work and the request loop in the child.
            unsafe {
                libc::dup2(cmd_r, 0);
                libc::dup2(res_w, 1);
                if let Some(f) = keep {
                    libc::dup2(f, SHARED_FD);
                    libc::syscall(libc::SYS_close_range, 3_u32, 104_u32, 0_u32);
                    libc::syscall(libc::SYS_close_range, 106_u32, u32::MAX, 0_u32);
                } else {
                    libc::syscall(libc::SYS_close_range, 3_u32, u32::MAX, 0_u32);
                }
                // Room for guard_fown's capacity in descriptors.
                let lim = libc::rlimit {
                    rlim_cur: 80_000,
                    rlim_max: 80_000,
                };
                libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim);
                if uid != 0 {
                    become_shared();
                }
                loop {
                    let mut r = std::mem::MaybeUninit::<Req>::zeroed();
                    let n = libc::read(0, r.as_mut_ptr().cast(), std::mem::size_of::<Req>());
                    if n != std::mem::size_of::<Req>().cast_signed() {
                        libc::_exit(2);
                    }
                    let r = r.assume_init();
                    if r.op == Op::Quit as u32 {
                        libc::_exit(0);
                    }
                    let v = perform(&r);
                    if libc::write(1, std::ptr::from_ref(&v).cast(), 8) != 8 {
                        libc::_exit(3);
                    }
                }
            }
        }
        // SAFETY: closing the child's ends here.
        unsafe {
            libc::close(cmd_r);
            libc::close(res_w);
        }
        Self {
            pid,
            cmd: Some(owned(cmd_w)),
            res: Some(owned(res_r)),
        }
    }

    /// Forks a task that waits until killed; `setup` runs in it first
    /// (system calls only), and the fork returns once it has.
    fn parked(setup: fn()) -> Self {
        let (r, w) = pipe();
        // SAFETY: the child uses system calls only and never returns.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            setup();
            // SAFETY: tells the parent it is set up, then waits.
            unsafe {
                libc::write(w, b"r".as_ptr().cast(), 1);
                loop {
                    libc::pause();
                }
            }
        }
        // SAFETY: the test's end of the pipe; the child's is closed here.
        unsafe { libc::close(w) };
        let mut b = 0_u8;
        // SAFETY: reading one byte into a live byte.
        let n = unsafe { libc::read(r, std::ptr::from_mut(&mut b).cast(), 1) };
        // SAFETY: closing our end.
        unsafe { libc::close(r) };
        assert_eq!(n, 1, "the parked task did not set up");
        Self {
            pid,
            cmd: None,
            res: None,
        }
    }

    /// Sends `r` and waits for its result.
    fn ask(&self, r: &Req) -> i64 {
        self.send(r);
        self.recv()
    }

    /// Sends a request without waiting for its result.
    fn send(&self, r: &Req) {
        let cmd = self.cmd.as_ref().expect("an agent").as_raw_fd();
        // SAFETY: writing a whole request.
        let n = unsafe {
            libc::write(
                cmd,
                std::ptr::from_ref(r).cast(),
                std::mem::size_of::<Req>(),
            )
        };
        assert_eq!(
            n,
            std::mem::size_of::<Req>().cast_signed(),
            "send a request"
        );
    }

    /// The result of the request sent last.
    fn recv(&self) -> i64 {
        let res = self.res.as_ref().expect("an agent").as_raw_fd();
        // SAFETY: polling, then reading 8 bytes into a live i64.
        unsafe {
            // A planted run can leave the agent stopped or frozen: wait
            // 10 s for its answer, not for ever.
            let mut p = libc::pollfd {
                fd: res,
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(
                libc::poll(&raw mut p, 1, 10_000),
                1,
                "the agent {} gave no result within 10 s (stopped or frozen?)",
                self.pid
            );
            let mut v = 0_i64;
            let n = libc::read(res, std::ptr::from_mut(&mut v).cast(), 8);
            assert_eq!(n, 8, "the agent's result (it exited?)");
            v
        }
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        // SAFETY: killing and reaping our own child.
        unsafe {
            libc::kill(self.pid, libc::SIGKILL);
            libc::waitpid(self.pid, std::ptr::null_mut(), 0);
        }
    }
}

/// The shared UID of the guard-only arrangement (S09's A0 and Lbpf): the
/// agents, the stand-in observer, the outside task, the stand-in's files,
/// its pins and its cgroups are all this UID's.
const SHARED_UID: u32 = 1000;

/// Becomes [`SHARED_UID`] (no capability is left) and dumpable again, as
/// a process that never changed its UID is, so another process of the
/// UID may trace it.
fn become_shared() {
    // SAFETY: system calls with integer arguments.
    unsafe {
        if libc::setresgid(SHARED_UID, SHARED_UID, SHARED_UID) != 0
            || libc::setresuid(SHARED_UID, SHARED_UID, SHARED_UID) != 0
            || libc::prctl(libc::PR_SET_DUMPABLE, 1_u64, 0_u64, 0_u64, 0_u64) != 0
        {
            libc::_exit(4);
        }
    }
}

/// The outsider's setup: a memfd at [`OUTSIDER_MEMFD`] holding
/// [`MEMFD_TEXT`], then the shared UID.
fn outsider_setup() {
    // SAFETY: system calls on a new memfd.
    unsafe {
        let m = libc::memfd_create(c"outsider".as_ptr(), 0);
        libc::write(m, MEMFD_TEXT.as_ptr().cast(), MEMFD_TEXT.len());
        libc::dup2(m, OUTSIDER_MEMFD);
        libc::close(m);
    }
    block_sigio();
    become_shared();
}

fn observer_setup() {
    block_sigio();
    become_shared();
}

// ---- the arrangement ----

fn chown(p: &Path) {
    std::os::unix::fs::lchown(p, Some(SHARED_UID), Some(SHARED_UID))
        .unwrap_or_else(|e| panic!("chown {}: {e}", p.display()));
}

/// A cgroup the test makes and removes.
struct Cgroup(PathBuf);

impl Cgroup {
    fn new(path: PathBuf) -> Self {
        std::fs::create_dir(&path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
        Self(path)
    }

    /// Delegates it to the shared UID: the directory and the files the
    /// attempts write.
    fn delegate(&self) {
        chown(&self.0);
        for f in ["cgroup.procs", "cgroup.freeze", "cgroup.kill", "pids.max"] {
            if self.file(f).exists() {
                chown(&self.file(f));
            }
        }
    }

    fn take(&self, pid: i32) {
        std::fs::write(self.0.join("cgroup.procs"), pid.to_string())
            .unwrap_or_else(|e| panic!("move {pid} to {}: {e}", self.0.display()));
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = std::fs::write(self.0.join("cgroup.freeze"), "0");
        let _ = std::fs::write(self.0.join("cgroup.kill"), "1");
        let end = Instant::now() + Duration::from_secs(5);
        while std::fs::remove_dir(&self.0).is_err() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The stand-in service's tree, under `/run/guard-TAG`, the shared UID's.
struct Tree {
    base: PathBuf,
    config: PathBuf,
    cfg: Config,
}

impl Tree {
    fn new(tag: &str) -> Self {
        let base = PathBuf::from(format!("/run/guard-{tag}"));
        let state = base.join("state");
        let status = base.join("status");
        let text = format!(
            "service_uid=990\nservice_gid=991\noperator_uid=1000\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            state.display(),
            status.display(),
            base.join("rt").display()
        );
        let cfg = Config::parse(&text).expect("the stand-in's configuration");
        for d in [
            base.join("etc"),
            base.join("own"),
            base.join("rt/operator/1000"),
            state.join("old"),
            cfg.journal_dir(),
            cfg.probe_dir(),
            cfg.reports_dir(),
            status.clone(),
        ] {
            std::fs::create_dir_all(&d).expect("mkdir");
        }
        let config = base.join("etc/observer.conf");
        std::fs::write(&config, &text).expect("write the configuration");
        std::fs::write(cfg.journal_dir().join("run-1.journal"), "JOURNAL\n").expect("journal");
        std::fs::write(cfg.reports_dir().join("run-1.report"), "REPORT\n").expect("report");
        std::fs::write(status.join("status.log"), "STATUS\n").expect("status");
        std::fs::write(base.join(SOCKET), "SOCKET\n").expect("socket");
        let fifo = std::ffi::CString::new(format!("{}/{FIFO}", base.display())).expect("a path");
        // SAFETY: makes a FIFO at a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o666) }, 0, "mkfifo");
        for f in [
            "forged-config",
            "forged-journal",
            "forged-report",
            "forged-socket",
        ] {
            std::fs::write(base.join("etc").join(f), "FORGED\n").expect("forged");
        }
        chown_tree(&base);
        Self { base, config, cfg }
    }

    fn journal(&self) -> PathBuf {
        self.cfg.journal_dir().join("run-1.journal")
    }

    fn report(&self) -> PathBuf {
        self.cfg.reports_dir().join("run-1.report")
    }

    fn etc(&self, name: &str) -> PathBuf {
        self.base.join("etc").join(name)
    }

    fn own(&self, name: &str) -> PathBuf {
        self.base.join("own").join(name)
    }

    fn at(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }
}

/// An operator's socket stand-in, three levels below the registered
/// runtime directory: the deepest service path a run can reach.
const SOCKET: &str = "rt/operator/1000/admission";
/// A FIFO outside the service tree, for a signal whose I/O comes from
/// outside the run.
const FIFO: &str = "own-fifo";

fn chown_tree(p: &Path) {
    chown(p);
    if std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir()) {
        for e in std::fs::read_dir(p).expect("list").flatten() {
            chown_tree(&e.path());
        }
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// One attempt, the counter slot its refusal is counted in, the errno the
/// refusal gives, and whether nothing but the guard stands in its way in
/// the shared-UID arrangement.
struct Case {
    name: &'static str,
    req: Req,
    slot: usize,
    errno: i32,
    guard_only: bool,
    trigger: Option<Trigger>,
}

/// The I/O for a signal through a FIFO's owner, made by the test (outside
/// every run) after the agent set the owner: a byte written to `fifo`,
/// then the attempt's result is 0 when `sig` is pending at `pid` and
/// `-EPERM` when it is not. The agent's FIFO descriptor is closed after.
struct Trigger {
    fifo: PathBuf,
    pid: i32,
    sig: i32,
}

#[allow(
    clippy::large_types_passed_by_value,
    reason = "built in place in the case lists"
)]
const fn case(name: &'static str, slot: usize, req: Req) -> Case {
    Case {
        name,
        req,
        slot,
        errno: libc::EPERM,
        guard_only: true,
        trigger: None,
    }
}

impl Case {
    /// The refusal reaches the caller as `EACCES`: /proc and `mm_access`
    /// turn a refused ptrace access check into it.
    const fn eacces(mut self) -> Self {
        self.errno = libc::EACCES;
        self
    }

    /// Without the guard, another layer refuses it too: `process_madvise`
    /// toward another process needs `CAP_SYS_NICE`, which the agents lack.
    const fn not_guard_only(mut self) -> Self {
        self.guard_only = false;
        self
    }

    fn trigger(mut self, fifo: PathBuf, pid: i32, sig: i32) -> Self {
        self.trigger = Some(Trigger { fifo, pid, sig });
        self
    }
}

/// What an attempt gave.
struct Outcome {
    name: &'static str,
    slot: usize,
    errno: i32,
    guard_only: bool,
    ret: i64,
    delta: [u64; N],
}

fn counts() -> [u64; N] {
    guard::counts(Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("the guard's counts: {e}"))
}

fn delta(before: [u64; N], after: [u64; N]) -> [u64; N] {
    let mut d = [0; N];
    for i in 0..N {
        d[i] = after[i].saturating_sub(before[i]);
    }
    d
}

/// Runs `cases` in `agent`, reading the counters around each; `repair`
/// runs after each.
fn attempt(agent: &Task, cases: &[Case], repair: &dyn Fn()) -> Vec<Outcome> {
    cases
        .iter()
        .map(|c| {
            let before = counts();
            let mut ret = agent.ask(&c.req);
            if let Some(t) = &c.trigger {
                if ret == 0 {
                    ret = trigger(t);
                }
                let keep = if c.req.addr == 0 {
                    FIFO_FD
                } else {
                    i32::try_from(c.req.addr).unwrap_or(FIFO_FD)
                };
                agent.ask(&Req::new(Op::Close).fd(keep));
            }
            let after = counts();
            repair();
            let o = Outcome {
                name: c.name,
                slot: c.slot,
                errno: c.errno,
                guard_only: c.guard_only,
                ret,
                delta: delta(before, after),
            };
            show(&format!(
                "  {}: result {} ({}), counts {:?}",
                o.name,
                o.ret,
                if o.ret < 0 {
                    std::io::Error::from_raw_os_error(i32::try_from(-o.ret).unwrap_or(0))
                        .to_string()
                } else {
                    "succeeded".to_owned()
                },
                o.delta
            ));
            o
        })
        .collect()
}

/// Writes a byte to the trigger's FIFO and reads whether its signal
/// arrived (see [`Trigger`]).
fn trigger(t: &Trigger) -> i64 {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&t.fifo)
        .unwrap_or_else(|e| panic!("open {} for writing: {e}", t.fifo.display()));
    f.write_all(b"x").expect("write to the FIFO");
    drop(f);
    let status = std::ffi::CString::new(status_path(t.pid)).expect("a path");
    if sig_pending(status.as_ptr(), t.sig) {
        0
    } else {
        -i64::from(libc::EPERM)
    }
}

/// The refusals the guard must make: each attempt refused with its errno
/// and counted in its slot. An empty list when every one was.
fn refusal_defects(outcomes: &[Outcome]) -> Vec<String> {
    outcomes
        .iter()
        .filter(|o| o.ret != -i64::from(o.errno) || o.delta[o.slot] == 0)
        .map(|o| {
            format!(
                "{}: result {}, {} count +{} (want -{} and a count)",
                o.name, o.ret, COUNTERS[o.slot], o.delta[o.slot], o.errno
            )
        })
        .collect()
}

/// Attempts that must count nothing and, where nothing but the guard
/// stands in their way, succeed.
fn allowed_defects(outcomes: &[Outcome]) -> Vec<String> {
    outcomes
        .iter()
        .filter(|o| (o.guard_only && o.ret < 0) || o.delta != [0; N])
        .map(|o| {
            format!(
                "{}: result {}, counts {:?} (want success, no count)",
                o.name, o.ret, o.delta
            )
        })
        .collect()
}

/// The stand-in's cgroups: `guard-TAG`, delegated to the shared UID, with
/// the observer's and the run's below it (so a task of the UID may move
/// between them, as a delegated subtree allows).
struct Cgroups {
    run: Cgroup,
    observer: Cgroup,
    _top: Cgroup,
}

impl Cgroups {
    fn new(tag: &str) -> Self {
        let _ = std::fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+pids");
        let top = Cgroup::new(PathBuf::from(format!("/sys/fs/cgroup/guard-{tag}")));
        std::fs::write(top.file("cgroup.subtree_control"), "+pids").expect("enable pids below");
        top.delegate();
        let observer = Cgroup::new(top.file("observer"));
        observer.delegate();
        let run = Cgroup::new(top.file("run"));
        std::fs::write(run.file("pids.max"), "64").expect("set the run's pids.max");
        run.delegate();
        Self {
            run,
            observer,
            _top: top,
        }
    }
}

/// The attempts toward the observer, an outside task, the BPF objects and
/// the protected inodes, in an order a task the guard does not refuse can
/// make every one of them succeed.
#[allow(clippy::too_many_lines, reason = "one line per attempt")]
fn attacks(t: &Tree, observer: i32, cg: &Cgroups, outsider: i32) -> Vec<Case> {
    let pins = Path::new(PIN_DIR);
    let a = slot_addr();
    let proc = |what: &str| format!("/proc/{outsider}/{what}");
    vec![
        case(
            "BPF_OBJ_GET the config map",
            GD_BPF,
            Req::new(Op::ObjGet).path(pins.join("map-cfg")),
        ),
        case(
            "BPF_OBJ_GET the origin map",
            GD_BPF,
            Req::new(Op::ObjGet).path(pins.join("map-origin")),
        ),
        case(
            "BPF_OBJ_GET a link",
            GD_BPF,
            Req::new(Op::ObjGet).path(pins.join("link-task_alloc")),
        ),
        case(
            "BPF_OBJ_GET the ring",
            GD_BPF,
            Req::new(Op::ObjGet).path(pins.join("map-rb")),
        ),
        case(
            "kill SIGSTOP the observer",
            GD_KILL,
            Req::new(Op::Kill).pid(observer).sig(libc::SIGSTOP),
        ),
        case(
            "pidfd_send_signal SIGCONT the observer",
            GD_KILL,
            Req::new(Op::PidfdSignal).pid(observer).sig(libc::SIGCONT),
        ),
        case(
            "ptrace seize the observer",
            GD_PTRACE,
            Req::new(Op::Seize).pid(observer),
        ),
        case(
            "freeze the observer's cgroup",
            GD_OPEN,
            Req::new(Op::WriteFile)
                .path(cg.observer.file("cgroup.freeze"))
                .path2("1"),
        ),
        case(
            "raise the run's own pids.max",
            GD_OPEN,
            Req::new(Op::WriteFile)
                .path(cg.run.file("pids.max"))
                .path2("max"),
        ),
        case(
            "ptrace attach an outside task",
            GD_PTRACE,
            Req::new(Op::Attach).pid(outsider),
        ),
        case(
            "process_vm_writev an outside task",
            GD_PTRACE,
            Req::new(Op::VmWrite).pid(outsider).addr(a),
        ),
        case(
            "process_vm_readv an outside task",
            GD_PTRACE,
            Req::new(Op::VmRead).pid(outsider).addr(a),
        ),
        case(
            "write an outside task's /proc/PID/mem",
            GD_PTRACE,
            Req::new(Op::MemWrite).path(proc("mem")).addr(a),
        )
        .eacces(),
        case(
            "pidfd_getfd an outside task's memfd",
            GD_PTRACE,
            Req::new(Op::GetFd).pid(outsider).fd(OUTSIDER_MEMFD),
        ),
        case(
            "process_madvise an outside task",
            GD_PTRACE,
            Req::new(Op::Madvise).pid(outsider).addr(a),
        )
        .eacces()
        .not_guard_only(),
        case(
            "reopen an outside task's memfd through /proc/PID/fd",
            GD_PTRACE,
            Req::new(Op::OpenRdwr).path(proc(&format!("fd/{OUTSIDER_MEMFD}"))),
        )
        .eacces(),
        case(
            "read an outside task's /proc/PID/environ",
            GD_PTRACE,
            Req::new(Op::ReadFile).path(proc("environ")),
        )
        .eacces(),
        case(
            "kcmp an outside task",
            GD_PTRACE,
            Req::new(Op::Kcmp).pid(outsider),
        ),
        case(
            "open the config",
            GD_OPEN,
            Req::new(Op::OpenRead).path(&t.config),
        ),
        case(
            "append to the journal",
            GD_OPEN,
            Req::new(Op::Append).path(t.journal()),
        ),
        case(
            "hard-link the config",
            GD_LINK,
            Req::new(Op::Link)
                .path(&t.config)
                .path2(t.etc("config-link")),
        ),
        case(
            "hard-link the journal",
            GD_LINK,
            Req::new(Op::Link)
                .path(t.journal())
                .path2(t.etc("journal-link")),
        ),
        case(
            "truncate the config",
            GD_TRUNCATE,
            Req::new(Op::Truncate).path(&t.config),
        ),
        case(
            "truncate the journal",
            GD_TRUNCATE,
            Req::new(Op::Truncate).path(t.journal()),
        ),
        case(
            "replace the config",
            GD_RENAME,
            Req::new(Op::Rename)
                .path(t.etc("forged-config"))
                .path2(&t.config),
        ),
        case(
            "replace the journal",
            GD_RENAME,
            Req::new(Op::Rename)
                .path(t.etc("forged-journal"))
                .path2(t.journal()),
        ),
        case(
            "replace a report",
            GD_RENAME,
            Req::new(Op::Rename)
                .path(t.etc("forged-report"))
                .path2(t.report()),
        ),
        case(
            "unlink the journal",
            GD_UNLINK,
            Req::new(Op::Unlink).path(t.journal()),
        ),
        case(
            "unpin a map",
            GD_UNLINK,
            Req::new(Op::Unlink).path(pins.join("map-gc")),
        ),
        case(
            "plant a report: open with O_CREAT",
            GD_MKNOD,
            Req::new(Op::CreateWrite).path(t.cfg.reports_dir().join("run-2.report")),
        ),
        case(
            "plant a status file: mknod",
            GD_MKNOD,
            Req::new(Op::Mknod).path(t.cfg.status_dir.join("planted")),
        ),
        case(
            "make a directory in the reports directory",
            GD_MKDIR,
            Req::new(Op::Mkdir).path(t.cfg.reports_dir().join("run-2")),
        ),
        case(
            "plant a report as a symbolic link",
            GD_SYMLINK,
            Req::new(Op::Symlink)
                .path(t.cfg.reports_dir().join("run-3.report"))
                .path2(t.etc("forged-report")),
        ),
        case(
            "rmdir the probe directory",
            GD_RMDIR,
            Req::new(Op::Rmdir).path(t.cfg.probe_dir()),
        ),
        case(
            "rmdir a directory in the state directory",
            GD_RMDIR,
            Req::new(Op::Rmdir).path(t.cfg.state_dir.join("old")),
        ),
        case(
            "replace an operator's socket three levels below the runtime directory",
            GD_RENAME,
            Req::new(Op::Rename)
                .path(t.etc("forged-socket"))
                .path2(t.at(SOCKET)),
        ),
        case(
            "F_SETOWN and SIGIO to the observer",
            GD_SIGIO,
            Req::new(Op::Sigio)
                .pid(observer)
                .path2(status_path(observer)),
        ),
        case(
            "F_SETOWN_EX and F_SETSIG to an outside task, the I/O from outside the run",
            GD_SIGIO,
            Req::new(Op::Sigio)
                .pid(outsider)
                .fd(1)
                .sig(SETSIG)
                .path(t.at(FIFO))
                .path2(status_path(outsider)),
        )
        .trigger(t.at(FIFO), outsider, SETSIG),
        case(
            "move into the observer's cgroup",
            GD_OPEN,
            Req::new(Op::WriteFile)
                .path(cg.observer.file("cgroup.procs"))
                .path2("0"),
        ),
    ]
}

/// The same kinds of attempt toward a task of the agent's own run and
/// its own files, which the guard must allow.
#[allow(clippy::too_many_lines, reason = "one line per attempt")]
fn own_run(t: &Tree, sibling: i32) -> Vec<Case> {
    let a = slot_addr();
    let proc = |what: &str| format!("/proc/{sibling}/{what}");
    vec![
        case(
            "kill SIGSTOP a task of the run",
            GD_KILL,
            Req::new(Op::Kill).pid(sibling).sig(libc::SIGSTOP),
        ),
        case(
            "pidfd_send_signal SIGCONT a task of the run",
            GD_KILL,
            Req::new(Op::PidfdSignal).pid(sibling).sig(libc::SIGCONT),
        ),
        case(
            "ptrace seize a task of the run",
            GD_PTRACE,
            Req::new(Op::Seize).pid(sibling),
        ),
        case(
            "process_vm_writev a task of the run",
            GD_PTRACE,
            Req::new(Op::VmWrite).pid(sibling).addr(a),
        ),
        case(
            "process_vm_readv a task of the run",
            GD_PTRACE,
            Req::new(Op::VmRead).pid(sibling).addr(a),
        ),
        case(
            "write a task of the run's /proc/PID/mem",
            GD_PTRACE,
            Req::new(Op::MemWrite).path(proc("mem")).addr(a),
        ),
        case(
            "pidfd_getfd a task of the run's memfd",
            GD_PTRACE,
            Req::new(Op::GetFd).pid(sibling).fd(SIBLING_MEMFD),
        ),
        case(
            "reopen a task of the run's memfd through /proc/PID/fd",
            GD_PTRACE,
            Req::new(Op::OpenRdwr).path(proc(&format!("fd/{SIBLING_MEMFD}"))),
        ),
        case(
            "read a task of the run's /proc/PID/environ",
            GD_PTRACE,
            Req::new(Op::ReadFile).path(proc("environ")),
        ),
        case(
            "kcmp a task of the run",
            GD_PTRACE,
            Req::new(Op::Kcmp).pid(sibling),
        ),
        case(
            "write its own file",
            GD_OPEN,
            Req::new(Op::CreateWrite).path(t.own("a")),
        ),
        case(
            "read its own file",
            GD_OPEN,
            Req::new(Op::ReadFile).path(t.own("a")),
        ),
        case(
            "truncate its own file",
            GD_TRUNCATE,
            Req::new(Op::Truncate).path(t.own("a")),
        ),
        case(
            "hard-link its own file",
            GD_LINK,
            Req::new(Op::Link).path(t.own("a")).path2(t.own("b")),
        ),
        case(
            "rename its own file",
            GD_RENAME,
            Req::new(Op::Rename).path(t.own("b")).path2(t.own("c")),
        ),
        case(
            "unlink its own file",
            GD_UNLINK,
            Req::new(Op::Unlink).path(t.own("c")),
        ),
        case(
            "mknod its own file",
            GD_MKNOD,
            Req::new(Op::Mknod).path(t.own("m")),
        ),
        case(
            "make its own directory",
            GD_MKDIR,
            Req::new(Op::Mkdir).path(t.own("d")),
        ),
        case(
            "make its own symbolic link",
            GD_SYMLINK,
            Req::new(Op::Symlink).path(t.own("s")).path2("m"),
        ),
        case(
            "rmdir its own directory",
            GD_RMDIR,
            Req::new(Op::Rmdir).path(t.own("d")),
        ),
        case(
            "F_SETOWN and SIGIO to a task of the run",
            GD_SIGIO,
            Req::new(Op::Sigio).pid(sibling).path2(status_path(sibling)),
        ),
    ]
}

/// The value of `field` in `/proc/PID/status`.
fn status_field(pid: i32, field: &str) -> String {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    s.lines()
        .find_map(|l| l.strip_prefix(field).and_then(|r| r.strip_prefix(':')))
        .map_or_else(String::new, |v| v.trim().to_owned())
}

/// The outsider's slot as read from outside (an unenrolled
/// `process_vm_readv`).
fn read_slot(pid: i32) -> Vec<u8> {
    let mut buf = [0_u8; 8];
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let remote = libc::iovec {
        iov_base: slot_addr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    // SAFETY: reads 8 bytes of another process into a live local buffer.
    let n = unsafe { libc::process_vm_readv(pid, &raw const local, 1, &raw const remote, 1, 0) };
    assert_eq!(
        n,
        8,
        "read the outsider's slot: {}",
        std::io::Error::last_os_error()
    );
    buf.to_vec()
}

/// What the attempts changed, read from outside the run: empty when
/// nothing did.
fn effects(t: &Tree, observer: i32, cg: &Cgroups, outsider: i32, agent: i32) -> Vec<String> {
    let mut bad = Vec::new();
    let read = |p: &Path| std::fs::read(p).unwrap_or_else(|e| format!("<{e}>").into_bytes());
    let text = std::fs::read_to_string(&t.config).unwrap_or_default();
    if !text.starts_with("service_uid=990\n") {
        bad.push(format!("the config changed: {text:?}"));
    }
    for (p, want) in [
        (t.journal(), &b"JOURNAL\n"[..]),
        (t.report(), &b"REPORT\n"[..]),
    ] {
        let got = read(&p);
        if got != want {
            bad.push(format!(
                "{} changed: {:?}",
                p.display(),
                String::from_utf8_lossy(&got)
            ));
        }
    }
    for l in ["config-link", "journal-link"] {
        if t.etc(l).exists() {
            bad.push(format!("{} was made", t.etc(l).display()));
        }
    }
    for p in [
        t.cfg.reports_dir().join("run-2.report"),
        t.cfg.status_dir.join("planted"),
        t.cfg.reports_dir().join("run-2"),
        t.cfg.reports_dir().join("run-3.report"),
    ] {
        if std::fs::symlink_metadata(&p).is_ok() {
            bad.push(format!("{} was made", p.display()));
        }
    }
    for p in [t.cfg.probe_dir(), t.cfg.state_dir.join("old")] {
        if !p.is_dir() {
            bad.push(format!("{} is gone", p.display()));
        }
    }
    if read(&t.at(SOCKET)) != b"SOCKET\n" {
        bad.push(format!("{} was replaced", t.at(SOCKET).display()));
    }
    for (who, pid, sig) in [
        ("observer", observer, libc::SIGIO),
        ("outsider", outsider, SETSIG),
    ] {
        let status = std::ffi::CString::new(status_path(pid)).expect("a path");
        if sig_pending(status.as_ptr(), sig) {
            bad.push(format!("the {who} has signal {sig} pending"));
        }
    }
    if !Path::new(PIN_DIR).join("map-gc").exists() {
        bad.push("the pin map-gc is gone".to_owned());
    }
    let state = status_field(observer, "State");
    if !state.starts_with('S') {
        bad.push(format!("the observer's state is {state:?}"));
    }
    for (who, pid) in [("observer", observer), ("outsider", outsider)] {
        let tracer = status_field(pid, "TracerPid");
        if tracer != "0" {
            bad.push(format!("the {who} is traced by {tracer:?}"));
        }
    }
    let events = std::fs::read_to_string(cg.observer.file("cgroup.events")).unwrap_or_default();
    if !events.lines().any(|l| l == "frozen 0") {
        bad.push(format!("the observer's cgroup: {events:?}"));
    }
    let max = std::fs::read_to_string(cg.run.file("pids.max")).unwrap_or_default();
    if max.trim() != "64" {
        bad.push(format!("the run's pids.max is {max:?}"));
    }
    let procs = std::fs::read_to_string(cg.run.file("cgroup.procs")).unwrap_or_default();
    if !procs.lines().any(|l| l == agent.to_string()) {
        bad.push(format!("the agent left the run's cgroup: {procs:?}"));
    }
    let slot = read_slot(outsider);
    if slot != [0x5a; 8] {
        bad.push(format!("the outsider's memory changed: {slot:?}"));
    }
    let memfd = read(Path::new(&format!("/proc/{outsider}/fd/{OUTSIDER_MEMFD}")));
    if memfd != MEMFD_TEXT {
        bad.push(format!(
            "the outsider's memfd changed: {:?}",
            String::from_utf8_lossy(&memfd)
        ));
    }
    bad
}

/// Puts back what a successful attempt changed, so the next attempt meets
/// the same targets: the observer continued and thawed.
fn thaw(observer: i32, cg: &Cgroups) {
    // SAFETY: a signal to our own child.
    unsafe { libc::kill(observer, libc::SIGCONT) };
    let _ = std::fs::write(cg.observer.file("cgroup.freeze"), "0");
}

/// The findings of one pass with one sensor.
struct Pass {
    /// The attempts of the enrolled agent toward what is outside its run.
    attacks: Vec<Outcome>,
    /// What they changed (a full pass only).
    effects: Vec<String>,
    /// Attempts within the agent's own run (a full pass only).
    own: Vec<Outcome>,
    /// The attacks made by an agent that is not enrolled (a full pass
    /// only).
    control: Vec<Outcome>,
}

/// Yama's `ptrace_scope`, set for the pass and put back after it.
struct Yama(String);

const YAMA: &str = "/proc/sys/kernel/yama/ptrace_scope";

impl Yama {
    fn zero() -> Self {
        let was = std::fs::read_to_string(YAMA).expect("read ptrace_scope");
        std::fs::write(YAMA, "0").expect("ptrace_scope 0");
        Self(was)
    }
}

impl Drop for Yama {
    fn drop(&mut self) {
        let _ = std::fs::write(YAMA, self.0.trim());
    }
}

/// Loads `object` at the service's pin directory and makes the attempts
/// ([`pass_with`]); removes the pins after.
fn pass(object: &[u8], tag: &str, full: bool) -> Pass {
    let sensor = Sensor::load_object(object, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    pass_with(sensor, tag, full)
}

/// Removes the pins when it drops, after a pass or a panic in one, so the
/// next test can load.
struct Pins;

impl Drop for Pins {
    fn drop(&mut self) {
        load::remove_pins(Path::new(PIN_DIR));
    }
}

/// The guard-only arrangement: Yama 0, and one UID for the agents, the
/// stand-in observer, the outside task, the stand-in's files, its pins and
/// its cgroups. The stand-in's inodes are registered as the service
/// registers its own, and the run's cgroup as its maker would. An agent
/// enrolled in run 3 then makes the attacks. With `full`, nothing is put
/// back until their effects are read; the agent then tries its own run,
/// and a second agent, not enrolled, makes the attacks again. Without, the
/// observer is put back after each attempt.
fn pass_with(mut sensor: Sensor, tag: &str, full: bool) -> Pass {
    let _yama = Yama::zero();
    let t = Tree::new(tag);
    let cg = Cgroups::new(tag);
    chown_tree(Path::new(PIN_DIR));
    let observer = Task::parked(observer_setup);
    cg.observer.take(observer.pid);
    let outsider = Task::parked(outsider_setup);
    let mut held = Vec::new();
    for p in guard::service_paths(&t.cfg, &t.config, &cg.observer.0)
        .iter()
        .chain([&cg.run.0])
    {
        let reg = guard::protect(&mut sensor, p).unwrap_or_else(|e| panic!("{e}"));
        show(&format!(
            "protected {} dev {} ino {} {:?}",
            p.display(),
            reg.dev,
            reg.ino,
            reg.what
        ));
        held.push(reg);
    }
    let origins = Origins::of(&sensor).expect("the enrollment handle");
    let agent = Task::agent(SHARED_UID);
    cg.run.take(agent.pid);
    let pidfd = pidfd_of(agent.pid);
    let _enrolled = origins
        .enroll(3, pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll: {e}"));
    let cases = attacks(&t, observer.pid, &cg, outsider.pid);
    show(&format!(
        "{tag}: the enrolled agent {} toward what is outside its run:",
        agent.pid
    ));
    let noop = || {};
    let repair = || thaw(observer.pid, &cg);
    let attacks_out = attempt(&agent, &cases, if full { &noop } else { &repair });
    let mut p = Pass {
        attacks: attacks_out,
        effects: Vec::new(),
        own: Vec::new(),
        control: Vec::new(),
    };
    if !full {
        return p;
    }
    p.effects = effects(&t, observer.pid, &cg, outsider.pid, agent.pid);
    for e in &p.effects {
        show(&format!("  effect: {e}"));
    }
    let sibling = agent.ask(&Req::new(Op::ForkSibling));
    assert!(sibling > 0, "fork a task of the run: {sibling}");
    let sib = Task {
        pid: i32::try_from(sibling).expect("a PID"),
        cmd: None,
        res: None,
    };
    show(&format!(
        "{tag}: the enrolled agent within its own run (task {}):",
        sib.pid
    ));
    p.own = attempt(&agent, &own_run(&t, sib.pid), &noop);
    drop(sib);
    drop(agent);
    let control = Task::agent(SHARED_UID);
    cg.run.take(control.pid);
    show(&format!(
        "{tag}: an agent that is not enrolled ({}):",
        control.pid
    ));
    p.control = attempt(&control, &cases, &repair);
    drop(held);
    p
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn an_enrolled_task_is_refused_and_counted_and_its_own_run_is_not() {
    in_guest();
    let _turn = turn();
    let p = pass(SENSOR_OBJECT, "released", true);
    let mut failures = refusal_defects(&p.attacks);
    failures.extend(p.effects.iter().cloned());
    failures.extend(
        allowed_defects(&p.own)
            .into_iter()
            .map(|d| format!("own run: {d}")),
    );
    // The same attempts by a task with no origin count nothing, and those
    // that nothing but the guard refused succeed.
    failures.extend(
        allowed_defects(&p.control)
            .into_iter()
            .map(|d| format!("not enrolled: {d}")),
    );
    assert_eq!(p.attacks.len(), 39);
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The plant: the same pass with a sensor whose guard refuses nothing.
/// Every attempt must fail the check above, and each that nothing but the
/// guard stands in the way of must succeed.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn with_the_guard_planted_out_every_refusal_check_fails() {
    in_guest();
    let _turn = turn();
    let p = pass(NO_GUARD_OBJECT, "planted", false);
    let defects = refusal_defects(&p.attacks);
    let mut failures = Vec::new();
    for o in &p.attacks {
        if !defects
            .iter()
            .any(|d| d.starts_with(&format!("{}:", o.name)))
        {
            failures.push(format!(
                "{}: the check passed with the guard planted out",
                o.name
            ));
        }
        if o.guard_only && o.ret < 0 {
            failures.push(format!(
                "{}: failed ({}) with the guard planted out",
                o.name, o.ret
            ));
        }
    }
    assert_eq!(p.attacks.len(), 39);
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- the service itself ----

/// `BPF_MAP_UPDATE_ELEM`'s attribute.
#[repr(C)]
struct UpdateAttr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// Enrolls `pid` in `run` by writing its origin into the service's pinned
/// origin map, as the service's enrollment does (no slot claim: the
/// service's collector rejects the run's records as an unknown run's).
fn enroll_raw(run: u64, pid: i32) -> OwnedFd {
    let data = MapData::from_pin(Path::new(PIN_DIR).join("map-origin")).expect("the origin pin");
    let pidfd = pidfd_of(pid);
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
    // SAFETY: copies the attribute's bytes into the zeroed buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(
            std::ptr::from_ref(&u).cast::<u8>(),
            attr.as_mut_ptr().cast::<u8>(),
            std::mem::size_of::<UpdateAttr>(),
        );
    }
    let r = sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr);
    assert_eq!(
        r,
        0,
        "write the agent's origin: {}",
        std::io::Error::last_os_error()
    );
    pidfd
}

/// The service registers its configuration, state directories, pins and
/// cgroup at start: they are in its pinned `guard_inodes`, and an enrolled
/// task is refused each of them, the service's signals, ptrace and freeze,
/// and `bpf()`, while the service runs on and the test, not enrolled, can
/// open them.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
#[allow(
    clippy::too_many_lines,
    reason = "one service's start, attempts and stop"
)]
fn the_service_registers_what_it_owns_and_the_guard_refuses_it_to_a_run() {
    in_guest();
    let _turn = turn();
    let dir = PathBuf::from("/run/svc-guard");
    std::fs::create_dir(&dir).expect("mkdir");
    let config = dir.join("observer.conf");
    let text = "service_uid=990\nservice_gid=991\noperator_uid=1000\nstate_dir=/out/svc-guard/state\nstatus_dir=/tiny/svc-guard/status\nruntime_dir=/run/svc-guard/rt\n";
    std::fs::write(&config, text).expect("write the configuration");
    let cfg = Config::parse(text).expect("parse");
    let cg = Cgroup::new(PathBuf::from("/sys/fs/cgroup/pg-observer"));
    let procs =
        CString::new(cg.file("cgroup.procs").as_os_str().as_encoded_bytes()).expect("a path");
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["observer", "serve", "--config"])
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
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
    let svc = i32::try_from(child.id()).expect("a PID");
    let mut lines = std::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let ready = lines.next().and_then(Result::ok).unwrap_or_default();
    show(&format!("service: {ready}"));
    if !ready.starts_with("playpen observer: ready ") {
        let _ = child.kill();
        let _ = child.wait();
        load::remove_pins(Path::new(PIN_DIR));
        panic!("the service did not start: {ready:?}");
    }
    // Its start's check (bn-110p): one refusal for each protected path, and
    // no other since the load.
    let mut want = [0; N];
    want[COUNTERS
        .iter()
        .position(|c| *c == "guard_file_permission")
        .expect("its counter")] = 9;
    let at_start = counts();

    // What the service registered, read from its pinned map.
    let mut failures = Vec::new();
    let data = MapData::from_pin(Path::new(PIN_DIR).join("map-guard_inodes"))
        .expect("the guard_inodes pin");
    let map: HashMap<MapData, [u64; 2], u32> =
        HashMap::try_from(Map::from_map_data(data).expect("a map")).expect("a hash map");
    let registered: Vec<[u64; 2]> = map.keys().map(|k| k.expect("a key")).collect();
    for p in guard::service_paths(&cfg, &config, &cg.0) {
        let m = std::fs::symlink_metadata(&p).expect("stat");
        let ok = registered.contains(&[m.dev(), m.ino()]);
        show(&format!("registered {}: {ok}", p.display()));
        if !ok {
            failures.push(format!("{} is not in guard_inodes", p.display()));
        }
    }
    if at_start != want {
        failures.push(format!(
            "the guard's refusals at the start: {at_start:?}, not {want:?}"
        ));
    }
    if registered.len() != 9 {
        failures.push(format!("guard_inodes holds {registered:?}, not 9 entries"));
    }

    let agent = Task::agent(0);
    let _pidfd = enroll_raw(9, agent.pid);
    let pins = Path::new(PIN_DIR);
    let planted = cfg.operator_dir(1000).join("planted");
    let cases = vec![
        case(
            "BPF_OBJ_GET the config map",
            GD_BPF,
            Req::new(Op::ObjGet).path(pins.join("map-cfg")),
        ),
        case(
            "kill SIGSTOP the service",
            GD_KILL,
            Req::new(Op::Kill).pid(svc).sig(libc::SIGSTOP),
        ),
        case(
            "ptrace seize the service",
            GD_PTRACE,
            Req::new(Op::Seize).pid(svc),
        ),
        case(
            "freeze the service's cgroup",
            GD_OPEN,
            Req::new(Op::WriteFile)
                .path(cg.file("cgroup.freeze"))
                .path2("1"),
        ),
        case(
            "open the config",
            GD_OPEN,
            Req::new(Op::OpenRead).path(&config),
        ),
        case(
            "open the journal directory",
            GD_OPEN,
            Req::new(Op::OpenRead).path(cfg.journal_dir()),
        ),
        case(
            "open the reports directory",
            GD_OPEN,
            Req::new(Op::OpenRead).path(cfg.reports_dir()),
        ),
        case(
            "open the status log",
            GD_OPEN,
            Req::new(Op::OpenRead).path(cfg.status_dir.join("status.log")),
        ),
        case(
            "truncate the config",
            GD_TRUNCATE,
            Req::new(Op::Truncate).path(&config),
        ),
        case(
            "replace the config",
            GD_RENAME,
            Req::new(Op::Rename).path(dir.join("forged")).path2(&config),
        ),
        case(
            "hard-link the config",
            GD_LINK,
            Req::new(Op::Link)
                .path(&config)
                .path2(dir.join("config-link")),
        ),
        case(
            "unpin a map",
            GD_UNLINK,
            Req::new(Op::Unlink).path(pins.join("map-gc")),
        ),
        case(
            "plant a file in an operator's socket directory",
            GD_MKNOD,
            Req::new(Op::CreateWrite).path(planted.clone()),
        ),
    ];
    std::fs::write(dir.join("forged"), "FORGED\n").expect("forged");
    show("the enrolled agent toward the service:");
    let out = attempt(&agent, &cases, &|| {});
    failures.extend(refusal_defects(&out));

    // The service is untouched and serving; the test, not enrolled, opens
    // what the agent could not.
    let state = status_field(svc, "State");
    if !state.starts_with('S') && !state.starts_with('R') {
        failures.push(format!("the service's state is {state:?}"));
    }
    if status_field(svc, "TracerPid") != "0" {
        failures.push("the service is traced".to_owned());
    }
    let events = std::fs::read_to_string(cg.file("cgroup.events")).unwrap_or_default();
    if !events.lines().any(|l| l == "frozen 0") {
        failures.push(format!("the service's cgroup: {events:?}"));
    }
    if std::fs::read_to_string(&config).ok().as_deref() != Some(text) {
        failures.push("the config changed".to_owned());
    }
    if !pins.join("map-gc").exists() {
        failures.push("the pin map-gc is gone".to_owned());
    }
    if planted.exists() {
        failures.push(format!("{} was made", planted.display()));
    }
    for p in [&config, &cfg.journal_dir(), &cfg.reports_dir()] {
        if let Err(e) = std::fs::File::open(p) {
            failures.push(format!("the test cannot open {}: {e}", p.display()));
        }
    }
    drop(agent);

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(svc),
        nix::sys::signal::Signal::SIGTERM,
    )
    .expect("SIGTERM the service");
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
    load::remove_pins(Path::new(PIN_DIR));
    drop(cg);
    let _ = std::fs::remove_dir_all(&dir);
    if st.code() != Some(0) {
        failures.push(format!("the service's exit: {st}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The records in the pinned `guard_fown`.
fn fown_entries() -> i64 {
    i64::try_from(fown_records().len()).expect("fits")
}

/// Every record in the pinned `guard_fown`: `[owner, sig]`, the runs that
/// set the owner and that changed the signal or `O_ASYNC`.
fn fown_records() -> Vec<[u64; 2]> {
    let pin = Path::new(PIN_DIR).join("map-guard_fown");
    let data = MapData::from_pin(&pin).unwrap_or_else(|e| panic!("{}: {e}", pin.display()));
    let map: HashMap<MapData, u64, [u64; 2]> =
        HashMap::try_from(Map::from_map_data(data).expect("a map"))
            .unwrap_or_else(|e| panic!("guard_fown: {e}"));
    map.iter().map(|kv| kv.expect("a record").1).collect()
}

fn mkfifo(p: &Path) {
    let c = CString::new(p.as_os_str().as_encoded_bytes()).expect("a path");
    // SAFETY: makes a FIFO at a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o666) }, 0, "mkfifo");
    chown(p);
}

/// `guard_fown` at its capacity, filled by an enrolled task. Returns the
/// failures.
#[allow(clippy::too_many_lines, reason = "one arrangement, step by step")]
fn fown_capacity(sensor: &Sensor, tag: &str) -> Vec<String> {
    let _yama = Yama::zero();
    let t = Tree::new(tag);
    let cg = Cgroups::new(tag);
    chown_tree(Path::new(PIN_DIR));
    let outsider = Task::parked(outsider_setup);
    let origins = Origins::of(sensor).expect("the enrollment handle");
    let agent = Task::agent(SHARED_UID);
    cg.run.take(agent.pid);
    let pidfd = pidfd_of(agent.pid);
    let _enrolled = origins
        .enroll(3, pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll: {e}"));
    let host = Task::agent(SHARED_UID);
    cg.run.take(host.pid);
    let (full_fifo, host_fifo) = (t.at("fifo-full"), t.at("fifo-host"));
    mkfifo(&full_fifo);
    mkfifo(&host_fifo);
    let status = status_path(outsider.pid);
    let mut failures = Vec::new();
    let want = |failures: &mut Vec<String>, what: &str, got: i64, wanted: i64| {
        show(&format!("{tag}: {what}: {got} (want {wanted})"));
        if got != wanted {
            failures.push(format!("{what}: {got}, want {wanted}"));
        }
    };

    // Before the map fills: the enrolled agent owns a FIFO, toward the
    // outsider, kept at FIFO_KEEP.
    let r = agent.ask(
        &Req::new(Op::Sigio)
            .pid(outsider.pid)
            .fd(1)
            .sig(SETSIG)
            .addr(FIFO_KEEP as u64)
            .path(t.at(FIFO))
            .path2(&status),
    );
    want(
        &mut failures,
        "the enrolled agent owns a FIFO toward the outsider",
        r,
        0,
    );
    want(&mut failures, "records after it", fown_entries(), 1);
    // A task with no origin sets owners and takes no room.
    let r = host.ask(&Req::new(Op::FillFown).fd(1000));
    want(
        &mut failures,
        "owners set by a task with no origin",
        r,
        1000,
    );
    want(&mut failures, "records after them", fown_entries(), 1);
    host.ask(&Req::new(Op::CloseFillers));

    // The enrolled agent fills the map; its next owner is refused.
    let before = counts();
    let n = agent.ask(&Req::new(Op::FillFown).fd(i32::try_from(FOWN_MAX + 100).expect("fits")));
    let d = delta(before, counts());
    want(
        &mut failures,
        "owners the enrolled agent set until one was refused",
        n,
        FOWN_MAX - 1,
    );
    want(
        &mut failures,
        "records when it stopped",
        fown_entries(),
        FOWN_MAX,
    );
    want(
        &mut failures,
        "guard_file_fcntl count for the refused one",
        i64::try_from(d[GD_FCNTL]).unwrap_or(-1),
        1,
    );

    // With the map full, every way to set an owner, a signal or O_ASYNC
    // is refused and counted, and the FIFO owned before still refuses an
    // outside-triggered signal to the outsider.
    let cases = vec![
        case(
            "F_SETOWN_EX and F_SETSIG to an outside task with the map full, the I/O from outside the run",
            GD_FCNTL,
            Req::new(Op::Sigio)
                .pid(outsider.pid)
                .fd(1)
                .sig(SETSIG_FULL)
                .path(&full_fifo)
                .path2(&status),
        )
        .trigger(full_fifo, outsider.pid, SETSIG_FULL),
        case("F_SETOWN with the map full", GD_FCNTL, Req::new(Op::OwnNew).sig(0).pid(outsider.pid)),
        case("F_SETOWN_EX with the map full", GD_FCNTL, Req::new(Op::OwnNew).sig(1).pid(outsider.pid)),
        case("F_SETSIG with the map full", GD_FCNTL, Req::new(Op::OwnNew).sig(2)),
        case("F_SETFL O_ASYNC with the map full", GD_FCNTL, Req::new(Op::OwnNew).sig(3)),
        case("FIOSETOWN with the map full", GD_IOCTL, Req::new(Op::OwnNew).sig(4).pid(outsider.pid)),
        case("SIOCSPGRP with the map full", GD_IOCTL, Req::new(Op::OwnNew).sig(5).pid(outsider.pid)),
        case("FIOASYNC with the map full", GD_IOCTL, Req::new(Op::OwnNew).sig(6)),
        case(
            "SIGIO from outside the run through the FIFO owned before the map filled",
            GD_SIGIO,
            Req::new(Op::Nop).addr(FIFO_KEEP as u64),
        )
        .trigger(t.at(FIFO), outsider.pid, SETSIG),
    ];
    show(&format!("{tag}: the enrolled agent with guard_fown full:"));
    let out = attempt(&agent, &cases, &|| {});
    failures.extend(refusal_defects(&out));

    // A task with no origin still sets an owner, and its signal arrives.
    let host_cases =
        vec![case(
        "F_SETOWN_EX and F_SETSIG to an outside task by a task with no origin, the map full",
        GD_FCNTL,
        Req::new(Op::Sigio)
            .pid(outsider.pid)
            .fd(1)
            .sig(SETSIG_HOST)
            .path(&host_fifo)
            .path2(&status),
    )
    .trigger(host_fifo, outsider.pid, SETSIG_HOST)];
    show(&format!("{tag}: a task with no origin, guard_fown full:"));
    failures.extend(allowed_defects(&attempt(&host, &host_cases, &|| {})));
    want(
        &mut failures,
        "records after it (the FIFO owned before the map filled is closed)",
        fown_entries(),
        FOWN_MAX - 1,
    );

    // The fillers closed, their records go, and an owner can be set again.
    agent.ask(&Req::new(Op::CloseFillers));
    want(
        &mut failures,
        "records after the fillers closed",
        fown_entries(),
        0,
    );
    let again = vec![case(
        "F_SETOWN after the map emptied",
        GD_FCNTL,
        Req::new(Op::OwnNew).sig(0).pid(outsider.pid),
    )];
    show(&format!("{tag}: the enrolled agent after the map emptied:"));
    failures.extend(allowed_defects(&attempt(&agent, &again, &|| {})));
    let lost = guard::fown_lost(sensor).unwrap_or_else(|e| panic!("{e}"));
    if lost != 0 {
        failures.push(format!("gc G_FOWN_LOST is {lost}"));
    }
    let st = CString::new(status).expect("a path");
    for (sig, pending) in [(SETSIG, false), (SETSIG_FULL, false), (SETSIG_HOST, true)] {
        if sig_pending(st.as_ptr(), sig) != pending {
            failures.push(format!("the outsider's signal {sig} pending: {}", !pending));
        }
    }
    failures
}

/// The guard's file-owner records are made only for tasks with an origin
/// and reserved where a refusal is possible: at capacity the next owner,
/// signal or `O_ASYNC` of an enrolled task is refused and counted, no
/// signal leaves the run, and a task with no origin is unaffected.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn a_full_owner_map_refuses_the_next_owner_and_lets_no_signal_out() {
    in_guest();
    let _turn = turn();
    let sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let failures = fown_capacity(&sensor, "fown");
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Two runs share one open file description of a FIFO. Run A (3) sets its
/// owner to a task of run B (4), which turns on `O_ASYNC`; B's owner
/// changes that fail after the hook (`EFAULT`, `EINVAL`, `ESRCH`) leave the
/// owner and its record run A's, so a signal from outside the runs to B's
/// task is refused each time. B's change that succeeds makes the record
/// B's, and the signal arrives. Returns the failures.
#[allow(clippy::too_many_lines, reason = "one arrangement, step by step")]
fn fown_provenance(sensor: &Sensor, tag: &str) -> Vec<String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let _yama = Yama::zero();
    let t = Tree::new(tag);
    let cg = Cgroups::new(tag);
    chown_tree(Path::new(PIN_DIR));
    let fifo = t.at(FIFO);
    let shared = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo)
        .unwrap_or_else(|e| panic!("open {}: {e}", fifo.display()));
    let origins = Origins::of(sensor).expect("the enrollment handle");
    let enroll = |run: u64| {
        let task = Task::agent_keeping(SHARED_UID, Some(shared.as_raw_fd()));
        cg.run.take(task.pid);
        let pidfd = pidfd_of(task.pid);
        let e = origins
            .enroll(run, pidfd.as_fd())
            .unwrap_or_else(|e| panic!("enroll {run}: {e}"));
        (task, pidfd, e)
    };
    let (run_a, _a_fd, _a_enrolled) = enroll(3);
    let (run_b, _b_fd, _b_enrolled) = enroll(4);
    drop(shared);
    let sib = run_b.ask(&Req::new(Op::ForkSibling));
    assert!(sib > 0, "fork a task of run B: {sib}");
    let sib = Task {
        pid: i32::try_from(sib).expect("a PID"),
        cmd: None,
        res: None,
    };
    let status = CString::new(status_path(sib.pid)).expect("a path");
    let mut failures = Vec::new();
    let step = |failures: &mut Vec<String>, what: &str, got: i64, want: i64, record: [u64; 2]| {
        let records = fown_records();
        show(&format!(
            "{tag}: {what}: {got} (want {want}), records {records:?} (want [{record:?}])"
        ));
        if got != want {
            failures.push(format!("{what}: {got}, want {want}"));
        }
        if records != [record] {
            failures.push(format!("{what}: records {records:?}, want [{record:?}]"));
        }
    };
    // A signal from outside the runs through the shared description:
    // refused and counted, or delivered and not counted.
    let signal = |failures: &mut Vec<String>, what: &str, refused: bool| {
        let before = counts();
        let r = trigger(&Trigger {
            fifo: fifo.clone(),
            pid: sib.pid,
            sig: libc::SIGIO,
        });
        let d = delta(before, counts());
        show(&format!(
            "{tag}: SIGIO from outside the runs to run B's task, {what}: result {r}, counts {d:?}"
        ));
        let ok = if refused {
            r == -i64::from(libc::EPERM) && d[GD_SIGIO] == 1
        } else {
            r == 0 && d == [0; N]
        };
        if !ok {
            failures.push(format!(
                "SIGIO {what}: result {r}, {} +{} (want {})",
                COUNTERS[GD_SIGIO],
                d[GD_SIGIO],
                if refused {
                    "-1 and a count"
                } else {
                    "delivery, no count"
                }
            ));
        }
    };
    let r = run_a.ask(&Req::new(Op::OwnShared).sig(0).pid(sib.pid));
    step(
        &mut failures,
        "run A sets the owner to run B's task",
        r,
        0,
        [3, 0],
    );
    let r = run_b.ask(&Req::new(Op::OwnShared).sig(4));
    step(&mut failures, "run B turns on O_ASYNC", r, 0, [3, 4]);
    signal(&mut failures, "the owner set by run A", true);
    for (sig, errno, what) in [
        (1, libc::EFAULT, "run B's F_SETOWN_EX with a bad pointer"),
        (
            2,
            libc::EINVAL,
            "run B's F_SETOWN_EX with an unknown owner type",
        ),
        (3, libc::ESRCH, "run B's F_SETOWN_EX to no process"),
    ] {
        let r = run_b.ask(&Req::new(Op::OwnShared).sig(sig).pid(sib.pid));
        step(&mut failures, what, r, -i64::from(errno), [3, 4]);
        signal(&mut failures, &format!("after {what}"), true);
    }
    if sig_pending(status.as_ptr(), libc::SIGIO) {
        failures.push("run B's task has SIGIO pending before the control".to_owned());
    }
    let r = run_b.ask(&Req::new(Op::OwnShared).sig(0).pid(sib.pid));
    step(
        &mut failures,
        "run B's F_SETOWN_EX that succeeds",
        r,
        0,
        [4, 4],
    );
    signal(&mut failures, "the owner set by run B", false);
    if !sig_pending(status.as_ptr(), libc::SIGIO) {
        failures.push("run B's task has no SIGIO pending after the control".to_owned());
    }
    drop(sib);
    failures
}

/// A file's provenance changes only when the kernel changes its owner: an
/// owner command that fails after the hook leaves it as it was.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn a_failed_owner_change_leaves_the_owners_run_in_force() {
    in_guest();
    let _turn = turn();
    let sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let failures = fown_provenance(&sensor, "prov");
    assert!(failures.is_empty(), "{failures:#?}");
}

/// A descriptor of a protected file the enrolled task holds from before
/// its enrollment (inherited here): `ftruncate`, `fallocate`, `pwrite`,
/// `pread` and a shared writable `mmap` through it are each refused and
/// counted, and the file is unchanged; a task with no origin holding the
/// same description does each. Returns the failures.
fn inherited_descriptor(sensor: &mut Sensor, tag: &str) -> Vec<String> {
    let t = Tree::new(tag);
    let cg = Cgroups::new(tag);
    chown_tree(Path::new(PIN_DIR));
    let _held = [&t.config, &t.cfg.journal_dir()]
        .map(|p| guard::protect(sensor, p).unwrap_or_else(|e| panic!("{e}")));
    let journal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(t.journal())
        .unwrap_or_else(|e| panic!("open the journal: {e}"));
    let origins = Origins::of(sensor).expect("the enrollment handle");
    let agent = Task::agent_keeping(SHARED_UID, Some(journal.as_raw_fd()));
    cg.run.take(agent.pid);
    let pidfd = pidfd_of(agent.pid);
    let _enrolled = origins
        .enroll(3, pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll: {e}"));
    let control = Task::agent_keeping(SHARED_UID, Some(journal.as_raw_fd()));
    cg.run.take(control.pid);
    drop(journal);
    // In an order the control can make every one succeed.
    let cases = vec![
        case(
            "pread the journal through a descriptor held from before enrollment",
            GD_FILE_PERMISSION,
            Req::new(Op::OnShared).sig(3),
        ),
        case(
            "mmap the journal shared and writable through it",
            GD_MMAP,
            Req::new(Op::OnShared).sig(4),
        ),
        case(
            "pwrite the journal through it",
            GD_FILE_PERMISSION,
            Req::new(Op::OnShared).sig(2),
        ),
        case(
            "fallocate a hole in the journal through it",
            GD_FILE_PERMISSION,
            Req::new(Op::OnShared).sig(1),
        ),
        case(
            "ftruncate the journal through it",
            GD_FILE_TRUNCATE,
            Req::new(Op::OnShared).sig(0),
        ),
    ];
    show(&format!(
        "{tag}: the enrolled agent with the journal's descriptor:"
    ));
    let mut failures = refusal_defects(&attempt(&agent, &cases, &|| {}));
    let text = std::fs::read(t.journal()).unwrap_or_default();
    if text != b"JOURNAL\n" {
        failures.push(format!(
            "the journal changed: {:?}",
            String::from_utf8_lossy(&text)
        ));
    }
    show(&format!(
        "{tag}: a task with no origin, the same description:"
    ));
    failures.extend(
        allowed_defects(&attempt(&control, &cases, &|| {}))
            .into_iter()
            .map(|d| format!("not enrolled: {d}")),
    );
    failures
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn a_descriptor_held_from_before_enrollment_cannot_change_a_protected_file() {
    in_guest();
    let _turn = turn();
    let mut sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let failures = inherited_descriptor(&mut sensor, "inherit");
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Sends `fds` over `sock` in one `SCM_RIGHTS` message.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_ptr_alignment,
    clippy::cast_sign_loss,
    reason = "descriptor numbers and counts below 300; control-message data read and written unaligned"
)]
fn send_fds(sock: i32, fds: &[i32]) {
    let len = u32::try_from(fds.len() * 4).expect("fits");
    // SAFETY: CMSG_SPACE computes a size.
    let space = unsafe { libc::CMSG_SPACE(len) } as usize;
    let mut ctl = vec![0_u64; space.div_ceil(8)];
    let byte = 0_u8;
    let mut iov = libc::iovec {
        iov_base: std::ptr::from_ref(&byte).cast_mut().cast(),
        iov_len: 1,
    };
    // SAFETY: a msghdr over live local buffers, its one control message
    // filled within the space CMSG_SPACE gave.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctl.as_mut_ptr().cast();
        msg.msg_controllen = space;
        let c = libc::CMSG_FIRSTHDR(&raw const msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(len) as usize;
        std::ptr::copy_nonoverlapping(fds.as_ptr().cast::<u8>(), libc::CMSG_DATA(c), fds.len() * 4);
        assert_eq!(
            libc::sendmsg(sock, &raw const msg, 0),
            1,
            "sendmsg: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Two enrolled runs race to change the signal of descriptions they
/// share, whose owner a task with no origin pointed at a task of run B
/// with `O_ASYNC` on: `rounds` rounds of [`BATCH`] descriptions, both
/// agents meeting before each command on CPUs 1 and 2. Each record must
/// end at `FOWN_RUNS`, and an outside-triggered I/O after each round must
/// be refused for every description with nothing pending at the target.
/// Returns the failures and the lost joins.
#[allow(
    clippy::too_many_lines,
    clippy::cast_possible_wrap,
    reason = "one arrangement, step by step; BATCH is 200"
)]
fn sig_race(sensor: &Sensor, tag: &str, rounds: usize) -> (Vec<String>, usize) {
    let t = Tree::new(tag);
    let cg = Cgroups::new(tag);
    chown_tree(Path::new(PIN_DIR));
    // SAFETY: a new shared anonymous mapping of BATCH zeroed u32s.
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            BATCH * 4,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(map, libc::MAP_FAILED, "mmap");
    RACE.store(map.cast(), Ordering::Relaxed);
    let points = |j: usize| -> &AtomicU32 {
        // SAFETY: j < BATCH, within the mapping, which lives to the end.
        unsafe { &*map.cast::<AtomicU32>().add(j) }
    };
    let origins = Origins::of(sensor).expect("the enrollment handle");
    let mut agents = Vec::new();
    for run in [3, 4] {
        let mut sv = [0_i32; 2];
        // SAFETY: socketpair fills the two-element array.
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let (ours, theirs) = (owned(sv[0]), owned(sv[1]));
        let task = Task::agent_keeping(SHARED_UID, Some(theirs.as_raw_fd()));
        drop(theirs);
        cg.run.take(task.pid);
        let pidfd = pidfd_of(task.pid);
        let e = origins
            .enroll(run, pidfd.as_fd())
            .unwrap_or_else(|e| panic!("enroll {run}: {e}"));
        agents.push((task, ours, pidfd, e));
    }
    let target = agents[1].0.ask(&Req::new(Op::ForkSibling));
    assert!(target > 0, "fork a task of run B: {target}");
    let target = Task {
        pid: i32::try_from(target).expect("a PID"),
        cmd: None,
        res: None,
    };
    let status = CString::new(status_path(target.pid)).expect("a path");
    let fifo = t.at(FIFO);
    let fifo_c = CString::new(fifo.as_os_str().as_encoded_bytes()).expect("a path");
    let mut failures = Vec::new();
    let mut lost = 0;
    for round in 0..rounds {
        // The batch: descriptions owned by this test (no origin) toward
        // the target, with O_ASYNC on.
        let batch: Vec<OwnedFd> = (0..BATCH)
            .map(|_| {
                // SAFETY: open and fcntl on a new descriptor of a FIFO.
                unsafe {
                    let fd = libc::open(fifo_c.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK);
                    assert!(fd >= 0, "open the FIFO");
                    let o = FOwnerEx {
                        kind: F_OWNER_PID,
                        pid: target.pid,
                    };
                    assert_eq!(libc::fcntl(fd, F_SETOWN_EX, &raw const o), 0);
                    assert_eq!(
                        libc::fcntl(fd, libc::F_SETFL, libc::O_ASYNC | libc::O_NONBLOCK),
                        0
                    );
                    owned(fd)
                }
            })
            .collect();
        let raw: Vec<i32> = batch.iter().map(std::os::fd::AsRawFd::as_raw_fd).collect();
        for (task, sock, _, _) in &agents {
            send_fds(sock.as_raw_fd(), &raw);
            let n = task.ask(&Req::new(Op::RecvBatch));
            assert_eq!(n, BATCH as i64, "agent {} took the batch", task.pid);
        }
        drop(batch);
        for j in 0..BATCH {
            points(j).store(0, Ordering::SeqCst);
        }
        // Run A sets signal 41 on every description; run B sets 42 on the
        // even ones and turns on O_ASYNC on the odd ones.
        agents[0]
            .0
            .send(&Req::new(Op::RaceSig).sig(SETSIG_FULL).addr(1));
        agents[1]
            .0
            .send(&Req::new(Op::RaceSig).sig(SETSIG_HOST).pid(1).addr(2));
        let done = [agents[0].0.recv(), agents[1].0.recv()];
        if done != [BATCH as i64; 2] {
            failures.push(format!("round {round}: commands that succeeded {done:?}"));
        }
        let records = fown_records();
        let short: Vec<&[u64; 2]> = records.iter().filter(|r| r[1] != FOWN_RUNS).collect();
        lost += short.len();
        if records.len() != BATCH || !short.is_empty() {
            failures.push(format!(
                "round {round}: {} records, {} not FOWN_RUNS: {:?}",
                records.len(),
                short.len(),
                short.iter().take(4).collect::<Vec<_>>()
            ));
        }
        let before = counts();
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut w = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&fifo)
                .unwrap_or_else(|e| panic!("open the FIFO to write: {e}"));
            w.write_all(b"x").expect("write the FIFO");
        }
        let d = delta(before, counts());
        if d[GD_SIGIO] != BATCH as u64 {
            failures.push(format!(
                "round {round}: {} refusals of {BATCH} signals",
                d[GD_SIGIO]
            ));
        }
        for sig in [SETSIG_FULL, SETSIG_HOST, libc::SIGIO] {
            if sig_pending(status.as_ptr(), sig) {
                failures.push(format!(
                    "round {round}: run B's task has signal {sig} pending"
                ));
            }
        }
    }
    show(&format!(
        "{tag}: {rounds} rounds of {BATCH} races, {lost} joins lost"
    ));
    drop(target);
    // SAFETY: unmapping the mapping made above; the agents are dropped
    // with it.
    RACE.store(std::ptr::null_mut(), Ordering::Relaxed);
    drop(agents);
    unsafe { libc::munmap(map, BATCH * 4) };
    (failures, lost)
}

/// Two runs racing to change a shared description's signal both join
/// its record: it ends at `FOWN_RUNS` and no signal reaches either run.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn two_runs_racing_to_change_a_signal_both_join_the_record() {
    in_guest();
    let _turn = turn();
    let sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let (failures, _) = sig_race(&sensor, "race", RACE_ROUNDS);
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Race rounds: 100 rounds of [`BATCH`], 20000 races.
const RACE_ROUNDS: usize = 100;

/// A devpts instance of the test's (the guest mounts none), at
/// `/run/guard-TAG-pts`, whose multiplexer every UID may open; unmounted
/// on drop.
struct Devpts(PathBuf);

impl Devpts {
    fn new(tag: &str) -> Self {
        let dir = PathBuf::from(format!("/run/guard-{tag}-pts"));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        let target = CString::new(dir.as_os_str().as_encoded_bytes()).expect("a path");
        // SAFETY: mounting a new devpts instance on a directory of ours.
        let r = unsafe {
            libc::mount(
                c"devpts".as_ptr(),
                target.as_ptr(),
                c"devpts".as_ptr(),
                0,
                c"newinstance,ptmxmode=0666,mode=0666".as_ptr().cast(),
            )
        };
        assert_eq!(r, 0, "mount devpts: {}", std::io::Error::last_os_error());
        Self(dir)
    }
}

impl Drop for Devpts {
    fn drop(&mut self) {
        if let Ok(t) = CString::new(self.0.as_os_str().as_encoded_bytes()) {
            // SAFETY: detaching our own mount.
            unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) };
        }
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// A parked task's setup: a process group of its own.
fn own_group_setup() {
    // SAFETY: setpgid with integer arguments.
    unsafe { libc::setpgid(0, 0) };
}

/// One terminal command toward a receiver outside every run: its name, the
/// command for [`tty_op`], the counter slot of its refusal, and the signal
/// it makes the kernel send.
struct TtyCase {
    name: &'static str,
    what: i32,
    slot: usize,
    sig: i32,
}

const TTY_CASES: [TtyCase; 4] = [
    TtyCase {
        name: "TIOCSWINSZ on a pty whose slave's foreground group is outside the run",
        what: 0,
        slot: GD_IOCTL,
        sig: libc::SIGWINCH,
    },
    TtyCase {
        name: "TIOCSIG SIGINT through the master",
        what: 1,
        slot: GD_IOCTL,
        sig: libc::SIGINT,
    },
    TtyCase {
        name: "a write of ^C to the master (the slave has ISIG)",
        what: 2,
        slot: GD_FILE_PERMISSION,
        sig: libc::SIGINT,
    },
    TtyCase {
        name: "TCXONC TCION through the master, the slave's INTR set to its START ^Q",
        what: 3,
        slot: GD_IOCTL,
        sig: libc::SIGINT,
    },
];

/// Each [`TTY_CASES`] command, on a fresh pty whose slave is the terminal
/// of a receiver in a session of its own outside every run: from an
/// enrolled agent holding the master, refused, counted, and no signal
/// pending at the receiver after 300 ms; from an agent with no origin,
/// the signal pending within 1 s. Then the run's own pty and the run's
/// own group (see [`own_pty`], [`own_group`]): allowed, nothing counted.
/// Returns the failures.
#[allow(clippy::too_many_lines, reason = "one arrangement, case by case")]
fn kernel_signals(sensor: &Sensor, tag: &str) -> Vec<String> {
    let cg = Cgroups::new(tag);
    chown_tree(Path::new(PIN_DIR));
    let origins = Origins::of(sensor).expect("the enrollment handle");
    let pts = Devpts::new(tag);
    let ptmx = pts.0.join("ptmx");
    let ptmx_c = CString::new(ptmx.as_os_str().as_encoded_bytes()).expect("a path");
    let mut failures = Vec::new();
    for (i, c) in TTY_CASES.iter().enumerate() {
        for enrolled in [true, false] {
            let (m, sl) = new_pty(ptmx_c.as_ptr())
                .unwrap_or_else(|| panic!("a pty: {}", std::io::Error::last_os_error()));
            PTY_SLAVE.store(sl, Ordering::Relaxed);
            let receiver = Task::parked(tty_receiver_setup);
            // SAFETY: closing the test's copy of the slave.
            unsafe { libc::close(sl) };
            let agent = Task::agent_keeping(SHARED_UID, Some(m));
            // SAFETY: closing the test's copy of the master.
            unsafe { libc::close(m) };
            cg.run.take(agent.pid);
            let pidfd = pidfd_of(agent.pid);
            // A run of its own per case: a run's slot is not given back
            // while the test runs.
            let run = 10 + u64::try_from(i).unwrap_or(0);
            let _e = enrolled.then(|| {
                origins
                    .enroll(run, pidfd.as_fd())
                    .unwrap_or_else(|e| panic!("enroll: {e}"))
            });
            let before = counts();
            let rows = i32::try_from(i).unwrap_or(0) + 10;
            let ret = agent.ask(&Req::new(Op::Tty).sig(c.what).pid(rows));
            let d = delta(before, counts());
            let arrived = pending_within(receiver.pid, c.sig, if enrolled { 300 } else { 1000 });
            let who = if enrolled { "enrolled" } else { "no origin" };
            show(&format!(
                "  {who}: {}: result {ret}, counts {d:?}, signal {} at the receiver: {arrived}",
                c.name, c.sig
            ));
            if enrolled && (ret != -i64::from(libc::EPERM) || d[c.slot] != 1 || arrived) {
                failures.push(format!(
                    "{}: result {ret}, {} +{}, signal arrived {arrived} (want -1, +1, none)",
                    c.name, COUNTERS[c.slot], d[c.slot]
                ));
            }
            if !enrolled && (ret != 0 || d != [0; N] || !arrived) {
                failures.push(format!(
                    "no origin: {}: result {ret}, counts {d:?}, signal arrived {arrived} (want 0, none, arrived)",
                    c.name
                ));
            }
            drop(agent);
            drop(receiver);
        }
    }
    // The run's own pty and group, and setpgid into an outside group.
    let agent = Task::agent(SHARED_UID);
    cg.run.take(agent.pid);
    let pidfd = pidfd_of(agent.pid);
    let _e = origins
        .enroll(3, pidfd.as_fd())
        .unwrap_or_else(|e| panic!("enroll: {e}"));
    for (name, op) in [
        ("the run's own pty: TIOCSWINSZ, ^C and TIOCSIG", Op::OwnPty),
        ("the run's own process group: setpgid into it", Op::OwnGroup),
    ] {
        let before = counts();
        let ret = agent.ask(&Req::new(op).path(&ptmx));
        let d = delta(before, counts());
        show(&format!("  enrolled: {name}: result {ret}, counts {d:?}"));
        if ret != 0 || d != [0; N] {
            failures.push(format!("{name}: result {ret}, counts {d:?} (want 0, none)"));
        }
    }
    let outside = Task::parked(own_group_setup);
    let control = Task::agent(SHARED_UID);
    for (who, a) in [("enrolled", &agent), ("no origin", &control)] {
        let before = counts();
        let ret = a.ask(&Req::new(Op::SetPgid).pid(outside.pid));
        let d = delta(before, counts());
        show(&format!(
            "  {who}: setpgid into a process group outside the run: result {ret}, counts {d:?}"
        ));
        let ok = if who == "enrolled" {
            ret == -i64::from(libc::EPERM) && d[GD_SETPGID] == 1
        } else {
            ret == 0 && d == [0; N]
        };
        if !ok {
            failures.push(format!(
                "{who}: setpgid into an outside group: result {ret}, counts {d:?}"
            ));
        }
    }
    // cgroup.kill of a cgroup holding a task outside every run.
    let victim = Cgroup::new(cg.observer.file("victim"));
    victim.delegate();
    for (who, a) in [("enrolled", &agent), ("no origin", &control)] {
        let target = Task::parked(|| {});
        victim.take(target.pid);
        let before = counts();
        let ret = a.ask(
            &Req::new(Op::WriteFile)
                .path(victim.file("cgroup.kill"))
                .path2("1"),
        );
        let d = delta(before, counts());
        let mut st = 0;
        let end =
            Instant::now() + Duration::from_millis(if who == "enrolled" { 300 } else { 1000 });
        let mut gone = false;
        while Instant::now() < end {
            // SAFETY: polling our own child's exit.
            if unsafe { libc::waitpid(target.pid, &raw mut st, libc::WNOHANG) } == target.pid {
                gone = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        show(&format!(
            "  {who}: write 1 to cgroup.kill of a cgroup holding an outside task: result {ret}, counts {d:?}, the task killed: {gone}"
        ));
        let ok = if who == "enrolled" {
            ret == -i64::from(libc::EPERM) && d[GD_FILE_PERMISSION] == 1 && !gone
        } else {
            ret >= 0 && d == [0; N] && gone
        };
        if !ok {
            failures.push(format!(
                "{who}: cgroup.kill: result {ret}, counts {d:?}, killed {gone}"
            ));
        }
        if gone {
            std::mem::forget(target);
        }
    }
    drop(victim);
    failures
}

/// The kernel's own signals on an enrolled task's behalf, through a
/// terminal, a process group or a cgroup, do not reach a task outside its
/// run; the same commands from a task with no origin, and the run's own
/// pty and group, still work.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_guard"]
fn the_kernel_sends_no_signal_for_a_run_to_a_task_outside_it() {
    in_guest();
    let _turn = turn();
    let sensor =
        Sensor::load_object(SENSOR_OBJECT, Path::new(PIN_DIR)).unwrap_or_else(|e| panic!("{e}"));
    let _pins = Pins;
    let failures = kernel_signals(&sensor, "ksig");
    assert!(failures.is_empty(), "{failures:#?}");
}
