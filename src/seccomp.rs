//! The seccomp baseline of `--profile native` (docs/sandbox-plan.md 7.2
//! and 7.3; bn-7vr), installed by X as the last step before `exec`, after
//! `no_new_privs` and Landlock.
//!
//! The filter allows by default and refuses what the other layers leave
//! open, as the prototype's probes measured (plan 14.5): a capability-less
//! command could otherwise make a user and mount namespace of its own and
//! mount there, and open `AF_VSOCK`, `AF_ALG` and audit-netlink sockets.
//!
//! - another architecture: the process is killed; the x32 call range:
//!   `ENOSYS`;
//! - mount and namespace calls, BPF and perf, modules, kexec, kernel keys,
//!   process-memory authority, `userfaultfd`, `io_uring` and a few host
//!   administration calls: `EPERM`;
//! - `clone3`: `ENOSYS`, which glibc takes as "fall back to `clone`", whose
//!   flags a filter can read (`clone3`'s are behind a pointer); `clone`
//!   with any namespace flag: `EPERM`;
//! - `ioctl` `TIOCSTI` and `TIOCLINUX`: `EPERM`;
//! - `socket()`: `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK` with
//!   protocol 0 (`NETLINK_ROUTE`); every other family `EAFNOSUPPORT`, before
//!   the kernel would load a module for it. `socketpair()`: `AF_UNIX` only.
//!
//! Arguments are compared on their low 32 bits, which is what the kernel
//! reads for these (an `int`, or for `clone` its lower 32 bits).
//!
//! Hand-written classic BPF with a small builder, not a filter crate: the
//! program is about 110 instructions, follows the shell prototype's
//! `mkfilter.c` one for one (docs/native-slice-prototype/, last in commit
//! `bd2aea0`), adds no
//! dependency to the path every native command takes, and the tests run it
//! through an interpreter for every decision ([`tests`]).

/// `SECCOMP_SET_MODE_FILTER`.
const SET_MODE_FILTER: libc::c_ulong = 1;
/// `SECCOMP_FILTER_FLAG_TSYNC`: every thread of the process, or none.
const FLAG_TSYNC: libc::c_ulong = 1;
/// `SECCOMP_FILTER_FLAG_TSYNC_ESRCH`: a failed sync is `ESRCH`, not a
/// thread ID.
const FLAG_TSYNC_ESRCH: libc::c_ulong = 1 << 4;

const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_ALLOW: u32 = 0x7fff_0000;

// Classic BPF opcodes.
/// `BPF_LD | BPF_W | BPF_ABS` (`BPF_LD` and `BPF_W` are 0).
const LD_W_ABS: u16 = 0x20;
const JMP_JEQ_K: u16 = 0x05 | 0x10;
const JMP_JGE_K: u16 = 0x05 | 0x30;
const JMP_JSET_K: u16 = 0x05 | 0x40;
const RET_K: u16 = 0x06;

// Offsets in `struct seccomp_data`.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
/// The low word of argument `i` (little-endian).
const fn off_arg_lo(i: u32) -> u32 {
    16 + 8 * i
}

/// `AUDIT_ARCH_X86_64`.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
/// System calls of the x32 ABI have this bit set.
#[cfg(target_arch = "x86_64")]
const X32_BIT: u32 = 0x4000_0000;

/// `CLONE_NEWNS | NEWCGROUP | NEWUTS | NEWIPC | NEWUSER | NEWPID | NEWNET`.
const CLONE_NAMESPACES: u32 = 0x7E02_0000;
const TIOCSTI: u32 = 0x5412;
const TIOCLINUX: u32 = 0x541C;
/// `NETLINK_ROUTE`.
const NETLINK_ROUTE: u32 = 0;

/// One instruction, as `struct sock_filter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Insn {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

impl Insn {
    /// The instruction as the kernel reads it: `code`, `jt`, `jf`, `k`,
    /// native byte order.
    #[must_use]
    pub fn bytes(&self) -> [u8; 8] {
        let mut b = [0; 8];
        b[..2].copy_from_slice(&self.code.to_ne_bytes());
        b[2] = self.jt;
        b[3] = self.jf;
        b[4..].copy_from_slice(&self.k.to_ne_bytes());
        b
    }
}

/// SHA-256 of a filter's instructions as the kernel takes them, as
/// `sha256:HEX`: what the report names the installed filter by.
#[must_use]
pub fn digest(program: &[Insn]) -> String {
    let bytes: Vec<u8> = program.iter().flat_map(Insn::bytes).collect();
    hallpass::Digest::of(&bytes).to_string()
}

const fn ins(code: u16, jt: u8, jf: u8, k: u32) -> Insn {
    Insn { code, jt, jf, k }
}

const fn errno(e: i32) -> u32 {
    #[expect(clippy::cast_sign_loss, reason = "errno values are small and positive")]
    let e = e as u32;
    RET_ERRNO | (e & 0xffff)
}

/// System calls refused with `EPERM`.
#[cfg(target_arch = "x86_64")]
const EPERM_CALLS: [libc::c_long; 38] = [
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_open_tree,
    libc::SYS_mount_setattr,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_pidfd_getfd,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_reboot,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_open_by_handle_at,
    libc::SYS_syslog,
];

fn nr(n: libc::c_long) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The baseline program for this architecture.
///
/// # Errors
/// On an architecture this module has no table for: the native profile is
/// refused there, not run without its filter.
#[cfg(target_arch = "x86_64")]
pub fn program() -> Result<Vec<Insn>, String> {
    let mut p = Vec::with_capacity(128);
    // Architecture: anything but this one is killed.
    p.push(ins(LD_W_ABS, 0, 0, OFF_ARCH));
    p.push(ins(JMP_JEQ_K, 1, 0, AUDIT_ARCH));
    p.push(ins(RET_K, 0, 0, RET_KILL_PROCESS));
    p.push(ins(LD_W_ABS, 0, 0, OFF_NR));
    // The x32 range.
    p.push(ins(JMP_JGE_K, 0, 1, X32_BIT));
    p.push(ins(RET_K, 0, 0, errno(libc::ENOSYS)));
    for call in EPERM_CALLS {
        p.push(ins(JMP_JEQ_K, 0, 1, nr(call)));
        p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
    }
    p.push(ins(JMP_JEQ_K, 0, 1, nr(libc::SYS_clone3)));
    p.push(ins(RET_K, 0, 0, errno(libc::ENOSYS)));

    // clone(flags, ...): no namespace flag.
    p.push(ins(JMP_JEQ_K, 0, 4, nr(libc::SYS_clone)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(0)));
    p.push(ins(JMP_JSET_K, 0, 1, CLONE_NAMESPACES));
    p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));

    // ioctl(fd, request, ...): no terminal input injection.
    p.push(ins(JMP_JEQ_K, 0, 5, nr(libc::SYS_ioctl)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(1)));
    p.push(ins(JMP_JEQ_K, 1, 0, TIOCSTI));
    p.push(ins(JMP_JEQ_K, 0, 1, TIOCLINUX));
    p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));

    // socket(domain, type, protocol).
    let family = |f: i32| u32::try_from(f).unwrap_or(u32::MAX);
    p.push(ins(JMP_JEQ_K, 0, 9, nr(libc::SYS_socket)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(0)));
    p.push(ins(JMP_JEQ_K, 5, 0, family(libc::AF_UNIX)));
    p.push(ins(JMP_JEQ_K, 4, 0, family(libc::AF_INET)));
    p.push(ins(JMP_JEQ_K, 3, 0, family(libc::AF_INET6)));
    p.push(ins(JMP_JEQ_K, 0, 3, family(libc::AF_NETLINK)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(2)));
    p.push(ins(JMP_JEQ_K, 0, 1, NETLINK_ROUTE));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    p.push(ins(RET_K, 0, 0, errno(libc::EAFNOSUPPORT)));

    // socketpair(domain, ...).
    p.push(ins(JMP_JEQ_K, 0, 4, nr(libc::SYS_socketpair)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(0)));
    p.push(ins(JMP_JEQ_K, 0, 1, family(libc::AF_UNIX)));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    p.push(ins(RET_K, 0, 0, errno(libc::EAFNOSUPPORT)));

    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    Ok(p)
}

/// The baseline program for this architecture.
///
/// # Errors
/// Always here: this module has no table for this architecture, and the
/// native profile is refused rather than run without its filter.
#[cfg(not(target_arch = "x86_64"))]
pub fn program() -> Result<Vec<Insn>, String> {
    Err(format!(
        "--profile native has no system call filter for {}; it runs only on x86_64",
        std::env::consts::ARCH
    ))
}

/// `TUNSETPERSIST` as the kernel reads the request: its low 32 bits.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the request number fits in 32 bits on every libc"
)]
const TUNSETPERSIST: u32 = libc::TUNSETPERSIST as u32;

/// `PR_SET_PDEATHSIG` as the kernel reads `prctl`'s option: an `int`.
const PR_SET_PDEATHSIG: u32 = libc::PR_SET_PDEATHSIG as u32;

/// The VMM's own filter (docs/sandbox-plan.md 11.1; bn-1svk).
///
/// Another architecture is killed, the x32 call range gets `ENOSYS`,
/// `ioctl(TUNSETPERSIST)` and `prctl(PR_SET_PDEATHSIG)` get `EPERM`,
/// everything else is allowed and left to the VMM's own filters.
///
/// The jail arms the VMM's parent-death signal (`SIGKILL`) before this
/// filter; with `PR_SET_PDEATHSIG` refused, whatever its signal, the VMM
/// can neither clear it nor swap it for one it ignores, and dies with its
/// keeper (review cr-i38723). Reading the setting (`PR_GET_PDEATHSIG`)
/// stays allowed.
///
/// x32 shares `AUDIT_ARCH_X86_64` and has an `ioctl` of its own (512 + 2
/// with the x32 bit), which reaches the TUN driver's compat ioctl: without
/// the range check it would pass (review cr-i38723).
///
/// A process that may attach to a persistent TAP may also clear its
/// persistence, with no capability check, and the device goes when the
/// descriptor closes (plan 14.5). The filter does not depend on the VMM's
/// own list naming the call.
///
/// # Errors
/// On an architecture this module has no table for.
#[cfg(target_arch = "x86_64")]
pub fn tunsetpersist_program() -> Result<Vec<Insn>, String> {
    Ok(vec![
        ins(LD_W_ABS, 0, 0, OFF_ARCH),
        ins(JMP_JEQ_K, 1, 0, AUDIT_ARCH),
        ins(RET_K, 0, 0, RET_KILL_PROCESS),
        ins(LD_W_ABS, 0, 0, OFF_NR),
        ins(JMP_JGE_K, 0, 1, X32_BIT),
        ins(RET_K, 0, 0, errno(libc::ENOSYS)),
        ins(JMP_JEQ_K, 0, 3, nr(libc::SYS_ioctl)),
        ins(LD_W_ABS, 0, 0, off_arg_lo(1)),
        ins(JMP_JEQ_K, 0, 5, TUNSETPERSIST),
        ins(RET_K, 0, 0, errno(libc::EPERM)),
        ins(JMP_JEQ_K, 0, 3, nr(libc::SYS_prctl)),
        ins(LD_W_ABS, 0, 0, off_arg_lo(0)),
        ins(JMP_JEQ_K, 0, 1, PR_SET_PDEATHSIG),
        ins(RET_K, 0, 0, errno(libc::EPERM)),
        ins(RET_K, 0, 0, RET_ALLOW),
    ])
}

/// The VMM's own filter for this architecture.
///
/// # Errors
/// Always here: the VMM's jail runs only on x86_64.
#[cfg(not(target_arch = "x86_64"))]
pub fn tunsetpersist_program() -> Result<Vec<Insn>, String> {
    Err(format!(
        "the VMM's jail has no system call filter for {}; it runs only on x86_64",
        std::env::consts::ARCH
    ))
}

/// Installs `program` on every thread of this process.
///
/// `no_new_privs` must be set already (it is, in X).
///
/// # Errors
/// When the kernel refuses the filter, or cannot apply it to every thread.
pub fn install(program: &[Insn]) -> Result<(), String> {
    let len = u16::try_from(program.len()).map_err(|_| "the filter is too long".to_owned())?;
    let prog = libc::sock_fprog {
        len,
        filter: program.as_ptr().cast_mut().cast::<libc::sock_filter>(),
    };
    // SAFETY: `prog` points at `program`, which outlives the call; the
    // kernel copies the instructions.
    let r = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SET_MODE_FILTER,
            FLAG_TSYNC | FLAG_TSYNC_ESRCH,
            &raw const prog,
        )
    };
    if r != 0 {
        return Err(format!(
            "cannot install the system call filter: {}",
            nix::errno::Errno::last()
        ));
    }
    Ok(())
}

/// What the program answers for a call: `RET_*` value. A small classic-BPF
/// interpreter for the tests and `playpen plan`-free checks: only the
/// instructions [`program`] uses.
///
/// # Errors
/// On an instruction it does not know, or a jump out of the program.
pub fn decide(program: &[Insn], arch: u32, nr: u32, args: [u64; 6]) -> Result<u32, String> {
    let word = |off: u32| -> Result<u32, String> {
        let a = |i: usize, hi: bool| {
            let v = args[i];
            #[expect(clippy::cast_possible_truncation, reason = "one half of the argument")]
            let w = if hi { (v >> 32) as u32 } else { v as u32 };
            w
        };
        match off {
            OFF_NR => Ok(nr),
            OFF_ARCH => Ok(arch),
            o if (16..64).contains(&o) && o % 4 == 0 => {
                let i = usize::try_from((o - 16) / 8).map_err(|e| e.to_string())?;
                Ok(a(i, (o - 16) % 8 == 4))
            }
            o => Err(format!("load from offset {o}")),
        }
    };
    let mut acc = 0u32;
    let mut pc = 0usize;
    loop {
        let i = program
            .get(pc)
            .ok_or_else(|| format!("ran off the program at {pc}"))?;
        let jump = |taken: bool| pc + 1 + usize::from(if taken { i.jt } else { i.jf });
        pc = match i.code {
            LD_W_ABS => {
                acc = word(i.k)?;
                pc + 1
            }
            JMP_JEQ_K => jump(acc == i.k),
            JMP_JGE_K => jump(acc >= i.k),
            JMP_JSET_K => jump(acc & i.k != 0),
            RET_K => return Ok(i.k),
            c => return Err(format!("unknown instruction {c:#x} at {pc}")),
        };
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;

    const ALLOW: u32 = RET_ALLOW;

    fn run(nr: libc::c_long, args: [u64; 6]) -> u32 {
        let p = program().unwrap_or_else(|e| panic!("{e}"));
        decide(&p, AUDIT_ARCH, super::nr(nr), args).unwrap_or_else(|e| panic!("{e}"))
    }

    const fn err(e: i32) -> u32 {
        errno(e)
    }

    #[test]
    fn the_constants_are_the_kernel_headers() {
        assert_eq!(
            u32::from(LD_W_ABS),
            libc::BPF_LD | libc::BPF_W | libc::BPF_ABS
        );
        assert_eq!(
            u32::from(JMP_JEQ_K),
            libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K
        );
        assert_eq!(
            u32::from(JMP_JGE_K),
            libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K
        );
        assert_eq!(
            u32::from(JMP_JSET_K),
            libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K
        );
        assert_eq!(u32::from(RET_K), libc::BPF_RET | libc::BPF_K);
        assert_eq!(RET_ALLOW, libc::SECCOMP_RET_ALLOW);
        assert_eq!(RET_ERRNO, libc::SECCOMP_RET_ERRNO);
        assert_eq!(RET_KILL_PROCESS, libc::SECCOMP_RET_KILL_PROCESS);
        assert_eq!(
            SET_MODE_FILTER,
            libc::c_ulong::from(libc::SECCOMP_SET_MODE_FILTER)
        );
        assert_eq!(FLAG_TSYNC, libc::SECCOMP_FILTER_FLAG_TSYNC);
        assert_eq!(FLAG_TSYNC_ESRCH, libc::SECCOMP_FILTER_FLAG_TSYNC_ESRCH);
        let ns = libc::CLONE_NEWNS
            | libc::CLONE_NEWCGROUP
            | libc::CLONE_NEWUTS
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWUSER
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWNET;
        assert_eq!(i64::from(CLONE_NAMESPACES), i64::from(ns));
        assert_eq!(u64::from(TIOCSTI), libc::TIOCSTI);
        assert_eq!(u64::from(TIOCLINUX), libc::TIOCLINUX);
        assert_eq!(
            std::mem::size_of::<Insn>(),
            std::mem::size_of::<libc::sock_filter>()
        );
    }

    /// The VMM's filter: only `ioctl(TUNSETPERSIST)` is refused, read on
    /// the low 32 bits as the kernel does; other ioctls (`TUNSETIFF`,
    /// KVM's) and calls pass; another architecture is killed.
    #[test]
    fn the_vmm_filter_refuses_only_tunsetpersist() {
        let p = tunsetpersist_program().unwrap_or_else(|e| panic!("{e}"));
        let ioctl = |req: u64| {
            decide(
                &p,
                AUDIT_ARCH,
                super::nr(libc::SYS_ioctl),
                [3, req, 0, 0, 0, 0],
            )
            .unwrap_or_else(|e| panic!("{e}"))
        };
        // _IOW('T', 203, int), from linux/if_tun.h.
        assert_eq!(TUNSETPERSIST, 0x4004_54CB);
        assert_eq!(ioctl(u64::from(TUNSETPERSIST)), err(libc::EPERM));
        assert_eq!(
            ioctl(u64::from(TUNSETPERSIST) | 0xffff_ffff_0000_0000),
            err(libc::EPERM)
        );
        // TUNSETIFF and TUNSETOWNER.
        assert_eq!(ioctl(0x4004_54CA), ALLOW);
        assert_eq!(ioctl(0x4004_54CC), ALLOW);
        // KVM_GET_API_VERSION.
        assert_eq!(ioctl(0xAE00), ALLOW);
        for call in [
            libc::SYS_read,
            libc::SYS_openat,
            libc::SYS_mount,
            libc::SYS_execve,
        ] {
            assert_eq!(
                decide(
                    &p,
                    AUDIT_ARCH,
                    super::nr(call),
                    [3, u64::from(TUNSETPERSIST), 0, 0, 0, 0]
                ),
                Ok(ALLOW),
                "call {call}"
            );
        }
        assert_eq!(decide(&p, 0x4000_0003, 0, [0; 6]), Ok(RET_KILL_PROCESS));
        // prctl(PR_SET_PDEATHSIG) with any signal, 0 (clear) included, and
        // with high bits the kernel drops from the int option; other
        // prctl options pass, PR_GET_PDEATHSIG (2) and an ioctl of the
        // same number included.
        let prctl = |option: u64, arg: u64| {
            decide(
                &p,
                AUDIT_ARCH,
                super::nr(libc::SYS_prctl),
                [option, arg, 0, 0, 0, 0],
            )
            .unwrap_or_else(|e| panic!("{e}"))
        };
        for arg in [0, 9, 17] {
            assert_eq!(prctl(1, arg), err(libc::EPERM), "signal {arg}");
            assert_eq!(prctl(1 | 0xffff_ffff_0000_0000, arg), err(libc::EPERM));
        }
        assert_eq!(prctl(2, 0), ALLOW);
        assert_eq!(prctl(15, 0), ALLOW);
        assert_eq!(ioctl(1), ALLOW);
        assert_eq!(
            decide(
                &p,
                AUDIT_ARCH,
                X32_BIT | super::nr(libc::SYS_prctl),
                [1, 0, 0, 0, 0, 0]
            ),
            Ok(err(libc::ENOSYS))
        );
        // x32's ioctl (0x202), with TUNSETPERSIST or anything else, and
        // every other x32 call.
        for req in [u64::from(TUNSETPERSIST), 0x4004_54CA] {
            assert_eq!(
                decide(&p, AUDIT_ARCH, X32_BIT | 0x202, [3, req, 0, 0, 0, 0]),
                Ok(err(libc::ENOSYS))
            );
        }
        for call in [libc::SYS_read, libc::SYS_ioctl] {
            assert_eq!(
                decide(&p, AUDIT_ARCH, X32_BIT | super::nr(call), [0; 6]),
                Ok(err(libc::ENOSYS)),
                "x32 call {call}"
            );
        }
    }

    #[test]
    fn another_architecture_is_killed_and_x32_is_enosys() {
        let p = program().unwrap_or_else(|e| panic!("{e}"));
        // AUDIT_ARCH_I386.
        assert_eq!(decide(&p, 0x4000_0003, 0, [0; 6]), Ok(RET_KILL_PROCESS));
        assert_eq!(
            decide(&p, AUDIT_ARCH, X32_BIT | super::nr(libc::SYS_read), [0; 6]),
            Ok(err(libc::ENOSYS))
        );
        assert_eq!(
            decide(&p, AUDIT_ARCH, super::nr(libc::SYS_read), [0; 6]),
            Ok(ALLOW)
        );
    }

    #[test]
    fn each_listed_call_is_eperm_and_ordinary_calls_are_allowed() {
        for call in EPERM_CALLS {
            assert_eq!(run(call, [0; 6]), err(libc::EPERM), "call {call}");
        }
        for call in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_openat,
            libc::SYS_execve,
            libc::SYS_mmap,
            libc::SYS_futex,
            libc::SYS_wait4,
            libc::SYS_kill,
        ] {
            assert_eq!(run(call, [0; 6]), ALLOW, "call {call}");
        }
    }

    #[test]
    fn clone3_is_enosys_and_clone_refuses_only_namespace_flags() {
        assert_eq!(run(libc::SYS_clone3, [0; 6]), err(libc::ENOSYS));
        let thread = libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID;
        let flags = |f: i32| u64::from(f.cast_unsigned());
        assert_eq!(run(libc::SYS_clone, [flags(thread), 0, 0, 0, 0, 0]), ALLOW);
        assert_eq!(
            run(libc::SYS_clone, [flags(libc::SIGCHLD), 0, 0, 0, 0, 0]),
            ALLOW
        );
        for ns in [
            libc::CLONE_NEWNS,
            libc::CLONE_NEWCGROUP,
            libc::CLONE_NEWUTS,
            libc::CLONE_NEWIPC,
            libc::CLONE_NEWUSER,
            libc::CLONE_NEWPID,
            libc::CLONE_NEWNET,
        ] {
            let a = [flags(ns | libc::SIGCHLD), 0, 0, 0, 0, 0];
            assert_eq!(run(libc::SYS_clone, a), err(libc::EPERM), "flag {ns:#x}");
        }
    }

    #[test]
    fn ioctl_refuses_only_terminal_injection() {
        let a = |req: u32| [0, u64::from(req), 0, 0, 0, 0];
        assert_eq!(run(libc::SYS_ioctl, a(TIOCSTI)), err(libc::EPERM));
        assert_eq!(run(libc::SYS_ioctl, a(TIOCLINUX)), err(libc::EPERM));
        // High bits are ignored, as the kernel's unsigned int does.
        let high = [0, (1u64 << 32) | u64::from(TIOCSTI), 0, 0, 0, 0];
        assert_eq!(run(libc::SYS_ioctl, high), err(libc::EPERM));
        // TIOCGWINSZ, TCGETS.
        assert_eq!(run(libc::SYS_ioctl, a(0x5413)), ALLOW);
        assert_eq!(run(libc::SYS_ioctl, a(0x5401)), ALLOW);
    }

    #[test]
    fn sockets_follow_the_family_allowlist() {
        let f = |family: i32, proto: i32| {
            [
                u64::from(family.cast_unsigned()),
                1,
                u64::from(proto.cast_unsigned()),
                0,
                0,
                0,
            ]
        };
        for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                run(libc::SYS_socket, f(family, 0)),
                ALLOW,
                "family {family}"
            );
        }
        assert_eq!(run(libc::SYS_socket, f(libc::AF_NETLINK, 0)), ALLOW);
        // NETLINK_AUDIT.
        assert_eq!(
            run(libc::SYS_socket, f(libc::AF_NETLINK, 9)),
            err(libc::EAFNOSUPPORT)
        );
        for family in [
            libc::AF_VSOCK,
            libc::AF_ALG,
            libc::AF_PACKET,
            libc::AF_BLUETOOTH,
            42,
        ] {
            assert_eq!(
                run(libc::SYS_socket, f(family, 0)),
                err(libc::EAFNOSUPPORT),
                "family {family}"
            );
        }
        // A family with high bits set is compared on its low word, as the
        // kernel's int reads it: VSOCK stays refused, UNIX stays allowed.
        let high = |family: i32| {
            [
                (1u64 << 32) | u64::from(family.cast_unsigned()),
                1,
                0,
                0,
                0,
                0,
            ]
        };
        assert_eq!(
            run(libc::SYS_socket, high(libc::AF_VSOCK)),
            err(libc::EAFNOSUPPORT)
        );
        assert_eq!(run(libc::SYS_socket, high(libc::AF_UNIX)), ALLOW);
        assert_eq!(run(libc::SYS_socketpair, f(libc::AF_UNIX, 0)), ALLOW);
        assert_eq!(
            run(libc::SYS_socketpair, f(libc::AF_INET, 0)),
            err(libc::EAFNOSUPPORT)
        );
    }

    #[test]
    fn the_program_fits_and_every_jump_stays_inside() {
        let p = program().unwrap_or_else(|e| panic!("{e}"));
        assert!(p.len() < 4096, "{}", p.len());
        for (pc, i) in p.iter().enumerate() {
            if i.code & 0x07 == 0x05 {
                let far = pc + 1 + usize::from(i.jt.max(i.jf));
                assert!(far < p.len(), "jump at {pc} leaves the program");
            }
        }
        assert_eq!(p.last().map(|i| (i.code, i.k)), Some((RET_K, RET_ALLOW)));
    }
}
