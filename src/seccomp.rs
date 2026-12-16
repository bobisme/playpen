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
//! `--profile observed-native` adds to the baseline ([`observed_program`],
//! docs/sandbox-plan.md 14.16, 14.17; bn-2ffy), each `EPERM`, the paths
//! that complete an effect through no hook the observer has yet:
//!
//! - the `ioctl` requests that change file content or metadata, `FICLONE`,
//!   `FICLONERANGE`, `FIDEDUPERANGE`, `FS_IOC_SETFLAGS` (with its 32-bit
//!   spelling) and `FS_IOC_FSSETXATTR`; terminal and other requests stay
//!   allowed;
//! - `vmsplice`, which S07 measured completing into a FIFO without
//!   `vfs_write`, and kernel AIO (`io_setup`, `io_submit`), whose `O_DIRECT`
//!   writes can complete off the task;
//! - `setsockopt(IPPROTO_UDP, UDP_CORK)`, since uncorking sends a datagram
//!   through no `udp_sendmsg`; `sendmmsg`; and `sendto` or `sendmsg` with
//!   `MSG_MORE` in its flags (`send` is `sendto` on `x86_64`). Seccomp cannot
//!   tell a UDP socket from another, so `MSG_MORE` is refused on every
//!   socket, as the plan says;
//! - `socket()` with `AF_INET` or `AF_INET6` unless it makes a socket whose
//!   sends the sensor records: a stream socket with protocol 0 or
//!   `IPPROTO_TCP` (`tcp_sendmsg`), or a datagram socket with protocol 0
//!   or `IPPROTO_UDP` (`udp_sendmsg`, `udpv6_sendmsg`). The type is
//!   compared without `SOCK_NONBLOCK` and `SOCK_CLOEXEC`; any other bit
//!   in it is refused too (the kernel would refuse it with `EINVAL`).
//!   MPTCP, SCTP, SMC, UDP-Lite, L2TP, ping and raw sockets, and
//!   `SOCK_PACKET` (which the kernel turns into `AF_PACKET`), each send
//!   through a function the sensor does not hook (bn-31ov: an MPTCP send
//!   was recorded by nothing, and its run read clean). Protocol 0 is TCP
//!   for a stream socket and UDP for a datagram socket: the kernel picks
//!   the first entry of its protocol list for the type, and TCP and UDP
//!   are registered first, as permanent entries;
//! - `setsockopt(IPPROTO_TCP, TCP_ULP)`: an upper-layer protocol replaces
//!   the socket's send function (kernel TLS sends through `tls_sw_sendmsg`,
//!   not `tcp_sendmsg`), so its sends would go unrecorded too. The name is
//!   not compared: `espintcp` is built into the reference kernel and needs
//!   no module, and is refused the same way.
//!
//! These two refusals judge only the run's own calls. They do not make
//! every inet send of a run pass a hook: an MPTCP or kernel TLS socket made
//! outside the run and passed in with `SCM_RIGHTS` sends with no record (a
//! plain TCP socket passed the same way is recorded and reads incomplete,
//! for no peer), and a host BPF program on `update_socket_protocol` (host
//! root) can turn an allowed `socket()` into MPTCP. The sensor catches
//! both at the send: its check of every send (`lsm/socket_sendmsg`,
//! bn-sfo4; plan 14.21) makes the run incomplete, naming the protocol.
//!
//! `AF_UNIX` stays open in every type the kernel makes: stream sends pass
//! `unix_stream_sendmsg`, datagram and seqpacket sends `unix_dgram_sendmsg`
//! (a seqpacket send names no peer, and makes the run incomplete).
//! `NETLINK_ROUTE` sends reach the kernel, or another netlink socket of the
//! run's network namespace only with `CAP_NET_ADMIN`, which the command
//! does not have. `socketpair()` makes `AF_UNIX` pairs only, in both
//! profiles. `native` refuses none of these: it records no sends, and the
//! namespace's nft table applies to every packet whatever its protocol.
//!
//! `io_uring` is in the baseline already.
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
/// `BPF_ALU | BPF_AND | BPF_K`.
const ALU_AND_K: u16 = 0x04 | 0x50;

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

/// The `ioctl` requests `observed-native` refuses (14.17).
///
/// A clone, a range clone or a deduplication changes a file's content, and
/// the inode flags and extended attributes (immutable, append-only,
/// project) its metadata, through no hook the observer measured.
/// `include/uapi/linux/fs.h`.
pub const OBSERVED_IOCTLS: [(&str, u32); 6] = [
    ("FICLONE", 0x4004_9409),
    ("FICLONERANGE", 0x4020_940D),
    ("FIDEDUPERANGE", 0xC018_9436),
    ("FS_IOC_SETFLAGS", 0x4008_6602),
    ("FS_IOC32_SETFLAGS", 0x4004_6602),
    ("FS_IOC_FSSETXATTR", 0x401C_5820),
];
/// `NETLINK_ROUTE`.
const NETLINK_ROUTE: u32 = 0;
/// `IPPROTO_UDP`, which is also `SOL_UDP`.
const IPPROTO_UDP: u32 = 17;
/// `UDP_CORK` (`include/uapi/linux/udp.h`).
const UDP_CORK: u32 = 1;
/// `MSG_MORE`.
const MSG_MORE: u32 = 0x8000;
/// `IPPROTO_TCP`, which is also `SOL_TCP`.
const IPPROTO_TCP: u32 = 6;
/// `TCP_ULP` (`include/uapi/linux/tcp.h`).
const TCP_ULP: u32 = 31;
/// `SOCK_STREAM` and `SOCK_DGRAM`.
const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
/// `SOCK_NONBLOCK | SOCK_CLOEXEC`: the flags `socket()` takes in its type.
const SOCK_FLAGS: u32 = 0o4000 | 0o2_000_000;

/// The `AF_INET` and `AF_INET6` sockets `observed-native` lets a run make,
/// as (type, protocol): those whose sends the sensor records. Every other
/// type or protocol of the two families is refused with `EPERM`.
pub const OBSERVED_INET: [(&str, u32, u32); 4] = [
    ("stream", SOCK_STREAM, 0),
    ("stream", SOCK_STREAM, IPPROTO_TCP),
    ("datagram", SOCK_DGRAM, 0),
    ("datagram", SOCK_DGRAM, IPPROTO_UDP),
];

/// The system calls `observed-native` refuses besides the baseline's.
///
/// `vmsplice` and kernel AIO go with the write family (bn-28xt),
/// `sendmmsg` with the UDP family (kept by bn-2f2p). The AIO calls that only use a
/// context (`io_getevents`, `io_pgetevents`, `io_cancel`, `io_destroy`)
/// stay allowed: without `io_setup` the run has no context (a new
/// process image starts with none), so they can only fail.
pub const OBSERVED_CALLS: [(&str, libc::c_long); 4] = [
    ("vmsplice", libc::SYS_vmsplice),
    ("io_setup", libc::SYS_io_setup),
    ("io_submit", libc::SYS_io_submit),
    ("sendmmsg", libc::SYS_sendmmsg),
];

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
    Ok(build(&[], false))
}

/// The program of `--profile observed-native`.
///
/// The baseline, refusing as well, with `EPERM`, each path that completes
/// an effect through no hook the observer has: the `ioctl` requests of [`OBSERVED_IOCTLS`], the
/// calls of [`OBSERVED_CALLS`], `setsockopt(IPPROTO_UDP, UDP_CORK)` and
/// `setsockopt(IPPROTO_TCP, TCP_ULP)`, `sendto` and `sendmsg` with
/// `MSG_MORE`, and an `AF_INET` or `AF_INET6` `socket()` other than those
/// of [`OBSERVED_INET`] (bn-31ov).
///
/// Each refusal lifts only when its completion hook and its control land:
/// the `ioctl` requests, `vmsplice` and kernel AIO with the write family
/// (bn-28xt); `UDP_CORK`, `MSG_MORE` and `sendmmsg` each with a control
/// that compares every datagram it emits with an external receiver.
/// bn-2f2p qualified IPv4 and IPv6 sends without these modes and kept the
/// three refused (`tests/guest_udp.rs` checks them under the kernel).
///
/// # Errors
/// As [`program`].
#[cfg(target_arch = "x86_64")]
pub fn observed_program() -> Result<Vec<Insn>, String> {
    let requests: Vec<u32> = OBSERVED_IOCTLS.iter().map(|&(_, r)| r).collect();
    Ok(build(&requests, true))
}

/// The baseline, with `ioctls` refused besides the terminal ones, and
/// with `observed`, the rest of observed-native's refusals.
#[cfg(target_arch = "x86_64")]
fn build(ioctls: &[u32], observed: bool) -> Vec<Insn> {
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
    if observed {
        for (_, call) in OBSERVED_CALLS {
            p.push(ins(JMP_JEQ_K, 0, 1, nr(call)));
            p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
        }
        // setsockopt(fd, level, optname, ...): not IPPROTO_UDP's UDP_CORK,
        // not IPPROTO_TCP's TCP_ULP.
        p.push(ins(JMP_JEQ_K, 0, 9, nr(libc::SYS_setsockopt)));
        p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(1)));
        p.push(ins(JMP_JEQ_K, 0, 2, IPPROTO_UDP));
        p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(2)));
        p.push(ins(JMP_JEQ_K, 3, 4, UDP_CORK));
        p.push(ins(JMP_JEQ_K, 0, 3, IPPROTO_TCP));
        p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(2)));
        p.push(ins(JMP_JEQ_K, 0, 1, TCP_ULP));
        p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
        p.push(ins(RET_K, 0, 0, RET_ALLOW));
        // sendto(fd, buf, len, flags, ...) and sendmsg(fd, msg, flags): no
        // MSG_MORE.
        for (call, arg) in [(libc::SYS_sendto, 3), (libc::SYS_sendmsg, 2)] {
            p.push(ins(JMP_JEQ_K, 0, 4, nr(call)));
            p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(arg)));
            p.push(ins(JMP_JSET_K, 0, 1, MSG_MORE));
            p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
            p.push(ins(RET_K, 0, 0, RET_ALLOW));
        }
    }
    p.push(ins(JMP_JEQ_K, 0, 1, nr(libc::SYS_clone3)));
    p.push(ins(RET_K, 0, 0, errno(libc::ENOSYS)));

    // clone(flags, ...): no namespace flag.
    p.push(ins(JMP_JEQ_K, 0, 4, nr(libc::SYS_clone)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(0)));
    p.push(ins(JMP_JSET_K, 0, 1, CLONE_NAMESPACES));
    p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));

    // ioctl(fd, request, ...): no terminal input injection, and the
    // requests the caller adds. Each comparison jumps to the refusal when
    // equal; the last one falls through to it, or skips it.
    let refused: Vec<u32> = [TIOCSTI, TIOCLINUX]
        .into_iter()
        .chain(ioctls.iter().copied())
        .collect();
    let n = u8::try_from(refused.len()).unwrap_or(u8::MAX);
    p.push(ins(JMP_JEQ_K, 0, n + 3, nr(libc::SYS_ioctl)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(1)));
    for (i, req) in (1..=n).zip(&refused) {
        let last = i == n;
        p.push(ins(JMP_JEQ_K, n - i, u8::from(last), *req));
    }
    p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));

    // socket(domain, type, protocol). With `observed`, AF_INET and AF_INET6
    // go on to the type and protocol checks after the refusal (`inet`
    // instructions); without, they are allowed as AF_UNIX is.
    let family = |f: i32| u32::try_from(f).unwrap_or(u32::MAX);
    let inet: u8 = if observed { 12 } else { 0 };
    p.push(ins(JMP_JEQ_K, 0, 9 + inet, nr(libc::SYS_socket)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(0)));
    p.push(ins(JMP_JEQ_K, 5, 0, family(libc::AF_UNIX)));
    p.push(ins(
        JMP_JEQ_K,
        4 + 2 * u8::from(observed),
        0,
        family(libc::AF_INET),
    ));
    p.push(ins(
        JMP_JEQ_K,
        3 + 2 * u8::from(observed),
        0,
        family(libc::AF_INET6),
    ));
    p.push(ins(JMP_JEQ_K, 0, 3, family(libc::AF_NETLINK)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(2)));
    p.push(ins(JMP_JEQ_K, 0, 1, NETLINK_ROUTE));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    p.push(ins(RET_K, 0, 0, errno(libc::EAFNOSUPPORT)));
    if observed {
        // The type without its flags: a stream with protocol 0 or TCP, or
        // a datagram with protocol 0 or UDP ([`OBSERVED_INET`]); anything
        // else EPERM.
        p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(1)));
        p.push(ins(ALU_AND_K, 0, 0, !SOCK_FLAGS));
        p.push(ins(JMP_JEQ_K, 0, 3, SOCK_STREAM));
        p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(2)));
        p.push(ins(JMP_JEQ_K, 6, 0, 0));
        p.push(ins(JMP_JEQ_K, 5, 4, IPPROTO_TCP));
        p.push(ins(JMP_JEQ_K, 0, 3, SOCK_DGRAM));
        p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(2)));
        p.push(ins(JMP_JEQ_K, 2, 0, 0));
        p.push(ins(JMP_JEQ_K, 1, 0, IPPROTO_UDP));
        p.push(ins(RET_K, 0, 0, errno(libc::EPERM)));
        p.push(ins(RET_K, 0, 0, RET_ALLOW));
    }

    // socketpair(domain, ...).
    p.push(ins(JMP_JEQ_K, 0, 4, nr(libc::SYS_socketpair)));
    p.push(ins(LD_W_ABS, 0, 0, off_arg_lo(0)));
    p.push(ins(JMP_JEQ_K, 0, 1, family(libc::AF_UNIX)));
    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    p.push(ins(RET_K, 0, 0, errno(libc::EAFNOSUPPORT)));

    p.push(ins(RET_K, 0, 0, RET_ALLOW));
    p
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

/// The `observed-native` program for this architecture.
///
/// # Errors
/// Always here, as [`program`].
#[cfg(not(target_arch = "x86_64"))]
pub fn observed_program() -> Result<Vec<Insn>, String> {
    program()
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

/// A rule of [`tunsetpersist_program`] that a test plant aims at nothing
/// (bn-35mn): the jail's own check must then refuse the VMM. Only in a
/// build with the `test-plants` feature (and this module's unit tests): the
/// release has no way to weaken its filter.
#[cfg(any(test, feature = "test-plants"))]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmmRule {
    /// `ioctl(TUNSETPERSIST)`.
    Tunsetpersist,
    /// `prctl(PR_SET_PDEATHSIG)`.
    Pdeathsig,
    /// The x32 call range.
    X32,
}

/// `program`, the VMM's filter, with the comparison of `rule` aimed at a
/// value no call has, so that the call it refused is allowed and every
/// other rule stays. For the jail's test plants only.
///
/// # Errors
/// When `program` has no such comparison.
#[cfg(any(test, feature = "test-plants"))]
#[doc(hidden)]
pub fn without_rule(mut program: Vec<Insn>, rule: VmmRule) -> Result<Vec<Insn>, String> {
    let (code, k, other) = match rule {
        VmmRule::Tunsetpersist => (JMP_JEQ_K, TUNSETPERSIST, 0),
        VmmRule::Pdeathsig => (JMP_JEQ_K, PR_SET_PDEATHSIG, 0),
        #[cfg(target_arch = "x86_64")]
        VmmRule::X32 => (JMP_JGE_K, X32_BIT, u32::MAX),
        #[cfg(not(target_arch = "x86_64"))]
        VmmRule::X32 => return Err("no x32 rule on this architecture".into()),
    };
    let i = program
        .iter_mut()
        .find(|i| i.code == code && i.k == k)
        .ok_or_else(|| format!("the filter has no {rule:?} rule"))?;
    i.k = other;
    Ok(program)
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
            ALU_AND_K => {
                acc &= i.k;
                pc + 1
            }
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
        assert_eq!(
            u32::from(ALU_AND_K),
            libc::BPF_ALU | libc::BPF_AND | libc::BPF_K
        );
        assert_eq!(RET_ALLOW, libc::SECCOMP_RET_ALLOW);
        assert_eq!(RET_TRACE, libc::SECCOMP_RET_TRACE);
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

    /// Each test plant of the VMM's filter (bn-35mn) lets through exactly
    /// the call its rule refused, and keeps the other two rules and the
    /// architecture check.
    #[test]
    fn a_filter_without_one_rule_allows_that_call_and_refuses_the_others() {
        let full = tunsetpersist_program().unwrap_or_else(|e| panic!("{e}"));
        let calls = |p: &[Insn]| {
            let d = |nr: u32, args: [u64; 6]| {
                decide(p, AUDIT_ARCH, nr, args).unwrap_or_else(|e| panic!("{e}"))
            };
            [
                d(
                    super::nr(libc::SYS_ioctl),
                    [3, u64::from(TUNSETPERSIST), 0, 0, 0, 0],
                ),
                d(
                    super::nr(libc::SYS_prctl),
                    [u64::from(PR_SET_PDEATHSIG), 9, 0, 0, 0, 0],
                ),
                d(X32_BIT | super::nr(libc::SYS_getpid), [0; 6]),
            ]
        };
        let refused = [err(libc::EPERM), err(libc::EPERM), err(libc::ENOSYS)];
        assert_eq!(calls(&full), refused);
        for (i, rule) in [VmmRule::Tunsetpersist, VmmRule::Pdeathsig, VmmRule::X32]
            .into_iter()
            .enumerate()
        {
            let p = without_rule(full.clone(), rule).unwrap_or_else(|e| panic!("{e}"));
            let mut want = refused;
            want[i] = ALLOW;
            assert_eq!(calls(&p), want, "{rule:?}");
            assert_eq!(decide(&p, 0x4000_0003, 0, [0; 6]), Ok(RET_KILL_PROCESS));
            // Twice: the rule is gone, so there is nothing to aim.
            assert!(without_rule(p, rule).is_err(), "{rule:?}");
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
        for p in [program(), observed_program()] {
            let p = p.unwrap_or_else(|e| panic!("{e}"));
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

    /// The requests, from `include/uapi/linux/fs.h`'s definitions:
    /// `_IOC(dir, type, nr, size)` with the structures' sizes on `x86_64`.
    #[test]
    fn the_observed_requests_are_the_kernel_headers() {
        let ioc =
            |dir: u32, ty: u32, nr: u32, size: u32| (dir << 30) | (size << 16) | (ty << 8) | nr;
        let (w, rw) = (1, 3);
        assert_eq!(
            OBSERVED_IOCTLS,
            [
                ("FICLONE", ioc(w, 0x94, 9, 4)),
                ("FICLONERANGE", ioc(w, 0x94, 13, 32)),
                ("FIDEDUPERANGE", ioc(rw, 0x94, 54, 24)),
                ("FS_IOC_SETFLAGS", ioc(w, u32::from(b'f'), 2, 8)),
                ("FS_IOC32_SETFLAGS", ioc(w, u32::from(b'f'), 2, 4)),
                ("FS_IOC_FSSETXATTR", ioc(w, u32::from(b'X'), 32, 28)),
            ]
        );
    }

    fn observed(nr: libc::c_long, args: [u64; 6]) -> u32 {
        let p = observed_program().unwrap_or_else(|e| panic!("{e}"));
        decide(&p, AUDIT_ARCH, super::nr(nr), args).unwrap_or_else(|e| panic!("{e}"))
    }

    /// observed-native refuses each content or metadata `ioctl` of 14.17,
    /// on its low 32 bits as the kernel reads it, and keeps the terminal
    /// refusals; other requests pass. `native` refuses none of them.
    #[test]
    fn observed_native_refuses_the_content_and_metadata_ioctls() {
        let a = |req: u32| [3, u64::from(req), 0, 0, 0, 0];
        for (name, req) in OBSERVED_IOCTLS {
            assert_eq!(
                observed(libc::SYS_ioctl, a(req)),
                err(libc::EPERM),
                "{name}"
            );
            let high = [3, (0xdead_u64 << 32) | u64::from(req), 0, 0, 0, 0];
            assert_eq!(observed(libc::SYS_ioctl, high), err(libc::EPERM), "{name}");
            assert_eq!(run(libc::SYS_ioctl, a(req)), ALLOW, "native, {name}");
        }
        for req in [TIOCSTI, TIOCLINUX] {
            assert_eq!(observed(libc::SYS_ioctl, a(req)), err(libc::EPERM));
        }
        // TIOCGWINSZ, TCGETS, FIONREAD, FS_IOC_GETFLAGS, FS_IOC_FSGETXATTR.
        for req in [0x5413, 0x5401, 0x541B, 0x8008_6601, 0x801C_581F] {
            assert_eq!(observed(libc::SYS_ioctl, a(req)), ALLOW, "{req:#x}");
        }
    }

    /// What observed-native answers `socket(family, ty, protocol)` when it
    /// differs from native: `EPERM` for an `AF_INET` or `AF_INET6` socket
    /// not in [`OBSERVED_INET`], compared on the low words, the type
    /// without `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
    fn observed_socket(family: u64, ty: u64, protocol: u64) -> Option<u32> {
        let low = |v: u64| u32::try_from(v & 0xffff_ffff).unwrap_or(u32::MAX);
        let inet = [libc::AF_INET, libc::AF_INET6].map(i32::cast_unsigned);
        if !inet.contains(&low(family)) {
            return None;
        }
        let made = (low(ty) & !SOCK_FLAGS, low(protocol));
        let recorded = OBSERVED_INET.iter().any(|&(_, t, p)| (t, p) == made);
        (!recorded).then_some(err(libc::EPERM))
    }

    /// Apart from its refusals, observed-native decides every call as
    /// native does.
    #[test]
    fn observed_native_is_native_besides_its_refusals() {
        let native = program().unwrap_or_else(|e| panic!("{e}"));
        let obs = observed_program().unwrap_or_else(|e| panic!("{e}"));
        // The ioctl requests, two instructions per call, ten for
        // setsockopt, five each for sendto and sendmsg, and twelve for the
        // inet sockets.
        assert_eq!(
            obs.len(),
            native.len() + OBSERVED_IOCTLS.len() + 2 * OBSERVED_CALLS.len() + 10 + 2 * 5 + 12
        );
        let mut calls: Vec<libc::c_long> = EPERM_CALLS.to_vec();
        calls.extend([
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_clone,
            libc::SYS_clone3,
            libc::SYS_socket,
            libc::SYS_socketpair,
            libc::SYS_ioctl,
            libc::SYS_execve,
        ]);
        for call in calls {
            for arg in [
                0_u64,
                1,
                2,
                10,
                16,
                40,
                u64::from(TIOCSTI),
                0x5413,
                0x7E02_0000,
            ] {
                let args = [arg, arg, arg, 0, 0, 0];
                let native_answer = decide(&native, AUDIT_ARCH, super::nr(call), args);
                let want = match observed_socket(arg, arg, arg) {
                    Some(refused) if call == libc::SYS_socket => Ok(refused),
                    _ => native_answer,
                };
                assert_eq!(
                    decide(&obs, AUDIT_ARCH, super::nr(call), args),
                    want,
                    "call {call} arg {arg:#x}"
                );
            }
        }
        // Every socket() of the grid below that observed-native does not
        // refuse, it decides as native does.
        for family in [0, 1, 2, 10, 16, 40, 0xdead_0000_0002] {
            for ty in [0, 1, 2, 3, 5, 0x80801, 0x1_0000_0001] {
                for protocol in [0, 6, 17, 262] {
                    let args = [family, ty, protocol, 0, 0, 0];
                    let call = super::nr(libc::SYS_socket);
                    let n = decide(&native, AUDIT_ARCH, call, args);
                    let want = observed_socket(family, ty, protocol).map_or(n, Ok);
                    assert_eq!(decide(&obs, AUDIT_ARCH, call, args), want, "{args:x?}");
                }
            }
        }
        assert_eq!(decide(&obs, 0x4000_0003, 0, [0; 6]), Ok(RET_KILL_PROCESS));
    }

    /// The kernel applies the filter: in a child under observed-native's
    /// program each request fails with `EPERM` before it reaches the file;
    /// under native's, none fails with `EPERM` (the null argument makes the
    /// call fail at the file, changing nothing).
    #[test]
    fn the_kernel_refuses_the_ioctls_under_the_observed_program() {
        let errnos = |p: &[Insn]| -> Vec<i32> {
            let dir = std::env::temp_dir();
            let f = tempfile_in(&dir);
            let prog = libc::sock_fprog {
                len: u16::try_from(p.len()).expect("short"),
                filter: p.as_ptr().cast_mut().cast::<libc::sock_filter>(),
            };
            let mut fds = [0_i32; 2];
            // Close-on-exec, so a process another test starts meanwhile
            // does not keep the write end open (bn-3lv9).
            // SAFETY: pipe2 fills the two-element array.
            assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            // SAFETY: the child makes system calls only, then _exit.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0);
            if pid == 0 {
                // SAFETY: as above; `prog` and the file outlive the calls.
                unsafe {
                    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                        || libc::syscall(libc::SYS_seccomp, SET_MODE_FILTER, 0, &raw const prog)
                            != 0
                    {
                        libc::_exit(2);
                    }
                    for (_, req) in OBSERVED_IOCTLS {
                        let r = libc::syscall(
                            libc::SYS_ioctl,
                            f,
                            u64::from(req),
                            std::ptr::null_mut::<u8>(),
                        );
                        let e: i32 = if r < 0 { *libc::__errno_location() } else { 0 };
                        libc::write(fds[1], std::ptr::from_ref(&e).cast(), 4);
                    }
                    libc::_exit(0);
                }
            }
            // SAFETY: closing our write end, reading the child's answers,
            // reaping it.
            unsafe {
                libc::close(fds[1]);
                let mut out = Vec::new();
                let mut e = 0_i32;
                while libc::read(fds[0], std::ptr::from_mut(&mut e).cast(), 4) == 4 {
                    out.push(e);
                }
                let mut st = 0;
                assert_eq!(libc::waitpid(pid, &raw mut st, 0), pid);
                assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "{st:#x}");
                libc::close(fds[0]);
                libc::close(f);
                out
            }
        };
        let obs = errnos(&observed_program().unwrap_or_else(|e| panic!("{e}")));
        assert_eq!(obs, [libc::EPERM; OBSERVED_IOCTLS.len()], "observed-native");
        let native = errnos(&program().unwrap_or_else(|e| panic!("{e}")));
        assert_eq!(native.len(), OBSERVED_IOCTLS.len());
        for ((name, _), e) in OBSERVED_IOCTLS.iter().zip(&native) {
            assert!(*e != libc::EPERM && *e != 0, "native, {name}: errno {e}");
        }
    }

    /// The constants of observed-native's argument checks are the
    /// kernel's.
    #[test]
    fn the_observed_constants_are_the_kernel_headers() {
        assert_eq!(i64::from(IPPROTO_UDP), i64::from(libc::IPPROTO_UDP));
        assert_eq!(i64::from(IPPROTO_UDP), i64::from(libc::SOL_UDP));
        assert_eq!(i64::from(UDP_CORK), i64::from(libc::UDP_CORK));
        assert_eq!(i64::from(MSG_MORE), i64::from(libc::MSG_MORE));
        assert_eq!(i64::from(IPPROTO_TCP), i64::from(libc::IPPROTO_TCP));
        assert_eq!(i64::from(IPPROTO_TCP), i64::from(libc::SOL_TCP));
        assert_eq!(i64::from(TCP_ULP), i64::from(libc::TCP_ULP));
        assert_eq!(i64::from(SOCK_STREAM), i64::from(libc::SOCK_STREAM));
        assert_eq!(i64::from(SOCK_DGRAM), i64::from(libc::SOCK_DGRAM));
        assert_eq!(
            i64::from(SOCK_FLAGS),
            i64::from(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC)
        );
    }

    /// observed-native refuses the calls whose effects complete through no
    /// hook the observer has (review cr-22ydho, th-qa06po), and native
    /// allows each as before: `vmsplice`, `io_setup`, `io_submit`,
    /// `sendmmsg`; `setsockopt` with `IPPROTO_UDP` and `UDP_CORK`; and
    /// `sendto` and `sendmsg` with `MSG_MORE`. Other options, levels and
    /// flags pass, and `io_uring` is refused by both.
    #[test]
    fn observed_native_refuses_the_unhooked_completion_paths() {
        for (name, call) in OBSERVED_CALLS {
            assert_eq!(observed(call, [0; 6]), err(libc::EPERM), "{name}");
            assert_eq!(run(call, [0; 6]), ALLOW, "native, {name}");
        }
        for call in [
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ] {
            assert_eq!(observed(call, [0; 6]), err(libc::EPERM), "{call}");
            assert_eq!(run(call, [0; 6]), err(libc::EPERM), "native, {call}");
        }
        for call in [
            libc::SYS_io_getevents,
            333, // io_pgetevents (libc has no constant)
            libc::SYS_io_cancel,
            libc::SYS_io_destroy,
        ] {
            assert_eq!(observed(call, [0; 6]), ALLOW, "{call}");
        }
        let udp = u64::from(IPPROTO_UDP);
        let sso = |level: u64, opt: u64| [3, level, opt, 0, 4, 0];
        assert_eq!(
            observed(libc::SYS_setsockopt, sso(udp, 1)),
            err(libc::EPERM)
        );
        let high = sso((0xdead_u64 << 32) | udp, (0xbeef_u64 << 32) | 1);
        assert_eq!(observed(libc::SYS_setsockopt, high), err(libc::EPERM));
        assert_eq!(run(libc::SYS_setsockopt, sso(udp, 1)), ALLOW, "native");
        // TCP_ULP (bn-31ov): an upper-layer protocol such as kernel TLS
        // sends through its own function, not tcp_sendmsg.
        let tcp = u64::from(IPPROTO_TCP);
        let ulp = u64::from(TCP_ULP);
        assert_eq!(
            observed(libc::SYS_setsockopt, sso(tcp, ulp)),
            err(libc::EPERM)
        );
        let high = sso((0xdead_u64 << 32) | tcp, (0xbeef_u64 << 32) | ulp);
        assert_eq!(observed(libc::SYS_setsockopt, high), err(libc::EPERM));
        assert_eq!(run(libc::SYS_setsockopt, sso(tcp, ulp)), ALLOW, "native");
        // UDP_ENCAP, UDP's option 31, TCP_NODELAY (level 6, option 1),
        // TCP_CONGESTION (6, 13), SO_DEBUG (1, 1), SO_ATTACH_FILTER (1, 26),
        // option 31 of SOL_SOCKET (SO_PASSSEC).
        for (level, opt) in [
            (udp, 100),
            (udp, ulp),
            (6, 1),
            (6, 13),
            (1, 1),
            (1, 26),
            (1, ulp),
        ] {
            assert_eq!(observed(libc::SYS_setsockopt, sso(level, opt)), ALLOW);
        }
        let more = u64::from(MSG_MORE);
        let dontwait = u64::try_from(libc::MSG_DONTWAIT).unwrap_or(0);
        for (call, at) in [(libc::SYS_sendto, 3), (libc::SYS_sendmsg, 2)] {
            let with = |flags: u64| {
                let mut a = [3, 0, 16, 0, 0, 0];
                a[at] = flags;
                a
            };
            assert_eq!(observed(call, with(more)), err(libc::EPERM), "{call}");
            assert_eq!(observed(call, with(more | dontwait)), err(libc::EPERM));
            assert_eq!(run(call, with(more)), ALLOW, "native, {call}");
            for flags in [0, dontwait, 0x4000 /* MSG_NOSIGNAL */] {
                assert_eq!(observed(call, with(flags)), ALLOW, "{call} {flags:#x}");
            }
        }
    }

    /// observed-native lets a run make only the `AF_INET` and `AF_INET6`
    /// sockets whose sends the sensor records: a stream socket with
    /// protocol 0 or `IPPROTO_TCP`, a datagram socket with protocol 0 or
    /// `IPPROTO_UDP`, with or without `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
    /// Every other type or protocol is `EPERM`: MPTCP (262), SCTP (132),
    /// SMC (256), UDP-Lite (136), L2TP (115), ping (`IPPROTO_ICMP`,
    /// `IPPROTO_ICMPV6`), raw, seqpacket and `SOCK_PACKET` (bn-31ov).
    /// Arguments are compared on their low words. Native allows each, and
    /// `AF_UNIX`, `NETLINK_ROUTE` and `socketpair()` are as native has them.
    #[test]
    fn observed_native_allows_only_the_inet_sockets_the_sensor_records() {
        let flags = [
            0,
            libc::SOCK_NONBLOCK,
            libc::SOCK_CLOEXEC,
            libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        ];
        let args = |f: i32, t: i32, p: i32| {
            let [f, t, p] = [f, t, p].map(|v| u64::from(v.cast_unsigned()));
            [f, t, p, 0, 0, 0]
        };
        let types = [
            libc::SOCK_STREAM,
            libc::SOCK_DGRAM,
            libc::SOCK_RAW,
            libc::SOCK_RDM,
            libc::SOCK_SEQPACKET,
            6,  // SOCK_DCCP
            10, // SOCK_PACKET
        ];
        let protocols = [0, 1, 6, 17, 58, 115, 132, 136, 255, 256, 262];
        let mut allowed = 0;
        for family in [libc::AF_INET, libc::AF_INET6] {
            for ty in types {
                for flag in flags {
                    for protocol in protocols {
                        let a = args(family, ty | flag, protocol);
                        let want = match (ty, protocol) {
                            (libc::SOCK_STREAM, 0 | 6) | (libc::SOCK_DGRAM, 0 | 17) => ALLOW,
                            _ => err(libc::EPERM),
                        };
                        allowed += usize::from(want == ALLOW);
                        let name = format!("socket({family}, {ty} | {flag:#x}, {protocol})");
                        assert_eq!(observed(libc::SYS_socket, a), want, "{name}");
                        assert_eq!(run(libc::SYS_socket, a), ALLOW, "native, {name}");
                    }
                }
            }
        }
        assert_eq!(allowed, 2 * OBSERVED_INET.len() * flags.len());
        // The low words: a high word on the type or the protocol changes
        // nothing; another flag bit in the type is refused.
        let high = 0xdead_u64 << 32;
        let mptcp = [2, high | 1, 262, 0, 0, 0];
        assert_eq!(observed(libc::SYS_socket, mptcp), err(libc::EPERM));
        let tcp = [10, high | 1, high | 6, 0, 0, 0];
        assert_eq!(observed(libc::SYS_socket, tcp), ALLOW);
        let odd = args(libc::AF_INET, libc::SOCK_STREAM | 0x100, 0);
        assert_eq!(observed(libc::SYS_socket, odd), err(libc::EPERM));
        // Unix sockets of every type and protocol are native's decision.
        for ty in types {
            for protocol in [0, 1, 2, 262] {
                let a = args(libc::AF_UNIX, ty | libc::SOCK_CLOEXEC, protocol);
                assert_eq!(observed(libc::SYS_socket, a), ALLOW, "unix {ty} {protocol}");
                assert_eq!(
                    observed(libc::SYS_socketpair, a),
                    ALLOW,
                    "pair {ty} {protocol}"
                );
            }
        }
        assert_eq!(
            observed(libc::SYS_socket, args(libc::AF_NETLINK, 3, 0)),
            ALLOW
        );
        assert_eq!(
            observed(libc::SYS_socket, args(libc::AF_NETLINK, 3, 9)),
            err(libc::EAFNOSUPPORT)
        );
        assert_eq!(
            observed(libc::SYS_socket, args(libc::AF_VSOCK, 1, 0)),
            err(libc::EAFNOSUPPORT)
        );
        for family in [libc::AF_INET, libc::AF_INET6] {
            assert_eq!(
                observed(libc::SYS_socketpair, args(family, 1, 0)),
                err(libc::EAFNOSUPPORT)
            );
        }
    }

    /// Native's program is byte for byte the one before bn-2ffy: its
    /// digest as computed from `src/seccomp.rs` at commit 2b8ab2d.
    #[test]
    fn natives_program_is_unchanged() {
        let p = program().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(p.len(), 111);
        assert_eq!(
            digest(&p),
            "sha256:1d6a1b162abe4ffc76883ce9f897f3aa8a4a96bf728b7b5cf04e2e0e8c8d6f98"
        );
    }

    /// Runs each system call of `calls` (raw, with its six arguments) in
    /// a child under program `p`, and returns each one's errno (0 for
    /// success). The child allocates nothing.
    fn errnos_under(p: &[Insn], calls: &[(libc::c_long, [u64; 6])]) -> Vec<i32> {
        errnos_under_filters(&[p], calls)
    }

    /// As [`errnos_under`], under each filter of `filters`, installed in
    /// that order.
    fn errnos_under_filters(filters: &[&[Insn]], calls: &[(libc::c_long, [u64; 6])]) -> Vec<i32> {
        let progs: Vec<libc::sock_fprog> = filters
            .iter()
            .map(|p| libc::sock_fprog {
                len: u16::try_from(p.len()).expect("short"),
                filter: p.as_ptr().cast_mut().cast::<libc::sock_filter>(),
            })
            .collect();
        let mut fds = [0_i32; 2];
        // Close-on-exec, so a process another test starts meanwhile does
        // not keep the write end open (bn-3lv9).
        // SAFETY: pipe2 fills the two-element array.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: the child makes system calls only, then _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: as above; `progs`, their filters and `calls` outlive
            // the calls, and each argument is what the caller prepared.
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(2);
                }
                for prog in &progs {
                    if libc::syscall(
                        libc::SYS_seccomp,
                        SET_MODE_FILTER,
                        0,
                        std::ptr::from_ref(prog),
                    ) != 0
                    {
                        libc::_exit(2);
                    }
                }
                for (nr, a) in calls {
                    let r = libc::syscall(*nr, a[0], a[1], a[2], a[3], a[4], a[5]);
                    let e: i32 = if r < 0 { *libc::__errno_location() } else { 0 };
                    libc::write(fds[1], std::ptr::from_ref(&e).cast(), 4);
                }
                libc::_exit(0);
            }
        }
        // SAFETY: closing our write end, reading the child's answers,
        // reaping it.
        unsafe {
            libc::close(fds[1]);
            let mut out = Vec::new();
            let mut e = 0_i32;
            while libc::read(fds[0], std::ptr::from_mut(&mut e).cast(), 4) == 4 {
                out.push(e);
            }
            let mut st = 0;
            assert_eq!(libc::waitpid(pid, &raw mut st, 0), pid);
            assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "{st:#x}");
            libc::close(fds[0]);
            out
        }
    }

    /// The kernel applies observed-native's refusals: in a child under its
    /// program each call fails with `EPERM`; under native's, `io_setup`
    /// succeeds and every other call reaches the kernel and fails on its
    /// bad descriptor or argument, never with `EPERM`, so native is
    /// unchanged.
    #[test]
    fn the_kernel_refuses_the_unhooked_completion_paths_under_the_observed_program() {
        let mut ctx: u64 = 0;
        let bad = u64::MAX; // descriptor -1
        let calls: [(&str, libc::c_long, [u64; 6]); 7] = [
            ("vmsplice", libc::SYS_vmsplice, [bad, 0, 0, 0, 0, 0]),
            (
                "io_setup",
                libc::SYS_io_setup,
                [1, (&raw mut ctx) as u64, 0, 0, 0, 0],
            ),
            ("io_submit", libc::SYS_io_submit, [0, 0, 0, 0, 0, 0]),
            ("sendmmsg", libc::SYS_sendmmsg, [bad, 0, 0, 0, 0, 0]),
            (
                "setsockopt UDP_CORK",
                libc::SYS_setsockopt,
                [bad, u64::from(IPPROTO_UDP), u64::from(UDP_CORK), 0, 0, 0],
            ),
            (
                "sendto MSG_MORE",
                libc::SYS_sendto,
                [bad, 0, 0, u64::from(MSG_MORE), 0, 0],
            ),
            (
                "sendmsg MSG_MORE",
                libc::SYS_sendmsg,
                [bad, 0, u64::from(MSG_MORE), 0, 0, 0],
            ),
        ];
        let raw: Vec<(libc::c_long, [u64; 6])> = calls.iter().map(|&(_, n, a)| (n, a)).collect();
        let obs = errnos_under(&observed_program().unwrap_or_else(|e| panic!("{e}")), &raw);
        let native = errnos_under(&program().unwrap_or_else(|e| panic!("{e}")), &raw);
        for (((name, _, _), o), n) in calls.iter().zip(&obs).zip(&native) {
            assert_eq!(*o, libc::EPERM, "observed-native, {name}");
            let want_native = match *name {
                "io_setup" => 0,
                "io_submit" => libc::EINVAL,
                _ => libc::EBADF,
            };
            assert_eq!(*n, want_native, "native, {name}");
        }
        assert_eq!((obs.len(), native.len()), (calls.len(), calls.len()));
    }

    /// `SECCOMP_RET_TRACE`.
    const RET_TRACE: u32 = 0x7ff0_0000;

    /// A filter for the tests, installed after the program under test:
    /// every `socket()` and `setsockopt()` gets `SECCOMP_RET_TRACE`, every
    /// other call is allowed. With no tracer the kernel executes no such
    /// call and fails it with `ENOSYS`; `SECCOMP_RET_ERRNO` outranks
    /// `SECCOMP_RET_TRACE`, so a call the program under test refuses still
    /// fails with its errno. Either way the call never reaches the kernel's
    /// socket code, and loads no protocol's module.
    fn no_socket_code() -> Vec<Insn> {
        vec![
            ins(LD_W_ABS, 0, 0, OFF_NR),
            ins(JMP_JEQ_K, 2, 0, super::nr(libc::SYS_socket)),
            ins(JMP_JEQ_K, 1, 0, super::nr(libc::SYS_setsockopt)),
            ins(RET_K, 0, 0, RET_ALLOW),
            ins(RET_K, 0, 0, RET_TRACE),
        ]
    }

    /// The kernel applies the inet refusals (bn-31ov), and the test loads
    /// no module on the host running it, whatever the filter does (review
    /// F5): in a child under observed-native's program and then
    /// [`no_socket_code`], an MPTCP, SCTP, UDP-Lite, ping or raw socket
    /// (raw with protocol 255 or TCP), `SOCK_PACKET`, a type with another
    /// flag bit, and `setsockopt(IPPROTO_TCP, TCP_ULP)` each fail with
    /// `EPERM`, the high words of their arguments set or not; TCP and UDP
    /// sockets of both families, flags in the type or not, a Unix
    /// seqpacket socket, `NETLINK_ROUTE` and `TCP_NODELAY` are allowed, so
    /// [`no_socket_code`] answers them, `ENOSYS`. Under native's program
    /// every one of them is `ENOSYS`. A regression that opens the filter
    /// turns a refusal into `ENOSYS` here, never into a socket. TCP and UDP
    /// sockets, built into every kernel the profile runs on, are also made
    /// under observed-native's program alone.
    #[test]
    fn the_kernel_refuses_unrecorded_inet_sockets_under_the_observed_program() {
        let bad = u64::MAX; // descriptor -1
        let hi = 0xdead_u64 << 32;
        let s = |f: i32, t: i32, p: i32| {
            (
                libc::SYS_socket,
                [
                    u64::from(f.cast_unsigned()),
                    u64::from((t | libc::SOCK_CLOEXEC).cast_unsigned()),
                    u64::from(p.cast_unsigned()),
                    0,
                    0,
                    0,
                ],
            )
        };
        let opt = |level: u64, name: u64| (libc::SYS_setsockopt, [bad, level, name, 0, 0, 0]);
        let (tcp, ulp) = (u64::from(IPPROTO_TCP), u64::from(TCP_ULP));
        let refused = [
            ("mptcp", s(libc::AF_INET, libc::SOCK_STREAM, 262)),
            ("mptcp6", s(libc::AF_INET6, libc::SOCK_STREAM, 262)),
            (
                "mptcp, high words",
                // AF_INET, SOCK_STREAM, IPPROTO_MPTCP (262).
                (libc::SYS_socket, [hi | 2, hi | 1, hi | 0x106, 0, 0, 0]),
            ),
            ("sctp", s(libc::AF_INET, libc::SOCK_STREAM, 132)),
            (
                "sctp6 seqpacket",
                s(libc::AF_INET6, libc::SOCK_SEQPACKET, 132),
            ),
            ("udplite", s(libc::AF_INET, libc::SOCK_DGRAM, 136)),
            (
                "ping",
                s(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP),
            ),
            (
                "ping6",
                s(libc::AF_INET6, libc::SOCK_DGRAM, libc::IPPROTO_ICMPV6),
            ),
            ("raw", s(libc::AF_INET, libc::SOCK_RAW, 255)),
            ("raw tcp", s(libc::AF_INET, libc::SOCK_RAW, 6)),
            ("raw6 udp", s(libc::AF_INET6, libc::SOCK_RAW, 17)),
            ("packet", s(libc::AF_INET, 10, 0x0300)),
            (
                "stream with another flag bit",
                s(libc::AF_INET, libc::SOCK_STREAM | 0x100, 0),
            ),
            ("tcp_ulp", opt(tcp, ulp)),
            ("tcp_ulp, high words", opt(hi | tcp, hi | ulp)),
        ];
        let allowed = [
            ("tcp", s(libc::AF_INET, libc::SOCK_STREAM, 0)),
            (
                "tcp6",
                s(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 6),
            ),
            (
                "tcp, high words",
                (libc::SYS_socket, [hi | 2, hi | 1, hi, 0, 0, 0]),
            ),
            ("udp", s(libc::AF_INET, libc::SOCK_DGRAM, 17)),
            ("udp6", s(libc::AF_INET6, libc::SOCK_DGRAM, 0)),
            ("unix seqpacket", s(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0)),
            ("netlink route", s(libc::AF_NETLINK, libc::SOCK_RAW, 0)),
            ("tcp_nodelay", opt(tcp, 1)),
        ];
        let calls: Vec<(libc::c_long, [u64; 6])> =
            refused.iter().chain(&allowed).map(|&(_, c)| c).collect();
        let layer = no_socket_code();
        let obs_program = observed_program().unwrap_or_else(|e| panic!("{e}"));
        let native_program = program().unwrap_or_else(|e| panic!("{e}"));
        // First, with a TCP socket only, which loads nothing: under native's
        // program the layer must answer it, not the kernel's socket code
        // (which would make the socket), before any kind that could load a
        // module is asked for.
        assert_eq!(
            errnos_under_filters(&[&native_program, &layer], &[allowed[0].1]),
            [libc::ENOSYS],
            "the layer did not stop a socket() before the kernel's socket code"
        );
        let obs = errnos_under_filters(&[&obs_program, &layer], &calls);
        assert_eq!(obs.len(), calls.len());
        for ((name, _), e) in refused.iter().zip(&obs) {
            assert_eq!(*e, libc::EPERM, "observed-native, {name}");
        }
        for ((name, _), e) in allowed.iter().zip(&obs[refused.len()..]) {
            assert_eq!(*e, libc::ENOSYS, "observed-native, {name}");
        }
        let native = errnos_under_filters(&[&native_program, &layer], &calls);
        assert_eq!(native.len(), calls.len());
        for ((name, _), e) in refused.iter().chain(&allowed).zip(&native) {
            assert_eq!(*e, libc::ENOSYS, "native, {name}");
        }
        let made = [
            s(libc::AF_INET, libc::SOCK_STREAM, 0),
            s(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 6),
            s(libc::AF_INET, libc::SOCK_DGRAM, 17),
            s(libc::AF_INET6, libc::SOCK_DGRAM, 0),
        ];
        assert_eq!(errnos_under(&obs_program, &made), [0; 4]);
    }

    /// A new unlinked regular file in `dir`, open for reading and writing.
    fn tempfile_in(dir: &std::path::Path) -> i32 {
        use std::os::unix::ffi::OsStrExt as _;
        let mut path = dir.as_os_str().as_bytes().to_vec();
        path.push(0);
        // SAFETY: a NUL-terminated path; O_TMPFILE makes an unnamed file.
        let fd = unsafe {
            libc::open(
                path.as_ptr().cast(),
                libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        assert!(
            fd >= 0,
            "O_TMPFILE in {}: {}",
            dir.display(),
            std::io::Error::last_os_error()
        );
        fd
    }
}
