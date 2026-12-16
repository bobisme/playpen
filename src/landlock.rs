//! Landlock: refuse connections from the command to Unix sockets that were
//! created outside the sandbox.
//!
//! `LANDLOCK_ACCESS_FS_RESOLVE_UNIX` (Landlock ABI 9) restricts `connect(2)`
//! and `sendmsg(2)` with an explicit address on pathname Unix sockets whose
//! server was created outside the restricting Landlock domain. Sockets the
//! command creates itself stay usable. A path-beneath rule lets one socket,
//! or every socket below one directory, through again (`--expose`).
//!
//! The ruleset also handles `LANDLOCK_ACCESS_FS_REFER` and grants it on `/`.
//! Landlock denies reparenting (a rename or hard link into another
//! directory) in every domain that handles any file system right, even when
//! `REFER` is not handled, and the call fails with `EXDEV`. With `REFER`
//! granted on `/`, Landlock still refuses, also with `EXDEV`, a rename or
//! link that would give the file a right it did not have before: so nothing
//! can be moved or linked into an exposed directory from outside it, and a
//! host socket cannot be brought under an `--expose` rule that way.
//!
//! The ruleset handles nothing else, so files, directories and devices are
//! not restricted by it; abstract Unix sockets are scoped as well (they are
//! already private to the sandbox's network namespace).
//!
//! Under `--profile native` ([`restrict_native`], bn-cwk) the ruleset
//! handles every file system right of ABI 9 instead, and grants them by
//! tree: read and execute on `/usr` and the `--ro` grants, read on `/etc`
//! and `/proc`, the `/dev` nodes, and every right but device nodes and
//! `RESOLVE_UNIX` on the command's own trees. Anything else in the private
//! root, including listing `/`, is refused (`EACCES`), whatever the mounts
//! and modes would allow.
//!
//! `deny_all` is for the DNS stub, which needs no file and no new
//! connection once its sockets are bound.
//!
//! [`restrict_vmm`] is for the VMM's jail (`crate::vmm_jail`, bn-1svk): every
//! file system right of ABI 9 handled and granted only on the jail's
//! entries, TCP and UDP handled with no port granted (so it needs ABI
//! 10), and abstract sockets and signals scoped.

use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode;

/// The Landlock ABI that added `LANDLOCK_ACCESS_FS_RESOLVE_UNIX`.
pub const RESOLVE_UNIX_ABI: u32 = 9;

const CREATE_RULESET_VERSION: u32 = 1;
const RULE_PATH_BENEATH: libc::c_int = 1;
/// `LANDLOCK_ACCESS_FS_REFER` (ABI 2): rename or link into another directory.
const ACCESS_FS_REFER: u64 = 1 << 13;
pub const ACCESS_FS_RESOLVE_UNIX: u64 = 1 << 16;
const SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;

/// `struct landlock_ruleset_attr`.
#[repr(C)]
struct RulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

/// `struct landlock_path_beneath_attr` (packed in the kernel's header).
#[repr(C, packed)]
struct PathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// The Landlock ABI version of the running kernel, or `None` when Landlock
/// is not built in or not enabled.
#[must_use]
pub fn abi() -> Option<u32> {
    // SAFETY: with a null attribute pointer, size 0 and the VERSION flag,
    // landlock_create_ruleset(2) reads no memory and returns the ABI version
    // (or -1 with errno set). No descriptor is created.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(rc).ok().filter(|&v| v > 0)
}

/// True when this kernel can refuse connections to outside Unix sockets.
#[must_use]
pub fn resolve_unix_supported() -> bool {
    abi().is_some_and(|v| v >= RESOLVE_UNIX_ABI)
}

fn create_ruleset() -> Result<OwnedFd, String> {
    let attr = RulesetAttr {
        handled_access_fs: ACCESS_FS_RESOLVE_UNIX | ACCESS_FS_REFER,
        handled_access_net: 0,
        scoped: SCOPE_ABSTRACT_UNIX_SOCKET,
    };
    // SAFETY: `attr` is a live `repr(C)` struct with the kernel's layout for
    // ABI 6 and later (three u64), and its exact size is passed.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    let fd = i32::try_from(rc).map_err(|_| "landlock_create_ruleset: bad return".to_owned())?;
    if fd < 0 {
        return Err(format!("landlock_create_ruleset: {}", Errno::last()));
    }
    // SAFETY: the kernel just returned this descriptor to us; nothing else
    // owns it.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn add_rule(ruleset: &OwnedFd, path: &Path, access: u64) -> Result<(), String> {
    let target = open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
        .map_err(|e| format!("cannot open {} for a Landlock rule: {e}", path.display()))?;
    let attr = PathBeneathAttr {
        allowed_access: access,
        parent_fd: target.as_raw_fd(),
    };
    // SAFETY: `attr` is a live packed struct matching
    // `landlock_path_beneath_attr`; `ruleset` and `target` are open
    // descriptors that outlive the call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_add_rule,
            ruleset.as_raw_fd(),
            RULE_PATH_BENEATH,
            &raw const attr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(format!(
            "cannot add a Landlock rule for {}: {}",
            path.display(),
            Errno::last()
        ));
    }
    Ok(())
}

/// Every file system access right up to ABI 9 (`EXECUTE` to `RESOLVE_UNIX`).
const ACCESS_FS_ALL: u64 = (1 << 17) - 1;
/// `LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP`.
const ACCESS_NET_ALL: u64 = 0b11;
const SCOPE_SIGNAL: u64 = 1 << 1;

/// Restricts this process to the descriptors it holds.
///
/// No file system access at all, no TCP bind or connect, no abstract Unix
/// sockets, and no signal to (or trace of) a process outside the domain.
/// Requires `no_new_privs` and ABI 9.
///
/// # Errors
/// When the kernel refuses any step.
pub fn deny_all() -> Result<(), String> {
    deny_all_raw().map_err(|(step, e)| format!("{step}: {e}"))
}

/// [`deny_all`] made of system calls alone, with the failed step and its
/// errno: it allocates nothing and takes no lock, so a forked child of a
/// multi-threaded process (the DNS stub's, a test's) can call it.
fn deny_all_raw() -> Result<(), (&'static str, Errno)> {
    let attr = RulesetAttr {
        handled_access_fs: ACCESS_FS_ALL,
        handled_access_net: ACCESS_NET_ALL,
        scoped: SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL,
    };
    // SAFETY: as in `create_ruleset`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if rc < 0 {
        return Err(("landlock_create_ruleset", Errno::last()));
    }
    let fd =
        i32::try_from(rc).map_err(|_| ("landlock_create_ruleset: bad return", Errno::EOVERFLOW))?;
    // SAFETY: the kernel just returned this descriptor to us; nothing else
    // owns it.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: plain syscall on a descriptor we own, flags 0.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(("landlock_restrict_self", Errno::last()));
    }
    Ok(())
}

/// Restricts this process and everything it starts: no connection to a
/// Unix socket created outside, except at or below `exposed`.
///
/// Renames and hard links across directories stay allowed, except into an
/// exposed path from outside it (`EXDEV`). Requires `no_new_privs` and ABI
/// 9 (`REFER` needs only ABI 2).
///
/// # Errors
/// When the kernel refuses any step; the caller must not run the command.
pub fn restrict(exposed: &[PathBuf]) -> Result<(), String> {
    let ruleset = create_ruleset()?;
    add_rule(&ruleset, Path::new("/"), ACCESS_FS_REFER)?;
    for path in exposed {
        add_rule(&ruleset, path, ACCESS_FS_RESOLVE_UNIX)?;
    }
    // SAFETY: plain syscall on a descriptor we own, flags 0.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(format!("landlock_restrict_self: {}", Errno::last()));
    }
    Ok(())
}

// The file system rights, by bit (`LANDLOCK_ACCESS_FS_*`).
const FS_EXECUTE: u64 = 1 << 0;
const FS_WRITE_FILE: u64 = 1 << 1;
const FS_READ_FILE: u64 = 1 << 2;
const FS_READ_DIR: u64 = 1 << 3;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_TRUNCATE: u64 = 1 << 14;
const FS_IOCTL_DEV: u64 = 1 << 15;

/// Each file system right with its name and the ABI that added it.
const FS_RIGHTS: [(u64, &str, u32); 17] = [
    (FS_EXECUTE, "EXECUTE", 1),
    (FS_WRITE_FILE, "WRITE_FILE", 1),
    (FS_READ_FILE, "READ_FILE", 1),
    (FS_READ_DIR, "READ_DIR", 1),
    (1 << 4, "REMOVE_DIR", 1),
    (1 << 5, "REMOVE_FILE", 1),
    (FS_MAKE_CHAR, "MAKE_CHAR", 1),
    (1 << 7, "MAKE_DIR", 1),
    (1 << 8, "MAKE_REG", 1),
    (1 << 9, "MAKE_SOCK", 1),
    (1 << 10, "MAKE_FIFO", 1),
    (FS_MAKE_BLOCK, "MAKE_BLOCK", 1),
    (1 << 12, "MAKE_SYM", 1),
    (ACCESS_FS_REFER, "REFER", 2),
    (FS_TRUNCATE, "TRUNCATE", 3),
    (FS_IOCTL_DEV, "IOCTL_DEV", 5),
    (ACCESS_FS_RESOLVE_UNIX, "RESOLVE_UNIX", 9),
];

/// The rights a path-beneath rule on a file (not a directory) can hold.
const FS_FILE_RIGHTS: u64 = FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV;

/// Read and execute: `/usr` and the `--ro` grants.
pub const READ_EXEC: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
/// Read: `/etc` and `/proc`.
pub const READ: u64 = FS_READ_FILE | FS_READ_DIR;
/// The `/dev` nodes: read, write and device ioctl, no new node.
pub const DEV: u64 = FS_READ_FILE | FS_WRITE_FILE | FS_READ_DIR | FS_IOCTL_DEV;
/// The command's own trees (home, `/tmp`, `/var/tmp`, the workspace):
/// every right but making device nodes and `RESOLVE_UNIX`.
///
/// A workspace
/// is a copy of a host directory, and a host socket copied or bound
/// there stays out of reach, as everywhere else.
pub const OWN: u64 = ACCESS_FS_ALL & !(FS_MAKE_CHAR | FS_MAKE_BLOCK | ACCESS_FS_RESOLVE_UNIX);

/// The names of the file system rights in `access`.
#[must_use]
pub fn right_names(access: u64) -> Vec<&'static str> {
    FS_RIGHTS
        .iter()
        .filter(|(bit, _, _)| access & bit != 0)
        .map(|(_, name, _)| *name)
        .collect()
}

/// The names of the file system rights the native profile handles that
/// Landlock ABI `abi` does not have; empty when it has them all.
#[must_use]
pub fn missing_native_rights(abi: Option<u32>) -> Vec<&'static str> {
    let abi = abi.unwrap_or(0);
    FS_RIGHTS
        .iter()
        .filter(|(_, _, since)| *since > abi)
        .map(|(_, name, _)| *name)
        .collect()
}

/// The native profile's rules, as paths inside the private root and their
/// rights (docs/sandbox-plan.md 7.1, bn-cwk). What exists of `/bin`,
/// `/lib`, `/lib64` and `/sbin` is left to the caller to check.
#[must_use]
pub fn native_rules(
    home: &Path,
    grants: &[PathBuf],
    workspace: Option<&Path>,
) -> Vec<(PathBuf, u64)> {
    let mut rules: Vec<(PathBuf, u64)> = ["/usr", "/bin", "/lib", "/lib64", "/sbin"]
        .iter()
        .map(|p| (PathBuf::from(p), READ_EXEC))
        .collect();
    rules.push(("/etc".into(), READ));
    rules.push(("/proc".into(), READ));
    rules.push(("/dev".into(), DEV));
    // A tmpfs made for the run, for POSIX shared memory (review
    // cr-1lm7fj).
    rules.push(("/dev/shm".into(), OWN));
    rules.extend(grants.iter().map(|g| (g.clone(), READ_EXEC)));
    for own in [home, Path::new("/tmp"), Path::new("/var/tmp")] {
        rules.push((own.to_path_buf(), OWN));
    }
    if let Some(w) = workspace {
        rules.push((w.to_path_buf(), OWN));
    }
    rules
}

/// The rules [`restrict_native`] installs for `rules` and `exposed`.
///
/// In order: `/` with `REFER` only; each of `rules`, a file's keeping only the
/// rights a file can have, and `/bin`, `/lib`, `/lib64` and `/sbin` left
/// out where `is_dir` says they do not exist; each of `exposed` with
/// `RESOLVE_UNIX`. The report lists the same (bn-1ze, review cr-d15j48).
///
/// # Errors
/// When `is_dir` fails for a path that is not optional.
pub fn installed_native(
    rules: &[(PathBuf, u64)],
    exposed: &[PathBuf],
    is_dir: impl Fn(&Path) -> std::io::Result<bool>,
) -> Result<Vec<(PathBuf, u64)>, String> {
    // As in `restrict`: reparenting stays allowed where it gives no right.
    let mut out = vec![(PathBuf::from("/"), ACCESS_FS_REFER)];
    for (path, access) in rules {
        let optional = ["/bin", "/lib", "/lib64", "/sbin"]
            .iter()
            .any(|p| path == Path::new(p));
        let dir = match is_dir(path) {
            Ok(d) => d,
            Err(_) if optional => continue,
            Err(e) => {
                return Err(format!(
                    "cannot add a Landlock rule for {}: {e}",
                    path.display()
                ));
            }
        };
        out.push((
            path.clone(),
            if dir {
                *access
            } else {
                access & FS_FILE_RIGHTS
            },
        ));
    }
    out.extend(exposed.iter().map(|p| (p.clone(), ACCESS_FS_RESOLVE_UNIX)));
    Ok(out)
}

/// Restricts this process and everything it starts to `rules` (from
/// [`native_rules`]); returns the rules it installed, as
/// [`installed_native`] lists them.
///
/// No other file right anywhere, no connection to a Unix socket created
/// outside but at or below `exposed`, no abstract Unix socket of the
/// host. A rule on a file keeps only the rights a file can
/// have. Rules for `/bin`, `/lib`, `/lib64` and `/sbin` are skipped where
/// they do not exist; any other rule that cannot be added fails the call.
/// Requires `no_new_privs` and ABI 9.
///
/// # Errors
/// When the kernel refuses any step; the caller must not run the command.
pub fn restrict_native(
    rules: &[(PathBuf, u64)],
    exposed: &[PathBuf],
) -> Result<Vec<(PathBuf, u64)>, String> {
    let attr = RulesetAttr {
        handled_access_fs: ACCESS_FS_ALL,
        handled_access_net: 0,
        scoped: SCOPE_ABSTRACT_UNIX_SOCKET,
    };
    // SAFETY: as in `create_ruleset`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    let fd = i32::try_from(rc).map_err(|_| "landlock_create_ruleset: bad return".to_owned())?;
    if fd < 0 {
        return Err(format!("landlock_create_ruleset: {}", Errno::last()));
    }
    // SAFETY: the kernel just returned this descriptor to us; nothing else
    // owns it.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    let installed = installed_native(rules, exposed, |p| std::fs::metadata(p).map(|m| m.is_dir()))?;
    for (path, access) in &installed {
        add_rule(&ruleset, path, *access)?;
    }
    // SAFETY: plain syscall on a descriptor we own, flags 0.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(format!("landlock_restrict_self: {}", Errno::last()));
    }
    Ok(installed)
}

// The VMM's rights (docs/sandbox-plan.md 11.1; bn-1svk), as S16's jail
// granted them.
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_SOCK: u64 = 1 << 9;
/// The VMM's program: execute and read.
pub const VMM_EXEC: u64 = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR;
/// The kernel, the images and the VM config: read.
pub const VMM_READ: u64 = FS_READ_FILE | FS_READ_DIR;
/// A device node (`/dev/kvm`, `/dev/net/tun`): read, write and device
/// ioctl. Also a writable image.
pub const VMM_DEVICE: u64 = FS_READ_FILE | FS_WRITE_FILE | FS_IOCTL_DEV;
/// The vsock directory: make, connect to and remove sockets, and list it.
/// No regular file, directory or other node can be made there.
pub const VMM_SOCKETS: u64 = FS_MAKE_SOCK | FS_REMOVE_FILE | FS_READ_DIR | ACCESS_FS_RESOLVE_UNIX;
/// `LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP`
/// (ABI 10).
pub(crate) const ACCESS_NET_UDP: u64 = 0b1100;
/// The ABI that added the UDP rights, and so the least the VMM's jail
/// takes: below it the domain could not refuse UDP (review cr-i38723).
pub const VMM_ABI: u32 = 10;

/// What [`restrict_vmm`] handles: every file system right of ABI 9, TCP
/// and UDP bind and connect or send; abstract Unix sockets and signals
/// scoped.
pub const VMM_HANDLED: (u64, u64, u64) = (
    ACCESS_FS_ALL,
    ACCESS_NET_ALL | ACCESS_NET_UDP,
    SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL,
);

/// Restricts this process and what it runs to `rules` (paths and
/// rights; a file's rule keeps only the rights a file can have), with no
/// TCP or UDP port granted. Returns the ABI it used.
///
/// Requires `no_new_privs` and ABI [`VMM_ABI`] (Linux 7.2).
///
/// # Errors
/// On an older ABI, or when the kernel refuses any step; the caller must
/// not run the VMM.
pub fn restrict_vmm(rules: &[(PathBuf, u64)]) -> Result<u32, String> {
    restrict_vmm_handling(rules, VMM_HANDLED)
}

/// [`restrict_vmm`] with `handled` (file system, network and scope masks)
/// in place of [`VMM_HANDLED`]. Only the jail's test plant of a domain
/// with no network rule passes another (`vmm_jail::Weaken`, bn-35mn).
pub(crate) fn restrict_vmm_handling(
    rules: &[(PathBuf, u64)],
    handled: (u64, u64, u64),
) -> Result<u32, String> {
    let abi = abi().unwrap_or(0);
    if abi < VMM_ABI {
        return Err(format!(
            "the VMM's jail needs Landlock ABI {VMM_ABI} (Linux 7.2), which can refuse UDP; this kernel has {abi}"
        ));
    }
    let (fs, net, scoped) = handled;
    let attr = RulesetAttr {
        handled_access_fs: fs,
        handled_access_net: net,
        scoped,
    };
    // SAFETY: as in `create_ruleset`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    let fd = i32::try_from(rc).map_err(|_| "landlock_create_ruleset: bad return".to_owned())?;
    if fd < 0 {
        return Err(format!("landlock_create_ruleset: {}", Errno::last()));
    }
    // SAFETY: the kernel just returned this descriptor to us; nothing else
    // owns it.
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd) };
    for (path, access) in rules {
        let dir = std::fs::metadata(path)
            .map_err(|e| format!("cannot add a Landlock rule for {}: {e}", path.display()))?
            .is_dir();
        add_rule(
            &ruleset,
            path,
            if dir {
                *access
            } else {
                access & FS_FILE_RIGHTS
            },
        )?;
    }
    // SAFETY: plain syscall on a descriptor we own, flags 0.
    let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0u32) };
    if rc != 0 {
        return Err(format!("landlock_restrict_self: {}", Errno::last()));
    }
    Ok(abi)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forked_tests::{StdLocks, wait_bounded};
    use nix::sys::wait::WaitStatus;
    use nix::unistd::{ForkResult, fork};
    use std::os::fd::RawFd;
    use std::time::Duration;

    /// What a process confined by `deny_all` can still do, as an exit code:
    /// 0 when it uses what it held and is refused everything else.
    ///
    /// It runs in a forked child of the multi-threaded test process, so it
    /// makes system calls and nothing else (bn-3lv9): no allocation, no
    /// lock, no panic. A lock another thread held at the fork, std's stdout
    /// lock among them, is never released in the child. It first closes
    /// every descriptor but the standard ones and the two it was given, so
    /// it holds no other test's socket open.
    fn confined_child(held: RawFd, udp: RawFd) -> i32 {
        close_all_but(held, udp);
        if nix::sys::prctl::set_no_new_privs().is_err() || deny_all_raw().is_err() {
            return 1;
        }
        if opens(c"/etc/hostname", libc::O_RDONLY)
            || opens(c"/", libc::O_RDONLY | libc::O_DIRECTORY)
        {
            return 2;
        }
        // SAFETY: plain system calls; signal 0 only checks permission.
        if unsafe { libc::kill(libc::getppid(), 0) } == 0 {
            return 3;
        }
        // SAFETY (this block and the ones below): system calls on a socket
        // made here or given, with stack addresses and buffers of the exact
        // sizes passed.
        let tcp = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        let to = loopback(9);
        let rc = unsafe { libc::connect(tcp, (&raw const to).cast(), SOCKADDR_IN_LEN) };
        let refused = rc != 0 && Errno::last() == Errno::EACCES;
        unsafe { libc::close(tcp) };
        if tcp < 0 || !refused {
            return 4;
        }
        let tcp = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        let any = loopback(0);
        let bound = unsafe { libc::bind(tcp, (&raw const any).cast(), SOCKADDR_IN_LEN) } == 0;
        unsafe { libc::close(tcp) };
        if tcp < 0 || bound {
            return 5;
        }
        let mut byte = [0u8; 1];
        if !read_one(held, &mut byte) {
            return 6;
        }
        let mut own = loopback(0);
        let mut len = SOCKADDR_IN_LEN;
        let named = unsafe { libc::getsockname(udp, (&raw mut own).cast(), &raw mut len) } == 0;
        let sent = named
            && unsafe {
                libc::sendto(
                    udp,
                    b"x".as_ptr().cast(),
                    1,
                    0,
                    (&raw const own).cast(),
                    len,
                )
            } == 1;
        if !sent || !read_one(udp, &mut byte) {
            return 7;
        }
        0
    }

    /// The size of a `sockaddr_in`, as the socket calls take it.
    #[allow(clippy::cast_possible_truncation)]
    const SOCKADDR_IN_LEN: libc::socklen_t = std::mem::size_of::<libc::sockaddr_in>() as _;

    /// 127.0.0.1 at `port`.
    fn loopback(port: u16) -> libc::sockaddr_in {
        libc::sockaddr_in {
            sin_family: libc::sa_family_t::try_from(libc::AF_INET).unwrap_or_default(),
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(std::net::Ipv4Addr::LOCALHOST).to_be(),
            },
            sin_zero: [0; 8],
        }
    }

    /// Whether `path` opens with `flags`; a descriptor it opens is closed.
    fn opens(path: &std::ffi::CStr, flags: libc::c_int) -> bool {
        // SAFETY: a NUL-terminated path; the descriptor is ours to close.
        let fd = unsafe { libc::open(path.as_ptr(), flags | libc::O_CLOEXEC) };
        if fd >= 0 {
            // SAFETY: as above.
            unsafe { libc::close(fd) };
        }
        fd >= 0
    }

    /// Reads one byte from `fd`, again after `EINTR`.
    fn read_one(fd: RawFd, byte: &mut [u8; 1]) -> bool {
        loop {
            // SAFETY: a one-byte buffer of ours, its size passed.
            let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
            if n == 1 {
                return true;
            }
            if n == 0 || Errno::last() != Errno::EINTR {
                return false;
            }
        }
    }

    /// Closes every descriptor from 3 up but `a` and `b`, with
    /// `close_range(2)` alone.
    fn close_all_but(a: RawFd, b: RawFd) {
        let (lo, hi) = (a.min(b), a.max(b));
        let (Ok(lo), Ok(hi)) = (u32::try_from(lo), u32::try_from(hi)) else {
            return;
        };
        for (first, last) in [
            (3, lo.wrapping_sub(1)),
            (lo + 1, hi.wrapping_sub(1)),
            (hi + 1, u32::MAX),
        ] {
            if first <= last && lo >= 3 {
                // SAFETY: closes descriptors; none of them is used again.
                unsafe { libc::syscall(libc::SYS_close_range, first, last, 0u32) };
            }
        }
    }

    /// The paths `reparenting_child` uses, made before the fork so the child
    /// allocates nothing.
    struct Reparenting {
        exp: [PathBuf; 1],
        a_f: PathBuf,
        a_l: PathBuf,
        a_d: PathBuf,
        b_f: PathBuf,
        b_d: PathBuf,
        host: PathBuf,
        sock: PathBuf,
        exp_s: PathBuf,
        exp_host: PathBuf,
        exp_f: PathBuf,
    }

    impl Reparenting {
        fn in_dir(dir: &Path) -> Self {
            let exp = dir.join("exp");
            Self {
                a_f: dir.join("a/f"),
                a_l: dir.join("a/l"),
                a_d: dir.join("a/d"),
                b_f: dir.join("b/f"),
                b_d: dir.join("b/d"),
                host: dir.join("host"),
                sock: dir.join("host/s"),
                exp_s: exp.join("s"),
                exp_host: exp.join("host"),
                exp_f: exp.join("f"),
                exp: [exp],
            }
        }
    }

    /// What a process confined by `restrict(&[dir/exp])` can do in `dir`,
    /// as an exit code: 0 when renames and links across directories work,
    /// the host socket is refused, and nothing can be moved or linked into
    /// the exposed directory.
    ///
    /// It runs in a forked child of the multi-threaded test process
    /// (bn-3lv9): the paths were made before the fork, the std calls below
    /// are single system calls with their paths on the stack, and only a
    /// refused `restrict` formats (allocates) its error, which glibc's
    /// fork handlers make safe; nothing takes a lock or panics.
    fn reparenting_child(p: &Reparenting) -> i32 {
        if nix::sys::prctl::set_no_new_privs().is_err() || restrict(&p.exp).is_err() {
            return 1;
        }
        if std::fs::rename(&p.a_f, &p.b_f).is_err()
            || std::fs::hard_link(&p.b_f, &p.a_l).is_err()
            || std::fs::rename(&p.a_d, &p.b_d).is_err()
        {
            return 2;
        }
        let refused = |r: std::io::Result<()>| r.err().and_then(|e| e.raw_os_error());
        if refused(std::os::unix::net::UnixStream::connect(&p.sock).map(drop)) != Some(libc::EACCES)
        {
            return 3;
        }
        if refused(std::fs::rename(&p.sock, &p.exp_s)) != Some(libc::EXDEV)
            || refused(std::fs::hard_link(&p.sock, &p.exp_s)) != Some(libc::EXDEV)
            || refused(std::fs::rename(&p.host, &p.exp_host)) != Some(libc::EXDEV)
        {
            return 4;
        }
        if refused(std::fs::rename(&p.b_f, &p.exp_f)) != Some(libc::EXDEV) {
            return 5;
        }
        0
    }

    /// The installed list: `/` with REFER first, a file's directory rights
    /// dropped, a missing optional path left out, a missing other one an
    /// error, the exposed sockets last.
    #[test]
    fn the_installed_rules_are_what_restrict_native_adds() {
        let rules = vec![
            (PathBuf::from("/usr"), READ_EXEC),
            (PathBuf::from("/lib64"), READ_EXEC),
            (PathBuf::from("/granted/file"), READ_EXEC),
        ];
        let sock = vec![PathBuf::from("/run/s.sock")];
        let probe = |p: &Path| match p.to_str() {
            Some("/usr") => Ok(true),
            Some("/granted/file") => Ok(false),
            _ => Err(std::io::Error::from(std::io::ErrorKind::NotFound)),
        };
        let got = installed_native(&rules, &sock, probe).unwrap_or_default();
        assert_eq!(
            got,
            [
                (PathBuf::from("/"), ACCESS_FS_REFER),
                (PathBuf::from("/usr"), READ_EXEC),
                (PathBuf::from("/granted/file"), FS_EXECUTE | FS_READ_FILE),
                (PathBuf::from("/run/s.sock"), ACCESS_FS_RESOLVE_UNIX),
            ]
        );
        let missing = vec![(PathBuf::from("/etc"), READ)];
        assert!(installed_native(&missing, &[], probe).is_err());
    }

    #[test]
    fn restrict_allows_reparenting_except_into_an_exposed_directory() {
        if !resolve_unix_supported() {
            eprintln!("SKIPPED: Landlock ABI {RESOLVE_UNIX_ABI} is not available");
            return;
        }
        let dir = std::env::temp_dir().join(format!("playpen-refer-{}", std::process::id()));
        for d in ["a/d", "b", "host", "exp"] {
            std::fs::create_dir_all(dir.join(d)).unwrap_or_else(|e| panic!("{e}"));
        }
        std::fs::write(dir.join("a/f"), "x").unwrap_or_else(|e| panic!("{e}"));
        let listener = std::os::unix::net::UnixListener::bind(dir.join("host/s"))
            .unwrap_or_else(|e| panic!("{e}"));
        let paths = Reparenting::in_dir(&dir);
        // As in `deny_all_leaves_only_the_descriptors_held`.
        let locks = StdLocks::hold();
        // SAFETY: the child does what `reparenting_child` says and ends
        // with `_exit`; it returns to no test code.
        let status = match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                let code = reparenting_child(&paths);
                // SAFETY: ends the child at once, without unwinding into
                // the test harness.
                unsafe { libc::_exit(code) }
            }
            Ok(ForkResult::Parent { child }) => wait_bounded(child, Duration::from_secs(30)),
            Err(e) => Err(format!("fork: {e}")),
        };
        drop(locks);
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(status, Ok(WaitStatus::Exited(_, 0))), "{status:?}");
    }

    /// The VMM's domain handles TCP everywhere and UDP from ABI 10, and
    /// scopes abstract sockets and signals; its rights make no regular
    /// file, directory or device node anywhere.
    #[test]
    fn the_vmm_domain_handles_the_network_and_grants_no_new_files() {
        // TCP and UDP (LANDLOCK_ACCESS_NET_* bits 0 to 3).
        assert_eq!(
            VMM_HANDLED,
            (
                ACCESS_FS_ALL,
                0b1111,
                SCOPE_ABSTRACT_UNIX_SOCKET | SCOPE_SIGNAL
            )
        );
        assert_eq!(VMM_ABI, 10);
        let make_other = (1 << 7) | (1 << 8) | (1 << 10) | (1 << 12) | FS_MAKE_CHAR | FS_MAKE_BLOCK;
        for rights in [VMM_EXEC, VMM_READ, VMM_DEVICE, VMM_SOCKETS] {
            assert_eq!(rights & make_other, 0, "{:?}", right_names(rights));
            assert_eq!(rights & ACCESS_FS_REFER, 0);
        }
        assert_eq!(VMM_READ & (FS_WRITE_FILE | FS_EXECUTE), 0);
        assert_eq!(VMM_SOCKETS & FS_WRITE_FILE, 0);
    }

    #[test]
    fn the_rights_table_covers_every_bit_once() {
        let all = FS_RIGHTS.iter().fold(0u64, |acc, (bit, _, _)| {
            assert_eq!(acc & bit, 0, "bit {bit:#x} twice");
            acc | bit
        });
        assert_eq!(all, ACCESS_FS_ALL);
    }

    #[test]
    fn a_kernel_without_a_handled_right_is_named() {
        assert_eq!(missing_native_rights(Some(9)), Vec::<&str>::new());
        assert_eq!(missing_native_rights(Some(12)), Vec::<&str>::new());
        assert_eq!(missing_native_rights(Some(5)), ["RESOLVE_UNIX"]);
        assert_eq!(
            missing_native_rights(Some(4)),
            ["IOCTL_DEV", "RESOLVE_UNIX"]
        );
        assert_eq!(
            missing_native_rights(Some(1)),
            ["REFER", "TRUNCATE", "IOCTL_DEV", "RESOLVE_UNIX"]
        );
        assert_eq!(missing_native_rights(None).len(), 17);
    }

    #[test]
    fn the_native_rules_give_each_tree_its_rights() {
        let rules = native_rules(
            Path::new("/home/w"),
            &[PathBuf::from("/opt/rust")],
            Some(Path::new("/src/p")),
        );
        let of = |p: &str| {
            rules
                .iter()
                .find(|(path, _)| path == Path::new(p))
                .map(|(_, a)| *a)
        };
        assert_eq!(of("/usr"), Some(READ_EXEC));
        assert_eq!(of("/opt/rust"), Some(READ_EXEC));
        assert_eq!(of("/etc"), Some(READ));
        assert_eq!(of("/proc"), Some(READ));
        assert_eq!(of("/dev"), Some(DEV));
        assert_eq!(of("/dev/shm"), Some(OWN));
        for own in ["/home/w", "/tmp", "/var/tmp", "/src/p"] {
            assert_eq!(of(own), Some(OWN), "{own}");
        }
        assert_eq!(of("/"), None);
        for (_, access) in &rules {
            assert_eq!(access & ACCESS_FS_RESOLVE_UNIX, 0);
            assert_eq!(access & (FS_MAKE_CHAR | FS_MAKE_BLOCK), 0);
        }
        assert_eq!(OWN & FS_EXECUTE, FS_EXECUTE);
        assert_eq!(READ & (FS_WRITE_FILE | FS_EXECUTE), 0);
    }

    /// The child is forked while another thread holds std's stdout and
    /// stderr locks, as the harness's reporting thread may: a child that
    /// took either lock would never end, and fails here within the bound
    /// instead of hanging the lib suite (bn-3lv9).
    #[test]
    fn deny_all_leaves_only_the_descriptors_held() {
        if !resolve_unix_supported() {
            eprintln!("SKIPPED: Landlock ABI {RESOLVE_UNIX_ABI} is not available");
            return;
        }
        let held = std::fs::File::open("/proc/self/stat").unwrap_or_else(|e| panic!("{e}"));
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let (held_fd, udp_fd) = (held.as_raw_fd(), udp.as_raw_fd());
        let locks = StdLocks::hold();
        // SAFETY: the child makes system calls alone and ends with `_exit`;
        // it returns to no test code (see `confined_child`).
        let status = match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                let code = confined_child(held_fd, udp_fd);
                // SAFETY: ends the child at once, without unwinding into
                // the test harness.
                unsafe { libc::_exit(code) }
            }
            Ok(ForkResult::Parent { child }) => wait_bounded(child, Duration::from_secs(30)),
            Err(e) => Err(format!("fork: {e}")),
        };
        drop(locks);
        assert!(matches!(status, Ok(WaitStatus::Exited(_, 0))), "{status:?}");
        drop((held, udp));
    }
}
