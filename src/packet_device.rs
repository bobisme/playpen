//! Character devices that put packets on a network without a socket
//! (bn-1zpi).
//!
//! A descriptor of one of them, given to the command as a standard stream,
//! belongs to the host's network and reaches it past the run's filter.
//!
//! A tun or tap descriptor, `/dev/vhost-net`, a macvtap or ipvtap queue, a
//! PPP unit or channel, an RDMA verbs, MAD or connection-manager
//! descriptor, a VFIO or UIO device: writes, `ioctl`s and mappings of
//! these move packets (or drive a network device) with no socket send.
//! bn-1bh9's spike wrote one IPv4 packet to a handed-in tun descriptor
//! from a run with no capability, and the host's tun interface received
//! it. Unattached ones are no safer: a tun descriptor can be attached with
//! `TUNSETIFF` to a persistent interface its owner made, with no
//! capability. So a stream is judged by its device alone, whatever its
//! state, its path (another node of the same number, a bind mount) or its
//! open mode (`O_PATH` included, which `fstat` reads too).
//!
//! The device is named by what its driver registered with the kernel:
//! the char regions of `/proc/devices` for its major, and, for the misc
//! major 10, the device of `/proc/misc` with its minor. sysfs is not
//! read, so a device without a sysfs entry is named all the same. The
//! drivers are those `observer::load::DEVICE_FOPS` names for the sensor's
//! backstop (bn-1bh9); a test holds the two lists to each other.
//!
//! The two tables are read only as the kernel's own procfs entries
//! ([`read_proc_table`]): the caller decides the launcher's mount
//! namespace, and a file mounted over `/proc/misc` could name 10:200
//! anything (review th-3mi4d6 of cr-23q8g9).
//!
//! A character device that cannot be named (`/proc/devices` or
//! `/proc/misc` unreadable, or a number neither lists) is refused too: it
//! fails closed. A registered device is listed for as long as it is open,
//! since an open file holds its driver's module, so on a working `/proc`
//! this refuses nothing but packet devices.

use std::os::fd::{AsRawFd as _, BorrowedFd};

/// `/proc/devices`: the char and block regions, by major.
pub const PROC_DEVICES: &str = "/proc/devices";
/// `/proc/misc`: the misc devices, by minor.
pub const PROC_MISC: &str = "/proc/misc";
/// The misc devices' major (`MISC_MAJOR`).
pub const MISC_MAJOR: u32 = 10;

/// Char regions of packet drivers, by the name each registers in
/// `/proc/devices`, with the driver as `DEVICE_FOPS` names it.
pub const PACKET_REGIONS: &[(&str, &str)] = &[
    ("macvtap", "tap"),
    ("ipvtap", "tap"),
    ("vhost-vdpa", "vhost_vdpa"),
    ("ppp", "ppp_generic"),
    ("infiniband_verbs", "ib_uverbs"),
    ("infiniband_mad", "ib_umad"),
    ("vfio", "vfio"),
    ("vfio-dev", "vfio"),
    ("uio", "uio"),
];

/// Misc devices of packet drivers, by the name each registers in
/// `/proc/misc`, with the driver as `DEVICE_FOPS` names it.
pub const PACKET_MISC: &[(&str, &str)] = &[
    ("tun", "tun"),
    ("vhost-net", "vhost_net"),
    ("vhost-vsock", "vhost_vsock"),
    ("rdma_cm", "rdma_ucm"),
    ("vfio", "vfio"),
];

/// What a character device is, by its number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// A packet driver's: `driver` as `DEVICE_FOPS` names it, `registered`
    /// the name the kernel lists it by.
    Packet {
        driver: &'static str,
        registered: String,
    },
    /// A device of another driver, listed as `registered`.
    Other { registered: String },
    /// A device playpen cannot name, and why.
    Unknown(String),
}

/// The names `devices` (the text of `/proc/devices`) lists for the char
/// major `major`.
fn char_regions(devices: &str, major: u32) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_char = false;
    for line in devices.lines() {
        let line = line.trim();
        if line == "Character devices:" {
            in_char = true;
            continue;
        }
        if line.ends_with(':') {
            // "Block devices:", or another section.
            in_char = false;
            continue;
        }
        if !in_char {
            continue;
        }
        let Some((m, name)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        if m.parse::<u32>().is_ok_and(|m| m == major) {
            out.push(name.trim());
        }
    }
    out
}

/// The name `misc` (the text of `/proc/misc`) lists for the misc minor
/// `minor`.
fn misc_name(misc: &str, minor: u32) -> Option<&str> {
    misc.lines().find_map(|line| {
        let (m, name) = line.trim().split_once(char::is_whitespace)?;
        m.parse::<u32>()
            .is_ok_and(|m| m == minor)
            .then(|| name.trim())
    })
}

/// What the character device `major:minor` is, by `devices` and `misc`
/// (the texts of `/proc/devices` and `/proc/misc`).
#[must_use]
pub fn kind_of(major: u32, minor: u32, devices: &str, misc: &str) -> Kind {
    if major == MISC_MAJOR {
        return misc_name(misc, minor).map_or_else(
            || Kind::Unknown(format!("{PROC_MISC} lists no misc device {minor}")),
            |name| {
                let registered = format!("misc device \"{name}\"");
                match PACKET_MISC.iter().find(|(n, _)| *n == name) {
                    Some((_, d)) => Kind::Packet {
                        driver: d,
                        registered,
                    },
                    None => Kind::Other { registered },
                }
            },
        );
    }
    let names = char_regions(devices, major);
    if names.is_empty() {
        return Kind::Unknown(format!("{PROC_DEVICES} lists no char major {major}"));
    }
    // A major can hold regions of several drivers (231: RDMA's MAD and
    // verbs devices); one packet driver's region among them is enough.
    for name in &names {
        if let Some((_, d)) = PACKET_REGIONS.iter().find(|(n, _)| n == name) {
            return Kind::Packet {
                driver: d,
                registered: format!("char region \"{name}\""),
            };
        }
    }
    Kind::Other {
        registered: format!("char region \"{}\"", names.join("\", \"")),
    }
}

/// procfs's root directory's inode number (`PROC_ROOT_INO`).
const PROC_ROOT_INO: u64 = 1;

/// Reads the procfs entry `name` (`"misc"`, `"devices"`) of the kernel's
/// own procfs at `proc`, and nothing that stands in for it.
///
/// The caller decides the launcher's mount namespace, and one who may make
/// namespaces can mount a file of its own over `/proc/misc` that names
/// 10:200 anything (review th-3mi4d6 of cr-23q8g9); a procfs file whose
/// content it writes (`/proc/self/comm`) passes a filesystem check, so a
/// check of the entry's filesystem is not enough. So `proc` must be a
/// procfs root (its filesystem's magic, inode 1), and the entry is opened
/// beneath it with no mount crossed, no link of any kind followed
/// (`openat2` with `RESOLVE_BENEATH`, `RESOLVE_NO_XDEV`,
/// `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_MAGICLINKS`): a mount over the
/// entry fails with `EXDEV`. Every procfs instance lists the kernel's one
/// table, so a procfs of another PID namespace mounted at `/proc` reads
/// the same.
///
/// # Errors
///
/// Saying which check failed.
pub fn read_proc_table(proc: &std::path::Path, name: &str) -> Result<String, String> {
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
    use nix::sys::statfs::{PROC_SUPER_MAGIC, fstatfs};
    use std::io::Read as _;
    let shown = proc.join(name);
    let shown = shown.display();
    let root = nix::fcntl::open(
        proc,
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|e| format!("cannot open {}: {e}", proc.display()))?;
    let fs = fstatfs(&root).map_err(|e| format!("cannot read {}: {e}", proc.display()))?;
    let st =
        nix::sys::stat::fstat(&root).map_err(|e| format!("cannot read {}: {e}", proc.display()))?;
    if fs.filesystem_type() != PROC_SUPER_MAGIC || st.st_ino != PROC_ROOT_INO {
        return Err(format!("{} is not the root of a procfs", proc.display()));
    }
    let fd = openat2(
        &root,
        name,
        OpenHow::new()
            .flags(OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC)
            .resolve(
                ResolveFlag::RESOLVE_BENEATH
                    | ResolveFlag::RESOLVE_NO_XDEV
                    | ResolveFlag::RESOLVE_NO_SYMLINKS
                    | ResolveFlag::RESOLVE_NO_MAGICLINKS,
            ),
    )
    .map_err(|e| {
        if e == nix::errno::Errno::EXDEV {
            format!("{shown} is not procfs's own: something is mounted over it")
        } else {
            format!("cannot open {shown} as procfs's own: {e}")
        }
    })?;
    let fs = fstatfs(&fd).map_err(|e| format!("cannot read {shown}: {e}"))?;
    if fs.filesystem_type() != PROC_SUPER_MAGIC {
        return Err(format!("{shown} is not on procfs"));
    }
    let mut text = String::new();
    std::fs::File::from(fd)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    Ok(text)
}

/// What the character device `rdev` is, read from this host's procfs
/// (by [`read_proc_table`]).
#[must_use]
pub fn kind(rdev: u64) -> Kind {
    kind_in(std::path::Path::new("/proc"), rdev)
}

/// What the character device `rdev` is, read from the procfs at `proc`.
#[must_use]
pub fn kind_in(proc: &std::path::Path, rdev: u64) -> Kind {
    let (major, minor) = (libc::major(rdev), libc::minor(rdev));
    let devices = match read_proc_table(proc, "devices") {
        Ok(t) => t,
        Err(e) => return Kind::Unknown(e),
    };
    let misc = if major == MISC_MAJOR {
        match read_proc_table(proc, "misc") {
            Ok(t) => t,
            Err(e) => return Kind::Unknown(e),
        }
    } else {
        String::new()
    };
    kind_of(major, minor, &devices, &misc)
}

/// Why the character device `rdev`, open as `what`, must not be given to
/// the command, where `path` names it (best effort); `None` when it may.
#[must_use]
pub fn refusal(what: &str, path: &str, rdev: u64, kind: &Kind) -> Option<String> {
    let number = format!("{}:{}", libc::major(rdev), libc::minor(rdev));
    match kind {
        Kind::Other { .. } => None,
        Kind::Packet { driver, registered } => Some(format!(
            "{what} is {path} (character device {number}, {registered} of the packet driver {driver}), through which the command could put packets on the host's network without a socket, outside the filter. Give the command a pipe, a file or a terminal instead (for example add `| cat`, or `< /dev/null`)"
        )),
        Kind::Unknown(why) => Some(format!(
            "{what} is {path} (character device {number}), whose driver playpen cannot name ({why}); it could be a packet device, through which the command could reach the host's network outside the filter, so it is refused. Give the command a pipe, a file or a terminal instead (for example add `| cat`, or `< /dev/null`)"
        )),
    }
}

/// Why the descriptor `fd`, given to the command as `what`, must not be.
///
/// See the module comment. `None` when it is not a character device, or
/// one of another driver. A descriptor `fstat` cannot read is left to the
/// caller.
#[must_use]
pub fn stream_refusal(what: &str, fd: BorrowedFd<'_>) -> Option<String> {
    let st = nix::sys::stat::fstat(fd).ok()?;
    if st.st_mode & libc::S_IFMT != libc::S_IFCHR {
        return None;
    }
    let path = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .map_or_else(|_| "a device".to_owned(), |p| p.display().to_string());
    refusal(what, &path, st.st_rdev, &kind(st.st_rdev))
}

/// Refuses a standard input, output or error of this process that is a
/// packet device, or a character device whose driver cannot be named.
///
/// # Errors
///
/// Naming the stream and the device.
pub fn check_stdio() -> Result<(), String> {
    use std::os::fd::AsFd as _;
    let (i, o, e) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
    for (what, fd) in [
        ("standard input", i.as_fd()),
        ("standard output", o.as_fd()),
        ("standard error", e.as_fd()),
    ] {
        if let Some(why) = stream_refusal(what, fd) {
            return Err(why);
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "packet_device_tests.rs"]
mod tests;
