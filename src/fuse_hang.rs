//! A FUSE server that never answers one kind of request, for tests of a
//! program whose start stalls on a filesystem that stops answering
//! (bn-1nil). It speaks the FUSE wire protocol on `/dev/fuse` itself (no
//! libfuse), answers what a `stat`, an `open` and an `execve` ask, and
//! never answers [`Never`]: the caller waits until the server dies, which
//! aborts the connection. Used by the lib tests (in a user and mount
//! namespace of their own) and, by `#[path]`, by the guest tests; std and
//! libc only.

use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::path::Path;

/// The request the server never answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Never {
    /// A name's lookup: a `stat` or `open` of any path below the mount
    /// waits.
    Lookup,
    /// A read: a path can be looked up and opened, but its content never
    /// comes (as `execve` reads a program's header).
    Read,
    /// A permission check: the mount's root can be opened, but entering it
    /// as a working directory waits.
    Access,
    /// The attributes: a `stat` of the mount itself waits.
    Attr,
}

impl Never {
    /// `lookup`, `read`, `access` or `attr`.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "lookup" => Some(Self::Lookup),
            "read" => Some(Self::Read),
            "access" => Some(Self::Access),
            "attr" => Some(Self::Attr),
            _ => None,
        }
    }

    const fn opcode(self) -> u32 {
        match self {
            Self::Lookup => LOOKUP,
            Self::Read => READ,
            Self::Access => ACCESS,
            Self::Attr => GETATTR,
        }
    }
}

// The FUSE wire protocol (include/uapi/linux/fuse.h), as much as this
// server answers.
const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const OPEN: u32 = 14;
const READ: u32 = 15;
const RELEASE: u32 = 18;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const ACCESS: u32 = 34;
const INTERRUPT: u32 = 36;
const BATCH_FORGET: u32 = 42;
/// `sizeof(struct fuse_in_header)`.
const IN_HEADER: usize = 40;

/// `struct fuse_attr` for the root (a directory) or any name in it (an
/// executable file of 4 KiB, root's).
fn attr(node: u64) -> Vec<u8> {
    let (mode, size): (u32, u64) = if node == 1 {
        (0o040_755, 0)
    } else {
        (0o100_755, 4096)
    };
    let mut a = Vec::with_capacity(88);
    a.extend_from_slice(&node.to_ne_bytes()); // ino
    a.extend_from_slice(&size.to_ne_bytes()); // size
    a.extend_from_slice(&8_u64.to_ne_bytes()); // blocks
    a.extend_from_slice(&[0; 24]); // atime, mtime, ctime
    a.extend_from_slice(&[0; 12]); // their nsec
    a.extend_from_slice(&mode.to_ne_bytes());
    a.extend_from_slice(&1_u32.to_ne_bytes()); // nlink
    a.extend_from_slice(&[0; 8]); // uid, gid
    a.extend_from_slice(&0_u32.to_ne_bytes()); // rdev
    a.extend_from_slice(&4096_u32.to_ne_bytes()); // blksize
    a.extend_from_slice(&0_u32.to_ne_bytes()); // flags
    a
}

/// The reply to request `opcode` on node `node`, `None` for one that gets
/// none; `in_body` is the request after its header.
fn reply(opcode: u32, node: u64, in_body: &[u8]) -> Option<(i32, Vec<u8>)> {
    let ne32 = |o: usize| {
        in_body
            .get(o..o + 4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_ne_bytes)
    };
    Some(match opcode {
        FORGET | BATCH_FORGET | INTERRUPT => return None,
        INIT => {
            let mut o = Vec::with_capacity(64);
            o.extend_from_slice(&7_u32.to_ne_bytes()); // major
            o.extend_from_slice(&31_u32.to_ne_bytes()); // minor
            o.extend_from_slice(&ne32(8).to_ne_bytes()); // max_readahead
            o.extend_from_slice(&0_u32.to_ne_bytes()); // flags
            o.extend_from_slice(&1_u16.to_ne_bytes()); // max_background
            o.extend_from_slice(&1_u16.to_ne_bytes()); // congestion_threshold
            o.extend_from_slice(&4096_u32.to_ne_bytes()); // max_write
            o.extend_from_slice(&1_u32.to_ne_bytes()); // time_gran
            o.resize(64, 0);
            (0, o)
        }
        LOOKUP => {
            let mut o = Vec::with_capacity(128);
            o.extend_from_slice(&2_u64.to_ne_bytes()); // nodeid
            o.extend_from_slice(&0_u64.to_ne_bytes()); // generation
            o.extend_from_slice(&3600_u64.to_ne_bytes()); // entry_valid
            o.extend_from_slice(&3600_u64.to_ne_bytes()); // attr_valid
            o.extend_from_slice(&[0; 8]); // their nsec
            o.extend_from_slice(&attr(2));
            (0, o)
        }
        GETATTR => {
            let mut o = Vec::with_capacity(104);
            o.extend_from_slice(&3600_u64.to_ne_bytes()); // attr_valid
            o.extend_from_slice(&[0; 8]); // nsec, dummy
            o.extend_from_slice(&attr(node));
            (0, o)
        }
        OPEN => (0, vec![0; 16]),
        FLUSH | RELEASE => (0, Vec::new()),
        _ => (-libc::ENOSYS, Vec::new()),
    })
}

/// Mounts the server at `at` (`allow_other`, so another user of the
/// mount's namespace can reach it) and serves it until the connection
/// ends; never answers `never`.
///
/// # Panics
/// When `/dev/fuse` cannot be opened or the mount fails.
pub fn serve(at: &Path, never: Never) -> ! {
    let mut dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
        .unwrap_or_else(|e| panic!("open /dev/fuse: {e}"));
    let opts = std::ffi::CString::new(format!(
        "fd={},rootmode=40755,user_id=0,group_id=0,allow_other",
        dev.as_raw_fd()
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let target =
        std::ffi::CString::new(at.as_os_str().as_encoded_bytes()).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: mount(2) with NUL-terminated strings that outlive the call.
    let r = unsafe {
        libc::mount(
            c"fuse-hang".as_ptr(),
            target.as_ptr(),
            c"fuse".as_ptr(),
            0,
            opts.as_ptr().cast(),
        )
    };
    assert!(
        r == 0,
        "mount fuse at {}: {}",
        at.display(),
        std::io::Error::last_os_error()
    );
    let mut buf = vec![0_u8; 1 << 16];
    loop {
        let n = match dev.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
            // ENODEV: unmounted or aborted.
            Err(_) => std::process::exit(0),
        };
        if n < IN_HEADER {
            continue;
        }
        let ne32 = |o: usize| u32::from_ne_bytes(buf[o..o + 4].try_into().unwrap_or([0; 4]));
        let ne64 = |o: usize| u64::from_ne_bytes(buf[o..o + 8].try_into().unwrap_or([0; 8]));
        let opcode = ne32(4);
        let unique = ne64(8);
        let node = ne64(16);
        if opcode == never.opcode() {
            continue;
        }
        let Some((error, body)) = reply(opcode, node, &buf[IN_HEADER..n]) else {
            continue;
        };
        let len = u32::try_from(16 + body.len()).unwrap_or(u32::MAX);
        let mut out = Vec::with_capacity(16 + body.len());
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&error.to_ne_bytes());
        out.extend_from_slice(&unique.to_ne_bytes());
        out.extend_from_slice(&body);
        let _ = dev.write_all(&out);
    }
}

/// Whether `at` is a FUSE mount point in this process's mount namespace.
#[must_use]
pub fn mounted(at: &Path) -> bool {
    let at = at.as_os_str().as_encoded_bytes();
    std::fs::read("/proc/self/mountinfo").is_ok_and(|m| {
        m.split(|&b| b == b'\n').any(|l| {
            let mut f = l.split(|&b| b == b' ');
            f.nth(4) == Some(at) && l.windows(8).any(|w| w == b" - fuse ")
        })
    })
}
