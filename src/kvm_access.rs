//! Which identity the hostile preview's VMM opens `/dev/kvm` with
//! (docs/sandbox-plan.md 14.18; bn-200y).
//!
//! Firecracker 1.18.0 opens `/dev/kvm` by path and takes no inherited
//! descriptor for it, so the VMM's own identity must be allowed to open
//! the device. Two modes:
//!
//! - [`Mode::Subordinate`]: the VMM runs as a subordinate ID of its own
//!   with no supplementary groups. It is chosen where that ID may open the
//!   device, as where `/dev/kvm` is world-accessible (`0666`, systemd's
//!   default and the reference host's).
//! - [`Mode::CallerMapped`]: the VMM runs with the caller's IDs and groups
//!   in the same jail, without capabilities. It is weaker: its separation
//!   from the caller's files and processes rests on the jail alone (its
//!   mount view, Landlock, PID namespace and filter), not on its identity.
//!   It is used only where the subordinate ID cannot open the device and
//!   the caller accepted it explicitly ([`ACCEPT_WEAKER`]), never where the
//!   request requires a separate identity.
//!
//! [`detect`] reads the device's mode, owner, group and access ACL (the
//! `system.posix_acl_access` attribute), and tries an open as the VMM's
//! subordinate ID, in a user namespace mapped by `newuidmap` and
//! `newgidmap` as a run's is, and as the caller. [`select`] decides from
//! both: the permissions and the open must agree before the subordinate
//! mode is chosen. Everything else is a typed [`Refusal`] that names the
//! cause and the fix. The jail opens the device again under the identity
//! it took, before the VMM runs; a failure there is
//! [`Refusal::AtBoot`] ([`at_boot`]), not a crash.
//!
//! A third mode, the installed service adding an ACL entry for the run's
//! VMM ID, waits for that service (bn-2mgw). Such an entry is already read
//! here, so a device the service opened that way selects the subordinate
//! mode.

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::sys::stat::Mode as FileMode;
use nix::unistd::{ForkResult, Gid, Pid, Uid};
use serde::Serialize;

use crate::vmm_jail::{Identity, JailError};

/// The device.
pub const KVM: &str = "/dev/kvm";

/// The option that accepts the caller-mapped VMM where the subordinate one
/// cannot open the device (the launch, bn-372v, takes it).
pub const ACCEPT_WEAKER: &str = "--accept-weaker-vmm";

/// What the report says of the caller-mapped mode.
pub const WEAKER_LABEL: &str = "weaker: operator identity";

/// What the report says of the subordinate mode.
pub const SEPARATE_LABEL: &str = "separate identity: subordinate ID";

/// `/dev/kvm`'s major and minor number.
const KVM_DEV: (u64, u64) = (10, 232);

/// Read and write, in an ACL entry's or a mode's permission bits.
const RW: u16 = 0o6;

/// One entry of a POSIX access ACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    /// The owner (`user::`).
    UserObj,
    /// A named user (`user:ID:`).
    User(u32),
    /// The owning group (`group::`).
    GroupObj,
    /// A named group (`group:ID:`).
    Group(u32),
    /// The mask (`mask::`): the most any named user or any group entry
    /// grants.
    Mask,
    /// Everyone else (`other::`).
    Other,
}

/// One ACL entry: its tag and its `rwx` bits (4, 2, 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AclEntry {
    /// Whom the entry is for.
    pub tag: Tag,
    /// Its permission bits.
    pub perm: u16,
}

const ACL_VERSION: u32 = 2;
const ACL_UNDEFINED_ID: u32 = u32::MAX;

impl Tag {
    const fn code(self) -> (u16, u32) {
        match self {
            Self::UserObj => (0x01, ACL_UNDEFINED_ID),
            Self::User(id) => (0x02, id),
            Self::GroupObj => (0x04, ACL_UNDEFINED_ID),
            Self::Group(id) => (0x08, id),
            Self::Mask => (0x10, ACL_UNDEFINED_ID),
            Self::Other => (0x20, ACL_UNDEFINED_ID),
        }
    }
}

/// Parses `system.posix_acl_access` as the kernel gives it: a version 2
/// header and 8-byte entries, little-endian.
///
/// # Errors
/// When the value is not that.
pub fn parse_acl(bytes: &[u8]) -> Result<Vec<AclEntry>, String> {
    let (head, rest) = bytes
        .split_first_chunk::<4>()
        .ok_or("the ACL is shorter than its header")?;
    if u32::from_le_bytes(*head) != ACL_VERSION {
        return Err(format!(
            "the ACL has version {}, not {ACL_VERSION}",
            u32::from_le_bytes(*head)
        ));
    }
    if rest.len() % 8 != 0 {
        return Err(format!(
            "the ACL's entries are {} bytes, not a multiple of 8",
            rest.len()
        ));
    }
    rest.as_chunks::<8>()
        .0
        .iter()
        .map(|e| {
            let tag = u16::from_le_bytes([e[0], e[1]]);
            let perm = u16::from_le_bytes([e[2], e[3]]);
            let id = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
            let tag = match tag {
                0x01 => Tag::UserObj,
                0x02 => Tag::User(id),
                0x04 => Tag::GroupObj,
                0x08 => Tag::Group(id),
                0x10 => Tag::Mask,
                0x20 => Tag::Other,
                t => return Err(format!("the ACL has an entry of unknown tag {t:#x}")),
            };
            Ok(AclEntry { tag, perm })
        })
        .collect()
}

/// The value of `system.posix_acl_access` for `entries`.
///
/// [`parse_acl`] reads it back. The entries go in the order the kernel
/// requires: the owner, the named users by ID, the owning group, the named
/// groups by ID, the mask, the others.
#[must_use]
pub fn encode_acl(entries: &[AclEntry]) -> Vec<u8> {
    let mut sorted = entries.to_vec();
    sorted.sort_by_key(|e| e.tag.code());
    let mut out = ACL_VERSION.to_le_bytes().to_vec();
    for e in sorted {
        let (tag, id) = e.tag.code();
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&e.perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

fn rwx(perm: u16) -> String {
    [(4, 'r'), (2, 'w'), (1, 'x')]
        .iter()
        .map(|&(bit, c)| if perm & bit != 0 { c } else { '-' })
        .collect()
}

/// The device as `stat` and its ACL show it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// Its path.
    pub path: PathBuf,
    /// Its permission bits (`0o7777` of `st_mode`). Where it has an ACL,
    /// the group bits are the ACL's mask.
    pub mode: u32,
    /// Its owner.
    pub uid: u32,
    /// Its group.
    pub gid: u32,
    /// Its access ACL, when it has one beyond the mode.
    pub acl: Option<Vec<AclEntry>>,
}

/// Whether one identity may open the device for reading and writing, and
/// which entry decided it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// It may.
    pub rw: bool,
    /// The entry that decided, e.g. `others rw-`.
    pub by: String,
}

impl Device {
    /// Whether `uid` with the groups `gids` (its primary group among them)
    /// may open the device for reading and writing, as the kernel decides
    /// for a process with no capability: the owner's bits, else a named
    /// user's ACL entry under the mask, else the owning group's and the
    /// named groups' entries (any that grants), else the others' bits.
    #[must_use]
    pub fn grants_rw(&self, uid: u32, gids: &[u32]) -> Grant {
        let bits = |shift: u32| u16::try_from((self.mode >> shift) & 0o7).unwrap_or(0);
        let ok = |perm: u16, by: String| Grant {
            rw: perm & RW == RW,
            by: format!("{by} {}", rwx(perm)),
        };
        let Some(acl) = &self.acl else {
            if uid == self.uid {
                return ok(bits(6), format!("its owner {uid}"));
            }
            if gids.contains(&self.gid) {
                return ok(bits(3), format!("its group {}", self.gid));
            }
            return ok(bits(0), "others".into());
        };
        let find = |want: Tag| acl.iter().find(|e| e.tag == want).map(|e| e.perm);
        let mask = find(Tag::Mask).unwrap_or(0o7);
        if uid == self.uid {
            return ok(find(Tag::UserObj).unwrap_or(0), format!("its owner {uid}"));
        }
        if let Some(perm) = find(Tag::User(uid)) {
            return ok(
                perm & mask,
                format!("the ACL entry user:{uid}: under mask {}", rwx(mask)),
            );
        }
        let mut matched = Vec::new();
        for e in acl {
            let hit = match e.tag {
                Tag::GroupObj => gids.contains(&self.gid).then_some(self.gid),
                Tag::Group(g) => gids.contains(&g).then_some(g),
                _ => None,
            };
            if let Some(g) = hit {
                let perm = e.perm & mask;
                if perm & RW == RW {
                    return ok(perm, format!("the ACL's entry for group {g}"));
                }
                matched.push(g);
            }
        }
        if !matched.is_empty() {
            return Grant {
                rw: false,
                by: format!(
                    "the ACL's entries for its groups {matched:?}, none rw- under mask {}",
                    rwx(mask)
                ),
            };
        }
        ok(find(Tag::Other).unwrap_or(0), "others".into())
    }

    /// The device in one phrase: `/dev/kvm 0660 root:kvm (0:78), ACL
    /// user:164999:rw-,mask::rw-`.
    #[must_use]
    pub fn describe(&self) -> String {
        let user = nix::unistd::User::from_uid(Uid::from_raw(self.uid))
            .ok()
            .flatten()
            .map_or_else(|| self.uid.to_string(), |u| u.name);
        let group = nix::unistd::Group::from_gid(Gid::from_raw(self.gid))
            .ok()
            .flatten()
            .map_or_else(|| self.gid.to_string(), |g| g.name);
        let acl = self.acl.as_ref().map_or_else(
            || "no ACL".to_owned(),
            |acl| {
                let named: Vec<String> = acl
                    .iter()
                    .filter_map(|e| match e.tag {
                        Tag::User(id) => Some(format!("user:{id}:{}", rwx(e.perm))),
                        Tag::Group(id) => Some(format!("group:{id}:{}", rwx(e.perm))),
                        Tag::Mask => Some(format!("mask::{}", rwx(e.perm))),
                        _ => None,
                    })
                    .collect();
                format!("ACL {}", named.join(","))
            },
        );
        format!(
            "{} {:04o} {user}:{group} ({}:{}), {acl}",
            self.path.display(),
            self.mode,
            self.uid,
            self.gid
        )
    }
}

/// Reads the device at `path`: a character device of `/dev/kvm`'s number,
/// its mode, owner and group, and its access ACL.
///
/// # Errors
/// When it is missing, not that device, or its ACL cannot be read.
pub fn read_device(path: &Path) -> Result<Device, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        format!(
            "{} cannot be read: {e}; the hostile preview needs KVM",
            path.display()
        )
    })?;
    let rdev = meta.rdev();
    let (major, minor) = (u64::from(libc::major(rdev)), u64::from(libc::minor(rdev)));
    if !meta.file_type().is_char_device() || (major, minor) != KVM_DEV {
        return Err(format!(
            "{} is not the KVM device (character device {}:{})",
            path.display(),
            KVM_DEV.0,
            KVM_DEV.1
        ));
    }
    Ok(Device {
        path: path.to_path_buf(),
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
        acl: read_acl(path)?,
    })
}

fn read_acl(path: &Path) -> Result<Option<Vec<AclEntry>>, String> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let name = c"system.posix_acl_access";
    let mut buf = vec![0u8; 1024];
    // SAFETY: `buf` is writable for its length, the strings are C strings.
    let n = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    if n < 0 {
        return match Errno::last() {
            Errno::ENODATA | Errno::EOPNOTSUPP => Ok(None),
            e => Err(format!("cannot read the ACL of {}: {e}", path.display())),
        };
    }
    buf.truncate(usize::try_from(n).unwrap_or(0));
    parse_acl(&buf)
        .map(Some)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Host IDs: a user ID and every group ID it holds (its primary first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ids {
    /// The user ID.
    pub uid: u32,
    /// The primary group, then the supplementary ones.
    pub gids: Vec<u32>,
}

impl Ids {
    /// This process's IDs.
    ///
    /// # Errors
    /// When the groups cannot be listed.
    pub fn caller() -> Result<Self, String> {
        let mut gids = vec![nix::unistd::getgid().as_raw()];
        for g in nix::unistd::getgroups().map_err(|e| format!("cannot list your groups: {e}"))? {
            if !gids.contains(&g.as_raw()) {
                gids.push(g.as_raw());
            }
        }
        Ok(Self {
            uid: nix::unistd::getuid().as_raw(),
            gids,
        })
    }
}

/// What [`detect`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// The device.
    pub device: Device,
    /// The VMM's subordinate host IDs: one user and one group, no others.
    pub vmm: Ids,
    /// The VMM's open, as its subordinate ID with no other group: the
    /// open's result, or why it could not be tried.
    pub vmm_open: Result<Result<(), Errno>, String>,
    /// The caller's IDs.
    pub operator: Ids,
    /// The caller's own open.
    pub operator_open: Result<(), Errno>,
}

/// The tools that map a user namespace as a run's: `newuidmap` and
/// `newgidmap` (as [`crate::identity::Workload`] finds them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mappers {
    /// `newuidmap`.
    pub newuidmap: PathBuf,
    /// `newgidmap`.
    pub newgidmap: PathBuf,
}

/// Reads the device at `path` and tries to open it, as the VMM's host IDs
/// `vmm` (`uid`, `gid`) and as the caller.
///
/// # Errors
/// When the device cannot be read ([`read_device`]). A failure to try the
/// VMM's open is kept in [`Detection::vmm_open`].
pub fn detect(path: &Path, vmm: (u32, u32), mappers: &Mappers) -> Result<Detection, String> {
    let device = read_device(path)?;
    let operator = Ids::caller()?;
    let operator_open = open(
        path,
        OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOCTTY,
        FileMode::empty(),
    )
    .map(drop);
    let vmm_open = open_as(path, vmm, mappers);
    Ok(Detection {
        device,
        vmm: Ids {
            uid: vmm.0,
            gids: vec![vmm.1],
        },
        vmm_open,
        operator,
        operator_open,
    })
}

/// The ID the probe takes inside its user namespace.
const PROBE_ID: u32 = crate::identity::INNER;

/// Opens `path` for reading and writing as a subordinate VMM would.
///
/// A child, in a user namespace mapping 0 to the caller and [`PROBE_ID`]
/// to `ids`, drops its groups and takes [`PROBE_ID`], then opens. The
/// outer `Err` is a failure to try; the inner result is the open's.
///
/// The caller must be single-threaded.
///
/// # Errors
/// When the child or its mapping could not be made.
pub fn open_as(
    path: &Path,
    ids: (u32, u32),
    mappers: &Mappers,
) -> Result<Result<(), Errno>, String> {
    let fail = |what: &str, e: Errno| format!("cannot try the VMM's open: {what}: {e}");
    let (ready_r, ready_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| fail("pipe", e))?;
    let (go_r, go_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| fail("pipe", e))?;
    let (res_r, res_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| fail("pipe", e))?;
    let child = match crate::sandbox::fork_checked()? {
        ForkResult::Child => {
            drop((ready_r, go_w, res_r));
            write_step(&res_w, probe_child(path, &ready_w, &go_r));
            // SAFETY: leaving the forked child without unwinding.
            unsafe { libc::_exit(0) }
        }
        ForkResult::Parent { child } => child,
    };
    drop((ready_w, go_r, res_w));
    let mapped = map_probe(child, ids, mappers, &ready_r);
    let _ = nix::unistd::write(&go_w, if mapped.is_ok() { b"1" } else { b"0" });
    drop(go_w);
    let msg = read_all(&res_r);
    #[expect(
        clippy::disallowed_methods,
        reason = "the probe, playpen's own fork, which runs no program, has answered or closed its result pipe and exits; its open of the device is not bounded, as the read before this is not (bn-3s38)"
    )]
    while nix::sys::wait::waitpid(child, None) == Err(Errno::EINTR) {}
    mapped?;
    read_step(&msg)
}

fn read_all(fd: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match nix::unistd::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(Errno::EINTR) => {}
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The probe's child: a user namespace, the parent's mapping, then the
/// VMM's identity and the open. Returns the step it ended at and its errno
/// (0 for success); `open` is the last step. It allocates nothing, so the
/// caller may have other threads.
fn probe_child(path: &Path, ready: &OwnedFd, go: &OwnedFd) -> (&'static str, i32) {
    if let Err(e) = nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER) {
        let _ = nix::unistd::write(ready, b"0");
        return ("unshare", e as i32);
    }
    let _ = nix::unistd::write(ready, b"1");
    let mut byte = [0u8];
    loop {
        match nix::unistd::read(go, &mut byte) {
            Ok(1) if byte[0] == b'1' => break,
            Err(Errno::EINTR) => {}
            _ => return ("mapped", 0),
        }
    }
    let id = (Uid::from_raw(PROBE_ID), Gid::from_raw(PROBE_ID));
    if let Err(e) = nix::unistd::setgroups(&[]) {
        return ("setgroups", e as i32);
    }
    if let Err(e) = nix::unistd::setresgid(id.1, id.1, id.1) {
        return ("setresgid", e as i32);
    }
    if let Err(e) = nix::unistd::setresuid(id.0, id.0, id.0) {
        return ("setresuid", e as i32);
    }
    // The ID change from 0 cleared every capability set but the bounding
    // one, which grants nothing by itself.
    match open(
        path,
        OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOCTTY,
        FileMode::empty(),
    ) {
        Ok(fd) => {
            drop(fd);
            ("open", 0)
        }
        Err(e) => ("open", e as i32),
    }
}

/// Writes `STEP ERRNO` to `fd` from a stack buffer.
fn write_step(fd: &OwnedFd, (step, errno): (&'static str, i32)) {
    let mut buf = [0u8; 48];
    let mut n = 0;
    for &b in step.as_bytes().iter().take(32).chain(b" ") {
        buf[n] = b;
        n += 1;
    }
    let mut digits = [0u8; 10];
    let mut d = 0;
    let mut v = errno.unsigned_abs();
    loop {
        digits[d] = b'0' + u8::try_from(v % 10).unwrap_or(0);
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    while d > 0 {
        d -= 1;
        buf[n] = digits[d];
        n += 1;
    }
    let _ = nix::unistd::write(fd, &buf[..n]);
}

/// The parent's reading of [`write_step`]'s line.
fn read_step(msg: &str) -> Result<Result<(), Errno>, String> {
    let fail = |why: &str| Err(format!("cannot try the VMM's open: {why}"));
    let Some((step, errno)) = msg.trim().split_once(' ') else {
        return fail("the child ended without a result");
    };
    let Ok(errno) = errno.parse::<i32>() else {
        return fail(&format!("the child said {msg:?}"));
    };
    match (step, errno) {
        ("open", 0) => Ok(Ok(())),
        ("open", n) => Ok(Err(Errno::from_raw(n))),
        ("mapped", _) => fail("the child was not mapped"),
        (step, n) => fail(&format!("{step}: {}", Errno::from_raw(n))),
    }
}

fn map_probe(
    child: Pid,
    ids: (u32, u32),
    mappers: &Mappers,
    ready: &OwnedFd,
) -> Result<(), String> {
    let mut byte = [0u8];
    loop {
        match nix::unistd::read(ready, &mut byte) {
            Ok(1) if byte[0] == b'1' => break,
            Err(Errno::EINTR) => {}
            _ => {
                return Err(
                    "cannot try the VMM's open: the child could not make a user namespace".into(),
                );
            }
        }
    }
    for (tool, own, id, what) in [
        (
            &mappers.newuidmap,
            nix::unistd::getuid().as_raw(),
            ids.0,
            "user",
        ),
        (
            &mappers.newgidmap,
            nix::unistd::getgid().as_raw(),
            ids.1,
            "group",
        ),
    ] {
        let mut cmd = crate::sandbox::ToolCommand::new(tool);
        cmd.args(crate::identity::map_args(child.as_raw(), own, id));
        // Bounded (bn-3cwg).
        let out = crate::sandbox::run_tool(&cmd, crate::sandbox::tool_wait::MAP).map_err(|e| {
            format!(
                "cannot try the VMM's open: cannot map {what} ID {id}: {} {e}",
                tool.display()
            )
        })?;
        if !out.status.success() {
            return Err(format!(
                "cannot try the VMM's open: cannot map {what} ID {id}: {} {}: {}",
                tool.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }
    Ok(())
}

/// What the run asks of the VMM's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Request {
    /// The caller accepted the caller-mapped VMM ([`ACCEPT_WEAKER`]).
    pub accept_weaker: bool,
    /// The request requires a separate identity (a profile or pass that
    /// does): the caller-mapped VMM is never chosen.
    pub separate_identity_required: bool,
}

/// The VMM's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// A subordinate ID of its own, no groups.
    Subordinate,
    /// The caller's IDs and groups in the same jail; weaker.
    CallerMapped,
}

impl Mode {
    /// Its name in the report and in `doctor`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Subordinate => "subordinate",
            Self::CallerMapped => "caller-mapped",
        }
    }

    /// What the report says of it: [`SEPARATE_LABEL`] or [`WEAKER_LABEL`].
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Subordinate => SEPARATE_LABEL,
            Self::CallerMapped => WEAKER_LABEL,
        }
    }

    /// The jail's identity for it.
    #[must_use]
    pub const fn identity(self) -> Identity {
        match self {
            Self::Subordinate => Identity::Subordinate,
            Self::CallerMapped => Identity::CallerMapped,
        }
    }
}

/// The selected mode, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// The mode.
    pub mode: Mode,
    /// Why, in one sentence.
    pub why: String,
}

/// The report's record of the VMM's `/dev/kvm` access: which mode ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KvmReport {
    /// [`Mode::name`].
    pub mode: Mode,
    /// [`Mode::label`].
    pub label: &'static str,
    /// The device as [`Device::describe`] gave it.
    pub device: String,
    /// [`Choice::why`].
    pub why: String,
}

impl KvmReport {
    /// The record of `choice` on `device`, for a VMM that ran.
    #[must_use]
    pub fn of(choice: &Choice, device: &Device) -> Self {
        Self {
            mode: choice.mode,
            label: choice.mode.label(),
            device: device.describe(),
            why: choice.why.clone(),
        }
    }
}

/// Why no mode was selected, or why the selected one failed at boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The subordinate VMM cannot open the device, and the caller did not
    /// accept the weaker mode.
    SubordinateDenied {
        /// Why it cannot.
        cause: String,
    },
    /// The subordinate VMM cannot open the device, and the request
    /// requires a separate identity.
    SeparateIdentityRequired {
        /// Why it cannot.
        cause: String,
    },
    /// Neither the subordinate VMM nor the caller can open the device.
    NoIdentity {
        /// Why neither can.
        cause: String,
    },
    /// The jail's open of a device, under the identity of the selected
    /// mode, failed before the VMM ran.
    AtBoot {
        /// The selected mode.
        mode: Mode,
        /// The device's path in the VMM's root.
        path: PathBuf,
        /// What the open returned.
        errno: Errno,
    },
}

/// The fix for a host where a subordinate ID cannot open the device.
fn device_fix() -> String {
    format!(
        "make {KVM} mode 0666, as systemd's default rule does (a udev rule KERNEL==\"kvm\", MODE=\"0666\"); \
         or, once playpen's installed service exists, let it add an ACL entry for the VMM's ID (not available yet)"
    )
}

impl Refusal {
    /// What is wrong.
    #[must_use]
    pub fn cause(&self) -> String {
        match self {
            Self::SubordinateDenied { cause }
            | Self::SeparateIdentityRequired { cause }
            | Self::NoIdentity { cause } => cause.clone(),
            Self::AtBoot { mode, path, errno } => format!(
                "the {} VMM could not open {} under its identity at boot: {} ({})",
                mode.name(),
                path.display(),
                errno.desc(),
                errno
            ),
        }
    }

    /// What to do about it.
    #[must_use]
    pub fn fix(&self) -> String {
        match self {
            Self::SubordinateDenied { .. } => format!(
                "{}; or pass {ACCEPT_WEAKER} to run the VMM with your own IDs and groups in the same jail ({WEAKER_LABEL})",
                device_fix()
            ),
            Self::SeparateIdentityRequired { .. } => format!(
                "{}; the request requires a separate identity, so the caller-mapped VMM ({WEAKER_LABEL}) is not offered",
                device_fix()
            ),
            Self::NoIdentity { .. } => {
                format!("{}; or add yourself to the device's group", device_fix())
            }
            Self::AtBoot { mode, .. } => format!(
                "the device's permissions changed after the {} mode was chosen, or something besides them refused the open; run playpen doctor to see what it selects now",
                mode.name()
            ),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}; {}", self.cause(), self.fix())
    }
}

impl std::error::Error for Refusal {}

fn open_text(r: Result<(), Errno>) -> String {
    match r {
        Ok(()) => "opened it".into(),
        Err(e) => format!("got {e} ({})", e.desc()),
    }
}

/// Selects the VMM's mode from what [`detect`] found.
///
/// The subordinate mode needs both the device's permissions and the VMM's open to allow
/// it; the caller-mapped mode needs the request to accept it and not to
/// require a separate identity, and the caller's permissions and open to
/// allow it.
///
/// # Errors
/// The [`Refusal`] that names the cause and the fix.
pub fn select(d: &Detection, req: Request) -> Result<Choice, Refusal> {
    let device = d.device.describe();
    let vmm = d.device.grants_rw(d.vmm.uid, &d.vmm.gids);
    let vmm_open = match &d.vmm_open {
        Ok(r) => open_text(*r),
        Err(why) => format!("could not be tried: {why}"),
    };
    let vmm_ok = vmm.rw && matches!(d.vmm_open, Ok(Ok(())));
    if vmm_ok {
        return Ok(Choice {
            mode: Mode::Subordinate,
            why: format!(
                "{device}: {} grants the VMM's ID {}, and its open as that ID {vmm_open}",
                vmm.by, d.vmm.uid
            ),
        });
    }
    let cause = format!(
        "{device}: for the VMM's subordinate ID {} with no other group, {} {}, and its open as that ID {vmm_open}",
        d.vmm.uid,
        vmm.by,
        if vmm.rw {
            "grants read and write"
        } else {
            "does not grant read and write"
        },
    );
    if req.separate_identity_required {
        return Err(Refusal::SeparateIdentityRequired { cause });
    }
    let op = d.device.grants_rw(d.operator.uid, &d.operator.gids);
    let op_open = open_text(d.operator_open);
    if !(op.rw && d.operator_open.is_ok()) {
        return Err(Refusal::NoIdentity {
            cause: format!(
                "{cause}; for you ({} with groups {:?}), {} {}, and your open {op_open}",
                d.operator.uid,
                d.operator.gids,
                op.by,
                if op.rw {
                    "grants read and write"
                } else {
                    "does not grant read and write"
                },
            ),
        });
    }
    if !req.accept_weaker {
        return Err(Refusal::SubordinateDenied { cause });
    }
    Ok(Choice {
        mode: Mode::CallerMapped,
        why: format!(
            "{cause}; {} grants you ({}) and your open {op_open}, and {ACCEPT_WEAKER} accepted the caller-mapped VMM",
            op.by, d.operator.uid
        ),
    })
}

/// What the jail's failure to start means for the run: a device it could
/// not open under the mode's identity is the typed [`Refusal::AtBoot`];
/// anything else is the jail's error as it was.
///
/// # Errors
/// The jail's error text, when it was not a device's open.
pub fn at_boot(mode: Mode, e: JailError) -> Result<Refusal, String> {
    match e {
        JailError::Device { path, errno } => Ok(Refusal::AtBoot { mode, path, errno }),
        JailError::Jail(why) => Err(why),
    }
}

/// The VMM's host IDs, as the VMM jail's tests take them.
///
/// They are below the top of the caller's subordinate ranges by the native
/// runs' slot count (`tests/vmm_jail.rs`). The launch (bn-372v) allocates
/// them for good.
///
/// # Errors
/// When the caller has no subordinate ranges, or they are too small.
pub fn vmm_ids() -> Result<(u32, u32), String> {
    let ((us, uc), (gs, gc)) = crate::identity::caller_ranges()?;
    let slots = crate::slots::SLOTS;
    if uc <= slots + 1 || gc <= slots + 1 {
        return Err("your subordinate ranges are too small for a VMM's ID".into());
    }
    Ok((us + uc - 1 - slots, gs + gc - 1 - slots))
}

/// `playpen doctor`'s line: the mode a hostile run would select here, with
/// and without [`ACCEPT_WEAKER`], from [`detect`] on [`KVM`]. `Ok` is the
/// detail of a host where some mode is available; `Err` says why none is.
///
/// # Errors
/// As above.
pub fn doctor_line() -> Result<String, String> {
    let ids = vmm_ids().map_err(|e| format!("the VMM's subordinate ID: {e}"))?;
    let w = crate::identity::resolve().map_err(|e| format!("the VMM's subordinate ID: {e}"))?;
    let mappers = Mappers {
        newuidmap: w.newuidmap,
        newgidmap: w.newgidmap,
    };
    let d = detect(Path::new(KVM), ids, &mappers)?;
    match select(&d, Request::default()) {
        Ok(c) => Ok(format!(
            "{} VMM ({}): {}",
            c.mode.name(),
            c.mode.label(),
            c.why
        )),
        Err(refused) => match select(
            &d,
            Request {
                accept_weaker: true,
                ..Request::default()
            },
        ) {
            Ok(c) => Ok(format!(
                "{} VMM only, with {ACCEPT_WEAKER} ({}): {}; without it a run is refused: {}",
                c.mode.name(),
                c.mode.label(),
                c.why,
                refused.fix()
            )),
            Err(none) => Err(none.to_string()),
        },
    }
}

#[cfg(test)]
#[path = "kvm_access_tests.rs"]
mod tests;
