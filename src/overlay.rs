//! `--workspace-overlay DIR` under `--profile native` (plan §7.1, `overlay`;
//! bn-16s): the mount, and the check of whether the kernel can make it.
//!
//! The lower layer is the run's own reflink import of DIR, which P made as
//! the caller ([`crate::workspace`], decision of spike S04): nothing outside
//! the run holds a path into it, so it does not change while it is mounted.
//!
//! The upper and work directories are on a tmpfs of their own with a size
//! and an inode bound ([`Bound`], `--write-max`; review cr-1jbt7k): an
//! unprivileged launcher can bound no host directory (quotas, qgroups and
//! loop images all need root), but it can bound a tmpfs. Stage I makes it
//! in the run's user and mount namespaces and never attaches it anywhere,
//! so no path of the host or of the run reaches it: only the overlay holds
//! it, and it goes with the run's namespaces. Its pages are charged to the
//! memory cgroup of the process that writes them, the command's, so they
//! count against `--memory-max`.
//!
//! Stage I, root of the run's user namespace (the caller's ID) and still
//! holding its capabilities there, makes the overlay with the new mount API
//! (`userxattr`, `nosuid`, `nodev`), detached. With a subordinate ID it then
//! ID-maps that mount as `docs/idmapped-overlay-prototype/idov_oproot.c`
//! does: a user namespace of its own maps 0, the caller's ID in the run's
//! namespace, to [`crate::identity::INNER`], the command's, so the command
//! owns every file of the tree in that view and what it creates is the
//! caller's on disk. Only then is the mount attached at DIR's host path in
//! the root being built: the view without the mapping is never reachable.
//! Linux before 7.3 refuses the mapping (`EINVAL`); [`check_idmap`] asks the
//! kernel before anything is made.

use std::ffi::{CStr, CString};
use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd};

use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::unistd::ForkResult;

// From linux/mount.h.
const FSCONFIG_SET_FLAG: libc::c_uint = 0;
const FSCONFIG_SET_STRING: libc::c_uint = 1;
const FSCONFIG_CMD_CREATE: libc::c_uint = 6;
const FSOPEN_CLOEXEC: libc::c_uint = 1;
const FSMOUNT_CLOEXEC: libc::c_uint = 1;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_uint = 4;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MOUNT_ATTR_IDMAP: u64 = 0x0010_0000;

/// `struct mount_attr`, the first version.
#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

fn fd_of(r: libc::c_long) -> Result<OwnedFd, Errno> {
    if r < 0 {
        return Err(Errno::last());
    }
    let raw = i32::try_from(r).map_err(|_| Errno::EBADF)?;
    // SAFETY: the kernel just returned this descriptor, owned by no one else.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

fn ok_of(r: libc::c_long) -> Result<(), Errno> {
    if r < 0 { Err(Errno::last()) } else { Ok(()) }
}

fn fsopen(fs: &CStr) -> Result<OwnedFd, Errno> {
    // SAFETY: a NUL-terminated name and flags; no memory is written.
    fd_of(unsafe { libc::syscall(libc::SYS_fsopen, fs.as_ptr(), FSOPEN_CLOEXEC) })
}

fn fsconfig(
    fc: &OwnedFd,
    cmd: libc::c_uint,
    key: Option<&CStr>,
    value: Option<&CStr>,
) -> Result<(), Errno> {
    let ptr = |s: Option<&CStr>| s.map_or(std::ptr::null(), CStr::as_ptr);
    // SAFETY: NUL-terminated strings or null, as the command takes them.
    ok_of(unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            fc.as_raw_fd(),
            cmd,
            ptr(key),
            ptr(value),
            0,
        )
    })
}

fn fsmount(fc: &OwnedFd, attrs: u64) -> Result<OwnedFd, Errno> {
    // SAFETY: plain integer arguments.
    fd_of(unsafe { libc::syscall(libc::SYS_fsmount, fc.as_raw_fd(), FSMOUNT_CLOEXEC, attrs) })
}

/// What the filesystem context logged, for a message: the kernel keeps an
/// overlay's reasons for refusing a mount there.
fn logged(fc: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 512];
    for _ in 0..8 {
        match nix::unistd::read(fc, &mut buf) {
            Ok(n) if n > 0 => out.push(String::from_utf8_lossy(&buf[..n]).trim().to_owned()),
            _ => break,
        }
    }
    if out.is_empty() {
        String::new()
    } else {
        format!(" ({})", out.join("; "))
    }
}

/// A detached overlay of `lower`, `upper` and `work` with `userxattr`,
/// `nosuid` and `nodev`.
fn make(lower: &CStr, upper: &CStr, work: &CStr) -> Result<OwnedFd, String> {
    let fc = fsopen(c"overlay").map_err(|e| format!("cannot open an overlay filesystem: {e}"))?;
    for (key, value) in [
        (c"lowerdir", lower),
        (c"upperdir", upper),
        (c"workdir", work),
    ] {
        fsconfig(&fc, FSCONFIG_SET_STRING, Some(key), Some(value)).map_err(|e| {
            format!(
                "cannot give the overlay its {}: {e}{}",
                key.to_string_lossy(),
                logged(&fc)
            )
        })?;
    }
    fsconfig(&fc, FSCONFIG_SET_FLAG, Some(c"userxattr"), None)
        .map_err(|e| format!("cannot ask the overlay for userxattr: {e}{}", logged(&fc)))?;
    fsconfig(&fc, FSCONFIG_CMD_CREATE, None, None)
        .map_err(|e| format!("cannot create the overlay: {e}{}", logged(&fc)))?;
    fsmount(&fc, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV)
        .map_err(|e| format!("cannot mount the overlay: {e}{}", logged(&fc)))
}

/// A user namespace, child of this one, that maps its ID 0 (user and group)
/// to `outer` here and nothing else: the mapping of an ID-mapped view. A
/// child makes it and waits while this process writes its maps; this
/// process must hold `CAP_SETUID` and `CAP_SETGID` here, or `outer` must be
/// its own ID.
fn idmap_userns(outer: u32) -> Result<OwnedFd, String> {
    let (ready_r, ready_w) =
        nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    let (go_r, go_w) = nix::unistd::pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    // SAFETY: the child makes system calls only and leaves with `_exit`.
    match unsafe { nix::unistd::fork() }.map_err(|e| format!("fork: {e}"))? {
        ForkResult::Child => {
            drop((ready_r, go_w));
            // SAFETY: plain system calls on this process.
            let made = unsafe {
                libc::unshare(libc::CLONE_NEWUSER) == 0
                    && libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) == 0
            };
            let _ = nix::unistd::write(&ready_w, &[u8::from(made)]);
            let mut b = [0u8];
            let _ = nix::unistd::read(&go_r, &mut b);
            // SAFETY: leaving the forked child without unwinding.
            unsafe { libc::_exit(0) }
        }
        ForkResult::Parent { child } => {
            drop((ready_w, go_r));
            let made = (|| {
                let mut b = [0u8];
                loop {
                    match nix::unistd::read(&ready_r, &mut b) {
                        Ok(1) if b[0] == 1 => break,
                        Err(Errno::EINTR) => {}
                        _ => {
                            return Err(
                                "cannot create the user namespace of the ID mapping".to_owned()
                            );
                        }
                    }
                }
                let map = format!("0 {outer} 1\n");
                for f in ["uid_map", "gid_map"] {
                    let path = format!("/proc/{child}/{f}");
                    std::fs::write(&path, &map)
                        .map_err(|e| format!("cannot write the ID mapping's {f}: {e}"))?;
                }
                nix::fcntl::open(
                    format!("/proc/{child}/ns/user").as_str(),
                    OFlag::O_RDONLY | OFlag::O_CLOEXEC,
                    nix::sys::stat::Mode::empty(),
                )
                .map_err(|e| format!("cannot open the ID mapping's user namespace: {e}"))
            })();
            drop(go_w);
            #[expect(
                clippy::disallowed_methods,
                reason = "the ID-mapping child, playpen's own fork, which runs no program, leaves once go_w closes"
            )]
            while nix::sys::wait::waitpid(child, None) == Err(Errno::EINTR) {}
            made
        }
    }
}

/// ID-maps the detached mount `mnt` with the namespace `userns`.
fn idmap(mnt: &OwnedFd, userns: &OwnedFd) -> Result<(), Errno> {
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_IDMAP | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
        attr_clr: 0,
        propagation: 0,
        userns_fd: u64::try_from(userns.as_raw_fd()).map_err(|_| Errno::EBADF)?,
    };
    // SAFETY: `attr` outlives the call, and its size is passed with it.
    ok_of(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            mnt.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            &raw const attr,
            std::mem::size_of::<MountAttr>(),
        )
    })
}

/// The refusal when the kernel cannot ID-map an overlay.
#[must_use]
pub fn refusal(e: Errno) -> String {
    format!(
        "--workspace-overlay with the command under a subordinate ID needs a kernel that can ID-map an overlay (Linux 7.3 or later), so that the command can read and change the tree as its own; this one cannot (mount_setattr: {e}); use --workspace-copy, or --identity caller to run the command as you"
    )
}

/// The overlay's upper directory on its tmpfs.
const UPPER: &str = "upper";
/// The overlay's work directory on its tmpfs.
const WORK: &str = "work";

/// Bytes of the upper's bound for each inode it may have: one inode per page.
///
/// A file with data takes at least a page of the byte bound, so the
/// inode bound stops only names without data (empty files, directories,
/// links), and the kernel memory each inode costs (about 1 KiB, outside
/// `size=`, charged to the command's memory cgroup) stays near a quarter
/// of the byte bound.
pub const BYTES_PER_INODE: u64 = 4096;
/// The fewest inodes the upper gets, for a small byte bound.
pub const MIN_INODES: u64 = 1024;

/// The bound of the overlay's upper tmpfs: `size=` and `nr_inodes=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// Bytes of file data, rounded up by the kernel to whole pages.
    pub bytes: u64,
    /// Inodes: files, directories, links and the overlay's own.
    pub inodes: u64,
}

impl Bound {
    /// The bound for `bytes`, with [`BYTES_PER_INODE`] and [`MIN_INODES`].
    ///
    /// # Errors
    /// For zero, which would leave the command nothing to write.
    pub fn of(bytes: u64) -> Result<Self, String> {
        if bytes == 0 {
            return Err(
                "--write-max: a size of zero would leave the command nothing to write".into(),
            );
        }
        Ok(Self {
            bytes,
            inodes: (bytes / BYTES_PER_INODE).max(MIN_INODES),
        })
    }
}

/// The upper's tmpfs, detached, with `upper` and `work` made in it; the
/// upper's root takes the owner, mode and times of the lower's top.
fn make_upper(bound: Bound, lower: &OwnedFd) -> Result<OwnedFd, String> {
    let fc =
        fsopen(c"tmpfs").map_err(|e| format!("cannot open a tmpfs for the upper layer: {e}"))?;
    let size = CString::new(bound.bytes.to_string()).map_err(|e| e.to_string())?;
    let inodes = CString::new(bound.inodes.to_string()).map_err(|e| e.to_string())?;
    for (key, value) in [
        (c"size", size.as_c_str()),
        (c"nr_inodes", inodes.as_c_str()),
        (c"mode", c"0700"),
    ] {
        fsconfig(&fc, FSCONFIG_SET_STRING, Some(key), Some(value)).map_err(|e| {
            format!(
                "cannot give the upper layer's tmpfs its {}: {e}{}",
                key.to_string_lossy(),
                logged(&fc)
            )
        })?;
    }
    fsconfig(&fc, FSCONFIG_CMD_CREATE, None, None)
        .map_err(|e| format!("cannot create the upper layer's tmpfs: {e}{}", logged(&fc)))?;
    let tmp = fsmount(&fc, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV)
        .map_err(|e| format!("cannot mount the upper layer's tmpfs: {e}{}", logged(&fc)))?;
    let top =
        nix::sys::stat::fstat(lower).map_err(|e| format!("cannot stat the lower layer: {e}"))?;
    for name in [UPPER, WORK] {
        nix::sys::stat::mkdirat(&tmp, name, nix::sys::stat::Mode::from_bits_truncate(0o700))
            .map_err(|e| format!("cannot make the overlay's {name} directory: {e}"))?;
    }
    let upper = nix::fcntl::openat(
        &tmp,
        UPPER,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|e| format!("cannot open the overlay's upper directory: {e}"))?;
    // The overlay's root takes the upper directory's owner, mode and times:
    // the lower's (the caller's import, or the copy given to the command).
    nix::unistd::fchown(
        &upper,
        Some(nix::unistd::Uid::from_raw(top.st_uid)),
        Some(nix::unistd::Gid::from_raw(top.st_gid)),
    )
    .map_err(|e| format!("cannot give the upper directory the lower's owner: {e}"))?;
    nix::sys::stat::fchmod(
        &upper,
        nix::sys::stat::Mode::from_bits_truncate(top.st_mode & 0o7777),
    )
    .map_err(|e| format!("cannot set the upper directory's mode: {e}"))?;
    let at = |s: i64, ns: i64| nix::sys::time::TimeSpec::new(s, ns);
    nix::sys::stat::futimens(
        &upper,
        &at(top.st_atime, top.st_atime_nsec),
        &at(top.st_mtime, top.st_mtime_nsec),
    )
    .map_err(|e| format!("cannot set the upper directory's times: {e}"))?;
    let st = nix::sys::stat::fstat(&upper)
        .map_err(|e| format!("cannot stat the upper directory: {e}"))?;
    if (st.st_uid, st.st_gid) != (top.st_uid, top.st_gid) {
        return Err(format!(
            "the overlay's upper directory is owned by {}:{}, not by the lower's {}:{}",
            st.st_uid, st.st_gid, top.st_uid, top.st_gid
        ));
    }
    Ok(tmp)
}

/// Mounts an overlay of the directory `lower` at `target`, in stage I.
///
/// It is the workspace of `--workspace-overlay` (lower: the run's reflink import)
/// or of `--workspace-copy` (lower: the run's copy, given to the command's
/// ID; bn-2z7).
///
/// The upper and work directories are on a tmpfs bounded by `bound`, made
/// here; the overlay's root takes `lower`'s owner, mode and times. With
/// `view_as`, the mount is ID-mapped first so that the caller's files
/// appear owned by that ID of the run's namespace. Messages begin with
/// `flag`, the workspace's option.
///
/// # Errors
/// With the step that failed; the mount is never attached then.
pub fn mount_workspace(
    lower: &OwnedFd,
    target: &str,
    view_as: Option<u32>,
    bound: Bound,
    flag: &str,
) -> Result<(), String> {
    let path = |fd: &OwnedFd, name: &str| {
        CString::new(format!("/proc/self/fd/{}{name}", fd.as_raw_fd()))
            .map_err(|e| format!("{flag}: {e}"))
    };
    let tmp = make_upper(bound, lower).map_err(|e| format!("{flag}: {e}"))?;
    let mnt = make(
        &path(lower, "")?,
        &path(&tmp, &format!("/{UPPER}"))?,
        &path(&tmp, &format!("/{WORK}"))?,
    )
    .map_err(|e| format!("{flag}: {e}"))?;
    drop(tmp);
    if let Some(id) = view_as {
        let ns = idmap_userns(id).map_err(|e| format!("{flag}: {e}"))?;
        idmap(&mnt, &ns).map_err(|e| match e {
            Errno::EINVAL => refusal(e),
            _ => format!("{flag}: cannot ID-map the overlay for the command: {e}"),
        })?;
    }
    let target = CString::new(target).map_err(|e| format!("{flag}: {e}"))?;
    // SAFETY: NUL-terminated paths and plain flags.
    ok_of(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            mnt.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_FDCWD,
            target.as_ptr(),
            MOVE_MOUNT_F_EMPTY_PATH,
        )
    })
    .map_err(|e| format!("{flag}: cannot attach the overlay: {e}"))
}

/// `playpen probe overlay-idmap`: whether this kernel ID-maps an overlay.
///
/// The overlay is one an unprivileged user mounted in a user namespace of
/// its own, on a tmpfs. Run in a process of its own, which it leaves in new
/// namespaces. One line: `ok`, `refused N` (the mapping was refused with error number
/// N), or `error WHY` (the check could not be made).
#[must_use]
pub fn probe_idmap() -> String {
    match probe() {
        Ok(()) => "ok".into(),
        Err(Ok(e)) => format!("refused {}", e as i32),
        Err(Err(why)) => format!("error {why}"),
    }
}

fn probe() -> Result<(), Result<Errno, String>> {
    let failed = |what: &str| {
        let what = what.to_owned();
        move |e: &dyn std::fmt::Display| Err(format!("{what}: {e}"))
    };
    let (uid, gid) = (nix::unistd::getuid(), nix::unistd::getgid());
    nix::sched::unshare(
        nix::sched::CloneFlags::CLONE_NEWUSER | nix::sched::CloneFlags::CLONE_NEWNS,
    )
    .map_err(|e| failed("unshare")(&e))?;
    for (path, text) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("0 {uid} 1")),
        ("/proc/self/gid_map", format!("0 {gid} 1")),
    ] {
        std::fs::write(path, text).map_err(|e| failed(&format!("write {path}"))(&e))?;
    }
    let tmp = fsopen(c"tmpfs")
        .and_then(|fc| {
            fsconfig(&fc, FSCONFIG_CMD_CREATE, None, None)?;
            fsmount(&fc, 0)
        })
        .map_err(|e| failed("mount a tmpfs")(&e))?;
    for name in ["l", "u", "w"] {
        nix::sys::stat::mkdirat(&tmp, name, nix::sys::stat::Mode::from_bits_truncate(0o755))
            .map_err(|e| failed("mkdir")(&e))?;
    }
    let at = |n: &str| {
        CString::new(format!("/proc/self/fd/{}/{n}", tmp.as_raw_fd()))
            .map_err(|e| failed("path")(&e))
    };
    let mnt = make(&at("l")?, &at("u")?, &at("w")?).map_err(Err)?;
    let ns = idmap_userns(0).map_err(Err)?;
    idmap(&mnt, &ns).map_err(|e| {
        if e == Errno::EINVAL {
            Ok(e)
        } else {
            Err(format!("mount_setattr: {e}"))
        }
    })
}

/// Asks a process of its own ([`probe_idmap`], this binary's hidden `probe
/// overlay-idmap`) whether this kernel can ID-map an overlay, for a run
/// whose command has a subordinate ID.
///
/// # Errors
/// The refusal naming `--workspace-copy` when it cannot, or why it could
/// not be asked.
pub fn check_idmap() -> Result<(), String> {
    check_idmap_with(std::path::Path::new("/proc/self/exe"))
}

/// [`check_idmap`], asking `exe` (this playpen but in tests), within
/// [`crate::sandbox::tool_wait::OVERLAY_PROBE`] (bn-3cwg).
fn check_idmap_with(exe: &std::path::Path) -> Result<(), String> {
    let mut cmd = crate::sandbox::ToolCommand::new(exe);
    cmd.args(["probe", "overlay-idmap"]);
    // Bounded (bn-3cwg): the probe mounts, and can block on a filesystem.
    let out = crate::sandbox::run_tool(&cmd, crate::sandbox::tool_wait::OVERLAY_PROBE)
        .map_err(|e| unknown(&format!("the check (playpen probe overlay-idmap) {e}")))?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.trim();
    match line.split_once(' ').unwrap_or((line, "")) {
        ("ok", _) if out.status.success() => Ok(()),
        ("refused", n) => Err(refusal(Errno::from_raw(n.parse().unwrap_or(libc::EINVAL)))),
        ("error", why) => Err(unknown(why)),
        _ => Err(unknown(&format!(
            "the check said {line:?} ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}

fn unknown(why: &str) -> String {
    format!(
        "--workspace-overlay: cannot tell whether this kernel can ID-map an overlay for the command's subordinate ID ({why}); use --workspace-copy, or --identity caller to run the command as you"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-3cwg: a check that does not answer (it mounts, and can block on
    /// a filesystem) costs [`crate::sandbox::tool_wait::OVERLAY_PROBE`], is
    /// killed, and is named in the refusal.
    #[test]
    fn an_idmap_check_that_does_not_answer_is_killed_at_its_bound_and_named() {
        let dir = std::env::temp_dir().join(format!("bn3cwg-overlay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let exe = dir.join("playpen");
        crate::sandbox::tests::write_script(&exe, "exec sleep 600");
        let started = std::time::Instant::now();
        let e = check_idmap_with(&exe).err().unwrap_or_default();
        let took = started.elapsed();
        let bound = crate::sandbox::tool_wait::OVERLAY_PROBE;
        assert!(
            took >= bound && took < bound + std::time::Duration::from_secs(3),
            "{took:?}"
        );
        assert!(
            e.contains(
                "(the check (playpen probe overlay-idmap) did not finish in time and was killed)"
            ),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_upper_bound_gives_an_inode_per_page_with_a_floor_and_refuses_zero() {
        assert_eq!(
            Bound::of(64 << 20),
            Ok(Bound {
                bytes: 64 << 20,
                inodes: 16384
            })
        );
        assert_eq!(Bound::of(8 << 30).map(|b| b.inodes), Ok(2 << 20));
        assert_eq!(Bound::of(1 << 20).map(|b| b.inodes), Ok(MIN_INODES));
        assert_eq!(Bound::of(1).map(|b| b.inodes), Ok(MIN_INODES));
        assert!(Bound::of(0).is_err_and(|e| e.starts_with("--write-max")));
    }
}
