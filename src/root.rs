//! The private root of `--profile native` (docs/sandbox-plan.md, section
//! 7.1; bn-2hv).
//!
//! Stage I, as root of C's user namespace and in its own mount namespace,
//! builds a small tree on a tmpfs and enters it with `pivot_root`. Nothing of
//! the host is in it unless it is listed here:
//!
//! - `/usr` read-only, and `bin`, `lib`, `lib64` and `sbin` as the host has
//!   them: the same links on a merged-`/usr` host, read-only binds otherwise;
//! - `/etc` with only the files Playpen writes: `passwd` and `group` naming
//!   the command's user, the resolver files of the DNS stub, and, where the
//!   host has `/etc/alternatives`, the symbolic links in it, made again with
//!   the same targets ([`copy_alternatives`]; bn-10hk);
//! - `/dev` on a tmpfs, with five device nodes bound from the host (a user
//!   namespace cannot make device nodes), the `fd` links and `/dev/shm`;
//!   with a private terminal, also `/dev/tty` and that one terminal at its
//!   host path in `/dev/pts` (bn-h8l), and no `/dev/ptmx`;
//! - a new `/proc` of the run's PID namespace;
//! - `/tmp`, `/var/tmp` and the command's home, each its own tmpfs,
//!   so what the command writes there stays off the root tmpfs. tmpfs pages
//!   are charged to the writer's memory cgroup;
//! - where the command's subordinate ID could not run this playpen's
//!   executable and the root shows it, a copy of it at its path, mode
//!   0555 ([`crate::grants::own_copy`]; bn-2y72).
//!
//! The home is at the caller's own home path ([`home_for`]; bn-vsa), so
//! toolchains granted later at their host paths beneath it are found the
//! usual way without per-tool variables. It is an empty private directory:
//! nothing of the caller's home is in it.
//!
//! The prototype of section 14.5 ran a Rust build, a Python suite and a bun
//! suite on this set: add an entry only for a named need.

use std::fs;
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt as _;

use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sys::statvfs::{FsFlags, statvfs};

/// The command's home when the caller's cannot be used ([`home_for`]).
pub const FALLBACK_HOME: &str = "/home/user";

/// Top directories of the root that a home may not lie in: they are built
/// or mounted over by [`enter`], or brought in from the host, and `.old`,
/// where the host's root is detached.
const RESERVED: [&str; 11] = [
    "usr", "etc", "dev", "proc", "tmp", "var", "bin", "lib", "lib64", "sbin", ".old",
];

/// The command's home inside: the caller's `HOME`, or [`FALLBACK_HOME`].
///
/// The caller's is used when it is an absolute, plain path (no `.` or `..`,
/// valid UTF-8 without `:` or a newline, so it fits a `passwd` line) outside
/// the root's own top directories.
#[must_use]
pub fn home_for(caller: Option<&std::ffi::OsStr>) -> std::path::PathBuf {
    use std::path::{Component, Path};
    let usable = caller.and_then(std::ffi::OsStr::to_str).filter(|h| {
        let p = Path::new(h);
        let mut parts = p.components();
        let rooted = parts.next() == Some(Component::RootDir);
        let rest: Vec<Component<'_>> = parts.collect();
        rooted
            && !rest.is_empty()
            && rest.iter().all(|c| matches!(c, Component::Normal(_)))
            && !h.contains([':', '\n'])
            && !h.contains("//")
            && !h.split('/').any(|seg| seg == "." || seg == "..")
            && !rest.first().is_some_and(|c| {
                RESERVED
                    .iter()
                    .any(|r| c.as_os_str() == std::ffi::OsStr::new(r))
            })
    });
    std::path::PathBuf::from(usable.map_or(FALLBACK_HOME, |h| h.trim_end_matches('/')))
}

/// The `passwd` the command sees: its own user with `home`, root of the
/// namespace, and the overflow ID that unmapped owners show as.
#[must_use]
pub fn passwd(home: &str) -> String {
    format!(
        "root:x:0:0:root:/:/usr/bin/sh\nuser:x:1000:1000:sandboxed command:{home}:/usr/bin/sh\nnobody:x:65534:65534:unmapped:/:/usr/bin/nologin\n"
    )
}

/// The `group` the command sees, as [`passwd`].
pub const GROUP: &str = "root:x:0:\nuser:x:1000:\nnobody:x:65534:\n";

/// Device nodes bound from the host into `/dev`.
pub const DEVICES: [&str; 5] = ["null", "zero", "full", "random", "urandom"];

/// Where the new root is built before `pivot_root`: a directory every host
/// has, covered only in this mount namespace.
const BUILD: &str = "/tmp";

/// What goes into `/etc` besides `passwd` and `group`.
pub struct EtcFiles<'a> {
    /// `/etc/hosts`.
    pub hosts: &'a str,
    /// `/etc/resolv.conf`.
    pub resolv: &'a str,
    /// `/etc/nsswitch.conf`, when the host has one.
    pub nsswitch: Option<&'a str>,
}

/// The entries of `/` inside, sorted: what a test compares `ls -A /` with.
/// `top` lists which of `bin`, `lib`, `lib64` and `sbin` the host has;
/// `home` is the command's home, whose first component is an entry too.
#[must_use]
pub fn expected_entries(top: &[&str], home: &std::path::Path) -> Vec<String> {
    let first = home
        .components()
        .nth(1)
        .map(|c| c.as_os_str().to_string_lossy().into_owned());
    let mut out: Vec<String> = ["dev", "etc", "proc", "tmp", "usr", "var"]
        .iter()
        .chain(top)
        .map(|s| (*s).to_owned())
        .chain(first)
        .collect();
    out.sort();
    out.dedup();
    out
}

fn err(what: &str, e: impl std::fmt::Display) -> String {
    format!("cannot build the private root: {what}: {e}")
}

fn tmpfs(target: &str, options: &str) -> Result<(), String> {
    mount(
        Some("tmpfs"),
        target,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(options),
    )
    .map_err(|e| err(&format!("tmpfs on {target}"), e))
}

/// The flags a bind remount must keep: in a user namespace the kernel
/// refuses to clear the ones the original mount was locked with.
pub(crate) fn kept_flags(path: &str) -> Result<MsFlags, String> {
    // The kernel's ST_* bits from statfs(2). nix leaves ST_RELATIME out
    // for musl and drops bits it does not name, so read them raw.
    const ST_NOSUID: libc::c_ulong = 0x2;
    const ST_NODEV: libc::c_ulong = 0x4;
    const ST_NOEXEC: libc::c_ulong = 0x8;
    const ST_NOATIME: libc::c_ulong = 0x400;
    const ST_NODIRATIME: libc::c_ulong = 0x800;
    const ST_RELATIME: libc::c_ulong = 0x1000;
    let c = std::ffi::CString::new(path).map_err(|e| err(&format!("statvfs {path}"), e))?;
    let mut buf = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c` is a valid C string and `buf` has room for one statvfs.
    if unsafe { libc::statvfs(c.as_ptr(), buf.as_mut_ptr()) } != 0 {
        return Err(err(&format!("statvfs {path}"), Errno::last()));
    }
    // SAFETY: statvfs succeeded and filled the whole value.
    let f = unsafe { buf.assume_init() }.f_flag;
    let mut out = MsFlags::empty();
    for (st, ms) in [
        (ST_NOSUID, MsFlags::MS_NOSUID),
        (ST_NODEV, MsFlags::MS_NODEV),
        (ST_NOEXEC, MsFlags::MS_NOEXEC),
        (ST_NOATIME, MsFlags::MS_NOATIME),
        (ST_NODIRATIME, MsFlags::MS_NODIRATIME),
        (ST_RELATIME, MsFlags::MS_RELATIME),
    ] {
        if f & st != 0 {
            out |= ms;
        }
    }
    Ok(out)
}

/// The mount points strictly below `dir` in a `mountinfo` text, with the
/// kernel's octal escapes (`\040` for a space) decoded.
#[must_use]
pub fn mounts_below(mountinfo: &str, dir: &str) -> Vec<String> {
    let dir = dir.trim_end_matches('/');
    mountinfo
        .lines()
        .filter_map(|l| l.split(' ').nth(4))
        .map(unescape)
        .filter(|m| {
            m.len() > dir.len() + 1 && m.starts_with(dir) && m.as_bytes()[dir.len()] == b'/'
        })
        .collect()
}

fn unescape(field: &str) -> String {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = b
            .get(i + 1..i + 4)
            .filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match (b[i], octal) {
            (b'\\', Some(d)) => {
                out.push((d[0] - b'0') * 64 + (d[1] - b'0') * 8 + (d[2] - b'0'));
                i += 4;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Binds `source` onto `target` read-only, without setuid programs or
/// device nodes, and checks the result.
///
/// Refuses a `source` with mounts below it: a bind remount changes only the
/// top mount, so they would come in with their own flags, writable perhaps.
fn bind_ro(source: &str, target: &str) -> Result<(), String> {
    bind_ro_from(source, source, target)
}

/// [`bind_ro`] from `from` (a `/proc/self/fd` path, say) of what is at
/// `source` in the host's view, which the submount check reads.
fn bind_ro_from(source: &str, from: &str, target: &str) -> Result<(), String> {
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|e| err("read /proc/self/mountinfo", e))?;
    let below = mounts_below(&mountinfo, source);
    if !below.is_empty() {
        return Err(format!(
            "--profile native brings in the host's {source} read-only, and {source} has mounts below it ({}) that a read-only bind would not cover",
            below.join(", ")
        ));
    }
    mount(
        Some(from),
        target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|e| err(&format!("bind {source}"), e))?;
    let flags = MsFlags::MS_BIND
        | MsFlags::MS_REMOUNT
        | MsFlags::MS_RDONLY
        | MsFlags::MS_NOSUID
        | MsFlags::MS_NODEV
        | kept_flags(target)?;
    mount(None::<&str>, target, None::<&str>, flags, None::<&str>)
        .map_err(|e| err(&format!("read-only remount of {target}"), e))?;
    let got = statvfs(target)
        .map_err(|e| err(&format!("statvfs {target}"), e))?
        .flags();
    let need = FsFlags::ST_RDONLY | FsFlags::ST_NOSUID | FsFlags::ST_NODEV;
    if got.contains(need) {
        Ok(())
    } else {
        Err(err(
            &format!("{target} is not read-only, nosuid and nodev after its remount"),
            format!("{got:?}"),
        ))
    }
}

fn write(path: &str, contents: &str, mode: u32) -> Result<(), String> {
    fs::write(path, contents).map_err(|e| err(&format!("write {path}"), e))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| err(&format!("chmod {path}"), e))
}

fn mkdir(path: &str, mode: u32) -> Result<(), String> {
    fs::create_dir(path).map_err(|e| err(&format!("mkdir {path}"), e))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| err(&format!("chmod {path}"), e))
}

/// The `--ro` grants ([`crate::grants`]): canonical host paths, shallowest
/// first, and the files in them to show as readable copies.
pub struct Grants<'a> {
    /// The granted objects.
    pub paths: &'a [crate::grants::Object],
    /// Files in them the command's ID could not read.
    pub substitutes: &'a [crate::grants::Object],
    /// With `--pass-broker`: the host directory of the run's broker
    /// socket, bound read-only at [`crate::broker::NATIVE_DIR`] (bn-y5f).
    pub broker: Option<&'a std::path::Path>,
    /// This playpen's executable, which the command's ID could not run:
    /// shown as a copy it can run ([`crate::grants::own_copy`]; bn-2y72).
    pub own: Option<&'a crate::grants::Object>,
}

/// Where readable copies are made before they are bound into place: a
/// tmpfs of its own, detached once they are.
const COPIES: &str = "/.playpen-copies";

/// Makes the mount point of a grant at `target` below [`BUILD`]: its
/// missing parents 0755, owned by the command where they lie in its `home`
/// (they stay empty but for what the command writes), then the point itself.
fn grant_point(
    target: &std::path::Path,
    is_dir: bool,
    owner: u32,
    home: &str,
) -> Result<(), String> {
    let mut path = std::path::PathBuf::from("/");
    let parents: Vec<_> = target.components().skip(1).collect();
    for (i, part) in parents.iter().enumerate() {
        path.push(part);
        let inside = at_build(&path);
        if fs::symlink_metadata(&inside).is_ok() {
            continue;
        }
        if i + 1 == parents.len() && !is_dir {
            fs::write(&inside, "").map_err(|e| err(&format!("create {inside}"), e))?;
        } else {
            mkdir(&inside, 0o755)?;
        }
        if path.starts_with(home) {
            nix::unistd::chown(
                inside.as_str(),
                Some(nix::unistd::Uid::from_raw(owner)),
                Some(nix::unistd::Gid::from_raw(owner)),
            )
            .map_err(|e| err(&format!("chown {inside}"), e))?;
        }
    }
    Ok(())
}

fn at_build(path: &std::path::Path) -> String {
    format!("{BUILD}{}", path.display())
}

/// The grants and substitutes, opened in the host's view before the root
/// covers it: `O_PATH` for each grant, read-only for each substitute.
struct Held {
    grants: Vec<(std::os::fd::OwnedFd, bool)>,
    substitutes: Vec<fs::File>,
    own: Option<fs::File>,
}

impl Held {
    /// Opens each grant from `/` and each substitute beneath its grant,
    /// following no link and, for a substitute, crossing no mount; each must
    /// be the object P checked (`dev`, `ino`), of the same type.
    fn open(grants: &Grants<'_>) -> Result<Self, String> {
        use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
        let mut held = Self {
            grants: Vec::new(),
            substitutes: Vec::new(),
            own: None,
        };
        let root = fs::File::open("/").map_err(|e| err("open /", e))?;
        for g in grants.paths {
            let fd = openat2(
                &root,
                g.path.as_path(),
                OpenHow::new()
                    .flags(OFlag::O_PATH | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
                    .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_MAGICLINKS),
            )
            .map_err(|e| {
                err(
                    &format!(
                        "open the grant {} without following a link",
                        g.path.display()
                    ),
                    e,
                )
            })?;
            let st = same_object(&fd, g)?;
            let kind = st.st_mode & libc::S_IFMT;
            if kind != libc::S_IFDIR && kind != libc::S_IFREG {
                return Err(err(
                    &format!("the grant {}", g.path.display()),
                    "not a directory or regular file",
                ));
            }
            held.grants.push((fd, kind == libc::S_IFDIR));
        }
        for sub in grants.substitutes {
            // The deepest grant holding it: the substitute is opened beneath it.
            let (owner, rel) = grants
                .paths
                .iter()
                .zip(&held.grants)
                .filter_map(|(g, (fd, _))| sub.path.strip_prefix(&g.path).ok().map(|r| (fd, r)))
                .min_by_key(|(_, r)| r.components().count())
                .ok_or_else(|| err(&format!("{}", sub.path.display()), "not in a grant"))?;
            // O_PATH first: opening a FIFO or device put there since would
            // block or act on it. Its type and identity are checked before
            // it is opened for reading.
            let fd = openat2(
                owner,
                rel,
                OpenHow::new()
                    .flags(OFlag::O_PATH | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
                    .resolve(
                        ResolveFlag::RESOLVE_BENEATH
                            | ResolveFlag::RESOLVE_NO_SYMLINKS
                            | ResolveFlag::RESOLVE_NO_XDEV,
                    ),
            )
            .map_err(|e| err(&format!("open {} beneath its grant", sub.path.display()), e))?;
            let st = same_object(&fd, sub)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFREG {
                return Err(err(
                    &format!("{}", sub.path.display()),
                    "no longer a regular file",
                ));
            }
            // Reopened through the held descriptor: the same inode, now read.
            let file = fs::File::open(fd_path(&fd))
                .map_err(|e| err(&format!("open {} for reading", sub.path.display()), e))?;
            same_object(
                &std::os::fd::OwnedFd::from(file.try_clone().map_err(|e| err("dup", e))?),
                sub,
            )?;
            held.substitutes.push(file);
        }
        if let Some(own) = grants.own {
            held.own = Some(open_own(&root, own)?);
        }
        Ok(held)
    }
}

/// Opens this playpen's executable for its copy (bn-2y72): from `/`
/// following no link (P gave its canonical path), the object P checked, a
/// regular file, then read through that descriptor. Stage I still has the
/// caller's groups here, so a group-only install is readable.
fn open_own(root: &fs::File, own: &crate::grants::Object) -> Result<fs::File, String> {
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, openat2};
    let shown = own.path.display();
    let fd = openat2(
        root,
        own.path.as_path(),
        OpenHow::new()
            .flags(OFlag::O_PATH | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW)
            .resolve(ResolveFlag::RESOLVE_NO_SYMLINKS | ResolveFlag::RESOLVE_NO_MAGICLINKS),
    )
    .map_err(|e| err(&format!("open {shown} without following a link"), e))?;
    let st = same_object(&fd, own)?;
    if st.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(err(&format!("{shown}"), "not a regular file"));
    }
    let file =
        fs::File::open(fd_path(&fd)).map_err(|e| err(&format!("open {shown} for reading"), e))?;
    same_object(
        &std::os::fd::OwnedFd::from(file.try_clone().map_err(|e| err("dup", e))?),
        own,
    )?;
    Ok(file)
}

/// Where the copy of this playpen is made before it is bound into place:
/// a tmpfs of its own, detached once it is.
const OWN_COPY: &str = "/.playpen-self";

/// Shows a copy of this playpen's executable at its path, mode 0555, read
/// only, on a tmpfs of the run's mount namespace (bn-2y72). The command's
/// ID can run it where it could not run the host's file. It is the same
/// bytes: the size P saw is read in full and nothing more.
fn mount_own_copy(own: &crate::grants::Object, mut source: &fs::File) -> Result<(), String> {
    let shown = own.path.display();
    let size = source
        .metadata()
        .map_err(|e| err(&format!("stat {shown}"), e))?
        .len();
    let staging = format!("{BUILD}{OWN_COPY}");
    mkdir(&staging, 0o755)?;
    tmpfs(&staging, &format!("size={},mode=0755", size + 1024 * 1024))?;
    let copy = format!("{staging}/playpen");
    let mut out = fs::File::create(&copy).map_err(|e| err(&format!("create {copy}"), e))?;
    let read = std::io::copy(&mut std::io::Read::take(&mut source, size + 1), &mut out)
        .map_err(|e| err(&format!("copy {shown}"), e))?;
    if read != size {
        return Err(err(
            &format!("copy {shown}"),
            format!("{read} bytes read, {size} expected; it changed while it was copied"),
        ));
    }
    drop(out);
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o555))
        .map_err(|e| err(&format!("chmod the copy of {shown}"), e))?;
    bind_ro(&copy, &at_build(&own.path))?;
    umount2(staging.as_str(), MntFlags::MNT_DETACH)
        .map_err(|e| err("detach the copy's tmpfs", e))?;
    fs::remove_dir(&staging).map_err(|e| err(&format!("remove {staging}"), e))
}

/// Refuses an object that is not the one P checked.
fn same_object(
    fd: &std::os::fd::OwnedFd,
    want: &crate::grants::Object,
) -> Result<libc::stat, String> {
    let st =
        nix::sys::stat::fstat(fd).map_err(|e| err(&format!("stat {}", want.path.display()), e))?;
    if st.st_dev == want.dev && st.st_ino == want.ino {
        Ok(st)
    } else {
        Err(format!(
            "--ro: {} changed between playpen's check and its use (another object is there now); nothing was granted",
            want.path.display()
        ))
    }
}

fn fd_path(fd: &impl std::os::fd::AsRawFd) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

/// Binds each grant read-only at its host path, then a readable copy over
/// each substitute.
fn mount_grants(grants: &Grants<'_>, held: &Held, owner: u32, home: &str) -> Result<(), String> {
    for (g, (fd, is_dir)) in grants.paths.iter().zip(&held.grants) {
        let host = g.path.to_str().ok_or("a granted path is not UTF-8")?;
        grant_point(&g.path, *is_dir, owner, home)?;
        bind_ro_from(host, &fd_path(fd), &at_build(&g.path))?;
    }
    if grants.substitutes.is_empty() {
        return Ok(());
    }
    let copies = format!("{BUILD}{COPIES}");
    mkdir(&copies, 0o755)?;
    tmpfs(
        &copies,
        &format!("size={},mode=0755", crate::grants::COPY_CAP + 1024 * 1024),
    )?;
    // The cap holds on what is read, not on the sizes P saw.
    let mut budget = crate::grants::COPY_CAP;
    for (i, (sub, source)) in grants.substitutes.iter().zip(&held.substitutes).enumerate() {
        let file = &sub.path;
        let host = file.to_str().ok_or("a substituted path is not UTF-8")?;
        let copy = format!("{copies}/{i}");
        let mode = source
            .metadata()
            .map_err(|e| err(&format!("stat {host}"), e))?
            .permissions()
            .mode();
        let mut out = fs::File::create(&copy).map_err(|e| err(&format!("create {copy}"), e))?;
        let read = std::io::copy(&mut std::io::Read::take(source, budget + 1), &mut out)
            .map_err(|e| err(&format!("copy {host}"), e))?;
        if read > budget {
            return Err(format!(
                "--ro: the files to show as readable copies grew past {} MiB since playpen's check ({host}); nothing was granted",
                crate::grants::COPY_CAP / (1024 * 1024)
            ));
        }
        budget -= read;
        drop(out);
        // Readable by all; executable by all only if it was by its owner.
        let exec = if mode & 0o100 == 0 { 0 } else { 0o111 };
        fs::set_permissions(
            &copy,
            fs::Permissions::from_mode((mode & 0o755) | 0o444 | exec),
        )
        .map_err(|e| err(&format!("chmod the copy of {host}"), e))?;
        bind_ro(&copy, &at_build(file))?;
    }
    umount2(copies.as_str(), MntFlags::MNT_DETACH)
        .map_err(|e| err("detach the copies' tmpfs", e))?;
    fs::remove_dir(&copies).map_err(|e| err(&format!("remove {copies}"), e))
}

/// The run's `/dev` at `dev_dir`: a small tmpfs, the device nodes bound
/// from the host, the standard links, and a `/dev/shm` of its own; and, with
/// `terminal`, the run's private terminal ([`bind_terminal`]).
fn make_dev(dev_dir: &str, terminal: Option<RawFd>) -> Result<(), String> {
    mount(
        Some("tmpfs"),
        dev_dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("size=64k,mode=0755"),
    )
    .map_err(|e| err("tmpfs on /dev", e))?;
    for dev in DEVICES {
        let inside = format!("{dev_dir}/{dev}");
        write(&inside, "", 0o666)?;
        mount(
            Some(format!("/dev/{dev}").as_str()),
            inside.as_str(),
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|e| err(&format!("bind /dev/{dev}"), e))?;
    }
    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        std::os::unix::fs::symlink(target, format!("{dev_dir}/{name}"))
            .map_err(|e| err(&format!("symlink /dev/{name}"), e))?;
    }
    mkdir(&format!("{dev_dir}/shm"), 0o1777)?;
    tmpfs(&format!("{dev_dir}/shm"), "mode=1777")?;
    if let Some(slave) = terminal {
        bind_terminal(dev_dir, slave)?;
    }
    Ok(())
}

/// The run's terminal in `dev_dir`: `/dev/tty`, which opens the controlling
/// terminal of whoever opens it, and the slave of the private terminal at
/// the path it has on the host (`/dev/pts/N`), so `ttyname` and `tty` find
/// it. It is bound by that path, in this mount namespace's copy of the
/// host's devpts (a descriptor's own mount lies in the host's namespace, and
/// a bind from there is refused), and must be the very terminal of the
/// descriptor, by device and inode, before and after. A new devpts instance
/// inside would not hold it: P makes the terminal from the host's. No
/// `/dev/ptmx`: the command cannot make terminals of its own (bn-h8l).
fn bind_terminal(dev_dir: &str, slave: RawFd) -> Result<(), String> {
    let link = format!("/proc/self/fd/{slave}");
    let path = fs::read_link(&link).map_err(|e| err("find the terminal's path", e))?;
    let number = path
        .to_str()
        .and_then(|p| p.strip_prefix("/dev/pts/"))
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            format!(
                "the private terminal is not in /dev/pts: {}",
                path.display()
            )
        })?;
    let host = format!("/dev/pts/{number}");
    let id = |m: &fs::Metadata| {
        use std::os::unix::fs::MetadataExt as _;
        (m.dev(), m.ino(), m.rdev())
    };
    let want = fs::metadata(&link).map_err(|e| err("stat the private terminal", e))?;
    let same = |path: &str| fs::metadata(path).is_ok_and(|m| id(&m) == id(&want));
    if !same(&host) {
        return Err(format!("{host} is not the private terminal"));
    }
    mkdir(&format!("{dev_dir}/pts"), 0o755)?;
    let inside = format!("{dev_dir}/pts/{number}");
    write(&inside, "", 0o620)?;
    mount(
        Some(host.as_str()),
        inside.as_str(),
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|e| err("bind the private terminal", e))?;
    if !same(&inside) {
        return Err(format!(
            "what was bound at {inside} is not the private terminal"
        ));
    }
    let tty = format!("{dev_dir}/tty");
    write(&tty, "", 0o666)?;
    mount(
        Some("/dev/tty"),
        tty.as_str(),
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|e| err("bind /dev/tty", e))
}

/// The links of the Debian family's alternatives system. On Debian and
/// Ubuntu `/usr/bin/awk`, `cc`, `c++` and others are links to
/// `/etc/alternatives/NAME`, itself a link to the program chosen; without
/// it they are missing inside (bn-10hk).
const ALTERNATIVES: &str = "/etc/alternatives";

/// Makes `to` with a link for each symbolic link in the host's directory
/// `from`, with the same name and target; nothing when the host has no
/// such directory. Anything else in it (Debian keeps a `README` there) is
/// left out, so the root holds link names and targets only, never a host
/// file's contents. A target is resolved inside the root: one outside what
/// the root shows leads to nothing.
fn copy_alternatives(from: &str, to: &str) -> Result<(), String> {
    match fs::symlink_metadata(from) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(err(&format!("stat {from}"), e)),
    }
    let entries = fs::read_dir(from).map_err(|e| err(&format!("read {from}"), e))?;
    mkdir(to, 0o755)?;
    for entry in entries {
        let entry = entry.map_err(|e| err(&format!("read {from}"), e))?;
        let is_link = entry
            .file_type()
            .map_err(|e| err(&format!("read {from}"), e))?
            .is_symlink();
        if !is_link {
            continue;
        }
        let host = entry.path();
        let target =
            fs::read_link(&host).map_err(|e| err(&format!("readlink {}", host.display()), e))?;
        let inside = std::path::Path::new(to).join(entry.file_name());
        std::os::unix::fs::symlink(&target, &inside)
            .map_err(|e| err(&format!("symlink {}", inside.display()), e))?;
    }
    Ok(())
}

/// Makes `home` and its parents below `build`: the parents 0755, the home
/// 0700.
fn make_home(build: &str, home: &str) -> Result<(), String> {
    let mut path = String::new();
    let parts: Vec<&str> = home.split('/').filter(|p| !p.is_empty()).collect();
    for (i, part) in parts.iter().enumerate() {
        path.push('/');
        path.push_str(part);
        let mode = if i + 1 == parts.len() { 0o700 } else { 0o755 };
        mkdir(&format!("{build}{path}"), mode)?;
    }
    Ok(())
}

/// Builds the root on [`BUILD`] and enters it.
///
/// The caller is process 1 of the run's PID namespace, root of C's user
/// namespace, in a mount namespace of its own whose mounts are private, with
/// the run's `/proc` mounted. `owner` is the command's ID inside, for its
/// home, and `home` its path ([`home_for`]). `terminal` is the slave of the
/// run's private terminal, if it has one.
///
/// # Errors
/// With the step that failed. Nothing is run then.
pub fn enter(
    etc: &EtcFiles<'_>,
    owner: u32,
    home: &std::path::Path,
    grants: &Grants<'_>,
    workspace: Option<&Workspace<'_>>,
    terminal: Option<RawFd>,
    open_dir: bool,
) -> Result<(), String> {
    let home = home.to_str().ok_or("the home path is not UTF-8")?;
    // The grants are opened first: the tmpfs on BUILD covers the host's
    // /tmp, where some may lie. They are bound from these descriptors.
    let held = Held::open(grants)?;
    let broker = grants
        .broker
        .map(|dir| {
            fs::File::open(dir)
                .map(|f| (dir, f))
                .map_err(|e| err(&format!("open {}", dir.display()), e))
        })
        .transpose()?;
    tmpfs(BUILD, "size=16m,mode=0755")?;
    let at = |p: &str| format!("{BUILD}{p}");
    for (dir, mode) in [
        ("/usr", 0o755),
        ("/etc", 0o755),
        ("/dev", 0o755),
        ("/proc", 0o555),
        ("/tmp", 0o1777),
        ("/var", 0o755),
        ("/var/tmp", 0o1777),
        ("/.old", 0o700),
    ] {
        mkdir(&at(dir), mode)?;
    }
    if open_dir {
        // For the tests only ([`crate::sandbox::TestOpenDir`]).
        mkdir(&at("/open"), 0o777)?;
    }
    bind_ro("/usr", &at("/usr"))?;
    for top in ["bin", "lib", "lib64", "sbin"] {
        let host = format!("/{top}");
        let inside = at(&host);
        match fs::symlink_metadata(&host) {
            Ok(m) if m.file_type().is_symlink() => {
                let target =
                    fs::read_link(&host).map_err(|e| err(&format!("readlink {host}"), e))?;
                std::os::unix::fs::symlink(&target, &inside)
                    .map_err(|e| err(&format!("symlink {inside}"), e))?;
            }
            Ok(m) if m.is_dir() => {
                mkdir(&inside, 0o755)?;
                bind_ro(&host, &inside)?;
            }
            _ => {}
        }
    }

    make_home(BUILD, home)?;
    write(&at("/etc/passwd"), &passwd(home), 0o644)?;
    write(&at("/etc/group"), GROUP, 0o644)?;
    write(&at("/etc/hosts"), etc.hosts, 0o644)?;
    write(&at("/etc/resolv.conf"), etc.resolv, 0o644)?;
    if let Some(ns) = etc.nsswitch {
        write(&at("/etc/nsswitch.conf"), ns, 0o644)?;
    }
    copy_alternatives(ALTERNATIVES, &at(ALTERNATIVES))?;

    make_dev(&at("/dev"), terminal)?;

    mount(
        Some("proc"),
        at("/proc").as_str(),
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .map_err(|e| err("proc", e))?;
    tmpfs(&at("/tmp"), "mode=1777")?;
    tmpfs(&at("/var/tmp"), "mode=1777")?;
    tmpfs(&at(home), "mode=0700")?;
    nix::unistd::chown(
        at(home).as_str(),
        Some(nix::unistd::Uid::from_raw(owner)),
        Some(nix::unistd::Gid::from_raw(owner)),
    )
    .map_err(|e| err("chown the home", e))?;
    mount_grants(grants, &held, owner, home)?;
    // After the grants: one of them may hold it.
    if let (Some(own), Some(source)) = (grants.own, &held.own) {
        mount_own_copy(own, source)?;
    }
    if let Some((dir, f)) = &broker {
        mkdir(&at("/run"), 0o755)?;
        mkdir(&at(crate::broker::NATIVE_DIR), 0o755)?;
        let source = dir
            .to_str()
            .ok_or("the pass broker's directory is not UTF-8")?;
        bind_ro_from(source, &fd_path(f), &at(crate::broker::NATIVE_DIR))?;
    }
    if let Some(w) = workspace {
        mount_workspace(w, owner, home)?;
    }

    nix::unistd::chdir(BUILD).map_err(|e| err("chdir", e))?;
    nix::unistd::pivot_root(".", ".old").map_err(|e| err("pivot_root", e))?;
    nix::unistd::chdir("/").map_err(|e| err("chdir /", e))?;
    umount2("/.old", MntFlags::MNT_DETACH).map_err(|e| err("detach the host's root", e))?;
    fs::remove_dir("/.old").map_err(|e| err("remove /.old", e))?;
    workspace.map_or_else(
        || nix::unistd::chdir(home).map_err(|e| err("chdir to the home", e)),
        |w| nix::unistd::chdir(w.host()).map_err(|e| err("chdir to the workspace", e)),
    )
}

/// Puts the workspace at its host path below [`BUILD`].
fn mount_workspace(workspace: &Workspace<'_>, owner: u32, home: &str) -> Result<(), String> {
    match workspace {
        // The copy, given to the command's ID, is the overlay's lower and
        // is never written again; the command's changes go to the bounded
        // upper (bn-2z7). No mapping is needed: the copy is the command's.
        Workspace::Copy { host, top, bound } => {
            grant_point(host, true, owner, home)?;
            let target = at_build(host);
            crate::overlay::mount_workspace(top, &target, None, *bound, "--workspace-copy")?;
            check_workspace_mount(&target, owner)
        }
        Workspace::Overlay {
            host,
            run,
            view_as,
            bound,
        } => {
            grant_point(host, true, owner, home)?;
            let target = at_build(host);
            let tree = nix::fcntl::openat(
                *run,
                crate::workspace::TREE,
                nix::fcntl::OFlag::O_RDONLY
                    | nix::fcntl::OFlag::O_DIRECTORY
                    | nix::fcntl::OFlag::O_NOFOLLOW
                    | nix::fcntl::OFlag::O_CLOEXEC,
                nix::sys::stat::Mode::empty(),
            )
            .map_err(|e| err("--workspace-overlay: open the import", e))?;
            crate::overlay::mount_workspace(
                &tree,
                &target,
                *view_as,
                *bound,
                "--workspace-overlay",
            )?;
            check_workspace_mount(&target, view_as.unwrap_or(0))
        }
    }
}

/// The workspace stage I puts at its host path in the root.
pub enum Workspace<'a> {
    /// `--workspace-copy`: an overlay over the copy, given to the
    /// command's ID, with its upper layer on a bounded tmpfs.
    Copy {
        /// The host directory, canonical.
        host: &'a std::path::Path,
        /// The copy's top directory.
        top: &'a std::os::fd::OwnedFd,
        /// The upper tmpfs's bound (`--write-max`).
        bound: crate::overlay::Bound,
    },
    /// `--workspace-overlay`: an overlay over the run's directory's import,
    /// with its upper layer on a bounded tmpfs ([`crate::overlay`]).
    Overlay {
        /// The host directory, canonical.
        host: &'a std::path::Path,
        /// The run's directory.
        run: &'a std::os::fd::OwnedFd,
        /// With a subordinate ID: the command's ID in the run's namespace,
        /// which the view shows as the owner of the caller's files.
        view_as: Option<u32>,
        /// The upper tmpfs's bound (`--write-max`).
        bound: crate::overlay::Bound,
    },
}

impl Workspace<'_> {
    const fn host(&self) -> &std::path::Path {
        match self {
            Self::Copy { host, .. } | Self::Overlay { host, .. } => host,
        }
    }
}

/// Checks the overlay as the command will find it: writable, without
/// setuid programs or device nodes, and its root owned by `owner` (the
/// command's ID in the run's namespace, through the mapping).
fn check_workspace_mount(target: &str, owner: u32) -> Result<(), String> {
    let got = statvfs(target)
        .map_err(|e| err(&format!("statvfs {target}"), e))?
        .flags();
    if !got.contains(FsFlags::ST_NOSUID | FsFlags::ST_NODEV) || got.contains(FsFlags::ST_RDONLY) {
        return Err(err(
            &format!("{target} is not writable, nosuid and nodev as mounted"),
            format!("{got:?}"),
        ));
    }
    let st = nix::sys::stat::stat(target).map_err(|e| err(&format!("stat {target}"), e))?;
    if (st.st_uid, st.st_gid) == (owner, owner) {
        Ok(())
    } else {
        Err(err(
            &format!("the overlay at {target} is not owned by the command"),
            format!(
                "owner {}:{}, expected {owner}:{owner}",
                st.st_uid, st.st_gid
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree for the swap tests: `<base>/outer/sub/f` (0640) and a
    /// look-alike `<base>/elsewhere/sub/f` holding "private".
    fn swap_tree(name: &str) -> std::path::PathBuf {
        let base = std::env::temp_dir().join(format!("playpen-swap-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        for top in ["outer", "elsewhere"] {
            fs::create_dir_all(base.join(top).join("sub")).unwrap_or_else(|e| panic!("{e}"));
            fs::write(base.join(top).join("sub/f"), top).unwrap_or_else(|e| panic!("{e}"));
        }
        base
    }

    fn object(path: std::path::PathBuf) -> crate::grants::Object {
        use std::os::unix::fs::MetadataExt as _;
        let m = fs::symlink_metadata(&path).unwrap_or_else(|e| panic!("{e}"));
        crate::grants::Object {
            path,
            dev: m.dev(),
            ino: m.ino(),
        }
    }

    fn open_after(base: &std::path::Path, swap: impl FnOnce()) -> Result<(), String> {
        let grants = [object(base.join("outer"))];
        let subs = [object(base.join("outer/sub/f"))];
        swap();
        Held::open(&Grants {
            paths: &grants,
            substitutes: &subs,
            broker: None,
            own: None,
        })
        .map(|_| ())
    }

    /// The host's alternatives links are made again with their targets,
    /// and nothing else of the directory is (bn-10hk); a host without the
    /// directory gets none.
    #[test]
    fn alternatives_links_are_copied_and_nothing_else() {
        let base =
            std::env::temp_dir().join(format!("playpen-alternatives-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let host = base.join("host");
        fs::create_dir_all(host.join("subdir")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(host.join("README"), "host file").unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink("/usr/bin/mawk", host.join("awk"))
            .unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::symlink("/usr/bin/gcc", host.join("cc"))
            .unwrap_or_else(|e| panic!("{e}"));
        let path = |p: &std::path::Path| p.to_str().unwrap_or_else(|| panic!("UTF-8")).to_owned();
        let inside = base.join("inside");
        copy_alternatives(&path(&host), &path(&inside)).unwrap_or_else(|e| panic!("{e}"));
        let mut names: Vec<String> = fs::read_dir(&inside)
            .unwrap_or_else(|e| panic!("{e}"))
            .map(|e| {
                e.unwrap_or_else(|e| panic!("{e}"))
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["awk", "cc"]);
        for (name, target) in [("awk", "/usr/bin/mawk"), ("cc", "/usr/bin/gcc")] {
            assert_eq!(
                fs::read_link(inside.join(name)).unwrap_or_else(|e| panic!("{e}")),
                std::path::Path::new(target)
            );
        }
        let none = base.join("none");
        copy_alternatives(&path(&base.join("absent")), &path(&none))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            fs::symlink_metadata(&none).is_err(),
            "made {}",
            none.display()
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn grants_are_opened_as_checked_or_refused_after_a_swap() {
        let base = swap_tree("ok");
        assert_eq!(open_after(&base, || {}), Ok(()));
        let _ = fs::remove_dir_all(&base);

        // The grant's directory swapped for a link to another directory.
        let base = swap_tree("grant-link");
        let e = open_after(&base, || {
            fs::rename(base.join("outer"), base.join("outer.old"))
                .unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(base.join("elsewhere"), base.join("outer"))
                .unwrap_or_else(|e| panic!("{e}"));
        })
        .err()
        .unwrap_or_default();
        // The final component is opened as the link itself, and refused
        // as another object.
        assert!(
            e.contains("without following a link") || e.contains("changed between"),
            "{e}"
        );
        let _ = fs::remove_dir_all(&base);

        // A parent of the grant swapped for a link: the whole base moves.
        let base = swap_tree("parent-link");
        let moved = base.with_extension("moved");
        let _ = fs::remove_dir_all(&moved);
        let e = open_after(&base, || {
            // base becomes a link to a decoy whose outer/sub/f is another
            // file: only a parent component is a link.
            fs::rename(&base, &moved).unwrap_or_else(|e| panic!("{e}"));
            fs::create_dir_all(moved.join("decoy/outer/sub")).unwrap_or_else(|e| panic!("{e}"));
            fs::write(moved.join("decoy/outer/sub/f"), "private").unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(moved.join("decoy"), &base)
                .unwrap_or_else(|e| panic!("{e}"));
        })
        .err()
        .unwrap_or_default();
        assert!(e.contains("without following a link"), "{e}");
        let _ = fs::remove_file(&base);
        let _ = fs::remove_dir_all(&moved);

        // The grant swapped for another real directory.
        let base = swap_tree("grant-dir");
        let e = open_after(&base, || {
            fs::rename(base.join("outer"), base.join("outer.old"))
                .unwrap_or_else(|e| panic!("{e}"));
            fs::rename(base.join("elsewhere"), base.join("outer"))
                .unwrap_or_else(|e| panic!("{e}"));
        })
        .err()
        .unwrap_or_default();
        assert!(
            e.contains("changed between playpen's check and its use"),
            "{e}"
        );
        let _ = fs::remove_dir_all(&base);

        // A directory inside the grant swapped for a link out of it.
        let base = swap_tree("sub-link");
        let e = open_after(&base, || {
            fs::rename(base.join("outer/sub"), base.join("outer/sub.old"))
                .unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(base.join("elsewhere/sub"), base.join("outer/sub"))
                .unwrap_or_else(|e| panic!("{e}"));
        })
        .err()
        .unwrap_or_default();
        assert!(e.contains("beneath its grant"), "{e}");
        let _ = fs::remove_dir_all(&base);

        // The substitute swapped for a FIFO: refused at once, not blocked
        // waiting for a writer.
        let base = swap_tree("sub-fifo");
        let started = std::time::Instant::now();
        let e = open_after(&base, || {
            fs::remove_file(base.join("outer/sub/f")).unwrap_or_else(|e| panic!("{e}"));
            nix::unistd::mkfifo(
                &base.join("outer/sub/f"),
                nix::sys::stat::Mode::from_bits_truncate(0o644),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        })
        .err()
        .unwrap_or_default();
        assert!(
            e.contains("changed between playpen's check and its use"),
            "{e}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        let _ = fs::remove_dir_all(&base);

        // The substitute swapped for another file.
        let base = swap_tree("sub-file");
        let e = open_after(&base, || {
            fs::rename(base.join("elsewhere/sub/f"), base.join("outer/sub/f"))
                .unwrap_or_else(|e| panic!("{e}"));
        })
        .err()
        .unwrap_or_default();
        assert!(
            e.contains("changed between playpen's check and its use"),
            "{e}"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn the_root_lists_the_fixed_entries_and_the_hosts_top_directories() {
        let home = std::path::Path::new("/home/c");
        assert_eq!(
            expected_entries(&["bin", "lib", "lib64", "sbin"], home),
            [
                "bin", "dev", "etc", "home", "lib", "lib64", "proc", "sbin", "tmp", "usr", "var"
            ]
        );
        assert_eq!(
            expected_entries(&[], std::path::Path::new("/srv/c")),
            ["dev", "etc", "proc", "srv", "tmp", "usr", "var"]
        );
    }

    #[test]
    fn the_home_is_the_callers_path_unless_it_cannot_be_one() {
        let home = |h: &str| home_for(Some(std::ffi::OsStr::new(h)));
        assert_eq!(home("/home/c"), std::path::Path::new("/home/c"));
        assert_eq!(home("/home/c/"), std::path::Path::new("/home/c"));
        assert_eq!(home("/srv/users/c"), std::path::Path::new("/srv/users/c"));
        for bad in [
            "",
            "/",
            "relative/c",
            "/home/../etc",
            "/home/./c",
            "/home//c",
            "/usr/c",
            "/tmp/c",
            "/var/lib/c",
            "/etc",
            "/.old/c",
            "/home/a:b",
            "/home/a\nb",
        ] {
            assert_eq!(home(bad), std::path::Path::new(FALLBACK_HOME), "{bad:?}");
        }
        assert_eq!(home_for(None), std::path::Path::new(FALLBACK_HOME));
        let raw = <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(
            b"/home/\xff".to_vec(),
        );
        assert_eq!(home_for(Some(&raw)), std::path::Path::new(FALLBACK_HOME));
    }

    #[test]
    fn mounts_strictly_below_a_directory_are_found_and_unescaped() {
        let info = "22 1 259:2 / / rw,relatime - ext4 /dev/root rw
30 22 0:40 / /usr rw - ext4 /dev/x rw
31 30 0:41 / /usr/local rw - tmpfs tmpfs rw
32 30 0:42 / /usr/my\\040share rw - tmpfs tmpfs rw
33 22 0:43 / /usrx rw - tmpfs tmpfs rw
34 22 0:44 / /proc rw - proc proc rw
";
        assert_eq!(mounts_below(info, "/usr"), ["/usr/local", "/usr/my share"]);
        assert_eq!(mounts_below(info, "/usr/"), ["/usr/local", "/usr/my share"]);
        assert_eq!(mounts_below(info, "/proc"), Vec::<String>::new());
        assert_eq!(mounts_below(info, "/usr/local"), Vec::<String>::new());
    }

    #[test]
    fn passwd_and_group_name_the_inner_ids() {
        assert!(
            passwd("/home/c")
                .lines()
                .any(|l| l == "user:x:1000:1000:sandboxed command:/home/c:/usr/bin/sh")
        );
        assert!(GROUP.lines().any(|l| l == "user:x:1000:"));
        assert_eq!(crate::identity::INNER, 1000);
    }
}
