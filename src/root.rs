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
//!   the command's user, and the resolver files of the DNS stub;
//! - `/dev` on a tmpfs, with five device nodes bound from the host (a user
//!   namespace cannot make device nodes), the `fd` links and `/dev/shm`;
//! - a new `/proc` of the run's PID namespace;
//! - `/tmp`, `/var/tmp` and the command's home, each its own tmpfs,
//!   so what the command writes there stays off the root tmpfs. tmpfs pages
//!   are charged to the writer's memory cgroup.
//!
//! The home is at the caller's own home path ([`home_for`]; bn-vsa), so
//! toolchains granted later at their host paths beneath it are found the
//! usual way without per-tool variables. It is an empty private directory:
//! nothing of the caller's home is in it.
//!
//! The prototype of section 14.5 ran a Rust build, a Python suite and a bun
//! suite on this set: add an entry only for a named need.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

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
fn kept_flags(path: &str) -> Result<MsFlags, String> {
    let f = statvfs(path)
        .map_err(|e| err(&format!("statvfs {path}"), e))?
        .flags();
    let mut out = MsFlags::empty();
    for (st, ms) in [
        (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
        (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
        (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
        (FsFlags::ST_NOATIME, MsFlags::MS_NOATIME),
        (FsFlags::ST_NODIRATIME, MsFlags::MS_NODIRATIME),
        (FsFlags::ST_RELATIME, MsFlags::MS_RELATIME),
    ] {
        if f.contains(st) {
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
        Some(source),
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
/// home, and `home` its path ([`home_for`]).
///
/// # Errors
/// With the step that failed. Nothing is run then.
pub fn enter(etc: &EtcFiles<'_>, owner: u32, home: &std::path::Path) -> Result<(), String> {
    let home = home.to_str().ok_or("the home path is not UTF-8")?;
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

    mount(
        Some("tmpfs"),
        at("/dev").as_str(),
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("size=64k,mode=0755"),
    )
    .map_err(|e| err("tmpfs on /dev", e))?;
    for dev in DEVICES {
        let inside = at(&format!("/dev/{dev}"));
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
        std::os::unix::fs::symlink(target, at(&format!("/dev/{name}")))
            .map_err(|e| err(&format!("symlink /dev/{name}"), e))?;
    }
    mkdir(&at("/dev/shm"), 0o1777)?;
    tmpfs(&at("/dev/shm"), "mode=1777")?;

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

    nix::unistd::chdir(BUILD).map_err(|e| err("chdir", e))?;
    nix::unistd::pivot_root(".", ".old").map_err(|e| err("pivot_root", e))?;
    nix::unistd::chdir("/").map_err(|e| err("chdir /", e))?;
    umount2("/.old", MntFlags::MNT_DETACH).map_err(|e| err("detach the host's root", e))?;
    fs::remove_dir("/.old").map_err(|e| err("remove /.old", e))?;
    nix::unistd::chdir(home).map_err(|e| err("chdir to the home", e))
}

#[cfg(test)]
mod tests {
    use super::*;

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
