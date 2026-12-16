//! Two subvolumes of one btrfs are one filesystem (bn-mjx1): the start of
//! the journals and install, which want the status log on another durable
//! filesystem than the journals, refuse them, though their `st_dev`
//! differ; two btrfs filesystems pass.
//!
//! btrfs gives each subvolume an anonymous device of its own (`stat`'s
//! `st_dev`) and mixes the subvolume into `statfs`'s `f_fsid`, so neither
//! tells one filesystem; the superblock's device in `/proc/self/mountinfo`,
//! found by `statx`'s mount ID, does (v7.3.8: `btrfs_getattr` sets
//! `stat->dev` to the root's `anon_dev`, `btrfs_statfs` XORs the root ID
//! into `f_fsid`, and `show_mountinfo` prints `sb->s_dev`).
//!
//! Each test needs root in a disposable guest, with `mkfs.btrfs` and the
//! loop module staged (`tests/guest/stage/guest_btrfs.sh`): run it with
//! `tests/guest/run.sh guest_btrfs`.

use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use playpen::observer::install::two_filesystems_refusal;
use playpen::observer::journal::{Config, Journals};

/// The loop module the staging put in the guest.
const LOOP_KO: &str = "/etc/guest/loop.ko";

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_btrfs"
    );
}

fn load_loop() {
    let f = std::fs::File::open(LOOP_KO)
        .unwrap_or_else(|e| panic!("{LOOP_KO}: {e}; the staging puts it from the host's modules"));
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
    let e = std::io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load the loop module: {e}"
    );
}

fn run(cmd: &str, args: &[&str]) {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{cmd}: {e}"));
    assert!(
        out.status.success(),
        "{cmd} {args:?}: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// A new btrfs of 160 MiB in a sparse image on the guest's `/tmp`, mounted
/// through a loop device at `/run/btrfs-NAME`.
fn btrfs(name: &str) -> PathBuf {
    let img = format!("/tmp/btrfs-{name}.img");
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(160 * 1024 * 1024))
        .unwrap_or_else(|e| panic!("{img}: {e}"));
    run("/usr/bin/mkfs.btrfs", &["-q", &img]);
    let at = PathBuf::from(format!("/run/btrfs-{name}"));
    std::fs::create_dir_all(&at).expect("mkdir");
    run(
        "/usr/bin/mount",
        &["-t", "btrfs", "-o", "loop", &img, &at.display().to_string()],
    );
    at
}

/// `struct btrfs_ioctl_vol_args`.
#[repr(C)]
struct VolArgs {
    fd: i64,
    name: [u8; 4088],
}

/// `BTRFS_IOC_SUBVOL_CREATE`: `_IOW(0x94, 14, struct btrfs_ioctl_vol_args)`.
const SUBVOL_CREATE: libc::c_ulong = (1 << 30) | (0x1000 << 16) | (0x94 << 8) | 0x0e;

/// Makes the subvolume `name` in the btrfs directory `at`.
fn subvolume(at: &Path, name: &str) -> PathBuf {
    let dir = std::fs::File::open(at).expect("open");
    let mut args = VolArgs {
        fd: 0,
        name: [0; 4088],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a live descriptor and a live struct of the size the request
    // names.
    let r = unsafe { libc::ioctl(dir.as_raw_fd(), SUBVOL_CREATE, &raw mut args) };
    assert_eq!(
        r,
        0,
        "create the subvolume {name}: {}",
        std::io::Error::last_os_error()
    );
    at.join(name)
}

/// A journal directory (mode 0700) in `jdir` and a status log in `sdir`.
fn journals(jdir: &Path, sdir: &Path) -> std::io::Result<Journals> {
    use std::os::unix::fs::PermissionsExt as _;
    let j = jdir.join("journal");
    std::fs::create_dir_all(&j).expect("mkdir");
    std::fs::set_permissions(&j, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let mut cfg = Config::new(j, sdir.join("status.log"));
    cfg.reserve_bytes = 64 * 1024;
    cfg.flush_bytes = 4096;
    Journals::start(cfg)
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn two_subvolumes_of_one_btrfs_are_one_filesystem() {
    in_guest();
    load_loop();
    let top = btrfs("one");
    let a = subvolume(&top, "a");
    let b = subvolume(&top, "b");
    let dev = |p: &Path| std::fs::metadata(p).expect("stat").dev();
    assert_ne!(
        dev(&a),
        dev(&b),
        "the two subvolumes have one st_dev: the case tests nothing"
    );
    let why = two_filesystems_refusal(&a.join("state"), &b.join("status"))
        .expect("install took two subvolumes of one btrfs for two filesystems");
    assert!(why.contains("would be on one filesystem"), "{why}");
    let Err(e) = journals(&a, &b) else {
        panic!("the journals started with the status log on the journals' btrfs");
    };
    assert!(
        e.to_string()
            .contains("the status log is on the journals' filesystem"),
        "{e}"
    );
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn two_btrfs_filesystems_are_two() {
    in_guest();
    load_loop();
    let a = subvolume(&btrfs("two-a"), "a");
    let b = subvolume(&btrfs("two-b"), "b");
    assert_eq!(
        two_filesystems_refusal(&a.join("state"), &b.join("status")),
        None,
        "install refused two btrfs filesystems"
    );
    journals(&a, &b).expect("the journals refused two btrfs filesystems");
}

/// Two subvolumes of one btrfs mounted apart (`-o subvol=`), which are two
/// mounts with two mount IDs and two `st_dev`, are one filesystem, and so
/// is a bind mount of one beside the other: install's check and the
/// journals' start refuse each pair (review: F6 of bn-mjx1; Mythos's
/// probe, adopted). A comparison by mount ID or by `st_dev` would take
/// them for two.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_btrfs"]
fn subvolumes_mounted_apart_and_a_bind_mount_are_one_filesystem() {
    in_guest();
    load_loop();
    let top = btrfs("apart");
    subvolume(&top, "a");
    subvolume(&top, "b");
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    let line = info
        .lines()
        .find(|l| l.split(' ').nth(4) == Some("/run/btrfs-apart"))
        .expect("the mount of /run/btrfs-apart");
    let source = line
        .split(" - ")
        .nth(1)
        .and_then(|r| r.split(' ').nth(1))
        .expect("its source")
        .to_owned();
    let mut at = Vec::new();
    for v in ["a", "b"] {
        let p = PathBuf::from(format!("/run/btrfs-apart-{v}"));
        std::fs::create_dir_all(&p).expect("mkdir");
        run(
            "/usr/bin/mount",
            &[
                "-t",
                "btrfs",
                "-o",
                &format!("subvol={v}"),
                &source,
                &p.display().to_string(),
            ],
        );
        at.push(p);
    }
    let bound = PathBuf::from("/run/btrfs-apart-bound");
    std::fs::create_dir_all(&bound).expect("mkdir");
    run(
        "/usr/bin/mount",
        &[
            "--bind",
            &at[0].display().to_string(),
            &bound.display().to_string(),
        ],
    );
    let info = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
    for l in info.lines().filter(|l| l.contains("btrfs-apart")) {
        show(&format!("mountinfo: {l}"));
    }
    let dev = |p: &Path| std::fs::metadata(p).expect("stat").dev();
    show(&format!(
        "st_dev of a {:#x}, of b {:#x}, of the bind mount of a {:#x}",
        dev(&at[0]),
        dev(&at[1]),
        dev(&bound)
    ));
    assert_ne!(
        dev(&at[0]),
        dev(&at[1]),
        "one st_dev: the case tests nothing"
    );
    for (state, status) in [(&at[0], &at[1]), (&bound, &at[1]), (&at[1], &bound)] {
        let why = two_filesystems_refusal(&state.join("state"), &status.join("status"));
        show(&format!(
            "install's check of {} and {}: {why:?}",
            state.display(),
            status.display()
        ));
        assert!(
            why.is_some_and(|w| w.contains("would be on one filesystem")),
            "install took {} and {} for two filesystems",
            state.display(),
            status.display()
        );
        let started = journals(state, status);
        show(&format!(
            "the journals' start on them: {:?}",
            started
                .as_ref()
                .map(|_| "started")
                .map_err(ToString::to_string)
        ));
        assert!(
            started.is_err_and(|e| e
                .to_string()
                .contains("the status log is on the journals' filesystem")),
            "the journals started on {} and {}",
            state.display(),
            status.display()
        );
    }
}

/// Writes a line to stderr for the guest log; a failed write is ignored.
fn show(line: &str) {
    use std::io::Write as _;
    let _ = writeln!(std::io::stderr(), "{line}");
}
