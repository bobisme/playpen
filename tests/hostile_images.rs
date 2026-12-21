//! `playpen hostile install-guest DIR` (bn-dn6z; plan §14.18, "Installing
//! the guest images"): the guest kernel and root image of a build are
//! checked against the pins compiled into playpen and installed where a
//! hostile run takes them, and a wrong or truncated image installs nothing.
//!
//! The real images come from `PLAYPEN_GUEST_IMAGES` (a build's `OUT`), else
//! from the cache a run reads (`$XDG_CACHE_HOME/playpen/guest`). Without
//! them the cases that need them fail, unless `PLAYPEN_HOSTILE_NO_IMAGES`
//! is set, which skips them. Each case installs into a cache home of its
//! own under `/var/tmp`. `PLAYPEN_BIN` names the executable under test.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

mod common;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest as _, Sha256};

const LOCK: &str = include_str!("../packaging/guest/guest.lock");
const IMAGES: [&str; 2] = ["vmlinux", "rootfs.ext4"];

fn pin(name: &str) -> String {
    LOCK.lines()
        .find_map(|l| {
            let mut w = l.split_whitespace();
            (w.next() == Some("output") && w.next() == Some(name))
                .then(|| w.next().map(str::to_owned))
                .flatten()
        })
        .unwrap_or_else(|| panic!("the lock pins no {name}"))
}

/// The SHA-256 of `bytes`, lowercase hex.
fn hex_sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn sha256_of(path: &Path) -> String {
    hex_sha256(&std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// Where the cases make their directories: `$TMPDIR`, else the target
/// directory's scratch (`CARGO_TARGET_TMPDIR`). It must be on a durable
/// local filesystem, as the guest image cache must.
fn scratch_root() -> PathBuf {
    std::env::var_os("TMPDIR")
        .filter(|t| !t.is_empty())
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from)
}

/// A new directory under [`scratch_root`], removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let p = scratch_root().join(format!("playpen-hi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
        Self(p)
    }

    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }

    fn guest(&self) -> PathBuf {
        self.cache().join("playpen/guest")
    }

    /// `playpen ARGS` with this cache home.
    fn playpen(&self, args: &[&str]) -> Output {
        Command::new(common::bin())
            .args(args)
            .env("XDG_CACHE_HOME", self.cache())
            .output()
            .unwrap_or_else(|e| panic!("{}: {e}", common::bin()))
    }

    fn listing(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.guest()).map_or_else(
            |_| Vec::new(),
            |rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        );
        v.sort();
        v
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn show(o: &Output) -> String {
    format!(
        "exit {:?}\nstdout: {}\nstderr: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// Where the real images are, checked against the lock, or `None` when
/// they are absent and the case may be skipped.
fn real_images() -> Option<PathBuf> {
    let dir = std::env::var_os("PLAYPEN_GUEST_IMAGES").map_or_else(
        || {
            std::env::var_os("XDG_CACHE_HOME")
                .map_or_else(
                    || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"),
                    PathBuf::from,
                )
                .join("playpen/guest")
        },
        PathBuf::from,
    );
    let there = IMAGES.iter().all(|n| dir.join(n).is_file());
    if !there && std::env::var_os("PLAYPEN_HOSTILE_NO_IMAGES").is_some() {
        println!("SKIPPED: no guest images in {}", dir.display());
        return None;
    }
    assert!(
        there,
        "no guest images in {} (build them with packaging/guest/build-guest.sh build DL OUT and set PLAYPEN_GUEST_IMAGES=OUT, or set PLAYPEN_HOSTILE_NO_IMAGES=1 to skip)",
        dir.display()
    );
    for n in IMAGES {
        assert_eq!(
            sha256_of(&dir.join(n)),
            pin(n),
            "{}/{n} is not the pinned image",
            dir.display()
        );
    }
    Some(dir)
}

/// `playpen hostile install-guest FROM` under umask 077, as an operator's
/// shell may have it: the mode of the images must not come from it.
fn install_under_umask_077(t: &Scratch, from: &Path, json: bool) -> Output {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", "umask 077 && exec \"$0\" \"$@\"", common::bin()]);
    if json {
        c.args(["--format", "json"]);
    }
    c.args(["hostile", "install-guest"])
        .arg(from)
        .env("XDG_CACHE_HOME", t.cache())
        .output()
        .unwrap_or_else(|e| panic!("/bin/sh: {e}"))
}

/// The images of a build install, as the pins say, readable by the VMM and
/// writable by no one (whatever the umask), in a 0700 directory; then a run
/// takes them: it gets past the images and is refused for the next thing it
/// lacks, Firecracker.
#[test]
fn the_pinned_images_install_and_a_run_takes_them() {
    let Some(from) = real_images() else { return };
    let scratch = Scratch::new("ok");
    let ran = install_under_umask_077(&scratch, &from, true);
    assert_eq!(ran.status.code(), Some(0), "{}", show(&ran));
    let out: serde_json::Value =
        serde_json::from_slice(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", show(&ran)));
    for (i, name) in IMAGES.iter().enumerate() {
        let path = scratch.guest().join(name);
        assert_eq!(out["images"][i]["name"], *name, "{out}");
        assert_eq!(
            out["images"][i]["path"],
            path.display().to_string(),
            "{out}"
        );
        assert_eq!(out["images"][i]["sha256"], pin(name).as_str(), "{out}");
        assert_eq!(sha256_of(&path), pin(name), "{name} as installed");
        let mode = std::fs::metadata(&path)
            .unwrap_or_else(|e| panic!("{e}"))
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o444, "{name}");
    }
    assert_eq!(scratch.listing(), vec!["rootfs.ext4", "vmlinux"]);
    let mode = std::fs::metadata(scratch.guest())
        .unwrap_or_else(|e| panic!("{e}"))
        .permissions()
        .mode();
    assert_eq!(mode & 0o7777, 0o700);
    // A run of this cache: its report names the installed images with
    // their pinned digests, and Firecracker, never fetched into this cache,
    // is what refuses it (a run's refusal exits 1, nothing started).
    let ran = scratch.playpen(&[
        "run",
        "--profile",
        "hostile-preview",
        "--experimental-hostile-preview",
        "--format",
        "json",
        "--allow",
        "198.51.100.1:9/tcp",
        "--",
        "true",
    ]);
    println!("{}", String::from_utf8_lossy(&ran.stderr));
    assert_eq!(ran.status.code(), Some(1), "{}", show(&ran));
    let report: serde_json::Value =
        serde_json::from_slice(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", show(&ran)));
    assert_eq!(report["outcome"], "not_started", "{report}");
    let msg = report["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("has not been fetched; run `playpen hostile fetch`"),
        "{msg}"
    );
    for (i, name) in IMAGES.iter().enumerate() {
        let img = &report["hostile"]["images"][i];
        assert_eq!(img["name"], *name, "{report}");
        assert_eq!(
            img["path"],
            scratch.guest().join(name).display().to_string(),
            "{img}"
        );
        assert_eq!(img["before"], pin(name).as_str(), "{img}");
    }
}

/// `playpen run` of the hostile preview with `ARGS` after `--`, as the
/// cases start it: one grant in TEST-NET-2, a JSON report.
fn hostile_run(t: &Scratch, extra: &[&str], command: &[&str]) -> Command {
    let mut c = Command::new(common::bin());
    c.args([
        "run",
        "--profile",
        "hostile-preview",
        "--experimental-hostile-preview",
        "--format",
        "json",
        "--allow",
        "198.51.100.1:9/tcp",
    ])
    .args(extra)
    .arg("--")
    .args(command)
    .env("XDG_CACHE_HOME", t.cache())
    .stdin(Stdio::null());
    c
}

/// Makes the guest directory as `install-guest` would (0700 under a 0700
/// `playpen`) and writes `files` (name, bytes) in it, mode 0444.
fn guest_dir_with(t: &Scratch, files: &[(&str, &[u8])]) {
    for d in [t.cache(), t.cache().join("playpen"), t.guest()] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    for (n, b) in files {
        let p = t.guest().join(n);
        std::fs::write(&p, b).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444))
            .unwrap_or_else(|e| panic!("{e}"));
    }
}

/// F1: a run whose cache holds an image that is not the pinned one is
/// refused before anything starts (exit 1, `not_started`), naming the file
/// and both digests. The wrong kernel needs no real image; the wrong root
/// image beside the right kernel needs the real kernel.
#[test]
fn a_run_with_an_image_that_is_not_the_pinned_one_is_refused_before_boot() {
    let refused = |t: &Scratch, image: &str, actual: &str| {
        let ran = hostile_run(t, &[], &["true"])
            .output()
            .unwrap_or_else(|e| panic!("{}: {e}", common::bin()));
        println!("{}", String::from_utf8_lossy(&ran.stderr));
        assert_eq!(ran.status.code(), Some(1), "{}", show(&ran));
        let report: serde_json::Value =
            serde_json::from_slice(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", show(&ran)));
        assert_eq!(report["outcome"], "not_started", "{report}");
        let msg = report["message"].as_str().unwrap_or_default();
        let path = t.guest().join(image);
        assert!(
            msg.contains(&format!(
                "{} has SHA-256 {actual}, not the pinned {}",
                path.display(),
                pin(image)
            )),
            "{msg}"
        );
        assert!(msg.contains("playpen hostile install-guest OUT"), "{msg}");
    };
    let t = Scratch::new("wrongrun");
    let kernel = b"not the pinned kernel".as_slice();
    guest_dir_with(
        &t,
        &[("vmlinux", kernel), ("rootfs.ext4", b"nor the root image")],
    );
    refused(&t, "vmlinux", &hex_sha256(kernel));
    let Some(real) = real_images() else { return };
    let t = Scratch::new("wrongrunroot");
    let kernel = std::fs::read(real.join("vmlinux")).unwrap_or_else(|e| panic!("{e}"));
    let rootfs = std::fs::read(real.join("rootfs.ext4")).unwrap_or_else(|e| panic!("{e}"));
    let mut changed = rootfs;
    changed.push(0);
    guest_dir_with(&t, &[("vmlinux", &kernel), ("rootfs.ext4", &changed)]);
    refused(&t, "rootfs.ext4", &hex_sha256(&changed));
}

/// Writes `files` (name, bytes) into a new source directory.
fn source(t: &Scratch, files: &[(&str, &[u8])]) -> String {
    let dir = t.0.join("from");
    std::fs::create_dir(&dir).unwrap_or_else(|e| panic!("{e}"));
    for (n, b) in files {
        std::fs::write(dir.join(n), b).unwrap_or_else(|e| panic!("{e}"));
    }
    dir.display().to_string()
}

/// The refusal: exit 2, both digests of the image named, nothing installed.
fn refused_installing_nothing(t: &Scratch, from: &str, image: &str, actual: &str) {
    let o = t.playpen(&["hostile", "install-guest", from]);
    let err = String::from_utf8_lossy(&o.stderr);
    println!("{err}");
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));
    assert!(
        err.contains("refused:") && err.contains("nothing was installed"),
        "{}",
        show(&o)
    );
    assert!(err.contains(&format!("{from}/{image}")), "{}", show(&o));
    assert!(
        err.contains(&pin(image)) && err.contains(actual),
        "{}",
        show(&o)
    );
    assert!(t.listing().is_empty(), "{:?}", t.listing());
    assert!(o.stdout.is_empty(), "{}", show(&o));
}

/// Plant: images of another build (not the pinned ones) are refused, and
/// nothing is installed. Needs no real image.
#[test]
fn an_image_that_is_not_the_pinned_one_installs_nothing() {
    let t = Scratch::new("wrongpin");
    let kernel = b"not the pinned kernel".as_slice();
    let from = source(
        &t,
        &[("vmlinux", kernel), ("rootfs.ext4", b"nor the root image")],
    );
    let actual = hex_sha256(kernel);
    refused_installing_nothing(&t, &from, "vmlinux", &actual);
}

/// Plant: a download of the root image cut short, beside the right kernel,
/// is refused, and the kernel is not installed either.
#[test]
fn a_truncated_root_image_installs_nothing() {
    let Some(real) = real_images() else { return };
    let t = Scratch::new("truncated");
    let kernel = std::fs::read(real.join("vmlinux")).unwrap_or_else(|e| panic!("{e}"));
    let rootfs = std::fs::read(real.join("rootfs.ext4")).unwrap_or_else(|e| panic!("{e}"));
    let cut = &rootfs[..rootfs.len() / 3];
    let from = source(&t, &[("vmlinux", &kernel), ("rootfs.ext4", cut)]);
    let actual = hex_sha256(cut);
    refused_installing_nothing(&t, &from, "rootfs.ext4", &actual);
}

/// Firecracker as `playpen hostile fetch` left it in the operator's cache,
/// or `None` when it is absent and the case may be skipped.
fn real_firecracker() -> Option<PathBuf> {
    let p = std::env::var_os("XDG_CACHE_HOME")
        .map_or_else(
            || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"),
            PathBuf::from,
        )
        .join("playpen/firecracker/v1.18.0/firecracker");
    if !p.is_file() && std::env::var_os("PLAYPEN_HOSTILE_NO_IMAGES").is_some() {
        println!("SKIPPED: no Firecracker at {}", p.display());
        return None;
    }
    assert!(
        p.is_file(),
        "no Firecracker at {} (run playpen hostile fetch, or set PLAYPEN_HOSTILE_NO_IMAGES=1 to skip)",
        p.display()
    );
    Some(p)
}

/// Whether a run holds the images: another descriptor of the directory
/// cannot take it exclusive.
fn held_by_a_run(dir: &Path) -> bool {
    let f = std::fs::File::open(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    matches!(f.try_lock(), Err(std::fs::TryLockError::WouldBlock))
}

/// A cache with the pinned images, installed under umask 077, and the
/// fetched Firecracker, as `playpen hostile fetch` leaves it.
fn cache_for_a_vm(t: &Scratch, from: &Path, firecracker: &Path) {
    let o = install_under_umask_077(t, from, false);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
    let fc_dir = t.cache().join("playpen/firecracker/v1.18.0");
    std::fs::create_dir_all(&fc_dir).unwrap_or_else(|e| panic!("{e}"));
    for d in [fc_dir.parent().unwrap_or(&fc_dir), &fc_dir] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let fc = fc_dir.join("firecracker");
    std::fs::copy(firecracker, &fc).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&fc, std::fs::Permissions::from_mode(0o500))
        .unwrap_or_else(|e| panic!("{e}"));
}

/// The guest's command, which prints `up` once it runs, then sleeps.
const UP_THEN_SLEEP: &str = "import time; print('up', flush=True); time.sleep(SECS)";

/// Starts a run of a guest that prints `up` and sleeps `secs`, its
/// output kept in `art`, and waits until the host has received `up`: the
/// VM has booted and the command runs.
fn start_until_up(t: &Scratch, art: &Path, secs: u32) -> std::process::Child {
    let art_s = art.display().to_string();
    let job = UP_THEN_SLEEP.replace("SECS", &secs.to_string());
    let mut run = hostile_run(t, &["--artifacts", &art_s], &["python3", "-c", &job])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{}: {e}", common::bin()));
    let start = Instant::now();
    loop {
        let out = std::fs::read(art.join("stdout")).unwrap_or_default();
        if out.starts_with(b"up\n") {
            return run;
        }
        if let Ok(Some(st)) = run.try_wait() {
            panic!("the run ended ({st}) before its guest was up");
        }
        if start.elapsed() > Duration::from_secs(120) {
            let _ = run.kill();
            panic!("the guest was not up after 120 s");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A run keeps its images from its check of the pins to its check after
/// the VMM (review th-7v0v36): once its guest is up, the run still holds
/// the lock, and an install then is refused, naming the run, and changes
/// nothing; the run ends with the pinned images before and after, and the
/// install goes through once it has ended. Needs this host to pass the
/// hostile preview's qualification.
#[test]
fn an_install_while_a_run_uses_the_images_is_refused() {
    let Some(from) = real_images() else { return };
    let Some(firecracker) = real_firecracker() else {
        return;
    };
    let t = Scratch::new("held");
    cache_for_a_vm(&t, &from, &firecracker);
    let run = start_until_up(&t, &t.0.join("art"), 15);
    assert!(
        held_by_a_run(&t.guest()),
        "the run let go of its images before its guest was up"
    );
    let o = t.playpen(&["hostile", "install-guest", &from.display().to_string()]);
    let err = String::from_utf8_lossy(&o.stderr);
    println!("{err}");
    assert_eq!(o.status.code(), Some(2), "{}", show(&o));
    assert!(
        err.contains(&format!(
            "{} is locked by PID {} (",
            t.guest().display(),
            run.id()
        )) && err.contains("; shared)")
            && err.contains("nothing was installed"),
        "{}",
        show(&o)
    );
    assert!(
        held_by_a_run(&t.guest()),
        "the run let go of its images before the refused install was checked"
    );
    let ran = run
        .wait_with_output()
        .unwrap_or_else(|e| panic!("{}: {e}", common::bin()));
    println!("{}", String::from_utf8_lossy(&ran.stderr));
    assert_eq!(ran.status.code(), Some(0), "{}", show(&ran));
    let report: serde_json::Value =
        serde_json::from_slice(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", show(&ran)));
    for (i, name) in IMAGES.iter().enumerate() {
        let img = &report["hostile"]["images"][i];
        assert_eq!(img["before"], pin(name).as_str(), "{img}");
        assert_eq!(img["after"], pin(name).as_str(), "{img}");
    }
    assert_eq!(scratch_listing_and_pins(&t), vec!["rootfs.ext4", "vmlinux"]);
    assert!(!held_by_a_run(&t.guest()), "the run kept its images");
    let o = t.playpen(&["hostile", "install-guest", &from.display().to_string()]);
    assert_eq!(o.status.code(), Some(0), "{}", show(&o));
}

/// The guest directory's names, each image checked against its pin.
fn scratch_listing_and_pins(t: &Scratch) -> Vec<String> {
    for n in IMAGES {
        assert_eq!(sha256_of(&t.guest().join(n)), pin(n), "{n}");
    }
    t.listing()
}

/// F3 (the spike's C03 negative): an image changed while the guest runs is
/// reported by the run's second hash, which fails the run: exit 1,
/// `images_unchanged` false, and a problem naming the file and both
/// digests. Needs this host to pass the hostile preview's qualification.
#[test]
fn an_image_changed_during_a_run_fails_it() {
    use std::io::Write as _;
    let Some(from) = real_images() else { return };
    let Some(firecracker) = real_firecracker() else {
        return;
    };
    let t = Scratch::new("changed");
    cache_for_a_vm(&t, &from, &firecracker);
    let run = start_until_up(&t, &t.0.join("art"), 5);
    // As another writer of the operator's would: the lock does not stop it.
    let k = t.guest().join("vmlinux");
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o644))
        .unwrap_or_else(|e| panic!("{e}"));
    std::fs::OpenOptions::new()
        .append(true)
        .open(&k)
        .and_then(|mut f| f.write_all(b"\0"))
        .unwrap_or_else(|e| panic!("{}: {e}", k.display()));
    let after = sha256_of(&k);
    let ran = run
        .wait_with_output()
        .unwrap_or_else(|e| panic!("{}: {e}", common::bin()));
    println!("{}", String::from_utf8_lossy(&ran.stderr));
    assert_eq!(ran.status.code(), Some(1), "{}", show(&ran));
    let report: serde_json::Value =
        serde_json::from_slice(&ran.stdout).unwrap_or_else(|e| panic!("{e}: {}", show(&ran)));
    let td = &report["hostile"]["teardown"];
    assert_eq!(td["images_unchanged"], false, "{td}");
    let want = format!(
        "vmlinux ({}) changed: SHA-256 {} before, {after} after",
        k.display(),
        pin("vmlinux")
    );
    assert!(
        td["problems"]
            .as_array()
            .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(want.as_str()))),
        "{want}: {td}"
    );
    let img = &report["hostile"]["images"][0];
    assert_eq!(img["before"], pin("vmlinux").as_str(), "{img}");
    assert_eq!(img["after"], after.as_str(), "{img}");
    assert_eq!(
        report["hostile"]["images"][1]["after"],
        pin("rootfs.ext4").as_str()
    );
}
