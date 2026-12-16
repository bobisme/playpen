//! Tests of the guest images' install. The images are made here, and the
//! pins come from `Pin::for_test`, but for the test of the compiled-in pins.

use std::os::unix::fs::DirBuilderExt as _;

use sha2::{Digest as _, Sha256};

use super::*;

/// Where the tests make their directories: `$TMPDIR`, else `target/tmp` of
/// this tree (as `CARGO_TARGET_TMPDIR` is for integration tests), else
/// `/var/tmp` (a tree copied without its `target`). It must be on a durable
/// local filesystem, as the guest image cache must.
pub(super) fn scratch_root() -> PathBuf {
    if let Some(t) = std::env::var_os("TMPDIR").filter(|t| !t.is_empty()) {
        return PathBuf::from(t);
    }
    let target = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
    if target.is_dir() {
        let p = target.join("tmp");
        std::fs::create_dir_all(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        return p;
    }
    PathBuf::from("/var/tmp")
}

/// A directory under [`scratch_root`], removed on drop. Made 0700 so that
/// it may be a cache home's parent.
struct TestDir(PathBuf);

impl TestDir {
    fn new(name: &str) -> Self {
        let p = scratch_root().join(format!("playpen-gi-{name}-{}", std::process::id()));
        if p.exists() {
            let _ = std::fs::remove_dir_all(&p);
        }
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&p)
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        std::fs::create_dir(p.join("from")).unwrap_or_else(|e| panic!("{e}"));
        Self(p)
    }

    fn cache(&self) -> Cache {
        Cache::at(self.0.join("cache"))
    }

    /// Where the images are installed.
    fn guest(&self) -> PathBuf {
        self.0.join("cache/playpen/guest")
    }

    /// Writes `name` in the source directory.
    fn source(&self, name: &str, bytes: &[u8]) {
        let p = self.from().join(name);
        std::fs::write(&p, bytes).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    }

    fn from(&self) -> PathBuf {
        self.0.join("from")
    }

    /// The names in the guest directory.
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

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const KERNEL: &[u8] = b"a kernel image, for the test";
const ROOTFS: &[u8] = b"a root image, for the test; longer than the kernel";

fn sha(b: &[u8]) -> Sha256Digest {
    Sha256::digest(b).into()
}

/// Pins for `KERNEL` and `ROOTFS`, with caps of 1 KiB.
fn pins() -> [Pin; 2] {
    [
        Pin::for_test("vmlinux", sha(KERNEL), 1024),
        Pin::for_test("rootfs.ext4", sha(ROOTFS), 1024),
    ]
}

fn err<T: std::fmt::Debug>(r: Result<T, Error>) -> Error {
    match r {
        Ok(v) => panic!("expected a refusal, got {v:?}"),
        Err(e) => e,
    }
}

/// The two right images install, readable by all and writable by none, in
/// a 0700 directory, with nothing else left there.
#[test]
fn the_pinned_images_are_installed_where_a_run_looks() {
    let t = TestDir::new("ok");
    t.source("vmlinux", KERNEL);
    t.source("rootfs.ext4", ROOTFS);
    let got = install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        got.iter().map(|i| (i.name, i.sha256)).collect::<Vec<_>>(),
        vec![("vmlinux", sha(KERNEL)), ("rootfs.ext4", sha(ROOTFS))]
    );
    assert_eq!(got[0].path, t.guest().join("vmlinux"));
    assert_eq!(
        std::fs::read(t.guest().join("vmlinux")).ok().as_deref(),
        Some(KERNEL)
    );
    assert_eq!(
        std::fs::read(t.guest().join("rootfs.ext4")).ok().as_deref(),
        Some(ROOTFS)
    );
    assert_eq!(t.listing(), vec!["rootfs.ext4", "vmlinux"]);
    for name in ["vmlinux", "rootfs.ext4"] {
        let m = std::fs::metadata(t.guest().join(name)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.permissions().mode() & 0o7777, 0o444, "{name}");
    }
    let m = std::fs::metadata(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(m.permissions().mode() & 0o7777, 0o700);
    // Again, over the installed files.
    install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t.listing(), vec!["rootfs.ext4", "vmlinux"]);
}

/// Installs the right images, so a test can check they survive a refusal.
fn installed(t: &TestDir) {
    t.source("vmlinux", KERNEL);
    t.source("rootfs.ext4", ROOTFS);
    install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
}

/// Neither image was replaced, and nothing staged is left.
fn unchanged(t: &TestDir) {
    assert_eq!(
        std::fs::read(t.guest().join("vmlinux")).ok().as_deref(),
        Some(KERNEL)
    );
    assert_eq!(
        std::fs::read(t.guest().join("rootfs.ext4")).ok().as_deref(),
        Some(ROOTFS)
    );
    assert_eq!(t.listing(), vec!["rootfs.ext4", "vmlinux"]);
}

/// Plant: an image of another build (a wrong pin) is refused, naming the
/// file and both digests, and nothing is installed: the cache keeps the
/// images it had, and holds no new file.
#[test]
fn an_image_that_is_not_the_pinned_one_is_refused_and_nothing_is_installed() {
    let t = TestDir::new("wrongpin");
    installed(&t);
    let other = b"another build of the kernel".as_slice();
    t.source("vmlinux", other);
    let e = err(install_pins(&pins(), &t.cache(), &t.from()));
    println!("refused: {e}");
    match &e {
        Error::Mismatch {
            file,
            expected,
            actual,
            ..
        } => {
            assert!(file.contains("from/vmlinux"), "{file}");
            assert_eq!((*expected, *actual), (sha(KERNEL), sha(other)));
        }
        e => panic!("not a mismatch: {e}"),
    }
    assert!(e.is_refusal());
    assert!(e.to_string().contains(&hex(&sha(KERNEL))), "{e}");
    unchanged(&t);
}

/// Plant: a truncated download of the root image, after a right kernel, is
/// refused; the kernel, though it matched, is not renamed into place
/// either, so no image is replaced unless both match.
#[test]
fn a_truncated_image_is_refused_and_the_other_is_not_installed_either() {
    let t = TestDir::new("truncated");
    installed(&t);
    let new_kernel = b"the kernel of a later build".as_slice();
    let pins = [
        Pin::for_test("vmlinux", sha(new_kernel), 1024),
        Pin::for_test("rootfs.ext4", sha(ROOTFS), 1024),
    ];
    t.source("vmlinux", new_kernel);
    t.source("rootfs.ext4", &ROOTFS[..ROOTFS.len() / 2]);
    let e = err(install_pins(&pins, &t.cache(), &t.from()));
    println!("refused: {e}");
    assert!(
        matches!(&e, Error::Mismatch { file, .. } if file.contains("from/rootfs.ext4")),
        "{e}"
    );
    unchanged(&t);
    // Into an empty cache: nothing at all is installed.
    let t = TestDir::new("truncated-empty");
    t.source("vmlinux", new_kernel);
    t.source("rootfs.ext4", &ROOTFS[..ROOTFS.len() / 2]);
    err(install_pins(&pins, &t.cache(), &t.from()));
    assert!(t.listing().is_empty(), "{:?}", t.listing());
}

/// A source that is a symbolic link, not a regular file, missing, or over
/// its cap is refused before anything is copied.
#[test]
fn sources_that_break_a_rule_are_refused() {
    let t = TestDir::new("sources");
    installed(&t);
    let refused = |what: &str| {
        let e = err(install_pins(&pins(), &t.cache(), &t.from()));
        println!("refused: {e}");
        assert!(matches!(e, Error::Refused(_)), "{e}");
        assert!(e.to_string().contains(what), "{e}");
        unchanged(&t);
    };
    // A link to the right bytes.
    std::fs::write(t.0.join("real"), ROOTFS).unwrap_or_else(|e| panic!("{e}"));
    std::fs::remove_file(t.from().join("rootfs.ext4")).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(t.0.join("real"), t.from().join("rootfs.ext4"))
        .unwrap_or_else(|e| panic!("{e}"));
    refused("is a symbolic link");
    std::fs::remove_file(t.from().join("rootfs.ext4")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::create_dir(t.from().join("rootfs.ext4")).unwrap_or_else(|e| panic!("{e}"));
    refused("is not a regular file");
    std::fs::remove_dir(t.from().join("rootfs.ext4")).unwrap_or_else(|e| panic!("{e}"));
    refused("is not there");
    t.source("rootfs.ext4", &[0u8; 1025]);
    refused("is larger than 1024 bytes");
}

/// A killed install's staged file is removed by the next install, and a
/// run, which takes only the two names, never reads it.
#[test]
fn what_a_killed_install_left_is_removed_by_the_next() {
    let t = TestDir::new("stale");
    installed(&t);
    let stale = t.guest().join(".install-1-2-vmlinux");
    std::fs::write(&stale, b"half a kern").unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t.listing().len(), 3);
    install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(t.listing(), vec!["rootfs.ext4", "vmlinux"]);
}

/// The cache's own rules: a guest directory open to the group, or one that
/// is a symbolic link, is refused, as Firecracker's is.
#[test]
fn a_cache_with_a_symlink_or_open_mode_is_refused() {
    let t = TestDir::new("cache");
    installed(&t);
    std::fs::set_permissions(t.guest(), std::fs::Permissions::from_mode(0o750))
        .unwrap_or_else(|e| panic!("{e}"));
    let e = err(install_pins(&pins(), &t.cache(), &t.from()));
    println!("refused: {e}");
    assert!(e.to_string().contains("mode 0700"), "{e}");
    std::fs::set_permissions(t.guest(), std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let elsewhere = t.0.join("elsewhere");
    std::fs::rename(t.guest(), &elsewhere).unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&elsewhere, t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let e = err(install_pins(&pins(), &t.cache(), &t.from()));
    println!("refused: {e}");
    assert!(
        e.to_string()
            .contains("is a symbolic link or not a directory"),
        "{e}"
    );
}

/// The compiled-in pins are the lock's `output` lines, as a run reads them.
#[test]
fn the_compiled_pins_are_the_locks_outputs() {
    let pins = Pin::compiled().unwrap_or_else(|e| panic!("{e}"));
    let lock = include_str!("../packaging/guest/guest.lock");
    for p in &pins {
        let line = format!("output {} {} {}", p.name(), hex(&p.sha256), p.cap);
        assert!(lock.lines().any(|l| l == line), "no line {line}");
        assert_eq!(
            crate::hostile::pinned(p.name()),
            Some(hex(&p.sha256).as_str())
        );
    }
    assert_eq!(pins.clone().map(|p| p.cap), [18_774_848, 134_217_728]);
    assert_eq!(pins.map(|p| p.name()), ["vmlinux", "rootfs.ext4"]);
    assert_eq!(parse_hex("AB"), None);
    assert_eq!(parse_hex(&"A".repeat(64)), None);
}

/// While a run holds the images (`hostile::lock_images`, a shared lock),
/// an install is refused and changes nothing; once the run lets go, the
/// install goes through. The run's lock also keeps an installer's
/// exclusive lock out.
#[test]
fn an_install_is_refused_while_a_run_holds_the_images() {
    let t = TestDir::new("held");
    installed(&t);
    let (held, dir) = crate::hostile::lock_images(&t.cache()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(dir, t.guest());
    let other = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)),
        "the run's lock did not keep an exclusive lock out"
    );
    // A second run shares the images.
    let (second, _) = crate::hostile::lock_images(&t.cache()).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(t.from().join("rootfs.ext4"), b"other bytes").unwrap_or_else(|e| panic!("{e}"));
    let e = err(install_pins(
        &[
            Pin::for_test("vmlinux", sha(KERNEL), 1024),
            Pin::for_test("rootfs.ext4", sha(b"other bytes"), 1024),
        ],
        &t.cache(),
        &t.from(),
    ));
    assert!(matches!(e, Error::Refused(_)), "{e}");
    let msg = e.to_string();
    let me = std::process::id();
    assert!(
        msg.contains(&format!("{} is locked by PID {me} (", t.guest().display())),
        "{msg}"
    );
    assert!(msg.contains("; shared)"), "{msg}");
    assert!(!msg.contains("; exclusive)"), "{msg}");
    unchanged(&t);
    drop(held);
    drop(second);
    std::fs::write(t.from().join("rootfs.ext4"), ROOTFS).unwrap_or_else(|e| panic!("{e}"));
    install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
    unchanged(&t);
}

/// A run takes the images only through the same walk as an install: a
/// missing directory names how to install, and one another user could
/// change is refused.
#[test]
fn a_run_refuses_a_guest_directory_that_breaks_a_rule() {
    let t = TestDir::new("runwalk");
    let e = match crate::hostile::lock_images(&t.cache()) {
        Ok((_, d)) => panic!("{} was locked", d.display()),
        Err(e) => e,
    };
    assert!(e.contains("is not there"), "{e}");
    assert!(e.contains("playpen hostile install-guest OUT"), "{e}");
    installed(&t);
    std::fs::set_permissions(t.guest(), std::fs::Permissions::from_mode(0o770))
        .unwrap_or_else(|e| panic!("{e}"));
    let e = match crate::hostile::lock_images(&t.cache()) {
        Ok((_, d)) => panic!("{} was locked", d.display()),
        Err(e) => e,
    };
    assert!(e.contains("guest"), "{e}");
}

/// A lock is gone once its guard is dropped, even while a copy of the
/// descriptor lives on, as one does in a child forked without `exec` (a
/// copy shares the open file description, and with it the `flock`). Else
/// such a child of the test harness, or of a run, would keep installs out.
#[test]
fn a_dropped_lock_is_released_while_a_copy_of_its_descriptor_lives() {
    let t = TestDir::new("copy");
    installed(&t);
    let other = || std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    // A run's shared lock.
    let (held, _) = crate::hostile::lock_images(&t.cache()).unwrap_or_else(|e| panic!("{e}"));
    let copy = held.file.try_clone().unwrap_or_else(|e| panic!("{e}"));
    assert!(other().try_lock().is_err(), "the run's lock was not taken");
    drop(held);
    assert!(
        other().try_lock().is_ok(),
        "the run's lock outlived its guard in a copy of the descriptor"
    );
    drop(copy);
    // An install's exclusive lock.
    let f = other();
    f.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let excl = DirLock::held(f);
    let copy = excl.file.try_clone().unwrap_or_else(|e| panic!("{e}"));
    drop(excl);
    assert!(
        other().try_lock_shared().is_ok(),
        "the install's lock outlived its guard in a copy of the descriptor"
    );
    drop(copy);
    install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
    unchanged(&t);
}

/// F6: while another install holds the lock (exclusive), an install's
/// refusal names that holder and its kind, not a run.
#[test]
fn an_install_refused_by_another_install_names_it() {
    let t = TestDir::new("twoinstalls");
    installed(&t);
    let f = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    f.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let e = err(install_pins(&pins(), &t.cache(), &t.from()));
    let msg = e.to_string();
    println!("refused: {msg}");
    assert!(matches!(e, Error::Refused(_)), "{e}");
    let me = std::process::id();
    assert!(msg.contains(&format!("locked by PID {me} (")), "{msg}");
    assert!(msg.contains("; exclusive)"), "{msg}");
    assert!(!msg.contains("; shared)"), "{msg}");
    unchanged(&t);
}

/// The holders of a lock are found by the directory's device and inode,
/// with the kind of each lock, and a lock no one holds has none.
#[test]
fn the_holders_of_a_lock_are_named() {
    let t = TestDir::new("holders");
    installed(&t);
    let open = || std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let probe = open();
    assert_eq!(lock_holders(&probe), vec![]);
    assert_eq!(describe_holders(&[]), "another process");
    let first = open();
    first.try_lock_shared().unwrap_or_else(|e| panic!("{e}"));
    let second = open();
    second.try_lock_shared().unwrap_or_else(|e| panic!("{e}"));
    let me = std::process::id();
    assert_eq!(lock_holders(&probe), vec![(me, false), (me, false)]);
    let d = describe_holders(&lock_holders(&probe));
    assert!(d.starts_with(&format!("PID {me} (")), "{d}");
    drop((first, second));
    let excl = open();
    excl.try_lock().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(lock_holders(&probe), vec![(me, true)]);
}

/// F5: a run that finds an install's lock says so and waits for it, then
/// takes it once it is free; held past the bound, the run refuses, naming
/// the holder. A free lock is taken without a word.
#[test]
fn a_run_waits_for_an_install_within_a_bound_and_says_so() {
    use std::time::Duration;
    let t = TestDir::new("wait");
    installed(&t);
    let mut said = Vec::new();
    let (free, _) =
        crate::hostile::lock_images_within(&t.cache(), Duration::from_secs(5), &mut |l: &str| {
            said.push(l.to_owned());
        })
        .unwrap_or_else(|e| panic!("{e}"));
    drop(free);
    assert!(said.is_empty(), "{said:?}");
    // Held until the run has said it waits (so the holder it names is
    // still there when it reads /proc/locks, however loaded the host;
    // Mythos review F12), then let go after 300 ms more: the run waits,
    // then takes it.
    let install = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    install.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let (waiting, heard) = std::sync::mpsc::channel::<()>();
    let releaser = std::thread::spawn(move || {
        let _ = heard.recv_timeout(Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(300));
        drop(install);
    });
    let start = std::time::Instant::now();
    let (got, _) =
        crate::hostile::lock_images_within(&t.cache(), Duration::from_secs(5), &mut |l: &str| {
            said.push(l.to_owned());
            let _ = waiting.send(());
        })
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(start.elapsed() >= Duration::from_millis(250));
    releaser.join().unwrap_or_else(|_| panic!("releaser"));
    drop(got);
    let me = std::process::id();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("playpen: waiting up to 5 s for "),
        "{said:?}"
    );
    assert!(
        said[0].contains(&format!("locked by PID {me} (")),
        "{said:?}"
    );
    assert!(said[0].contains("; exclusive)"), "{said:?}");
    // Held past the bound: refused, naming the holder, within the bound
    // and not long after (the case fails rather than hangs).
    said.clear();
    let install = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    install.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let cache = t.cache();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = Vec::new();
        let r = crate::hostile::lock_images_within(
            &cache,
            Duration::from_millis(400),
            &mut |l: &str| lines.push(l.to_owned()),
        );
        let _ = tx.send((r.map(|_| ()), lines));
    });
    let (r, lines) = rx
        .recv_timeout(Duration::from_secs(10))
        .unwrap_or_else(|_| panic!("a run waited past its bound for an install's lock"));
    let e = r
        .err()
        .unwrap_or_else(|| panic!("the run took a lock an install held"));
    println!("refused: {e}");
    assert!(e.contains("is still locked by PID"), "{e}");
    assert!(e.contains("; exclusive)"), "{e}");
    assert_eq!(lines.len(), 1, "{lines:?}");
    drop(install);
}

/// F8: a guard dropped in a process other than the one that took the lock
/// (a forked child's copy) leaves the lock to its taker.
#[test]
fn a_guard_dropped_outside_its_taker_leaves_the_lock() {
    let t = TestDir::new("forkdrop");
    installed(&t);
    let f = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    f.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let mut lock = DirLock::held(f);
    let copy = lock.file.try_clone().unwrap_or_else(|e| panic!("{e}"));
    // As a child's copy of the guard: its PID is not this process's.
    lock.pid = std::process::id().wrapping_add(1);
    drop(lock);
    let other = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        matches!(
            other.try_lock_shared(),
            Err(std::fs::TryLockError::WouldBlock)
        ),
        "a guard dropped outside its taker released the lock"
    );
    drop(copy);
    assert!(other.try_lock_shared().is_ok());
}

/// F10: a directory of a staged file's name (no install makes one) does not
/// stop an install; a staged file beside it is still removed.
#[test]
fn a_directory_named_like_a_staged_file_does_not_stop_an_install() {
    let t = TestDir::new("stagedir");
    installed(&t);
    std::fs::create_dir(t.guest().join(".install-1-2-vmlinux")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(t.guest().join(".install-3-4-rootfs.ext4"), b"x")
        .unwrap_or_else(|e| panic!("{e}"));
    install_pins(&pins(), &t.cache(), &t.from()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        t.listing(),
        vec![".install-1-2-vmlinux", "rootfs.ext4", "vmlinux"]
    );
}

/// F9: a cache home under a directory another user may write is refused
/// before anything is made: the refused install leaves no directory.
#[test]
fn a_refused_cache_home_makes_nothing() {
    let t = TestDir::new("nomkdir");
    t.source("vmlinux", KERNEL);
    t.source("rootfs.ext4", ROOTFS);
    let open = t.0.join("open");
    std::fs::create_dir(&open).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o770))
        .unwrap_or_else(|e| panic!("{e}"));
    let home = open.join("a/cache");
    let e = err(install_pins(&pins(), &Cache::at(home), &t.from()));
    println!("refused: {e}");
    assert!(matches!(e, Error::Refused(_)), "{e}");
    assert!(e.to_string().contains(&*open.to_string_lossy()), "{e}");
    assert!(
        !open.join("a").exists(),
        "a refused install made {}",
        open.join("a").display()
    );
}

/// bn-cxk2: an image's URL is this playpen's release, `v` and its Cargo
/// version, then its name; a base given by `--url` replaces the release.
#[test]
fn the_download_url_is_this_playpens_release() {
    assert_eq!(
        image_url(&release_base(), "vmlinux"),
        format!(
            "https://github.com/bobisme/playpen/releases/download/v{}/vmlinux",
            env!("CARGO_PKG_VERSION")
        )
    );
    assert_eq!(
        image_url("https://mirror.example/x/", "rootfs.ext4"),
        "https://mirror.example/x/rootfs.ext4"
    );
}

/// bn-cxk2: a base that is not HTTPS, or that `/NAME` would not end, is
/// refused before anything is made or downloaded.
#[test]
fn a_base_url_that_is_not_https_is_refused_before_anything() {
    assert_eq!(check_base("https://localhost:8443/v0.2.1"), Ok(()));
    for bad in [
        "http://localhost/v0.2.1",
        "HTTPS://localhost",
        "https://",
        "https:///path",
        "ftp://x",
        "localhost/v0.2.1",
        "https://h/a?b=",
        "https://h/a#b",
        "https://h/a b",
        "https://h/a\nb",
        "https://{h,i}/a",
        "https://h/{a,b}",
    ] {
        assert!(
            matches!(check_base(bad), Err(Error::Refused(_))),
            "{bad:?} was not refused"
        );
    }
    let t = TestDir::new("nothttps");
    let called = std::cell::Cell::new(false);
    let e = err(download_then(
        &pins(),
        &t.cache(),
        "http://localhost/v0.2.1",
        &|_| {
            called.set(true);
            Ok(Vec::new())
        },
    ));
    assert!(matches!(e, Error::Refused(_)), "{e}");
    assert!(!called.get());
    assert!(
        !t.0.join("cache").exists(),
        "a refused download made the cache"
    );
}

/// The names in the cache's `playpen` directory.
fn playpen_listing(t: &TestDir) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(t.0.join("cache/playpen")).map_or_else(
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

/// bn-cxk2: a download that fails (here no server answers) hands nothing
/// to the install and leaves no directory of its own.
#[test]
fn a_failed_download_installs_nothing_and_leaves_nothing() {
    let t = TestDir::new("dlfail");
    let called = std::cell::Cell::new(false);
    // Port 1 on the loopback: nothing listens there, so curl's connection
    // is refused at once; no packet leaves the host.
    let e = err(download_then(
        &pins(),
        &t.cache(),
        "https://127.0.0.1:1",
        &|_| {
            called.set(true);
            Ok(Vec::new())
        },
    ));
    println!("failed: {e}");
    assert!(matches!(e, Error::Failed(_)), "{e}");
    assert!(e.to_string().contains("https://127.0.0.1:1/vmlinux"), "{e}");
    assert!(!called.get(), "the install ran after a failed download");
    assert_eq!(playpen_listing(&t), Vec::<String>::new());
}

/// bn-cxk2: what a killed download left (a directory named for a PID that
/// is no live process) is removed by the next download, by its two image
/// names; one of a live process, one holding anything else, and a file of
/// such a name are left.
#[test]
fn what_a_killed_download_left_is_removed_by_the_next() {
    let t = TestDir::new("dlleft");
    let playpen = t.0.join("cache/playpen");
    std::fs::create_dir_all(&playpen).unwrap_or_else(|e| panic!("{e}"));
    let ns = own_pid_namespace().unwrap_or_else(|| panic!("no /proc/self/ns/pid"));
    // PID 4194304 is above the largest PID Linux gives (2^22).
    let dead = playpen.join(format!(".guest-download-{ns}-4194304-1"));
    let other = playpen.join(format!(".guest-download-{ns}-4194304-2"));
    let live = playpen.join(format!(".guest-download-{ns}-{}-3", std::process::id()));
    // Another PID namespace's download (a container sharing the cache):
    // its PID means nothing here, so it is left.
    let foreign = playpen.join(format!(".guest-download-{}-4194304-5", ns + 1));
    for d in [&dead, &other, &live, &foreign] {
        std::fs::create_dir(d).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d.join("vmlinux"), b"k").unwrap_or_else(|e| panic!("{e}"));
    }
    std::fs::write(dead.join("rootfs.ext4"), b"r").unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(other.join("notes"), b"n").unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(
        playpen.join(format!(".guest-download-{ns}-4194304-4")),
        b"f",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let dir = File::open(&playpen).unwrap_or_else(|e| panic!("{e}"));
    remove_dead_downloads(&dir, &playpen);
    let live_name = live
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let mut want = vec![
        format!(".guest-download-{ns}-4194304-2"),
        format!(".guest-download-{ns}-4194304-4"),
        format!(".guest-download-{}-4194304-5", ns + 1),
        live_name,
    ];
    want.sort();
    assert_eq!(playpen_listing(&t), want);
    assert!(!other.join("vmlinux").exists() && other.join("notes").exists());
    assert!(live.join("vmlinux").exists());
    assert!(
        foreign.join("vmlinux").exists(),
        "another namespace's download was judged here"
    );
}

/// bn-cxk2 review (F1, the reviewer's test): a symbolic link named like a
/// dead download's directory is not followed: the directory it names
/// keeps its files, and the link stays.
#[test]
fn a_link_named_like_a_dead_download_is_not_followed() {
    let t = TestDir::new("dllink");
    let playpen = t.0.join("cache/playpen");
    let guest = playpen.join("guest");
    std::fs::create_dir_all(&guest).unwrap_or_else(|e| panic!("{e}"));
    for n in ["vmlinux", "rootfs.ext4"] {
        std::fs::write(guest.join(n), b"x").unwrap_or_else(|e| panic!("{e}"));
    }
    let ns = own_pid_namespace().unwrap_or_else(|| panic!("no /proc/self/ns/pid"));
    let link = playpen.join(format!(".guest-download-{ns}-4194304-1"));
    std::os::unix::fs::symlink("guest", &link).unwrap_or_else(|e| panic!("{e}"));
    let dir = File::open(&playpen).unwrap_or_else(|e| panic!("{e}"));
    remove_dead_downloads(&dir, &playpen);
    assert!(
        guest.join("vmlinux").exists() && guest.join("rootfs.ext4").exists(),
        "the cleanup followed the link"
    );
    assert!(
        link.symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink()),
        "the link was removed"
    );
}

/// bn-cxk2 review (F4): a base with a user name or password is refused
/// without printing it.
#[test]
fn a_base_url_with_a_password_is_refused_and_not_printed() {
    for bad in [
        "https://someone:hunter2@mirror.example/v1",
        "https://hunter2@mirror.example",
        "http://someone:hunter2@mirror.example/v1",
        "someone:hunter2@mirror.example/v1",
    ] {
        let e = check_base(bad).err();
        assert!(matches!(e, Some(Error::Refused(_))), "{bad:?}: {e:?}");
        let msg = e.map_or_else(String::new, |e| e.to_string());
        assert!(msg.contains("user name or password"), "{msg}");
        assert!(!msg.contains("hunter2"), "{msg}");
    }
    // An @ in the path is no user name.
    assert_eq!(check_base("https://mirror.example/a@b/v1"), Ok(()));
}

/// bn-cxk2 review (F9): a pin needs its digest and its size, and the
/// refusal names which is missing.
#[test]
fn a_pin_needs_its_digest_and_size_and_says_which_is_missing() {
    let a = "a".repeat(64);
    let p =
        Pin::from_line("vmlinux", (Some(a.as_str()), Some(7))).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((p.name(), p.cap), ("vmlinux", 7));
    let e = err(Pin::from_line("vmlinux", (Some(a.as_str()), None)));
    assert!(
        e.to_string()
            .contains("pins the SHA-256 of vmlinux but not its size"),
        "{e}"
    );
    let e = err(Pin::from_line("vmlinux", (None, Some(7))));
    assert!(e.to_string().contains("pins no vmlinux"), "{e}");
}
