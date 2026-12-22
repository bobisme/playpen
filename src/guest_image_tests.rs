//! Tests of the guest images' install. The images are made here, and the
//! pins come from `Pin::for_test`, but for the test of the compiled-in pins.

use std::os::unix::fs::DirBuilderExt as _;

use sha2::{Digest as _, Sha256};

use super::*;
use crate::forked_tests::unlock;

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
    // Each probe that takes the lock gives it back by `unlock`: a child
    // another test thread forks may hold a copy of the probe's descriptor
    // (bn-kmq3).
    let probe = other();
    assert!(
        probe.try_lock().is_ok(),
        "the run's lock outlived its guard in a copy of the descriptor"
    );
    unlock(probe);
    drop(copy);
    // An install's exclusive lock.
    let f = other();
    f.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let excl = DirLock::held(f);
    let copy = excl.file.try_clone().unwrap_or_else(|e| panic!("{e}"));
    drop(excl);
    let probe = other();
    assert!(
        probe.try_lock_shared().is_ok(),
        "the install's lock outlived its guard in a copy of the descriptor"
    );
    unlock(probe);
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

/// In a forked child: closes every descriptor but `keep` (and 0 to 2), so
/// the child holds no lock another test took through a descriptor it
/// inherited. System calls only.
///
/// # Safety
/// Closes descriptors the child's copies of Rust objects still name; the
/// child must use none of them and end by `_exit`.
unsafe fn keep_only(keep: [i32; 2]) {
    let (lo, hi) = (keep[0].min(keep[1]), keep[0].max(keep[1]));
    let spans = [(3, lo - 1), (lo + 1, hi - 1), (hi + 1, i32::MAX)];
    for (first, last) in spans {
        if first <= last {
            // SAFETY: close_range takes integers only.
            unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    first.unsigned_abs(),
                    last.unsigned_abs(),
                    0u32,
                );
            }
        }
    }
}

/// The holders of a lock are found by the directory's device and inode,
/// with the kind of each lock, and a lock no one holds has none.
#[test]
fn the_holders_of_a_lock_are_named() {
    let t = TestDir::new("holders");
    installed(&t);
    let open = || std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let probe = open();
    assert_eq!(lock_holders(&probe).found, vec![]);
    assert_eq!(describe_holders(&Holders::default()), "another process");
    let first = open();
    first.try_lock_shared().unwrap_or_else(|e| panic!("{e}"));
    let second = open();
    second.try_lock_shared().unwrap_or_else(|e| panic!("{e}"));
    let me = std::process::id();
    assert_eq!(lock_holders(&probe).found, vec![(me, false), (me, false)]);
    let d = describe_holders(&lock_holders(&probe));
    assert!(d.starts_with(&format!("PID {me} (")), "{d}");
    // Unlocked, not only closed: a child another test thread forks keeps
    // copies of these descriptors until its exec, and with them the locks
    // (bn-kmq3).
    unlock(first);
    unlock(second);
    let excl = open();
    excl.try_lock().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(lock_holders(&probe).found, vec![(me, true)]);
}

/// bn-1svo: a search that stopped short says so and how many processes it
/// did not check, and whether /proc may not have listed them all, beside
/// what it named or in place of it, so neither an empty nor a partial list
/// reads as a whole one.
#[test]
fn a_search_that_stopped_short_says_so() {
    let short = |found: Vec<(u32, bool)>, processes, unlisted| Holders {
        found,
        unchecked: Some(Unchecked {
            processes,
            unlisted,
        }),
    };
    assert_eq!(
        describe_holders(&short(vec![], 893, false)),
        "another process (the search for the holder stopped short: 893 processes were not checked)"
    );
    assert_eq!(
        describe_holders(&short(vec![], 0, true)),
        "another process (the search for the holder stopped short: processes /proc may not have listed were not checked)"
    );
    assert_eq!(
        describe_holders(&short(vec![], 2, true)),
        "another process (the search for the holder stopped short: 2 processes were not checked, nor processes /proc may not have listed)"
    );
    let me = std::process::id();
    let d = describe_holders(&short(vec![(me, true)], 1, false));
    assert!(d.starts_with(&format!("PID {me} (")), "{d}");
    assert!(
        d.ends_with("(the search for other holders stopped short: 1 process was not checked)"),
        "{d}"
    );
    let whole = Holders {
        found: vec![(me, true)],
        unchecked: None,
    };
    assert!(!describe_holders(&whole).contains("stopped short"));
}

/// bn-2grs: the holder of a lock is named, once, however many other locks
/// on the host are taken and dropped meanwhile (`/proc/locks`, read in
/// pieces, missed or repeated it then), and a second descriptor of the
/// same open file (a `dup`) is not a second holder.
#[test]
fn the_holder_of_a_lock_is_named_once_while_other_locks_come_and_go() {
    use nix::sched::{CpuSet, sched_getaffinity, sched_setaffinity};
    use nix::unistd::Pid;
    use std::sync::atomic::{AtomicBool, Ordering};
    let t = TestDir::new("churn");
    installed(&t);
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let churners: Vec<_> = (0..16)
        .map(|i| {
            let files: Vec<std::fs::File> = (0..8)
                .map(|j| {
                    let p = t.from().join(format!("churn-{i}-{j}"));
                    std::fs::File::create(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
                })
                .collect();
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    for f in &files {
                        let _ = f.lock();
                    }
                    for f in &files {
                        let _ = f.unlock();
                    }
                }
            })
        })
        .collect();
    // The kernel lists each CPU's locks in turn and adds a lock on the
    // CPU it is taken on: taken on the last CPU this thread may use, the
    // held lock comes after the churners' locks on every other CPU.
    let mine = sched_getaffinity(Pid::from_raw(0)).unwrap_or_else(|e| panic!("{e}"));
    let last = (0..CpuSet::count())
        .rev()
        .find(|c| mine.is_set(*c).unwrap_or(false))
        .unwrap_or_else(|| panic!("no CPU"));
    let mut one = CpuSet::new();
    one.set(last).unwrap_or_else(|e| panic!("{e}"));
    sched_setaffinity(Pid::from_raw(0), &one).unwrap_or_else(|e| panic!("{e}"));
    let held = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    held.try_lock().unwrap_or_else(|e| panic!("{e}"));
    sched_setaffinity(Pid::from_raw(0), &mine).unwrap_or_else(|e| panic!("{e}"));
    let copy = held.try_clone().unwrap_or_else(|e| panic!("{e}"));
    let probe = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let me = std::process::id();
    let tries = 100;
    let wrong: Vec<_> = (0..tries)
        .map(|_| lock_holders(&probe).found)
        .filter(|h| *h != [(me, true)])
        .collect();
    stop.store(true, Ordering::Relaxed);
    for c in churners {
        c.join().unwrap_or_else(|_| panic!("churner"));
    }
    drop((held, copy));
    assert!(
        wrong.is_empty(),
        "{} of {tries} named other than [({me}, true)]: {:?}",
        wrong.len(),
        &wrong[..wrong.len().min(5)]
    );
}

/// bn-2grs review: a holder this process may not inspect (here a child that
/// is not dumpable, as another user's process would be) is named beside one
/// it may, from `/proc/locks`, given the time.
/// The test below, alone in a process of its own: until its forked child
/// closes what it inherited, it holds a copy of every descriptor of this
/// test binary, and so the locks the tests beside it take.
#[test]
fn a_holder_this_process_may_not_inspect_is_named_beside_one_it_may() {
    crate::forked_tests::run_alone(
        "guest_image::tests::a_holder_this_process_may_not_inspect_is_named_beside_one_it_may_alone",
        std::time::Duration::from_secs(120),
    );
}

#[test]
#[ignore = "run alone, in a process of its own, by a_holder_this_process_may_not_inspect_is_named_beside_one_it_may"]
fn a_holder_this_process_may_not_inspect_is_named_beside_one_it_may_alone() {
    use std::os::fd::AsRawFd as _;
    let t = TestDir::new("hidden");
    installed(&t);
    let path =
        std::ffi::CString::new(t.guest().as_os_str().as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let (ready_r, ready_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    let (go_r, go_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: the child makes system calls only, then `_exit`s
    // (crate::forked_tests).
    let child = match unsafe { nix::unistd::fork() } {
        Ok(nix::unistd::ForkResult::Child) => {
            // SAFETY: system calls on descriptors and a path of this
            // process; the child ends by `_exit` whatever they return.
            unsafe {
                keep_only([ready_w.as_raw_fd(), go_r.as_raw_fd()]);
                let hidden = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
                let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                let locked = fd >= 0 && libc::flock(fd, libc::LOCK_SH) == 0;
                let code: u8 = match (hidden, locked) {
                    (true, true) => 0,
                    (false, _) => 2,
                    (true, false) => 3,
                };
                libc::write(ready_w.as_raw_fd(), (&raw const code).cast(), 1);
                let mut x = [0u8; 1];
                libc::read(go_r.as_raw_fd(), x.as_mut_ptr().cast(), 1);
                libc::_exit(i32::from(code))
            }
        }
        Ok(nix::unistd::ForkResult::Parent { child }) => child,
        Err(e) => panic!("fork: {e}"),
    };
    drop((ready_w, go_r));
    let mut b = [9u8; 1];
    let n = nix::unistd::read(&ready_r, &mut b).unwrap_or_else(|e| panic!("{e}"));
    let mine = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    mine.try_lock_shared().unwrap_or_else(|e| panic!("{e}"));
    let probe = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let hidden = std::fs::read_dir(format!("/proc/{child}/fdinfo")).map(|_| ());
    // Time enough to read every process and all of /proc/locks: the budget
    // is the subject of other tests, and one of them (4 000 locks) may run
    // beside this one and leave too little of it for this test's
    // /proc/locks reads.
    let holders = lock_holders_by(
        &probe,
        std::time::Instant::now() + std::time::Duration::from_secs(30),
    );
    // Given the time, a read of /proc/locks is whole: nothing unchecked.
    assert_eq!(holders.unchecked, None, "{holders:?}");
    let named = holders.found;
    drop(go_w);
    let status = crate::forked_tests::wait_bounded(child, std::time::Duration::from_secs(10));
    assert_eq!((n, b[0]), (1, 0), "the child did not take its lock");
    assert!(hidden.is_err(), "the child's fdinfo was readable");
    let me = std::process::id();
    let child = child.as_raw().unsigned_abs();
    let mut want = vec![(me, false), (child, false)];
    want.sort_unstable();
    assert_eq!(named, want);
    assert!(
        matches!(status, Ok(nix::sys::wait::WaitStatus::Exited(_, 0))),
        "{status:?}"
    );
}

/// bn-2grs review: the `fdinfo` walk stops at its deadline, however many
/// descriptors are open, and covers no process it did not read.
#[test]
fn the_fdinfo_walk_stops_at_its_deadline() {
    let t = TestDir::new("budget");
    installed(&t);
    let held = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    held.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let many: Vec<std::fs::File> = (0..500)
        .map(|_| std::fs::File::open("/dev/null").unwrap_or_else(|e| panic!("{e}")))
        .collect();
    let m = held.metadata().unwrap_or_else(|e| panic!("{e}"));
    let want = format!(
        "{:02x}:{:02x}:{}",
        nix::sys::stat::major(m.dev()),
        nix::sys::stat::minor(m.dev()),
        m.ino()
    );
    let spent = holders_by_fdinfo(&want, std::time::Instant::now());
    assert!(
        spent.found.is_empty() && spent.covered.is_empty() && spent.listed > 0,
        "{spent:?}"
    );
    let ample = holders_by_fdinfo(
        &want,
        std::time::Instant::now() + std::time::Duration::from_secs(60),
    );
    assert_eq!(ample.found, vec![(std::process::id(), true)]);
    assert!(ample.covered.contains(&std::process::id()));
    drop(many);
}

/// bn-2grs review: a read of `/proc/locks` stops at its byte cap and at its
/// deadline (made-up text, as the kernel prints it).
#[test]
fn a_read_of_proc_locks_stops_at_its_cap_and_its_deadline() {
    use std::time::{Duration, Instant};
    let other = "1: FLOCK  ADVISORY  READ  7 00:22:9 0 EOF\n";
    let ours = "2: FLOCK  ADVISORY  WRITE 8 00:22:33 0 EOF\n";
    let text = other.repeat(1000) + ours;
    let late = Instant::now() + Duration::from_secs(60);
    let cap = u64::try_from(text.len()).unwrap_or(0);
    // Whole only when read to its end: a text of exactly the cap is taken
    // as cut (bn-1svo).
    assert_eq!(
        flocks_in(text.as_bytes(), "00:22:33", cap + 1, late),
        (vec![(8, true)], true)
    );
    assert_eq!(
        flocks_in(text.as_bytes(), "00:22:33", cap, late),
        (vec![(8, true)], false)
    );
    assert_eq!(
        flocks_in(text.as_bytes(), "00:22:33", cap - 10, late),
        (vec![], false)
    );
    assert_eq!(
        flocks_in(text.as_bytes(), "00:22:33", cap + 1, Instant::now()),
        (vec![], false)
    );
    // bn-1svo, bn-185b: a host with 22 000 locks lists some 1.3 MB (the
    // kernel's lines are longer than these); a holder listed past the
    // first MiB is read, and the read is whole.
    let host = other.repeat(30_000) + ours;
    assert!(host.len() > 1 << 20);
    assert_eq!(
        flocks_in(host.as_bytes(), "00:22:33", LOCKS_HEAD, late),
        (vec![(8, true)], true)
    );
}

/// bn-2grs review: beside 4 000 unrelated locks, the holder is named
/// within the budget, and a spent deadline names no one (reads neither
/// `fdinfo` nor `/proc/locks`).
/// The test below, alone in a process of its own: until its forked child
/// closes what it inherited, it holds a copy of every descriptor of this
/// test binary, and so the locks the tests beside it take.
#[test]
fn the_holders_are_named_by_the_deadline_beside_many_other_locks() {
    crate::forked_tests::run_alone(
        "guest_image::tests::the_holders_are_named_by_the_deadline_beside_many_other_locks_alone",
        std::time::Duration::from_secs(300),
    );
}

#[test]
#[ignore = "run alone, in a process of its own, by the_holders_are_named_by_the_deadline_beside_many_other_locks"]
fn the_holders_are_named_by_the_deadline_beside_many_other_locks_alone() {
    use std::os::fd::AsRawFd as _;
    use std::time::{Duration, Instant};
    const MANY: u32 = 4_000;
    let t = TestDir::new("manylocks");
    installed(&t);
    let other = t.from().join("other");
    std::fs::write(&other, b"").unwrap_or_else(|e| panic!("{e}"));
    let path =
        std::ffi::CString::new(other.as_os_str().as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let (ready_r, ready_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    let (go_r, go_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    // A child holds the many locks, so this process's own descriptors stay
    // few. SAFETY: the child makes system calls only, then `_exit`s
    // (crate::forked_tests).
    let child = match unsafe { nix::unistd::fork() } {
        Ok(nix::unistd::ForkResult::Child) => {
            // SAFETY: system calls on descriptors and a path of this
            // process; the child ends by `_exit` whatever they return.
            unsafe {
                keep_only([ready_w.as_raw_fd(), go_r.as_raw_fd()]);
                let mut code: u8 = 0;
                for _ in 0..MANY {
                    let fd = libc::open(path.as_ptr(), libc::O_RDONLY);
                    if fd < 0 || libc::flock(fd, libc::LOCK_SH) != 0 {
                        code = 3;
                        break;
                    }
                }
                libc::write(ready_w.as_raw_fd(), (&raw const code).cast(), 1);
                let mut x = [0u8; 1];
                libc::read(go_r.as_raw_fd(), x.as_mut_ptr().cast(), 1);
                libc::_exit(i32::from(code))
            }
        }
        Ok(nix::unistd::ForkResult::Parent { child }) => child,
        Err(e) => panic!("fork: {e}"),
    };
    drop((ready_w, go_r));
    let mut b = [9u8; 1];
    let n = nix::unistd::read(&ready_r, &mut b).unwrap_or_else(|e| panic!("{e}"));
    let held = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    held.try_lock().unwrap_or_else(|e| panic!("{e}"));
    let probe = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let spent = lock_holders_by(&probe, Instant::now());
    let start = Instant::now();
    let named = lock_holders(&probe).found;
    let took = start.elapsed();
    drop(go_w);
    let status = crate::forked_tests::wait_bounded(child, Duration::from_secs(30));
    println!("named {named:?} in {took:?} beside {MANY} locks");
    assert_eq!((n, b[0]), (1, 0), "the child did not take its locks");
    // A spent deadline names no one, and says that it checked nothing.
    assert_eq!(spent.found, []);
    assert!(
        spent.unchecked.is_some_and(|u| u.processes > 0),
        "{spent:?}"
    );
    assert_eq!(named, [(std::process::id(), true)]);
    assert!(took < HOLDERS_BUDGET + Duration::from_secs(2), "{took:?}");
    assert!(
        matches!(status, Ok(nix::sys::wait::WaitStatus::Exited(_, 0))),
        "{status:?}"
    );
}

/// bn-1svo review: a walk that covered every process `/proc` listed is
/// whole only when that listing was; a listing that may have left some out,
/// beside a read of /proc/locks that was cut, is said to be unchecked
/// (th-3gd5u1).
#[test]
fn an_incomplete_listing_is_not_taken_as_whole() {
    let u = |processes, unlisted| {
        Some(Unchecked {
            processes,
            unlisted,
        })
    };
    // (listed, covered, listing whole, a read whole, the host's /proc)
    assert_eq!(unchecked_of(900, 900, true, false, true), None);
    assert_eq!(unchecked_of(900, 900, false, false, true), u(0, true));
    assert_eq!(unchecked_of(900, 200, true, false, true), u(700, false));
    assert_eq!(unchecked_of(900, 200, false, false, true), u(700, true));
    assert_eq!(unchecked_of(900, 200, false, true, true), None);
    assert_eq!(unchecked_of(900, 900, false, true, true), None);
    // A /proc that is not the host's is never whole, even read to its end
    // and walked through (th-3412oj).
    assert_eq!(unchecked_of(3, 3, true, true, false), u(0, true));
    assert_eq!(unchecked_of(3, 3, true, false, false), u(0, true));
    assert_eq!(unchecked_of(3, 1, true, true, false), u(2, true));
    // An entry of /proc that could not be read makes the listing not whole.
    let ok = |n: &str| Ok(std::ffi::OsString::from(n));
    let listed = pids_listed([ok("1"), ok("self"), ok("42")].into_iter());
    assert_eq!(listed, (vec![1, 42], true));
    let broken = pids_listed([ok("1"), Err(io::Error::other("gone")), ok("42")].into_iter());
    assert_eq!(broken, (vec![1, 42], false));
}

/// bn-1svo review (th-3gd5u1): in a child PID namespace `/proc` (the
/// host's, here) does not list what the search would need to know it
/// whole, so a search that stopped short says processes may be unlisted.
/// Run in a new user and PID namespace by `unshare`.
#[test]
fn a_search_in_a_child_pid_namespace_says_some_may_be_unlisted() {
    use std::time::{Duration, Instant};
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let mut child = std::process::Command::new("unshare")
        .args(["--user", "--pid", "--fork"])
        .arg(exe)
        .args([
            "--exact",
            "guest_image::tests::a_search_in_a_child_pid_namespace_says_some_may_be_unlisted_inside",
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let end = Instant::now() + Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the test under unshare did not end within 60 s");
            }
        }
    };
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{text}");
    assert!(status.success(), "{status}\n{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
}

#[test]
#[ignore = "run under unshare --user --pid --fork by a_search_in_a_child_pid_namespace_says_some_may_be_unlisted"]
fn a_search_in_a_child_pid_namespace_says_some_may_be_unlisted_inside() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_else(|e| panic!("{e}"));
    assert!(
        in_a_child_pid_namespace(&status),
        "not in a child PID namespace: {}",
        status
            .lines()
            .find(|l| l.starts_with("NSpid"))
            .unwrap_or("no NSpid")
    );
    // Any file will do for a spent search; not a TestDir, which is named
    // by PID, and every such test is PID 1 in its namespace.
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let probe = std::fs::File::open(exe).unwrap_or_else(|e| panic!("{e}"));
    let spent = lock_holders_by(&probe, std::time::Instant::now());
    println!("a spent search in a child PID namespace: {spent:?}");
    assert!(
        spent
            .unchecked
            .is_some_and(|u| u.unlisted && u.processes > 0),
        "{spent:?}"
    );
}

/// bn-1svo review (th-3412oj): in a child PID namespace with its own
/// `/proc`, a holder outside it is in neither its directories nor its
/// `/proc/locks`, so a search there, given all the time it needs, names no
/// one, and says processes may not have been listed. The holder is this
/// test, with a shared lock on the test binary; the search runs under
/// `unshare --user --map-root-user --pid --fork --mount --mount-proc`.
#[test]
fn a_search_through_a_child_namespaces_proc_misses_an_outside_holder_and_says_so() {
    use std::time::{Duration, Instant};
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let held = std::fs::File::open(&exe).unwrap_or_else(|e| panic!("{e}"));
    held.lock_shared().unwrap_or_else(|e| panic!("{e}"));
    let mut child = std::process::Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--mount",
            "--mount-proc",
        ])
        .arg(&exe)
        .args([
            "--exact",
            "guest_image::tests::a_search_through_a_child_namespaces_proc_misses_an_outside_holder_and_says_so_inside",
            "--include-ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let end = Instant::now() + Duration::from_secs(90);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the test under unshare did not end within 90 s");
            }
        }
    };
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    unlock(held);
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    println!("{text}");
    assert!(status.success(), "{status}\n{text}");
    assert!(text.contains("test result: ok. 1 passed"), "{text}");
}

#[test]
#[ignore = "run under unshare with its own /proc by a_search_through_a_child_namespaces_proc_misses_an_outside_holder_and_says_so"]
fn a_search_through_a_child_namespaces_proc_misses_an_outside_holder_and_says_so_inside() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_else(|e| panic!("{e}"));
    let ns = std::fs::read_link("/proc/self/ns/pid").unwrap_or_else(|e| panic!("{e}"));
    // Its own /proc: one NSpid, and not the initial namespace.
    assert!(
        !in_a_child_pid_namespace(&status)
            && !ns.to_str().is_some_and(is_the_initial_pid_namespace),
        "not a child namespace with its own /proc: {ns:?}"
    );
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
    let probe = std::fs::File::open(exe).unwrap_or_else(|e| panic!("{e}"));
    // The outside holder's lock is there to be refused...
    assert!(
        probe.try_lock().is_err(),
        "the outside holder's lock was not seen by flock"
    );
    // ...but, given the time, the search cannot name it.
    let holders = lock_holders_by(
        &probe,
        std::time::Instant::now() + std::time::Duration::from_secs(30),
    );
    println!("a whole search through a child namespace's /proc: {holders:?}");
    assert_eq!(holders.found, [], "{holders:?}");
    assert!(holders.unchecked.is_some_and(|u| u.unlisted), "{holders:?}");
    assert!(
        describe_holders(&holders).contains("processes /proc may not have listed"),
        "{}",
        describe_holders(&holders)
    );
}

/// bn-1svo review: /proc hides PIDs under `hidepid=invisible` or
/// `ptraceable` (2, 4), not `noaccess` or none; the mount on top counts,
/// and none at /proc is taken as hiding. A second `NSpid` is a child PID
/// namespace, and no `NSpid` line is taken as one.
#[test]
fn a_proc_that_may_hide_processes_is_seen() {
    let at =
        |supers: &str| format!("51 42 0:26 / /proc rw,nosuid shared:11 - proc proc {supers}\n");
    let root = "42 1 259:4 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n";
    assert!(!proc_hides_pids(&(root.to_owned() + &at("rw"))));
    for shown in [
        "rw,hidepid=0",
        "rw,hidepid=off",
        "rw,hidepid=1",
        "rw,hidepid=noaccess",
    ] {
        assert!(!proc_hides_pids(&at(shown)), "{shown}");
    }
    for hidden in [
        "rw,hidepid=2",
        "rw,hidepid=invisible",
        "rw,hidepid=4",
        "rw,hidepid=ptraceable",
        "rw,gid=5,hidepid=invisible",
    ] {
        assert!(proc_hides_pids(&at(hidden)), "{hidden}");
    }
    assert!(proc_hides_pids(&(at("rw") + &at("rw,hidepid=invisible"))));
    assert!(!proc_hides_pids(&(at("rw,hidepid=invisible") + &at("rw"))));
    assert!(proc_hides_pids(root));
    let tmp = "60 42 0:30 / /proc rw - tmpfs tmpfs rw\n";
    assert!(proc_hides_pids(tmp));
    assert!(is_the_initial_pid_namespace("pid:[4026531836]"));
    assert!(!is_the_initial_pid_namespace("pid:[4026533547]"));
    assert!(!in_a_child_pid_namespace("Name:\tx\nNSpid:\t2258913\n"));
    assert!(in_a_child_pid_namespace("Name:\tx\nNSpid:\t2258913\t7\n"));
    assert!(in_a_child_pid_namespace("Name:\tx\n"));
}

/// bn-1svo: only a `flock` on exactly `want` is taken, the lines that
/// merely hold its text (a longer inode, a POSIX lock, a PID like it) too.
#[test]
fn only_a_flock_on_the_inode_itself_is_taken() {
    use std::time::{Duration, Instant};
    let text = "1: FLOCK  ADVISORY  WRITE 9 00:22:330 0 EOF\n\
                2: FLOCK  ADVISORY  WRITE 9 100:22:33 0 EOF\n\
                3: POSIX  ADVISORY  WRITE 9 00:22:33 0 EOF\n\
                4: FLOCK  ADVISORY  READ  9 00:22:3 0 EOF\n\
                5: FLOCK  ADVISORY  READ  7 00:22:33 0 EOF\n\
                6: -> FLOCK  ADVISORY  WRITE 9 00:22:33 0 EOF\n\
                00:22:33: FLOCK  ADVISORY  WRITE 6 00:22:34 0 EOF\n";
    let late = Instant::now() + Duration::from_secs(60);
    assert_eq!(
        flocks_in(text.as_bytes(), "00:22:33", LOCKS_HEAD, late),
        (vec![(7, false)], true)
    );
}

/// bn-1svo: the reads of `/proc/locks` are whole only when one reached its
/// end; one cut by its cap or its deadline is not, even with every line it
/// did read joined, and what it read is still joined.
#[test]
fn a_cut_read_of_proc_locks_is_not_whole() {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};
    let other = "1: FLOCK  ADVISORY  READ  7 00:22:9 0 EOF\n";
    let ours = "2: FLOCK  ADVISORY  WRITE 8 00:22:33 0 EOF\n";
    let text = ours.to_owned() + &other.repeat(1000) + ours;
    let len = u64::try_from(text.len()).unwrap_or(0);
    let late = Instant::now() + Duration::from_secs(60);
    let covered: HashSet<u32> = HashSet::new();
    let named: HashSet<(u32, bool)> = HashSet::new();
    let open = || Some(text.as_bytes());
    let mut opened = 0;
    let (all, whole) = holders_by_locks(
        || {
            opened += 1;
            Some(text.as_bytes())
        },
        "00:22:33",
        len + 1,
        &covered,
        &named,
        late,
    );
    assert_eq!((all, whole), ([(8, true)].into(), true));
    assert_eq!(opened, LOCKS_READS.len(), "each size is read");
    // Cut by the cap after the first line of ours: joined, not whole.
    let (cut, whole) = holders_by_locks(open, "00:22:33", len / 2, &covered, &named, late);
    assert_eq!((cut, whole), ([(8, true)].into(), false));
    // Cut by the deadline before any line: nothing to join, still not whole.
    let (spent, whole) =
        holders_by_locks(open, "00:22:33", len + 1, &covered, &named, Instant::now());
    assert_eq!((spent, whole), (HashSet::new(), false));
    // Not opened: not whole.
    let (shut, whole) = holders_by_locks(
        || None::<&[u8]>,
        "00:22:33",
        len + 1,
        &covered,
        &named,
        late,
    );
    assert_eq!((shut, whole), (HashSet::new(), false));
}

/// bn-2grs review 3: joining `/proc/locks` holders keeps one per PID and
/// kind, leaves out those the walk covered or named, and stops at its
/// deadline however many lines there are.
#[test]
fn joining_proc_locks_holders_stops_at_the_deadline() {
    use std::collections::HashSet;
    use std::time::{Duration, Instant};
    let lines: Vec<(u32, bool)> = (0..200_000)
        .map(|i| (i % 50_000 + 10, i % 2 == 0))
        .collect();
    let covered: HashSet<u32> = [10, 11].into();
    let named: HashSet<(u32, bool)> = [(12, true)].into();
    let mut spent = HashSet::new();
    assert!(!join_uncovered(
        &lines,
        &covered,
        &named,
        &mut spent,
        Instant::now()
    ));
    assert!(spent.is_empty(), "{}", spent.len());
    let mut all = HashSet::new();
    let late = Instant::now() + Duration::from_secs(60);
    assert!(join_uncovered(&lines, &covered, &named, &mut all, late));
    // 50 000 PIDs, each with one kind (PID 10 + r takes r's parity), less
    // the two covered and the one named.
    assert_eq!(all.len(), 50_000 - 3);
    assert!(!all.contains(&(10, true)) && !all.contains(&(11, false)));
    assert!(!all.contains(&(12, true)) && all.contains(&(13, false)));
}

/// bn-2grs review 3: a holder this process may not inspect with 2 000
/// shared locks on the directory is named once, within the budget. Run
/// alone, as the tests above that fork.
#[test]
fn many_locks_of_one_hidden_holder_are_named_once_within_the_budget() {
    crate::forked_tests::run_alone(
        "guest_image::tests::many_locks_of_one_hidden_holder_are_named_once_within_the_budget_alone",
        std::time::Duration::from_secs(120),
    );
}

#[test]
#[ignore = "run alone, in a process of its own, by many_locks_of_one_hidden_holder_are_named_once_within_the_budget"]
fn many_locks_of_one_hidden_holder_are_named_once_within_the_budget_alone() {
    use std::os::fd::AsRawFd as _;
    use std::time::{Duration, Instant};
    const MANY: u32 = 2_000;
    let t = TestDir::new("hiddenmany");
    installed(&t);
    let path =
        std::ffi::CString::new(t.guest().as_os_str().as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let (ready_r, ready_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    let (go_r, go_w) =
        nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: the child makes system calls only, then `_exit`s
    // (crate::forked_tests).
    let child = match unsafe { nix::unistd::fork() } {
        Ok(nix::unistd::ForkResult::Child) => {
            // SAFETY: system calls on descriptors and a path of this
            // process; the child ends by `_exit` whatever they return.
            unsafe {
                keep_only([ready_w.as_raw_fd(), go_r.as_raw_fd()]);
                let hidden = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0;
                let mut taken = 0;
                while hidden && taken < MANY {
                    let fd = libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY);
                    if fd < 0 || libc::flock(fd, libc::LOCK_SH) != 0 {
                        break;
                    }
                    taken += 1;
                }
                let code: u8 = match (hidden, taken == MANY) {
                    (true, true) => 0,
                    (false, _) => 2,
                    (true, false) => 3,
                };
                libc::write(ready_w.as_raw_fd(), (&raw const code).cast(), 1);
                let mut x = [0u8; 1];
                libc::read(go_r.as_raw_fd(), x.as_mut_ptr().cast(), 1);
                libc::_exit(i32::from(code))
            }
        }
        Ok(nix::unistd::ForkResult::Parent { child }) => child,
        Err(e) => panic!("fork: {e}"),
    };
    drop((ready_w, go_r));
    let mut b = [9u8; 1];
    let n = nix::unistd::read(&ready_r, &mut b).unwrap_or_else(|e| panic!("{e}"));
    let probe = std::fs::File::open(t.guest()).unwrap_or_else(|e| panic!("{e}"));
    let start = Instant::now();
    let holders = lock_holders(&probe);
    let took = start.elapsed();
    drop(go_w);
    let status = crate::forked_tests::wait_bounded(child, Duration::from_secs(30));
    let named = &holders.found;
    println!(
        "named {named:?} in {took:?} beside {MANY} locks of one hidden holder; unchecked {:?}",
        holders.unchecked
    );
    assert_eq!((n, b[0]), (1, 0), "the child did not take its locks");
    // bn-1svo, bn-185b: named; or, on a host whose other locks and
    // processes take the whole budget, not named, but then the search says
    // it stopped short, and it did run out of its time. Never no one, said
    // as if the search were whole.
    if named.is_empty() {
        assert!(
            holders
                .unchecked
                .is_some_and(|u| u.processes > 0 || u.unlisted),
            "named no one and did not say the search stopped short: {holders:?}"
        );
        assert!(
            took >= HOLDERS_BUDGET,
            "said it stopped short after {took:?}, within its budget"
        );
    } else {
        assert_eq!(*named, [(child.as_raw().unsigned_abs(), false)]);
    }
    assert!(took < HOLDERS_BUDGET + Duration::from_secs(2), "{took:?}");
    assert!(
        matches!(status, Ok(nix::sys::wait::WaitStatus::Exited(_, 0))),
        "{status:?}"
    );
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
    let (free, _) = crate::hostile::lock_images_within(
        &t.cache(),
        Duration::from_secs(5),
        &mut |l: &str| {
            said.push(l.to_owned());
        },
        &mut || false,
    )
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
    let (got, _) = crate::hostile::lock_images_within(
        &t.cache(),
        Duration::from_secs(5),
        &mut |l: &str| {
            said.push(l.to_owned());
            let _ = waiting.send(());
        },
        &mut || false,
    )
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
            &mut || false,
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
    // The taker lets go, by `unlock` as a `DirLock` does: closing the copy
    // alone would leave the lock to a child another test thread forked
    // meanwhile (bn-kmq3).
    unlock(copy);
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
