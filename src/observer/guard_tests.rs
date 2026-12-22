//! The start's check that the guard refuses each protected path (bn-110p):
//! its verdict and its attempts. That the guard refuses for real is
//! `tests/guest_btrfs.rs`'s and `tests/guest_controls.rs`'s to show.

use super::*;

const EPERM: i32 = libc::EPERM;

/// A check of the configuration, the state directory and the pins.
fn checks() -> Checks {
    let of = |path: &str, ino, what| Checked {
        path: PathBuf::from(path),
        dev: 0x36,
        ino,
        what,
    };
    Checks {
        files: Vec::new(),
        of: vec![
            of("/etc/playpen/observer.conf", 812, What::File),
            of("/srv/state", 813, What::Dir),
            of(PIN_DIR, 814, What::Dir),
        ],
    }
}

fn refusal(got: &[i32], counted: u64) -> String {
    checks()
        .verdict(got, counted)
        .expect_err("the start must be refused")
}

#[test]
fn every_attempt_refused_and_counted_starts_the_service() {
    assert_eq!(checks().verdict(&[EPERM; 3], 3), Ok(()));
    assert_eq!(checks().verdict(&[EPERM; 3], 4), Ok(()));
}

/// Every path let through is named, and no other; each with what can be
/// done about it.
#[test]
fn an_attempt_let_through_names_its_path_and_no_other() {
    let e = refusal(&[0, EPERM, EPERM], 2);
    assert!(
        e.starts_with("the guard does not refuse a run /etc/playpen/observer.conf (registered as device 0x36, inode 812): "),
        "{e}"
    );
    assert!(
        e.contains("mv that over it") && e.contains("does not start"),
        "{e}"
    );
    assert!(!e.contains("/srv/state") && !e.contains(PIN_DIR), "{e}");
    assert!(!e.contains("cannot check"), "{e}");

    let e = refusal(&[EPERM, 0, 0], 1);
    assert!(
        e.contains(&format!(
            "/srv/state (registered as device 0x36, inode 813), {PIN_DIR} (registered"
        )),
        "{e}"
    );
    assert!(
        e.contains("another filesystem") && e.contains("Report this"),
        "{e}"
    );
    assert!(!e.contains("observer.conf"), "{e}");
}

/// A refusal that is not the guard's says nothing of the guard: the start
/// is refused, by another message.
#[test]
fn an_attempt_refused_by_another_cannot_be_checked() {
    let e = refusal(&[EPERM, libc::EACCES, EPERM], 2);
    assert!(
        e.starts_with("cannot check that the guard refuses a run ")
            && e.contains("/srv/state (registered as")
            && e.contains("Permission denied"),
        "{e}"
    );
    assert!(!e.contains("does not refuse"), "{e}");
    assert!(!e.contains("observer.conf"), "{e}");
}

/// `EPERM` the guard did not count is not its refusal either.
#[test]
fn a_refusal_the_guard_did_not_count_cannot_be_checked() {
    let e = refusal(&[EPERM; 3], 2);
    assert!(
        e.contains("3 attempts were refused and the guard counted 2")
            && !e.contains("does not refuse"),
        "{e}"
    );
}

#[test]
fn an_attempt_not_made_cannot_be_checked() {
    for got in [&[EPERM, EPERM, NOT_MADE][..], &[EPERM, EPERM][..]] {
        let e = refusal(got, 2);
        assert!(
            e.contains(PIN_DIR) && e.contains("no attempt was made"),
            "{e}"
        );
    }
}

/// Both are said when both are so.
#[test]
fn a_path_let_through_is_named_beside_one_that_cannot_be_checked() {
    let e = refusal(&[0, libc::EACCES, EPERM], 1);
    // Two sentences, not one run into the other.
    let (a, b) = e.split_once(". cannot check").expect("both");
    assert!(
        a.contains("observer.conf") && !a.contains("/srv/state"),
        "{e}"
    );
    assert!(
        b.contains("/srv/state") && !b.contains("observer.conf"),
        "{e}"
    );
}

/// With no guard in the way, an attempt on a file and on a directory gets
/// through, and moves neither; one on a closed descriptor is its errno.
#[test]
fn an_attempt_that_nothing_refuses_gets_through_and_reads_nothing() {
    use std::io::{Read as _, Seek as _};
    let mut f = std::fs::File::open("/proc/self/exe").expect("open");
    assert_eq!(attempt(f.as_raw_fd(), What::File), 0);
    assert_eq!(f.stream_position().expect("position"), 0);
    let mut b = [0; 4];
    f.read_exact(&mut b).expect("read");
    assert_eq!(&b, b"\x7fELF");
    let d = std::fs::File::open("/").expect("open");
    assert_eq!(attempt(d.as_raw_fd(), What::Dir), 0);
    assert_eq!(attempt(-1, What::File), libc::EBADF);
    assert_eq!(attempt(-1, What::Dir), libc::EBADF);
}

/// A path that cannot be opened cannot be checked, and is named.
#[test]
fn a_path_that_cannot_be_opened_is_named() {
    let gone = PathBuf::from("/proc/self/no-such-file");
    let held = Protected {
        held: std::fs::File::open("/dev/null").expect("open").into(),
        path: gone,
        dev: 1,
        ino: 2,
        what: What::File,
        repeats: false,
        why_repeats: "",
    };
    let e = Checks::open(&[held]).expect_err("nothing to open").0;
    assert!(
        e.starts_with("cannot check that the guard refuses a run /proc/self/no-such-file: open it for reading: ")
            && e.contains("does not start"),
        "{e}"
    );
}
