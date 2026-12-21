//! Planted failures for the guest runner (bn-2yrb). tests/guest/selftest.sh
//! runs each one alone in a guest and requires the run to fail; none of them
//! may ever pass. Each refuses to act outside the guest, so a host run with
//! `--include-ignored` fails them instead of exiting or powering off.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest-runner plant; it runs only as root in the guest"
    );
}

/// A failing test: the run must fail.
#[test]
#[ignore = "a planted failure for tests/guest/selftest.sh"]
fn plant_fails() {
    in_guest();
    panic!("planted failure");
}

/// The test binary exits 0 in the middle of the run: no result line for
/// this test and no summary, though the binary's status is 0.
#[test]
#[ignore = "a planted failure for tests/guest/selftest.sh"]
fn plant_no_result() {
    in_guest();
    std::process::exit(0);
}

/// The test writes 16 MiB to the serial console, twice the runner's default
/// bound, and then passes: the run must fail on the bound, and the capture
/// must stop at it.
#[test]
#[ignore = "a planted failure for tests/guest/selftest.sh"]
fn plant_floods_serial() {
    use std::io::Write as _;
    in_guest();
    let mut tty = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/ttyS0")
        .expect("open the serial console");
    let line = [b'x'; 1024];
    for _ in 0..16 * 1024 {
        tty.write_all(&line).expect("write to the serial console");
    }
}

/// The guest powers off in the middle of the run: QEMU exits 0, but the
/// guest never reaches its end marker.
#[test]
#[ignore = "a planted failure for tests/guest/selftest.sh"]
fn plant_no_end_marker() {
    in_guest();
    std::fs::write("/proc/sysrq-trigger", "o").expect("power off");
    std::thread::sleep(std::time::Duration::from_secs(60));
}
