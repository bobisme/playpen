//! The guest runner's image handling (bn-1o5f): `tests/guest/runner-images.sh` runs
//! `tests/guest/runner.sh` with a fake QEMU, so no guest boots. It checks that a passing run leaves no
//! image, that a failed read-back keeps `out.img`, that a `SIGKILL`ed run's images are cleared by the
//! next start once its QEMU is gone, that a live run's images survive another start, that a start
//! leaves alone what it cannot prove is an ended run of its own, and that the disks an ended run kept
//! go once kept over `PLAYPEN_GUEST_KEEP_DAYS` days (bn-y01t). See the script for each check.
//!
//! The script needs a readable and writable `/dev/kvm` (runner.sh checks it before it stages anything),
//! `mkfs.ext4`, `debugfs`, `flock`, `timeout`, `pgrep` and `pkill`. Without them it exits 2 and this test
//! fails, naming what is missing, unless `PLAYPEN_GUEST_ALLOW_SKIP=1`, as for the guest targets.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::process::Command;

#[test]
fn runner_clears_images_of_ended_runs_and_keeps_unread_results() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/guest/runner-images.sh");
    let out = Command::new("bash")
        .arg(script)
        .output()
        .expect("cannot run bash");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    print!("{stdout}");
    eprint!("{stderr}");
    if out.status.code() == Some(2)
        && std::env::var("PLAYPEN_GUEST_ALLOW_SKIP").as_deref() == Ok("1")
    {
        println!("SKIPPED (PLAYPEN_GUEST_ALLOW_SKIP=1): {}", stderr.trim());
        return;
    }
    assert!(
        out.status.success(),
        "runner-images.sh failed with {}",
        out.status
    );
}
