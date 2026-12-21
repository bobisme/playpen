//! The guest runner's canary (bn-2yrb): run as root in a disposable KVM
//! guest by `tests/guest/run.sh guest_canary`, it shows that the guest is the
//! one the observer tests need (root, the BPF LSM active, the LSM list the
//! runner asked for) and that the two fault disks behave as staged: the
//! small one fills, and one block of the other fails its write.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. Green proves only that guest results reach the
//! host faithfully, nothing about the observer.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::os::unix::fs::FileExt as _;

/// The `lsm=` list of the kernel command line.
fn cmdline_lsm() -> String {
    let cmdline = std::fs::read_to_string("/proc/cmdline").expect("read /proc/cmdline");
    cmdline
        .split_whitespace()
        .find_map(|w| w.strip_prefix("lsm="))
        .expect("the guest kernel command line names lsm=")
        .to_owned()
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_canary"]
fn runs_as_root_with_the_bpf_lsm() {
    assert!(nix::unistd::geteuid().is_root(), "not running as root");
    assert_eq!(
        std::env::var("PLAYPEN_GUEST").as_deref(),
        Ok("1"),
        "not started by the guest init"
    );
    let active = std::fs::read_to_string("/sys/kernel/security/lsm").expect("read the LSM list");
    let active = active.trim();
    assert!(
        active.split(',').any(|l| l == "bpf"),
        "bpf is not an active LSM: {active}"
    );
    assert_eq!(
        active,
        cmdline_lsm(),
        "active LSMs differ from the ones asked for"
    );
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_canary"]
fn the_tiny_disk_fills_with_enospc() {
    let mut f = File::create("/tiny/fill").expect("create /tiny/fill");
    let block = vec![0x5a_u8; 1 << 16];
    let mut written = 0_usize;
    let err = loop {
        match f.write_all(&block).and_then(|()| f.sync_all()) {
            Ok(()) => written += block.len(),
            Err(e) => break e,
        }
        assert!(written < 64 << 20, "wrote 64 MiB to the 4 MiB disk");
    };
    assert_eq!(err.kind(), ErrorKind::StorageFull, "{err}");
    assert!(written > 0, "nothing fit on the tiny disk");
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_canary"]
fn the_eio_disk_fails_one_block() {
    let f = OpenOptions::new()
        .write(true)
        .open("/eio/target.bin")
        .expect("open /eio/target.bin");
    let block = vec![0x11_u8; 4096];
    // Block 0 of the file is on a good disk block, block 2 on the failing one.
    f.write_all_at(&block, 0).expect("write block 0");
    f.sync_data().expect("block 0 reaches the disk");
    f.write_all_at(&block, 2 * 4096).expect("write block 2");
    let err = f
        .sync_data()
        .expect_err("block 2 must fail to reach the disk");
    assert_eq!(err.raw_os_error(), Some(libc::EIO), "{err}");
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_canary"]
fn the_playpen_binary_is_staged() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_playpen"))
        .arg("--version")
        .output()
        .expect("run playpen --version");
    assert!(out.status.success(), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("playpen "),
        "{out:?}"
    );
}
