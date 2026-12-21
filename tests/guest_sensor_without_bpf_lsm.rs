//! The observer's BPF sensor refuses to load when `bpf` is not an active
//! LSM, though its LSM programs would attach (bn-n9dq; docs/sandbox-plan.md
//! 8.8). Run as root in a disposable KVM guest booted without `bpf`:
//! `PLAYPEN_GUEST_LSM=capability,landlock,lockdown,yama tests/guest/run.sh guest_sensor_without_bpf_lsm`.
//! In a guest with `bpf` active the test fails: its premise does not hold.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host lists
//! them as ignored.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::Write as _;
use std::path::Path;

use aya::programs::Lsm;
use aya::{Btf, EbpfLoader};
use playpen::observer::load::{self, LoadError, SENSOR_OBJECT, Sensor};

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

#[test]
#[ignore = "needs root in a disposable guest without the bpf LSM: see the file's header"]
fn the_load_refuses_when_bpf_is_not_an_active_lsm() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; see the file's header"
    );
    let active =
        load::parse_lsm_order(&std::fs::read_to_string(load::LSM_LIST).expect("read the LSM list"));
    show(&format!("active LSMs: {}", active.join(",")));
    assert!(
        !active.iter().any(|l| l == "bpf"),
        "bpf is active ({}); boot with PLAYPEN_GUEST_LSM without bpf",
        active.join(",")
    );

    // Attachment alone succeeds: the sensor's LSM program attaches here and
    // would never run.
    let btf = Btf::from_sys_fs().expect("kernel BTF");
    let mut ebpf = EbpfLoader::new()
        .btf(&btf)
        .allow_unsupported_maps()
        .load(SENSOR_OBJECT)
        .expect("load the object");
    let lsm: &mut Lsm = ebpf
        .program_mut("unix_may_send")
        .expect("unix_may_send")
        .try_into()
        .expect("an LSM program");
    lsm.load("unix_may_send", &btf)
        .expect("load lsm/unix_may_send");
    lsm.attach().expect("attach lsm/unix_may_send");
    show("lsm/unix_may_send attached with bpf inactive");

    let dir = Path::new(load::PIN_DIR);
    let err = Sensor::load(dir).expect_err("the load must refuse without the bpf LSM");
    show(&format!("load: {err}"));
    let LoadError::BpfLsmInactive { order } = &err else {
        panic!("not the LSM refusal: {err}");
    };
    assert_eq!(order, &active);
    assert!(
        err.to_string().starts_with(&format!(
            "the bpf LSM is not active (/sys/kernel/security/lsm: {})",
            active.join(",")
        )),
        "{err}"
    );
    assert!(!dir.exists(), "pins were made for a refused load");
}
