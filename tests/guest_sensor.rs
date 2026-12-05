//! The observer's BPF sensor loads, attaches every program and pins in a
//! directory only root can enter (bn-n9dq; docs/sandbox-plan.md 8.8, 14.17).
//! Run as root in a disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_sensor`. The guest without `bpf` is
//! `tests/guest_sensor_without_bpf_lsm.rs`.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host lists
//! them as ignored. Green does not prove that any hook gives the right
//! result; the effect bones do that. The one hook verdict checked here is
//! that the sensor's LSM program keeps the verdict of a BPF LSM program
//! attached before it (cr-1bvl5w).

#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use aya::maps::{Array, HashMap, Map, MapData, RingBuf};
use aya::programs::Lsm;
use aya::programs::links::{FdLink, PinnedLink};
use aya::{Btf, EbpfLoader};
use playpen::observer::load::{self, LoadError, SENSOR_OBJECT, Sensor};

/// The maps of the sensor object.
const MAPS: &[&str] = &[
    "origin",
    "rb",
    "rc",
    "cfg",
    "gc",
    "wire",
    "unix_peer",
    "fsync_file",
];

/// Writes a line to the test binary's stdout, which libtest does not
/// capture, so it reaches the guest's test log.
fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_sensor"
    );
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_sensor"]
fn every_program_attaches_and_is_pinned_in_a_root_only_directory() {
    in_guest();
    let dir = Path::new(load::PIN_DIR);
    let sensor = Sensor::load(dir).unwrap_or_else(|e| panic!("{e}"));
    let specs = load::programs(SENSOR_OBJECT).expect("parse the object");
    show(&format!(
        "sensor: epoch {:016x}; LSM order {}; {} of {} programs attached; pinned in {}",
        sensor.epoch(),
        sensor.lsm_order().join(","),
        sensor.programs().len(),
        specs.len(),
        sensor.pin_dir().display()
    ));
    for spec in sensor.programs() {
        show(&format!("attached {} {}", spec.section(), spec.name));
    }
    assert_eq!(sensor.programs(), specs.as_slice());
    assert_eq!(specs.len(), 32);
    assert_ne!(sensor.epoch(), 0);

    let active = std::fs::read_to_string(load::LSM_LIST).expect("read the LSM list");
    assert_eq!(
        sensor.lsm_order(),
        load::parse_lsm_order(&active).as_slice()
    );
    assert!(sensor.lsm_order().iter().any(|l| l == "bpf"));

    let meta = std::fs::symlink_metadata(dir).expect("stat the pin directory");
    show(&format!(
        "pin directory {}: uid {} gid {} mode {:04o}",
        dir.display(),
        meta.uid(),
        meta.gid(),
        meta.mode() & 0o7777
    ));
    assert!(meta.is_dir());
    assert_eq!(
        (meta.uid(), meta.gid(), meta.mode() & 0o7777),
        (0, 0, 0o700)
    );

    // Every link pin holds a link to that program, as the kernel reports.
    let mut ids = std::collections::BTreeMap::new();
    for spec in sensor.programs() {
        let id = sensor
            .ebpf()
            .program(&spec.name)
            .expect("program")
            .info()
            .expect("program info")
            .id();
        ids.insert(spec.name.clone(), id);
        let pin = dir.join(format!("link-{}", spec.name));
        let link = FdLink::from(
            PinnedLink::from_pin(&pin).unwrap_or_else(|e| panic!("{}: {e}", pin.display())),
        );
        let info = link.info().expect("link info");
        assert_eq!(info.program_id(), id, "{}", pin.display());
    }
    for name in MAPS {
        let pin = dir.join(format!("map-{name}"));
        MapData::from_pin(&pin).unwrap_or_else(|e| panic!("{}: {e}", pin.display()));
    }
    let entries = std::fs::read_dir(dir).expect("list the pins").count();
    assert_eq!(
        entries,
        MAPS.len() + specs.len(),
        "pins other than maps and links"
    );

    // The epoch reached the sensor: the pinned cfg map holds it.
    let cfg = MapData::from_pin(dir.join("map-cfg")).expect("cfg pin");
    let cfg: Array<MapData, u64> =
        Array::try_from(Map::from_map_data(cfg).expect("cfg map")).expect("cfg array");
    assert_eq!(cfg.get(&0, 0).expect("cfg[0]"), sensor.epoch());

    // Recursion misses of every tracing program (every program but the LSM one).
    let misses = sensor.recursion_misses().unwrap_or_else(|e| panic!("{e}"));
    for m in &misses {
        show(&format!(
            "recursion misses {} (id {}): {}",
            m.name, m.id, m.misses
        ));
        assert_eq!(ids.get(&m.name), Some(&m.id));
    }
    let tracing: Vec<&str> = specs
        .iter()
        .filter(|s| s.kind.is_tracing())
        .map(|s| s.name.as_str())
        .collect();
    let read: Vec<&str> = misses.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(read, tracing);
    assert_eq!(tracing.len(), 31);

    // A second load into the same directory is refused; another load draws
    // another epoch.
    let err = Sensor::load(dir).expect_err("a second load into the same pins");
    show(&format!("second load: {err}"));
    assert!(matches!(err, LoadError::PinDirExists(_)), "{err}");
    let other =
        Sensor::load(Path::new("/sys/fs/bpf/playpen-second")).unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(other.epoch(), sensor.epoch());
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_sensor"]
fn a_program_whose_target_the_kernel_lacks_refuses_naming_it() {
    in_guest();
    // The same object with one program's attach point renamed to a function
    // the kernel does not have (every copy of the section name, so the BTF
    // records stay consistent).
    let bytes = replace_all(
        SENSOR_OBJECT,
        b"fexit/vfs_fallocate\0",
        b"fexit/vfs_fallocatX\0",
    );
    let dir = Path::new("/sys/fs/bpf/playpen-missing");
    let err = Sensor::load_object(&bytes, dir).expect_err("a missing kernel function");
    show(&format!("renamed target: {err}"));
    let LoadError::Program { name, section, .. } = &err else {
        panic!("not a program refusal: {err}");
    };
    assert_eq!(
        (name.as_str(), section.as_str()),
        ("x_vfs_fallocate", "fexit/vfs_fallocatX")
    );
    assert!(
        err.to_string().starts_with(
            "sensor program x_vfs_fallocate (fexit/vfs_fallocatX) did not load and attach: "
        ),
        "{err}"
    );
    assert!(!dir.exists(), "pins were made for a refused load");
}

fn replace_all(hay: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let mut out = hay.to_vec();
    let mut n = 0;
    let mut i = 0;
    while i + from.len() <= out.len() {
        if &out[i..i + from.len()] == from {
            out[i..i + from.len()].copy_from_slice(to);
            n += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    assert!(n > 0, "{} not in the object", String::from_utf8_lossy(from));
    out
}

/// The test-only BPF LSM program of `tests/bpf/verdict_unix_send.bpf.c`.
static VERDICT_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/verdict_unix_send.bpf.o"));

/// The run a test task is enrolled in.
const RUN: u64 = 7;

/// `struct origin` of the sensor.
#[repr(C)]
struct Origin {
    run: u64,
    birth: u64,
    parent_birth: u64,
    pidfs: u64,
    flags: u32,
    pad: u32,
}

/// The `BPF_MAP_UPDATE_ELEM` member of `union bpf_attr`.
#[repr(C)]
struct Attr {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// Puts `origin` in the task storage of the process `pid` (`O_ROOT`), as
/// enrollment will (bn-6awx): `BPF_MAP_UPDATE_ELEM` keyed by a pidfd.
fn enroll(origin_fd: i32, pid: libc::pid_t) {
    // SAFETY: pidfd_open takes a PID and flags and returns a new descriptor.
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(
        pidfd >= 0,
        "pidfd_open: {}",
        std::io::Error::last_os_error()
    );
    let pidfd = i32::try_from(pidfd).expect("descriptor");
    let value = Origin {
        run: RUN,
        birth: 1,
        parent_birth: 0,
        pidfs: 0,
        flags: 2,
        pad: 0,
    };
    let attr = Attr {
        map_fd: u32::try_from(origin_fd).expect("map fd"),
        pad: 0,
        key: std::ptr::from_ref(&pidfd) as u64,
        value: std::ptr::from_ref(&value) as u64,
        flags: 0,
    };
    // SAFETY: a BPF_MAP_UPDATE_ELEM attribute of the size passed, whose key
    // and value point at live values of the map's key and value sizes.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            2_i64,
            std::ptr::from_ref(&attr),
            std::mem::size_of::<Attr>(),
        )
    };
    let err = std::io::Error::last_os_error();
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(pidfd) };
    assert_eq!(r, 0, "enroll {pid}: {err}");
}

/// A child process sends one Unix datagram on a socket pair once the parent
/// has set its verdict (and enrolled it, with `enroll`); returns the send's
/// errno, 0 when it succeeded.
fn child_send(
    verdict: &mut HashMap<&mut MapData, u32, i32>,
    want: i32,
    enroll_in: Option<i32>,
) -> i32 {
    let mut sv = [0_i32; 2];
    let mut go = [0_i32; 2];
    let mut res = [0_i32; 2];
    // SAFETY: each call fills the two-element array it is given.
    unsafe {
        assert_eq!(
            libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, sv.as_mut_ptr()),
            0
        );
        assert_eq!(libc::pipe(go.as_mut_ptr()), 0);
        assert_eq!(libc::pipe(res.as_mut_ptr()), 0);
    }
    // SAFETY: the child calls only async-signal-safe functions, then _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: as above.
        unsafe {
            let mut b = 0_u8;
            if libc::read(go[0], std::ptr::from_mut(&mut b).cast(), 1) != 1 {
                libc::_exit(2);
            }
            let r = libc::send(sv[0], b"x".as_ptr().cast(), 1, 0);
            let e: i32 = if r < 0 { *libc::__errno_location() } else { 0 };
            libc::write(res[1], std::ptr::from_ref(&e).cast(), 4);
            libc::_exit(0);
        }
    }
    let key = u32::try_from(pid).expect("pid");
    verdict.insert(&key, &want, 0).expect("set the verdict");
    if let Some(fd) = enroll_in {
        enroll(fd, pid);
    }
    let mut e = -1_i32;
    // SAFETY: plain descriptor I/O on the pipes made above, then reaping the child.
    unsafe {
        assert_eq!(libc::write(go[1], b"g".as_ptr().cast(), 1), 1);
        assert_eq!(libc::read(res[0], std::ptr::from_mut(&mut e).cast(), 4), 4);
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &raw mut status, 0), pid);
        for fd in [sv[0], sv[1], go[0], go[1], res[0], res[1]] {
            libc::close(fd);
        }
    }
    verdict.remove(&key).expect("clear the verdict");
    e
}

/// Loads and attaches the test program; returns it, its link and its
/// program ID.
fn attach_verdict(btf: &Btf) -> (aya::Ebpf, FdLink, u32) {
    let mut ebpf = EbpfLoader::new()
        .btf(btf)
        .load(VERDICT_OBJECT)
        .expect("load the test object");
    let prog: &mut Lsm = ebpf
        .program_mut("verdict_unix_send")
        .expect("verdict_unix_send")
        .try_into()
        .expect("an LSM program");
    prog.load("unix_may_send", btf)
        .expect("load the test program");
    let id = prog.attach().expect("attach the test program");
    let link = FdLink::from(prog.take_link(id).expect("its link"));
    let prog_id = prog.info().expect("test program info").id();
    (ebpf, link, prog_id)
}

/// The `ret` of each `unix_may_send` record (kind 62) in the sensor's ring.
fn may_send_verdicts(sensor: &mut Sensor) -> Vec<i64> {
    let mut rb = RingBuf::try_from(sensor.ebpf_mut().map_mut("rb").expect("rb map")).expect("ring");
    let mut out = Vec::new();
    while let Some(item) = rb.next() {
        let d: &[u8] = &item;
        let kind = u16::from_ne_bytes(d[4..6].try_into().expect("kind"));
        if kind == 62 {
            out.push(i64::from_ne_bytes(d[80..88].try_into().expect("ret")));
        }
    }
    out
}

/// A BPF LSM program gets the verdict of the BPF programs that ran before
/// it on the hook and returns the hook's verdict; the sensor's must keep
/// an earlier refusal (cr-1bvl5w). The kernel's run order of programs on
/// one hook is not assumed: a test program is attached both before and
/// after the sensor, and each in turn decides the sends while the other
/// passes every verdict through.
///
/// On 7.3.6 (`x86_64`) the guest showed that the program attached last runs
/// first, and that a nonzero verdict ends the hook: the programs after it
/// do not run. So there the sensor is never handed a refusal, and a sensor
/// that returned 0 did not make a refused send succeed (bn-n9dq). This test
/// shows that refusals and allowances hold with the sensor attached in
/// either position; the unit test `every_lsm_program_returns_the_verdict_it_was_given`
/// in src/observer/load.rs is what holds the sensor's source to returning
/// the verdict it was given.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_sensor"]
fn the_lsm_program_keeps_the_verdict_of_an_earlier_bpf_program() {
    in_guest();
    let btf = Btf::from_sys_fs().expect("kernel BTF");
    let (mut before, before_link, before_id) = attach_verdict(&btf);
    let dir = Path::new("/sys/fs/bpf/playpen-verdict");
    let mut sensor = Sensor::load(dir).unwrap_or_else(|e| panic!("{e}"));
    let (mut after, after_link, after_id) = attach_verdict(&btf);
    let sensor_id = sensor
        .ebpf()
        .program("unix_may_send")
        .expect("unix_may_send")
        .info()
        .expect("sensor program info")
        .id();

    // The three links exist and hold their programs.
    let pin = dir.join("link-unix_may_send");
    let sensor_link = FdLink::from(PinnedLink::from_pin(&pin).expect("sensor link pin"));
    for (what, link, id) in [
        (
            "test program attached before the sensor",
            &before_link,
            before_id,
        ),
        ("sensor", &sensor_link, sensor_id),
        (
            "test program attached after the sensor",
            &after_link,
            after_id,
        ),
    ] {
        let info = link.info().expect("link info");
        show(&format!(
            "link {} holds program {} ({what})",
            info.id(),
            info.program_id()
        ));
        assert_eq!(info.program_id(), id, "{what}");
    }

    let origin_fd = {
        let Map::Unsupported(origin) = sensor.ebpf().map("origin").expect("origin map") else {
            panic!("origin is not a task storage map");
        };
        origin.fd().as_fd().as_raw_fd()
    };
    let cases = [
        ("denied, enrolled", -libc::EPERM, true, libc::EPERM),
        ("denied, not enrolled", -libc::EPERM, false, libc::EPERM),
        ("allowed, enrolled", 0, true, 0),
        ("allowed, not enrolled", 0, false, 0),
    ];
    let mut failures = Vec::new();
    for (deciding, ebpf) in [("before", &mut before), ("after", &mut after)] {
        let mut verdict: HashMap<&mut MapData, u32, i32> =
            HashMap::try_from(ebpf.map_mut("verdict").expect("verdict map")).expect("verdict hash");
        for (what, want, enrolled, expect) in cases {
            let e = child_send(&mut verdict, want, enrolled.then_some(origin_fd));
            let seen = may_send_verdicts(&mut sensor);
            show(&format!(
                "test program attached {deciding} the sensor decides {want}, {what}: send errno {e}; sensor saw verdicts {seen:?}"
            ));
            if e != expect {
                failures.push(format!("{deciding}, {what}: errno {e}, expected {expect}"));
            }
            if enrolled && seen.is_empty() && expect == 0 {
                failures.push(format!(
                    "{deciding}, {what}: the sensor recorded no unix_may_send"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
