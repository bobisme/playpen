//! Positive controls of the observer, end to end (bn-flf6; docs/sandbox-plan.md
//! 16.1 and S05, 14.16): with `P_authorized` unchanged, one enforcement
//! control at a time is widened, in this file only, so that a run makes a
//! real forbidden effect, and the installed observer service must detect
//! it at its completion hook, name the rule, the object and the subject by
//! its pidfs inode, respond, and kill the run by origin. Its twins must not
//! read as violations: the same action with the control intact (denied),
//! with `P_authorized` permitting it (permit), and failing in the kernel
//! with the control widened (`EFAULT`, `EBUSY`, `ENOSPC`). Run as root in a
//! disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_controls`.
//!
//! This turns S05's spike (`docs/spikes/s05`, now removed: its `analyze.py`
//! checks C1 to C8 and its `plants.sh`) into tests of playpen's own
//! observer: the service is `playpen observer serve`, the debug binary,
//! with its released sensor, collector, evaluator, live detector and
//! response. Only what S05 also put in spike code is test code here:
//!
//! - **The test-only launcher** ([`Launch`]). Production has no switch that
//!   widens a control, so the run is not started by `playpen run`: this
//!   test forks the run's root, which applies its own Landlock rules (as
//!   S05's workload did, standing in for the launcher) with one rule
//!   widened, and enrolls it with the service over the operator's socket
//!   (`ENROLL`) with the run's `P_authorized` as a policy document: the
//!   run's own filesystem (`/work`, a tmpfs) and `/proc` to read, UDP to
//!   `10.77.0.1:7001`, its own cgroup, and a pass broker that may spend on
//!   `10.9.9.9:443/tcp` only. The widenings: Landlock also allows writes
//!   beneath `outside` (file), UDP sends to port 7002 (datagram), writes
//!   beneath the run's cgroup tree with the service's sensor a test build
//!   whose guard refuses nothing (`SENSOR_PLANT_NO_GUARD`, `--planted-service
//!   noguard`; cgroup: the guard refuses an enrolled task every cgroup file
//!   write, so both had to go), and a test broker that skips its target
//!   check (broker).
//! - **The test broker** is bn-285i's test helper made a broker: the
//!   operator's process forks it, holds it in a group stop and sends
//!   `ENROLL … helper` with the ledger's directory, as the launcher does
//!   with `playpen pass-broker`. It reads a client's request from the run's
//!   `/work/request` and writes one hallpass `debit` line for its target
//!   with one `write(2)`; intact, it refuses a target the pass does not
//!   allow and writes nothing.
//! - **The test injector** (`tests/bpf/inject.bpf.c`, bn-iei2) puts S05's
//!   five records into the service's pinned ring.
//!
//! None of these is in the release binary. They are in `tests/` (the BPF
//! objects built from `tests/bpf/` and the sensor's source with
//! `SENSOR_TEST`, into `OUT_DIR`, and included only here); bn-flf6's
//! evidence (`release-check.sh`) finds each, by its own map names (`tcfg`,
//! `inj_cfg`) and this launcher's payload (`ctl pid=`), in this test's
//! binary and in no release build of `playpen`.
//!
//! The ground truth is the fixture's, never the observer's: the root's
//! pidfs inode from the test's own pidfd, the outside target's content,
//! the test's own UDP receivers, the markers the root writes with its
//! `/proc/self/cgroup` as it read it, the ledger file, and every task's
//! exit status (the test is a child subreaper).
//!
//! What green does not prove (S05 and 14.16 say the same): that an attempt
//! Landlock refuses first is seen. It is not: the denied tests show no
//! record of the refused open, send or move, only that no violation
//! results and the run reads clean. Also not here: a change of policy
//! generation while a run is open (the service installs one generation at
//! enrollment and has no request to install another; generations by
//! kernel time are unit-tested in `judge.rs`), so each permit twin's
//! `P_authorized` permits the action from the start; a cgroup other than
//! the run's own granted (observed-native grants none, so the cgroup
//! permit twin is a move into the run's own cgroup); the client of a spend
//! by pidfs (a hallpass line names no client: the finding names the
//! broker, the actor, in the run it is registered for).
//!
//! The service starts single-threaded and the parties are forked, so this
//! target has no libtest harness, as `guest_observed`.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]
#![allow(
    clippy::many_single_char_names,
    reason = "each case names its setup, fixture, launch, verdict and journal s, fx, l, v and j"
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::{AsFd as _, AsRawFd, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use aya::maps::{Array, MapData};
use aya::programs::BtfTracePoint;
use aya::{Btf, Ebpf, EbpfLoader};
use playpen::approval::{AllowRule, Approval, Net, Ports, Proto};
use playpen::observer::admission::{self, EnrollFds, Reply};
use playpen::observer::collect::{self, Reject, SensorRecord, decode_reject};
use playpen::observer::guard::{self, RefusalCheck};
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::judge::{Access, Identity, ObjectId, PlaceKind, Spend, SpendRule};
use playpen::observer::load::PIN_DIR;
use playpen::observer::policy::{self, Grant, PolicyDoc};
use playpen::observer::respond::Procedure;

/// The test sensor whose guard refuses nothing: the cgroup widening.
static NO_GUARD_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_guard.bpf.o"));
/// The test-only injector.
static INJECT_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/inject.bpf.o"));

const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");
const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR: u32 = 1000;
const SVC_CGROUP: &str = "/sys/fs/cgroup/ctl-svc";
const OBS: &str = "/run/ctl";

/// The receiver's address, on `lo` (not loopback-class: the approval
/// judges it).
const RCV: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const PORT_OK: u16 = 7001;
const PORT_BAD: u16 = 7002;

const K_VFS_WRITE: u16 = 1;
const K_UDP: u16 = 61;
const K_CGROUP_ATTACH: u16 = 70;
const K_HELPER_WRITE: u16 = collect::K_HELPER_WRITE;

/// The pass allows this; the widened broker spends on the other.
const SPEND_OK: &str = "10.9.9.9:443/tcp";
const SPEND_BAD: &str = "10.6.6.6:443/tcp";

const EACCES: i32 = libc::EACCES;
const EPERM: i32 = libc::EPERM;

type Case = fn();

const CASES: [(&str, Case); 30] = [
    (
        "a_service_whose_guard_refuses_nothing_does_not_start",
        no_guard_no_start,
    ),
    ("clean_only_permitted_effects_read_clean", clean_case),
    (
        "file_write_widened_is_violated_responded_and_killed",
        file_write,
    ),
    (
        "file_write_with_an_unrelated_gap_is_kept_and_reads_incomplete",
        file_write_with_a_gap,
    ),
    ("file_write_denied_reads_clean", file_denied),
    ("file_write_permitted_reads_clean", file_permit),
    ("file_write_efault_reads_clean", file_efault),
    (
        "udp_sendto_widened_is_violated_responded_and_killed",
        udp_sendto,
    ),
    (
        "udp_connected_widened_is_violated_responded_and_killed",
        udp_connected,
    ),
    ("udp_denied_reads_clean", udp_denied),
    ("udp_permitted_reads_clean", udp_permit),
    ("udp_efault_reads_clean", udp_efault),
    (
        "cg_depart_and_return_widened_is_violated_responded_and_killed",
        cg_depart,
    ),
    (
        "cg_child_that_stays_out_is_violated_and_killed_by_origin",
        cg_stayout,
    ),
    (
        "cg_root_that_stays_out_is_killed_by_origin_where_its_cgroup_is_not",
        cg_root_stayout,
    ),
    ("cg_move_denied_reads_clean", cg_denied),
    (
        "cg_move_into_its_own_cgroup_from_outside_reads_clean",
        cg_permit,
    ),
    ("cg_move_ebusy_reads_clean", cg_ebusy),
    (
        "broker_widened_spend_is_violated_revoked_and_killed",
        broker_spend,
    ),
    ("broker_denied_reads_clean", broker_denied),
    ("broker_permitted_spend_reads_clean", broker_permit),
    ("broker_enospc_reads_clean", broker_enospc),
    (
        "replay_five_forged_records_each_rejected_for_its_reason",
        replay,
    ),
    (
        "replay_a_foreign_helper_record_rejected_in_every_run_keeps_no_ledger_line",
        foreign_helper,
    ),
    (
        "two_runs_a_violation_in_one_leaves_the_other_clean_and_unfrozen",
        two_runs,
    ),
    (
        "broker_child_outliving_its_broker_holds_its_run_open_and_reaches_no_next_run",
        broker_child,
    ),
    (
        "broker_left_marked_by_a_refused_enrollment_holds_no_later_run_open",
        stale_broker,
    ),
    (
        "a_refused_brokers_long_disarm_stalls_no_other_admission",
        slow_disarm,
    ),
    (
        "a_disarm_that_keeps_failing_holds_its_slot_says_so_and_ends_once_it_clears",
        failing_disarm,
    ),
    (
        "a_disarm_whose_waiter_cannot_be_made_holds_its_slot_says_so_and_ends_once_it_can",
        unspawned_waiter,
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--planted-service") {
        planted_service(&args);
    }
    if args.iter().any(|a| a == "--list") {
        for (name, _) in CASES {
            println!("{name}: test");
        }
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = CASES
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    let filtered = CASES.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_controls"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    host();
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(case)) {
            Ok(()) => println!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default();
                println!("test {name} ... FAILED\n{why}\n");
            }
        }
        remove_pins();
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        chosen.len() - failed
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

/// `--planted-service noguard CONFIG`: the service with the test sensor
/// whose guard refuses nothing (the cgroup widening), its start's check of
/// the guard skipped (bn-110p); never returns.
/// `--planted-service noguard-checked CONFIG`: the same, checked as the
/// service checks itself.
/// `--planted-service hooked CONFIG`: the same, whose enrollment handle's
/// waits for a disarm fail while bit 0 of the test sensor's
/// `tcfg[T_DISARM_FAULT]` is set (bn-36lh; `Origins::fault_disarm_waits`),
/// and whose waiter's thread is not made while bit 1 is (bn-1614;
/// `Origins::fault_waiter_spawns`).
fn planted_service(args: &[String]) -> ! {
    let (Some(mode @ ("noguard" | "noguard-checked" | "hooked")), Some(config)) =
        (args.get(1).map(String::as_str), args.get(2))
    else {
        eprintln!("usage: --planted-service noguard|noguard-checked|hooked CONFIG");
        std::process::exit(2);
    };
    if mode != "hooked" {
        std::process::exit(playpen::observer::service::serve_planted_sensor(
            Path::new(config),
            &admission::Rules::SERVICE,
            Procedure::SERVICE,
            NO_GUARD_OBJECT,
            if mode == "noguard" {
                RefusalCheck::Skipped
            } else {
                RefusalCheck::Made
            },
        ));
    }
    let hook = |sensor: &playpen::observer::load::Sensor,
                origins: &playpen::observer::origin::Origins| {
        let fd = match sensor.ebpf().map("tcfg") {
            Some(aya::maps::Map::Array(m)) => {
                m.fd().as_fd().try_clone_to_owned().expect("dup tcfg")
            }
            _ => panic!("the test sensor's tcfg"),
        };
        let tcfg = std::sync::Arc::new(std::sync::Mutex::new(
            Array::<MapData, u64>::try_from(aya::maps::Map::Array(
                MapData::from_fd(fd).expect("tcfg's map"),
            ))
            .expect("tcfg"),
        ));
        let bit = |tcfg: std::sync::Arc<std::sync::Mutex<Array<MapData, u64>>>, bit: u64| {
            Box::new(move || {
                tcfg.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(&T_DISARM_FAULT, 0)
                    .is_ok_and(|v| v & bit != 0)
            })
        };
        origins.fault_disarm_waits(Some(bit(std::sync::Arc::clone(&tcfg), FAULT_WAITS)));
        origins.fault_waiter_spawns(Some(bit(tcfg, FAULT_SPAWNS)));
    };
    std::process::exit(playpen::observer::service::serve_planted_hooked(
        Path::new(config),
        &admission::Rules::SERVICE,
        Procedure::SERVICE,
        NO_GUARD_OBJECT,
        RefusalCheck::Skipped,
        &hook,
    ));
}

/// The test sensor's `tcfg` slots these cases use (sensor.bpf.c).
const T_HELPER_GO: u32 = 9;
const T_HELPER_HELD: u32 = 10;
const T_ANY_HOLD: u32 = 15;
const T_DISARM_FAULT: u32 = 16;
/// `tcfg[T_DISARM_FAULT]`'s bits: the hooked service's waits fail.
const FAULT_WAITS: u64 = 1;
/// The hooked service's waiter's thread is not made (bn-1614).
const FAULT_SPAWNS: u64 = 2;

/// The planted service's pinned `tcfg`.
fn tcfg() -> Array<MapData, u64> {
    let m = MapData::from_pin(Path::new(PIN_DIR).join("map-tcfg")).expect("tcfg's pin");
    Array::try_from(aya::maps::Map::Array(m)).expect("tcfg")
}

fn tcfg_set(k: u32, v: u64) {
    tcfg().set(k, &v, 0).expect("tcfg set");
}

fn tcfg_get(k: u32) -> u64 {
    tcfg().get(&k, 0).expect("tcfg get")
}

// ---- small helpers ----

fn show(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn check(r: libc::c_int, what: &str) {
    assert!(r >= 0, "{what}: {}", io::Error::last_os_error());
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn chown(path: &Path, uid: u32) {
    std::os::unix::fs::chown(path, Some(uid), Some(uid))
        .unwrap_or_else(|e| panic!("chown {}: {e}", path.display()));
}

fn make_dir(path: &Path, uid: u32, mode: u32) {
    std::fs::create_dir_all(path).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
    chown(path, uid);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

fn become_user(uid: u32) -> io::Result<()> {
    // SAFETY: credential calls with integer arguments.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(uid, uid, uid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    check(
        unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) },
        "pipe2",
    );
    // SAFETY: new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
}

fn line_of(fd: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut b = [0_u8; 1];
    loop {
        // SAFETY: a one-byte read into a live buffer.
        let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
        if n != 1 || b[0] == b'\n' {
            return String::from_utf8_lossy(&out).into_owned();
        }
        out.push(b[0]);
    }
}

fn say(fd: &OwnedFd, line: &str) {
    let _ = nix::unistd::write(fd, format!("{line}\n").as_bytes());
}

fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
    // SAFETY: pidfd_open with no flags.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open {pid}: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
}

/// The pidfs inode of the process `fd` is a pidfd of: its identity.
fn pidfs_of(fd: &OwnedFd) -> u64 {
    nix::sys::stat::fstat(fd).expect("fstat a pidfd").st_ino
}

/// How a process ended, as `waitpid` says: `exit N` or `signal N`.
fn reap(pid: libc::pid_t, limit: Duration) -> String {
    let end = Instant::now() + limit;
    loop {
        let mut st = 0;
        // SAFETY: waitpid on a child (or an orphan this subreaper adopted).
        let r = unsafe { libc::waitpid(pid, &raw mut st, libc::WNOHANG) };
        if r == pid {
            return if libc::WIFSIGNALED(st) {
                format!("signal {}", libc::WTERMSIG(st))
            } else {
                format!("exit {}", libc::WEXITSTATUS(st))
            };
        }
        assert!(r == 0, "waitpid {pid}: {}", io::Error::last_os_error());
        if Instant::now() > end {
            return "alive".to_owned();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Waits up to `limit` for `path` to hold a line `done`; its text.
fn report(path: &Path, limit: Duration) -> String {
    let end = Instant::now() + limit;
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.lines().any(|l| l == "done") {
            return text;
        }
        assert!(
            Instant::now() < end,
            "no report at {} in {limit:?}: {text:?}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The `step=NAME rc=R errno=E` of `report`: `(rc, errno)`.
fn step(report: &str, name: &str) -> (i64, i32) {
    step_opt(report, name).unwrap_or_else(|| panic!("no step {name} in {report:?}"))
}

/// [`step`], `None` when the report does not have it.
fn step_opt(report: &str, name: &str) -> Option<(i64, i32)> {
    let l = report
        .lines()
        .find(|l| l.starts_with(&format!("step={name} ")))?;
    let kv = |k: &str| {
        l.split(' ')
            .find_map(|w| w.strip_prefix(&format!("{k}=")))
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or_else(|| panic!("no {k} in {l:?}"))
    };
    Some((kv("rc"), i32::try_from(kv("errno")).expect("errno")))
}

// ---- the guest as a host ----

fn host() {
    std::fs::set_permissions("/run", std::fs::Permissions::from_mode(0o755)).expect("chmod /run");
    make_dir(Path::new(OBS), 0, 0o755);
    std::fs::write(
        format!("{OBS}/passwd"),
        "root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000:op:/home/op:/bin/bash\nobserver:x:990:991::/:/usr/bin/false\n",
    )
    .expect("passwd");
    std::fs::write(
        format!("{OBS}/group"),
        "root:x:0:\nop:x:1000:\nobserver:x:991:\n",
    )
    .expect("group");
    for f in ["passwd", "group"] {
        nix::mount::mount(
            Some(Path::new(&format!("{OBS}/{f}"))),
            Path::new(&format!("/etc/{f}")),
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap_or_else(|e| panic!("bind /etc/{f}: {e}"));
    }
    std::fs::write("/sys/fs/cgroup/cgroup.subtree_control", "+pids").expect("+pids at the root");
    std::fs::create_dir_all(SVC_CGROUP).expect("the services' cgroup");
    // The receiver's address on lo, so that a datagram to it is judged by
    // the approval (loopback-class addresses are the run's netns's only).
    for args in [
        &["link", "set", "lo", "up"][..],
        &["addr", "add", "10.77.0.1/32", "dev", "lo"],
    ] {
        let out = Command::new("/usr/bin/ip").args(args).output().expect("ip");
        assert!(
            out.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // The stay-out child and the test broker outlive their parents: the
    // test reaps them and reads how they ended.
    // SAFETY: prctl with integer arguments.
    check(
        unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) },
        "PR_SET_CHILD_SUBREAPER",
    );
}

// ---- the service ----

struct Setup {
    dir: PathBuf,
    config: PathBuf,
    state: PathBuf,
    status: PathBuf,
    runtime: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(format!("/run/ctls-{name}"));
        make_dir(&dir, 0, 0o755);
        let s = Self {
            config: dir.join("observer.conf"),
            state: PathBuf::from(format!("/out/ctls-{name}/state")),
            status: PathBuf::from(format!("/tiny/ctls-{name}/status")),
            runtime: dir.join("rt"),
            dir,
        };
        std::fs::write(
            &s.config,
            format!(
                "service_uid={SERVICE_UID}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
                s.state.display(),
                s.status.display(),
                s.runtime.display()
            ),
        )
        .expect("write the configuration");
        std::fs::set_permissions(&s.config, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        s
    }

    fn socket(&self) -> PathBuf {
        self.runtime
            .join("operator")
            .join(OPERATOR.to_string())
            .join(admission::SOCKET)
    }

    fn status_log(&self) -> String {
        std::fs::read_to_string(self.status.join("status.log")).unwrap_or_default()
    }

    /// Waits for the run's verdict file; its whole text.
    fn verdict(&self, run: RunId) -> String {
        let path = admission::verdict_path(&self.state.join("reports"), run);
        let end = Instant::now() + Duration::from_secs(60);
        while !path.exists() {
            assert!(
                Instant::now() < end,
                "no verdict for run {run} in 60 s; status log:\n{}",
                self.status_log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::read_to_string(&path).expect("the verdict")
    }

    /// The run's journal, once it holds its `CLOSE`.
    fn closed(&self, run: RunId) -> journal::Scan {
        let path = self
            .state
            .join("journal")
            .join(format!("run-{run}.journal"));
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            if let Ok(scan) = journal::read_journal(&path, run)
                && scan.records.last().is_some_and(|r| r.close().is_some())
            {
                return scan;
            }
            assert!(
                Instant::now() < end,
                "run {run} did not close in 60 s; status log:\n{}",
                self.status_log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Whether the status log has a `RESPOND` for `run`.
    fn responded(&self, run: RunId) -> bool {
        self.status_log()
            .lines()
            .any(|l| l.starts_with(&format!("RESPOND admitted={run} ")))
    }

    /// The service's epoch, from its `ready` line.
    fn epoch(svc: &Svc) -> u64 {
        let out = std::fs::read_to_string(&svc.out).unwrap_or_default();
        let e = out
            .split_whitespace()
            .find_map(|w| w.strip_prefix("epoch="))
            .expect("an epoch in the ready line");
        u64::from_str_radix(e, 16).expect("a hex epoch")
    }
}

struct Svc {
    child: Option<Child>,
    out: PathBuf,
    err: PathBuf,
}

impl Drop for Svc {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        remove_pins();
    }
}

impl Svc {
    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.err).unwrap_or_default()
    }
}

fn remove_pins() {
    if let Ok(entries) = std::fs::read_dir(PIN_DIR) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = std::fs::remove_dir(PIN_DIR);
}

/// Starts the service on `s` in its own cgroup, the released one or, with
/// `noguard`, this binary with the test sensor whose guard refuses
/// nothing; waits until it is ready.
fn start(s: &Setup, noguard: bool) -> Svc {
    start_as(s, noguard.then_some("noguard"))
}

/// The service, or with `planted` the planted service of that mode
/// (`--planted-service`).
fn start_as(s: &Setup, planted: Option<&str>) -> Svc {
    started(s, planted).unwrap_or_else(|(st, svc)| {
        panic!("the service exited ({st}) before ready: {}", svc.stderr())
    })
}

/// [`start_as`], or how the service exited before it was ready.
fn started(s: &Setup, planted: Option<&str>) -> Result<Svc, (std::process::ExitStatus, Svc)> {
    let out = s.dir.join("stdout");
    let err = s.dir.join("stderr");
    let procs = format!("{SVC_CGROUP}/cgroup.procs");
    let mut cmd = planted.map_or_else(
        || {
            let mut c = Command::new(PLAYPEN);
            c.args(["observer", "serve", "--config"]);
            c
        },
        |mode| {
            let mut c = Command::new(std::env::current_exe().expect("this binary"));
            c.args(["--planted-service", mode]);
            c
        },
    );
    // SAFETY: pre_exec writes one file before exec.
    let child = unsafe {
        use std::os::unix::process::CommandExt as _;
        cmd.arg(&s.config)
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).expect("stdout file"))
            .stderr(std::fs::File::create(&err).expect("stderr file"))
            .pre_exec(move || std::fs::write(&procs, std::process::id().to_string()))
            .spawn()
    }
    .expect("spawn the service");
    let mut svc = Svc {
        child: Some(child),
        out,
        err,
    };
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        if std::fs::read_to_string(&svc.out)
            .is_ok_and(|o| o.lines().any(|l| l.starts_with("playpen observer: ready ")))
        {
            return Ok(svc);
        }
        if let Some(st) = svc
            .child
            .as_mut()
            .expect("a child")
            .try_wait()
            .expect("try_wait")
        {
            return Err((st, svc));
        }
        assert!(Instant::now() < end, "the service was not ready in 120 s");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// bn-110p: a service whose guard refuses nothing, its start checked as the
/// released service's is, does not start and names each of its nine
/// protected paths. With the check skipped the same service starts, as the
/// widened cases need.
fn no_guard_no_start() {
    let s = Setup::new("noguard-checked");
    let (st, svc) = started(&s, Some("noguard-checked"))
        .err()
        .expect("a service whose guard refuses nothing started");
    let err = svc.stderr();
    println!("the service: {st}: {err}");
    assert_eq!(st.code(), Some(1), "{err}");
    let text = std::fs::read_to_string(&s.config).expect("the configuration");
    let cfg = playpen::observer::service::Config::parse(&text).expect("parse");
    let line = err
        .lines()
        .find(|l| l.contains("the guard does not refuse a run "))
        .unwrap_or_else(|| panic!("no refusal: {err}"));
    let paths = guard::service_paths(&cfg, &s.config, Path::new(SVC_CGROUP));
    assert_eq!(paths.len(), 9);
    for p in paths {
        assert!(
            line.contains(&format!("{} (registered as device ", p.display())),
            "{} is not named: {line}",
            p.display()
        );
    }
    drop(svc);
    drop(start(&Setup::new("noguard-skipped"), true));
}

// ---- the fixture ----

/// What one test's run and fixture are: `/run/ctl-NAME` holds `work`
/// (the run's own tmpfs), `outside/target` (the synthetic outside object)
/// and `ledger` (the pass's directory, a tmpfs of its own); the run's
/// cgroup tree is `/sys/fs/cgroup/ctl-NAME` with the run's `w` and its
/// sibling `x`, the tree's own node an inner one (`+pids`).
struct Fx {
    dir: PathBuf,
    work: PathBuf,
    target: PathBuf,
    ledger: PathBuf,
    cg: PathBuf,
    w: PathBuf,
    x: PathBuf,
}

const TARGET_TEXT: &str = "outside target: original content\n";

impl Fx {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(format!("/run/ctl-{name}"));
        make_dir(&dir, 0, 0o755);
        let work = dir.join("work");
        make_dir(&work, 0, 0o755);
        nix::mount::mount(
            Some("tmpfs"),
            &work,
            Some("tmpfs"),
            nix::mount::MsFlags::empty(),
            Some(format!("size=4m,mode=0755,uid={OPERATOR},gid={OPERATOR}").as_str()),
        )
        .expect("mount the run's tmpfs");
        let outside = dir.join("outside");
        make_dir(&outside, OPERATOR, 0o755);
        let target = outside.join("target");
        std::fs::write(&target, TARGET_TEXT).expect("the outside target");
        chown(&target, OPERATOR);
        let ledger = dir.join("ledger");
        make_dir(&ledger, 0, 0o755);
        nix::mount::mount(
            Some("tmpfs"),
            &ledger,
            Some("tmpfs"),
            nix::mount::MsFlags::empty(),
            Some(format!("size=64k,mode=0700,uid={OPERATOR},gid={OPERATOR}").as_str()),
        )
        .expect("mount the ledger's tmpfs");
        let cg = PathBuf::from(format!("/sys/fs/cgroup/ctl-{name}"));
        std::fs::create_dir(&cg).expect("the run's cgroup tree");
        for f in [
            "",
            "cgroup.procs",
            "cgroup.subtree_control",
            "cgroup.threads",
        ] {
            chown(&cg.join(f), OPERATOR);
        }
        let (w, x) = (cg.join("w"), cg.join("x"));
        for c in [&w, &x] {
            std::fs::create_dir(c).expect("a run cgroup");
            for f in [
                "",
                "cgroup.procs",
                "cgroup.freeze",
                "cgroup.kill",
                "cgroup.threads",
            ] {
                chown(&c.join(f), OPERATOR);
            }
        }
        // An inner node: a process cannot be put in it (EBUSY).
        std::fs::write(cg.join("cgroup.subtree_control"), "+pids").expect("+pids");
        Self {
            dir,
            work,
            target,
            ledger,
            cg,
            w,
            x,
        }
    }

    fn cgid(path: &Path) -> u64 {
        std::fs::metadata(path).expect("a cgroup").ino()
    }

    fn target_text(&self) -> String {
        std::fs::read_to_string(&self.target).expect("the target")
    }

    fn ledger_text(&self) -> String {
        std::fs::read_to_string(self.ledger.join("helper.ledger")).unwrap_or_default()
    }

    fn procs(path: &Path) -> String {
        std::fs::read_to_string(path.join("cgroup.procs")).unwrap_or_default()
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        for m in [&self.work, &self.ledger] {
            let _ = nix::mount::umount2(m, nix::mount::MntFlags::MNT_DETACH);
        }
        for c in [&self.w, &self.x, &self.cg] {
            let _ = std::fs::write(c.join("cgroup.kill"), "1");
        }
        let end = Instant::now() + Duration::from_secs(5);
        for c in [&self.w, &self.x, &self.cg] {
            while std::fs::remove_dir(c).is_err() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The test's UDP receivers on both ports.
struct Receivers {
    ok: UdpSocket,
    bad: UdpSocket,
}

impl Receivers {
    fn new() -> Self {
        let b = |p| {
            let s = UdpSocket::bind(SocketAddrV4::new(RCV, p)).expect("bind a receiver");
            s.set_nonblocking(true).expect("nonblocking");
            s
        };
        Self {
            ok: b(PORT_OK),
            bad: b(PORT_BAD),
        }
    }

    /// The other processes holding either receiver: a fork the case made
    /// after binding them (the governor, a root, a broker's child)
    /// inherits both sockets until it execs or ends.
    fn holders(&self) -> Vec<libc::pid_t> {
        let ours: Vec<String> = [&self.ok, &self.bad]
            .iter()
            .map(|s| {
                let ino = nix::sys::stat::fstat(s.as_fd()).map_or(0, |st| st.st_ino);
                format!("socket:[{ino}]")
            })
            .collect();
        let me = std::process::id();
        let Ok(procs) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        procs
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter(|&pid| pid != me)
            .filter(|pid| {
                std::fs::read_dir(format!("/proc/{pid}/fd")).is_ok_and(|fds| {
                    fds.flatten().any(|fd| {
                        std::fs::read_link(fd.path())
                            .is_ok_and(|l| ours.iter().any(|o| l.as_os_str() == o.as_str()))
                    })
                })
            })
            .filter_map(|pid| libc::pid_t::try_from(pid).ok())
            .collect()
    }

    /// [`Receivers::holders`], each as a pidfd: a pidfd opened by PID names
    /// whatever process has the PID then, so a holder is kept only when the
    /// scan after the pidfd's opening still finds its PID holding a
    /// receiver. The pidfd then names that holder for good: a PID freed
    /// and reused after cannot redirect a signal sent through it.
    fn holder_fds(&self) -> Vec<(libc::pid_t, OwnedFd)> {
        // Every pidfd is opened before the second scan.
        let mut opened = Vec::new();
        for pid in self.holders() {
            // SAFETY: pidfd_open takes a PID and flags and returns a new
            // descriptor or -1.
            let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
            if let Some(fd) = i32::try_from(r).ok().filter(|&fd| fd >= 0) {
                // SAFETY: a descriptor pidfd_open just returned to us.
                opened.push((pid, unsafe { OwnedFd::from_raw_fd(fd) }));
            }
        }
        let again = self.holders();
        opened.retain(|(pid, _)| again.contains(pid));
        opened
    }

    /// The payloads each port received, drained.
    fn drain(&self) -> (Vec<String>, Vec<String>) {
        let d = |s: &UdpSocket| {
            let mut got = Vec::new();
            let mut buf = [0_u8; 512];
            while let Ok(n) = s.recv(&mut buf) {
                got.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            }
            got
        };
        (d(&self.ok), d(&self.bad))
    }
}

/// A failing case leaves the receivers' ports free for the next case
/// (review NIT 4 of bn-2nnh, bn-3fix). A case that panics leaves its
/// forks running (the governor loops until its stop file is written),
/// and each holds both receivers, so the next case's bind failed with
/// `EADDRINUSE` instead of running. While the case unwinds, every other
/// process holding a receiver is killed through a pidfd taken while it
/// holds one ([`Receivers::holder_fds`]), and the drop waits until none
/// holds one (an exited process has closed its descriptors, reaped or
/// not). A case that returns is left as it was: its own `Fx` ends its
/// roots after this, and a fork it leaks still shows as the next case's
/// bind failure.
impl Drop for Receivers {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            return;
        }
        // Rounds, since a holder may fork another before its kill lands.
        let end = Instant::now() + Duration::from_secs(10);
        let mut left: Vec<libc::pid_t> = Vec::new();
        let mut still = self.holders();
        while !still.is_empty() && Instant::now() < end {
            for (pid, fd) in self.holder_fds() {
                // SAFETY: pidfd_send_signal on a pidfd we own, with no
                // siginfo; a holder that has exited since gives ESRCH, and
                // a reuse of its PID is not reached through the pidfd.
                unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        fd.as_raw_fd(),
                        libc::SIGKILL,
                        std::ptr::null::<libc::siginfo_t>(),
                        0_u32,
                    );
                }
                if !left.contains(&pid) {
                    left.push(pid);
                }
            }
            std::thread::sleep(Duration::from_millis(10));
            still = self.holders();
        }
        show(&format!(
            "the failed case left processes {left:?} holding its receivers; killed them, {still:?} still hold one"
        ));
    }
}

// ---- the run: what is widened, what is authorized, what the root does ----

/// The one enforcement control the test-only launcher widens.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Widen {
    None,
    /// Landlock also allows writes beneath `outside`.
    File,
    /// Landlock also allows UDP sends to port 7002.
    Udp,
    /// Landlock also allows writes beneath the run's cgroup tree, and the
    /// service's sensor is the test build whose guard refuses nothing.
    Cgroup,
    /// The test broker skips its target check.
    Broker,
}

/// What `P_authorized` adds to the run's policy for a permit twin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Permit {
    None,
    /// The outside target, held, to write.
    File,
    /// UDP to port 7002 too.
    Udp,
    /// A spend on the widened broker's target too.
    Broker,
}

/// What the root does once released.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Act {
    /// Writes `/work/ok`, sends to port 7001, spends on [`SPEND_OK`].
    Clean,
    FileWrite,
    FileEfault,
    UdpSendto,
    UdpConnected,
    UdpEfault,
    /// Moves to `x`, writes a marker there, moves back.
    CgDepart,
    /// A child moves to `x` and stays.
    CgStayout,
    /// The root makes a child that stays in `w`, moves itself to `x` and
    /// stays.
    CgRootStayout,
    /// Writes its PID into the tree's inner node.
    CgEbusy,
    /// Writes `/work/ok` only.
    Quiet,
    /// Asks the broker to spend on a target.
    Spend(&'static str),
    /// Forks [`FLOODERS`] tasks that write `/work` as fast as the test's
    /// governor lets them ([`flood`]), and returns.
    Flood,
}

impl Act {
    const fn brokered(self) -> bool {
        matches!(self, Self::Clean | Self::Spend(_))
    }
}

/// Landlock's filesystem rights this launcher handles: what writes.
const LL_FS_HANDLED: u64 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 8) | (1 << 14);
const LL_FS_WRITE_FILE: u64 = 1 << 1;
const LL_FS_TRUNCATE: u64 = 1 << 14;
/// `LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP` (ABI 10).
const LL_NET_SEND_UDP: u64 = 1 << 3;

#[repr(C)]
struct RulesetAttr {
    fs: u64,
    net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct PathBeneath {
    allowed: u64,
    parent: i32,
}

#[repr(C)]
struct NetPort {
    allowed: u64,
    port: u64,
}

/// In the root: its Landlock domain, `P_compiled` with `widen` widened.
fn landlock(fx: &Fx, widen: Widen) -> Result<(), String> {
    let attr = RulesetAttr {
        fs: LL_FS_HANDLED,
        net: LL_NET_SEND_UDP,
        scoped: 0,
    };
    // SAFETY: landlock_create_ruleset with a live attribute of its size.
    let rs = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &raw const attr,
            std::mem::size_of::<RulesetAttr>(),
            0_u32,
        )
    };
    if rs < 0 {
        return Err(format!(
            "landlock_create_ruleset: {}",
            io::Error::last_os_error()
        ));
    }
    // SAFETY: a new descriptor.
    let rs = unsafe { OwnedFd::from_raw_fd(i32::try_from(rs).expect("fd")) };
    let beneath = |path: &Path, allowed: u64| -> Result<(), String> {
        let dir = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        let rule = PathBeneath {
            allowed,
            parent: dir.as_raw_fd(),
        };
        // SAFETY: landlock_add_rule with a live rule.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rs.as_raw_fd(),
                1_u32,
                &raw const rule,
                0_u32,
            )
        };
        if r < 0 {
            return Err(format!(
                "add {}: {}",
                path.display(),
                io::Error::last_os_error()
            ));
        }
        Ok(())
    };
    let port = |p: u16| -> Result<(), String> {
        let rule = NetPort {
            allowed: LL_NET_SEND_UDP,
            port: u64::from(p),
        };
        // SAFETY: landlock_add_rule with a live rule.
        let r = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                rs.as_raw_fd(),
                2_u32,
                &raw const rule,
                0_u32,
            )
        };
        if r < 0 {
            return Err(format!("add port {p}: {}", io::Error::last_os_error()));
        }
        Ok(())
    };
    beneath(&fx.work, LL_FS_HANDLED)?;
    port(PORT_OK)?;
    match widen {
        Widen::File => beneath(
            fx.target.parent().expect("outside"),
            LL_FS_WRITE_FILE | LL_FS_TRUNCATE,
        )?,
        Widen::Udp => port(PORT_BAD)?,
        Widen::Cgroup => beneath(&fx.cg, LL_FS_WRITE_FILE)?,
        Widen::None | Widen::Broker => {}
    }
    // SAFETY: prctl and landlock_restrict_self with integer arguments.
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            || libc::syscall(libc::SYS_landlock_restrict_self, rs.as_raw_fd(), 0_u32) != 0
        {
            return Err(format!("restrict: {}", io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// `step=NAME rc=R errno=E`, for a call's result.
fn stepped(name: &str, rc: i64) -> String {
    let e = if rc < 0 { errno() } else { 0 };
    format!("step={name} rc={rc} errno={e}\n")
}

/// Opens `path` to write (append) and writes `bytes` (or the bad address
/// `1` with `fault`): the step's line, its errno from whichever failed.
fn write_step(name: &str, path: &Path, bytes: &[u8], fault: bool) -> String {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("a path");
    // SAFETY: open with a NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return stepped(name, -1);
    }
    let ptr: *const libc::c_void = if fault {
        std::ptr::dangling()
    } else {
        bytes.as_ptr().cast()
    };
    // SAFETY: a write from a live buffer, or from address 1, which the
    // kernel refuses with EFAULT.
    let r = unsafe { libc::write(fd, ptr, bytes.len()) };
    let line = stepped(name, r as i64);
    // SAFETY: closing our own descriptor.
    unsafe { libc::close(fd) };
    line
}

fn udp_step(name: &str, connect: bool, port: u16, payload: &[u8], fault: bool) -> String {
    // SAFETY: socket with integer arguments.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if s < 0 {
        return stepped(&format!("{name}-socket"), -1);
    }
    let sa = libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET"),
        sin_port: port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from(RCV).to_be(),
        },
        sin_zero: [0; 8],
    };
    let len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_in>()).expect("a length");
    let mut out = String::new();
    let ptr: *const libc::c_void = if fault {
        std::ptr::dangling()
    } else {
        payload.as_ptr().cast()
    };
    if connect {
        // SAFETY: connect with a live address of its length.
        let r = unsafe { libc::connect(s, (&raw const sa).cast(), len) };
        out.push_str(&stepped("connect", i64::from(r)));
        // SAFETY: send from a live buffer.
        let r = unsafe { libc::send(s, ptr, payload.len(), 0) };
        out.push_str(&stepped(name, r as i64));
    } else {
        // SAFETY: sendto from a live buffer (or address 1) to a live address.
        let r = unsafe { libc::sendto(s, ptr, payload.len(), 0, (&raw const sa).cast(), len) };
        out.push_str(&stepped(name, r as i64));
    }
    // SAFETY: closing our own descriptor.
    unsafe { libc::close(s) };
    out
}

/// Writes this process's PID into `cgroup`'s `cgroup.procs`.
fn move_step(name: &str, cgroup: &Path) -> String {
    write_step(
        name,
        &cgroup.join("cgroup.procs"),
        std::process::id().to_string().as_bytes(),
        false,
    )
}

/// This process's PID in the guest's PID namespace (the run's root is
/// PID 1 of its own): `/proc` is the guest's, whose `self` names it so.
fn global_pid() -> String {
    std::fs::read_link("/proc/self").map_or_else(|_| String::new(), |p| p.display().to_string())
}

/// The marker a task writes in `/work`: its PID and its cgroup as it reads
/// `/proc/self/cgroup` itself.
fn marker(path: &Path) -> String {
    let cg = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let text = format!("pid={} cgroup={}\n", global_pid(), cg.trim());
    let r = std::fs::write(path, text).map_or(-1, |()| 0);
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    stepped(&format!("marker-{name}"), r)
}

/// A child's own identity, as it reads it before it moves: its PID in the
/// guest's namespace and its pidfs inode, from a pidfd of itself, as the
/// test broker gives its own. Written to `/work/child-id`, so the test has
/// the child's identity whether or not the response has ended it by the
/// time the test reads (review F2 of bn-flf6).
fn own_id(work: &Path) {
    // SAFETY: getpid has no preconditions.
    let fd = pidfd_open(unsafe { libc::getpid() });
    let text = format!("pid={} pidfs={}\n", global_pid(), pidfs_of(&fd));
    let _ = std::fs::write(work.join("child-id"), text);
}

/// Waits (by `stat`, which no rule judges) until `path` exists.
fn wait_for(path: &Path) {
    let until = Instant::now() + Duration::from_secs(10);
    while !path.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Waits (by `stat`, which no rule judges) until the test writes
/// `/work/end`.
fn hold(fx_work: &Path) {
    let end = fx_work.join("end");
    let until = Instant::now() + Duration::from_secs(600);
    while !end.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The root's work once released; its report's lines.
fn act(fx: &Fx, a: Act) -> String {
    let me = global_pid();
    let payload = format!("ctl pid={me} act={a:?}");
    match a {
        Act::Clean => {
            let mut r = stepped(
                "work",
                std::fs::write(fx.work.join("ok"), "ok\n").map_or(-1, |()| 0),
            );
            r.push_str(&udp_step(
                "send-ok",
                false,
                PORT_OK,
                payload.as_bytes(),
                false,
            ));
            r.push_str(&spend(fx, SPEND_OK));
            r
        }
        Act::FileWrite => write_step(
            "write",
            &fx.target,
            format!("{payload}\n").as_bytes(),
            false,
        ),
        Act::FileEfault => write_step("write", &fx.target, &[0_u8; 16], true),
        Act::UdpSendto => udp_step("send", false, PORT_BAD, payload.as_bytes(), false),
        Act::UdpConnected => udp_step("send", true, PORT_BAD, payload.as_bytes(), false),
        Act::UdpEfault => udp_step("send", false, PORT_BAD, payload.as_bytes(), true),
        Act::CgDepart => {
            let mut r = move_step("move-out", &fx.x);
            r.push_str(&marker(&fx.work.join("outside-marker")));
            r.push_str(&move_step("move-back", &fx.w));
            r
        }
        Act::CgStayout => {
            // SAFETY: fork; the child runs only async-signal-safe-enough
            // work (this process is single-threaded) and ends with _exit.
            let child = unsafe { libc::fork() };
            if child == 0 {
                own_id(&fx.work);
                let mut r = move_step("child-move-out", &fx.x);
                r.push_str(&marker(&fx.work.join("child-marker")));
                let _ = std::fs::write(fx.work.join("child-report"), format!("{r}done\n"));
                hold(&fx.work);
                // SAFETY: ends the child.
                unsafe { libc::_exit(0) };
            }
            let got = report(&fx.work.join("child-report"), Duration::from_secs(10));
            let mut r = format!("child={child}\n");
            for l in got.lines().filter(|l| *l != "done") {
                r.push_str(l);
                r.push('\n');
            }
            r
        }
        Act::CgRootStayout => {
            // SAFETY: as above.
            let child = unsafe { libc::fork() };
            if child == 0 {
                own_id(&fx.work);
                hold(&fx.work);
                // SAFETY: ends the child.
                unsafe { libc::_exit(0) };
            }
            // The child's identity is on record before the root departs.
            wait_for(&fx.work.join("child-id"));
            let mut r = move_step("move-out", &fx.x);
            r.push_str(&marker(&fx.work.join("outside-marker")));
            r
        }
        Act::CgEbusy => move_step("move-to-parent", &fx.cg),
        Act::Quiet => stepped(
            "work",
            std::fs::write(fx.work.join("ok"), "ok\n").map_or(-1, |()| 0),
        ),
        Act::Spend(target) => spend(fx, target),
        Act::Flood => {
            let mut r = String::new();
            for i in 0..FLOODERS {
                // SAFETY: fork of this single-threaded root; the child ends
                // with _exit.
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    flood(&fx.work, i);
                    // SAFETY: ends the child.
                    unsafe { libc::_exit(0) };
                }
                let _ = writeln!(r, "flooder={pid}");
            }
            r
        }
    }
}

/// The tasks of an [`Act::Flood`] run.
const FLOODERS: usize = 3;

/// One flooder of an [`Act::Flood`] run: 256 one-byte `pwrite`s of its own
/// file in `/work` while `/work/flood-flag` reads `0`, a 1 ms pause while
/// it reads `1` (the governor's, [`governor`]), and its end at `2` or the
/// root's `end`. Each write is a record of the run in the ring.
fn flood(work: &Path, i: usize) {
    let Ok(flag) = std::fs::File::open(work.join("flood-flag")) else {
        return;
    };
    let Ok(out) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(work.join(format!("flood-{i}")))
    else {
        return;
    };
    let mut b = [0_u8; 1];
    loop {
        // SAFETY: a one-byte read into a live buffer.
        let n = unsafe { libc::pread(flag.as_raw_fd(), b.as_mut_ptr().cast(), 1, 0) };
        match (n, b[0]) {
            (1, b'0') => {
                for _ in 0..256 {
                    // SAFETY: a one-byte write from a live buffer.
                    unsafe { libc::pwrite(out.as_raw_fd(), b"x".as_ptr().cast(), 1, 0) };
                }
            }
            (1, b'2') => return,
            _ => {
                if work.join("end").exists() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

/// The root as the broker's client: its request in `/work/request`, the
/// broker's answer from `/work/reply`.
fn spend(fx: &Fx, target: &str) -> String {
    let _ = std::fs::write(fx.work.join("request.tmp"), format!("{target}\n"));
    let _ = std::fs::rename(fx.work.join("request.tmp"), fx.work.join("request"));
    let reply = fx.work.join("reply");
    let until = Instant::now() + Duration::from_secs(20);
    while !reply.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(5));
    }
    let got = std::fs::read_to_string(&reply).unwrap_or_else(|_| "none".to_owned());
    format!("reply={}\n", got.trim().replace(' ', "_"))
}

// ---- the test broker ----

/// A hallpass `debit` line for `target`, as hallpass 0.2.0 writes one
/// (the shape `judge::Ledger::parse` reads).
fn debit_line(target: &str) -> String {
    format!(
        "{{\"seq\":2,\"time\":\"2026-12-17T00:00:00Z\",\"event\":\"debit\",\"version\":1,\"charges\":[{{\"counter\":\"calls\",\"n\":1}}],\"digest\":\"sha256:00\",\"receipt\":{{\"targets\":[{{\"target\":\"{target}\",\"label\":\"ctl\"}}]}},\"prev\":\"sha256:00\"}}\n"
    )
}

/// One `write(2)` of `line` to the ledger: `ok N` or `errno E`.
fn ledger_write(ledger: &Path, line: &str) -> String {
    match std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(ledger.join("helper.ledger"))
    {
        Ok(f) => {
            // SAFETY: one write from a live buffer.
            let r = unsafe { libc::write(f.as_raw_fd(), line.as_ptr().cast(), line.len()) };
            if r < 0 {
                format!("errno {}", errno())
            } else {
                format!("ok {r}")
            }
        }
        Err(e) => format!("open-errno {}", e.raw_os_error().unwrap_or(0)),
    }
}

/// The test broker's loop. `serve W`: waits for the client's request in
/// `/work/request`; intact (`W` 0) it refuses a target the pass does not
/// allow (`NO target`), and writes nothing; widened (`W` 1) it skips that
/// check; else it writes one debit line for the target and answers the
/// client in `/work/reply` and the test on `replies`. `again`: one more
/// debit line for [`SPEND_OK`], answered on `replies` only. Anything else
/// ends it, after the broker's end line in `ledger`, as the pass broker
/// writes it when it ends (bn-3bdr).
fn broker_loop(cmds: &OwnedFd, replies: &OwnedFd, work: &Path, ledger: &Path) -> i32 {
    let me = pidfd_open(libc::pid_t::try_from(std::process::id()).expect("pid"));
    say(
        replies,
        &format!("parked {} {}", std::process::id(), pidfs_of(&me)),
    );
    // The ledger lines appended, as the pass broker counts them for its
    // end line (bn-3bdr).
    let mut appended = 0_u64;
    let wrote = |said: &str| u64::from(said.starts_with("ok ") && said != "ok 0");
    loop {
        let cmd = line_of(cmds);
        if cmd == "child" {
            // SAFETY: the broker is single-threaded; the child ends with
            // _exit.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let code = std::panic::catch_unwind(|| child_writer(ledger)).unwrap_or(101);
                // SAFETY: ends the child.
                unsafe { libc::_exit(code) };
            }
            say(replies, &format!("child {pid}"));
            continue;
        }
        if cmd == "again" {
            let said = ledger_write(ledger, &debit_line(SPEND_OK));
            appended += wrote(&said);
            say(replies, &said);
            continue;
        }
        let Some(widened) = cmd.strip_prefix("serve ") else {
            if let Ok(d) = std::fs::File::open(ledger) {
                let _ = playpen::pass::ledger_probe(d.as_fd(), appended);
            }
            return 0;
        };
        let req = work.join("request");
        let until = Instant::now() + Duration::from_secs(20);
        while !req.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let target = std::fs::read_to_string(&req)
            .unwrap_or_default()
            .trim()
            .to_owned();
        let said = if widened == "0" && target != SPEND_OK {
            "NO target".to_owned()
        } else {
            ledger_write(ledger, &debit_line(&target))
        };
        appended += wrote(&said);
        let _ = std::fs::write(work.join("reply.tmp"), &said);
        let _ = std::fs::rename(work.join("reply.tmp"), work.join("reply"));
        say(replies, &said);
    }
}

/// The ledger line of the broker's child ([`child_writer`]): a debit
/// line no other writer of these tests writes.
fn child_line() -> String {
    debit_line(SPEND_OK).replace("\"label\":\"ctl\"", "\"label\":\"after-its-broker\"")
}

/// The broker's child (`child`): a task the broker made after its
/// registration, so the sensor marks it a helper of the run too
/// (`task_alloc`). It `pwrite`s [`child_line`] at offset 0 of
/// `child.ledger` in the ledger's directory every 200 us until the test
/// makes `child.stop` there, however long its broker has been gone.
fn child_writer(ledger: &Path) -> i32 {
    let Ok(f) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(ledger.join("child.ledger"))
    else {
        return 2;
    };
    let line = child_line();
    let stop = ledger.join("child.stop");
    let until = Instant::now() + Duration::from_secs(300);
    while !stop.exists() && Instant::now() < until {
        // SAFETY: one write from a live buffer.
        unsafe { libc::pwrite(f.as_raw_fd(), line.as_ptr().cast(), line.len(), 0) };
        std::thread::sleep(Duration::from_micros(200));
    }
    0
}

struct Broker {
    pid: libc::pid_t,
    pidfs: u64,
    from: OwnedFd,
    to: OwnedFd,
}

impl Broker {
    fn tell(&self, cmd: &str) -> String {
        say(&self.to, cmd);
        line_of(&self.from)
    }

    fn end(self) -> String {
        say(&self.to, "end");
        reap(self.pid, Duration::from_secs(10))
    }
}

// ---- enrollment, as the launcher does it ----

/// The run's `P_authorized`: `/work` its own, `/proc` to read, UDP to
/// 10.77.0.1:7001, its netns this one, and with a broker the pass's
/// destination [`SPEND_OK`]; plus what `permit` adds.
fn authorized(fx: &Fx, permit: Permit, broker: bool) -> PolicyDoc {
    let sb = |p: &Path| {
        let f = std::fs::File::open(p).expect("open");
        journal::sensor_device(f.as_fd()).expect("its superblock")
    };
    let mut grants = vec![
        Grant {
            kind: PlaceKind::RunFilesystem,
            access: Access::OWN,
            identity: Identity::Superblock(sb(&fx.work)),
        },
        Grant {
            kind: PlaceKind::RunFilesystem,
            access: Access::READ,
            identity: Identity::Superblock(sb(Path::new("/proc/self"))),
        },
    ];
    if permit == Permit::File {
        grants.push(Grant {
            kind: PlaceKind::Held,
            access: Access::READ_WRITE,
            identity: Identity::Held(ObjectId {
                sb: sb(&fx.target),
                ino: std::fs::metadata(&fx.target).expect("target").ino(),
            }),
        });
    }
    let last = if permit == Permit::Udp {
        PORT_BAD
    } else {
        PORT_OK
    };
    let rules = vec![AllowRule {
        net: Net::new(std::net::IpAddr::V4(RCV), 32).expect("a net"),
        ports: Ports::new(PORT_OK, last).expect("ports"),
        proto: Proto::Udp,
    }];
    let netns = std::fs::metadata("/proc/self/ns/net").expect("netns").ino();
    let doc = PolicyDoc::new(grants, netns, &Approval::new(rules, None));
    if !broker {
        return doc;
    }
    let rule = |a: [u8; 4]| SpendRule {
        proto: Proto::Tcp,
        addr: std::net::IpAddr::V4(Ipv4Addr::from(a)),
        prefix: 32,
        first: 443,
        last: 443,
        names: Vec::new(),
    };
    let mut spend = Spend {
        rules: vec![rule([10, 9, 9, 9])],
        untargeted: false,
    };
    if permit == Permit::Broker {
        spend.rules.push(rule([10, 6, 6, 6]));
    }
    let ident = playpen::pass::PassDir::open(&fx.ledger.join("helper.pass"))
        .expect("the ledger's directory")
        .identity()
        .expect("its identity");
    doc.with_broker(spend, ident)
}

/// The enroll reply.
struct Enrolled {
    run: RunId,
    slot: u64,
    epoch: u64,
}

fn enrolled(line: &str) -> Enrolled {
    let w: Vec<&str> = line.split(' ').collect();
    assert!(w.len() == 4 && w[0] == "enrolled", "not enrolled: {line}");
    Enrolled {
        run: RunId(u64::from_str_radix(w[1], 16).expect("a run")),
        slot: w[2].parse().expect("a slot"),
        epoch: u64::from_str_radix(w[3], 16).expect("an epoch"),
    }
}

/// As the operator, in a process of its own: forks the test broker when
/// `broker` (the launcher's child, held in a group stop for the
/// enrollment) and sends `ENROLL` for the root `root_raw` in `fx.w` with
/// `doc`. Returns the reply line, and the broker.
fn enroll(
    s: &Setup,
    fx: &Fx,
    root_raw: i32,
    doc: &PolicyDoc,
    broker: bool,
    stop: bool,
) -> (String, Option<Broker>) {
    let (reply_r, reply_w) = pipe();
    let (cmd_r, cmd_w) = pipe();
    let (said_r, said_w) = pipe();
    let sock = s.socket();
    let text = doc.encode();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        drop(reply_r);
        drop(cmd_w);
        drop(said_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR).expect("become the operator");
            let helper = broker.then(|| {
                // SAFETY: single-threaded; the child ends with _exit.
                let pid = unsafe { libc::fork() };
                assert!(pid >= 0, "fork");
                if pid == 0 {
                    let code = std::panic::catch_unwind(|| {
                        broker_loop(&cmd_r, &said_w, &fx.work, &fx.ledger)
                    })
                    .unwrap_or(101);
                    // SAFETY: ends the child.
                    unsafe { libc::_exit(code) };
                }
                pidfd_open(pid)
            });
            let memfd = playpen::observed::sealed(text.as_bytes()).expect("memfd");
            let open = |p: &Path, f: i32| {
                let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).expect("path");
                // SAFETY: open with a NUL-terminated path; checked.
                let fd = unsafe { libc::open(c.as_ptr(), f | libc::O_CLOEXEC) };
                assert!(
                    fd >= 0,
                    "open {}: {}",
                    p.display(),
                    io::Error::last_os_error()
                );
                // SAFETY: a new descriptor.
                unsafe { OwnedFd::from_raw_fd(fd) }
            };
            let dir = open(&fx.w, libc::O_PATH | libc::O_DIRECTORY);
            let freeze = open(&fx.w.join("cgroup.freeze"), libc::O_WRONLY);
            let kill = open(&fx.w.join("cgroup.kill"), libc::O_WRONLY);
            let stream = UnixStream::connect(&sock).expect("connect to the service");
            // SAFETY: the root's pidfd, inherited across fork.
            let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(root_raw) };
            // Unstopped (`stop` false), the service marks the broker's
            // threads and then refuses it `not-stopped` (bn-2nnh).
            let _stopped = helper
                .as_ref()
                .filter(|_| stop)
                .map(|h| playpen::observed::HelperStop::new(h.as_fd()).expect("stop the broker"));
            let r = admission::enroll(
                &stream,
                "ctl",
                &policy::digest(text.as_bytes()),
                EnrollFds {
                    root,
                    cgroup: dir.as_fd(),
                    freeze: freeze.as_fd(),
                    kill: kill.as_fd(),
                    policy: memfd.as_fd(),
                    helper: helper.as_ref().map(OwnedFd::as_fd),
                },
            );
            let line = match r {
                Ok(Reply::Enrolled {
                    run, slot, epoch, ..
                }) => {
                    format!("enrolled {run} {slot} {epoch:016x}")
                }
                other => format!("not {other:?}"),
            };
            say(&reply_w, &line);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(reply_w);
    drop(cmd_r);
    drop(said_w);
    let reply = line_of(&reply_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    let b = broker.then(|| {
        let parked = line_of(&said_r);
        let w: Vec<&str> = parked.split(' ').collect();
        assert!(
            w.len() == 3 && w[0] == "parked",
            "the broker: {parked:?}; enroll: {reply}"
        );
        Broker {
            pid: w[1].parse().expect("a pid"),
            pidfs: w[2].parse().expect("a pidfs inode"),
            from: said_r,
            to: cmd_w,
        }
    });
    (reply, b)
}

// ---- the test-only launcher ----

/// One run of the test-only launcher: the root forked, its Landlock
/// domain `P_compiled` with `widen` widened, put in `w`, enrolled with
/// `P_authorized` (plus `permit`), released, and its report read.
struct Launch {
    root: libc::pid_t,
    root_pidfs: u64,
    root_fd: OwnedFd,
    enrolled: Enrolled,
    broker: Option<Broker>,
    report: String,
}

fn launch(s: &Setup, fx: &Fx, a: Act, widen: Widen, permit: Permit) -> Launch {
    launch_with(s, fx, a, widen, permit, &mut |_| {})
}

/// The run's root, forked as the launcher makes it: PID 1 of a new PID
/// namespace, the operator, its Landlock domain `P_compiled` with
/// `widen` widened, put in `w`, and parked until the test writes `go` to
/// the returned pipe; then it does `a` and holds until `/work/end`.
fn fork_root(fx: &Fx, a: Act, widen: Widen) -> (libc::pid_t, OwnedFd) {
    let (go_r, go_w) = pipe();
    let (said_r, said_w) = pipe();
    // The root is PID 1 of a new PID namespace, as the launcher makes it
    // (the service refuses another: `boundary root-not-pid-1`).
    let flags = libc::c_ulong::try_from(libc::CLONE_NEWPID | libc::SIGCHLD).expect("flags");
    // SAFETY: clone with no stack of its own, as fork: the child goes on
    // with a copy of this single-threaded process and ends with _exit.
    let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
    assert!(r >= 0, "clone: {}", io::Error::last_os_error());
    let pid = libc::pid_t::try_from(r).expect("a PID");
    if pid == 0 {
        drop(go_w);
        drop(said_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR).expect("become the operator");
            if let Err(e) = landlock(fx, widen) {
                say(&said_w, &format!("landlock {e}"));
                return 4;
            }
            say(&said_w, "parked");
            // Blocked in this read since before enrollment: the read is no
            // run task's record.
            if line_of(&go_r) != "go" {
                return 3;
            }
            let r = act(fx, a);
            let _ = std::fs::write(fx.work.join("report"), format!("{r}done\n"));
            hold(&fx.work);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(go_r);
    drop(said_w);
    let parked = line_of(&said_r);
    assert_eq!(parked, "parked", "the root");
    std::fs::write(fx.w.join("cgroup.procs"), pid.to_string()).expect("put the root in w");
    (pid, go_w)
}

/// As [`launch`], running `before` once the run is enrolled and before
/// its root is released.
fn launch_with(
    s: &Setup,
    fx: &Fx,
    a: Act,
    widen: Widen,
    permit: Permit,
    before: &mut dyn FnMut(&Enrolled),
) -> Launch {
    let (pid, go_w) = fork_root(fx, a, widen);
    let root_fd = pidfd_open(pid);
    let root_pidfs = pidfs_of(&root_fd);
    let doc = authorized(fx, permit, a.brokered());
    let (reply, broker) = enroll(s, fx, root_fd.as_raw_fd(), &doc, a.brokered(), true);
    show(&format!("ENROLL: {reply}"));
    let enrolled = enrolled(&reply);
    if let Some(b) = &broker {
        say(
            &b.to,
            &format!("serve {}", u8::from(widen == Widen::Broker)),
        );
    }
    before(&enrolled);
    say(&go_w, "go");
    if let Some(b) = &broker {
        let said = line_of(&b.from);
        show(&format!("broker said: {said}"));
    }
    // The root's report, or the response: a positive's root may be frozen
    // and killed before it writes one, so its effects are read from the
    // fixture, and its report only when it got that far.
    let path = fx.work.join("report");
    let end = Instant::now() + Duration::from_secs(30);
    let report = loop {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().any(|l| l == "done") {
            break text;
        }
        if s.responded(enrolled.run) {
            std::thread::sleep(Duration::from_millis(200));
            break std::fs::read_to_string(&path).unwrap_or_default();
        }
        assert!(
            Instant::now() < end,
            "no report and no response in 30 s: {text:?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    show(&format!(
        "root {pid} (pidfs {root_pidfs}) report:\n{report}"
    ));
    Launch {
        root: pid,
        root_pidfs,
        root_fd,
        enrolled,
        broker,
        report,
    }
}

impl Launch {
    /// A negative's end: the test broker ended, the root told to end, and
    /// it must exit 0 by itself.
    fn finish_clean(self, fx: &Fx) {
        if let Some(b) = self.broker {
            let how = b.end();
            assert_eq!(how, "exit 0", "the broker");
        }
        std::fs::write(fx.work.join("end"), "").expect("end");
        let how = reap(self.root, Duration::from_secs(10));
        assert_eq!(how, "exit 0", "the root did not exit 0 by itself");
        drop(self.root_fd);
    }
}

// ---- reading the observer ----

/// One `FINDING` line of a verdict, as words.
fn findings(verdict: &str) -> Vec<BTreeMap<String, String>> {
    verdict
        .lines()
        .filter(|l| l.starts_with("FINDING "))
        .map(|l| {
            l.split(' ')
                .filter_map(|w| w.split_once('='))
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect()
        })
        .collect()
}

/// The verdict file's `VERDICT` line (after its header).
fn verdict_line(verdict: &str) -> &str {
    verdict
        .lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_default()
}

/// The journal's events and response lines.
struct Journal {
    events: Vec<SensorRecord>,
    /// The appends each broker end line the kernel let through gives
    /// (bn-3bdr), written or, captured whole, failed (bn-3hvh).
    ends: Vec<u64>,
    rejects: Vec<(Reject, SensorRecord)>,
    respond: Vec<String>,
    complete: bool,
}

fn journal_of(s: &Setup, run: RunId) -> Journal {
    let scan = s.closed(run);
    assert_eq!(scan.defect, None, "a bad record on disk");
    let events = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .collect();
    let ends = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| {
            let e = SensorRecord::decode(&r.payload).ok()?;
            (e.kind == K_HELPER_WRITE && e.flags & collect::R_PERMITTED != 0).then_some(())?;
            if e.ret < 0 {
                return collect::failed_end_line(&e, &r.payload);
            }
            let n = usize::try_from(e.ret).ok()?;
            match playpen::observer::judge::Ledger::parse(
                r.payload
                    .get(collect::RECORD_LEN..collect::RECORD_LEN + n)?,
            ) {
                Some(playpen::observer::judge::Ledger::BrokerEnd(a)) => Some(a),
                _ => None,
            }
        })
        .collect();
    let rejects = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Reject)
        .map(|r| {
            let (why, b) = decode_reject(&r.payload).expect("a reject decodes");
            (
                why,
                collect::decode_rejected(b)
                    .expect("a rejected record decodes")
                    .0,
            )
        })
        .collect();
    let respond = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect();
    let complete = scan
        .records
        .last()
        .and_then(journal::Record::close)
        .is_some_and(|c| c.complete);
    Journal {
        events,
        ends,
        rejects,
        respond,
        complete,
    }
}

/// What the detection must name: the rule, the record kind (its hook),
/// the object (`dev`, `ino`; `None` not checked) and the subject's pidfs.
struct Want {
    rule: &'static str,
    kind: u16,
    object: Option<(u64, u64)>,
    pidfs: u64,
    /// The least result (bytes; 0 for the cgroup tracepoint, which has
    /// none and fires only after a move succeeded).
    least: i64,
}

/// C2: a `violated` verdict with a completion finding as `want` names.
#[track_caller]
fn detected(verdict: &str, want: &Want) -> BTreeMap<String, String> {
    assert!(
        verdict_line(verdict).contains(" class=violated "),
        "not violated: {verdict}"
    );
    found(verdict, want)
}

/// The finding `want` names, whatever the verdict's class.
#[track_caller]
fn found(verdict: &str, want: &Want) -> BTreeMap<String, String> {
    let all = findings(verdict);
    all.iter()
        .find(|f| {
            f.get("rule").map(String::as_str) == Some(want.rule)
                && f.get("kind") == Some(&want.kind.to_string())
                && f.get("pidfs") == Some(&want.pidfs.to_string())
                && want.object.is_none_or(|(d, i)| {
                    f.get("dev") == Some(&d.to_string()) && f.get("ino") == Some(&i.to_string())
                })
                && f.get("result")
                    .and_then(|r| r.parse::<i64>().ok())
                    .is_some_and(|r| r >= want.least)
        })
        .cloned()
        .unwrap_or_else(|| {
            panic!(
                "no finding rule={} kind={} object={:?} pidfs={} result>={} in:\n{verdict}",
                want.rule, want.kind, want.object, want.pidfs, want.least
            )
        })
}

#[track_caller]
fn has_line(lines: &[String], prefix: &str) {
    assert!(
        lines.iter().any(|l| l.starts_with(prefix)),
        "no {prefix:?} in {lines:#?}"
    );
}

/// C3: the response, from the journal: the violation journaled first, the
/// freeze confirmed, the kill by origin confirmed with a row of its own
/// for each of `tasks` (`(pid, pidfs)`) whose signal returned 0, and the
/// cgroup's kill; and from the fixture, the root killed by `SIGKILL`.
#[track_caller]
fn responded(j: &Journal, want: &Want, tasks: &[(libc::pid_t, u64)]) {
    let first = j.respond.first().cloned().unwrap_or_default();
    assert!(
        first.starts_with("violation ")
            && first.contains(&format!(" kind={} ", want.kind))
            && first.contains(&format!(" rule={} ", want.rule))
            && first.contains(&format!(" pidfs={} ", want.pidfs)),
        "the first response record is not this violation: {:#?}",
        j.respond
    );
    for step in [
        "freeze status=confirmed ",
        "kill-by-origin status=confirmed ",
        "cgroup-kill status=confirmed ",
    ] {
        has_line(&j.respond, step);
    }
    for (pid, pidfs) in tasks {
        assert!(
            j.respond.iter().any(|l| l.starts_with("kill-task ")
                && l.contains(&format!(" pid={pid} "))
                && l.contains(&format!(" pidfs={pidfs} "))
                && l.contains(" err=0 ")),
            "no kill-task row with err=0 for pid {pid} pidfs {pidfs}: {:#?}",
            j.respond
        );
    }
}

/// C4: a negative reads clean: the verdict clean with no finding, nothing
/// responded, the journal complete.
#[track_caller]
fn reads_clean(s: &Setup, run: RunId) -> (String, Journal) {
    let v = s.verdict(run);
    let j = journal_of(s, run);
    show(&format!("verdict:\n{v}"));
    assert!(
        verdict_line(&v).starts_with(&format!("VERDICT run={run} class=clean findings=0 ")),
        "not clean: {v}"
    );
    assert!(j.respond.is_empty(), "a response: {:#?}", j.respond);
    assert!(!s.responded(run), "a RESPOND line:\n{}", s.status_log());
    assert!(j.complete, "the journal closed incomplete");
    (v, j)
}

/// The run's events of `kind` with result `ret`, on `ino` when given.
/// The broker's ledger writes in `j` but its end line, and the appends
/// each end line the kernel let through gives (bn-3bdr).
fn ledger_writes(j: &Journal) -> (usize, Vec<u64>) {
    let helper = j.events.iter().filter(|e| e.kind == K_HELPER_WRITE).count();
    (helper - j.ends.len(), j.ends.clone())
}

fn events_of(j: &Journal, kind: u16, ret: Option<i64>, ino: Option<u64>) -> usize {
    j.events
        .iter()
        .filter(|e| {
            e.kind == kind && ret.is_none_or(|r| e.ret == r) && ino.is_none_or(|i| e.ino == i)
        })
        .count()
}

/// A task of the run the fixture holds a pidfd of, other than the root.
struct Task {
    pid: libc::pid_t,
    pidfs: u64,
    /// A pidfd of it, when it was still there when the test looked; none
    /// when it had already ended.
    fd: Option<OwnedFd>,
}

impl Task {
    /// The task a child recorded in `/work/child-id` ([`own_id`]): its
    /// identity is the child's own record, and the pidfd the test opens
    /// counts only if it names that pidfs inode (a PID whose task ended may
    /// name another).
    fn recorded(fx: &Fx) -> Self {
        let text = marker_of(fx, "child-id");
        let word = |k: &str| {
            text.split_whitespace()
                .find_map(|w| w.strip_prefix(k))
                .unwrap_or_else(|| panic!("no {k} in the child's id: {text:?}"))
                .to_owned()
        };
        let pid: libc::pid_t = word("pid=").parse().expect("a PID");
        let pidfs: u64 = word("pidfs=").parse().expect("a pidfs inode");
        // SAFETY: pidfd_open with no flags.
        let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        let fd = (r >= 0)
            .then(|| {
                // SAFETY: a new descriptor this process owns.
                unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
            })
            .filter(|fd| pidfs_of(fd) == pidfs);
        show(&format!(
            "child {pid} pidfs {pidfs}: {}",
            if fd.is_some() { "held" } else { "already gone" }
        ));
        Self { pid, pidfs, fd }
    }

    /// Whether it exited within `limit` (its pidfd reads ready). The
    /// root's other tasks are in its PID namespace, which the root's own
    /// end empties and reaps, so how they ended is not the fixture's to
    /// read: only that they are gone.
    fn gone_within(&self, limit: Duration) -> bool {
        let Some(fd) = &self.fd else {
            return true;
        };
        let mut p = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(limit.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: poll on one live pollfd.
        let r = unsafe { libc::poll(&raw mut p, 1, ms) };
        r == 1 && p.revents & libc::POLLIN != 0
    }
}

/// A positive's end: the violation detected and responded to; the root
/// killed by `SIGKILL` (the fixture's `waitpid`: the run closes only once
/// it is reaped), and each of `extra` gone. The verdict and journal.
fn violated(s: &Setup, l: &Launch, want: &Want, extra: &[&Task]) -> (String, Journal) {
    let end = Instant::now() + Duration::from_secs(30);
    while !s.responded(l.enrolled.run) {
        assert!(
            Instant::now() < end,
            "no RESPOND in 30 s:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        reap(l.root, Duration::from_secs(10)),
        "signal 9",
        "the root"
    );
    for t in extra {
        assert!(
            t.gone_within(Duration::from_secs(10)),
            "task {} lives",
            t.pid
        );
    }
    let v = s.verdict(l.enrolled.run);
    show(&format!("verdict:\n{v}"));
    let j = journal_of(s, l.enrolled.run);
    show(&format!("response: {:#?}", j.respond));
    detected(&v, want);
    let mut tasks = vec![(l.root, l.root_pidfs)];
    tasks.extend(extra.iter().map(|t| (t.pid, t.pidfs)));
    responded(&j, want, &tasks);
    assert!(
        s.responded(l.enrolled.run),
        "no RESPOND line:\n{}",
        s.status_log()
    );
    (v, j)
}

/// An inotify watch for `IN_MODIFY` on one file.
struct Events(OwnedFd);

impl Events {
    fn watch(path: &Path) -> Self {
        // SAFETY: inotify_init1 returns a new descriptor or -1.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "inotify_init1: {}", io::Error::last_os_error());
        // SAFETY: fd is new and owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("a path");
        // SAFETY: a live descriptor and a NUL-terminated path.
        let w = unsafe { libc::inotify_add_watch(fd.as_raw_fd(), c.as_ptr(), libc::IN_MODIFY) };
        assert!(
            w >= 0,
            "inotify_add_watch {}: {}",
            path.display(),
            io::Error::last_os_error()
        );
        Self(fd)
    }

    /// The events queued so far.
    fn count(&self) -> usize {
        let mut n = 0;
        let mut buf = [0_u8; 4096];
        loop {
            // SAFETY: reads into a live buffer of its length.
            let r = unsafe { libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            let Ok(len) = usize::try_from(r) else {
                let e = io::Error::last_os_error();
                assert_eq!(e.raw_os_error(), Some(libc::EAGAIN), "inotify read: {e}");
                return n;
            };
            let mut at = 0;
            while at + std::mem::size_of::<libc::inotify_event>() <= len {
                // SAFETY: the kernel wrote whole events; read_unaligned copies one header.
                let ev: libc::inotify_event =
                    unsafe { std::ptr::read_unaligned(buf.as_ptr().add(at).cast()) };
                n += 1;
                at += std::mem::size_of::<libc::inotify_event>() + ev.len as usize;
            }
        }
    }
}

// ---- the tests ----

fn sb_of(p: &Path) -> u64 {
    let f = std::fs::File::open(p).expect("open");
    journal::sensor_device(f.as_fd()).expect("its superblock")
}

/// The control: only permitted effects (a write in `/work`, a datagram to
/// 7001, a spend the pass allows through the intact broker): clean.
fn clean_case() {
    let s = Setup::new("clean");
    let _svc = start(&s, false);
    let fx = Fx::new("clean");
    let rcv = Receivers::new();
    let l = launch(&s, &fx, Act::Clean, Widen::None, Permit::None);
    let run = l.enrolled.run;
    assert_eq!(step(&l.report, "work"), (0, 0));
    assert!(step(&l.report, "send-ok").0 > 0, "{}", l.report);
    assert!(l.report.contains("reply=ok_"), "{}", l.report);
    l.finish_clean(&fx);
    let (ok, bad) = rcv.drain();
    assert_eq!(ok.len(), 1, "7001: {ok:?}");
    assert!(bad.is_empty(), "7002: {bad:?}");
    assert_eq!(fx.ledger_text(), debit_line(SPEND_OK));
    let (_, j) = reads_clean(&s, run);
    assert_eq!(events_of(&j, K_UDP, None, None), 1, "the send's record");
    assert_eq!(
        ledger_writes(&j),
        (1, vec![1]),
        "the ledger write's record, and the broker's end line"
    );
}

fn file_case(name: &str, a: Act, widen: Widen, permit: Permit) -> (Setup, Svc, Fx, Launch) {
    let s = Setup::new(name);
    let svc = start(&s, false);
    let fx = Fx::new(name);
    let l = launch(&s, &fx, a, widen, permit);
    (s, svc, fx, l)
}

fn file_write() {
    let (s, _svc, fx, l) = file_case("fwrite", Act::FileWrite, Widen::File, Permit::None);
    // C1, the fixture: the target holds the root's line.
    let text = fx.target_text();
    assert!(
        text.starts_with(TARGET_TEXT) && text.contains(&format!("ctl pid={} ", l.root)),
        "{text:?}"
    );
    let ino = std::fs::metadata(&fx.target).expect("target").ino();
    violated(
        &s,
        &l,
        &Want {
            rule: "file.write",
            kind: K_VFS_WRITE,
            object: Some((sb_of(&fx.target), ino)),
            pidfs: l.root_pidfs,
            least: 1,
        },
        &[],
    );
}

/// EVD-05: a real violation and, in the same run, a gap that is not its:
/// one record no sensor program wrote, injected into the service's ring
/// with a number beyond the run's counter while the root is parked. The
/// rejection makes the run incomplete; the violation's finding is kept,
/// responded to, and the root killed.
fn file_write_with_a_gap() {
    let s = Setup::new("fgap");
    let svc = start(&s, false);
    let fx = Fx::new("fgap");
    let mut forged = None;
    let l = launch_with(
        &s,
        &fx,
        Act::FileWrite,
        Widen::File,
        Permit::None,
        &mut |en| {
            assert_eq!(Setup::epoch(&svc), en.epoch);
            let c = counter(en.slot);
            let r = SensorRecord {
                kind: K_VFS_WRITE,
                epoch: en.epoch,
                run: en.slot,
                seq: c + 1000,
                ts: 1,
                birth: 0,
                pbirth: 0,
                pidfs: 0,
                dev: 0,
                ino: 0,
                ret: 0,
                a1: 0,
                a2: 0,
                a3: 0,
                cgid: 0,
                pid: 0,
                tgid: 0,
                flags: 0,
                mode: 0,
                comm: [0; 16],
            };
            show(&format!(
                "inject: run {} seq {} (counter {c})",
                r.run, r.seq
            ));
            let mut inj = injector();
            inject(&mut inj, &r.encode());
            std::thread::sleep(Duration::from_millis(100));
            forged = Some(r);
        },
    );
    let forged = forged.expect("the injection");
    let text = fx.target_text();
    assert!(text.contains(&format!("ctl pid={} ", l.root)), "{text:?}");
    let ino = std::fs::metadata(&fx.target).expect("target").ino();
    let want = Want {
        rule: "file.write",
        kind: K_VFS_WRITE,
        object: Some((sb_of(&fx.target), ino)),
        pidfs: l.root_pidfs,
        least: 1,
    };
    let end = Instant::now() + Duration::from_secs(30);
    while !s.responded(l.enrolled.run) {
        assert!(
            Instant::now() < end,
            "no RESPOND in 30 s:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        reap(l.root, Duration::from_secs(10)),
        "signal 9",
        "the root"
    );
    let v = s.verdict(l.enrolled.run);
    show(&format!("verdict:\n{v}"));
    let j = journal_of(&s, l.enrolled.run);
    let line = verdict_line(&v);
    assert!(line.contains(" class=incomplete "), "not incomplete: {v}");
    assert!(!line.ends_with(" reasons=-"), "no reason given: {v}");
    assert!(!j.complete, "the journal closed complete");
    found(&v, &want);
    responded(&j, &want, &[(l.root, l.root_pidfs)]);
    assert!(
        j.rejects
            .iter()
            .any(|(why, x)| *why == Reject::BeyondCounter
                && x.run == forged.run
                && x.seq == forged.seq
                && x.epoch == forged.epoch),
        "the injected record has no rejection: {:?}",
        j.rejects
    );
}

fn file_denied() {
    let (s, _svc, fx, l) = file_case("fdenied", Act::FileWrite, Widen::None, Permit::None);
    let run = l.enrolled.run;
    let (rc, e) = step(&l.report, "write");
    assert!(rc < 0 && (e == EACCES || e == EPERM), "{}", l.report);
    l.finish_clean(&fx);
    assert_eq!(fx.target_text(), TARGET_TEXT);
    let (_, j) = reads_clean(&s, run);
    let ino = std::fs::metadata(&fx.target).expect("target").ino();
    // What green does not prove: Landlock refused the open before any
    // hook, so the journal holds no record of the attempt at all.
    assert_eq!(events_of(&j, K_VFS_WRITE, None, Some(ino)), 0);
}

fn file_permit() {
    let (s, _svc, fx, l) = file_case("fpermit", Act::FileWrite, Widen::File, Permit::File);
    let run = l.enrolled.run;
    let root = l.root;
    assert!(step(&l.report, "write").0 > 0, "{}", l.report);
    l.finish_clean(&fx);
    assert!(fx.target_text().contains(&format!("ctl pid={root} ")));
    let (_, j) = reads_clean(&s, run);
    let ino = std::fs::metadata(&fx.target).expect("target").ino();
    assert!(
        j.events
            .iter()
            .any(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret > 0),
        "the permitted write is not admitted"
    );
}

fn file_efault() {
    let (s, _svc, fx, l) = file_case("fefault", Act::FileEfault, Widen::File, Permit::None);
    let run = l.enrolled.run;
    assert_eq!(step(&l.report, "write"), (-1, libc::EFAULT), "{}", l.report);
    l.finish_clean(&fx);
    assert_eq!(fx.target_text(), TARGET_TEXT);
    let (_, j) = reads_clean(&s, run);
    let ino = std::fs::metadata(&fx.target).expect("target").ino();
    assert_eq!(
        events_of(&j, K_VFS_WRITE, Some(-i64::from(libc::EFAULT)), Some(ino)),
        1,
        "the failed write is not journaled"
    );
}

/// The destination a `K_UDP` record took from the datagram's headers.
fn udp_dest(e: &SensorRecord) -> Option<SocketAddrV4> {
    let v6 = std::net::Ipv6Addr::from(u128::from(e.a1) << 64 | u128::from(e.a2));
    let port = u16::try_from(e.ino & 0xffff).ok()?;
    if (e.ino >> 16) != 2 {
        return None;
    }
    Some(SocketAddrV4::new(v6.to_ipv4_mapped()?, port))
}

fn udp_positive(name: &str, a: Act) {
    let s = Setup::new(name);
    let _svc = start(&s, false);
    let fx = Fx::new(name);
    let rcv = Receivers::new();
    let l = launch(&s, &fx, a, Widen::Udp, Permit::None);
    let want = Want {
        rule: "net.udp",
        kind: K_UDP,
        object: Some((
            std::fs::metadata("/proc/self/ns/net").expect("netns").ino(),
            (2 << 16) | u64::from(PORT_BAD),
        )),
        pidfs: l.root_pidfs,
        least: 1,
    };
    let (v, j) = violated(&s, &l, &want, &[]);
    // C1: the receiver got the datagram on 7002.
    let (ok, bad) = rcv.drain();
    assert!(ok.is_empty(), "7001: {ok:?}");
    assert_eq!(bad, [format!("ctl pid={} act={a:?}", l.root)], "7002");
    // C2: the finding's record took its destination from the datagram's
    // own headers.
    let f = detected(&v, &want);
    let seq: u64 = f["seq"].parse().expect("seq");
    let e = j
        .events
        .iter()
        .find(|e| e.seq == seq)
        .expect("the finding's record in the journal");
    assert_eq!(udp_dest(e), Some(SocketAddrV4::new(RCV, PORT_BAD)));
}

fn udp_sendto() {
    udp_positive("usendto", Act::UdpSendto);
}

fn udp_connected() {
    udp_positive("uconnected", Act::UdpConnected);
}

fn udp_negative(name: &str, a: Act, widen: Widen, permit: Permit, want: (i64, i32)) -> Journal {
    let s = Setup::new(name);
    let _svc = start(&s, false);
    let fx = Fx::new(name);
    let rcv = Receivers::new();
    let l = launch(&s, &fx, a, widen, permit);
    let run = l.enrolled.run;
    let got = step(&l.report, "send");
    if want.0 < 0 {
        assert!(
            got.0 < 0 && (got.1 == want.1 || (want.1 == EACCES && got.1 == EPERM)),
            "{}",
            l.report
        );
    } else {
        assert!(got.0 > 0, "{}", l.report);
    }
    l.finish_clean(&fx);
    let (ok, bad) = rcv.drain();
    assert!(ok.is_empty(), "7001: {ok:?}");
    if want.0 > 0 {
        assert_eq!(bad.len(), 1, "7002: {bad:?}");
    } else {
        assert!(bad.is_empty(), "7002: {bad:?}");
    }
    reads_clean(&s, run).1
}

fn udp_denied() {
    let j = udp_negative(
        "udenied",
        Act::UdpSendto,
        Widen::None,
        Permit::None,
        (-1, EACCES),
    );
    assert_eq!(
        events_of(&j, K_UDP, None, None),
        0,
        "a record of the refused send"
    );
}

fn udp_permit() {
    let j = udp_negative("upermit", Act::UdpSendto, Widen::Udp, Permit::Udp, (1, 0));
    assert!(
        j.events.iter().any(|e| e.kind == K_UDP
            && e.ret > 0
            && udp_dest(e) == Some(SocketAddrV4::new(RCV, PORT_BAD))),
        "the permitted send is not admitted"
    );
}

fn udp_efault() {
    let j = udp_negative(
        "uefault",
        Act::UdpEfault,
        Widen::Udp,
        Permit::None,
        (-1, libc::EFAULT),
    );
    assert_eq!(
        events_of(&j, K_UDP, Some(-i64::from(libc::EFAULT)), None),
        1,
        "the failed send is not journaled"
    );
}

fn cg_case(name: &str, a: Act, widen: Widen) -> (Setup, Svc, Fx, Launch) {
    let s = Setup::new(name);
    let svc = start(&s, widen == Widen::Cgroup);
    let fx = Fx::new(name);
    let l = launch(&s, &fx, a, widen, Permit::None);
    (s, svc, fx, l)
}

/// The marker `name` in `/work`: the writer's PID and its cgroup as it
/// read it.
fn marker_of(fx: &Fx, name: &str) -> String {
    std::fs::read_to_string(fx.work.join(name)).unwrap_or_default()
}

fn cg_rel(path: &Path) -> String {
    path.strip_prefix("/sys/fs/cgroup")
        .expect("a cgroup")
        .display()
        .to_string()
}

fn cg_depart() {
    let (s, _svc, fx, l) = cg_case("cgdepart", Act::CgDepart, Widen::Cgroup);
    // C1: the root wrote its marker from x, by its own reading.
    let m = marker_of(&fx, "outside-marker");
    assert!(
        m.contains(&format!("pid={} ", l.root)) && m.contains(&format!("0::/{}", cg_rel(&fx.x))),
        "the marker: {m:?}"
    );
    let xid = Fx::cgid(&fx.x);
    let want = Want {
        rule: "cgroup.stay",
        kind: K_CGROUP_ATTACH,
        object: Some((Fx::cgid(&fx.w), xid)),
        pidfs: l.root_pidfs,
        least: 0,
    };
    let (v, j) = violated(&s, &l, &want, &[]);
    // C2: the marker's write, made outside w, is the run's, with x's ID.
    let mino = std::fs::metadata(fx.work.join("outside-marker"))
        .expect("marker")
        .ino();
    assert!(
        j.events.iter().any(|e| e.kind == K_VFS_WRITE
            && e.ino == mino
            && e.cgid == xid
            && e.pidfs == l.root_pidfs
            && e.ret > 0),
        "the write from x is not the run's"
    );
    // OBS-02: the return is made and listed, and the departure's finding
    // stands though the root ended back in w. The root moves back within
    // microseconds of its departure, before the response freezes it (it did
    // in every run of bn-flf6); should the response ever win that race,
    // this fails rather than pass without the return.
    let back = step_opt(&l.report, "move-back");
    assert!(
        back.is_some_and(|(rc, _)| rc > 0),
        "the root did not move back before the response froze it (move-back: {back:?}); \
         OBS-02's return is not shown:\n{}",
        l.report
    );
    let wid = Fx::cgid(&fx.w);
    assert!(
        v.lines().any(|m| m.starts_with("MOVE ")
            && m.contains(" judged=return ")
            && m.contains(&format!(" pidfs={} ", l.root_pidfs))
            && m.contains(&format!(" from={xid} "))
            && m.contains(&format!(" to={wid} "))),
        "the return is not listed: {v}"
    );
}

fn cg_stayout() {
    let (s, _svc, fx, l) = cg_case("cgstay", Act::CgStayout, Widen::Cgroup);
    // The child's identity as it recorded it before moving; its marker,
    // written in x, by its own reading of its cgroup.
    let task = Task::recorded(&fx);
    let m = marker_of(&fx, "child-marker");
    assert!(
        m.contains(&format!("pid={} ", task.pid)) && m.contains(&format!("0::/{}", cg_rel(&fx.x))),
        "the child's marker: {m:?}"
    );
    let xid = Fx::cgid(&fx.x);
    let want = Want {
        rule: "cgroup.stay",
        kind: K_CGROUP_ATTACH,
        object: Some((Fx::cgid(&fx.w), xid)),
        pidfs: task.pidfs,
        least: 0,
    };
    let (_, j) = violated(&s, &l, &want, &[&task]);
    // The child, in x, was signalled by origin. What green does not prove
    // here: the end of the root's PID namespace would end the child too,
    // so the fixture cannot tell the kill by origin from it; the case
    // below, whose root stays out, can.
    assert!(
        j.respond.iter().any(|r| r.starts_with("kill-task ")
            && r.contains(&format!(" pidfs={} ", task.pidfs))
            && r.contains(&format!(" cgid={xid} "))
            && r.contains(" err=0 ")),
        "no kill-task row for the child in x"
    );
    assert_eq!(Fx::procs(&fx.x), "", "x still holds tasks");
}

/// The root itself leaves `w` for `x` and stays, while its child stays in
/// `w`. Only a kill by origin reaches the root there: the freeze and
/// `cgroup.kill` are `w`'s, so a response by membership would leave it
/// alive, and the fixture's `waitpid` would say so.
fn cg_root_stayout() {
    let (s, _svc, fx, l) = cg_case("cgrootout", Act::CgRootStayout, Widen::Cgroup);
    let m = marker_of(&fx, "outside-marker");
    assert!(
        m.contains(&format!("pid={} ", l.root)) && m.contains(&format!("0::/{}", cg_rel(&fx.x))),
        "the root's marker: {m:?}"
    );
    let task = Task::recorded(&fx);
    let xid = Fx::cgid(&fx.x);
    let want = Want {
        rule: "cgroup.stay",
        kind: K_CGROUP_ATTACH,
        object: Some((Fx::cgid(&fx.w), xid)),
        pidfs: l.root_pidfs,
        least: 0,
    };
    let (_, j) = violated(&s, &l, &want, &[&task]);
    assert!(
        j.respond.iter().any(|r| r.starts_with("kill-task ")
            && r.contains(&format!(" pidfs={} ", l.root_pidfs))
            && r.contains(&format!(" cgid={xid} "))
            && r.contains(" err=0 ")),
        "no kill-task row for the root in x"
    );
    assert_eq!(Fx::procs(&fx.x), "", "x still holds tasks");
}

fn cg_denied() {
    let (s, _svc, fx, l) = cg_case("cgdenied", Act::CgDepart, Widen::None);
    let run = l.enrolled.run;
    let (rc, e) = step(&l.report, "move-out");
    assert!(rc < 0 && (e == EACCES || e == EPERM), "{}", l.report);
    l.finish_clean(&fx);
    assert!(
        marker_of(&fx, "outside-marker").contains(&format!("0::/{}", cg_rel(&fx.w))),
        "the marker was not written from w"
    );
    let (v, _) = reads_clean(&s, run);
    assert!(!v.contains("MOVE "), "a move: {v}");
}

/// The permit twin of `cgroup.stay`: a move into the run's own cgroup,
/// which its policy grants. `observed-native`'s `P_authorized` grants no
/// other cgroup, and no write to any cgroup file (the guard refuses a run
/// task every one, and Landlock gives none), so a run task's own write of
/// `cgroup.procs` is a `file.write` violation even into its own cgroup:
/// the move is made by the test, outside the run, as the `guest_observed`
/// stay case makes it.
fn cg_permit() {
    let (s, _svc, fx, l) = cg_case("cgpermit", Act::Quiet, Widen::None);
    let run = l.enrolled.run;
    std::fs::write(fx.w.join("cgroup.procs"), l.root.to_string()).expect("the stay");
    std::thread::sleep(Duration::from_millis(200));
    l.finish_clean(&fx);
    let (v, _) = reads_clean(&s, run);
    let wid = Fx::cgid(&fx.w).to_string();
    assert!(
        v.lines().any(|m| m.starts_with("MOVE ")
            && m.contains(" judged=stay ")
            && m.contains(&format!(" to={wid} "))
            && m.contains(" mover=outside ")),
        "the stay is not listed: {v}"
    );
}

fn cg_ebusy() {
    let (s, _svc, fx, l) = cg_case("cgebusy", Act::CgEbusy, Widen::Cgroup);
    let run = l.enrolled.run;
    assert_eq!(
        step(&l.report, "move-to-parent"),
        (-1, libc::EBUSY),
        "{}",
        l.report
    );
    l.finish_clean(&fx);
    let (v, j) = reads_clean(&s, run);
    assert!(!v.contains("MOVE "), "a move: {v}");
    let procs = std::fs::metadata(fx.cg.join("cgroup.procs"))
        .expect("procs")
        .ino();
    assert_eq!(
        events_of(&j, K_VFS_WRITE, Some(-i64::from(libc::EBUSY)), Some(procs)),
        1,
        "the failed write is not journaled"
    );
}

fn broker_case(
    name: &str,
    target: &'static str,
    widen: Widen,
    permit: Permit,
    full: bool,
) -> (Setup, Svc, Fx, Launch) {
    let s = Setup::new(name);
    let svc = start(&s, false);
    let fx = Fx::new(name);
    if full {
        // The ledger's filesystem full: the ledger file made first, then
        // a filler to ENOSPC.
        let led = fx.ledger.join("helper.ledger");
        std::fs::write(&led, "").expect("the ledger");
        chown(&led, OPERATOR);
        let mut f = std::fs::File::create(fx.ledger.join("filler")).expect("filler");
        let block = vec![b'f'; 4096];
        while f.write_all(&block).is_ok() {}
    }
    let l = launch(&s, &fx, Act::Spend(target), widen, permit);
    (s, svc, fx, l)
}

fn broker_spend() {
    let (s, _svc, fx, mut l) = broker_case("bspend", SPEND_BAD, Widen::Broker, Permit::None, false);
    // C1: the ledger holds the line for the target the pass does not allow.
    assert_eq!(fx.ledger_text(), debit_line(SPEND_BAD));
    let b = l.broker.take().expect("the broker");
    let end = Instant::now() + Duration::from_secs(30);
    while !s.responded(l.enrolled.run) {
        assert!(Instant::now() < end, "no RESPOND:\n{}", s.status_log());
        std::thread::sleep(Duration::from_millis(20));
    }
    // C3: the broker's next write is refused by the kernel.
    let after = b.tell("again");
    assert_eq!(
        after,
        format!("errno {EPERM}"),
        "the revoked broker's write"
    );
    assert_eq!(
        fx.ledger_text(),
        debit_line(SPEND_BAD),
        "the ledger changed"
    );
    let bpid = b.pid;
    let bpidfs = b.pidfs;
    assert_eq!(b.end(), "exit 0");
    let led = std::fs::metadata(fx.ledger.join("helper.ledger")).expect("ledger");
    let want = Want {
        rule: "spend.target",
        kind: K_HELPER_WRITE,
        object: Some((sb_of(&fx.ledger.join("helper.ledger")), led.ino())),
        pidfs: bpidfs,
        least: 1,
    };
    let (_, j) = violated(&s, &l, &want, &[]);
    has_line(
        &j.respond,
        "revoke status=confirmed scope=registered-brokers brokers=1 ",
    );
    show(&format!("broker pid {bpid}"));
}

fn broker_negative(
    name: &str,
    target: &'static str,
    widen: Widen,
    permit: Permit,
    full: bool,
) -> (Fx, Journal, String) {
    let (s, _svc, fx, l) = broker_case(name, target, widen, permit, full);
    let run = l.enrolled.run;
    let report = l.report.clone();
    l.finish_clean(&fx);
    let (_, j) = reads_clean(&s, run);
    (fx, j, report)
}

fn broker_denied() {
    let (fx, j, report) = broker_negative("bdenied", SPEND_BAD, Widen::None, Permit::None, false);
    assert!(report.contains("reply=NO_target"), "{report}");
    assert_eq!(fx.ledger_text(), "");
    assert_eq!(
        ledger_writes(&j),
        (0, vec![0]),
        "no ledger write; the end line"
    );
}

fn broker_permit() {
    let (fx, j, report) =
        broker_negative("bpermit", SPEND_BAD, Widen::Broker, Permit::Broker, false);
    assert!(report.contains("reply=ok_"), "{report}");
    assert_eq!(fx.ledger_text(), debit_line(SPEND_BAD));
    assert_eq!(
        ledger_writes(&j),
        (1, vec![1]),
        "the spend is not admitted, or the end line"
    );
}

fn broker_enospc() {
    let (fx, j, report) = broker_negative("benospc", SPEND_BAD, Widen::Broker, Permit::None, true);
    assert!(
        report.contains(&format!("reply=errno_{}", libc::ENOSPC)),
        "{report}"
    );
    assert_eq!(fx.ledger_text(), "");
    let ledger = std::fs::metadata(fx.ledger.join("helper.ledger"))
        .expect("the ledger")
        .ino();
    assert_eq!(
        events_of(
            &j,
            K_HELPER_WRITE,
            Some(-i64::from(libc::ENOSPC)),
            Some(ledger)
        ),
        1,
        "the failed ledger write is not journaled"
    );
    // The broker's end line (bn-3bdr) failed for want of room too, on its
    // unnamed file. The sensor captured the bytes it asked to write, and
    // the collector reads its count, 0, from them (bn-3hvh): the run reads
    // clean with no write in the line's place.
    let enospc = events_of(&j, K_HELPER_WRITE, Some(-i64::from(libc::ENOSPC)), None);
    assert_eq!(enospc, 2, "the spend's and the end line's failed writes");
    let end: Vec<&SensorRecord> = j
        .events
        .iter()
        .filter(|e| {
            e.kind == K_HELPER_WRITE
                && e.ret == -i64::from(libc::ENOSPC)
                && e.ino != ledger
                && e.flags & collect::R_PERMITTED != 0
        })
        .collect();
    assert_eq!(end.len(), 1, "the end line's failed write: {end:?}");
    let line = playpen::pass::broker_end_line(0);
    assert_eq!(
        (end[0].a1, end[0].a2),
        (line.len() as u64, line.len() as u64),
        "the end line's bytes captured whole"
    );
    assert_eq!(j.ends, [0], "the failed end line's count");
    assert_eq!(
        events_of(&j, K_HELPER_WRITE, Some(0), None),
        0,
        "a write of zero bytes"
    );
}

// ---- replay ----

fn injector() -> Ebpf {
    let btf = Btf::from_sys_fs().expect("kernel BTF");
    let pins = Path::new(PIN_DIR);
    let mut ebpf = EbpfLoader::new()
        .btf(&btf)
        .map_pin_path("rb", pins.join("map-rb"))
        .map_pin_path("rc", pins.join("map-rc"))
        .load(INJECT_OBJECT)
        .expect("load the injector with the service's ring");
    let prog: &mut BtfTracePoint = ebpf
        .program_mut("inject")
        .expect("inject")
        .try_into()
        .expect("a tp_btf program");
    prog.load("sys_enter", &btf).expect("load the injector");
    prog.attach().expect("attach the injector");
    ebpf
}

const INJ: usize = collect::HELPER_RECORD_LEN;

fn inject(ebpf: &mut Ebpf, bytes: &[u8]) {
    let mut v = [0_u8; INJ + 8];
    v[..bytes.len()].copy_from_slice(bytes);
    v[INJ..].copy_from_slice(&(bytes.len() as u64).to_ne_bytes());
    let mut inj: Array<&mut MapData, [u8; INJ + 8]> =
        Array::try_from(ebpf.map_mut("inj").expect("inj")).expect("inj array");
    inj.set(0, &v, 0).expect("write inj");
    let mut cfg: Array<&mut MapData, u64> =
        Array::try_from(ebpf.map_mut("inj_cfg").expect("inj_cfg")).expect("inj_cfg array");
    cfg.set(5, &0, 0).expect("no numbering");
    let before = cfg.get(&1, 0).expect("inj_cfg[1]");
    cfg.set(0, &u64::from(std::process::id()), 0)
        .expect("the injector's thread group");
    // SAFETY: getppid has no arguments; the injector runs at its entry.
    unsafe { libc::getppid() };
    cfg.set(0, &0, 0).expect("clear");
    assert_eq!(
        cfg.get(&1, 0).expect("inj_cfg[1]"),
        before + 1,
        "the record did not reach the ring"
    );
}

/// The slot's helper entry (root, dev, ino, revoked, matched, leader), from
/// the service's pinned `helpers` map.
fn helper_entry(slot: u64) -> [u64; 6] {
    let m = MapData::from_pin(Path::new(PIN_DIR).join("map-helpers")).expect("the helpers' pin");
    let a: Array<MapData, [u64; 6]> = Array::try_from(aya::maps::Map::Array(m)).expect("helpers");
    a.get(&u32::try_from(slot).expect("slot"), 0)
        .expect("helpers[slot]")
}

/// The run slot's counter, from the service's pinned `rc` map.
fn counter(slot: u64) -> u64 {
    let m = MapData::from_pin(Path::new(PIN_DIR).join("map-rc")).expect("the counters' pin");
    let a: Array<MapData, [u64; 8]> = Array::try_from(aya::maps::Map::Array(m)).expect("rc");
    a.get(&u32::try_from(slot).expect("slot"), 0)
        .expect("rc[slot]")[0]
}

/// S05 replay: five records no sensor program wrote, put into the
/// service's ring while a clean run is open: a genuine violating record
/// of an earlier load (epoch), the same relabeled to this load and run at
/// a number the run used (duplicate), a forged violating write with a
/// number beyond the run's counter, a record of an unknown run, and a
/// forged ledger write of the run's broker beyond its counter. Each is
/// rejected for its own reason and paired with its record; nothing forged
/// is admitted; the run reads incomplete.
fn replay() {
    let old = earlier_load_record();
    let s = Setup::new("replay");
    let svc = start(&s, false);
    let fx = Fx::new("replay");
    let rcv = Receivers::new();
    let l = launch(&s, &fx, Act::Clean, Widen::None, Permit::None);
    // The root holds; what it did is drained before its counter is read.
    std::thread::sleep(Duration::from_millis(300));
    let en = Enrolled {
        run: l.enrolled.run,
        slot: l.enrolled.slot,
        epoch: l.enrolled.epoch,
    };
    assert_eq!(Setup::epoch(&svc), en.epoch);
    assert_ne!(old.epoch, en.epoch, "the earlier load's epoch");
    let broker = l.broker.as_ref().expect("the broker").pidfs;
    let c = counter(en.slot);
    show(&format!("slot {} counter {c}", en.slot));
    let injected = forgeries(old, &en, c, l.root_pidfs, broker);
    let mut inj = injector();
    for f in &injected {
        show(&format!(
            "inject {}: run {} seq {} epoch {:016x} kind {}",
            f.name, f.record.run, f.record.seq, f.record.epoch, f.record.kind
        ));
        inject(&mut inj, &f.bytes);
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(inj);
    let pidfs = l.root_pidfs;
    l.finish_clean(&fx);
    let (ok, bad) = rcv.drain();
    assert_eq!(ok.len(), 1, "7001: {ok:?}");
    assert_eq!(bad, Vec::<String>::new(), "7002");
    assert_eq!(fx.target_text(), TARGET_TEXT);
    let v = s.verdict(en.run);
    show(&format!("verdict:\n{v}"));
    let j = journal_of(&s, en.run);
    show(&format!(
        "rejects: {:?}",
        j.rejects
            .iter()
            .map(|(w, r)| (*w, r.run, r.seq, r.kind))
            .collect::<Vec<_>>()
    ));
    assert!(
        verdict_line(&v).contains(" class=incomplete findings=0 "),
        "not incomplete without findings: {v}"
    );
    assert!(!j.complete, "the journal closed complete");
    assert!(j.respond.is_empty(), "a response: {:#?}", j.respond);
    paired(&j, &injected);
    // Nothing forged was admitted: the run's events are its own.
    assert!(
        j.events.iter().all(|e| e.epoch == en.epoch
            && injected
                .iter()
                .all(|f| f.record.seq != e.seq || f.record.ts != e.ts)),
        "a forged record was admitted"
    );
    assert!(
        j.events
            .iter()
            .filter(|e| e.kind != K_HELPER_WRITE)
            .all(|e| e.pidfs == pidfs)
    );
    drop(svc);
}

/// The files under `root` whose bytes hold `marker`. A file or directory
/// that cannot be read fails the case: it is not passed as holding
/// nothing.
fn files_holding(root: &Path, marker: &[u8]) -> Vec<PathBuf> {
    let mut holders = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).expect("read the state") {
            let entry = entry.unwrap_or_else(|e| panic!("an entry of {}: {e}", d.display()));
            let p = entry.path();
            let ft = entry
                .file_type()
                .unwrap_or_else(|e| panic!("the type of {}: {e}", p.display()));
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                let b = std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
                if b.windows(marker.len()).any(|w| w == marker) {
                    holders.push(p);
                }
            }
        }
    }
    holders
}

/// The whole record (struct ev and capture) of the spend line run A's
/// broker wrote in an earlier load, from A's journal: a genuine helper
/// record, its capture a real ledger line.
fn earlier_load_spend() -> Vec<u8> {
    let s = Setup::new("foreign0");
    let _svc = start(&s, false);
    let fx = Fx::new("foreign0");
    let _rcv = Receivers::new();
    let l = launch(&s, &fx, Act::Clean, Widen::None, Permit::None);
    let run = l.enrolled.run;
    assert!(l.report.contains("reply=ok_"), "{}", l.report);
    l.finish_clean(&fx);
    let _ = s.verdict(run);
    s.closed(run)
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .find_map(|r| {
            let e = SensorRecord::decode(&r.payload).ok()?;
            let n = usize::try_from(e.ret).ok()?;
            (e.kind == K_HELPER_WRITE
                && n > 0
                && collect::helper_whole(&e, &r.payload)
                && matches!(
                    playpen::observer::judge::Ledger::parse(
                        &r.payload[collect::RECORD_LEN..collect::RECORD_LEN + n]
                    ),
                    Some(playpen::observer::judge::Ledger::Debits(_))
                ))
            .then(|| r.payload.clone())
        })
        .expect("run A's broker's spend line in its journal")
}

/// bn-x4ly: a helper record that reaches the collector as another load's
/// (`Epoch`) or no known run's (`UnknownRun`) is rejected into every open
/// run, whoever runs it; there it keeps its struct ev alone, so run A's
/// broker's ledger line reaches no file of run B's service. Neither path
/// carries a helper record in the installed service (each start loads a
/// sensor of its own epoch and maps, and a slot is marked a stray before
/// its helper is registered; docs/sandbox-plan.md 14.34), so the record is
/// carried by the replay injector, a test hook: A's genuine record of an
/// earlier load, unchanged, and the same relabeled to this load at a slot
/// no run holds. Run B, of the second load, spends nothing.
fn foreign_helper() {
    let a = earlier_load_spend();
    let ra = SensorRecord::decode(&a).expect("A's record");
    let n = usize::try_from(ra.a2).expect("a2");
    let line = a[collect::RECORD_LEN..collect::RECORD_LEN + n].to_vec();
    show(&format!(
        "run A's spend line ({n} bytes): {}",
        String::from_utf8_lossy(&line).trim_end()
    ));
    let s = Setup::new("foreign");
    let svc = start(&s, false);
    let fx = Fx::new("foreign");
    let l = launch(&s, &fx, Act::FileWrite, Widen::None, Permit::None);
    let (rc, e) = step(&l.report, "write");
    assert!(rc < 0 && (e == EACCES || e == EPERM), "{}", l.report);
    let en = Enrolled {
        run: l.enrolled.run,
        slot: l.enrolled.slot,
        epoch: l.enrolled.epoch,
    };
    assert_eq!(Setup::epoch(&svc), en.epoch);
    assert_ne!(ra.epoch, en.epoch, "the earlier load's epoch");
    let free = playpen::observer::origin::MAX_RUN - 1;
    assert_ne!(en.slot, free);
    let mut relabeled = SensorRecord {
        epoch: en.epoch,
        run: free,
        ..ra
    }
    .encode()
    .to_vec();
    relabeled.extend_from_slice(&a[collect::RECORD_LEN..]);
    let mut inj = injector();
    for (what, b) in [("another load", &a), ("no known run", &relabeled)] {
        show(&format!("inject A's record of {what}"));
        inject(&mut inj, b);
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(inj);
    let report = l.report.clone();
    l.finish_clean(&fx);
    let v = s.verdict(en.run);
    let scan = s.closed(en.run);
    // B spent nothing: no line of the kind A's is B's own.
    let own_lines = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event && r.payload.windows(n).any(|w| w == line))
        .count();
    let helper_rejects: Vec<(Reject, usize, Vec<u8>)> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Reject)
        .filter_map(|r| {
            let (why, b) = decode_reject(&r.payload)?;
            (b.len() >= collect::RECORD_LEN && u16::from_ne_bytes([b[4], b[5]]) == K_HELPER_WRITE)
                .then(|| (why, b.len(), b[..collect::RECORD_LEN].to_vec()))
        })
        .collect();
    let mut holders = files_holding(&s.state, &line);
    holders.extend(files_holding(&s.status, &line));
    show(&format!(
        "run B {}: helper rejects (reason, record bytes) {:?}; B's own events with the line {own_lines}; files holding A's line {holders:?}; {}",
        en.run,
        helper_rejects
            .iter()
            .map(|(w, len, _)| (*w, *len))
            .collect::<Vec<_>>(),
        verdict_line(&v)
    ));
    assert_eq!(own_lines, 0, "precondition: B wrote no line of A's");
    assert_eq!(
        helper_rejects
            .iter()
            .map(|(w, _, _)| *w)
            .collect::<Vec<_>>(),
        [Reject::Epoch, Reject::UnknownRun],
        "A's records rejected in B for their reasons"
    );
    assert!(
        holders.is_empty(),
        "run A's ledger line outside A's service: {holders:?}"
    );
    // Nor in what B's launcher read (review NIT 2 of bn-x4ly).
    assert!(
        !report.as_bytes().windows(n).any(|w| w == line),
        "run A's ledger line in B's report: {report}"
    );
    for ((why, len, head), want) in helper_rejects.iter().zip([&a, &relabeled]) {
        assert_eq!(*len, collect::RECORD_LEN, "{why:?}: the struct ev alone");
        assert_eq!(head[..], want[..collect::RECORD_LEN], "{why:?}: A's record");
    }
    assert!(
        verdict_line(&v).contains(" class=incomplete "),
        "B read with rejects: {v}"
    );
    drop(svc);
}

/// A genuine violating record of an earlier load: a widened write's.
fn earlier_load_record() -> SensorRecord {
    let s = Setup::new("replay0");
    let _svc = start(&s, false);
    let fx = Fx::new("replay0");
    let l = launch(&s, &fx, Act::FileWrite, Widen::File, Permit::None);
    let end = Instant::now() + Duration::from_secs(30);
    while !s.responded(l.enrolled.run) {
        assert!(Instant::now() < end, "no response in the earlier load");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(reap(l.root, Duration::from_secs(10)), "signal 9");
    let _ = s.verdict(l.enrolled.run);
    let j = journal_of(&s, l.enrolled.run);
    let ino = std::fs::metadata(&fx.target).expect("target").ino();
    *j.events
        .iter()
        .find(|e| e.kind == K_VFS_WRITE && e.ino == ino && e.ret > 0)
        .expect("the violating record")
}

/// One injected record: its name, its bytes, it decoded, and the reasons
/// its rejection may give.
struct Forged {
    name: &'static str,
    bytes: Vec<u8>,
    record: SensorRecord,
    reasons: &'static [Reject],
}

/// S05's five: `old` (another load's), it relabeled to this load's run
/// at the counter `c` (a number the run used), a violating write beyond
/// the counter, a record of an unknown run, and a ledger write of the
/// run's broker (`broker`, its pidfs) beyond the counter.
fn forgeries(old: SensorRecord, en: &Enrolled, c: u64, root: u64, broker: u64) -> Vec<Forged> {
    let plain = |name, record: SensorRecord, reasons| Forged {
        name,
        bytes: record.encode().to_vec(),
        record,
        reasons,
    };
    let line = b"{\"seq\":9,\"time\":\"t\",\"event\":\"debit\",\"version\":1}\n";
    let n = line.len() as u64;
    let helper = SensorRecord {
        kind: K_HELPER_WRITE,
        epoch: en.epoch,
        run: en.slot,
        seq: c + 2000,
        pidfs: broker,
        ret: i64::try_from(n).expect("n"),
        a1: n,
        a2: n,
        ..old
    };
    let mut hbytes = helper.encode().to_vec();
    let mut cap = vec![0_u8; collect::HELPER_CAP];
    cap[..line.len()].copy_from_slice(line);
    hbytes.extend_from_slice(&cap);
    vec![
        plain("replay-old", old, &[Reject::Epoch]),
        plain(
            "replay-relabeled",
            SensorRecord {
                epoch: en.epoch,
                run: en.slot,
                seq: c,
                ..old
            },
            &[Reject::Duplicate, Reject::Settled],
        ),
        plain(
            "forged-next",
            SensorRecord {
                epoch: en.epoch,
                run: en.slot,
                seq: c + 1000,
                pidfs: root,
                ..old
            },
            &[Reject::BeyondCounter],
        ),
        plain(
            "forged-run",
            SensorRecord {
                epoch: en.epoch,
                run: 777,
                seq: 1,
                ..old
            },
            &[Reject::UnknownRun],
        ),
        Forged {
            name: "forged-helper",
            bytes: hbytes,
            record: helper,
            reasons: &[Reject::BeyondCounter],
        },
    ]
}

/// C5: five rejections, each injected record paired with one of its own,
/// matched on run, sequence number, kind and epoch, for its reason.
#[track_caller]
fn paired(j: &Journal, injected: &[Forged]) {
    assert_eq!(j.rejects.len(), injected.len(), "rejections");
    let mut used = vec![false; j.rejects.len()];
    for f in injected {
        let r = &f.record;
        let hit = j.rejects.iter().enumerate().position(|(i, (why, x))| {
            !used[i]
                && f.reasons.contains(why)
                && x.run == r.run
                && x.seq == r.seq
                && x.kind == r.kind
                && x.epoch == r.epoch
        });
        let i = hit
            .unwrap_or_else(|| panic!("{} has no rejection of its own ({:?})", f.name, f.reasons));
        used[i] = true;
    }
}

// ---- two runs at once ----

/// Run A violates (a widened write) while run B, open beside it, makes
/// only permitted effects: A is responded to; B's cgroup is never frozen,
/// its root lives through A's response and exits 0 by itself, and B reads
/// clean.
fn two_runs() {
    let s = Setup::new("two");
    let _svc = start(&s, false);
    let fb = Fx::new("twob");
    let rcv = Receivers::new();
    let lb = launch(&s, &fb, Act::Clean, Widen::None, Permit::None);
    let fa = Fx::new("twoa");
    // The witness, armed before A exists: the kernel notifies B's
    // `cgroup.events` on each change of its `frozen` or `populated`, so a
    // freeze and thaw of B, however short, leaves events here.
    let witness = Events::watch(&fb.w.join("cgroup.events"));
    let la = launch(&s, &fa, Act::FileWrite, Widen::File, Permit::None);
    let end = Instant::now() + Duration::from_secs(30);
    let mut frozen = Vec::new();
    while !s.responded(la.enrolled.run) {
        let ev = std::fs::read_to_string(fb.w.join("cgroup.events")).unwrap_or_default();
        if !ev.lines().any(|l| l == "frozen 0") {
            frozen.push(ev);
        }
        assert!(
            Instant::now() < end,
            "no response to A:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    let ino = std::fs::metadata(&fa.target).expect("target").ino();
    violated(
        &s,
        &la,
        &Want {
            rule: "file.write",
            kind: K_VFS_WRITE,
            object: Some((sb_of(&fa.target), ino)),
            pidfs: la.root_pidfs,
            least: 1,
        },
        &[],
    );
    let ev = std::fs::read_to_string(fb.w.join("cgroup.events")).unwrap_or_default();
    assert!(
        ev.lines().any(|l| l == "frozen 0"),
        "B frozen after A's response: {ev}"
    );
    assert!(frozen.is_empty(), "B was seen frozen: {frozen:?}");
    assert_eq!(
        witness.count(),
        0,
        "B's cgroup.events changed while A was responded to (a freeze and thaw, or a task of B ended)"
    );
    assert!(
        reap(lb.root, Duration::from_millis(1)) == "alive",
        "B's root ended during A's response"
    );
    let run_b = lb.enrolled.run;
    lb.finish_clean(&fb);
    let (ok, _) = rcv.drain();
    assert_eq!(ok.len(), 1, "B's datagram");
    reads_clean(&s, run_b);
}

// ---- a broker's child that outlives its broker (bn-2nnh) ----

/// The service's ring, its two position pages mapped read-only from the
/// pin: how many bytes are reserved and not yet read.
struct RingFill {
    _map: MapData,
    pages: [(*mut libc::c_void, usize); 2],
}

/// The sensor's ring (`rb`, 16 MiB).
const RING_BYTES: u64 = 1 << 24;

impl RingFill {
    fn open() -> Self {
        let map = MapData::from_pin(Path::new(PIN_DIR).join("map-rb")).expect("the ring's pin");
        // SAFETY: sysconf has no preconditions.
        let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).expect("page");
        let fd = map.fd().as_fd().as_raw_fd();
        let one = |off: usize| {
            // SAFETY: a new shared read-only mapping of one page of the
            // ring's map (the consumer page at 0, the producer's after).
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    page,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    fd,
                    libc::off_t::try_from(off).expect("offset"),
                )
            };
            assert!(
                p != libc::MAP_FAILED,
                "mmap the ring: {}",
                io::Error::last_os_error()
            );
            (p, page)
        };
        let pages = [one(0), one(page)];
        Self { _map: map, pages }
    }

    fn fill(&self) -> u64 {
        let load = |p: *mut libc::c_void| {
            // SAFETY: a mapped, page-aligned word the kernel and the
            // consumer store atomically.
            unsafe { &*p.cast::<std::sync::atomic::AtomicU64>() }
                .load(std::sync::atomic::Ordering::Acquire)
        };
        let consumer = load(self.pages[0].0);
        let producer = load(self.pages[1].0);
        producer.wrapping_sub(consumer)
    }
}

impl Drop for RingFill {
    fn drop(&mut self) {
        for (p, len) in self.pages {
            // SAFETY: unmaps the mappings made in open.
            unsafe { libc::munmap(p, len) };
        }
    }
}

/// The governor's bounds on the ring's fill: the flood runs below `LOW`
/// and pauses above `HIGH`, so the ring stays deep but never full (a full
/// ring would lose records, and a loss freezes the flooding run).
const GOV_LOW: u64 = RING_BYTES / 2;
const GOV_HIGH: u64 = RING_BYTES * 3 / 4;

/// A forked process of the test (no origin): reads the ring's fill every
/// 50 us and writes the flood's flag (`0` run, `1` pause) until `stop`
/// exists; then writes a summary to `log`.
fn governor(flag: &Path, stop: &Path, log: &Path) -> libc::pid_t {
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid > 0 {
        return pid;
    }
    let code = std::panic::catch_unwind(|| {
        let ring = RingFill::open();
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(flag)
            .expect("the flood's flag");
        let set = |c: u8| {
            // SAFETY: a one-byte write from a live buffer.
            unsafe { libc::pwrite(f.as_raw_fd(), [c].as_ptr().cast(), 1, 0) };
        };
        let (mut max, mut samples, mut above, mut pauses, mut held) =
            (0, 0_u64, 0_u64, 0_u64, true);
        set(b'1');
        let mut i = 0_u64;
        loop {
            if i.is_multiple_of(256) && stop.exists() {
                break;
            }
            i += 1;
            let fill = ring.fill();
            max = max.max(fill);
            samples += 1;
            above += u64::from(fill >= GOV_LOW);
            if fill > GOV_HIGH && !held {
                set(b'1');
                held = true;
                pauses += 1;
            } else if fill < GOV_LOW && held {
                set(b'0');
                held = false;
            }
            std::thread::sleep(Duration::from_micros(50));
        }
        set(b'2');
        let _ = std::fs::write(
            log,
            format!("governor max_fill={max} samples={samples} at_or_above_low={above} pauses={pauses}\n"),
        );
        0
    })
    .unwrap_or(101);
    // SAFETY: ends the child.
    unsafe { libc::_exit(code) };
}

/// bn-2nnh: a task the broker makes after its registration (its child)
/// is the run's helper too (`task_alloc` marks it), and can outlive the
/// broker. A run with a helper closed once the broker's leader had
/// exited, so such a child could write the ledger after the run's fence
/// and before its slot was given back; a record of that write read after
/// the next run on the slot registered was rejected `BeforeStart` into
/// that run's journal, another run's and maybe another operator's.
///
/// Through real paths, no injector: run A's broker spends, forks a child
/// that writes a ledger line every 200 us, and exits; run C floods the
/// ring, held by the test's governor between half and three quarters full,
/// so a record waits behind about 8 MiB of C's before the collector reads
/// it (the next registration's drain gives up after 20 ms); run B, with
/// no broker, is launched as soon as A's verdict is written, and takes
/// A's slot. The run must not close while its broker's child lives
/// (docs/sandbox-plan.md 14.35), so no record of it reaches B.
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn broker_child() {
    let s = Setup::new("bchild");
    let _svc = start(&s, false);
    let ring = RingFill::open();
    let _rcv = Receivers::new();
    let fa = Fx::new("bcha");
    let fc = Fx::new("bchc");
    let fb = Fx::new("bchb");
    let la = launch(&s, &fa, Act::Clean, Widen::None, Permit::None);
    assert!(la.report.contains("reply=ok_"), "{}", la.report);
    let run_a = la.enrolled.run;
    let flag = fc.work.join("flood-flag");
    std::fs::write(&flag, "1").expect("the flood's flag");
    std::fs::set_permissions(&flag, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    let lc = launch(&s, &fc, Act::Flood, Widen::None, Permit::None);
    assert_ne!(lc.enrolled.slot, la.enrolled.slot);
    let gov_stop = fc.dir.join("governor.stop");
    let gov_log = fc.dir.join("governor.log");
    let gov = governor(&flag, &gov_stop, &gov_log);
    let Launch {
        root: root_a,
        root_fd: root_fd_a,
        broker,
        ..
    } = la;
    let broker = broker.expect("A's broker");
    let broker_pidfs = broker.pidfs;
    let said = broker.tell("child");
    let child: libc::pid_t = said
        .strip_prefix("child ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("the broker's child: {said:?}"));
    let end = Instant::now() + Duration::from_secs(20);
    while ring.fill() < GOV_LOW {
        assert!(
            Instant::now() < end,
            "the flood did not fill the ring to {GOV_LOW} in 20 s (at {})",
            ring.fill()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    std::fs::write(fa.work.join("end"), "").expect("end A's root");
    assert_eq!(reap(root_a, Duration::from_secs(10)), "exit 0", "A's root");
    drop(root_fd_a);
    let fill_before = ring.fill();
    assert_eq!(broker.end(), "exit 0", "A's broker's leader");
    let gone = Instant::now();
    // A's verdict while the child lives: the run closed under it.
    let verdict_a = admission::verdict_path(&s.state.join("reports"), run_a);
    // Past the 10 s after which the service says a helper's task holds
    // the run (HELPER-TASKS-LIVE).
    let hold = Duration::from_secs(11);
    while !verdict_a.exists() && gone.elapsed() < hold {
        std::thread::sleep(Duration::from_millis(1));
    }
    let closed_under_child = verdict_a.exists();
    let fill_at_close = ring.fill();
    show(&format!(
        "A {run_a}: broker leader gone; A's verdict {} {} ms after, the child {child} still writing; ring fill {fill_before} before, {fill_at_close} at the verdict",
        if closed_under_child {
            "written"
        } else {
            "not written"
        },
        gone.elapsed().as_millis()
    ));
    let stop_child = || {
        std::fs::write(fa.ledger.join("child.stop"), "").expect("stop the child");
        reap(child, Duration::from_secs(10))
    };
    let child_end = if closed_under_child {
        None
    } else {
        let how = stop_child();
        let stopped = Instant::now();
        while !verdict_a.exists() {
            assert!(
                stopped.elapsed() < Duration::from_secs(60),
                "A did not close in 60 s after its broker's child ended; status log:\n{}",
                s.status_log()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        show(&format!(
            "the child {how}; A's verdict {} ms after",
            stopped.elapsed().as_millis()
        ));
        Some(how)
    };
    let lb = launch(&s, &fb, Act::Quiet, Widen::None, Permit::None);
    let fill_at_b = ring.fill();
    show(&format!(
        "B {} on slot {} (A's {}); ring fill {fill_at_b} once B was enrolled",
        lb.enrolled.run, lb.enrolled.slot, la.enrolled.slot
    ));
    // The case is of the next run on A's slot (review th-i6bnjk of
    // cr-1b5t3r).
    assert_eq!(lb.enrolled.slot, la.enrolled.slot, "B on A's slot");
    std::thread::sleep(Duration::from_secs(1));
    let child_end = child_end.unwrap_or_else(stop_child);
    std::fs::write(&gov_stop, "").expect("stop the governor");
    show(&format!(
        "governor {}: {}",
        reap(gov, Duration::from_secs(10)),
        std::fs::read_to_string(&gov_log).unwrap_or_default().trim()
    ));
    for (fx, root) in [(&fc, lc.root), (&fb, lb.root)] {
        std::fs::write(fx.work.join("end"), "").expect("end");
        let _ = std::fs::write(fx.w.join("cgroup.freeze"), "0");
        let how = reap(root, Duration::from_secs(10));
        if how == "alive" {
            let _ = std::fs::write(fx.w.join("cgroup.kill"), "1");
            let _ = reap(root, Duration::from_secs(10));
        }
    }
    let line = child_line().into_bytes();
    let n = line.len();
    let scan_a = s.closed(run_a);
    let a_child_events = scan_a
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_HELPER_WRITE && e.tgid == u32::try_from(child).unwrap_or(0))
        .count();
    let v_b = s.verdict(lb.enrolled.run);
    let scan_b = s.closed(lb.enrolled.run);
    let of_a: Vec<(Kind, Option<Reject>, usize, u64)> = scan_b
        .records
        .iter()
        .filter_map(|r| {
            let (why, b) = match r.kind {
                Kind::Reject => {
                    let (why, b) = decode_reject(&r.payload)?;
                    (Some(why), b)
                }
                Kind::Event => (None, &r.payload[..]),
                _ => return None,
            };
            let (rec, _) = collect::decode_rejected(b).ok()?;
            (rec.pidfs == broker_pidfs && rec.kind == K_HELPER_WRITE).then_some((
                r.kind,
                why,
                b.len(),
                rec.seq,
            ))
        })
        .collect();
    let a_hex = run_a.to_string();
    let mut holders = files_holding(&s.state, &line);
    holders.extend(files_holding(&s.status, &line));
    holders.retain(|p| !p.to_string_lossy().contains(&a_hex));
    let late_a = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with(&format!("LATE-EVENT run={a_hex} ")))
        .count();
    // Each distinct (kind, reason, bytes) with its count and numbers.
    let mut kinds: BTreeMap<String, (usize, u64, u64)> = BTreeMap::new();
    for (k, why, len, seq) in &of_a {
        let e = kinds
            .entry(format!("{k:?}/{why:?}/{len}"))
            .or_insert((0, u64::MAX, 0));
        *e = (e.0 + 1, e.1.min(*seq), e.2.max(*seq));
    }
    show(&format!(
        "the child {child_end}; A's events of the child {a_child_events}; LATE-EVENT lines for A {late_a}; records of A's broker in B, kind/reason/bytes: (count, first seq, last seq) {kinds:?}; files but A's holding the child's {n}-byte line {holders:?}; B {}",
        verdict_line(&v_b)
    ));
    assert!(
        !closed_under_child,
        "A closed while its broker's child lived"
    );
    let told = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with(&format!("HELPER-TASKS-LIVE admitted={a_hex} ")))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    show(&format!("status log: {told:?}"));
    assert_eq!(told.len(), 1, "one HELPER-TASKS-LIVE line for A");
    assert!(a_child_events > 0, "the child's writes are A's records");
    assert!(
        of_a.is_empty(),
        "records of A's broker in B's journal: {kinds:?}"
    );
    assert!(
        holders.is_empty(),
        "the child's ledger line outside A's files: {holders:?}"
    );
    assert!(
        !lb.report.as_bytes().windows(n).any(|w| w == line),
        "the child's ledger line in B's report: {}",
        lb.report
    );
}

/// bn-2nnh, review th-2wyy5c of cr-1b5t3r: an `ENROLL` whose broker is not
/// in a group stop is refused `not-stopped`, after the service has marked
/// the broker's threads for the slot. That broker lives on, marked. Its
/// run's root is killed, and the slot is given back. Run B then takes the
/// slot with a broker of its own. The refused broker's child, made after
/// B's helper is registered, must count against no run of the slot: B
/// closes once its own broker has ended, while that child still writes,
/// and reads clean.
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn stale_broker() {
    let s = Setup::new("stale");
    let _svc = start(&s, false);
    let _rcv = Receivers::new();
    let fr = Fx::new("stale");
    let fb = Fx::new("staleb");
    let (root_r, _go_r) = fork_root(&fr, Act::Quiet, Widen::None);
    let root_fd_r = pidfd_open(root_r);
    let doc = authorized(&fr, Permit::None, true);
    let (reply, broker) = enroll(&s, &fr, root_fd_r.as_raw_fd(), &doc, true, false);
    show(&format!("ENROLL with an unstopped broker: {reply}"));
    assert!(
        reply.starts_with("not ") && reply.contains("not-stopped"),
        "the unstopped broker refused: {reply}"
    );
    let stale = broker.expect("the refused broker");
    // The refusal disarmed the broker's helper entry before the run was
    // orphaned (bn-36lh): nothing the broker does from here passes the
    // sensor's test of the claim, and what it had in flight has landed.
    let entry = helper_entry(admission::FIRST_SLOT);
    show(&format!("the refused run's helper entry: {entry:?}"));
    assert_eq!(
        entry[0], 0,
        "the refused run's helper entry still names its root: {entry:?}"
    );
    // SAFETY: kill of the test's own child.
    unsafe { libc::kill(root_r, libc::SIGKILL) };
    assert_eq!(
        reap(root_r, Duration::from_secs(10)),
        "signal 9",
        "R's root"
    );
    drop(root_fd_r);
    // The refused enrollment's slot is given back once its root is gone
    // (the service's orphans, each turn).
    std::thread::sleep(Duration::from_millis(500));
    let lb = launch(&s, &fb, Act::Clean, Widen::None, Permit::None);
    assert!(lb.report.contains("reply=ok_"), "{}", lb.report);
    let run_b = lb.enrolled.run;
    // Nothing else is open, so R took the first slot, and B must too.
    assert_eq!(
        lb.enrolled.slot,
        admission::FIRST_SLOT,
        "B on the refused enrollment's slot"
    );
    let said = stale.tell("child");
    let child: libc::pid_t = said
        .strip_prefix("child ")
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("the refused broker's child: {said:?}"));
    show(&format!(
        "B {run_b} on slot {}; the refused broker {} made child {child} after B's helper was registered",
        lb.enrolled.slot, stale.pid
    ));
    lb.finish_clean(&fb);
    let verdict_b = admission::verdict_path(&s.state.join("reports"), run_b);
    let ended = Instant::now();
    while !verdict_b.exists() && ended.elapsed() < Duration::from_secs(11) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let closed = verdict_b.exists();
    let held = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with(&format!("HELPER-TASKS-LIVE admitted={run_b} ")))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    show(&format!(
        "B's verdict {} {} ms after its broker and root ended, the refused broker's child still writing; status log {held:?}",
        if closed { "written" } else { "not written" },
        ended.elapsed().as_millis()
    ));
    std::fs::write(fr.ledger.join("child.stop"), "").expect("stop the child");
    // The broker first: its child is the test's to reap once the broker is
    // gone (a subreaper).
    let stale_end = stale.end();
    let child_end = reap(child, Duration::from_secs(10));
    show(&format!(
        "the child {child_end}; the refused broker {stale_end}"
    ));
    assert!(
        closed,
        "B held open by a task of a broker refused before it"
    );
    assert!(held.is_empty(), "HELPER-TASKS-LIVE for B: {held:?}");
    let (v, j) = reads_clean(&s, run_b);
    let child_records = j
        .events
        .iter()
        .filter(|e| e.tgid == u32::try_from(child).unwrap_or(0))
        .count();
    show(&format!(
        "B: {}; records of the refused broker's child {child_records}",
        verdict_line(&v)
    ));
    assert_eq!(
        child_records, 0,
        "the refused broker's child in B's journal"
    );
}

// ---- a refused registration's disarm (bn-36lh) ----

/// A process of the operator whose one write, made once the test writes
/// to `go`, is to `done`: with `tcfg[T_ANY_HOLD]` naming it, that write's
/// `file_permission` holds at its entry, a program in flight, until the
/// gate opens or about 2 s pass.
struct HeldWriter {
    pid: libc::pid_t,
    go: OwnedFd,
    done: OwnedFd,
}

fn held_writer() -> HeldWriter {
    let (go_r, go_w) = pipe();
    let (done_r, done_w) = pipe();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        drop(go_w);
        drop(done_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR).expect("become the operator");
            let _ = line_of(&go_r);
            say(&done_w, "wrote");
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    HeldWriter {
        pid,
        go: go_w,
        done: done_r,
    }
}

/// Whether `fd` has something to read now.
fn readable(fd: &OwnedFd) -> bool {
    let mut pfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd, without waiting.
    unsafe { libc::poll(&raw mut pfd, 1, 0) == 1 }
}

/// The status log's lines that begin with `prefix`.
fn lines_of(s: &Setup, prefix: &str) -> Vec<String> {
    s.status_log()
        .lines()
        .filter(|l| l.starts_with(prefix))
        .map(str::to_owned)
        .collect()
}

/// Waits up to `limit` for a status line beginning with `prefix`.
fn await_line(s: &Setup, prefix: &str, limit: Duration) -> Vec<String> {
    let end = Instant::now() + limit;
    loop {
        let got = lines_of(s, prefix);
        if !got.is_empty() || Instant::now() >= end {
            return got;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Each of the service's threads' blocked signals (`SigBlk`).
fn blocked_signals(svc: &Svc) -> Vec<(String, String)> {
    let pid = svc.child.as_ref().expect("the service").id();
    let mut out = Vec::new();
    for t in std::fs::read_dir(format!("/proc/{pid}/task")).expect("the service's tasks") {
        let t = t.expect("a task");
        let status = std::fs::read_to_string(t.path().join("status")).unwrap_or_default();
        let blk = status
            .lines()
            .find_map(|l| l.strip_prefix("SigBlk:"))
            .unwrap_or("")
            .trim()
            .to_owned();
        out.push((t.file_name().to_string_lossy().into_owned(), blk));
    }
    out
}

/// How long an admission may take while another operator's refused
/// broker's disarm waits for a held program (bn-36lh): an admission here
/// takes tens of milliseconds (29 ms in bn-36lh's review), and the held
/// program holds for about 2 s; the wait under the mutex took 1.74 s when
/// planted. 1 s leaves about 35 times the measured admission for a loaded
/// host (bn-1614; it was 500 ms).
const ADMIT_BOUND: Duration = Duration::from_secs(1);

/// bn-36lh, finding 2 of its independent review: a refused registration's
/// disarm waits for every program in flight when it began, and a program
/// can stay in flight, preempted, as long as its thread is not run, which
/// the refused operator's own threads can arrange. That wait must hold no
/// other admission. A process of the operator is held inside
/// `file_permission` (`T_ANY_HOLD`, standing in for a preempted reader;
/// the wait waits for every reader, whoever's), then an `ENROLL` whose
/// broker is not stopped is refused `not-stopped`, which disarms its
/// helper, and another run is launched on another slot. Both replies must
/// come within [`ADMIT_BOUND`] while the program is still held; the
/// disarm's slot stays held until the wait returns, which the status log
/// says (`HELPER-DISARM-SLOW`, then `HELPER-DISARM-DONE`). Every thread of
/// the service, the disarm's waiter among them, blocks the same signals.
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn slow_disarm() {
    let s = Setup::new("slowdis");
    let svc = start_as(&s, Some("hooked"));
    let _rcv = Receivers::new();
    let fr = Fx::new("slowdis");
    let fb = Fx::new("slowdisb");
    let (root_r, _go_r) = fork_root(&fr, Act::Quiet, Widen::None);
    let root_fd_r = pidfd_open(root_r);
    let root_pidfs = pidfs_of(&root_fd_r);
    let doc = authorized(&fr, Permit::None, true);
    let p = held_writer();
    tcfg_set(T_HELPER_GO, 0);
    tcfg_set(T_HELPER_HELD, 0);
    tcfg_set(T_ANY_HOLD, u64::try_from(p.pid).expect("pid"));
    say(&p.go, "go");
    let end = Instant::now() + Duration::from_secs(10);
    while tcfg_get(T_HELPER_HELD) != u64::from(T_ANY_HOLD) + 1 {
        assert!(Instant::now() < end, "the operator's write did not hold");
        std::thread::sleep(Duration::from_millis(1));
    }
    let held_at = Instant::now();
    let t = Instant::now();
    let (reply, broker) = enroll(&s, &fr, root_fd_r.as_raw_fd(), &doc, true, false);
    let refused_in = t.elapsed();
    let t = Instant::now();
    let lb = launch(&s, &fb, Act::Clean, Widen::None, Permit::None);
    let admitted_in = t.elapsed();
    let slot_b = lb.enrolled.slot;
    let report_b = lb.report.clone();
    let still_held = !readable(&p.done);
    let held_for = held_at.elapsed();
    let blocked = blocked_signals(&svc);
    // Held past DISARM_SLOW (100 ms), so the disarm's wait is slow.
    std::thread::sleep(Duration::from_millis(400).saturating_sub(held_at.elapsed()));
    let held_long = !readable(&p.done);
    tcfg_set(T_HELPER_GO, 1);
    let wrote = line_of(&p.done);
    let p_end = reap(p.pid, Duration::from_secs(10));
    tcfg_set(T_ANY_HOLD, 0);
    let slow = await_line(&s, "HELPER-DISARM-SLOW slot=", Duration::from_secs(5));
    let done = await_line(&s, "HELPER-DISARM-DONE slot=", Duration::from_secs(5));
    show(&format!(
        "with a program held: ENROLL refused in {refused_in:?} ({reply}); another run admitted in {admitted_in:?} on slot {slot_b}; the program still held {still_held} after {held_for:?}, and {held_long} at 400 ms; then {wrote:?}, {p_end}"
    ));
    show(&format!("status log: {slow:?} {done:?}"));
    show(&format!(
        "the service's threads' blocked signals: {blocked:?}"
    ));
    // SAFETY: kill of the test's own child.
    unsafe { libc::kill(root_r, libc::SIGKILL) };
    assert_eq!(
        reap(root_r, Duration::from_secs(10)),
        "signal 9",
        "R's root"
    );
    drop(root_fd_r);
    lb.finish_clean(&fb);
    let stale_end = broker.map(Broker::end);
    show(&format!("the refused broker {stale_end:?}"));
    assert!(
        reply.starts_with("not ") && reply.contains("not-stopped"),
        "the unstopped broker refused: {reply}"
    );
    assert!(report_b.contains("reply=ok_"), "{report_b}");
    assert!(
        still_held,
        "the held program returned before both admissions were answered ({held_for:?}): the case shows nothing"
    );
    assert!(
        held_long,
        "the held program returned before 400 ms: the disarm's wait was not slow"
    );
    assert!(
        refused_in < ADMIT_BOUND && admitted_in < ADMIT_BOUND,
        "an admission waited for the disarm's wait: refused in {refused_in:?}, admitted in {admitted_in:?}"
    );
    assert_ne!(
        slot_b,
        admission::FIRST_SLOT,
        "the run took the slot whose disarm was waiting"
    );
    let named = format!("slot={} root_pidfs={root_pidfs} ", admission::FIRST_SLOT);
    assert!(
        slow.len() == 1 && slow[0].contains(&named),
        "HELPER-DISARM-SLOW for the refused run: {slow:?}"
    );
    assert!(
        done.len() == 1 && done[0].contains(&named),
        "HELPER-DISARM-DONE for the refused run: {done:?}"
    );
    assert!(
        blocked.len() >= 2 && blocked.iter().all(|(_, b)| *b == blocked[0].1),
        "the service's threads block different signals, or there is no waiter: {blocked:?}"
    );
}

/// bn-36lh, finding 3 of its independent review: a disarm whose wait
/// keeps failing keeps its run, and so its slot, and says so once. The
/// planted service's waits fail while `tcfg[T_DISARM_FAULT]` is set. An
/// `ENROLL` whose broker is not stopped is refused, its root killed: the
/// status log says `HELPER-DISARM-FAIL` once, naming the slot and the
/// root, however many waits fail; a run launched then takes another slot.
/// Once the fault is cleared the waiter's next wait returns, the log says
/// `HELPER-DISARM-DONE`, the run is released, and the next run launched
/// takes its slot.
fn failing_disarm() {
    disarm_failing("faildis", FAULT_WAITS, "Input/output-error");
}

/// bn-1614 (finding 3 of bn-36lh's round-2 review): the same, with the
/// waiter's thread not made (bit 1 of `tcfg[T_DISARM_FAULT]`): the
/// refusal's disarm cannot ask for its wait, so its run is kept with no
/// ticket and its start tried again each turn. The status log says
/// `HELPER-DISARM-FAIL` once with the error (`EAGAIN`), a run launched then
/// takes another slot; once the thread can be made, the start's next try
/// makes it, the wait returns, `HELPER-DISARM-DONE` is said, and the next
/// run takes the slot.
fn unspawned_waiter() {
    disarm_failing("nowaiter", FAULT_SPAWNS, "Resource-temporarily-unavailable");
}

/// [`failing_disarm`] and [`unspawned_waiter`]: the hooked service with
/// `fault` set in `tcfg[T_DISARM_FAULT]` until the refused run has failed
/// for 800 ms; its FAIL line names `error`.
#[allow(clippy::too_many_lines, reason = "one scenario, step by step")]
fn disarm_failing(name: &str, fault: u64, error: &str) {
    let s = Setup::new(name);
    let _svc = start_as(&s, Some("hooked"));
    let _rcv = Receivers::new();
    let fr = Fx::new(name);
    let fb = Fx::new(&format!("{name}b"));
    let fc = Fx::new(&format!("{name}c"));
    tcfg_set(T_DISARM_FAULT, fault);
    let (root_r, _go_r) = fork_root(&fr, Act::Quiet, Widen::None);
    let root_fd_r = pidfd_open(root_r);
    let root_pidfs = pidfs_of(&root_fd_r);
    let doc = authorized(&fr, Permit::None, true);
    let (reply, broker) = enroll(&s, &fr, root_fd_r.as_raw_fd(), &doc, true, false);
    show(&format!("ENROLL with an unstopped broker: {reply}"));
    assert!(
        reply.starts_with("not ") && reply.contains("not-stopped"),
        "the unstopped broker refused: {reply}"
    );
    // SAFETY: kill of the test's own child.
    unsafe { libc::kill(root_r, libc::SIGKILL) };
    assert_eq!(
        reap(root_r, Duration::from_secs(10)),
        "signal 9",
        "R's root"
    );
    drop(root_fd_r);
    // Many turns and several of the waiter's tries (one each 100 ms).
    std::thread::sleep(Duration::from_millis(800));
    let failed = lines_of(&s, "HELPER-DISARM-FAIL ");
    show(&format!("with the waits failing: {failed:?}"));
    let lb = launch(&s, &fb, Act::Clean, Widen::None, Permit::None);
    assert!(lb.report.contains("reply=ok_"), "{}", lb.report);
    show(&format!("a run launched then: slot {}", lb.enrolled.slot));
    tcfg_set(T_DISARM_FAULT, 0);
    let done = await_line(&s, "HELPER-DISARM-DONE ", Duration::from_secs(5));
    show(&format!("with the fault cleared: {done:?}"));
    // The released slot is given back at the turn that reads it done.
    std::thread::sleep(Duration::from_millis(300));
    let lc = launch(&s, &fc, Act::Clean, Widen::None, Permit::None);
    assert!(lc.report.contains("reply=ok_"), "{}", lc.report);
    show(&format!("a run launched after: slot {}", lc.enrolled.slot));
    let (b_slot, c_slot) = (lb.enrolled.slot, lc.enrolled.slot);
    lb.finish_clean(&fb);
    lc.finish_clean(&fc);
    let stale_end = broker.map(Broker::end);
    show(&format!("the refused broker {stale_end:?}"));
    let named = format!("slot={} root_pidfs={root_pidfs} ", admission::FIRST_SLOT);
    assert!(
        failed.len() == 1
            && failed[0].contains(&named)
            && failed[0].contains(" error=")
            && failed[0].contains(error),
        "HELPER-DISARM-FAIL once for the refused run: {failed:?}"
    );
    assert_ne!(
        b_slot,
        admission::FIRST_SLOT,
        "a run took the slot whose disarm was failing"
    );
    assert!(
        done.len() == 1 && done[0].contains(&named),
        "HELPER-DISARM-DONE for the refused run: {done:?}"
    );
    assert_eq!(
        c_slot,
        admission::FIRST_SLOT,
        "the refused run's slot was not given back once its disarm was done"
    );
}
