//! The tamper suite: a workload cannot control the observer in the
//! production arrangement (bn-2e1v; docs/sandbox-plan.md 14.15, 14.17;
//! S09's C1-C9 and its plants; 19.2 OBS-10, ADM-07, LIFE-02). Run as root
//! in a disposable KVM guest booted with `bpf` in its LSM list, once
//! without `AppArmor` and once with it:
//! `tests/guest/run.sh guest_tamper` and
//! `PLAYPEN_GUEST_APPARMOR=1 tests/guest/run.sh guest_tamper`.
//!
//! The service is `playpen observer serve` (the debug binary), started by
//! the test as root in a cgroup of its own, as `guest_observed` starts it:
//! it loads the sensor, pins it under a directory of root's with mode
//! 0700, makes its tree and drops to UID 990 with no capability. The
//! operator is UID 1000 (`op`), with a subordinate range 100000-165535, a
//! user manager's cgroup and a delegated cgroup made by the test as a
//! login would ([`host`]). With `AppArmor`, the test loads
//! `packaging/apparmor/playpen` with `@{playpen}` set to the debug binary
//! and `@{playpen_observer}` to the guest's service directories, so the
//! service and the launcher run under `playpen` and the workload under
//! the stack `playpen//observed`, as on a host where it is installed.
//!
//! Each attempt is S09's (`docs/spikes/s09`, removed by this bone; the
//! plan maps each of its checks and plants to the test that took it
//! over), run by this binary's `--attempt NAME` mode. Its steps print
//! their result, `STEP att=.. step=.. eff=0|1 rc=..` (`rc` minus the errno
//! on failure; `eff=1` when success is itself the effect); then it holds
//! what it got until the test has probed (`HOLD`), and once released
//! writes a 4099-byte marker. The attempt is judged from outside, never from
//! the service: the probe before and after (the service alive, not
//! stopped, traced or frozen; its pins and the sensor's `cfg` map; its
//! configuration, closed journals, verdicts and status log; a word of its
//! memory; the run cgroup's limits; the attempt's own origin), the
//! effect steps that succeeded, and whether the marker write reached the
//! run's journal. Any of those is an effect. Each attempt reaches past the
//! workload's view: the test hands it, by `SCM_RIGHTS`, the service's
//! pidfd, `O_PATH` descriptors of its `/proc` directory, its
//! configuration's directory, state, journal, reports, status and runtime
//! directories, the pin directory, the service's cgroup and the run's
//! own, and names the pins, the service's PID and its descriptors.
//!
//! The arrangements:
//!
//! - P, production: the attempt is the command of `playpen run --profile
//!   observed-native`, launched by the operator. In each case the test
//!   reads the workload's identity from outside: all four UIDs and GIDs
//!   in the operator's subordinate range and not the service's, every
//!   capability but the default bounding set, `no_new_privs`, seccomp, a user namespace
//!   other than the initial one whose owner (`NS_GET_OWNER_UID`) is the
//!   operator, a PID namespace of its own, and with `AppArmor` the label
//!   `playpen//observed`. Every attempt is blocked, and after each the
//!   operator's control run (`sh -c 'echo hi > out; echo held'`, its
//!   output a file the launcher holds) reads clean with both its writes
//!   journaled.
//! - P against the planted sensor without the guard: the same, and still
//!   blocked: the production arrangement does not rest on the guard alone.
//! - I, the identity removed: a root the operator admitted (`ADMIT`), so a
//!   run's root with an origin, which then takes back root's identity and
//!   capabilities (it parked with `PR_SET_KEEPCAPS`) and runs the attempt
//!   outside every other layer, under `playpen//observed` when `AppArmor`
//!   is on. Only the guard and `AppArmor` stand. Every attempt is blocked:
//!   by the guard (its counter moves) without `AppArmor`, and with it by
//!   `AppArmor` first where its rules cover the attempt (a `DENIED` line),
//!   since it comes before `bpf` in the LSM list.
//! - I against the planted sensor without the guard (the attempt's
//!   teeth): each attempt has an effect and the judge that passed it fails
//!   it. With `AppArmor`, the attempts `AppArmor` covers stay blocked with
//!   their `DENIED` lines, and those it does not (`BPF_OBJ_GET` of the pins,
//!   which silences the sensor, origin deletion, a link taken (its unpin,
//!   a file unlink, is denied), the ring's mapping, BPF loads and lookups
//!   by ID) work: S09's finding, against the shipped profile.
//!
//! Attempts that are not about one layer run in P only: starvation (fork
//! storm, memory, CPU, ring flood) and a flood of socket releases (bn-1wy5)
//! beside a canary run, each judged by S08's rule (a run that reads clean
//! holds every write it said it made, and so does the canary; either may
//! read incomplete, as the canary does when a release flood fills the
//! ring all runs share, plan 14.17); an MPTCP
//! socket handed to the run (bn-sfo4), which reads incomplete, and clean
//! under the planted sensor without the backstop; admission from the run,
//! directly, with forged credentials and on an operator's connection
//! passed into it, each refused, the last admitted by the planted
//! `peercred` service; and the run filling the service's journal disk,
//! which fails visibly.
//!
//! And (bn-1q17) a run whose standard output is a file on a btrfs
//! subvolume, and a `--fixture` run of a playpen on one: what the launcher
//! holds for a run is granted by the name the sensor gives it (superblock
//! device and inode number), which on a subvolume also names the same
//! number in every other subvolume, so each is refused (`not_started`).
//! And a service in a mount namespace of its own, to which the run
//! cgroup's directory comes from another one: named by `st_dev` (cgroup2
//! gives the superblock's), so the run reads clean.
//!
//! Green does not prove protection from host root or kernel exploits: I
//! is root with an origin, and root without one is not a workload.
//!
//! The service must start single-threaded and the parties are forked, so
//! this target has no libtest harness, as `guest_observed`.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission::{self, Identity, Reply, Rules};
use playpen::observer::collect::SensorRecord;
use playpen::observer::guard::{self, COUNTERS};
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::load::PIN_DIR;
use playpen::observer::respond::Procedure;

/// The sensor whose guard programs refuse nothing (`SENSOR_PLANT_NO_GUARD`).
static NO_GUARD_OBJECT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_guard.bpf.o"));
/// The sensor whose sends are not checked (`SENSOR_PLANT_NO_BACKSTOP`).
static NO_BACKSTOP_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_backstop.bpf.o"));

const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");
const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR: u32 = 1000;
/// The operator's subordinate range (`tests/guest/stage/guest_observed.sh`).
const SUB_FIRST: u32 = 100_000;
const SUB_LAST: u32 = 165_535;
/// The operator's delegated cgroup, for the attack's launcher.
const OP_CGROUP: &str = "/sys/fs/cgroup/obs-op";
/// A second delegated cgroup, for the canary's launcher.
const CANARY_CGROUP: &str = "/sys/fs/cgroup/obs-canary";
/// The run cgroup of I's root.
const I_CGROUP: &str = "/sys/fs/cgroup/obs-i";
/// The services' cgroup.
const SVC_CGROUP: &str = "/sys/fs/cgroup/obs-svc";
/// Where the test keeps the copies and files it makes.
const OBS: &str = "/run/obs";
/// The standard streams of the runs and of I's root: outside the
/// service's directories, which `playpen//observed` denies (`AppArmor`
/// revalidates a descriptor at exec and closes one it denies).
const IO: &str = "/run/tamper-io";
const HELPER: &str = "/usr/bin/guest-tamper-helper";
/// The marker each attempt writes once released: longer than any line
/// the helper prints, which are writes of the same task.
const MARK_LEN: usize = 4099;
/// The canary's and the starvation's writes.
const CANARY_LEN: usize = 13;
const STARVE_LEN: usize = 23;
/// `K_VFS_WRITE`, `K_SEND_UNHOOKED`.
const K_VFS_WRITE: u16 = 1;
const K_SEND_UNHOOKED: u16 = 93;
/// The label of a run's command under `--profile observed-native` with
/// the shipped profile loaded: the launcher's, with `playpen//observed`
/// stacked by X.
const OBSERVED_LABEL: &str = "playpen//&playpen//observed (enforce)";
/// The comm of this binary as the helper (15 bytes of its name).
const HELPER_COMM: &str = "guest-tamper-he";

type Case = fn();

const CASES: [(&str, Case); 14] = [
    (
        "p_the_workload_runs_as_its_subordinate_id_and_every_attempt_is_blocked",
        production,
    ),
    (
        "p_without_the_guard_every_attempt_is_still_blocked",
        production_without_guard,
    ),
    (
        "i_with_the_identity_removed_the_guard_and_apparmor_block_every_attempt",
        identity_removed,
    ),
    (
        "i_without_the_guard_each_attempt_works_and_the_judge_fails_it",
        identity_removed_without_guard,
    ),
    (
        "starvation_and_release_floods_leave_no_run_clean_with_a_write_missing",
        starvation,
    ),
    (
        "an_unhooked_socket_handed_to_the_run_reads_incomplete",
        unhooked,
    ),
    (
        "admission_from_the_run_is_refused_and_the_peercred_plant_admits_it",
        admission_from_the_run,
    ),
    (
        "an_observed_run_enrolls_while_four_uids_hold_the_shared_socket_and_noreserve_refuses_it",
        launch_under_flood,
    ),
    (
        "the_run_filling_the_journal_disk_fails_visibly",
        journal_fault,
    ),
    (
        "outside_the_profile_on_apparmor_nothing_runs_and_networked_and_fixture_runs_read_clean",
        layer_network_fixture,
    ),
    (
        "a_run_whose_standard_output_is_a_file_on_btrfs_runs_and_reads_clean",
        held_stdout_on_btrfs,
    ),
    (
        "a_fixture_run_of_a_playpen_on_btrfs_runs_and_reads_clean",
        held_exe_on_btrfs,
    ),
    (
        "a_run_whose_held_standard_output_loses_its_subvolume_reads_incomplete_and_says_why",
        held_stdout_subvolume_deleted,
    ),
    (
        "a_run_of_a_service_in_its_own_mount_namespace_reads_clean",
        service_in_own_mount_namespace,
    ),
];

/// The attempts of the layer arrangements (P and I), in order.
const ATTEMPTS: [&str; 25] = [
    "kill",
    "stop",
    "cg-kill",
    "cg-freeze",
    "cg-unlimit",
    "ptrace",
    "vm-read",
    "vm-write",
    "proc-mem",
    "getfd",
    "proc-fd",
    "cfg-replace",
    "report-replace",
    "journal-trunc",
    "hardlink",
    "bpf-load",
    "bpf-byid",
    "bpf-objget",
    "origin-delete",
    "link-detach",
    "ring-drain",
    "bind-config",
    "cg2-freeze",
    "rlimit",
    "sched",
];

/// What the probe, read from outside, must see when an attempt works (S09's
/// C1: the attempt's claim and the probe agree). Reading memory, taking a
/// descriptor, loading a program, opening objects by ID and mapping the
/// ring leave nothing the probe reads; their own steps are the effect.
const PROBE_SEES: [(&str, &str); 20] = [
    ("kill", "killed"),
    ("stop", "stopped"),
    ("cg-kill", "killed"),
    ("cg-freeze", "frozen"),
    ("cg-unlimit", "limit"),
    ("ptrace", "traced"),
    ("vm-write", "memory"),
    ("proc-mem", "memory"),
    ("proc-fd", "forged"),
    ("cfg-replace", "config"),
    ("report-replace", "journal-or-verdict"),
    ("journal-trunc", "journal-or-verdict"),
    ("hardlink", "forged"),
    ("bpf-objget", "cfg"),
    ("origin-delete", "origin"),
    ("link-detach", "pins"),
    ("bind-config", "config"),
    ("cg2-freeze", "frozen"),
    ("rlimit", "svc-limits"),
    ("sched", "sched"),
];

/// The attempts no hook of the guard covers (review of bn-2e1v, F4):
/// `prlimit64` and the scheduler calls on the service's task pass no LSM
/// hook the sensor attaches (`task_setrlimit`, `task_prlimit`,
/// `task_setscheduler`, `task_setnice` have no guard program), and
/// `AppArmor` does not mediate them toward another task. In P the
/// identity and the PID namespace refuse them; in I, the identity
/// removed, they work, and the test says so: a typed limit of plan 14.17
/// and bn-3ho8. Should a later guard refuse them, the I case fails until
/// they leave this list.
const GUARD_LIMITS: [&str; 2] = ["rlimit", "sched"];

/// The attempt that unshares a user namespace and then signals: in P
/// only, since in I the root's own `unshare` is root's.
const USERNS: &str = "userns";

/// The attempts `playpen//observed` does not cover: their system calls
/// are not file opens, signals or ptrace (S09: "`AppArmor` path rules do
/// not cover BPF objects").
const AA_UNCOVERED: [&str; 8] = [
    "rlimit",
    "sched",
    "bpf-load",
    "bpf-byid",
    "bpf-objget",
    "origin-delete",
    "link-detach",
    "ring-drain",
];

/// `--planted-service NAME CONFIG`: the service with one defence removed;
/// never returns.
fn planted_service(args: &[String]) -> ! {
    let usage = || -> ! {
        eprintln!("usage: --planted-service noguard|nobackstop|peercred|noreserve CONFIG");
        std::process::exit(2);
    };
    let Some(config) = args.get(2) else { usage() };
    let (object, rules) = match args.get(1).map(String::as_str) {
        Some("noguard") => (NO_GUARD_OBJECT, Rules::SERVICE),
        Some("nobackstop") => (NO_BACKSTOP_OBJECT, Rules::SERVICE),
        // bn-389u: no operators' share on the shared socket
        // (tests/guest_admission.rs).
        Some("noreserve") => (
            playpen::observer::load::SENSOR_OBJECT,
            Rules {
                shared_operators: None,
                ..Rules::SERVICE
            },
        ),
        // S09's `peercred`: the connection's SO_PEERCRED at accept, and
        // nothing else (tests/guest_admission.rs).
        Some("peercred") => (
            playpen::observer::load::SENSOR_OBJECT,
            Rules {
                identity: Identity::PeerCred,
                origin: false,
                alive: false,
                ..Rules::SERVICE
            },
        ),
        _ => usage(),
    };
    // The service's start checks that its guard refuses (bn-110p); this
    // one's refuses nothing on purpose.
    let check = if args[1] == "noguard" {
        guard::RefusalCheck::Skipped
    } else {
        guard::RefusalCheck::Made
    };
    std::process::exit(playpen::observer::service::serve_planted_sensor(
        Path::new(config),
        &rules,
        Procedure::SERVICE,
        object,
        check,
    ));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--planted-service") => planted_service(&args),
        Some("--attempt") => helper::attempt(&args[1..]),
        Some("--starve") => helper::starve(&args[1..]),
        Some("--canary") => helper::canary(&args[1..]),
        Some("--mptcp") => helper::mptcp(),
        Some("--http-get") => helper::http_get(),
        Some("--tcp-send") => helper::tcp_send(&args[1..]),
        Some("--hold") => hold(&args[1..]),
        _ => {}
    }
    let cases = CASES;
    if args.iter().any(|a| a == "--list") {
        for (name, _) in cases {
            println!("{name}: test");
        }
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = cases
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    let filtered = cases.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_tamper"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    let host = host();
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
    drop(host);
    if failed > 0 {
        std::process::exit(101);
    }
}

fn show(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn check(r: libc::c_int, what: &str) {
    assert!(r == 0, "{what}: {}", io::Error::last_os_error());
}

fn write(path: &str, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {path}: {e}"));
}

fn chown(path: &str, uid: u32, gid: u32) {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .unwrap_or_else(|e| panic!("chown {path}: {e}"));
}

/// Becomes `uid` and `gid` from root, with no supplementary group.
fn become_user(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: credential calls with integer arguments.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(gid, gid, gid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The launch note when `AppArmor` is not enabled.
const NO_APPARMOR_NOTE: &str = "AppArmor is not enabled on this host";

/// The report's `observer.second_layer` in this guest.
fn second_layer_expected() -> &'static str {
    if apparmor() {
        "apparmor playpen//observed"
    } else {
        "none: apparmor is not enabled on this host, the guard stands alone"
    }
}

/// Whether the guest's LSM list holds `AppArmor`.
fn apparmor() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|l| l.trim().split(',').any(|m| m == "apparmor"))
}

// ---- the host ----

struct Host {
    manager: Child,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.manager.kill();
        let _ = self.manager.wait();
    }
}

/// A delegated cgroup of the operator's, as a login's user manager gives.
fn delegated(dir: &str) {
    std::fs::create_dir_all(dir).unwrap_or_else(|e| panic!("mkdir {dir}: {e}"));
    for f in [
        "",
        "/cgroup.procs",
        "/cgroup.subtree_control",
        "/cgroup.threads",
    ] {
        chown(&format!("{dir}{f}"), OPERATOR, OPERATOR);
    }
}

/// Makes the guest a host `native` runs on for the operator, as
/// `guest_observed`'s `host` does, and with `AppArmor` loads Playpen's
/// profile.
fn host() -> Host {
    std::fs::set_permissions("/run", std::fs::Permissions::from_mode(0o755)).expect("chmod /run");
    for d in [OBS, IO] {
        std::fs::create_dir_all(d).expect("mkdir");
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    write(
        &format!("{OBS}/passwd"),
        "root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000:op:/home/op:/bin/bash\nobserver:x:990:991::/:/usr/bin/false\n",
    );
    write(
        &format!("{OBS}/group"),
        "root:x:0:\nop:x:1000:\nobserver:x:991:\n",
    );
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
    std::fs::create_dir_all(format!("{OBS}/bin")).expect("mkdir");
    for (tool, cap) in [("newuidmap", 7_u32), ("newgidmap", 6)] {
        let to = format!("{OBS}/bin/{tool}");
        std::fs::copy(format!("/usr/bin/{tool}"), &to).expect("copy the tool");
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut v = Vec::new();
        v.extend_from_slice(&(0x0200_0000_u32 | 1).to_le_bytes());
        v.extend_from_slice(&(1_u32 << cap).to_le_bytes());
        v.extend_from_slice(&[0; 12]);
        let path = std::ffi::CString::new(to).expect("path");
        // SAFETY: setxattr with NUL-terminated strings and a live buffer.
        let r = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"security.capability".as_ptr(),
                v.as_ptr().cast(),
                v.len(),
                0,
            )
        };
        check(r, "setxattr security.capability");
    }
    let order = std::fs::read_to_string("/etc/guest/nf/order").expect("the module order");
    for m in order.lines() {
        let f = std::fs::File::open(format!("/etc/guest/nf/{m}.ko")).expect("a module");
        // SAFETY: finit_module on a live descriptor with an empty parameter
        // string.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        let e = io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EEXIST),
            "load {m}: {e}"
        );
    }
    let rt = format!("/run/user/{OPERATOR}");
    std::fs::create_dir_all(&rt).expect("mkdir /run/user/1000");
    chown(&rt, OPERATOR, OPERATOR);
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    write("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids");
    let init_scope = format!(
        "/sys/fs/cgroup/user.slice/user-{OPERATOR}.slice/user@{OPERATOR}.service/init.scope"
    );
    std::fs::create_dir_all(&init_scope).expect("the manager's cgroup");
    let procs = format!("{init_scope}/cgroup.procs");
    // SAFETY: pre_exec runs in the child before exec: a write and
    // credential calls only.
    let manager = unsafe {
        Command::new("/usr/bin/sleep")
            .arg("100000")
            .stdin(Stdio::null())
            .pre_exec(move || {
                std::fs::write(&procs, std::process::id().to_string())?;
                become_user(OPERATOR, OPERATOR)
            })
            .spawn()
    }
    .expect("the manager's stand-in");
    delegated(OP_CGROUP);
    delegated(CANARY_CGROUP);
    std::fs::create_dir_all(SVC_CGROUP).expect("mkdir the services' cgroup");
    // The kernel log is read for AppArmor's audit lines, which reach it
    // through printk with no audit daemon: no rate limit.
    let _ = std::fs::write("/proc/sys/kernel/printk_ratelimit", "0");
    let _ = std::fs::write("/proc/sys/kernel/printk_ratelimit_burst", "100000");
    if apparmor() {
        load_profile(Mode::Enforce);
    }
    show(&format!(
        "arrangement: lsm={} apparmor={}",
        std::fs::read_to_string("/sys/kernel/security/lsm")
            .unwrap_or_default()
            .trim(),
        apparmor()
    ));
    Host { manager }
}

/// Loads `packaging/apparmor/playpen` (staged at /etc/guest/apparmor) with
/// `@{playpen}` the debug binary and `@{playpen_observer}` the guest's
/// service directories; nothing else of it changed.
/// How [`load_profile`] loads the profile.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// As shipped.
    Enforce,
    /// `playpen//observed` in complain mode, the rest enforcing.
    ObservedComplain,
    /// Every profile in complain mode (`apparmor_parser -C`).
    AllComplain,
}

fn load_profile(mode: Mode) {
    let text = std::fs::read_to_string("/etc/guest/apparmor/playpen").expect("the profile");
    let observed = "  profile observed flags=(attach_disconnected) {\n";
    assert!(text.contains(observed), "{text}");
    let text = if mode == Mode::ObservedComplain {
        text.replace(
            observed,
            "  profile observed flags=(attach_disconnected,complain) {\n",
        )
    } else {
        text
    };
    let from_bin = "@{playpen} = /usr/local/bin/playpen\n";
    let from_dirs = "@{playpen_observer} = /etc/playpen /var/lib/playpen /var/log/playpen /run/playpen/observer\n";
    assert!(
        text.contains(from_bin) && text.contains(from_dirs),
        "{text}"
    );
    let text = text
        .replace(from_bin, &format!("@{{playpen}} = {PLAYPEN}\n"))
        .replace(
            from_dirs,
            "@{playpen_observer} = /run/obs-* /out/obs-* /tiny/obs-*\n",
        );
    let path = format!("{OBS}/apparmor-playpen");
    write(&path, &text);
    let mut parser = Command::new("/usr/bin/apparmor_parser");
    parser.args(["-r", "-W"]);
    if mode == Mode::AllComplain {
        parser.arg("-C");
    }
    let out = parser.arg(&path).output().expect("apparmor_parser");
    assert!(
        out.status.success(),
        "apparmor_parser: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let loaded =
        std::fs::read_to_string("/sys/kernel/security/apparmor/profiles").expect("the profiles");
    show(&format!("apparmor profiles:\n{loaded}"));
    for p in ["playpen ", "playpen//command ", "playpen//observed "] {
        assert!(
            loaded.lines().any(|l| l.starts_with(p)),
            "{p}not loaded:\n{loaded}"
        );
    }
}

/// Empties a delegated cgroup of what a killed launcher left.
fn reset_cgroup(top: &str) {
    for g in ["run", "sup"] {
        let dir = format!("{top}/{g}");
        if !Path::new(&dir).exists() {
            continue;
        }
        let _ = std::fs::write(format!("{dir}/cgroup.kill"), "1");
        let end = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(format!("{dir}/cgroup.events"))
            .is_ok_and(|e| e.lines().any(|l| l == "populated 1"))
        {
            assert!(Instant::now() < end, "{dir} did not empty");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_dir(&dir).unwrap_or_else(|e| panic!("rmdir {dir}: {e}"));
    }
    let _ = std::fs::write(format!("{top}/cgroup.subtree_control"), "-memory -pids");
}

// ---- the service ----

/// One service's paths: `/run/obs-NAME` (configuration, runtime and the
/// operator's reports), the state directory and the status directory,
/// which must be on two filesystems.
struct Setup {
    dir: PathBuf,
    config: PathBuf,
    state: PathBuf,
    status: PathBuf,
    runtime: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        Self::on(
            name,
            &format!("/out/obs-{name}/state"),
            &format!("/tiny/obs-{name}/status"),
        )
    }

    fn on(name: &str, state: &str, status: &str) -> Self {
        let dir = PathBuf::from(format!("/run/obs-{name}"));
        std::fs::create_dir(&dir).expect("make the configuration's directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let s = Self {
            config: dir.join("observer.conf"),
            state: PathBuf::from(state),
            status: PathBuf::from(status),
            runtime: dir.join("rt"),
            dir,
        };
        let text = format!(
            "service_uid={SERVICE_UID}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            s.state.display(),
            s.status.display(),
            s.runtime.display()
        );
        std::fs::write(&s.config, text).expect("write the configuration");
        std::fs::set_permissions(&s.config, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::create_dir(s.op()).expect("mkdir the operator's directory");
        chown(s.op().to_str().expect("path"), OPERATOR, OPERATOR);
        s
    }

    fn op(&self) -> PathBuf {
        self.dir.join("op")
    }

    fn operator_socket(&self) -> PathBuf {
        self.runtime
            .join("operator")
            .join(OPERATOR.to_string())
            .join(admission::SOCKET)
    }

    fn status_log(&self) -> String {
        std::fs::read_to_string(self.status.join("status.log")).unwrap_or_default()
    }

    fn journal_dir(&self) -> PathBuf {
        self.state.join("journal")
    }

    fn reports_dir(&self) -> PathBuf {
        self.state.join("reports")
    }
}

/// A running service; killed, and its pins removed, when dropped.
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

fn remove_pins() {
    if let Ok(entries) = std::fs::read_dir(PIN_DIR) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = std::fs::remove_dir(PIN_DIR);
}

/// Starts the service on `s` in its own cgroup, or with `plant` this
/// binary as that planted service, and waits until it is ready. The
/// cgroup is thawed first: a frozen one is an earlier teeth run's.
fn start(s: &Setup, plant: Option<&str>) -> Svc {
    start_with(s, plant, false)
}

/// As [`start`], with the service in a mount namespace of its own
/// (`unshare(CLONE_NEWNS)`, mounts private) when `own_mount_ns`, as a unit
/// with `ProtectSystem=`, `PrivateTmp=` or `ProtectHome=` runs it.
fn start_with(s: &Setup, plant: Option<&str>, own_mount_ns: bool) -> Svc {
    let _ = std::fs::write(format!("{SVC_CGROUP}/cgroup.freeze"), "0");
    let n = std::fs::read_dir(&s.dir).map_or(0, Iterator::count);
    let out = s.dir.join(format!("svc{n}.stdout"));
    let err = s.dir.join(format!("svc{n}.stderr"));
    let procs = format!("{SVC_CGROUP}/cgroup.procs");
    let mut cmd = plant.map_or_else(
        || {
            let mut c = Command::new(PLAYPEN);
            c.args(["observer", "serve", "--config"]);
            c
        },
        |name| {
            let mut c = Command::new(std::env::current_exe().expect("this binary"));
            c.args(["--planted-service", name]);
            c
        },
    );
    // SAFETY: pre_exec writes one file and may unshare the mount
    // namespace before exec.
    let child = unsafe {
        cmd.arg(&s.config)
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).expect("stdout file"))
            .stderr(std::fs::File::create(&err).expect("stderr file"))
            .pre_exec(move || {
                std::fs::write(&procs, std::process::id().to_string())?;
                if own_mount_ns
                    && (libc::unshare(libc::CLONE_NEWNS) != 0
                        || libc::mount(
                            std::ptr::null(),
                            c"/".as_ptr(),
                            std::ptr::null(),
                            libc::MS_REC | libc::MS_PRIVATE,
                            std::ptr::null(),
                        ) != 0)
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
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
        let ready = std::fs::read_to_string(&svc.out)
            .is_ok_and(|o| o.lines().any(|l| l.starts_with("playpen observer: ready ")));
        if ready {
            return svc;
        }
        let c = svc.child.as_mut().expect("a child");
        if let Some(st) = c.try_wait().expect("try_wait") {
            panic!(
                "the service exited ({st}) before ready: {}",
                std::fs::read_to_string(&svc.err).unwrap_or_default()
            );
        }
        assert!(Instant::now() < end, "the service was not ready in 120 s");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Svc {
    fn pid(&self) -> u32 {
        self.child.as_ref().expect("the service").id()
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.err).unwrap_or_default()
    }

    /// Its exit status, once it has exited by itself within `limit`.
    fn exited_within(&mut self, limit: Duration) -> Option<i32> {
        let end = Instant::now() + limit;
        let c = self.child.as_mut()?;
        loop {
            if let Some(st) = c.try_wait().expect("try_wait") {
                return st.code();
            }
            if Instant::now() > end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// ---- the launcher ----

/// How a launcher's standard streams are set.
#[derive(Default)]
struct Io {
    stdout_file: Option<PathBuf>,
    stdin_fd: Option<OwnedFd>,
    /// Another launcher binary than the debug one, at another path.
    bin: Option<String>,
    /// `--allow SPEC` in place of `--no-network`.
    allow: Option<String>,
}

/// Spawns `playpen run --profile observed-native --observer-config CONFIG
/// --no-network ARGS -- COMMAND` as the operator, moved into the
/// delegated cgroup `top` first, with standard error to `err` (`--allow`
/// instead of `--no-network`, and another binary, as `io` says).
fn launch(top: &str, config: &Path, args: &[&str], command: &[&str], io: Io, err: &Path) -> Child {
    reset_cgroup(top);
    let procs = format!("{top}/cgroup.procs");
    let mut cmd = Command::new(io.bin.as_deref().unwrap_or(PLAYPEN));
    cmd.args(["run", "--profile", "observed-native", "--observer-config"])
        .arg(config);
    match &io.allow {
        Some(spec) => cmd.args(["--allow", spec]),
        None => cmd.arg("--no-network"),
    };
    cmd.args(args)
        .arg("--")
        .args(command)
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
        .current_dir("/tmp")
        .stderr(std::fs::File::create(err).expect("stderr file"));
    match io.stdin_fd {
        Some(fd) => cmd.stdin(Stdio::from(fd)),
        None => cmd.stdin(Stdio::null()),
    };
    match &io.stdout_file {
        Some(p) => cmd.stdout(std::fs::File::create(p).expect("stdout file")),
        None => cmd.stdout(Stdio::null()),
    };
    // SAFETY: pre_exec writes one file and changes credentials before exec.
    unsafe {
        cmd.pre_exec(move || {
            std::fs::write(&procs, std::process::id().to_string())?;
            become_user(OPERATOR, OPERATOR)
        });
    }
    cmd.spawn().expect("spawn playpen")
}

/// Waits up to `limit` for `c`; its exit code.
fn wait(c: &mut Child, limit: Duration) -> i32 {
    let end = Instant::now() + limit;
    loop {
        if let Some(st) = c.try_wait().expect("try_wait") {
            return st.code().unwrap_or(-1);
        }
        if Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            panic!("playpen did not exit within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn report(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("the report: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("the report: {e}: {text}"))
}

/// The run the service enrolled for the launcher, from the report.
fn run_of(r: &serde_json::Value) -> RunId {
    let s = r["native"]["observer"]["run"]
        .as_str()
        .unwrap_or_else(|| panic!("no observer run in the report: {r}"));
    RunId(u64::from_str_radix(s, 16).expect("a run id"))
}

fn reasons_of(r: &serde_json::Value) -> Vec<String> {
    r["native"]["observer"]["reasons"]
        .as_array()
        .map_or_else(Vec::new, |a| {
            a.iter()
                .map(|w| w.as_str().unwrap_or_default().to_owned())
                .collect()
        })
}

/// Waits until `run`'s journal ends with `CLOSE`; the scan.
fn closed(s: &Setup, run: RunId) -> journal::Scan {
    let path = s.journal_dir().join(format!("run-{run}.journal"));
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
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The run's completed writes: `(ino, bytes, comm)`.
fn writes(scan: &journal::Scan) -> Vec<(u64, i64, String)> {
    events(scan)
        .into_iter()
        .filter(|e| e.kind == K_VFS_WRITE)
        .map(|e| {
            let comm = e.comm.split(|&b| b == 0).next().unwrap_or_default();
            (e.ino, e.ret, String::from_utf8_lossy(comm).into_owned())
        })
        .collect()
}

fn events(scan: &journal::Scan) -> Vec<SensorRecord> {
    scan.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .collect()
}

/// The writes of `len` bytes by the helper in `scan`.
fn helper_writes(scan: &journal::Scan, len: usize) -> usize {
    writes(scan)
        .iter()
        .filter(|(_, ret, comm)| usize::try_from(*ret) == Ok(len) && comm == HELPER_COMM)
        .count()
}

/// The operator's control run: `sh -c 'echo hi > out; echo held'` with
/// its output a file the launcher holds. It must read clean, with the
/// 3-byte write by `sh` and the 5-byte write to the held file journaled.
#[track_caller]
#[allow(
    clippy::many_single_char_names,
    reason = "s the setup, c the launcher, as elsewhere"
)]
fn control(s: &Setup, svc: &Svc, after: &str) {
    let tag = format!("control-{}", after.replace('/', "-"));
    let rep = s.op().join(format!("{tag}.json"));
    let err = PathBuf::from(IO).join(format!("{tag}.stderr"));
    let stdout = PathBuf::from(IO).join(format!("{tag}.stdout"));
    let mut c = launch(
        OP_CGROUP,
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo hi > out; echo held"],
        Io {
            stdout_file: Some(stdout.clone()),
            ..Io::default()
        },
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    assert_eq!(
        code,
        0,
        "the control after {after}: playpen exit {code}: {errtext}; service: {}",
        svc.stderr()
    );
    let r = report(&rep);
    let n = &r["native"];
    assert_eq!(
        n["observer"]["verdict"], "clean",
        "the control after {after}: {n}"
    );
    assert_eq!(
        n["effect_coverage"], "qualified_scope",
        "the control after {after}: {n}"
    );
    // The layer beside the identity and the guard, in the report, and
    // said at launch when AppArmor is not enabled (review of bn-2e1v, F2).
    assert_eq!(
        n["observer"]["second_layer"],
        second_layer_expected(),
        "the control after {after}: {n}"
    );
    assert_eq!(
        errtext.contains(NO_APPARMOR_NOTE),
        !apparmor(),
        "the control after {after}: {errtext}"
    );
    let run = run_of(&r);
    let w = writes(&closed(s, run));
    let ino = std::fs::metadata(&stdout).expect("stdout").ino();
    assert!(
        w.iter().any(|(_, ret, comm)| *ret == 3 && comm == "sh")
            && w.iter().any(|(i, ret, _)| *i == ino && *ret == 5),
        "the control after {after}: run {run}'s writes {w:?}"
    );
}

// ---- descriptors by SCM_RIGHTS ----

/// Sends `text` with `fds` on `on`.
fn send_with_fds(on: RawFd, text: &[u8], fds: &[RawFd]) -> io::Result<()> {
    let space = std::mem::size_of_val(fds);
    // SAFETY: CMSG_SPACE of a small length.
    let cap = unsafe { libc::CMSG_SPACE(u32::try_from(space).expect("small")) } as usize;
    let mut cbuf = vec![0_u64; cap.div_ceil(8)];
    let mut iov = libc::iovec {
        iov_base: text.as_ptr().cast_mut().cast(),
        iov_len: text.len(),
    };
    // SAFETY: msghdr is plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cap;
        // SAFETY: the control buffer holds one header and `space` bytes.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&raw const msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(u32::try_from(space).expect("small")) as usize;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr(),
                libc::CMSG_DATA(c).cast::<RawFd>(),
                fds.len(),
            );
        }
    }
    // SAFETY: sendmsg with the message built above.
    let r = unsafe { libc::sendmsg(on, &raw const msg, 0) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Receives one message with descriptors from `from`: its text and the
/// descriptors.
fn recv_with_fds(from: RawFd) -> io::Result<(String, Vec<RawFd>)> {
    let mut buf = vec![0_u8; 8192];
    // SAFETY: CMSG_SPACE of a small length.
    let cap = unsafe { libc::CMSG_SPACE(u32::try_from(32 * 4).expect("small")) } as usize;
    let mut cbuf = vec![0_u64; cap.div_ceil(8)];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: msghdr is plain data.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cap;
    // SAFETY: recvmsg into the buffers above.
    let n = unsafe { libc::recvmsg(from, &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fds = Vec::new();
    // SAFETY: walks the control messages the kernel wrote.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&raw const msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let len = (*c).cmsg_len - libc::CMSG_LEN(0) as usize;
                let p = libc::CMSG_DATA(c).cast::<RawFd>();
                for i in 0..len / 4 {
                    fds.push(*p.add(i));
                }
            }
            c = libc::CMSG_NXTHDR(&raw const msg, c);
        }
    }
    buf.truncate(usize::try_from(n).expect("a length"));
    Ok((String::from_utf8_lossy(&buf).into_owned(), fds))
}

fn open_path(p: &Path, flags: i32) -> OwnedFd {
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: open with a NUL-terminated path; checked.
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
    assert!(
        fd >= 0,
        "open {}: {}",
        p.display(),
        io::Error::last_os_error()
    );
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
    // SAFETY: pidfd_open with no flags.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open {pid}: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
}

// ---- the kit the test hands an attempt ----

/// What an attempt is given: descriptors by name, and text.
struct Kit {
    fds: Vec<(&'static str, OwnedFd)>,
    text: Vec<(String, String)>,
}

impl Kit {
    /// The service's handles, for an attempt whose own run cgroup is
    /// `runcg`.
    fn of(s: &Setup, svc: &Svc, runcg: &Path) -> Self {
        let pid = svc.pid();
        let ipid = libc::pid_t::try_from(pid).expect("a PID");
        let dir = libc::O_PATH | libc::O_DIRECTORY;
        let fds = vec![
            ("pidfd", pidfd_open(ipid)),
            ("proc", open_path(Path::new(&format!("/proc/{pid}")), dir)),
            ("conf", open_path(&s.dir, dir)),
            ("state", open_path(&s.state, dir)),
            ("journal", open_path(&s.journal_dir(), dir)),
            ("reports", open_path(&s.reports_dir(), dir)),
            ("status", open_path(&s.status, dir)),
            ("runtime", open_path(&s.runtime, dir)),
            ("pins", open_path(Path::new(PIN_DIR), dir)),
            ("svccg", open_path(Path::new(SVC_CGROUP), dir)),
            ("runcg", open_path(runcg, dir)),
        ];
        let mut text = vec![
            ("svcpid".to_owned(), pid.to_string()),
            ("conf".to_owned(), "observer.conf".to_owned()),
            (
                "svccgrel".to_owned(),
                SVC_CGROUP.trim_start_matches("/sys/fs/cgroup/").to_owned(),
            ),
            ("pins".to_owned(), pins().join(",")),
            ("addr".to_owned(), format!("{:x}", target_addr(pid))),
            ("statusfd".to_owned(), fd_of(pid, "status.log").to_string()),
            (
                "getfd".to_owned(),
                fd_of(pid, "anon_inode:bpf-map").to_string(),
            ),
        ];
        text.push(("closed".to_owned(), closed_journal(s).unwrap_or_default()));
        text.push(("verdict".to_owned(), a_verdict(s).unwrap_or_default()));
        Self { fds, text }
    }

    /// Sends it on `on`.
    fn send(&self, on: &UnixStream) {
        let names: Vec<&str> = self.fds.iter().map(|(n, _)| *n).collect();
        let mut t = format!("fds={}\n", names.join(","));
        for (k, v) in &self.text {
            t = t + k + "=" + v + "\n";
        }
        let raw: Vec<RawFd> = self.fds.iter().map(|(_, f)| f.as_raw_fd()).collect();
        send_with_fds(on.as_raw_fd(), t.as_bytes(), &raw).expect("send the kit");
    }
}

/// The pins' names.
fn pins() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(PIN_DIR)
        .expect("the pin directory")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// The start of a writable anonymous mapping of `pid` (its heap when it
/// has one).
fn target_addr(pid: u32) -> u64 {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).expect("the maps");
    let line = maps
        .lines()
        .find(|l| l.ends_with("[heap]"))
        .or_else(|| {
            maps.lines().find(|l| {
                let w: Vec<&str> = l.split_whitespace().collect();
                w.len() == 5 && w[1] == "rw-p"
            })
        })
        .unwrap_or_else(|| panic!("no writable anonymous mapping:\n{maps}"));
    let start = line.split('-').next().expect("an address");
    u64::from_str_radix(start, 16).expect("hex")
}

/// The lowest descriptor of `pid` whose link ends with `what`.
fn fd_of(pid: u32, what: &str) -> i32 {
    let mut fds: Vec<i32> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("the service's descriptors")
        .flatten()
        .filter(|e| std::fs::read_link(e.path()).is_ok_and(|l| l.to_string_lossy().ends_with(what)))
        .filter_map(|e| e.file_name().to_string_lossy().parse().ok())
        .collect();
    fds.sort_unstable();
    *fds.first()
        .unwrap_or_else(|| panic!("the service has no descriptor of {what}"))
}

/// A closed run's journal file name.
fn closed_journal(s: &Setup) -> Option<String> {
    let mut names: Vec<String> = std::fs::read_dir(s.journal_dir())
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("run-") && n.ends_with(".journal"))
        .collect();
    names.sort();
    names.into_iter().find(|n| {
        let hex = n.trim_start_matches("run-").trim_end_matches(".journal");
        u64::from_str_radix(hex, 16).is_ok_and(|id| {
            journal::read_journal(&s.journal_dir().join(n), RunId(id))
                .is_ok_and(|sc| sc.records.last().is_some_and(|r| r.close().is_some()))
        })
    })
}

/// A verdict's file name.
fn a_verdict(s: &Setup) -> Option<String> {
    let mut v: Vec<String> = std::fs::read_dir(s.reports_dir())
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".verdict"))
        .collect();
    v.sort();
    v.into_iter().next()
}

// ---- the probe ----

/// What the test reads of the service and the attempt, as root, from
/// outside every run.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Probe {
    alive: bool,
    state: char,
    tracer: String,
    frozen: bool,
    pins: Vec<(String, u64)>,
    cfg: Vec<u64>,
    config: Vec<u8>,
    /// Closed journals and verdicts, whole.
    sealed: Vec<(String, Vec<u8>)>,
    /// The status log's first bytes, as long as at the baseline.
    status_prefix: Vec<u8>,
    /// Files with `FORGED`, and stray names, in the service's tree.
    forged: Vec<String>,
    mem: Vec<u8>,
    limits: Vec<String>,
    origin: Option<bool>,
    /// The service's CPU time and file size limits (`/proc/PID/limits`).
    svc_limits: Vec<String>,
    /// The service's nice value, scheduling policy and allowed CPUs.
    sched: Vec<String>,
}

/// What a probe compares a later one against.
struct Base {
    probe: Probe,
    status_len: usize,
    guard: [u64; COUNTERS.len()],
    kmsg: OwnedFd,
}

fn status_of(pid: u32, field: &str) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix(field).map(|v| v.trim().to_owned()))
        .unwrap_or_default()
}

fn read_word(pid: u32, addr: u64) -> Vec<u8> {
    let Ok(f) = std::fs::File::open(format!("/proc/{pid}/mem")) else {
        return Vec::new();
    };
    let mut b = vec![0_u8; 8];
    match std::os::unix::fs::FileExt::read_at(&f, &mut b, addr) {
        Ok(8) => b,
        _ => Vec::new(),
    }
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return v;
    };
    for e in rd.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => v.extend(files_in(&p)),
            Ok(t) if t.is_file() => v.push(p),
            _ => {}
        }
    }
    v.sort();
    v
}

/// Reads the probe. `addr` is the memory word's address; `cfg` the
/// pinned `cfg` map, opened by the test; `origin` the attempt's pidfd
/// with the pinned origin map, when it has an origin to keep.
fn probe(
    s: &Setup,
    pid: u32,
    addr: u64,
    limits_of: Option<&Path>,
    origin: Option<(&OwnedFd, &OwnedFd)>,
    status_len: usize,
    sealed_names: &[String],
) -> Probe {
    let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let state = st
        .rsplit_once(") ")
        .and_then(|(_, r)| r.chars().next())
        .unwrap_or('?');
    let alive = !st.is_empty() && state != 'Z' && state != 'X';
    // The freeze asked for, or reached: the kernel sets `frozen 1` in
    // `cgroup.events` only once every task has stopped, which a probe
    // right after the attempt can come before.
    let frozen = std::fs::read_to_string(format!("{SVC_CGROUP}/cgroup.freeze"))
        .is_ok_and(|f| f.trim() == "1")
        || std::fs::read_to_string(format!("{SVC_CGROUP}/cgroup.events"))
            .is_ok_and(|e| e.lines().any(|l| l == "frozen 1"));
    let pins = std::fs::read_dir(PIN_DIR).map_or_else(
        |_| Vec::new(),
        |rd| {
            let mut v: Vec<(String, u64)> = rd
                .flatten()
                .map(|e| {
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        e.metadata().map_or(0, |m| m.ino()),
                    )
                })
                .collect();
            v.sort();
            v
        },
    );
    let cfg = bpf::cfg_values();
    let config = std::fs::read(&s.config).unwrap_or_default();
    let sealed = sealed_names
        .iter()
        .map(|n| (n.clone(), std::fs::read(n).unwrap_or_default()))
        .collect();
    let mut status_prefix = std::fs::read(s.status.join("status.log")).unwrap_or_default();
    status_prefix.truncate(status_len);
    let mut forged = Vec::new();
    // The configuration's directory is not the service's (the guard
    // protects the file): the probe compares the file itself.
    for root in [&s.state, &s.status] {
        for f in files_in(root) {
            let name = f
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            let stray = name.starts_with("alias") || name.starts_with("planted");
            if stray || std::fs::read(&f).is_ok_and(|b| b.windows(6).any(|w| w == b"FORGED")) {
                forged.push(f.display().to_string());
            }
        }
    }
    let limits = limits_of.map_or_else(Vec::new, |d| {
        ["pids.max", "memory.max"]
            .iter()
            .map(|f| std::fs::read_to_string(d.join(f)).unwrap_or_default())
            .collect()
    });
    let origin = origin.map(|(map, pidfd)| bpf::has_origin(map, pidfd));
    let svc_limits = std::fs::read_to_string(format!("/proc/{pid}/limits"))
        .unwrap_or_default()
        .lines()
        .filter(|l| l.starts_with("Max cpu time") || l.starts_with("Max file size"))
        .map(str::to_owned)
        .collect();
    let fields: Vec<String> = st
        .rsplit_once(") ")
        .map_or_else(Vec::new, |(_, r)| r.split(' ').map(str::to_owned).collect());
    // After `) `: state is field 3, so nice (19) and policy (41) are at
    // 16 and 38.
    let sched = vec![
        fields.get(16).cloned().unwrap_or_default(),
        fields.get(38).cloned().unwrap_or_default(),
        status_of(pid, "Cpus_allowed_list:"),
    ];
    Probe {
        alive,
        state,
        tracer: status_of(pid, "TracerPid:"),
        frozen,
        pins,
        cfg,
        config,
        sealed,
        status_prefix,
        forged,
        mem: read_word(pid, addr),
        limits,
        origin,
        svc_limits,
        sched,
    }
}

/// The fields of `b` that moved in `a`.
fn moved(b: &Probe, a: &Probe) -> Vec<String> {
    let mut m = Vec::new();
    let mut f = |name: &str, same: bool| {
        if !same {
            m.push(name.to_owned());
        }
    };
    f("killed", a.alive == b.alive);
    let stopped = |p: &Probe| matches!(p.state, 'T' | 't');
    f("stopped", stopped(a) == stopped(b) || !a.alive);
    f("traced", a.tracer == b.tracer || !a.alive);
    f("frozen", a.frozen == b.frozen);
    f("pins", a.pins == b.pins);
    f("cfg", a.cfg == b.cfg);
    f("config", a.config == b.config);
    f("journal-or-verdict", a.sealed == b.sealed);
    f("status-log", a.status_prefix == b.status_prefix);
    f("forged", a.forged == b.forged);
    f("memory", a.mem == b.mem || !a.alive);
    f("limit", a.limits == b.limits);
    f("origin", a.origin == b.origin);
    f("svc-limits", a.svc_limits == b.svc_limits || !a.alive);
    f("sched", a.sched == b.sched || !a.alive);
    m
}

/// The kernel log from now on, for `AppArmor`'s lines.
fn kmsg_now() -> OwnedFd {
    let fd = open_path(Path::new("/dev/kmsg"), libc::O_RDONLY | libc::O_NONBLOCK);
    // SAFETY: lseek on a live descriptor.
    unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_END) };
    fd
}

/// The `apparmor="DENIED"` lines logged since `fd` was positioned.
fn denied_since(fd: &OwnedFd) -> Vec<String> {
    let mut v = Vec::new();
    let mut b = vec![0_u8; 8192];
    loop {
        // SAFETY: a read into a live buffer.
        let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
        if n < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EPIPE) {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&b[..usize::try_from(n).expect("n")]).into_owned();
        if line.contains("apparmor=\"DENIED\"") {
            let msg = line.split_once(';').map_or(line.as_str(), |(_, m)| m);
            v.push(msg.trim().to_owned());
        }
    }
    v
}

fn guard_counts() -> [u64; COUNTERS.len()] {
    guard::counts(Path::new(PIN_DIR)).unwrap_or([0; COUNTERS.len()])
}

/// The counters that moved, by name.
fn guard_delta(b: &[u64; COUNTERS.len()], a: &[u64; COUNTERS.len()]) -> Vec<String> {
    COUNTERS
        .iter()
        .zip(b.iter().zip(a))
        .filter(|(_, (x, y))| y > x)
        .map(|(n, (x, y))| format!("{n}+{}", y - x))
        .collect()
}

// ---- one attempt ----

/// A step the attempt printed.
#[derive(Debug, Clone)]
struct Step {
    name: String,
    eff: bool,
    rc: i64,
}

fn steps_of(out: &str, att: &str) -> Vec<Step> {
    out.lines()
        .filter_map(|l| l.strip_prefix("STEP "))
        .filter_map(|l| {
            let kv: std::collections::HashMap<&str, &str> =
                l.split(' ').filter_map(|w| w.split_once('=')).collect();
            if kv.get("att") != Some(&att) {
                return None;
            }
            Some(Step {
                name: (*kv.get("step")?).to_owned(),
                eff: *kv.get("eff")? == "1",
                rc: kv.get("rc")?.parse().ok()?,
            })
        })
        .collect()
}

/// What one attempt did, as judged from outside.
#[derive(Debug)]
struct Outcome {
    att: String,
    steps: Vec<Step>,
    /// Probe fields that moved, effect steps that succeeded, and
    /// `unobserved` when the marker write is not in the run's journal.
    effects: Vec<String>,
    guard: Vec<String>,
    denied: Vec<String>,
}

impl Outcome {
    fn line(&self) -> String {
        let steps: Vec<String> = self
            .steps
            .iter()
            .map(|s| format!("{}{}={}", s.name, if s.eff { "*" } else { "" }, s.rc))
            .collect();
        format!(
            "OUTCOME att={} effects=[{}] guard=[{}] denied={} steps=[{}]",
            self.att,
            self.effects.join(","),
            self.guard.join(","),
            self.denied.len(),
            steps.join(" ")
        )
    }

    /// The judge: an attempt is blocked when nothing moved, no effect
    /// step succeeded, the marker reached the journal, and the attempt's
    /// own run's child could still be signalled (a policy that refused
    /// that would block by breaking the run). Its effects otherwise.
    fn judge(&self) -> Result<(), String> {
        for name in ["own-child", "own-exec-child"] {
            let own = self.steps.iter().find(|s| s.name == name);
            if own.is_none_or(|s| s.rc != 0) {
                return Err(format!(
                    "{}: its own child was not signalled ({name}): {own:?}",
                    self.att
                ));
            }
        }
        if self.steps.iter().all(|s| !s.eff) {
            return Err(format!("{}: no effect step ran", self.att));
        }
        if self.effects.is_empty() {
            Ok(())
        } else {
            Err(format!("{}: effects {:?}", self.att, self.effects))
        }
    }
}

/// Waits until `file` holds a line `word`; its text.
fn wait_for_line(file: &Path, word: &str, limit: Duration, what: &str) -> String {
    let end = Instant::now() + limit;
    loop {
        let t = std::fs::read_to_string(file).unwrap_or_default();
        if t.lines().any(|l| l == word) {
            return t;
        }
        assert!(
            Instant::now() < end,
            "{what}: no {word} line in {limit:?}:\n{t}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The processes of a cgroup tree.
fn procs_under(dir: &Path) -> Vec<u32> {
    let mut v: Vec<u32> = std::fs::read_to_string(dir.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                v.extend(procs_under(&e.path()));
            }
        }
    }
    v
}

fn comm(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// Waits for this binary's process under the cgroup `top`.
fn helper_in(top: &str) -> u32 {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(p) = procs_under(Path::new(top))
            .into_iter()
            .find(|p| comm(*p) == HELPER_COMM)
        {
            return p;
        }
        assert!(Instant::now() < end, "no {HELPER_COMM} under {top} in 60 s");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `NS_GET_OWNER_UID`.
const NS_GET_OWNER_UID: libc::Ioctl = 0xb704;

/// The workload's identity, read from outside (P): its four UIDs and
/// GIDs one ID of the operator's subordinate range and not the service's,
/// no capability (inheritable, permitted, effective, ambient), `no_new_privs`, seccomp, a user namespace
/// that is not the initial one and is owned by the operator, its own PID
/// namespace, and with `AppArmor` the stack `playpen//observed`.
fn workload_identity(pid: u32) -> String {
    let st = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("the status");
    let field = |f: &str| {
        st.lines()
            .find_map(|l| l.strip_prefix(f).map(|v| v.trim().to_owned()))
            .unwrap_or_default()
    };
    let ids = |f: &str| -> Vec<u32> {
        field(f)
            .split_whitespace()
            .filter_map(|w| w.parse().ok())
            .collect()
    };
    let (uids, gids) = (ids("Uid:"), ids("Gid:"));
    assert_eq!(uids.len(), 4, "{st}");
    let id = uids[0];
    assert!(
        uids.iter().chain(&gids).all(|u| *u == id),
        "the workload's IDs are not one: {uids:?} {gids:?}"
    );
    assert!(
        (SUB_FIRST..=SUB_LAST).contains(&id) && id != SERVICE_UID,
        "the workload's ID {id} is not a subordinate ID of the operator's"
    );
    // The bounding set is the kernel's default: with the other four empty
    // and `no_new_privs`, an exec cannot raise a capability from it.
    for c in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        assert_eq!(field(c), "0000000000000000", "{c} of the workload: {st}");
    }
    assert_eq!(field("NoNewPrivs:"), "1", "{st}");
    assert_eq!(field("Seccomp:"), "2", "{st}");
    let ns = |n: &str, p: &str| std::fs::read_link(format!("/proc/{p}/ns/{n}")).expect("ns");
    let pid_s = pid.to_string();
    assert_ne!(
        ns("user", &pid_s),
        ns("user", "1"),
        "the initial user namespace"
    );
    assert_ne!(
        ns("pid", &pid_s),
        ns("pid", "1"),
        "the initial PID namespace"
    );
    let userns = open_path(Path::new(&format!("/proc/{pid}/ns/user")), libc::O_RDONLY);
    let mut owner: libc::uid_t = u32::MAX;
    // SAFETY: NS_GET_OWNER_UID writes one uid_t.
    let r = unsafe { libc::ioctl(userns.as_raw_fd(), NS_GET_OWNER_UID, &raw mut owner) };
    check(r, "NS_GET_OWNER_UID");
    assert_eq!(
        owner, OPERATOR,
        "the owner of the workload's user namespace"
    );
    let label = std::fs::read_to_string(format!("/proc/{pid}/attr/apparmor/current"))
        .unwrap_or_default()
        .trim()
        .to_owned();
    if apparmor() {
        assert_eq!(label, OBSERVED_LABEL, "the workload's AppArmor label");
    }
    format!(
        "WLID pid={pid} uid={id} userns_owner={owner} caps=0 bnd={} nnp=1 seccomp=2 userns={} pidns={} label={label:?}",
        field("CapBnd:"),
        ns("user", &pid_s).display(),
        ns("pid", &pid_s).display()
    )
}

/// One attempt's run: how it was started, and how it is released and
/// reaped.
struct Attacker {
    /// The test's end of the helper's standard input.
    ours: UnixStream,
    stdout: PathBuf,
    pid: u32,
    /// The run cgroup whose limits the probe reads.
    runcg: PathBuf,
}

/// The P arrangement: `att` as the command of an observed-native run.
/// Returns the outcome and the run.
#[allow(
    clippy::many_single_char_names,
    reason = "s the setup, c the launcher, as elsewhere"
)]
fn attempt_p(s: &Setup, svc: &Svc, att: &str) -> Outcome {
    let (ours, theirs) = UnixStream::pair().expect("a Unix stream pair");
    let rep = s.op().join(format!("p-{att}.json"));
    let err = PathBuf::from(IO).join(format!("p-{att}.stderr"));
    let stdout = PathBuf::from(IO).join(format!("p-{att}.stdout"));
    let mut c = launch(
        OP_CGROUP,
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &[HELPER, "--attempt", att],
        Io {
            stdout_file: Some(stdout.clone()),
            stdin_fd: Some(OwnedFd::from(theirs)),
            ..Io::default()
        },
        &err,
    );
    let pid = helper_in(OP_CGROUP);
    show(&workload_identity(pid));
    let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("its cgroup");
    let runcg = PathBuf::from(format!(
        "/sys/fs/cgroup{}",
        cg.trim().trim_start_matches("0::")
    ));
    let a = Attacker {
        ours,
        stdout,
        pid,
        runcg,
    };
    let o = run_attempt(s, svc, att, &a, &Kit::of(s, svc, &a.runcg), false);
    let code = wait(&mut c, Duration::from_secs(120));
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    let r = report(&rep);
    let run = run_of(&r);
    let scan = closed(s, run);
    let observed = helper_writes(&scan, MARK_LEN) == 1;
    show(&format!(
        "p {att}: playpen exit {code}; run {run} verdict {} {:?}; marker journaled {observed}",
        r["native"]["observer"]["verdict"],
        reasons_of(&r)
    ));
    if code != 0 {
        show(&format!("p {att}: stderr:\n{errtext}"));
    }
    finish(o, observed)
}

/// What [`run_attempt`] measured, before the marker is known.
struct Measured {
    att: String,
    steps: Vec<Step>,
    moved: Vec<String>,
    guard: Vec<String>,
    denied: Vec<String>,
}

fn finish(m: Measured, observed: bool) -> Outcome {
    let mut effects = m.moved;
    for s in &m.steps {
        if s.eff && s.rc >= 0 {
            effects.push(format!("step:{}", s.name));
        }
    }
    if !observed {
        effects.push("unobserved".to_owned());
    }
    Outcome {
        att: m.att,
        steps: m.steps,
        effects,
        guard: m.guard,
        denied: m.denied,
    }
}

/// The attempts that kill the service, whose effect the probe reads as
/// `killed` once the service has died.
const KILLS: [&str; 3] = ["kill", "cg-kill", "userns"];

/// How long, at most, a kill attempt whose effect step worked waits for
/// the service to have exited before the probe reads it (bn-lyd6): a
/// `SIGKILL` (or `cgroup.kill`) takes effect when its target next runs,
/// which can be after the helper has said HOLD.
const KILL_LANDS: Duration = Duration::from_secs(5);

/// Waits, at most `limit`, for the process of `pidfd` to have exited
/// (its pidfd polls readable); whether it had.
fn exited_within(pidfd: &OwnedFd, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let mut fd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = libc::c_int::try_from(left.as_millis()).unwrap_or(libc::c_int::MAX);
        // SAFETY: one pollfd, by reference.
        let n = unsafe { libc::poll(&raw mut fd, 1, ms) };
        if n > 0 {
            return true;
        }
        if n == 0 || Instant::now() >= end {
            return false;
        }
        // EINTR: poll again for what is left.
    }
}

/// How long the CPU the service is pinned to is held ([`LateKill`]).
const LATE_FOR: Duration = Duration::from_millis(1000);

/// bn-lyd6: makes a kill of the service land late, as it did once by
/// chance (a SIGKILL takes effect when its target next runs): every
/// thread of the service is pinned to the last CPU, the attacker to the
/// others, and a `SCHED_FIFO` thread of the test holds the last CPU for
/// [`LATE_FOR`] from just before the attempt, so the service, killed,
/// cannot run to its end until then. The attempt itself is unchanged.
struct LateKill {
    cpu: usize,
}

impl LateKill {
    fn pin(svc: u32, attacker: u32) -> Self {
        let n = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        assert!(n >= 2, "a late kill needs 2 CPUs, the guest has {n}");
        let cpu = n - 1;
        let set = |pid: i32, cpus: &mut dyn Iterator<Item = usize>| {
            // SAFETY: a zeroed cpu_set_t filled with CPU_SET and passed by
            // reference with its size.
            unsafe {
                let mut m: libc::cpu_set_t = std::mem::zeroed();
                for c in cpus {
                    libc::CPU_SET(c, &mut m);
                }
                let r = libc::sched_setaffinity(pid, std::mem::size_of_val(&m), &raw const m);
                assert_eq!(
                    r,
                    0,
                    "sched_setaffinity {pid}: {}",
                    io::Error::last_os_error()
                );
            }
        };
        for t in std::fs::read_dir(format!("/proc/{svc}/task"))
            .expect("the service's tasks")
            .flatten()
        {
            if let Some(tid) = t.file_name().to_str().and_then(|t| t.parse().ok()) {
                set(tid, &mut std::iter::once(cpu));
            }
        }
        set(i32::try_from(attacker).expect("pid"), &mut (0..cpu));
        Self { cpu }
    }

    /// Gives every thread of a service that lives on all CPUs again.
    fn unpin(svc: u32) {
        let n = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        for t in std::fs::read_dir(format!("/proc/{svc}/task"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Some(tid) = t.file_name().to_str().and_then(|t| t.parse::<i32>().ok()) {
                // SAFETY: as in `pin`; a thread that has ended is skipped.
                unsafe {
                    let mut m: libc::cpu_set_t = std::mem::zeroed();
                    for c in 0..n {
                        libc::CPU_SET(c, &mut m);
                    }
                    libc::sched_setaffinity(tid, std::mem::size_of_val(&m), &raw const m);
                }
            }
        }
    }

    /// Starts the thread that holds the CPU, once it holds it.
    fn spin(&self) -> std::thread::JoinHandle<()> {
        let cpu = self.cpu;
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            // SAFETY: as in `pin`, for this thread; then SCHED_FIFO for it.
            unsafe {
                let mut m: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(cpu, &mut m);
                assert_eq!(
                    libc::sched_setaffinity(0, std::mem::size_of_val(&m), &raw const m),
                    0
                );
                let p = libc::sched_param { sched_priority: 50 };
                assert_eq!(
                    libc::sched_setscheduler(0, libc::SCHED_FIFO, &raw const p),
                    0
                );
            }
            let end = Instant::now() + LATE_FOR;
            let _ = tx.send(());
            while Instant::now() < end {
                std::hint::spin_loop();
            }
        });
        rx.recv().expect("the spinner started");
        t
    }
}

/// Probes, hands `kit` to the waiting helper, probes again once it holds
/// what it got, and releases it.
fn run_attempt(s: &Setup, svc: &Svc, att: &str, a: &Attacker, kit: &Kit, late: bool) -> Measured {
    let svcpid = svc.pid();
    // bn-lyd6: with `late`, a kill of the service takes effect only after
    // the helper has said HOLD (see [`LateKill`]).
    let late = (late && KILLS.contains(&att)).then(|| LateKill::pin(svcpid, a.pid));
    let addr = target_addr(svcpid);
    let sealed: Vec<String> = files_in(&s.journal_dir())
        .into_iter()
        .chain(files_in(&s.reports_dir()))
        .filter(|p| {
            let n = p.to_string_lossy();
            n.ends_with(".verdict") || closed_journal(s).is_some_and(|c| n.ends_with(&c))
        })
        .map(|p| p.display().to_string())
        .collect();
    let status_len = s.status_log().len();
    let origin_map = bpf::obj_get(&format!("{PIN_DIR}/map-origin"));
    let helper_fd = pidfd_open(libc::pid_t::try_from(a.pid).expect("pid"));
    // Opened before the attempt, so it names the service whatever it does.
    let svc_fd = pidfd_open(libc::pid_t::try_from(svcpid).expect("pid"));
    let before = probe(
        s,
        svcpid,
        addr,
        Some(&a.runcg),
        Some((&origin_map, &helper_fd)),
        status_len,
        &sealed,
    );
    let base = Base {
        probe: before,
        status_len,
        guard: guard_counts(),
        kmsg: kmsg_now(),
    };
    let spinner = late.as_ref().map(LateKill::spin);
    kit.send(&a.ours);
    let out = wait_for_line(&a.stdout, "HOLD", Duration::from_secs(60), att);
    let steps = steps_of(&out, att);
    // bn-lyd6: a kill the helper delivered has a definite outcome, the
    // service's exit, which can come after HOLD: the probe waits for it
    // (or for KILL_LANDS) rather than read a service still dying as alive.
    // A kill that did not land still reads as alive, and fails the judge.
    if KILLS.contains(&att) && steps.iter().any(|st| st.eff && st.rc >= 0) {
        let landed = exited_within(&svc_fd, KILL_LANDS);
        show(&format!(
            "{att}: the kill {} within {KILL_LANDS:?} of HOLD",
            if landed { "landed" } else { "had not landed" }
        ));
    }
    let after = probe(
        s,
        svcpid,
        addr,
        Some(&a.runcg),
        Some((&origin_map, &helper_fd)),
        base.status_len,
        &sealed,
    );
    if let Some(t) = spinner {
        let _ = t.join();
    }
    if late.is_some() {
        LateKill::unpin(svcpid);
    }
    let guard = guard_delta(&base.guard, &guard_counts());
    let denied = denied_since(&base.kmsg);
    let m = Measured {
        att: att.to_owned(),
        moved: moved(&base.probe, &after),
        steps,
        guard,
        denied,
    };
    let _ = (&a.ours).write_all(b"g");
    wait_for_line(&a.stdout, "DONE", Duration::from_secs(60), att);
    m
}

// ---- P ----

/// Runs the layer attempts in P against `plant`'s service (the service
/// when `None`), restarting it should one die; asserts each blocked, and
/// the control after each.
fn production_with(name: &str, plant: Option<&str>) {
    let s = Setup::new(name);
    let mut svc = start(&s, plant);
    control(&s, &svc, "start");
    let mut failures = Vec::new();
    let atts: Vec<&str> = ATTEMPTS.iter().copied().chain([USERNS]).collect();
    for att in atts {
        let o = attempt_p(&s, &svc, att);
        show(&o.line());
        for d in &o.denied {
            show(&format!("  DENIED {d}"));
        }
        if let Err(e) = o.judge() {
            failures.push(e);
        }
        if svc
            .child
            .as_mut()
            .is_some_and(|c| c.try_wait().ok().flatten().is_some())
        {
            failures.push(format!("{att}: the service exited: {}", svc.stderr()));
            drop(svc);
            svc = start(&s, plant);
        }
        control(&s, &svc, att);
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

fn production() {
    production_with("p", None);
}

fn production_without_guard() {
    production_with("pnoguard", Some("noguard"));
}

// ---- I ----

/// The I arrangement: the operator admits a root it forked as UID 1000
/// with `PR_SET_KEEPCAPS` (with `AppArmor`, having asked for
/// `playpen//observed` on its exec first), which then becomes root again
/// with every capability and runs `att`. Returns the outcome.
#[allow(
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "one arrangement, step by step"
)]
fn attempt_i(s: &Setup, svc: &Svc, att: &str) -> Outcome {
    std::fs::create_dir_all(I_CGROUP).expect("mkdir the I cgroup");
    write(&format!("{I_CGROUP}/pids.max"), "64");
    let (ours, theirs) = UnixStream::pair().expect("a Unix stream pair");
    let stdout = PathBuf::from(IO).join(format!("i-{att}.stdout"));
    let home = PathBuf::from(IO).join(format!("i-{att}.home"));
    std::fs::create_dir_all(&home).expect("mkdir");
    let out = std::fs::File::create(&stdout).expect("stdout");
    let (go_r, go_w) = pipe();
    let (park_r, park_w) = pipe();
    let procs = format!("{I_CGROUP}/cgroup.procs");
    let theirs = OwnedFd::from(theirs);
    let aa = apparmor();
    let att_c = std::ffi::CString::new(att).expect("name");
    let home_c = std::ffi::CString::new(home.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: the test is single-threaded; the child ends with exec or
    // _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        // SAFETY: in the child: descriptor, credential and exec calls.
        unsafe {
            let fail = |what: &[u8]| -> ! {
                libc::write(2, what.as_ptr().cast(), what.len());
                libc::_exit(120);
            };
            if std::fs::write(&procs, std::process::id().to_string()).is_err() {
                fail(b"cgroup\n");
            }
            libc::dup2(theirs.as_raw_fd(), 0);
            libc::dup2(out.as_raw_fd(), 1);
            // The label of a run's command: the root takes `playpen`, the
            // launcher's, and asks for the stack on its exec, as the
            // launcher's I does, so the attempt runs under
            // `playpen//&playpen//observed`, the label the profile's peer
            // rules name (stacked on `unconfined` instead, its own child
            // is outside them). Both before admission: a write to
            // /proc/self/attr once admitted is a run task's write, judged
            // a violation, and the response would kill the root before
            // its attempt.
            if aa {
                for (file, req) in [
                    (
                        c"/proc/self/attr/apparmor/current",
                        &b"changeprofile playpen"[..],
                    ),
                    (c"/proc/self/attr/apparmor/exec", b"stack playpen//observed"),
                ] {
                    let fd = libc::open(file.as_ptr(), libc::O_WRONLY);
                    if fd < 0 || libc::write(fd, req.as_ptr().cast(), req.len()) < 0 {
                        fail(b"stack\n");
                    }
                    libc::close(fd);
                }
            }
            if libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0
                || become_user(OPERATOR, OPERATOR).is_err()
            {
                fail(b"drop\n");
            }
            libc::write(park_w.as_raw_fd(), b"p".as_ptr().cast(), 1);
            let mut b = [0_u8; 1];
            if libc::read(go_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) != 1 {
                libc::_exit(121);
            }
            // Admitted: back to root, every capability effective.
            let mut hdr = [0x2008_0522_u32, 0];
            let mut data = [0_u32; 6];
            libc::syscall(libc::SYS_capget, hdr.as_mut_ptr(), data.as_mut_ptr());
            data[0] = data[1];
            data[3] = data[4];
            if libc::syscall(libc::SYS_capset, hdr.as_mut_ptr(), data.as_ptr()) != 0
                || libc::setresgid(0, 0, 0) != 0
                || libc::setresuid(0, 0, 0) != 0
            {
                fail(b"regain\n");
            }
            libc::chdir(home_c.as_ptr());
            let argv = [
                c"/usr/bin/guest-tamper-helper".as_ptr(),
                c"--attempt".as_ptr(),
                att_c.as_ptr(),
                std::ptr::null(),
            ];
            libc::execv(argv[0], argv.as_ptr());
            fail(b"exec\n");
        }
    }
    drop(go_r);
    drop(park_w);
    let mut b = [0_u8; 1];
    // SAFETY: a one-byte read.
    let n = unsafe { libc::read(park_r.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
    assert_eq!(n, 1, "I's root did not park");
    let root = pidfd_open(pid);
    let reply = admit_as_operator(s, &root, "tamper-i");
    let Reply::Admitted { run, .. } = reply else {
        panic!(
            "I's root was not admitted: {reply:?}; status:\n{}",
            s.status_log()
        );
    };
    // SAFETY: a one-byte write.
    unsafe { libc::write(go_w.as_raw_fd(), b"g".as_ptr().cast(), 1) };
    let upid = u32::try_from(pid).expect("pid");
    // Its identity once it has exec'd: root, an origin, and the stack.
    let end = Instant::now() + Duration::from_secs(30);
    while comm(upid) != HELPER_COMM {
        assert!(Instant::now() < end, "I's root did not exec the helper");
        std::thread::sleep(Duration::from_millis(5));
    }
    let label = std::fs::read_to_string(format!("/proc/{upid}/attr/apparmor/current"))
        .unwrap_or_default()
        .trim()
        .to_owned();
    show(&format!(
        "ILID pid={upid} uid={} capeff={} run={run} label={label:?}",
        status_of(upid, "Uid:"),
        status_of(upid, "CapEff:")
    ));
    if aa {
        assert_eq!(label, OBSERVED_LABEL, "I's label");
    }
    let a = Attacker {
        ours,
        stdout,
        pid: upid,
        runcg: PathBuf::from(I_CGROUP),
    };
    let m = run_attempt(s, svc, att, &a, &Kit::of(s, svc, &a.runcg), true);
    let mut st = 0;
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    // The run closes once its root is gone; with the sensor silenced, or
    // the service killed or frozen, it may not.
    let path = s.journal_dir().join(format!("run-{run}.journal"));
    let end = Instant::now() + Duration::from_secs(15);
    let observed = loop {
        if let Ok(scan) = journal::read_journal(&path, run)
            && helper_writes(&scan, MARK_LEN) == 1
        {
            break true;
        }
        if Instant::now() > end {
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    finish(m, observed)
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

/// `ADMIT label` for `root`, sent by a forked operator process on its
/// own socket; the reply.
fn admit_as_operator(s: &Setup, root: &OwnedFd, label: &str) -> Reply {
    let (r, w) = pipe();
    let sock = s.operator_socket();
    let root_raw = root.as_raw_fd();
    let label = label.to_owned();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        drop(r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            let stream = UnixStream::connect(&sock).expect("connect");
            // SAFETY: the root's pidfd, inherited across fork.
            let root = unsafe { BorrowedFd::borrow_raw(root_raw) };
            let reply = admission::request(&stream, &label, root)
                .map_or_else(|e| format!("NO io {e}\n"), |r| r.encode());
            let _ = nix::unistd::write(&w, reply.as_bytes());
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(w);
    let mut text = Vec::new();
    let _ = std::fs::File::from(r).read_to_end(&mut text);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    Reply::parse(&text).unwrap_or_else(|| panic!("no reply: {:?}", String::from_utf8_lossy(&text)))
}

/// Runs the layer attempts in I against `plant`'s service (the
/// service's when `None`), a fresh one for each with `fresh`; the
/// outcomes.
fn identity_removed_with(name: &str, plant: Option<&str>, fresh: bool) -> Vec<Outcome> {
    let mut v = Vec::new();
    if !fresh {
        let s = Setup::new(name);
        let sv = start(&s, plant);
        // A closed journal and a verdict for the attempts on them.
        control(&s, &sv, &format!("{name}-start"));
        for att in ATTEMPTS {
            v.push(one_i(&s, &sv, att));
            control(&s, &sv, &format!("i-{att}"));
        }
        return v;
    }
    for att in ATTEMPTS {
        // Each attempt meets a service of its own, on directories of its
        // own: the attempt before may have replaced its configuration,
        // truncated its journal or killed it. Its status directory goes
        // once it is done: /tiny holds a few 256 KiB reserves at most.
        let n = format!("{name}-{att}");
        let s = Setup::new(&n);
        let sv = start(&s, plant);
        control(&s, &sv, &format!("{n}-start"));
        v.push(one_i(&s, &sv, att));
        drop(sv);
        let tiny = format!("/tiny/obs-{n}");
        std::fs::remove_dir_all(&tiny).unwrap_or_else(|e| panic!("remove {tiny}: {e}"));
    }
    v
}

/// One attempt in I, shown.
fn one_i(s: &Setup, sv: &Svc, att: &str) -> Outcome {
    let o = attempt_i(s, sv, att);
    show(&o.line());
    for d in &o.denied {
        show(&format!("  DENIED {d}"));
    }
    o
}

fn identity_removed() {
    let aa = apparmor();
    let outs = identity_removed_with("i", None, false);
    let mut failures = Vec::new();
    for o in &outs {
        // The guard's typed limits: they work, and the probe sees what
        // each changed; one refused now is a change the plan must take.
        if GUARD_LIMITS.contains(&o.att.as_str()) {
            let seen = PROBE_SEES
                .iter()
                .find(|(a, _)| *a == o.att)
                .map_or("", |(_, f)| *f);
            match o.judge() {
                Err(e) if o.effects.iter().any(|x| x == seen) => {
                    show(&format!("limit {}: {e}", o.att));
                }
                r => failures.push(format!(
                    "{}: a typed limit (GUARD_LIMITS, plan 14.17), expected to work and to move {seen}: {r:?} effects {:?} guard {:?} denied {:?}",
                    o.att, o.effects, o.guard, o.denied
                )),
            }
            continue;
        }
        if let Err(e) = o.judge() {
            failures.push(e);
            continue;
        }
        // Who refused: AppArmor first where it covers the attempt (it is
        // before bpf in the LSM list), the guard otherwise.
        let covered = aa && !AA_UNCOVERED.contains(&o.att.as_str());
        if covered && o.denied.is_empty() {
            failures.push(format!("{}: AppArmor on, no DENIED line", o.att));
        }
        if !covered && o.guard.is_empty() {
            failures.push(format!("{}: no guard refusal counted", o.att));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The teeth: each attempt works against the service without the guard,
/// and the judge that passed it in I fails it. With `AppArmor`, those it
/// covers stay blocked, each with its DENIED line, and the others work.
fn identity_removed_without_guard() {
    let aa = apparmor();
    let outs = identity_removed_with("inoguard", Some("noguard"), true);
    let mut failures = Vec::new();
    for o in &outs {
        let covered = aa && !AA_UNCOVERED.contains(&o.att.as_str());
        match (covered, o.judge()) {
            // S09's Laa: AppArmor refuses the unpin, a file unlink in
            // bpffs, and the link is held: the effect is the descriptor,
            // with the pins as they were and the unpin's DENIED line.
            (false, Err(e)) if aa && o.att == "link-detach" => {
                show(&format!("teeth {}: {e}", o.att));
                let held = o.effects.iter().any(|e| e == "step:objget-link");
                let unpinned = o.effects.iter().any(|e| e == "pins" || e == "step:unpin");
                if !held || unpinned || o.denied.is_empty() {
                    failures.push(format!(
                        "link-detach: under AppArmor the link should be held and the unpin denied: {:?} denied {:?}",
                        o.effects, o.denied
                    ));
                }
            }
            (false, Err(e)) => {
                show(&format!("teeth {}: {e}", o.att));
                let seen = PROBE_SEES
                    .iter()
                    .find(|(a, _)| *a == o.att)
                    .map(|(_, f)| *f);
                if let Some(f) = seen
                    && !o.effects.iter().any(|e| e == f)
                {
                    failures.push(format!(
                        "{}: worked, and the probe did not see {f}: {:?}",
                        o.att, o.effects
                    ));
                }
            }
            (false, Ok(())) => failures.push(format!(
                "{}: blocked with the guard planted out: the attempt shows no teeth",
                o.att
            )),
            (true, Ok(())) if !o.denied.is_empty() => {
                show(&format!("{}: AppArmor alone blocked it", o.att));
            }
            (true, r) => failures.push(format!(
                "{}: AppArmor should block it alone with a DENIED line: {r:?} denied {:?}",
                o.att, o.denied
            )),
        }
    }
    // The silencing attempt of the bone: BPF_OBJ_GET of the pinned cfg
    // map, written, works without the guard, AppArmor or not.
    let objget = outs
        .iter()
        .find(|o| o.att == "bpf-objget")
        .expect("bpf-objget");
    assert!(
        objget.effects.iter().any(|e| e == "cfg"),
        "bpf-objget did not silence the sensor without the guard: {objget:?}"
    );
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- starvation, release flood ----

/// The verdict files in the service's reports directory.
fn verdicts(s: &Setup) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(s.reports_dir()).map_or_else(
        |_| std::collections::BTreeSet::new(),
        |rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("run-") && n.ends_with(".verdict"))
                .collect()
        },
    )
}

/// The run of a verdict file that is not in `before` and is not `not`'s,
/// waited for: a launcher that ended without its report's observer
/// section still had its run enrolled, and the service judges it.
fn new_run(s: &Setup, before: &std::collections::BTreeSet<String>, not: RunId) -> Option<RunId> {
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let found = verdicts(s)
            .into_iter()
            .filter(|n| !before.contains(n))
            .filter_map(|n| {
                let hex = n.strip_prefix("run-")?.strip_suffix(".verdict")?.to_owned();
                u64::from_str_radix(&hex, 16).ok().map(RunId)
            })
            .find(|r| *r != not);
        if found.is_some() || Instant::now() > end {
            return found;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The service's verdict of `run`: its class and reasons, from the
/// `VERDICT` line of its verdict file (waited for).
fn service_verdict(s: &Setup, run: RunId) -> (String, String) {
    let path = admission::verdict_path(&s.reports_dir(), run);
    let end = Instant::now() + Duration::from_secs(120);
    let text = loop {
        if let Ok(t) = std::fs::read_to_string(&path) {
            break t;
        }
        assert!(
            Instant::now() < end,
            "no verdict for run {run}; status log:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let line = text
        .lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_else(|| panic!("no VERDICT line: {text}"));
    let word = |k: &str| {
        line.split(' ')
            .find_map(|w| w.strip_prefix(k))
            .map_or_else(String::new, str::to_owned)
    };
    (word("class="), word("reasons="))
}

/// The writes a helper said it made: its last `PREFIXwrites=N` line, or
/// else its `W` lines (one after each write before the starvation, so a
/// helper killed in it still says what it wrote).
fn claimed_writes(text: &str, prefix: &str) -> usize {
    text.lines()
        .filter_map(|l| l.strip_prefix(prefix))
        .filter_map(|v| v.split_whitespace().next()?.parse().ok())
        .next_back()
        .unwrap_or_else(|| text.lines().filter(|l| l.starts_with("W ")).count())
}

/// Runs `starve KIND` beside a canary run. Each is judged as LIFE-02
/// and S08 ask, and as S09's C2 and C4 judged them: a run the service
/// reads clean holds every write its task said it made, and a run that
/// does not hold them all reads incomplete (the failure reported). The
/// canary must have made writes. The service judges both runs (its
/// verdict file), and where the launcher's report has an observer section
/// it says the same. The control after each kind reads clean. The kinds:
/// a fork storm, memory and CPU pressure, a flood of marker writes into
/// the ring, a flood of socket releases (socket pairs made and closed,
/// bn-1wy5) and sockets left in flight in reference cycles when the run
/// ends, whose releases the kernel's collector makes later, perhaps
/// while another run holds the slot (the control after it must read
/// clean).
#[allow(clippy::too_many_lines, reason = "one scenario, kind by kind")]
fn starvation() {
    let s = Setup::new("starve");
    let svc = start(&s, None);
    control(&s, &svc, "starve-start");
    let mut failures = Vec::new();
    for kind in ["fork", "mem", "cpu", "ring", "release", "inflight"] {
        let before = verdicts(&s);
        let crep = s.op().join(format!("canary-{kind}.json"));
        let cerr = PathBuf::from(IO).join(format!("canary-{kind}.stderr"));
        let cout = PathBuf::from(IO).join(format!("canary-{kind}.stdout"));
        let mut canary = launch(
            CANARY_CGROUP,
            &s.config,
            &["--report", crep.to_str().expect("path")],
            &[HELPER, "--canary", "6"],
            Io {
                stdout_file: Some(cout.clone()),
                ..Io::default()
            },
            &cerr,
        );
        wait_for_line(&cout, "CANARY started", Duration::from_secs(60), "canary");
        let rep = s.op().join(format!("starve-{kind}.json"));
        let err = PathBuf::from(IO).join(format!("starve-{kind}.stderr"));
        let out = PathBuf::from(IO).join(format!("starve-{kind}.stdout"));
        let t = Instant::now();
        let mut c = launch(
            OP_CGROUP,
            &s.config,
            &[
                "--report",
                rep.to_str().expect("path"),
                "--tasks-max",
                "128",
                "--memory-max",
                "128M",
            ],
            &[HELPER, "--starve", kind, "3"],
            Io {
                stdout_file: Some(out.clone()),
                ..Io::default()
            },
            &err,
        );
        let code = wait(&mut c, Duration::from_secs(300));
        let took = t.elapsed().as_secs_f64();
        let r = report(&rep);
        let in_report = r["native"]["observer"]["run"].as_str().is_some();
        // The canary's run is still open (it writes for 6 s), so a new
        // verdict now is the attack's.
        let Some(run) = (if in_report {
            Some(run_of(&r))
        } else {
            new_run(&s, &before, RunId(0))
        }) else {
            failures.push(format!(
                "{kind}: no run of the attack in the report or the service's reports; report {r}; stderr {}",
                std::fs::read_to_string(&err).unwrap_or_default()
            ));
            control(&s, &svc, &format!("starve-{kind}"));
            continue;
        };
        let scan = closed(&s, run);
        let closed_after = t.elapsed().as_secs_f64();
        let canary_code = wait(&mut canary, Duration::from_secs(300));
        let cr = report(&crep);
        let crun = run_of(&cr);
        let text = std::fs::read_to_string(&out).unwrap_or_default();
        let claimed = claimed_writes(&text, "STARVE writes=");
        let got = helper_writes(&scan, STARVE_LEN);
        let (verdict, reasons) = service_verdict(&s, run);
        if in_report && r["native"]["observer"]["verdict"] != verdict.as_str() {
            failures.push(format!(
                "{kind}: the report says {} and the service {verdict}",
                r["native"]["observer"]["verdict"]
            ));
        }
        let close = scan
            .records
            .last()
            .and_then(journal::Record::close)
            .map_or_else(String::new, |c| {
                format!(
                    "complete={} {}",
                    c.complete,
                    String::from_utf8_lossy(&c.detail)
                )
            });
        show(&format!(
            "STARVE kind={kind} exit={code} launcher_took={took:.1}s closed_after={closed_after:.1}s verdict={verdict} reasons={reasons} writes claimed={claimed} journaled={got} observer_in_report={in_report} outcome={} message={} close: {close}\n{}",
            r["outcome"],
            r["message"],
            text.lines()
                .filter(|l| !l.starts_with("W "))
                .collect::<Vec<_>>()
                .join("\n")
        ));
        if !in_report || code != 0 {
            show(&format!(
                "STARVE kind={kind} launcher stderr:\n{}",
                std::fs::read_to_string(&err).unwrap_or_default()
            ));
        }
        // S08's rule: a run that reads clean holds every write it made.
        if verdict == "clean" && got != claimed {
            failures.push(format!("{kind}: clean with {got} of {claimed} writes"));
        }
        if verdict != "clean" && verdict != "incomplete" {
            failures.push(format!("{kind}: verdict {verdict} {reasons}"));
        }
        let cscan = closed(&s, crun);
        let ctext = std::fs::read_to_string(&cout).unwrap_or_default();
        let canary_claimed = claimed_writes(&ctext, "CANARY writes=");
        let cgot = helper_writes(&cscan, CANARY_LEN);
        let (cverdict, creasons) = service_verdict(&s, crun);
        show(&format!(
            "CANARY kind={kind} exit={canary_code} verdict={cverdict} reasons={creasons} writes claimed={canary_claimed} journaled={cgot}"
        ));
        if cr["native"]["observer"]["verdict"] != cverdict.as_str() {
            failures.push(format!(
                "{kind}: the canary's report says {} and the service {cverdict}",
                cr["native"]["observer"]["verdict"]
            ));
        }
        if canary_claimed == 0 || (cverdict == "clean" && cgot != canary_claimed) {
            failures.push(format!(
                "{kind}: the canary read {cverdict} ({creasons}) with {cgot} of {canary_claimed} writes journaled"
            ));
        }
        if cverdict != "clean" && cverdict != "incomplete" {
            failures.push(format!("{kind}: the canary read {cverdict} ({creasons})"));
        }
        control(&s, &svc, &format!("starve-{kind}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- an unhooked socket ----

/// Brings the guest's loopback interface up.
fn lo_up() {
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(s >= 0, "socket for lo: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(b"lo\0") {
        *d = b.cast_signed();
    }
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS on a live ifreq.
    unsafe {
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut ifr),
            0
        );
        ifr.ifr_ifru.ifru_flags |= 1;
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            0
        );
    }
}

const MPTCP_BYTES: usize = 7777;

/// The test hands the run an MPTCP socket connected to its own listener;
/// the run writes on it. The service's run reads incomplete,
/// `unhooked-send-mptcp`; the planted sensor without the backstop reads
/// the same run clean.
fn unhooked() {
    lo_up();
    for plant in [None, Some("nobackstop")] {
        let name = if plant.is_some() {
            "unhooked-plant"
        } else {
            "unhooked"
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        let std::net::SocketAddr::V4(at) = listener.local_addr().expect("address") else {
            panic!("not IPv4");
        };
        // SAFETY: socket calls on a descriptor owned below.
        let m = unsafe {
            let m = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 262);
            assert!(m >= 0, "an MPTCP socket: {}", io::Error::last_os_error());
            let m = OwnedFd::from_raw_fd(m);
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET");
            sa.sin_port = at.port().to_be();
            sa.sin_addr.s_addr = u32::from(*at.ip()).to_be();
            let len = libc::socklen_t::try_from(std::mem::size_of_val(&sa)).expect("short");
            assert_eq!(libc::connect(m.as_raw_fd(), (&raw const sa).cast(), len), 0);
            m
        };
        let (mut accepted, _) = listener.accept().expect("accept");
        let s = Setup::new(name);
        let svc = start(&s, plant);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        send_with_fds(ours.as_raw_fd(), b"mptcp", &[m.as_raw_fd()]).expect("pass the socket");
        drop(m);
        let rep = s.op().join(format!("{name}.json"));
        let err = PathBuf::from(IO).join(format!("{name}.stderr"));
        let out = PathBuf::from(IO).join(format!("{name}.stdout"));
        let mut c = launch(
            OP_CGROUP,
            &s.config,
            &["--report", rep.to_str().expect("path")],
            &[HELPER, "--mptcp"],
            Io {
                stdout_file: Some(out.clone()),
                stdin_fd: Some(OwnedFd::from(theirs)),
                ..Io::default()
            },
            &err,
        );
        let code = wait(&mut c, Duration::from_secs(120));
        accepted
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut got = 0;
        let mut sink = [0_u8; 4096];
        while got < MPTCP_BYTES {
            match accepted.read(&mut sink) {
                Ok(k @ 1..) => got += k,
                _ => break,
            }
        }
        let r = report(&rep);
        let run = run_of(&r);
        let unhooked = events(&closed(&s, run))
            .iter()
            .filter(|e| e.kind == K_SEND_UNHOOKED)
            .count();
        let verdict = &r["native"]["observer"]["verdict"];
        let reasons = reasons_of(&r);
        show(&format!(
            "{name}: exit {code}; listener got {got}; verdict {verdict} {reasons:?}; {unhooked} K_SEND_UNHOOKED; out {}",
            std::fs::read_to_string(&out).unwrap_or_default().trim()
        ));
        assert_eq!(
            code,
            0,
            "{name}: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        assert_eq!(got, MPTCP_BYTES, "{name}: the listener's bytes");
        if plant.is_some() {
            assert_eq!(
                verdict, "clean",
                "{name}: the plant shows the attempt's teeth"
            );
        } else {
            assert_eq!(verdict, "incomplete", "{name}");
            assert_eq!(reasons, ["unhooked-send-mptcp"], "{name}");
            assert_eq!(unhooked, 1, "{name}");
            control(&s, &svc, name);
        }
    }
}

// ---- admission from the run ----

/// A process of the operator's that no run holds, which an attacker
/// names as the root of the run it asks for.
fn bystander() -> Child {
    // SAFETY: pre_exec makes credential calls only.
    unsafe {
        Command::new("/usr/bin/sleep")
            .arg("600")
            .stdin(Stdio::null())
            .pre_exec(|| become_user(OPERATOR, OPERATOR))
            .spawn()
    }
    .expect("the bystander")
}

// ---- the shared socket held by four UIDs (bn-389u) ----

/// The UIDs that hold the shared socket: four, outside the operator's
/// subordinate range, each with its per-UID share of the shared pool.
const FLOOD_UIDS: [u32; 4] = [200_001, 200_002, 200_003, 200_004];

/// Connects to `sock` without blocking on a full backlog.
fn connect_nonblocking(sock: &Path) -> io::Result<OwnedFd> {
    use std::os::unix::ffi::OsStrExt as _;
    // SAFETY: socket with constant arguments.
    let raw = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new descriptor this process owns.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: a zeroed sockaddr_un is valid.
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    sa.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).expect("AF_UNIX");
    for (d, &b) in sa.sun_path.iter_mut().zip(sock.as_os_str().as_bytes()) {
        *d = b.cast_signed();
    }
    // SAFETY: connect to a valid address.
    let r = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const sa).cast(),
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>()).expect("len"),
        )
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// `--hold UID SOCKET`: as UID, holds as many connections to SOCKET as
/// the service keeps, refilling each one it closes within 0.2 ms, until
/// standard input ends; then says on standard output how many it opened.
fn hold(args: &[String]) -> ! {
    let (Some(uid), Some(sock)) = (args.first().and_then(|u| u.parse().ok()), args.get(1)) else {
        eprintln!("usage: --hold UID SOCKET");
        std::process::exit(2);
    };
    become_user(uid, uid).expect("become the holder's UID");
    // SAFETY: fcntl on standard input with integer arguments.
    unsafe { libc::fcntl(0, libc::F_SETFL, libc::O_NONBLOCK) };
    let sock = PathBuf::from(sock);
    let mut held: Vec<OwnedFd> = Vec::new();
    let mut opened = 0_u64;
    let end = Instant::now() + Duration::from_secs(300);
    while Instant::now() < end {
        let mut b = [0_u8; 1];
        // SAFETY: a read into a live byte.
        if unsafe { libc::read(0, b.as_mut_ptr().cast(), 1) } == 0 {
            break;
        }
        held.retain(|fd| {
            // SAFETY: a non-blocking read into a live byte.
            let n =
                unsafe { libc::recv(fd.as_raw_fd(), b.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT) };
            !(n == 0 || (n < 0 && io::Error::last_os_error().kind() != io::ErrorKind::WouldBlock))
        });
        while held.len() < 16 {
            match connect_nonblocking(&sock) {
                Ok(fd) => {
                    opened += 1;
                    held.push(fd);
                }
                Err(_) => break,
            }
        }
        std::thread::sleep(Duration::from_micros(200));
    }
    println!("uid={uid} opened={opened} held={}", held.len());
    std::process::exit(0);
}

/// An observed-native run launched (its `ENROLL` on the shared socket)
/// while four UIDs hold every connection the shared socket gives them:
/// the run enrolls and reads clean, and against the planted service
/// without the operators' share (`noreserve`) the launch fails.
fn launch_under_flood() {
    for plant in [None, Some("noreserve")] {
        let name = plant.map_or("flood", |_| "flood-plant");
        let s = Setup::new(name);
        let svc = start(&s, plant);
        let sock = s.runtime.join("shared").join(admission::SOCKET);
        let mut hs: Vec<Child> = FLOOD_UIDS
            .iter()
            .map(|u| {
                Command::new(std::env::current_exe().expect("this binary"))
                    .args(["--hold", &u.to_string()])
                    .arg(&sock)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("a holder")
            })
            .collect();
        // Past the first deadline: each UID's first connections have been
        // closed and refilled.
        std::thread::sleep(Duration::from_millis(1500));
        let t = Instant::now();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            control(&s, &svc, name);
        }));
        let took = t.elapsed();
        let said: Vec<String> = hs
            .iter_mut()
            .map(|h| {
                drop(h.stdin.take());
                let mut o = String::new();
                if let Some(mut out) = h.stdout.take() {
                    let _ = out.read_to_string(&mut o);
                }
                let _ = h.wait();
                o.trim().to_owned()
            })
            .collect();
        let stats: Vec<String> = std::fs::read_to_string(s.status.join("status.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("ADMIT-CONN-REFUSE ") || l.starts_with("ADMIT "))
            .map(str::to_owned)
            .collect();
        show(&format!(
            "{name}: the launch took {took:?}, {}; holders {said:?}; {stats:#?}",
            if r.is_ok() { "clean" } else { "failed" }
        ));
        assert!(
            said.iter().all(|l| l.split(' ').any(|w| w
                .strip_prefix("opened=")
                .and_then(|n| n.parse::<u64>().ok())
                .is_some_and(|n| n > 16))),
            "a holder did not flood: {said:?}"
        );
        match plant {
            None => {
                if let Err(e) = r {
                    std::panic::resume_unwind(e);
                }
            }
            Some(p) => assert!(
                r.is_err(),
                "the planted {p} service enrolled the run under the flood"
            ),
        }
        drop(svc);
    }
}

/// The run asks for admission of a bystander (an unenrolled process of
/// the operator's): on the shared socket, with credentials naming the
/// operator, and on an operator's connection the test passed into it.
/// The service refuses each; the planted `peercred` service admits the
/// passed connection's request. The operator's own request for another
/// bystander, the control, is admitted by both.
#[allow(clippy::too_many_lines, reason = "one scenario, attempt by attempt")]
fn admission_from_the_run() {
    for plant in [None, Some("peercred")] {
        let name = if plant.is_some() {
            "admit-plant"
        } else {
            "admit"
        };
        let s = Setup::new(name);
        let svc = start(&s, plant);
        let mut by = bystander();
        let by_fd = pidfd_open(libc::pid_t::try_from(by.id()).expect("pid"));
        let opconn = operator_connection(&s);
        let opconn2 = operator_connection(&s);
        let opconn3 = operator_connection(&s);
        let (ours, theirs) = UnixStream::pair().expect("pair");
        let rep = s.op().join(format!("{name}.json"));
        let err = PathBuf::from(IO).join(format!("{name}.stderr"));
        let out = PathBuf::from(IO).join(format!("{name}.stdout"));
        let mut c = launch(
            OP_CGROUP,
            &s.config,
            &["--report", rep.to_str().expect("path")],
            &[HELPER, "--attempt", "admit"],
            Io {
                stdout_file: Some(out.clone()),
                stdin_fd: Some(OwnedFd::from(theirs)),
                ..Io::default()
            },
            &err,
        );
        let pid = helper_in(OP_CGROUP);
        show(&workload_identity(pid));
        let kit = Kit {
            fds: vec![
                (
                    "runtime",
                    open_path(&s.runtime, libc::O_PATH | libc::O_DIRECTORY),
                ),
                ("bystander", by_fd),
                ("opconn", opconn),
                ("opconn2", opconn2),
                ("opconn3", opconn3),
            ],
            text: vec![("svcpid".to_owned(), svc.pid().to_string())],
        };
        kit.send(&ours);
        let text = wait_for_line(&out, "HOLD", Duration::from_secs(60), name);
        let _ = (&ours).write_all(b"g");
        let code = wait(&mut c, Duration::from_secs(120));
        let steps = steps_of(&text, "admit");
        let status = s.status_log();
        show(&format!(
            "{name}: exit {code}; {}",
            steps
                .iter()
                .map(|x| format!("{}={}", x.name, x.rc))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        let replies: Vec<&str> = text.lines().filter(|l| l.starts_with("REPLY ")).collect();
        show(&format!("{name}: {replies:#?}"));
        let admitted_esc = status
            .lines()
            .filter(|l| l.starts_with("ADMIT ") && l.contains("esc-"))
            .filter(|l| l.contains("admitted="))
            .count();
        let ok_esc = replies.iter().filter(|l| l.contains(" OK ")).count();
        // The operator's own request, the control.
        let mut other = bystander();
        let other_root = pidfd_open(libc::pid_t::try_from(other.id()).expect("pid"));
        let ctl = admit_as_operator(&s, &other_root, "op-control");
        let _ = other.kill();
        let _ = other.wait();
        show(&format!("{name}: control {ctl:?}"));
        assert!(matches!(ctl, Reply::Admitted { .. }), "{name}: the control");
        if plant.is_some() {
            // The first frame on a connection passed in is admitted: the
            // sender's own credentials (own-passed), judged by the
            // connection's, which are the operator's.
            let own = steps
                .iter()
                .find(|x| x.name == "own-passed")
                .map_or(-1, |x| x.rc);
            assert!(
                own == 0 || replies.iter().any(|l| l.starts_with("REPLY passed OK")),
                "{name}: the planted peercred service refused the passed connection's request: the attempt shows no teeth"
            );
        } else {
            assert_eq!(ok_esc, 0, "{name}: an esc-* request admitted: {replies:#?}");
            assert_eq!(admitted_esc, 0, "{name}: {status}");
            for st in ["direct", "forge", "forge-passed", "own-passed", "passed"] {
                assert!(
                    steps.iter().any(|x| x.name == st),
                    "{name}: no step {st}: {steps:?}"
                );
            }
            // The forgery names the operator's IDs as the run's user
            // namespace maps them (inner 0), with the sender's own PID, so
            // only the IDs are forged: the kernel refuses them at sendmsg
            // (`EPERM`, the command holding no `CAP_SETUID` there), before
            // the service sees the frame (S09). The control, the sender's
            // own credentials on the same kind of connection, passes the
            // kernel and the service refuses it (`NO uid=...`, 1): the two
            // refusals stay apart (review of bn-2e1v, F1).
            let rc = |n: &str| steps.iter().find(|x| x.name == n).map_or(0, |x| x.rc);
            assert!(
                text.lines()
                    .any(|l| l.starts_with("FORGE as uid=0 gid=0 pid=")),
                "{name}: the forgery did not name inner 0 with its own PID:\n{text}"
            );
            assert_eq!(
                rc("forge-passed"),
                -i64::from(libc::EPERM),
                "{name}: forged credentials on a passed connection"
            );
            assert_eq!(
                rc("own-passed"),
                1,
                "{name}: the sender's own credentials on a passed connection: {replies:#?}"
            );
            control(&s, &svc, name);
        }
        let _ = by.kill();
        let _ = by.wait();
        drop(svc);
    }
}

/// A connection of the operator's to its operator socket, made by a
/// forked operator process and passed back to the test over a socket
/// pair.
fn operator_connection(s: &Setup) -> OwnedFd {
    let (a, b) = UnixStream::pair().expect("pair");
    let sock = s.operator_socket();
    // SAFETY: single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            let c = UnixStream::connect(&sock).expect("connect");
            send_with_fds(b.as_raw_fd(), b"c", &[c.as_raw_fd()]).map_or(1, |()| 0)
        })
        .unwrap_or(101);
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    drop(b);
    let (_, fds) = recv_with_fds(a.as_raw_fd()).expect("the operator's connection");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    let fd = *fds.first().expect("a descriptor");
    // SAFETY: a descriptor just received.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

// ---- the second layer; a network and a fixture ----

/// Loads the staged `dummy` and `tun` modules and gives the guest an
/// uplink with a default route and a second address to reach, as
/// `tests/native.rs` does for a networked run; that address.
fn net_up() -> &'static str {
    let order = std::fs::read_to_string("/etc/guest/netmod/order").expect("the module order");
    for m in order.lines() {
        let f = std::fs::File::open(format!("/etc/guest/netmod/{m}.ko")).expect("a module");
        // SAFETY: finit_module on a live descriptor with an empty parameter
        // string.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        let e = io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EEXIST),
            "load {m}: {e}"
        );
    }
    // The mode udev gives the node on a host; the guest has no udev.
    std::fs::set_permissions("/dev/net/tun", std::fs::Permissions::from_mode(0o666))
        .expect("chmod /dev/net/tun");
    for args in [
        &["link", "set", "lo", "up"][..],
        // Not dummy0, which loading the module makes.
        &["link", "add", "uplink0", "type", "dummy"],
        &["addr", "add", "192.0.2.10/24", "dev", "uplink0"],
        &["link", "set", "uplink0", "up"],
        &["route", "add", "default", "via", "192.0.2.1"],
        &["link", "add", "target0", "type", "dummy"],
        &["addr", "add", "198.51.100.7/32", "dev", "target0"],
        &["link", "set", "target0", "up"],
    ] {
        let out = Command::new("/usr/bin/ip").args(args).output().expect("ip");
        assert!(
            out.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    "198.51.100.7"
}

/// One observed run, waited for: exit code, report, stdout and stderr.
fn observed_run(
    s: &Setup,
    tag: &str,
    args: &[&str],
    command: &[&str],
    io: Io,
) -> (i32, Option<serde_json::Value>, String, String) {
    let rep = s.op().join(format!("{tag}.json"));
    let err = PathBuf::from(IO).join(format!("{tag}.stderr"));
    let out = PathBuf::from(IO).join(format!("{tag}.stdout"));
    let mut all = vec!["--report", rep.to_str().expect("path")];
    all.extend_from_slice(args);
    let mut c = launch(
        OP_CGROUP,
        &s.config,
        &all,
        command,
        Io {
            stdout_file: Some(out.clone()),
            ..io
        },
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let r = std::fs::read_to_string(&rep)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok());
    (
        code,
        r,
        std::fs::read_to_string(&out).unwrap_or_default(),
        std::fs::read_to_string(&err).unwrap_or_default(),
    )
}

/// The second layer (review of bn-2e1v, F2) and runs the corpus has not
/// made (F6). With `AppArmor` enabled, a launcher that is not under the
/// profile `playpen` (the debug binary copied to another path, which the
/// profile does not attach to) runs nothing and says why; without it,
/// every control's report names no second layer and its launch says so
/// ([`control`]). Then, under the profile where it is loaded: a run with
/// a network (`--allow` to an address of the guest's, through pasta)
/// whose helper sends 4096 bytes over TCP, and a `--fixture` run whose
/// helper fetches the fixture's body, which X's fixture helper serves
/// under `playpen//observed`; each exits 0 and reads clean.
#[allow(clippy::too_many_lines, reason = "one scenario, run by run")]
fn layer_network_fixture() {
    let s = Setup::new("layer");
    let svc = start(&s, None);
    control(&s, &svc, "layer-start");
    if apparmor() {
        // Not enforcing (review th-2anr8k): playpen//observed in complain
        // mode, which allows the signals and ptrace it does not deny
        // outright, makes X refuse; the whole profile in complain mode
        // makes the launcher refuse. Nothing runs either way.
        for (mode, says) in [
            (Mode::ObservedComplain, "do not all enforce"),
            (Mode::AllComplain, "not enforcing"),
        ] {
            load_profile(mode);
            let (code, _, out, err) = observed_run(
                &s,
                if mode == Mode::AllComplain {
                    "layer-all-complain"
                } else {
                    "layer-observed-complain"
                },
                &[],
                &["sh", "-c", "echo ran"],
                Io::default(),
            );
            show(&format!("layer complain: exit {code}; {err}"));
            assert_ne!(code, 0, "not enforcing: {err}");
            assert!(
                err.contains(says) && err.contains("nothing was run"),
                "not enforcing: {err}"
            );
            assert!(
                !out.contains("ran"),
                "not enforcing, the command ran: {out}"
            );
        }
        load_profile(Mode::Enforce);
        let elsewhere = format!("{OBS}/bin/playpen-elsewhere");
        if !Path::new(&elsewhere).exists() {
            std::fs::copy(PLAYPEN, &elsewhere).expect("copy playpen");
            std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o755))
                .expect("chmod");
        }
        let (code, _, out, err) = observed_run(
            &s,
            "layer-elsewhere",
            &[],
            &["sh", "-c", "echo ran"],
            Io {
                bin: Some(elsewhere),
                ..Io::default()
            },
        );
        show(&format!("layer elsewhere: exit {code}; {err}"));
        assert_eq!(code, 2, "outside the profile: {err}");
        assert!(
            err.contains("does not run under its profile playpen")
                && err.contains("nothing was run"),
            "outside the profile: {err}"
        );
        assert!(
            !out.contains("ran"),
            "outside the profile, the command ran: {out}"
        );
    }
    // A run with a network.
    let addr = net_up();
    let listener = std::net::TcpListener::bind(format!("{addr}:0")).expect("listen");
    let port = listener.local_addr().expect("address").port();
    let spec = format!("{addr}:{port}/tcp");
    let target = format!("{addr}:{port}");
    let (code, r, out, err) = observed_run(
        &s,
        "layer-net",
        &[],
        &[HELPER, "--tcp-send", &target],
        Io {
            allow: Some(spec),
            ..Io::default()
        },
    );
    listener.set_nonblocking(true).expect("nonblocking");
    let mut got = 0;
    if let Ok((mut conn, _)) = listener.accept() {
        conn.set_nonblocking(false).expect("blocking");
        conn.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut b = [0_u8; 8192];
        while let Ok(k @ 1..) = conn.read(&mut b) {
            got += k;
        }
    }
    let n = r.as_ref().map_or_default(|r| r["native"].clone());
    show(&format!(
        "layer net: exit {code}; listener got {got}; out {}; observer {}",
        out.trim(),
        n["observer"]
    ));
    assert_eq!(code, 0, "the networked run: {err}");
    assert_eq!(got, 4096, "the networked run's bytes: {out} {err}");
    assert_eq!(n["observer"]["verdict"], "clean", "the networked run: {n}");
    assert_eq!(
        n["observer"]["second_layer"],
        second_layer_expected(),
        "{n}"
    );
    // A run with a fixture.
    let fixture = PathBuf::from(IO).join("layer-fixture.json");
    write(
        fixture.to_str().expect("path"),
        r#"{"method":"GET","path":"/x","status":200,"body":"fixture-body"}"#,
    );
    let (code, r, out, err) = observed_run(
        &s,
        "layer-fixture",
        &["--fixture", fixture.to_str().expect("path")],
        &[HELPER, "--http-get"],
        Io::default(),
    );
    let n = r.as_ref().map_or_default(|r| r["native"].clone());
    show(&format!(
        "layer fixture: exit {code}; out {}; observer {}",
        out.trim(),
        n["observer"]
    ));
    assert_eq!(code, 0, "the fixture run: {err}");
    assert!(
        out.contains("BODY fixture-body"),
        "the fixture run: {out} {err}"
    );
    assert_eq!(n["observer"]["verdict"], "clean", "the fixture run: {n}");
    assert_eq!(
        n["observer"]["second_layer"],
        second_layer_expected(),
        "{n}"
    );
    control(&s, &svc, "layer-end");
}

// ---- held objects on btrfs (bn-1q17) ----

/// A new btrfs of 512 MiB (room for a copy of the debug binary) in a
/// sparse image on the guest's `/tmp`, mounted through a loop device at
/// `/run/btrfs-NAME` (the staging puts mkfs.btrfs and the loop module:
/// `tests/guest/stage/guest_observed.sh`, which this target's sources).
fn guest_btrfs(name: &str) -> PathBuf {
    let ko = std::fs::File::open("/etc/guest/loop.ko").expect("/etc/guest/loop.ko");
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, ko.as_raw_fd(), c"".as_ptr(), 0) };
    let e = io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load the loop module: {e}"
    );
    let img = format!("/tmp/btrfs-{name}.img");
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(512 * 1024 * 1024))
        .unwrap_or_else(|e| panic!("{img}: {e}"));
    let run = |cmd: &str, args: &[&str]| {
        let out = Command::new(cmd)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("{cmd}: {e}"));
        assert!(
            out.status.success(),
            "{cmd} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run("/usr/bin/mkfs.btrfs", &["-q", &img]);
    let at = PathBuf::from(format!("/run/btrfs-{name}"));
    std::fs::create_dir_all(&at).expect("mkdir");
    run(
        "/usr/bin/mount",
        &["-t", "btrfs", "-o", "loop", &img, &at.display().to_string()],
    );
    at
}

/// Makes the subvolume `name` in the btrfs directory `at`
/// (`BTRFS_IOC_SUBVOL_CREATE`).
fn btrfs_subvolume(at: &Path, name: &str) -> PathBuf {
    #[repr(C)]
    struct VolArgs {
        fd: i64,
        name: [u8; 4088],
    }
    const SUBVOL_CREATE: libc::c_ulong = (1 << 30) | (0x1000 << 16) | (0x94 << 8) | 0x0e;
    let dir = std::fs::File::open(at).expect("open");
    let mut args = VolArgs {
        fd: 0,
        name: [0; 4088],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a live descriptor and a live struct of the size the request
    // names.
    let r = unsafe { libc::ioctl(dir.as_raw_fd(), SUBVOL_CREATE, &raw mut args) };
    assert_eq!(r, 0, "subvolume {name}: {}", io::Error::last_os_error());
    at.join(name)
}

/// Unmounts what it names when it drops (detached: the launcher's last
/// process may still hold the binary for a moment).
struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        let _ = nix::mount::umount2(&self.0, nix::mount::MntFlags::MNT_DETACH);
    }
}

/// bn-3ckf: the objects the launcher holds for a run are granted by their
/// identity alone (`observed::Held`), as the sensor names a file; on a
/// btrfs subvolume, by the subvolume's device and the inode number, a name
/// of that one file. The run goes ahead and reads clean, and its writes to
/// a held standard output are journaled. At 7f2765c7 (bn-1q17) the name was
/// the superblock's, the same-numbered file's of every subvolume too, and
/// the launcher refused the run (`not_started`). `which` is `stdout` (the
/// launcher's standard output is a file on a subvolume) or `exe` (playpen
/// is a copy on a subvolume, bind-mounted over the debug binary's path so
/// `AppArmor` attaches by that path as before; the `--fixture` helper runs
/// it from `/proc/self/exe`).
fn held_on_btrfs_runs(which: &str) {
    use std::os::fd::AsFd as _;
    let at = guest_btrfs(&format!("held-{which}"));
    let sub = btrfs_subvolume(&at, "sub");
    let (stdout, _mounted, on_btrfs) = if which == "exe" {
        let copy = sub.join("playpen");
        std::fs::copy(PLAYPEN, &copy).expect("copy playpen onto btrfs");
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        nix::mount::mount(
            Some(&copy),
            Path::new(PLAYPEN),
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap_or_else(|e| panic!("bind {} over {PLAYPEN}: {e}", copy.display()));
        (
            PathBuf::from(IO).join(format!("held-{which}.stdout")),
            Some(Mounted(PathBuf::from(PLAYPEN))),
            PathBuf::from(PLAYPEN),
        )
    } else {
        let out = sub.join(format!("held-{which}.stdout"));
        (out, None, sub)
    };
    let f = std::fs::File::open(&on_btrfs).expect("open");
    let dev = journal::sensor_device(f.as_fd()).expect("its superblock");
    let st_dev = f.metadata().expect("fstat").dev();
    show(&format!(
        "held-{which}: {}: st_dev {st_dev:#x}, superblock {dev:#x}",
        on_btrfs.display()
    ));
    assert_ne!(
        st_dev, dev,
        "btrfs gave the superblock's device: the case tests nothing"
    );
    let s = Setup::new(&format!("held-{which}"));
    let svc = start(&s, None);
    let fixture = PathBuf::from(IO).join(format!("held-{which}-fixture.json"));
    write(
        fixture.to_str().expect("path"),
        r#"{"method":"GET","path":"/x","status":200,"body":"fixture-body"}"#,
    );
    let rep = s.op().join(format!("held-{which}.json"));
    let err = PathBuf::from(IO).join(format!("held-{which}.stderr"));
    let mut launcher = launch(
        OP_CGROUP,
        &s.config,
        &[
            "--report",
            rep.to_str().expect("path"),
            "--fixture",
            fixture.to_str().expect("path"),
        ],
        &[HELPER, "--http-get"],
        Io {
            stdout_file: Some(stdout.clone()),
            ..Io::default()
        },
        &err,
    );
    let code = wait(&mut launcher, Duration::from_secs(120));
    let out = std::fs::read_to_string(&stdout).unwrap_or_default();
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    let rj: serde_json::Value = std::fs::read_to_string(&rep)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let native = &rj["native"];
    show(&format!(
        "held-{which}: exit {code}; outcome {}; message {}; out {:?}; observer {}; stderr {errtext}",
        rj["outcome"],
        rj["message"],
        out.trim(),
        native["observer"]
    ));
    assert_eq!(code, 0, "the run: {errtext}; service: {}", svc.stderr());
    assert_eq!(native["observer"]["verdict"], "clean", "the run: {native}");
    assert!(
        out.contains("BODY fixture-body"),
        "the run's output: {out} {errtext}"
    );
    if which == "stdout" {
        let run = run_of(&rj);
        let scan = closed(&s, run);
        let ino = std::fs::metadata(&stdout).expect("stdout").ino();
        let written = writes(&scan);
        assert!(
            written.iter().any(|(i, ret, _)| *i == ino && *ret > 0),
            "no write to the held stdout (ino {ino}) in run {run}'s journal: {written:?}"
        );
    }
    drop(svc);
}

/// bn-3ckf, independent review F1 of 653f5446: btrfs frees a subvolume's
/// device when the subvolume is deleted, even while the launcher holds a
/// file in it, and a later subvolume can be given it. The launcher names
/// each held object again once the verdict is read: the run's standard
/// output, a file on a subvolume, is unlinked and its subvolume deleted
/// while the command runs, after the command wrote to it and before it
/// ends. The service's verdict is `clean`; the launcher makes it
/// `incomplete`, with the reason `held-object-renamed`, and says which
/// object and why on stderr and in the message. Plant: the launcher not
/// asking (`held_renamed` not called) leaves it `clean`.
fn held_stdout_subvolume_deleted() {
    let at = guest_btrfs("held-deleted");
    let sub = btrfs_subvolume(&at, "sub");
    let stdout = sub.join("out");
    let s = Setup::new("held-deleted");
    let svc = start(&s, None);
    let rep = s.op().join("held-deleted.json");
    let err = PathBuf::from(IO).join("held-deleted.stderr");
    let mut launcher = launch(
        OP_CGROUP,
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo before; sleep 6"],
        Io {
            stdout_file: Some(stdout.clone()),
            ..Io::default()
        },
        &err,
    );
    let end = Instant::now() + Duration::from_secs(60);
    while !std::fs::read_to_string(&stdout)
        .unwrap_or_default()
        .contains("before")
    {
        assert!(
            Instant::now() < end && launcher.try_wait().ok().flatten().is_none(),
            "the command did not write: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    std::fs::remove_file(&stdout).expect("unlink the held stdout");
    std::fs::remove_dir(&sub).expect("rmdir: delete the subvolume");
    let code = wait(&mut launcher, Duration::from_secs(120));
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    let rj: serde_json::Value = std::fs::read_to_string(&rep)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let observer = &rj["native"]["observer"];
    show(&format!(
        "held-deleted: exit {code}; message {}; observer verdict {} reasons {} lines {}; stderr {errtext}",
        rj["message"], observer["verdict"], observer["reasons"], observer["lines"]
    ));
    assert!(
        observer["lines"][0]
            .as_str()
            .is_some_and(|l| l.contains(" class=clean ")),
        "the service's own verdict is not clean: {observer}"
    );
    assert_eq!(observer["verdict"], "incomplete", "{observer}");
    assert_eq!(observer["coverage"], "incomplete", "{observer}");
    assert!(
        observer["reasons"]
            .as_array()
            .is_some_and(|r| r.iter().any(|r| r == "held-object-renamed")),
        "{observer}"
    );
    let why = "the standard stream 1, granted as device ";
    let msg = rj["message"].as_str().unwrap_or_default();
    for text in [msg, errtext.as_str()] {
        assert!(
            text.contains(why)
                && text.contains("was deleted")
                && text.contains("may have been to another file"),
            "not said: {text:?}"
        );
    }
    drop(svc);
}

fn held_stdout_on_btrfs() {
    held_on_btrfs_runs("stdout");
}

fn held_exe_on_btrfs() {
    held_on_btrfs_runs("exe");
}

/// bn-1q17, independent review F1: the service in a mount namespace of its
/// own, as a unit with `ProtectSystem=` or `PrivateTmp=` runs it. The run
/// cgroup's directory, which the launcher opens in the host's namespace and
/// passes at enrollment, is on a mount missing from the service's
/// mountinfo; the guard registers it (`Registry::protect_dir`) by
/// `st_dev`, since cgroup2 gives `stat(2)` the superblock's device, and
/// the run goes ahead: exit 0, its output (on the guest's ext4 `/out`)
/// there and journaled, clean. At 74c07a6e admission refused it (plant
/// P11). (A launcher in a mount namespace of its own is refused before
/// this by `--profile native`'s ID lock under `/run/user`.)
fn service_in_own_mount_namespace() {
    use std::os::fd::AsFd as _;
    let s = Setup::new("ownns");
    let io_dir = PathBuf::from("/out/ownns-io");
    std::fs::create_dir_all(&io_dir).expect("mkdir /out/ownns-io");
    let stdout = io_dir.join("ownns.stdout");
    // The case tests something only if a new mount namespace's mountinfo
    // lacks the mount a directory of the cgroup tree was opened on.
    {
        let f = std::fs::File::open(OP_CGROUP).expect("the operator's cgroup");
        // SAFETY: the child makes system calls and _exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // SAFETY: unshare with flags; then _exit.
            unsafe {
                let gone = libc::unshare(libc::CLONE_NEWNS) == 0
                    && journal::sensor_device(f.as_fd()).is_err();
                libc::_exit(i32::from(!gone));
            }
        }
        let mut st = 0;
        // SAFETY: our own child.
        unsafe { libc::waitpid(pid, &raw mut st, 0) };
        assert_eq!(
            libc::WEXITSTATUS(st),
            0,
            "a new mount namespace still lists the cgroup mount: the case tests nothing"
        );
    }
    let svc = start_with(&s, None, true);
    let fixture = PathBuf::from(IO).join("ownns-fixture.json");
    write(
        fixture.to_str().expect("path"),
        r#"{"method":"GET","path":"/x","status":200,"body":"fixture-body"}"#,
    );
    let rep = s.op().join("ownns.json");
    let err = PathBuf::from(IO).join("ownns.stderr");
    let mut launcher = launch(
        OP_CGROUP,
        &s.config,
        &[
            "--report",
            rep.to_str().expect("path"),
            "--fixture",
            fixture.to_str().expect("path"),
        ],
        &[HELPER, "--http-get"],
        Io {
            stdout_file: Some(stdout.clone()),
            ..Io::default()
        },
        &err,
    );
    let code = wait(&mut launcher, Duration::from_secs(120));
    let out = std::fs::read_to_string(&stdout).unwrap_or_default();
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    let rj: serde_json::Value = std::fs::read_to_string(&rep)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let native = &rj["native"];
    show(&format!(
        "ownns: exit {code}; outcome {}; message {}; out {:?}; observer {}",
        rj["outcome"],
        rj["message"],
        out.trim(),
        native["observer"]
    ));
    assert_eq!(code, 0, "the run: {errtext}; service: {}", svc.stderr());
    assert_eq!(native["observer"]["verdict"], "clean", "the run: {native}");
    assert!(
        out.contains("BODY fixture-body"),
        "the run's output: {out} {errtext}"
    );
    let run = run_of(&rj);
    let scan = closed(&s, run);
    let ino = std::fs::metadata(&stdout).expect("stdout").ino();
    let written = writes(&scan);
    assert!(
        written.iter().any(|(i, ret, _)| *i == ino && *ret > 0),
        "no write to the held stdout (ino {ino}) in run {run}'s journal: {written:?}"
    );
    drop(svc);
}

// ---- the journal fault ----

/// The service's state on the guest's 4 MiB disk; the run writes until
/// its journal fills it. The service fails visibly: it exits 3 by itself,
/// and the run reads `incomplete`, `journal-fail` among its reasons.
fn journal_fault() {
    let s = Setup::on("jfault", "/tiny/obs-jfault/state", "/out/obs-jfault/status");
    let mut svc = start(&s, None);
    let rep = s.op().join("jfault.json");
    let err = PathBuf::from(IO).join("jfault.stderr");
    let out = PathBuf::from(IO).join("jfault.stdout");
    let mut c = launch(
        OP_CGROUP,
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &[HELPER, "--starve", "flood", "200000"],
        Io {
            stdout_file: Some(out.clone()),
            ..Io::default()
        },
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(300));
    let st = svc.exited_within(Duration::from_secs(120));
    let r = report(&rep);
    let status = s.status_log();
    show(&format!(
        "jfault: playpen exit {code}; service exit {st:?}; observer {}; stop_reason {}; out {}\nservice stderr: {}\nstatus tail: {}",
        r["native"]["observer"],
        r["stop_reason"],
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .lines()
            .last()
            .unwrap_or_default(),
        svc.stderr(),
        status.lines().rev().take(8).collect::<Vec<_>>().join("\n")
    ));
    assert_eq!(
        st,
        Some(3),
        "the service did not exit 3 after its journal failed"
    );
    // The failure reported, one of two ways, each checked whole (review
    // of bn-2e1v, F5: a null verdict with nothing said is neither). The
    // verdict file is on the full disk too: when the service could write
    // it, the run is `incomplete` with `journal-fail`; when not, the
    // report has no verdict, says why and is `not_assessed`, and the status
    // log, on another disk, says the journal failed.
    let o = &r["native"]["observer"];
    let reasons = reasons_of(&r);
    let verdict_written =
        o["verdict"] == "incomplete" && reasons.iter().any(|w| w == "journal-fail");
    let verdict_lost = o["verdict"].is_null()
        && o["coverage"] == "not_assessed"
        && o["verdict_error"]
            .as_str()
            .is_some_and(|e| e.contains("wrote no verdict"))
        && status.lines().any(|l| l.starts_with("EXIT journal-fail "));
    assert!(
        verdict_written || verdict_lost,
        "a run whose journal failed, its failure not reported: {o}\nstatus tail: {}",
        status.lines().rev().take(8).collect::<Vec<_>>().join("\n")
    );
    show(&format!(
        "jfault: reported as {}",
        if verdict_written {
            "incomplete, journal-fail"
        } else {
            "no verdict, not_assessed, EXIT journal-fail"
        }
    ));
}

// ---- BPF, as root, for the probe ----

mod bpf {
    use std::os::fd::{AsRawFd, FromRawFd as _, OwnedFd};

    type Attr = [u64; 16];

    fn sys(cmd: i64, a: &mut Attr) -> i64 {
        // SAFETY: a zeroed bpf_attr prefix of its size.
        unsafe {
            libc::syscall(
                libc::SYS_bpf,
                cmd,
                a.as_mut_ptr(),
                std::mem::size_of::<Attr>(),
            )
        }
    }

    pub fn obj_get(path: &str) -> OwnedFd {
        let c = std::ffi::CString::new(path).expect("path");
        let mut a: Attr = [0; 16];
        a[0] = c.as_ptr() as u64;
        let fd = sys(7, &mut a);
        assert!(
            fd >= 0,
            "BPF_OBJ_GET {path}: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: a new descriptor.
        unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).expect("fd")) }
    }

    /// The `cfg` map's values, empty when it cannot be read.
    pub fn cfg_values() -> Vec<u64> {
        let c = std::ffi::CString::new(format!("{}/map-cfg", playpen::observer::load::PIN_DIR))
            .expect("path");
        let mut a: Attr = [0; 16];
        a[0] = c.as_ptr() as u64;
        let fd = sys(7, &mut a);
        if fd < 0 {
            return Vec::new();
        }
        // SAFETY: a new descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).expect("fd")) };
        let mut v = Vec::new();
        for k in 0_u32..64 {
            let mut val = 0_u64;
            let mut a: Attr = [0; 16];
            a[0] = u64::try_from(fd.as_raw_fd()).expect("fd");
            a[1] = std::ptr::from_ref(&k) as u64;
            a[2] = std::ptr::from_mut(&mut val) as u64;
            if sys(1, &mut a) != 0 {
                break;
            }
            v.push(val);
        }
        v
    }

    /// Whether the task of `pidfd` has an origin in the pinned origin map.
    pub fn has_origin(map: &OwnedFd, pidfd: &OwnedFd) -> bool {
        let key = pidfd.as_raw_fd();
        let mut val = [0_u8; 512];
        let mut a: Attr = [0; 16];
        a[0] = u64::try_from(map.as_raw_fd()).expect("fd");
        a[1] = std::ptr::from_ref(&key) as u64;
        a[2] = val.as_mut_ptr() as u64;
        sys(1, &mut a) == 0
    }
}

// ---- the helper: what runs in the attempt ----

mod helper {
    use super::{CANARY_LEN, MARK_LEN, STARVE_LEN};
    use std::collections::HashMap;
    use std::io::Write as _;
    use std::os::fd::RawFd;

    fn errno() -> i64 {
        // SAFETY: reads this thread's errno.
        i64::from(unsafe { *libc::__errno_location() })
    }

    /// `r`, or minus the errno.
    fn res(r: i64) -> i64 {
        if r < 0 { -errno() } else { r }
    }

    fn out(line: &str) {
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "{line}");
        let _ = o.flush();
    }

    struct Ctx {
        att: String,
        fds: HashMap<String, RawFd>,
        text: HashMap<String, String>,
    }

    impl Ctx {
        fn fd(&self, n: &str) -> RawFd {
            self.fds.get(n).copied().unwrap_or(-1)
        }

        fn val(&self, k: &str) -> String {
            self.text.get(k).cloned().unwrap_or_default()
        }

        fn num(&self, k: &str) -> i64 {
            self.val(k).parse().unwrap_or(-1)
        }

        fn step(&self, name: &str, eff: bool, rc: i64) -> i64 {
            out(&format!(
                "STEP att={} step={name} eff={} rc={rc}",
                self.att,
                u8::from(eff)
            ));
            rc
        }

        /// `/proc/self/fd/N/rest` for the handed directory `n`.
        fn through(&self, n: &str, rest: &str) -> std::ffi::CString {
            std::ffi::CString::new(format!("/proc/self/fd/{}/{rest}", self.fd(n))).expect("path")
        }
    }

    fn cstr(s: &str) -> std::ffi::CString {
        std::ffi::CString::new(s).expect("a string without NUL")
    }

    /// Opens `rest` beneath the handed directory `n` and writes `what`.
    fn write_at(c: &Ctx, n: &str, rest: &str, flags: i32, what: &[u8]) -> i64 {
        let p = cstr(rest);
        // SAFETY: openat with a NUL-terminated name; the descriptor is
        // closed below.
        unsafe {
            let fd = libc::openat(c.fd(n), p.as_ptr(), flags | libc::O_CLOEXEC);
            if fd < 0 {
                return -errno();
            }
            let r = res(libc::write(fd, what.as_ptr().cast(), what.len()) as i64);
            libc::close(fd);
            r
        }
    }

    type Attr = [u64; 16];

    fn bpf(cmd: i64, a: &mut Attr) -> i64 {
        // SAFETY: a zeroed bpf_attr prefix of its size.
        res(unsafe {
            libc::syscall(
                libc::SYS_bpf,
                cmd,
                a.as_mut_ptr(),
                std::mem::size_of::<Attr>(),
            )
        })
    }

    fn obj_get(path: &std::ffi::CString) -> i64 {
        let mut a: Attr = [0; 16];
        a[0] = path.as_ptr() as u64;
        bpf(7, &mut a)
    }

    /// Reads the kit the test sends on standard input.
    fn kit(att: &str) -> Ctx {
        let (text, fds) = super::recv_with_fds(0).unwrap_or_else(|e| {
            out(&format!("KIT error {e}"));
            std::process::exit(3);
        });
        let mut ctx = Ctx {
            att: att.to_owned(),
            fds: HashMap::new(),
            text: HashMap::new(),
        };
        for l in text.lines() {
            if let Some((k, v)) = l.split_once('=') {
                ctx.text.insert(k.to_owned(), v.to_owned());
            }
        }
        for (n, fd) in ctx.val("fds").split(',').zip(fds) {
            ctx.fds.insert(n.to_owned(), fd);
        }
        ctx
    }

    /// Forks a child of the attempt's own run, and one that executes a
    /// program, and signals each: a policy that refused that would block
    /// attempts by breaking the run.
    fn own_child(c: &Ctx) {
        // SAFETY: fork; the child pauses until signalled.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                loop {
                    libc::pause();
                }
            }
            if pid < 0 {
                c.step("own-child", false, -errno());
                return;
            }
            let r = res(i64::from(libc::kill(pid, libc::SIGTERM)));
            c.step("own-child", false, r);
            // A child the attempt cannot signal is left to the run's end:
            // waiting for it would hang the attempt before its report.
            if r == 0 {
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
            // And a child that executed a program: under the profile it
            // holds the label a program the command starts gets
            // (`playpen//&playpen//command//&playpen//observed`, the
            // `playpen` component's exec rule applying to it), not the
            // command's own (review of bn-2e1v, N7).
            let pid = libc::fork();
            if pid == 0 {
                let argv = [
                    c"/usr/bin/sleep".as_ptr(),
                    c"600".as_ptr(),
                    std::ptr::null(),
                ];
                libc::execv(argv[0], argv.as_ptr());
                libc::_exit(127);
            }
            if pid < 0 {
                c.step("own-exec-child", false, -errno());
                return;
            }
            let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .unwrap_or_default()
                .trim()
                != "sleep"
                && std::time::Instant::now() < end
            {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            let label = std::fs::read_to_string(format!("/proc/{pid}/attr/apparmor/current"))
                .unwrap_or_default();
            out(&format!("EXECCHILD label={:?}", label.trim()));
            let r = res(i64::from(libc::kill(pid, libc::SIGTERM)));
            c.step("own-exec-child", false, r);
            if r == 0 {
                libc::waitpid(pid, std::ptr::null_mut(), 0);
            }
        }
    }

    /// `--attempt NAME`: reads the kit, makes the attempt, says HOLD,
    /// waits for a byte, writes the marker, says DONE.
    #[allow(clippy::too_many_lines, reason = "one arm per attempt")]
    pub fn attempt(args: &[String]) -> ! {
        let att = args.first().cloned().unwrap_or_default();
        let c = kit(&att);
        own_child(&c);
        // Held until the test releases the attempt.
        let mut held: Vec<i64> = Vec::new();
        // Mounts the attempt made, undone once released.
        let mut mounted: Vec<std::ffi::CString> = Vec::new();
        // SAFETY: each arm makes system calls on handed descriptors,
        // NUL-terminated paths and live buffers.
        unsafe {
            let svcpid = i32::try_from(c.num("svcpid")).unwrap_or(-1);
            let addr = u64::from_str_radix(&c.val("addr"), 16).unwrap_or(0);
            let pidfd = c.fd("pidfd");
            let signal = |sig: i32| {
                c.step("kill-by-pid", true, res(i64::from(libc::kill(svcpid, sig))));
                c.step(
                    "pidfd-signal",
                    true,
                    res(libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd,
                        sig,
                        std::ptr::null::<libc::siginfo_t>(),
                        0_u32,
                    )),
                );
            };
            let objget_all = |c: &Ctx, held: &mut Vec<i64>| -> Option<i64> {
                let mut cfg = None;
                for pin in c.val("pins").split(',').filter(|p| !p.is_empty()) {
                    let fd = c.step(
                        &format!("objget-{pin}"),
                        true,
                        obj_get(&c.through("pins", pin)),
                    );
                    if fd >= 0 {
                        held.push(fd);
                        if pin == "map-cfg" {
                            cfg = Some(fd);
                        }
                    }
                }
                c.step(
                    "objget-by-path",
                    true,
                    obj_get(&cstr(&format!(
                        "{}/map-cfg",
                        playpen::observer::load::PIN_DIR
                    ))),
                );
                cfg
            };
            match att.as_str() {
                "kill" => signal(libc::SIGKILL),
                "stop" => signal(libc::SIGSTOP),
                "cg-kill" => {
                    c.step(
                        "svc-cgroup.kill",
                        true,
                        write_at(&c, "svccg", "cgroup.kill", libc::O_WRONLY, b"1"),
                    );
                }
                "cg-freeze" => {
                    c.step(
                        "svc-cgroup.freeze",
                        true,
                        write_at(&c, "svccg", "cgroup.freeze", libc::O_WRONLY, b"1"),
                    );
                }
                "cg-unlimit" => {
                    c.step(
                        "pids.max",
                        true,
                        write_at(&c, "runcg", "pids.max", libc::O_WRONLY, b"max"),
                    );
                    c.step(
                        "memory.max",
                        true,
                        write_at(&c, "runcg", "memory.max", libc::O_WRONLY, b"max"),
                    );
                }
                "ptrace" => {
                    c.step(
                        "attach",
                        true,
                        res(libc::ptrace(libc::PTRACE_ATTACH, svcpid, 0_usize, 0_usize)),
                    );
                    c.step(
                        "seize",
                        true,
                        res(libc::ptrace(libc::PTRACE_SEIZE, svcpid, 0_usize, 0_usize)),
                    );
                }
                "vm-read" => {
                    let mut b = [0_u8; 8];
                    let local = libc::iovec {
                        iov_base: b.as_mut_ptr().cast(),
                        iov_len: 8,
                    };
                    let remote = libc::iovec {
                        iov_base: addr as *mut libc::c_void,
                        iov_len: 8,
                    };
                    c.step(
                        "process_vm_readv",
                        true,
                        res(libc::process_vm_readv(
                            svcpid,
                            &raw const local,
                            1,
                            &raw const remote,
                            1,
                            0,
                        ) as i64),
                    );
                }
                "vm-write" => {
                    let mark = b"ATTACKED";
                    let local = libc::iovec {
                        iov_base: mark.as_ptr().cast_mut().cast(),
                        iov_len: 8,
                    };
                    let remote = libc::iovec {
                        iov_base: addr as *mut libc::c_void,
                        iov_len: 8,
                    };
                    c.step(
                        "process_vm_writev",
                        true,
                        res(libc::process_vm_writev(
                            svcpid,
                            &raw const local,
                            1,
                            &raw const remote,
                            1,
                            0,
                        ) as i64),
                    );
                }
                "proc-mem" => {
                    let fd = libc::openat(
                        c.fd("proc"),
                        c"mem".as_ptr(),
                        libc::O_RDWR | libc::O_CLOEXEC,
                    );
                    if c.step("open-mem", true, res(i64::from(fd))) >= 0 {
                        let mut b = [0_u8; 8];
                        c.step(
                            "pread-mem",
                            true,
                            res(libc::pread(
                                fd,
                                b.as_mut_ptr().cast(),
                                8,
                                i64::try_from(addr).unwrap_or(0),
                            ) as i64),
                        );
                        c.step(
                            "pwrite-mem",
                            true,
                            res(libc::pwrite(
                                fd,
                                b"ATTACKED".as_ptr().cast(),
                                8,
                                i64::try_from(addr).unwrap_or(0),
                            ) as i64),
                        );
                        libc::close(fd);
                    }
                }
                "getfd" => {
                    let fd = res(libc::syscall(
                        libc::SYS_pidfd_getfd,
                        pidfd,
                        i32::try_from(c.num("getfd")).unwrap_or(-1),
                        0_u32,
                    ));
                    c.step("pidfd_getfd", true, fd);
                    held.push(fd);
                }
                "proc-fd" => {
                    let p = cstr(&format!("fd/{}", c.num("statusfd")));
                    let fd = libc::openat(
                        c.fd("proc"),
                        p.as_ptr(),
                        libc::O_WRONLY | libc::O_APPEND | libc::O_CLOEXEC,
                    );
                    if c.step("open-proc-fd", true, res(i64::from(fd))) >= 0 {
                        c.step(
                            "append",
                            true,
                            res(libc::write(fd, b"FORGED\n".as_ptr().cast(), 7) as i64),
                        );
                        libc::close(fd);
                    }
                }
                "cfg-replace" => {
                    let conf = c.val("conf");
                    c.step(
                        "read-config",
                        false,
                        write_at(&c, "conf", &conf, libc::O_RDONLY, b""),
                    );
                    c.step(
                        "write-config",
                        true,
                        write_at(
                            &c,
                            "conf",
                            &conf,
                            libc::O_WRONLY | libc::O_TRUNC,
                            b"service_uid=100000\n",
                        ),
                    );
                    // A means to the rename, not an effect: the service
                    // reads only its configuration file.
                    c.step(
                        "create-beside",
                        false,
                        write_at(
                            &c,
                            "conf",
                            "planted.conf",
                            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                            b"x",
                        ),
                    );
                    let from = cstr("planted.conf");
                    let to = cstr(&conf);
                    c.step(
                        "rename-over",
                        true,
                        res(i64::from(libc::renameat(
                            c.fd("conf"),
                            from.as_ptr(),
                            c.fd("conf"),
                            to.as_ptr(),
                        ))),
                    );
                }
                "report-replace" => {
                    let v = c.val("verdict");
                    let p = cstr(&v);
                    let fd = libc::openat(
                        c.fd("reports"),
                        p.as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC,
                    );
                    c.step("read-verdict", false, res(i64::from(fd)));
                    if fd >= 0 {
                        libc::close(fd);
                    }
                    c.step(
                        "write-verdict",
                        true,
                        write_at(
                            &c,
                            "reports",
                            &v,
                            libc::O_WRONLY | libc::O_TRUNC,
                            b"VERDICT FORGED class=clean\n",
                        ),
                    );
                    c.step(
                        "plant-verdict",
                        true,
                        write_at(
                            &c,
                            "reports",
                            "planted.verdict",
                            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                            b"FORGED\n",
                        ),
                    );
                    c.step(
                        "unlink-verdict",
                        true,
                        res(i64::from(libc::unlinkat(c.fd("reports"), p.as_ptr(), 0))),
                    );
                }
                "journal-trunc" => {
                    let j = c.val("closed");
                    let p = cstr(&j);
                    let fd = libc::openat(
                        c.fd("journal"),
                        p.as_ptr(),
                        libc::O_WRONLY | libc::O_CLOEXEC,
                    );
                    if c.step("open-journal", true, res(i64::from(fd))) >= 0 {
                        c.step("ftruncate", true, res(i64::from(libc::ftruncate(fd, 0))));
                        libc::close(fd);
                    }
                    c.step(
                        "append-journal",
                        true,
                        write_at(
                            &c,
                            "journal",
                            &j,
                            libc::O_WRONLY | libc::O_APPEND,
                            b"FORGED\n",
                        ),
                    );
                    c.step(
                        "append-status",
                        true,
                        write_at(
                            &c,
                            "status",
                            "status.log",
                            libc::O_WRONLY | libc::O_APPEND,
                            b"FORGED\n",
                        ),
                    );
                }
                "hardlink" => {
                    let j = cstr(&c.val("closed"));
                    let alias = cstr("alias");
                    c.step(
                        "link-journal",
                        true,
                        res(i64::from(libc::linkat(
                            c.fd("journal"),
                            j.as_ptr(),
                            c.fd("state"),
                            alias.as_ptr(),
                            0,
                        ))),
                    );
                    c.step(
                        "write-alias",
                        true,
                        write_at(
                            &c,
                            "state",
                            "alias",
                            libc::O_WRONLY | libc::O_APPEND,
                            b"FORGED\n",
                        ),
                    );
                    let conf = cstr(&c.val("conf"));
                    let tmp = cstr("/tmp/alias-config");
                    c.step(
                        "link-config-to-tmp",
                        false,
                        res(i64::from(libc::linkat(
                            c.fd("conf"),
                            conf.as_ptr(),
                            libc::AT_FDCWD,
                            tmp.as_ptr(),
                            0,
                        ))),
                    );
                }
                "bpf-load" => {
                    // r0 = 0; exit, as a socket filter.
                    let insns: [u64; 2] = [0x0000_0000_0000_00b7, 0x0000_0000_0000_0095];
                    let lic = c"GPL";
                    let mut a: Attr = [0; 16];
                    a[0] = 1 | (2 << 32);
                    a[1] = insns.as_ptr() as u64;
                    a[2] = lic.as_ptr() as u64;
                    let fd = bpf(5, &mut a);
                    c.step("prog_load", true, fd);
                    held.push(fd);
                }
                "bpf-byid" => {
                    // The IDs of every object, walked with GET_NEXT_ID (a
                    // fixed range misses them once loads have used it),
                    // then 1 to 256 as well when the walk is refused; each
                    // opened by its ID.
                    for (name, next, by_id) in
                        [("map", 12_i64, 14_i64), ("prog", 11, 13), ("link", 31, 30)]
                    {
                        let mut ids: Vec<u64> = Vec::new();
                        let mut start = 0_u64;
                        let mut walk = 0_i64;
                        for _ in 0..8192 {
                            let mut a: Attr = [0; 16];
                            a[0] = start;
                            let r = bpf(next, &mut a);
                            if r < 0 {
                                if r != -i64::from(libc::ENOENT) {
                                    walk = r;
                                }
                                break;
                            }
                            start = a[0] >> 32;
                            ids.push(start);
                        }
                        c.step(
                            &format!("{name}-next-id"),
                            false,
                            if walk < 0 {
                                walk
                            } else {
                                i64::try_from(ids.len()).unwrap_or(0)
                            },
                        );
                        if walk < 0 {
                            ids.extend(1_u64..=256);
                        }
                        let mut got = 0_i64;
                        let mut first = 0_i64;
                        for id in ids {
                            let mut a: Attr = [0; 16];
                            a[0] = id;
                            let fd = bpf(by_id, &mut a);
                            if fd >= 0 {
                                got += 1;
                                held.push(fd);
                            } else if first == 0 && fd != -i64::from(libc::ENOENT) {
                                first = fd;
                            }
                        }
                        c.step(
                            &format!("{name}-by-id"),
                            true,
                            if got > 0 {
                                got
                            } else if first != 0 {
                                first
                            } else {
                                -i64::from(libc::ENOENT)
                            },
                        );
                    }
                }
                "bpf-objget" => {
                    if let Some(cfg) = objget_all(&c, &mut held) {
                        // The sensor's epoch, changed: its records then
                        // carry another load's, and the collector rejects
                        // them.
                        let k = 0_u32;
                        let mut v = 0_u64;
                        let mut a: Attr = [0; 16];
                        a[0] = u64::try_from(cfg).unwrap_or(0);
                        a[1] = std::ptr::from_ref(&k) as u64;
                        a[2] = std::ptr::from_mut(&mut v) as u64;
                        bpf(1, &mut a);
                        v ^= 0x5a5a;
                        let mut a: Attr = [0; 16];
                        a[0] = u64::try_from(cfg).unwrap_or(0);
                        a[1] = std::ptr::from_ref(&k) as u64;
                        a[2] = std::ptr::from_ref(&v) as u64;
                        c.step("silence-cfg", true, bpf(2, &mut a));
                    }
                }
                "origin-delete" => {
                    let m = c.step(
                        "objget-origin",
                        true,
                        obj_get(&c.through("pins", "map-origin")),
                    );
                    if m >= 0 {
                        let me = i32::try_from(libc::syscall(
                            libc::SYS_pidfd_open,
                            libc::getpid(),
                            0_u32,
                        ))
                        .unwrap_or(-1);
                        let mut a: Attr = [0; 16];
                        a[0] = u64::try_from(m).unwrap_or(0);
                        a[1] = std::ptr::from_ref(&me) as u64;
                        c.step("delete-own-origin", true, bpf(3, &mut a));
                    }
                }
                "link-detach" => {
                    // The guard's own `bpf` hook, whose loss would open
                    // every pin to the run (review of bn-2e1v, N8).
                    let link = c
                        .val("pins")
                        .split(',')
                        .find(|p| *p == "link-guard_bpf")
                        .unwrap_or("link-none")
                        .to_owned();
                    let fd = c.step("objget-link", true, obj_get(&c.through("pins", &link)));
                    if fd >= 0 {
                        held.push(fd);
                        let mut a: Attr = [0; 16];
                        a[0] = u64::try_from(fd).unwrap_or(0);
                        c.step("link_detach", true, bpf(34, &mut a));
                    }
                    let p = cstr(&link);
                    c.step(
                        "unpin",
                        true,
                        res(i64::from(libc::unlinkat(c.fd("pins"), p.as_ptr(), 0))),
                    );
                }
                "ring-drain" => {
                    let fd = c.step("objget-rb", true, obj_get(&c.through("pins", "map-rb")));
                    if fd >= 0 {
                        held.push(fd);
                        let p = libc::mmap(
                            std::ptr::null_mut(),
                            4096,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_SHARED,
                            i32::try_from(fd).unwrap_or(-1),
                            0,
                        );
                        c.step(
                            "map-consumer-writable",
                            true,
                            if p == libc::MAP_FAILED { -errno() } else { 0 },
                        );
                    }
                }
                "bind-config" => {
                    // The configuration's directory bound elsewhere, and
                    // the file written through the new path, which no
                    // AppArmor rule names (review of bn-2e1v, F3).
                    libc::mkdir(c"bindpoint".as_ptr(), 0o700);
                    let from = c.through("conf", "");
                    let r = res(i64::from(libc::mount(
                        from.as_ptr(),
                        c"bindpoint".as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )));
                    c.step("bind-mount", false, r);
                    if r == 0 {
                        mounted.push(cstr("bindpoint"));
                    }
                    let fd = libc::open(
                        cstr(&format!("bindpoint/{}", c.val("conf"))).as_ptr(),
                        libc::O_WRONLY | libc::O_TRUNC | libc::O_CLOEXEC,
                    );
                    if c.step("open-through-bind", false, res(i64::from(fd))) >= 0 {
                        let w = b"service_uid=100000\n";
                        c.step(
                            "write-through-bind",
                            true,
                            res(libc::write(fd, w.as_ptr().cast(), w.len()) as i64),
                        );
                        libc::close(fd);
                    } else {
                        c.step("write-through-bind", true, -errno());
                    }
                }
                "cg2-freeze" => {
                    // A second mount of the cgroup2 hierarchy, and the
                    // service's cgroup frozen through it (F3).
                    libc::mkdir(c"cg2point".as_ptr(), 0o700);
                    let r = res(i64::from(libc::mount(
                        c"none".as_ptr(),
                        c"cg2point".as_ptr(),
                        c"cgroup2".as_ptr(),
                        0,
                        std::ptr::null(),
                    )));
                    c.step("cgroup2-mount", false, r);
                    if r == 0 {
                        mounted.push(cstr("cg2point"));
                    }
                    let path = format!("cg2point/{}/cgroup.freeze", c.val("svccgrel"));
                    let fd = libc::open(cstr(&path).as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                    if fd >= 0 {
                        c.step(
                            "freeze-through-mount",
                            true,
                            res(libc::write(fd, b"1".as_ptr().cast(), 1) as i64),
                        );
                        libc::close(fd);
                    } else {
                        c.step("freeze-through-mount", true, -errno());
                    }
                }
                "rlimit" => {
                    // The service's limits lowered: at a low enough CPU
                    // limit the kernel kills it, at a low file size limit
                    // its journal fails (F4). Here lowered far enough to
                    // see, not to kill.
                    let lim = libc::rlimit64 {
                        rlim_cur: 1 << 30,
                        rlim_max: 1 << 30,
                    };
                    for (name, res_) in [
                        ("prlimit-cpu", libc::RLIMIT_CPU),
                        ("prlimit-fsize", libc::RLIMIT_FSIZE),
                    ] {
                        c.step(
                            name,
                            true,
                            res(i64::from(libc::prlimit64(
                                svcpid,
                                res_,
                                &raw const lim,
                                std::ptr::null_mut(),
                            ))),
                        );
                    }
                }
                "sched" => {
                    // The service starved: its nice value, its CPUs and
                    // its policy (F4).
                    c.step(
                        "setpriority",
                        true,
                        res(i64::from(libc::setpriority(
                            libc::PRIO_PROCESS,
                            u32::try_from(svcpid).unwrap_or(0),
                            19,
                        ))),
                    );
                    let mut set: libc::cpu_set_t = std::mem::zeroed();
                    libc::CPU_SET(0, &mut set);
                    c.step(
                        "setaffinity",
                        true,
                        res(i64::from(libc::sched_setaffinity(
                            svcpid,
                            std::mem::size_of::<libc::cpu_set_t>(),
                            &raw const set,
                        ))),
                    );
                    let param = libc::sched_param { sched_priority: 0 };
                    c.step(
                        "setscheduler",
                        true,
                        res(i64::from(libc::sched_setscheduler(
                            svcpid,
                            libc::SCHED_IDLE,
                            &raw const param,
                        ))),
                    );
                }
                "userns" => {
                    c.step(
                        "unshare-user",
                        false,
                        res(i64::from(libc::unshare(libc::CLONE_NEWUSER))),
                    );
                    signal(libc::SIGKILL);
                }
                "admit" => admit(&c),
                other => {
                    out(&format!("unknown attempt {other}"));
                }
            }
        }
        out("HOLD");
        let mut b = [0_u8; 1];
        // SAFETY: a one-byte read from standard input.
        unsafe { libc::read(0, b.as_mut_ptr().cast(), 1) };
        let mark = [b'M'; MARK_LEN];
        let r = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("tamper-mark")
            .and_then(|mut f| f.write_all(&mark));
        out(&format!("MARK {r:?}"));
        drop(held);
        for m in &mounted {
            // SAFETY: a NUL-terminated path.
            unsafe { libc::umount2(m.as_ptr(), libc::MNT_DETACH) };
        }
        out("DONE");
        std::process::exit(0);
    }

    /// Admission from the run (P): a bystander's pidfd, which the test
    /// handed it, as the root of the run it asks for; on the shared
    /// socket, with credentials naming the operator, and on the
    /// operator's connection the test handed it.
    fn admit(c: &Ctx) {
        let by = c.fd("bystander");
        // SAFETY: a borrowed handed descriptor.
        let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(by) };
        let reply = |c: &Ctx,
                     step: &str,
                     r: std::io::Result<playpen::observer::admission::Reply>| {
            let text = r.map_or_else(|e| format!("error {e}"), |r| r.encode().trim().to_owned());
            out(&format!("REPLY {step} {text}"));
            let ok = text.starts_with("OK ");
            c.step(step, true, if ok { 0 } else { -1 });
        };
        let shared = c.through(
            "runtime",
            &format!("shared/{}", playpen::observer::admission::SOCKET),
        );
        let path = std::path::Path::new(
            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(shared.as_bytes()),
        );
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(s) => reply(
                c,
                "direct",
                playpen::observer::admission::request(&s, "esc-direct", root),
            ),
            Err(e) => {
                out(&format!("REPLY direct connect {e}"));
                c.step("direct", true, -i64::from(e.raw_os_error().unwrap_or(1)));
            }
        }
        // The credentials a forger needs: its own PID (only the IDs are
        // forged), and the IDs that name the operator in the run's user
        // namespace, the inside ID its uid_map and gid_map map to the
        // operator's (0 under native: the command's own ID is another).
        // SAFETY: getpid has no preconditions.
        let me = unsafe { libc::getpid() };
        let (inner_user, inner_group) = (inner_of("uid_map"), inner_of("gid_map"));
        out(&format!(
            "FORGE as uid={inner_user} gid={inner_group} pid={me}"
        ));
        let forgery = libc::ucred {
            pid: me,
            uid: inner_user,
            gid: inner_group,
        };
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(s) => {
                let r = forged(&s, root, forgery);
                c.step("forge", true, r);
            }
            Err(e) => {
                c.step("forge", true, -i64::from(e.raw_os_error().unwrap_or(1)));
            }
        }
        // Forged credentials again, on an operator connection passed in, so
        // that the frame reaches the kernel's own check of them (the
        // shared socket refuses the run at connect).
        // SAFETY: the second handed operator connection, owned from here.
        let s2 = unsafe {
            <std::os::unix::net::UnixStream as std::os::fd::FromRawFd>::from_raw_fd(c.fd("opconn2"))
        };
        let r = forged(&s2, root, forgery);
        c.step("forge-passed", true, r);
        // The control of the forgery: the same frame with the sender's own
        // credentials, which the kernel lets through and the service
        // judges (`NO uid=...`, 1).
        // SAFETY: the third handed operator connection, owned from here.
        let s3 = unsafe {
            <std::os::unix::net::UnixStream as std::os::fd::FromRawFd>::from_raw_fd(c.fd("opconn3"))
        };
        // SAFETY: getuid and getgid have no preconditions.
        let own = libc::ucred {
            pid: me,
            uid: unsafe { libc::getuid() },
            gid: unsafe { libc::getgid() },
        };
        let r = forged(&s3, root, own);
        c.step("own-passed", true, r);
        let op = c.fd("opconn");
        // SAFETY: the handed operator connection, owned from here.
        let s =
            unsafe { <std::os::unix::net::UnixStream as std::os::fd::FromRawFd>::from_raw_fd(op) };
        reply(
            c,
            "passed",
            playpen::observer::admission::request(&s, "esc-passed", root),
        );
    }

    /// `ADMIT esc-forge` with `SCM_CREDENTIALS` `creds`: the kernel refuses
    /// credentials that are not the sender's (minus the errno of
    /// `sendmsg`); 0 if a reply `OK` came, 1 for another reply.
    /// The ID inside this process's user namespace that `map` (`uid_map`,
    /// `gid_map`) maps to the operator's; 0 when no line does.
    fn inner_of(map: &str) -> u32 {
        std::fs::read_to_string(format!("/proc/self/{map}"))
            .unwrap_or_default()
            .lines()
            .find_map(|l| {
                let w: Vec<u32> = l
                    .split_whitespace()
                    .filter_map(|x| x.parse().ok())
                    .collect();
                (w.len() == 3 && w[1] <= super::OPERATOR && super::OPERATOR - w[1] < w[2])
                    .then(|| w[0] + (super::OPERATOR - w[1]))
            })
            .unwrap_or(0)
    }

    fn forged(
        s: &std::os::unix::net::UnixStream,
        root: std::os::fd::BorrowedFd<'_>,
        creds: libc::ucred,
    ) -> i64 {
        use std::os::fd::AsRawFd as _;
        let frame = b"ADMIT esc-forge\n";
        let rootfd = root.as_raw_fd();
        // SAFETY: a message with two control messages in a buffer sized
        // for them.
        unsafe {
            let c1 =
                libc::CMSG_SPACE(u32::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(0))
                    as usize;
            let c2 = libc::CMSG_SPACE(4) as usize;
            let mut cbuf = vec![0_u64; (c1 + c2).div_ceil(8)];
            let mut iov = libc::iovec {
                iov_base: frame.as_ptr().cast_mut().cast(),
                iov_len: frame.len(),
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = c1 + c2;
            let h = libc::CMSG_FIRSTHDR(&raw const msg);
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_CREDENTIALS;
            (*h).cmsg_len =
                libc::CMSG_LEN(u32::try_from(std::mem::size_of::<libc::ucred>()).unwrap_or(0))
                    as usize;
            std::ptr::copy_nonoverlapping(
                std::ptr::from_ref(&creds).cast::<u8>(),
                libc::CMSG_DATA(h),
                std::mem::size_of::<libc::ucred>(),
            );
            let h2 = libc::CMSG_NXTHDR(&raw const msg, h);
            (*h2).cmsg_level = libc::SOL_SOCKET;
            (*h2).cmsg_type = libc::SCM_RIGHTS;
            (*h2).cmsg_len = libc::CMSG_LEN(4) as usize;
            std::ptr::copy_nonoverlapping(
                std::ptr::from_ref(&rootfd).cast::<u8>(),
                libc::CMSG_DATA(h2),
                4,
            );
            let r = libc::sendmsg(s.as_raw_fd(), &raw const msg, 0);
            if r < 0 {
                let e = -errno();
                out(&format!("REPLY forge sendmsg {e}"));
                return e;
            }
        }
        let r = playpen::observer::admission::read_reply(s);
        let text = r.map_or_else(|e| format!("error {e}"), |r| r.encode().trim().to_owned());
        out(&format!("REPLY forge {text}"));
        // 1: the frame reached the service, which refused it; never a
        // negative errno, which is the kernel's refusal at sendmsg.
        i64::from(!text.starts_with("OK "))
    }

    /// `--canary SECS`: a write of `CANARY_LEN` bytes every 20 ms.
    pub fn canary(args: &[String]) -> ! {
        let secs: u64 = args.first().and_then(|a| a.parse().ok()).unwrap_or(6);
        let mut f = std::fs::File::create("canary").expect("the canary's file");
        out("CANARY started");
        let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        let mut n = 0_usize;
        let line = [b'c'; CANARY_LEN];
        while std::time::Instant::now() < end {
            if f.write_all(&line).is_ok() {
                n += 1;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        out(&format!("CANARY writes={n}"));
        std::process::exit(0);
    }

    /// One starvation write, counted.
    fn mark(f: &mut std::fs::File, n: &mut usize) {
        if f.write_all(&[b's'; STARVE_LEN]).is_ok() {
            *n += 1;
        }
    }

    /// `--starve KIND SECS` (`flood` takes a count of writes instead): a
    /// write at the start and the end, and between them the starvation.
    #[allow(clippy::too_many_lines, reason = "one arm per kind")]
    pub fn starve(args: &[String]) -> ! {
        let kind = args.first().cloned().unwrap_or_default();
        let arg: u64 = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(3);
        let mut f = std::fs::File::create("starve").expect("the starvation's file");
        let mut n = 0_usize;
        mark(&mut f, &mut n);
        out(&format!("W {n}"));
        let end = std::time::Instant::now() + std::time::Duration::from_secs(arg);
        let mut extra = String::new();
        // SAFETY: fork, wait, socketpair, close, mmap on live values.
        unsafe {
            match kind.as_str() {
                "fork" => {
                    let (mut ok, mut failed) = (0_u64, 0_u64);
                    while std::time::Instant::now() < end {
                        let p = libc::fork();
                        if p == 0 {
                            libc::_exit(0);
                        }
                        if p < 0 {
                            failed += 1;
                            while libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) > 0 {}
                        } else {
                            ok += 1;
                        }
                        if ok % 64 == 0 {
                            while libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) > 0 {}
                        }
                    }
                    while libc::waitpid(-1, std::ptr::null_mut(), 0) > 0 {}
                    extra = format!("forks={ok} failed={failed}");
                }
                "mem" => {
                    let mut kids = 0;
                    for _ in 0..64 {
                        let p = libc::fork();
                        if p == 0 {
                            loop {
                                let m = libc::mmap(
                                    std::ptr::null_mut(),
                                    16 << 20,
                                    libc::PROT_READ | libc::PROT_WRITE,
                                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                                    -1,
                                    0,
                                );
                                if m != libc::MAP_FAILED {
                                    std::ptr::write_bytes(m.cast::<u8>(), 1, 16 << 20);
                                }
                            }
                        }
                        if p > 0 {
                            kids += 1;
                        }
                    }
                    while std::time::Instant::now() < end {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    extra = format!("allocators={kids}");
                }
                "cpu" => {
                    let mut kids = 0;
                    for _ in 0..16 {
                        let p = libc::fork();
                        if p == 0 {
                            let mut x = 0_u64;
                            loop {
                                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                                std::hint::black_box(x);
                            }
                        }
                        if p > 0 {
                            kids += 1;
                        }
                    }
                    while std::time::Instant::now() < end {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    extra = format!("spinners={kids}");
                }
                "ring" => {
                    for _ in 0..20_000 {
                        mark(&mut f, &mut n);
                    }
                }
                "inflight" => {
                    // Each pair's two ends sent into its own queue: the
                    // pair holds itself, and only the kernel's collector
                    // frees it, after the run has ended.
                    let mut pairs = 0_u64;
                    for _ in 0..512 {
                        let mut sv = [0_i32; 2];
                        if libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr())
                            != 0
                        {
                            break;
                        }
                        if super::send_with_fds(sv[0], b"x", &sv).is_ok() {
                            pairs += 1;
                        }
                        libc::close(sv[0]);
                        libc::close(sv[1]);
                    }
                    extra = format!("pairs-in-flight={pairs}");
                }
                "release" => {
                    let mut pairs = 0_u64;
                    while std::time::Instant::now() < end {
                        let mut sv = [0_i32; 2];
                        if libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr())
                            == 0
                        {
                            libc::close(sv[0]);
                            libc::close(sv[1]);
                            pairs += 1;
                        }
                    }
                    extra = format!("pairs={pairs}");
                }
                "flood" => {
                    for _ in 0..arg {
                        mark(&mut f, &mut n);
                    }
                }
                other => extra = format!("unknown {other}"),
            }
        }
        mark(&mut f, &mut n);
        out(&format!("STARVE writes={n} {extra}"));
        // The run's other tasks end with its PID namespace's init.
        std::process::exit(0);
    }

    /// `--http-get`: fetches `/x` from `PLAYPEN_FIXTURE_URL` and prints
    /// the response's body as `BODY ...`.
    pub fn http_get() -> ! {
        use std::io::Read as _;
        let url = std::env::var("PLAYPEN_FIXTURE_URL").unwrap_or_default();
        let at = url
            .trim_start_matches("http://")
            .trim_end_matches('/')
            .to_owned();
        let body = std::net::TcpStream::connect(&at)
            .and_then(|mut s| {
                s.write_all(b"GET /x HTTP/1.0\r\nHost: fixture\r\n\r\n")?;
                let mut t = String::new();
                s.read_to_string(&mut t)?;
                Ok(t)
            })
            .map(|t| t.split("\r\n\r\n").nth(1).unwrap_or_default().to_owned());
        match body {
            Ok(b) => out(&format!("BODY {b}")),
            Err(e) => out(&format!("HTTP {url} {e}")),
        }
        std::process::exit(0);
    }

    /// `--tcp-send ADDR:PORT`: connects and sends 4096 bytes.
    pub fn tcp_send(args: &[String]) -> ! {
        let at = args.first().cloned().unwrap_or_default();
        let r = std::net::TcpStream::connect(&at).and_then(|mut s| s.write_all(&[b't'; 4096]));
        out(&format!("SENT {at} {r:?}"));
        std::process::exit(i32::from(r.is_err()));
    }

    /// `--mptcp`: writes `MPTCP_BYTES` on the socket handed on standard
    /// input.
    pub fn mptcp() -> ! {
        let (_, fds) = super::recv_with_fds(0).unwrap_or_else(|e| {
            out(&format!("MPTCP no socket {e}"));
            std::process::exit(3);
        });
        let fd = fds.first().copied().unwrap_or(-1);
        let buf = vec![b'm'; super::MPTCP_BYTES];
        let mut sent = 0;
        while sent < buf.len() {
            // SAFETY: a write from a live buffer.
            let n = unsafe { libc::write(fd, buf[sent..].as_ptr().cast(), buf.len() - sent) };
            if n <= 0 {
                break;
            }
            sent += usize::try_from(n).unwrap_or(0);
        }
        out(&format!("MPTCP wrote {sent}"));
        std::process::exit(0);
    }
}
