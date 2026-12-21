//! A host reset with a run open (bn-24co; docs/sandbox-plan.md 14.17,
//! 19.2 "crash recovery", LIFE-06). Run as root in a disposable KVM guest
//! that boots systemd twice on the same disks:
//! `tests/guest/run.sh guest_reboot`.
//!
//! `the_run_a_reset_cut_off_is_epoch_lost_before_its_slot_is_reused`:
//! - Boot 1: the debug binary installed at `/usr/local/bin/playpen` and the
//!   service installed from it (enabled, so the next boot starts it); the
//!   operator's run admitted and its writes journaled. The test saves the
//!   run, its slot and the epoch on the root disk, prints the reboot marker
//!   (`=== playpen-guest reboot TOKEN`) on the console, and resets the
//!   guest with `sysrq b`: no stop, no `ExecStopPost`, nothing synced but
//!   what the service synced itself.
//! - Boot 2: the guest's systemd starts the enabled unit at boot. The run
//!   is `EPOCHLOST` (epoch 1 lost, now epoch 2), in its journal and on the
//!   status log, has no `CLOSE`, and reads incomplete. The status log's
//!   `EPOCHLOST` line comes before any admission of the new boot, and the
//!   first run admitted then, on the old run's slot, has epoch 2 and closes
//!   complete (nothing against it but that an `ADMIT` run has no policy).
//!   A bystander of boot 2, started before the service with the PID the
//!   old run's root had (`tests/guest/stage/guest_reboot.sh`), is alive,
//!   not stopped or frozen, with no signal pending: recovery acted on no
//!   PID from the earlier boot. A racer of boot 2, started before the
//!   service and not waiting for it, connects to the operator's socket
//!   while the service starts (before it is ready) and asks for
//!   admission: its `ADMIT` comes after the `EPOCHLOST` (review: N8 of
//!   bn-24co). Uninstall then goes through.
//!
//! The bystander's PID is certain, not raced for (bn-rc0h). Boot 1 forks
//! the run root at or just above [`ROOT_PID_FLOOR`] (through
//! `ns_last_pid`, so other forks of that moment only push it higher), and
//! boot 2's bystander is this binary's `--bystander` mode, which asks
//! `clone3` for that exact PID (`set_tid`). The kernel gives it or refuses
//! with `EEXIST`; no fork of boot 2 gets there first, since boot 2 counts
//! its PIDs from 1 and is near 150 when the bystander starts. A refusal is
//! written down with the PID's holder, and the case fails with it.
//!
//! Green does not prove a host's own boot: the guest's systemd has none of
//! a distribution's units, journald, udev or logind.
//!
//! The parties are forked from main, so this target has no libtest harness.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

#[path = "common/lifecycle.rs"]
mod lifecycle;

use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::path::Path;
use std::time::Duration;

use lifecycle::{
    Root, admit, assert_complete, assert_epoch_lost, boot, closed_complete, config, install, kinds,
    observer, open_epoch, put_binary, said, scan, show, status_log, unit, wait_active,
    wait_journal, writes_to,
};
use playpen::observer::journal::{Kind, RunId};

/// The debug binary cargo built with the tests.
const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");

/// What boot 1 leaves for boot 2, on the root disk.
const STATE: &str = "/var/lib/playpen-reboot-test";

const NAME: &str = "the_run_a_reset_cut_off_is_epoch_lost_before_its_slot_is_reused";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|a| a == BYSTANDER_MODE) {
        start_bystander();
        return;
    }
    if args.first().is_some_and(|a| a == RACER_MODE) {
        race();
        return;
    }
    if args.iter().any(|a| a == "--list") {
        println!("{NAME}: test");
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    if !(filters.is_empty() || filters.iter().any(|f| NAME.contains(f.as_str()))) {
        println!(
            "\nrunning 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out"
        );
        return;
    }
    println!("\nrunning 1 test");
    let asked = args
        .iter()
        .any(|a| a == "--include-ignored" || a == "--ignored");
    if !(asked && lifecycle::in_guest()) {
        println!(
            "test {NAME} ... ignored, needs root in a disposable guest that boots systemd twice: tests/guest/run.sh guest_reboot"
        );
        println!("\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out");
        return;
    }
    lifecycle::host();
    let b = boot();
    println!("--- {NAME} (boot {b})");
    let result = std::panic::catch_unwind(|| match b {
        1 => before_the_reset(),
        2 => after_the_reset(),
        n => panic!("boot {n}: this test boots the guest twice"),
    });
    match result {
        Ok(()) => {
            println!("test {NAME} ... ok");
            println!(
                "\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
            );
        }
        Err(e) => {
            let why = e
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default();
            println!("test {NAME} ... FAILED\n{why}\n");
            println!(
                "\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
            );
            std::process::exit(101);
        }
    }
}

/// Boot 1: install, admit a run, write, and reset the guest mid-run.
fn before_the_reset() {
    put_binary(PLAYPEN);
    install();
    let u = unit(&["UnitFileState"]);
    assert_eq!(u["UnitFileState"], "enabled", "{u:?}");
    let cfg = config();
    // The root's PID, far above any that boot 2 reaches before its
    // bystander starts: the next fork gets ROOT_PID_FLOOR or, if others
    // fork at that moment, a PID above it.
    std::fs::write(
        "/proc/sys/kernel/ns_last_pid",
        format!("{}", ROOT_PID_FLOOR - 1),
    )
    .expect("set ns_last_pid for the root's PID");
    let root = Root::start(Path::new("/tmp/run-reset"));
    assert!(
        root.pid >= ROOT_PID_FLOOR,
        "the root has PID {}, under {ROOT_PID_FLOOR}",
        root.pid
    );
    let a = admit(&cfg, &root);
    root.write(4);
    let s = wait_journal(&cfg, a.run, "held 4 writes", |s| {
        writes_to(s, root.ino) == 4
    });
    let epoch = open_epoch(&s);
    show(&format!(
        "boot 1: run {} on slot {} in epoch {epoch:016x}: {:?}",
        a.run,
        a.slot,
        kinds(&s)
    ));
    // What boot 2 checks against, synced.
    {
        let mut f = std::fs::File::create(STATE).expect("the state file");
        writeln!(f, "{} {} {epoch} {}", a.run.0, a.slot, root.ino).expect("write the state");
        f.sync_all().expect("fsync the state");
        std::fs::File::open("/var/lib")
            .and_then(|d| d.sync_all())
            .expect("fsync /var/lib");
        // The PID the second boot's bystander takes before the service
        // starts (tests/guest/stage/guest_reboot.sh).
        let mut f = std::fs::File::create(BYSTANDER_PID).expect("the bystander's PID file");
        writeln!(f, "{}", root.pid).expect("write the root's PID");
        f.sync_all().expect("fsync the bystander's PID file");
        std::fs::File::open("/etc/guest")
            .and_then(|d| d.sync_all())
            .expect("fsync /etc/guest");
    }
    root.write(2);
    show("boot 1: resetting the guest with the run open");
    // This output goes to the results disk: synced, as nothing else is.
    let _ = std::io::stdout().flush();
    // SAFETY: fsync of this process's standard output.
    unsafe { libc::fsync(std::io::stdout().as_raw_fd()) };
    let token = std::fs::read_to_string("/etc/guest/token").expect("the guest's token");
    let mut console = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/console")
        .expect("the console");
    writeln!(console, "=== playpen-guest reboot {}", token.trim()).expect("the reboot marker");
    // The marker out on the serial line before the reset, which would
    // cut it off (and the kernel's own line would run into it).
    // SAFETY: tcdrain on the console's live descriptor.
    unsafe { libc::tcdrain(console.as_raw_fd()) };
    drop(console);
    std::thread::sleep(Duration::from_millis(500));
    std::fs::write("/proc/sysrq-trigger", "b").expect("reset the guest");
    std::thread::sleep(Duration::from_secs(30));
    panic!("the guest did not reset");
}

/// The PID of the first boot's run root, for the second boot's bystander.
const BYSTANDER_PID: &str = "/etc/guest/bystander-pid";

/// The lowest PID boot 1 gives its run root. The guest's `pid_max` is
/// 32768 (4 CPUs), and boot 2 has forked some 150 processes when its
/// bystander starts.
const ROOT_PID_FLOOR: libc::pid_t = 20000;

/// The argument that runs [`start_bystander`] instead of the case.
const BYSTANDER_MODE: &str = "--bystander";

/// The bystander's PID, once it runs (written by [`start_bystander`]).
const BYSTANDER_RAN: &str = "/run/playpen-guest-bystander";

/// Why [`start_bystander`] has no bystander, when it has none.
const BYSTANDER_REFUSED: &str = "/run/playpen-guest-bystander.refused";

/// `struct clone_args` up to `cgroup` (`CLONE_ARGS_SIZE_VER2`).
#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// `--bystander`, run in boot 2 by playpen-guest-bystander.service before
/// the observer's unit (`tests/guest/stage/guest_reboot.sh`): leaves
/// `sleep` running with the PID boot 1's run root had, made with `clone3`
/// and `set_tid`, and writes that PID to [`BYSTANDER_RAN`]. When the
/// kernel refuses the PID, it writes why, and the PID's holder, to
/// [`BYSTANDER_REFUSED`] instead: the case then fails with that.
fn start_bystander() {
    let want: libc::pid_t = std::fs::read_to_string(BYSTANDER_PID)
        .expect("boot 1's root PID")
        .trim()
        .parse()
        .expect("a PID");
    let path = c"/usr/bin/sleep";
    let sleep_argv = [c"sleep".as_ptr(), c"1000000".as_ptr(), std::ptr::null()];
    let set_tid = [want];
    let args = CloneArgs {
        exit_signal: u64::try_from(libc::SIGCHLD).expect("SIGCHLD"),
        set_tid: set_tid.as_ptr() as u64,
        set_tid_size: 1,
        ..CloneArgs::default()
    };
    // SAFETY: clone3 without CLONE_VM and with no stack is fork-like: the
    // child gets a copy of this process, single-threaded here (main has
    // started nothing), and only execs or exits. `args`, `set_tid` and
    // the exec's strings outlive the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const args,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if r == 0 {
        // SAFETY: the child execs from strings that live in this image,
        // and ends with _exit if the exec fails.
        unsafe {
            libc::execv(path.as_ptr(), sleep_argv.as_ptr());
            libc::_exit(127);
        }
    }
    if r < 0 {
        let e = std::io::Error::last_os_error();
        let holder = std::fs::read_to_string(format!("/proc/{want}/comm")).map_or_else(
            |e| format!("no /proc/{want}/comm: {e}"),
            |c| c.trim().to_owned(),
        );
        let why = format!("clone3 with set_tid {want}: {e} (PID {want} holder: {holder})");
        println!("=== bystander: {why}");
        std::fs::write(BYSTANDER_REFUSED, format!("{why}\n")).expect("write the refusal");
        return;
    }
    let got = libc::pid_t::try_from(r).expect("a PID");
    assert_eq!(
        got, want,
        "clone3 gave the bystander another PID than set_tid's"
    );
    // SAFETY: getpid has no preconditions.
    let me = unsafe { libc::getpid() };
    println!("=== bystander: PID {got}, made by PID {me} of this boot's own count");
    std::fs::write(BYSTANDER_RAN, format!("{got}\n")).expect("write the bystander's PID");
}

/// The argument that runs [`race`] instead of the case.
const RACER_MODE: &str = "--racer";

/// What [`race`] got, once it ran: `AT REPLY` ([`lifecycle::race_admit`]).
const RACER_RAN: &str = "/run/playpen-guest-racer";

/// `--racer`, run in boot 2 by playpen-guest-racer.service, which starts
/// before the observer's unit and does not wait for it
/// (`tests/guest/stage/guest_reboot.sh`): a root of the operator's asks
/// for admission as soon as the starting service's operator socket takes a
/// connection, which it does before the service's recovery (review: N8 of
/// bn-24co). The run admitted ends at once; what the racer got is written
/// to [`RACER_RAN`].
fn race() {
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-racer"));
    let line = lifecycle::race_admit(&cfg, &root, Duration::from_secs(120));
    root.exit();
    println!("=== racer: {line}");
    std::fs::write(RACER_RAN, format!("{line}\n")).expect("write what the racer got");
}

/// What boot 2's racer got: the monotonic time it connected at, in
/// microseconds, and the run admitted, waited for up to 120 s.
fn racer() -> (u64, RunId) {
    let end = std::time::Instant::now() + Duration::from_secs(120);
    let line = loop {
        if let Ok(l) = std::fs::read_to_string(RACER_RAN) {
            break l;
        }
        assert!(
            std::time::Instant::now() < end,
            "boot 2's racer wrote nothing to {RACER_RAN}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    let w: Vec<&str> = line.split_whitespace().collect();
    match w.as_slice() {
        [at, "ok", run, _slot] => (
            at.parse().expect("a time"),
            RunId(u64::from_str_radix(run, 16).expect("a run id")),
        ),
        _ => panic!("the racer was not admitted: {line}"),
    }
}

/// The bystander of the second boot: a process of this boot with the PID
/// the first boot's run root had, started before the service (and so
/// before its recovery). Its PID.
fn bystander() -> u32 {
    let want: u32 = std::fs::read_to_string(BYSTANDER_PID)
        .expect("boot 1's root PID")
        .trim()
        .parse()
        .expect("a PID");
    let got = std::fs::read_to_string(BYSTANDER_RAN).unwrap_or_else(|e| {
        let why = std::fs::read_to_string(BYSTANDER_REFUSED).map_or_else(
            |r| format!("{BYSTANDER_RAN}: {e}; {BYSTANDER_REFUSED}: {r}"),
            |w| w.trim().to_owned(),
        );
        panic!("no bystander with PID {want}: {why}")
    });
    let got: u32 = got.trim().parse().expect("a PID");
    assert_eq!(got, want, "the bystander's PID");
    let u = unit(&["ActiveEnterTimestampMonotonic"]);
    show(&format!(
        "boot 2: bystander PID {got}, the old run root's; the service active since {u:?}"
    ));
    got
}

/// Asserts that the bystander is alive, neither stopped nor frozen, with
/// no signal pending or received but its own, and ends it.
fn check_bystander(pid: u32) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_else(|e| panic!("the bystander (PID {pid}) is gone: {e}"));
    let field = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .map_or("", str::trim)
            .to_owned()
    };
    show(&format!(
        "boot 2: bystander {pid}: State {}, SigPnd {}, ShdPnd {}",
        field("State:"),
        field("SigPnd:"),
        field("ShdPnd:")
    ));
    assert_eq!(field("Name:"), "sleep", "PID {pid} is not the bystander");
    assert!(field("State:").starts_with('S'), "{status}");
    assert_eq!(field("SigPnd:"), "0000000000000000", "{status}");
    assert_eq!(field("ShdPnd:"), "0000000000000000", "{status}");
    let frozen = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()
        .and_then(|c| {
            c.lines()
                .next()
                .map(|l| l.trim_start_matches("0::").to_owned())
        })
        .and_then(|cg| std::fs::read_to_string(format!("/sys/fs/cgroup{cg}/cgroup.events")).ok())
        .is_some_and(|e| e.lines().any(|l| l == "frozen 1"));
    assert!(!frozen, "the bystander's cgroup is frozen");
    // SAFETY: kill of the bystander, alive as checked above.
    unsafe { libc::kill(libc::pid_t::try_from(pid).expect("pid"), libc::SIGTERM) };
}

/// Boot 2: the racer connected while the service was starting, before it
/// was ready (review: N8 of bn-24co), and its run closed; its run. That
/// its admission waited for the recovery, the order of the status log's
/// lines shows.
fn raced(cfg: &playpen::observer::service::Config) -> RunId {
    let (connected, racer_run) = racer();
    let ready: u64 = unit(&["ActiveEnterTimestampMonotonic"])["ActiveEnterTimestampMonotonic"]
        .parse()
        .expect("the service's ActiveEnterTimestampMonotonic");
    show(&format!(
        "boot 2: the racer connected at {connected} us, the service was ready at {ready} us; run {racer_run}"
    ));
    assert!(
        connected > 0 && connected < ready,
        "the racer connected at {connected} us, not before the service was ready at {ready} us: it did not race the start"
    );
    wait_journal(cfg, racer_run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    racer_run
}

/// Boot 2: what the service made of the run the reset cut off.
fn after_the_reset() {
    let text = std::fs::read_to_string(STATE).expect("boot 1's state");
    let w: Vec<u64> = text
        .split_whitespace()
        .map(|v| v.parse().expect("a number"))
        .collect();
    let [run, slot, epoch, ino] = w[..] else {
        panic!("boot 1's state: {text:?}");
    };
    let run = RunId(run);
    // Enabled, so the boot started it.
    let pid = wait_active(0, Duration::from_secs(60));
    show(&format!("boot 2: the service runs as PID {pid}"));
    let bystander = bystander();
    let cfg = config();
    let racer_run = raced(&cfg);
    let s = scan(&cfg, run);
    show(&format!("boot 2: run {run}'s journal: {:?}", kinds(&s)));
    assert_eq!(open_epoch(&s), epoch);
    assert!(
        s.records.iter().any(|r| r.kind == Kind::EpochLost),
        "no EPOCHLOST in {:?}",
        kinds(&s)
    );
    assert!(
        !s.records.iter().any(|r| r.kind == Kind::Close),
        "a CLOSE in {:?}",
        kinds(&s)
    );
    // The writes the service synced before the reset (its journal is
    // synced at most every 50 ms at a flush, so some of the last may be
    // gone).
    show(&format!(
        "boot 2: run {run}'s journal holds {} of the root's 6 writes",
        writes_to(&s, ino)
    ));
    assert_epoch_lost(&cfg, run);
    // A new run, on the old run's slot, after the reconciliation.
    let mut root = Root::start(Path::new("/tmp/run-after"));
    let b = admit(&cfg, &root);
    root.write(3);
    root.exit();
    let sb = wait_journal(&cfg, b.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    assert!(closed_complete(&sb), "{:?}", kinds(&sb));
    let now = open_epoch(&sb);
    assert_ne!(now, epoch, "the boot gave a new epoch");
    assert_eq!(b.slot, slot, "the new run has the old run's slot");
    assert_eq!(writes_to(&sb, root.ino), 3);
    assert_complete(&cfg, b.run);
    let log = status_log(&cfg);
    let lines: Vec<&str> = log.lines().collect();
    let lost = lines
        .iter()
        .position(|l| l.starts_with(&format!("EPOCHLOST run={run} ")))
        .unwrap_or_else(|| panic!("no EPOCHLOST line for {run} in {log}"));
    assert_eq!(
        lines[lost],
        format!("EPOCHLOST run={run} epoch={epoch:016x} now={now:016x}"),
    );
    // The status log's admissions: the old run's in boot 1, then, after its
    // EPOCHLOST, the racer's and the new one's; none in between.
    let admits: Vec<(usize, &str)> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.starts_with("ADMIT "))
        .map(|(i, l)| (i, *l))
        .collect();
    show(&format!(
        "boot 2: status log line {lost}: {}; admissions: {admits:?}",
        lines[lost]
    ));
    let [(first, a_line), (raced, r_line), (second, b_line)] = admits[..] else {
        panic!("three admissions expected in {log}");
    };
    assert!(
        r_line.starts_with(&format!("ADMIT admitted={racer_run} ")),
        "{r_line}"
    );
    assert!(
        lost < raced && raced < second,
        "the racer's run {racer_run} was admitted before run {run} was reconciled: {log}"
    );
    assert!(
        a_line.starts_with(&format!("ADMIT admitted={run} ")),
        "{a_line}"
    );
    assert!(
        b_line.starts_with(&format!("ADMIT admitted={} ", b.run)),
        "{b_line}"
    );
    assert!(
        first < lost && lost < second,
        "run {}'s slot was admitted before run {run} was reconciled: {log}",
        b.run
    );
    // Recovery reached no task of this boot through the old run's PID.
    check_bystander(bystander);
    let out = observer(&["uninstall", "--purge"]);
    show(&format!("boot 2: uninstall --purge: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    let _ = std::fs::remove_file(STATE);
}
