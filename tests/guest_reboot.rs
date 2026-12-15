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
//!   PID from the earlier boot. Uninstall then goes through.
//!
//! Green does not prove a host's own boot: the guest's systemd has none of
//! a distribution's units, journald, udev or logind.
//!
//! The parties are forked from main, so this target has no libtest harness.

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
    let root = Root::start(Path::new("/tmp/run-reset"));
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

/// The bystander of the second boot: a process of this boot with the PID
/// the first boot's run root had, started before the service (and so
/// before its recovery). Its PID.
fn bystander() -> u32 {
    let want: u32 = std::fs::read_to_string(BYSTANDER_PID)
        .expect("boot 1's root PID")
        .trim()
        .parse()
        .expect("a PID");
    let got = std::fs::read_to_string("/run/playpen-guest-bystander")
        .unwrap_or_else(|e| panic!("no bystander with PID {want} (the PID was taken first?): {e}"));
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
    // synced per batch, so some of the last may be gone).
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
    // EPOCHLOST, the new one's; none in between.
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
    let [(first, a_line), (second, b_line)] = admits[..] else {
        panic!("two admissions expected in {log}");
    };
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
