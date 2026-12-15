//! Install, upgrade and uninstall the observer service under systemd
//! (bn-24co; docs/sandbox-plan.md 14.17, 19.2 "installation, upgrade,
//! crash recovery, uninstall", LIFE-06). Run as root in a disposable KVM
//! guest that boots systemd: `tests/guest/run.sh guest_lifecycle`. Its
//! staging (`tests/guest/stage/guest_lifecycle.sh`) puts the static release
//! binary in the guest as the upgrade's new version, so build it first:
//! `cargo build --offline --release --target x86_64-unknown-linux-musl`.
//!
//! Each case installs the debug binary at `/usr/local/bin/playpen` and runs
//! `playpen observer install --operator op` from it, which writes the
//! packaged unit, sysusers and tmpfiles files and the configuration, and
//! has the guest's systemd start the unit; it ends with `uninstall --purge`.
//! The runs are the operator's, admitted through the installed service's
//! sockets (`ADMIT`, and `ENROLL` as the launcher sends it).
//!
//! - `install_run_clean_uninstall_leaves_nothing`: after install, the unit
//!   is enabled and active, its main process dropped to the user
//!   `systemd-sysusers` made, the tree as the layout says, the sensor
//!   pinned and its programs loaded; an admitted run's journal holds its
//!   writes and closes complete, with nothing against it but that an
//!   `ADMIT` run has no policy to judge by, and an enrolled run, which has
//!   one, gets the verdict `clean` from the service. Uninstall
//!   leaves no unit, wants link, sysusers or tmpfiles file, configuration,
//!   pin, loaded sensor program, socket, runtime directory, lock or process
//!   of the service's, and none of the directories install made for its
//!   files (review: N5); it keeps the journals and the user; `--purge` then
//!   removes the state and status directories.
//! - `upgrade_ends_the_open_run_then_starts_a_new_epoch`: install over a
//!   running service with the release binary in place: the old service
//!   stops admitting at once and ends the open run by origin (the stop
//!   policy of bn-3aka), whose journal holds the stop's record and closes,
//!   reading incomplete (`stopped`) with no write after the stop; the
//!   release binary then runs with a new epoch.
//! - `a_service_killed_mid_run_and_upgraded_leaves_the_run_epoch_lost`:
//!   the service is killed with `SIGKILL` with a run open; the unit's `ExecStopPost`
//!   removes the pins and the sensor's programs go; install starts the
//!   release binary, whose recovery makes the run `EPOCHLOST` and
//!   incomplete. A new run is admitted on the same slot, and the old run's
//!   root, still alive and writing, is in no journal: neither the new run's
//!   nor its own after `EPOCHLOST`.
//! - `uninstall_with_an_open_run_is_refused`: uninstall, and `--purge`, are
//!   refused while a run is open and change nothing; once it ends,
//!   uninstall goes through. A run a killed service left open is refused
//!   too, until a start reconciles it (`EPOCHLOST`); then uninstall goes
//!   through and the run reads incomplete. An install that would move the
//!   journals away from that open run is refused too, changing nothing.
//! - `a_run_with_only_its_registration_is_open_until_answered`: a run a
//!   killed service left with its registration and no journal (taken
//!   away, as a failed journal creation leaves it) is retried by each
//!   start until its response is answered (`RESPOND-UNJOURNALED`), so
//!   uninstall, `--purge` and a move are refused naming its registration,
//!   with no answered marker and with one recovery would refuse (readable
//!   by others), changing nothing; a start answers it, and then
//!   `--purge` goes through (review cr-3ibwhf).
//! - `install_fails_closed_on_subordinate_ranges_it_cannot_read`: with
//!   `/etc/subuid` unreadable, or holding a malformed line for the
//!   operator, install refuses before it writes the configuration or the
//!   unit; with the file restored it installs. The directories the refused
//!   installs made are recorded as they were made, and uninstall removes
//!   them (review: R2).
//! - `an_install_that_fails_after_tmpfiles_is_uninstalled_whole`: install
//!   fails after `systemd-tmpfiles` made the trees (the unit's path is a
//!   directory); uninstall `--purge` then removes every directory install
//!   made, `/var/lib/playpen` included (review: R2).
//! - `roots_an_install_made_before_it_failed_are_removed`: a first install
//!   with custom evidence roots, and then a move to them, fail after
//!   `systemd-tmpfiles` made the roots and before the configuration names
//!   them; uninstall, without `--purge` and with it, removes those roots
//!   and the directories made above them, which no configuration names
//!   (review: th-1kujmu).
//! - `a_directory_whose_record_cannot_be_written_is_not_left`: the record
//!   of the directories install made, and then the record of the evidence
//!   roots, cannot be written (its temporary name is a directory); install
//!   fails, removes the directory it had just made again and says so, and
//!   uninstall removes what was recorded (review: th-2seaco).
//! - `moving_the_evidence_needs_a_stopped_service`: an install that moves
//!   the journals is refused while the service runs, even with no run
//!   open (it could admit one before the move), and changes nothing; with
//!   the service stopped and no journal open it goes through, and the new
//!   service keeps its journals in the new directory.
//! - `evidence_roots_are_dedicated_directories`: install refuses a state
//!   directory holding something the service does not make, and a shared
//!   system directory as the status directory, before `systemd-tmpfiles`
//!   changes either; `--purge` refuses a state directory that holds
//!   something the service does not make, changing nothing; a bind mount
//!   (same filesystem) as the state directory is refused by install, and
//!   one inside the installed tree by `--purge`, leaving what is mounted
//!   alone; a state directory with no evidence ID holding a file below a
//!   name the service makes (`reports/precious`, root's or the service
//!   UID's) is refused by install, changing nothing, and a file of root's
//!   in the installed `reports` by `--purge`, which keeps it.
//! - `a_run_admitted_while_uninstall_stops_the_service_is_kept`: with
//!   `systemctl` wrapped so that uninstall pauses after its first check, a
//!   run is admitted in the pause and the service is killed while
//!   uninstall's stop, having ended the run, waits for it to close; uninstall checks again under the host
//!   lock, refuses, and removes nothing, and the run's journal is kept
//!   until a start reconciles it.
//! - `an_unavailable_evidence_root_refuses_uninstall_and_moves`: with the
//!   installed state directory gone (its journal directory missing), or an
//!   empty tree made in its place by `systemd-tmpfiles`, uninstall,
//!   `--purge`, a move and an install with the installed paths are
//!   refused: whether a journal is open cannot be known, and nothing is
//!   changed (the stand-in gets no evidence ID). With the state directory
//!   back but `/etc/playpen/observer.evidence` missing, all of them are
//!   refused too; so are uninstall, `--purge` and the install with the
//!   status directory gone or a stand-in in its place, which would split
//!   the status log.
//! - `the_repairs_uninstall_names_let_it_through`: with only the record
//!   `/etc/playpen/observer.evidence` lost, then the installed status
//!   directory's evidence ID, then with a journal no start can reconcile
//!   (a FIFO), uninstall is refused naming the repair; done as it says
//!   (restore the record from the state directory, the ID from the
//!   record; keep the journal out of the journal directory), `--purge`
//!   goes through (review: S4). So does a damaged record, and a status
//!   directory lost with its disk, made again with `systemd-tmpfiles` as
//!   the refusal says (review: R7).
//! - `the_service_does_not_start_on_an_unavailable_evidence_root`: with the
//!   state or the status directory gone, or a stand-in `systemd-tmpfiles`
//!   made in its place, or `/etc/playpen/observer.evidence` missing (with
//!   the state directory there or not), the installed service refuses to
//!   start, by hand (`observer serve` with the configuration's path or a
//!   hard link to it, exit 2, naming what is missing) and by systemd
//!   (the unit fails with status 2), before it makes its tree or writes
//!   anything there; with everything back it starts.
//! - `uninstall_removes_only_the_installed_runtime_directory`: with the
//!   installed configuration edited to name another runtime directory, or
//!   a bind mount at `/run/playpen/observer`, uninstall refuses and
//!   changes nothing, keeping what is there; restored, it removes the
//!   runtime directory and nothing else.
//! - `purge_keeps_a_parent_install_did_not_make`: with the state directory
//!   below an empty directory an administrator made and the status
//!   directory below two that install makes, `--purge` removes the two and
//!   keeps the administrator's (review: B1).
//! - `purge_keeps_a_directory_made_again_where_install_made_one`: after a
//!   status-only move, the administrator removes the old status tree and
//!   makes the directory install had made above it again (on ext4, with the
//!   same inode); `--purge` keeps it: it does not hold install's mark
//!   (review: R1).
//! - `purge_after_a_move_removes_what_install_made_above_the_old_roots`:
//!   after a move of both roots and an uninstall that kept the evidence,
//!   the old roots removed by hand, `--purge` removes the directory install
//!   made above the old status directory too: the record was carried into
//!   the new state directory (review: R5).
//! - `a_purge_refused_after_the_service_went_says_what_it_removed`: when a
//!   directory above the state directory becomes the operator's after the
//!   service's files are removed, `--purge` keeps the evidence and fails,
//!   saying what it removed, and leaves no lock or record (review: R6).
//! - `install_refuses_evidence_roots_another_user_can_change`: install
//!   refuses a state or a status directory below a directory the operator
//!   owns, or below a sticky directory anyone can write, before it changes
//!   anything, and `--purge` refuses once a directory above the installed
//!   state directory is the operator's, changing nothing (review: S1, R3).
//!
//! After every case that passes, the host must hold nothing the case's
//! installs made: no file or process of the service's, and no new entry in
//! `/usr/local`, `/etc`, `/var/lib` or `/var/log/playpen` (review: R2), but
//! the user database `systemd-sysusers` writes, which keeps the user.
//! - `install_refuses_paths_tmpfiles_would_misread`: a state or status
//!   directory holding `%` or white space is refused before anything
//!   changes (review: N1).
//!
//! Green does not prove other distributions' packaging, a host's own boot
//! (journald, udev, logind and its user managers are not in the guest), or
//! the launcher (`playpen run --profile observed-native`) against an
//! installed service: `tests/guest_observed.rs` runs the launcher against a
//! service the test starts.
//!
//! The parties are forked from main, so this target has no libtest harness.

#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

#[path = "common/lifecycle.rs"]
mod lifecycle;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use lifecycle::{
    Root, admit, assert_complete, assert_epoch_lost, assert_stopped, closed_complete, config,
    enroll_idle_run, exists, host, install, kinds, observer, open_epoch, processes_of, put_binary,
    said, scan, sensor_programs_loaded, show, status_log, systemctl, try_admit, unit, wait_active,
    wait_journal, wait_no_sensor_programs, wait_state, writes_to,
};
use playpen::observer::install::{
    BIN, EVIDENCE_FILE, MADE_FILE, ROOTS_FILE, SYSUSERS_FILE, SYSUSERS_TEXT, TMPFILES_FILE, UNIT,
    UNIT_FILE, UNIT_TEXT, USER,
};
use playpen::observer::journal::{self, Kind};
use playpen::observer::load::PIN_DIR;
use playpen::observer::service::{CONFIG, LOCK, Owner, drop_defects};

/// The debug binary cargo built with the tests.
const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");

/// The static release binary the staging put in the guest: the upgrade.
const RELEASE: &str = "/etc/guest/playpen-release";

type Case = fn();

const CASES: [(&str, Case); 23] = [
    (
        "install_run_clean_uninstall_leaves_nothing",
        install_run_clean_uninstall_leaves_nothing,
    ),
    (
        "upgrade_ends_the_open_run_then_starts_a_new_epoch",
        upgrade_ends_the_open_run_then_starts_a_new_epoch,
    ),
    (
        "a_service_killed_mid_run_and_upgraded_leaves_the_run_epoch_lost",
        a_service_killed_mid_run_and_upgraded_leaves_the_run_epoch_lost,
    ),
    (
        "uninstall_with_an_open_run_is_refused",
        uninstall_with_an_open_run_is_refused,
    ),
    (
        "a_run_with_only_its_registration_is_open_until_answered",
        a_run_with_only_its_registration_is_open_until_answered,
    ),
    (
        "install_fails_closed_on_subordinate_ranges_it_cannot_read",
        install_fails_closed_on_subordinate_ranges_it_cannot_read,
    ),
    (
        "an_install_that_fails_after_tmpfiles_is_uninstalled_whole",
        an_install_that_fails_after_tmpfiles_is_uninstalled_whole,
    ),
    (
        "roots_an_install_made_before_it_failed_are_removed",
        roots_an_install_made_before_it_failed_are_removed,
    ),
    (
        "a_directory_whose_record_cannot_be_written_is_not_left",
        a_directory_whose_record_cannot_be_written_is_not_left,
    ),
    (
        "moving_the_evidence_needs_a_stopped_service",
        moving_the_evidence_needs_a_stopped_service,
    ),
    (
        "evidence_roots_are_dedicated_directories",
        evidence_roots_are_dedicated_directories,
    ),
    (
        "a_run_admitted_while_uninstall_stops_the_service_is_kept",
        a_run_admitted_while_uninstall_stops_the_service_is_kept,
    ),
    (
        "an_unavailable_evidence_root_refuses_uninstall_and_moves",
        an_unavailable_evidence_root_refuses_uninstall_and_moves,
    ),
    (
        "the_service_does_not_start_on_an_unavailable_evidence_root",
        the_service_does_not_start_on_an_unavailable_evidence_root,
    ),
    (
        "uninstall_removes_only_the_installed_runtime_directory",
        uninstall_removes_only_the_installed_runtime_directory,
    ),
    (
        "the_repairs_uninstall_names_let_it_through",
        the_repairs_uninstall_names_let_it_through,
    ),
    (
        "purge_keeps_a_parent_install_did_not_make",
        purge_keeps_a_parent_install_did_not_make,
    ),
    (
        "purge_keeps_a_directory_made_again_where_install_made_one",
        purge_keeps_a_directory_made_again_where_install_made_one,
    ),
    (
        "purge_after_a_move_removes_what_install_made_above_the_old_roots",
        purge_after_a_move_removes_what_install_made_above_the_old_roots,
    ),
    (
        "a_purge_refused_after_the_service_went_says_what_it_removed",
        a_purge_refused_after_the_service_went_says_what_it_removed,
    ),
    (
        "the_repairs_for_a_damaged_record_and_a_lost_status_directory",
        the_repairs_for_a_damaged_record_and_a_lost_status_directory,
    ),
    (
        "install_refuses_evidence_roots_another_user_can_change",
        install_refuses_evidence_roots_another_user_can_change,
    ),
    (
        "install_refuses_paths_tmpfiles_would_misread",
        install_refuses_paths_tmpfiles_would_misread,
    ),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
    let asked = args
        .iter()
        .any(|a| a == "--include-ignored" || a == "--ignored");
    if !(asked && lifecycle::in_guest()) {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest that boots systemd: tests/guest/run.sh guest_lifecycle"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    host();
    // The binary under test is the case's, not install's.
    put_binary(PLAYPEN);
    let before = footprint();
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
        // Every case must leave nothing its installs made (review: R2).
        let case_then_nothing_left = || {
            case();
            left_nothing(&before);
        };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(case_then_nothing_left)) {
            Ok(()) => println!("test {name} ... ok"),
            Err(e) => {
                failed += 1;
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                    .unwrap_or_default();
                println!("test {name} ... FAILED\n{why}\n");
                reset();
            }
        }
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

/// After a failed case: the service killed and everything of it removed,
/// so the next case starts on a host without it.
fn reset() {
    let _ = systemctl(&["kill", "--signal=SIGKILL", UNIT]);
    let _ = systemctl(&["stop", UNIT]);
    // A bind mount a case left at the runtime directory goes first, so
    // that removing it does not remove what is mounted.
    let _ = lifecycle::run("/usr/bin/umount", &[RUNTIME]);
    let _ = std::os::unix::fs::lchown("/var/lib/playpen", Some(0), Some(0));
    for (path, all) in [
        ("/var/lib/playpen", true),
        ("/var/log/playpen/observer", true),
        ("/run/playpen", true),
        (PIN_DIR, true),
        (UNIT_FILE, false),
        (SYSUSERS_FILE, false),
        (TMPFILES_FILE, false),
        (CONFIG, false),
        (EVIDENCE_FILE, false),
        (LOCK, false),
        ("/etc/observer.evidence.away", false),
        ("/var/lib/playpen-unmarked", true),
        ("/var/log/playpen/observer.away", true),
        (ALIAS, false),
        (VICTIM, true),
        (ADMIN_OWN, true),
        (MADE_ABOVE_STATUS, true),
        (OP_STATE_UP, true),
        (OP_STATUS_UP, true),
        (KEPT_JOURNAL, false),
        (STICKY_UP, true),
        ("/var/lib/pp-custom", true),
        ("/var/log/playpen/pp-custom", true),
        (ROOTS_FILE, false),
        (MADE_BLOCK, true),
        (ROOTS_BLOCK, true),
        (AGAIN_UP, true),
        (FIRST_UP, true),
        (
            "/usr/local/lib/systemd/system/playpen-observer.service",
            true,
        ),
    ] {
        let _ = if all {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        };
    }
    let _ = std::fs::remove_file(format!(
        "/etc/systemd/system/multi-user.target.wants/{UNIT}"
    ));
    let _ = std::fs::remove_file(MADE_FILE);
    for d in FILE_DIRS.iter().chain(&["/usr/local/lib"]) {
        let _ = std::fs::remove_dir(d);
    }
    let _ = systemctl(&["daemon-reload"]);
    let _ = systemctl(&["reset-failed", UNIT]);
}

/// What the host holds where install writes: every entry below
/// `/usr/local`, and the entries of `/etc`, `/var/lib` and
/// `/var/log/playpen`.
fn footprint() -> std::collections::BTreeSet<String> {
    // The user database systemd-sysusers writes when it adds the service
    // user, which uninstall keeps on purpose with the user.
    const USER_DB: [&str; 9] = [
        "/etc/.pwd.lock",
        "/etc/passwd-",
        "/etc/group-",
        "/etc/shadow",
        "/etc/shadow-",
        "/etc/gshadow",
        "/etc/gshadow-",
        "/etc/passwd",
        "/etc/group",
    ];
    let mut out = std::collections::BTreeSet::new();
    for d in ["/etc", "/var/lib", "/var/log/playpen"] {
        for e in std::fs::read_dir(d).expect("read_dir").flatten() {
            let p = e.path().display().to_string();
            if !USER_DB.contains(&p.as_str()) {
                out.insert(p);
            }
        }
    }
    if Path::new("/usr/local").is_dir() {
        let mut dirs = vec![std::path::PathBuf::from("/usr/local")];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).expect("read_dir").flatten() {
                let p = e.path();
                if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                    dirs.push(p.clone());
                }
                out.insert(p.display().to_string());
            }
        }
    } else {
        out.insert("(no /usr/local)".to_owned());
    }
    out
}

/// Asserts that the host holds nothing of the service's and nothing new
/// where install writes ([`footprint`]) since `before`.
fn left_nothing(before: &std::collections::BTreeSet<String>) {
    // The sensor's programs go a moment after the service has stopped.
    wait_no_sensor_programs();
    let uid = nix::unistd::User::from_name(USER)
        .ok()
        .flatten()
        .map_or(u32::MAX, |u| u.uid.as_raw());
    let mut left: Vec<String> = left_behind(uid)
        .into_iter()
        .filter(|(_, there)| *there)
        .map(|(what, _)| what)
        .collect();
    let now = footprint();
    left.extend(now.difference(before).map(|p| format!("new: {p}")));
    left.extend(before.difference(&now).map(|p| format!("gone: {p}")));
    assert!(left.is_empty(), "the case left: {left:?}");
}

/// The installed files and processes that uninstall removes, each `true`
/// when it is there.
fn left_behind(service_uid: u32) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = [
        UNIT_FILE.to_owned(),
        format!("/etc/systemd/system/multi-user.target.wants/{UNIT}"),
        SYSUSERS_FILE.to_owned(),
        TMPFILES_FILE.to_owned(),
        CONFIG.to_owned(),
        EVIDENCE_FILE.to_owned(),
        "/etc/playpen".to_owned(),
        PIN_DIR.to_owned(),
        "/run/playpen/observer".to_owned(),
        "/run/playpen".to_owned(),
        LOCK.to_owned(),
    ]
    .into_iter()
    .map(|p| {
        let e = exists(&p);
        (p, e)
    })
    .collect();
    let load = unit(&["LoadState"]);
    out.push((
        format!(
            "the unit known to systemd (LoadState={})",
            load["LoadState"]
        ),
        load["LoadState"] != "not-found",
    ));
    let running = processes_of(service_uid);
    out.push((
        format!("processes of UID {service_uid}: {running:?}"),
        !running.is_empty(),
    ));
    let loaded = sensor_programs_loaded();
    out.push((
        format!("the sensor's programs loaded: {loaded:?}"),
        !loaded.is_empty(),
    ));
    out
}

fn uninstall(args: &[&str]) {
    let mut a = vec!["uninstall"];
    a.extend_from_slice(args);
    let out = observer(&a);
    show(&format!("uninstall {args:?}: {}", said(&out)));
    assert!(out.status.success(), "uninstall: {}", said(&out));
}

fn install_run_clean_uninstall_leaves_nothing() {
    put_binary(PLAYPEN);
    assert!(
        sensor_programs_loaded().is_empty(),
        "a sensor is loaded before install"
    );
    // The directories of the installed files that are not there yet:
    // install makes them, and uninstall removes them (review: N5).
    let absent: Vec<&str> = FILE_DIRS.iter().copied().filter(|d| !exists(d)).collect();
    show(&format!("not there before install: {absent:?}"));
    assert!(
        absent.contains(&"/etc/playpen") && absent.contains(&"/usr/local/lib/sysusers.d"),
        "the guest has the directories install makes: {absent:?}"
    );
    let pid = install();
    let cfg = config();
    check_installed(&cfg, pid);
    let a = run_and_enroll(&cfg);
    // Uninstall: nothing of the service is left but its evidence.
    uninstall(&[]);
    wait_no_sensor_programs();
    let mut left: Vec<String> = left_behind(cfg.service_uid)
        .into_iter()
        .filter(|(_, there)| *there)
        .map(|(what, _)| what)
        .collect();
    left.extend(absent.iter().filter(|d| exists(d)).map(|d| (*d).to_owned()));
    assert!(left.is_empty(), "uninstall left: {left:?}");
    assert!(
        cfg.journal_dir()
            .join(format!("run-{}.journal", a.run))
            .exists(),
        "uninstall kept the journals"
    );
    assert!(
        cfg.status_dir.join("status.log").exists(),
        "and the status log"
    );
    assert!(
        nix::unistd::User::from_name(USER)
            .expect("getpwnam")
            .is_some(),
        "and the user that owns them"
    );
    // --purge, on an uninstalled host: the evidence goes too.
    uninstall(&["--purge"]);
    for d in [&cfg.state_dir, &cfg.status_dir] {
        assert!(!d.exists(), "{} is left", d.display());
    }
    assert!(!exists("/var/lib/playpen"), "/var/lib/playpen is left");
}

/// The directories of the installed files, and those above them up to
/// `/usr/local/lib`.
const FILE_DIRS: [&str; 5] = [
    "/etc/playpen",
    "/usr/local/lib/systemd/system",
    "/usr/local/lib/systemd",
    "/usr/local/lib/sysusers.d",
    "/usr/local/lib/tmpfiles.d",
];

/// What install made: the user, the configuration, the files, the tree,
/// the unit as systemd has it, its main process `pid` and the sensor.
fn check_installed(cfg: &playpen::observer::service::Config, pid: u32) {
    // The user systemd-sysusers made, and the configuration's IDs.
    let user = nix::unistd::User::from_name(USER)
        .expect("getpwnam")
        .expect("the service's user");
    let group = nix::unistd::Group::from_name(USER)
        .expect("getgrnam")
        .expect("the service's group");
    show(&format!(
        "user {USER}: UID {} GID {}; configuration: {cfg:?}",
        user.uid, group.gid
    ));
    assert_eq!(cfg.service_uid, user.uid.as_raw());
    assert_eq!(cfg.service_gid, group.gid.as_raw());
    assert!(cfg.service_uid < 1000, "a system UID: {}", cfg.service_uid);
    assert_eq!(cfg.operators, vec![lifecycle::OPERATOR]);
    assert_eq!(
        (cfg.state_dir.as_path(), cfg.status_dir.as_path()),
        (
            Path::new("/var/lib/playpen/observer"),
            Path::new("/var/log/playpen/observer")
        )
    );
    // The installed files.
    assert_eq!(
        std::fs::read_to_string(UNIT_FILE).expect("the unit"),
        UNIT_TEXT
    );
    assert_eq!(
        std::fs::read_to_string(SYSUSERS_FILE).expect("the sysusers file"),
        SYSUSERS_TEXT
    );
    assert_eq!(
        std::fs::read_to_string(TMPFILES_FILE).expect("the tmpfiles file"),
        playpen::observer::install::tmpfiles_text(cfg)
    );
    for f in [UNIT_FILE, SYSUSERS_FILE, TMPFILES_FILE, CONFIG] {
        let m = std::fs::symlink_metadata(f).expect("stat");
        assert_eq!((m.uid(), m.mode() & 0o7777), (0, 0o644), "{f}");
    }
    // The tree, as the layout says.
    for d in cfg.layout() {
        let m = std::fs::symlink_metadata(&d.path)
            .unwrap_or_else(|e| panic!("{}: {e}", d.path.display()));
        let (uid, gid) = match d.owner {
            Owner::Root => (0, 0),
            Owner::Service => (cfg.service_uid, cfg.service_gid),
            Owner::Operator(op) => (op, 0),
        };
        assert_eq!(
            (m.uid(), m.gid(), m.mode() & 0o7777),
            (uid, gid, d.mode),
            "{}",
            d.path.display()
        );
    }
    // The unit as systemd has it, and its main process.
    let u = unit(&[
        "ActiveState",
        "SubState",
        "Type",
        "UnitFileState",
        "FragmentPath",
        "ExecStopPost",
    ]);
    show(&format!("unit: {u:?}"));
    assert_eq!(u["UnitFileState"], "enabled");
    assert_eq!(u["FragmentPath"], UNIT_FILE);
    assert_eq!(u["Type"], "notify");
    assert!(
        u.get("ExecStopPost")
            .is_some_and(|e| e.contains("observer unpin")),
        "the unit has no ExecStopPost that unpins: {u:?}"
    );
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("its status");
    let defects = drop_defects(&status, cfg.service_uid, cfg.service_gid);
    assert!(defects.is_empty(), "{defects:?}");
    let exe = std::fs::metadata(format!("/proc/{pid}/exe")).expect("its executable");
    let bin = std::fs::metadata(BIN).expect("the installed binary");
    assert_eq!((exe.dev(), exe.ino()), (bin.dev(), bin.ino()));
    let pins = std::fs::symlink_metadata(PIN_DIR).expect("the pins");
    assert_eq!((pins.uid(), pins.mode() & 0o7777), (0, 0o700));
    let loaded = sensor_programs_loaded();
    show(&format!("{} sensor programs loaded", loaded.len()));
    assert!(!loaded.is_empty(), "no sensor program is loaded");
}

/// A run admitted and observed to its end, complete, and one enrolled as the
/// launcher enrolls one, with its verdict; the admitted run.
fn run_and_enroll(cfg: &playpen::observer::service::Config) -> lifecycle::Admitted {
    // A run, admitted and observed to its end.
    let mut root = Root::start(Path::new("/tmp/run-a"));
    let a = admit(cfg, &root);
    root.write(8);
    root.exit();
    let s = wait_journal(cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    assert!(closed_complete(&s), "{:?}", kinds(&s));
    assert_eq!(writes_to(&s, root.ino), 8, "the run's writes");
    assert_complete(cfg, a.run);
    // A run enrolled as the launcher enrolls one: its verdict.
    let (e, path) = enroll_idle_run(cfg, "pp-idle");
    let text = std::fs::read_to_string(&path).expect("the verdict");
    show(&format!("verdict of {e}: {text}"));
    let m = std::fs::symlink_metadata(&path).expect("stat the verdict");
    assert_eq!(m.uid(), cfg.service_uid);
    assert!(
        text.lines()
            .any(|l| l.starts_with(&format!("VERDICT run={e} class=clean "))),
        "{text}"
    );
    a
}

fn upgrade_ends_the_open_run_then_starts_a_new_epoch() {
    put_binary(PLAYPEN);
    let old = install();
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-up"));
    let a = admit(&cfg, &root);
    root.write(4);
    let s = wait_journal(&cfg, a.run, "held 4 writes", |s| {
        writes_to(s, root.ino) == 4
    });
    let epoch = open_epoch(&s);
    // The upgrade: the new binary in place, and install run from it.
    put_binary(RELEASE);
    let out = observer(&["install", "--operator", "op"]);
    show(&format!("upgrade: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("upgrade:"),
        "{}",
        said(&out)
    );
    // The old service stops admitting at once and ends the run; the run
    // cannot close while its root, ended, is not reaped, so the old service
    // is still stopping.
    wait_state(&["deactivating"], Duration::from_secs(30));
    let u = unit(&["MainPID", "StatusText"]);
    show(&format!("stopping: {u:?}"));
    assert_eq!(u["MainPID"], old.to_string(), "the old service still runs");
    let late = Root::start(Path::new("/tmp/run-late"));
    let reply = try_admit(&cfg, &late);
    show(&format!("ADMIT while stopping: {reply}"));
    assert!(
        !reply.starts_with("ok "),
        "admitted while stopping: {reply}"
    );
    drop(late);
    assert!(
        root.ended_within(Duration::from_secs(10)),
        "the stop did not end the run's root"
    );
    let code = root.reap_ended();
    show(&format!("the run's root, ended by the stop: status {code}"));
    assert_eq!(code, 128 + libc::SIGKILL, "the root's status");
    // Closed by the old service, with the stop's record.
    let s = wait_journal(&cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    show(&format!("run {}: {:?}", a.run, kinds(&s)));
    assert!(
        s.records
            .iter()
            .any(|r| r.kind == Kind::Stop && r.payload == journal::STOP_ENDED),
        "no stop record: {:?}",
        kinds(&s)
    );
    assert_eq!(writes_to(&s, root.ino), 4);
    assert_stopped(&cfg, a.run);
    // Then the new binary, with a new epoch.
    let new = wait_active(old, Duration::from_secs(60));
    let exe = std::fs::metadata(format!("/proc/{new}/exe")).expect("its executable");
    let rel = std::fs::metadata(BIN).expect("the installed binary");
    assert_eq!((exe.dev(), exe.ino()), (rel.dev(), rel.ino()));
    let mut next = Root::start(Path::new("/tmp/run-next"));
    let b = admit(&cfg, &next);
    next.write(2);
    next.exit();
    let s = wait_journal(&cfg, b.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    let new_epoch = open_epoch(&s);
    show(&format!(
        "epoch {epoch:016x} before the upgrade, {new_epoch:016x} after"
    ));
    assert_ne!(new_epoch, epoch, "the upgrade gave a new epoch");
    assert_complete(&cfg, b.run);
    uninstall(&["--purge"]);
}

fn a_service_killed_mid_run_and_upgraded_leaves_the_run_epoch_lost() {
    put_binary(PLAYPEN);
    install();
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-killed"));
    let a = admit(&cfg, &root);
    root.write(4);
    let s = wait_journal(&cfg, a.run, "held 4 writes", |s| {
        writes_to(s, root.ino) == 4
    });
    let epoch = open_epoch(&s);
    // The crash.
    let out = systemctl(&["kill", "--signal=SIGKILL", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let state = wait_state(&["failed", "inactive"], Duration::from_secs(30));
    show(&format!(
        "after SIGKILL: {state}; {:?}",
        unit(&["Result", "ExecMainStatus"])
    ));
    // ExecStopPost removed the pins, and the sensor went with them.
    assert!(!exists(PIN_DIR), "{PIN_DIR} is left after the stop");
    wait_no_sensor_programs();
    root.write(4);
    // The upgrade starts the release binary: a new sensor, a new epoch.
    put_binary(RELEASE);
    let out = observer(&["install", "--operator", "op"]);
    show(&format!("upgrade: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    wait_active(0, Duration::from_secs(60));
    let s = scan(&cfg, a.run);
    let lost_at = s
        .records
        .iter()
        .position(|r| r.kind == Kind::EpochLost)
        .unwrap_or_else(|| panic!("no EPOCHLOST in {:?}", kinds(&s)));
    let log = status_log(&cfg);
    let line = log
        .lines()
        .find(|l| l.starts_with(&format!("EPOCHLOST run={} ", a.run)))
        .unwrap_or_else(|| panic!("no EPOCHLOST line for {} in {log}", a.run));
    show(&format!("{line}; journal {:?}", kinds(&s)));
    assert!(line.contains(&format!("epoch={epoch:016x} ")), "{line}");
    assert!(
        !s.records.iter().any(|r| r.kind == Kind::Close),
        "{:?}",
        kinds(&s)
    );
    assert_epoch_lost(&cfg, a.run);
    // A new run on the same slot; the old run's root, alive, writes on.
    let mut next = Root::start(Path::new("/tmp/run-after"));
    let b = admit(&cfg, &next);
    assert_eq!(b.slot, a.slot, "the new run has the old run's slot");
    root.write(5);
    next.write(3);
    next.exit();
    let sb = wait_journal(&cfg, b.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    assert_ne!(open_epoch(&sb), epoch, "a new epoch");
    assert_eq!(writes_to(&sb, next.ino), 3, "the new run's writes");
    assert_eq!(
        writes_to(&sb, root.ino),
        0,
        "the old run's root is in the new run's journal"
    );
    assert_complete(&cfg, b.run);
    let s2 = scan(&cfg, a.run);
    assert!(
        !s2.records[lost_at..].iter().any(|r| r.kind == Kind::Event),
        "the old run's journal holds events after EPOCHLOST: {:?}",
        kinds(&s2)
    );
    root.exit();
    uninstall(&["--purge"]);
}

fn uninstall_with_an_open_run_is_refused() {
    put_binary(PLAYPEN);
    let pid = install();
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-open"));
    let a = admit(&cfg, &root);
    root.write(2);
    for args in [&["uninstall"][..], &["uninstall", "--purge"]] {
        let out = observer(args);
        show(&format!("{args:?} with run {} open: {}", a.run, said(&out)));
        assert_eq!(out.status.code(), Some(2), "{}", said(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&format!("run-{}.journal", a.run)),
            "{}",
            said(&out)
        );
    }
    // Nothing changed.
    assert_eq!(unit(&["MainPID"])["MainPID"], pid.to_string());
    for f in [UNIT_FILE, SYSUSERS_FILE, TMPFILES_FILE, CONFIG, PIN_DIR] {
        assert!(exists(f), "{f} was removed");
    }
    root.write(2);
    root.exit();
    wait_journal(&cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    assert_complete(&cfg, a.run);
    uninstall(&[]);
    // A run a killed service left open: refused until a start reconciles it.
    install();
    let mut root = Root::start(Path::new("/tmp/run-orphan"));
    let b = admit(&cfg, &root);
    root.write(2);
    wait_journal(&cfg, b.run, "held 2 writes", |s| {
        writes_to(s, root.ino) == 2
    });
    assert!(
        systemctl(&["kill", "--signal=SIGKILL", UNIT])
            .status
            .success()
    );
    wait_state(&["failed", "inactive"], Duration::from_secs(30));
    let out = observer(&["uninstall"]);
    show(&format!("uninstall after the kill: {}", said(&out)));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("start it once"),
        "{}",
        said(&out)
    );
    assert!(
        exists(UNIT_FILE) && exists(CONFIG),
        "the refusal removed files"
    );
    // Nor may an install move the evidence away from the open journal: the
    // new service would never reconcile it (review cr-1xkapb).
    let before = std::fs::read_to_string(CONFIG).expect("the configuration");
    let out = observer(&[
        "install",
        "--operator",
        "op",
        "--state-dir",
        "/var/lib/playpen/moved",
    ]);
    show(&format!("install moving the journals: {}", said(&out)));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("run-{}.journal", b.run)),
        "{}",
        said(&out)
    );
    assert_eq!(
        std::fs::read_to_string(CONFIG).expect("the configuration"),
        before,
        "the refused install changed the configuration"
    );
    assert!(
        !exists("/var/lib/playpen/moved"),
        "the refused install made the directory"
    );
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let s = wait_journal(&cfg, b.run, "lost its epoch", |s| {
        s.records.iter().any(|r| r.kind == Kind::EpochLost)
    });
    show(&format!("run {} after the start: {:?}", b.run, kinds(&s)));
    assert!(
        !s.records.iter().any(|r| r.kind == Kind::Close),
        "{:?}",
        kinds(&s)
    );
    assert_epoch_lost(&cfg, b.run);
    uninstall(&["--purge"]);
    assert!(!cfg.state_dir.exists(), "--purge left the state directory");
    root.exit();
}

/// A run with its registration and no journal is open until a start
/// answers its response; an answered marker recovery would refuse does
/// not settle it (review cr-3ibwhf). See the module documentation.
fn a_run_with_only_its_registration_is_open_until_answered() {
    put_binary(PLAYPEN);
    install();
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-registered"));
    let a = admit(&cfg, &root);
    root.write(2);
    wait_journal(&cfg, a.run, "held 2 writes", |s| {
        writes_to(s, root.ino) == 2
    });
    assert!(
        systemctl(&["kill", "--signal=SIGKILL", UNIT])
            .status
            .success()
    );
    wait_state(&["failed", "inactive"], Duration::from_secs(30));
    let dir = cfg.journal_dir();
    let reg = format!("run-{}.reg", a.run);
    assert!(dir.join(&reg).exists(), "no {reg} in {}", dir.display());
    // Out of the journal directory, on its filesystem (the guest has no
    // /var/tmp).
    let kept = Path::new("/var/lib/playpen-kept-registered.journal");
    std::fs::rename(dir.join(format!("run-{}.journal", a.run)), kept)
        .expect("take the journal away");
    let moved = "/var/lib/playpen/moved";
    let refuses = |what: &str| {
        let before = std::fs::read_to_string(CONFIG).expect("the configuration");
        for args in [
            &["uninstall"][..],
            &["uninstall", "--purge"],
            &["install", "--operator", "op", "--state-dir", moved],
        ] {
            let out = observer(args);
            show(&format!("{args:?} {what}: {}", said(&out)));
            assert_eq!(out.status.code(), Some(2), "{what}: {}", said(&out));
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(&reg),
                "{what}: {}",
                said(&out)
            );
        }
        assert_eq!(
            std::fs::read_to_string(CONFIG).expect("the configuration"),
            before,
            "{what}: a refusal changed the configuration"
        );
        assert!(
            exists(UNIT_FILE) && dir.join(&reg).exists() && !exists(moved),
            "{what}: a refusal changed files"
        );
    };
    refuses("with no journal");
    let marker = dir.join(format!("run-{}.answered", a.run));
    std::fs::write(&marker, format!("PPANS1 run={}\n", a.run)).expect("a marker");
    std::os::unix::fs::chown(&marker, Some(cfg.service_uid), Some(cfg.service_gid))
        .expect("chown the marker");
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644))
        .expect("chmod the marker");
    refuses("with a marker others can read");
    std::fs::remove_file(&marker).expect("remove the marker");
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let end = Instant::now() + Duration::from_secs(30);
    while !marker.exists() {
        assert!(
            Instant::now() < end,
            "no start answered {}: {}",
            a.run,
            status_log(&cfg)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let log = status_log(&cfg);
    show(&format!("the status log after the start: {log}"));
    for want in [
        format!("NO-JOURNAL run={}", a.run),
        format!("RESPOND-UNJOURNALED run={}", a.run),
    ] {
        assert!(log.contains(&want), "no {want:?} in {log}");
    }
    uninstall(&["--purge"]);
    assert!(!cfg.state_dir.exists(), "--purge left the state directory");
    root.exit();
    let _ = std::fs::remove_file(kept);
}

/// The service's IDs cannot be checked against ranges install cannot read:
/// it refuses, and writes neither the configuration nor the unit.
fn install_fails_closed_on_subordinate_ranges_it_cannot_read() {
    put_binary(PLAYPEN);
    let saved = std::fs::read_to_string("/etc/subuid").expect("/etc/subuid");
    let refused = |what: &str, want: &str| {
        let out = observer(&["install", "--operator", "op"]);
        show(&format!("install with {what}: {}", said(&out)));
        assert_eq!(out.status.code(), Some(2), "{}", said(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(want),
            "{}",
            said(&out)
        );
        for f in [CONFIG, UNIT_FILE, TMPFILES_FILE] {
            assert!(!exists(f), "the refused install wrote {f}");
        }
    };
    // Unreadable: a directory where the file was.
    std::fs::remove_file("/etc/subuid").expect("remove /etc/subuid");
    std::fs::create_dir("/etc/subuid").expect("mkdir /etc/subuid");
    refused("/etc/subuid unreadable", "/etc/subuid: ");
    std::fs::remove_dir("/etc/subuid").expect("rmdir /etc/subuid");
    // A line for the operator that does not say what it grants.
    std::fs::write("/etc/subuid", format!("{saved}op:100000\n")).expect("write /etc/subuid");
    refused(
        "a malformed line for the operator",
        "/etc/subuid line 2, for operator 1000",
    );
    std::fs::write("/etc/subuid", &saved).expect("restore /etc/subuid");
    install();
    uninstall(&["--purge"]);
}

/// A move of the journals is refused while the service runs, since it
/// could admit a run between the check and the new configuration (review
/// cr-1xkapb); stopped, with no journal open, the move goes through.
fn moving_the_evidence_needs_a_stopped_service() {
    const MOVED: &str = "/var/lib/playpen/moved";
    put_binary(PLAYPEN);
    let pid = install();
    let before = std::fs::read_to_string(CONFIG).expect("the configuration");
    let moved = ["install", "--operator", "op", "--state-dir", MOVED];
    let out = observer(&moved);
    show(&format!(
        "install moving the journals, service running: {}",
        said(&out)
    ));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("needs a stopped service"),
        "{}",
        said(&out)
    );
    assert_eq!(
        std::fs::read_to_string(CONFIG).expect("the configuration"),
        before,
        "the refused install changed the configuration"
    );
    assert_eq!(
        unit(&["MainPID"])["MainPID"],
        pid.to_string(),
        "the service was restarted"
    );
    assert!(!exists(MOVED), "the refused install made {MOVED}");
    let out = systemctl(&["stop", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let out = observer(&moved);
    show(&format!(
        "install moving the journals, service stopped: {}",
        said(&out)
    ));
    assert!(out.status.success(), "{}", said(&out));
    wait_active(pid, Duration::from_secs(60));
    let cfg = config();
    assert_eq!(cfg.state_dir, Path::new(MOVED));
    let mut root = Root::start(Path::new("/tmp/run-moved"));
    let a = admit(&cfg, &root);
    root.write(2);
    root.exit();
    wait_journal(&cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    assert!(
        Path::new(MOVED)
            .join(format!("journal/run-{}.journal", a.run))
            .exists(),
        "the run's journal is not in {MOVED}"
    );
    uninstall(&["--purge"]);
    // The evidence of before the move stays where it was: install moves no
    // journal, and uninstall purges the configured directories only.
    assert!(
        exists("/var/lib/playpen/observer/journal"),
        "the old journals went"
    );
    std::fs::remove_dir_all("/var/lib/playpen").expect("remove the old evidence");
}

/// `playpen observer ARGS` refuses (exit 2), saying `want`.
fn refused(args: &[&str], want: &str) {
    let out = observer(args);
    show(&format!("{args:?}: {}", said(&out)));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(want),
        "{}",
        said(&out)
    );
}

/// Install and `--purge` refuse evidence roots that are not the service's
/// own (review cr-1xkapb).
fn evidence_roots_are_dedicated_directories() {
    const SHARED: &str = "/var/lib/playpen-shared";
    put_binary(PLAYPEN);
    std::fs::create_dir_all(SHARED).expect("mkdir");
    std::fs::write(format!("{SHARED}/keep"), b"not the service's").expect("write");
    refused(
        &["install", "--operator", "op", "--state-dir", SHARED],
        "holds /var/lib/playpen-shared/keep, which the service does not make",
    );
    refused(
        &[
            "install",
            "--operator",
            "op",
            "--status-dir",
            "/var/log/playpen",
        ],
        "a directory other software shares",
    );
    for f in [CONFIG, UNIT_FILE, TMPFILES_FILE] {
        assert!(!exists(f), "a refused install wrote {f}");
    }
    let m = std::fs::metadata(SHARED).expect("stat");
    assert_eq!(
        (m.uid(), m.mode() & 0o7777),
        (0, 0o755),
        "the refused install changed {SHARED}"
    );
    assert_eq!(
        std::fs::read(format!("{SHARED}/keep")).expect("read"),
        b"not the service's"
    );
    // A bind mount of a tree of root's on the same filesystem, whose top
    // level holds only a name the service makes.
    std::fs::create_dir_all(format!("{BOUND_SRC}/reports")).expect("mkdir");
    std::fs::write(format!("{BOUND_SRC}/reports/precious"), b"keep").expect("write");
    std::fs::create_dir_all(BOUND).expect("mkdir");
    bind(BOUND_SRC, BOUND);
    refused(
        &["install", "--operator", "op", "--state-dir", BOUND],
        "is a mount point",
    );
    unmount(BOUND);
    let m = std::fs::metadata(format!("{BOUND_SRC}/reports")).expect("stat");
    assert_eq!(
        (m.uid(), m.mode() & 0o7777),
        (0, 0o755),
        "the refused install changed reports"
    );
    unmarked_tree_is_not_adopted();
    let pid = install();
    // A bind mount inside the installed tree: --purge would remove what
    // is mounted there.
    bind(
        &format!("{BOUND_SRC}/reports"),
        "/var/lib/playpen/observer/probe",
    );
    refused(
        &["uninstall", "--purge"],
        "is a mount point or on another mount",
    );
    unmount("/var/lib/playpen/observer/probe");
    assert_eq!(
        std::fs::read(format!("{BOUND_SRC}/reports/precious")).expect("read"),
        b"keep",
        "the refused purge removed what was mounted"
    );
    std::fs::write("/var/lib/playpen/observer/unrelated", b"x").expect("write");
    refused(
        &["uninstall", "--purge"],
        "holds /var/lib/playpen/observer/unrelated, which the service does not make",
    );
    assert_eq!(
        unit(&["MainPID"])["MainPID"],
        pid.to_string(),
        "the refused purge stopped the service"
    );
    for f in [CONFIG, UNIT_FILE, "/var/lib/playpen/observer/unrelated"] {
        assert!(exists(f), "the refused purge removed {f}");
    }
    std::fs::remove_file("/var/lib/playpen/observer/unrelated").expect("rm");
    roots_file_in_reports_is_not_purged(pid);
    uninstall(&["--purge"]);
    std::fs::remove_dir_all(SHARED).expect("rm");
    std::fs::remove_dir_all(UNMARKED).expect("rm");
    std::fs::remove_dir_all(BOUND_SRC).expect("rm");
    let _ = std::fs::remove_dir(BOUND);
}

/// A tree of root's whose top level holds only a name the service makes,
/// with a file below it, and no evidence ID: install would hand reports to
/// the service and `--purge` would remove precious. Install refuses it,
/// changing nothing: a file of root's there is not the service's, and one
/// of the service's UID was not written in a tree install made.
fn unmarked_tree_is_not_adopted() {
    std::fs::create_dir_all(format!("{UNMARKED}/reports")).expect("mkdir");
    let precious = format!("{UNMARKED}/reports/precious");
    std::fs::write(&precious, b"keep").expect("write");
    let unchanged = || {
        for f in [CONFIG, UNIT_FILE, TMPFILES_FILE] {
            assert!(!exists(f), "a refused install wrote {f}");
        }
        let m = std::fs::metadata(format!("{UNMARKED}/reports")).expect("stat");
        assert_eq!(
            (m.uid(), m.mode() & 0o7777),
            (0, 0o755),
            "the refused install changed {UNMARKED}/reports"
        );
        assert!(
            !exists(&format!("{UNMARKED}/evidence-id")),
            "the refused install marked {UNMARKED}"
        );
        assert_eq!(std::fs::read(&precious).expect("read"), b"keep");
    };
    let install_there = ["install", "--operator", "op", "--state-dir", UNMARKED];
    refused(&install_there, "not by the service");
    unchanged();
    let uid = service_user();
    std::os::unix::fs::lchown(&precious, Some(uid), Some(uid)).expect("chown");
    refused(&install_there, "but no evidence-id");
    unchanged();
}

/// The service user's UID, made by `systemd-sysusers` from the packaged
/// file if no earlier case made it.
fn service_user() -> u32 {
    const F: &str = "/run/playpen-test-sysusers.conf";
    std::fs::write(F, SYSUSERS_TEXT).expect("write");
    let out = lifecycle::run("/usr/bin/systemd-sysusers", &[F]);
    assert!(out.status.success(), "systemd-sysusers: {}", said(&out));
    std::fs::remove_file(F).expect("rm");
    nix::unistd::User::from_name(USER)
        .expect("look the user up")
        .expect("the service user")
        .uid
        .as_raw()
}

/// A file of root's below a name the service makes in the installed tree:
/// the service writes every file there as its own UID, so this one is not
/// the service's, and `--purge` refuses, keeping it and the service `pid`.
fn roots_file_in_reports_is_not_purged(pid: u32) {
    const PRECIOUS: &str = "/var/lib/playpen/observer/reports/precious";
    std::fs::write(PRECIOUS, b"keep").expect("write");
    refused(&["uninstall", "--purge"], "not by the service");
    assert_eq!(
        unit(&["MainPID"])["MainPID"],
        pid.to_string(),
        "the refused purge stopped the service"
    );
    assert_eq!(
        std::fs::read(PRECIOUS).expect("the refused purge removed precious"),
        b"keep"
    );
    std::fs::remove_file(PRECIOUS).expect("rm");
}

/// The tree a test binds over an evidence root, and where.
const BOUND_SRC: &str = "/var/lib/bound-src";
/// A tree of root's that no install marked.
const UNMARKED: &str = "/var/lib/playpen-unmarked";
const BOUND: &str = "/var/lib/playpen-bound";

/// `mount --bind SRC DST`.
fn bind(src: &str, dst: &str) {
    let out = lifecycle::run("/usr/bin/mount", &["--bind", src, dst]);
    assert!(
        out.status.success(),
        "mount --bind {src} {dst}: {}",
        said(&out)
    );
}

fn unmount(dst: &str) {
    let out = lifecycle::run("/usr/bin/umount", &[dst]);
    assert!(out.status.success(), "umount {dst}: {}", said(&out));
}

/// A state or status directory that is not the one install made (its
/// filesystem not mounted: the journal or status directory missing, or an
/// empty tree made in its place as systemd-tmpfiles makes one at boot), or
/// a missing evidence ID record, refuses uninstall, a move and an install
/// with the installed paths, changing nothing (review cr-1xkapb).
fn an_unavailable_evidence_root_refuses_uninstall_and_moves() {
    const STATE: &str = "/var/lib/playpen/observer";
    const AWAY: &str = "/var/lib/playpen/observer.away";
    const MARKER_AWAY: &str = "/etc/observer.evidence.away";
    const STATUS: &str = "/var/log/playpen/observer";
    const STATUS_AWAY: &str = "/var/log/playpen/observer.away";
    put_binary(PLAYPEN);
    install();
    assert!(systemctl(&["stop", UNIT]).status.success());
    let before = std::fs::read_to_string(CONFIG).expect("the configuration");
    let marker = std::fs::read_to_string(EVIDENCE_FILE).expect("the evidence ID");
    let refused = |args: &[&str], want: &str| {
        let out = observer(args);
        show(&format!("{args:?}: {}", said(&out)));
        assert_eq!(out.status.code(), Some(2), "{}", said(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(want),
            "{}",
            said(&out)
        );
        for f in [CONFIG, UNIT_FILE, TMPFILES_FILE] {
            assert!(exists(f), "the refusal removed {f}");
        }
        assert_eq!(
            std::fs::read_to_string(CONFIG).expect("the configuration"),
            before,
            "the refusal changed the configuration"
        );
        if exists(EVIDENCE_FILE) {
            assert_eq!(
                std::fs::read_to_string(EVIDENCE_FILE).expect("the evidence ID"),
                marker,
                "the refusal changed {EVIDENCE_FILE}"
            );
        }
        assert_eq!(
            unit(&["ActiveState"])["ActiveState"],
            "inactive",
            "the refusal started the service"
        );
    };
    let move_away = [
        "install",
        "--operator",
        "op",
        "--state-dir",
        "/var/lib/playpen/moved",
    ];
    let same_paths = ["install", "--operator", "op"];
    std::fs::rename(STATE, AWAY).expect("take the state directory away");
    refused(&["uninstall"], "journal: No such file");
    refused(&same_paths, "journal: No such file");
    assert!(!exists(STATE), "the refused install made {STATE}");
    let out = lifecycle::run("/usr/bin/systemd-tmpfiles", &["--create", TMPFILES_FILE]);
    assert!(out.status.success(), "{}", said(&out));
    refused(&["uninstall", "--purge"], "has no evidence ID");
    refused(&move_away, "has no evidence ID");
    assert!(
        !exists("/var/lib/playpen/moved"),
        "the refused move made its directory"
    );
    refused(&same_paths, "has no evidence ID");
    assert!(
        !exists(&format!("{STATE}/evidence-id")),
        "the refused install marked the stand-in"
    );
    std::fs::remove_dir_all(STATE).expect("remove the stand-in");
    std::fs::rename(AWAY, STATE).expect("bring the state directory back");
    // The state directory is back, but the record of its ID is not.
    std::fs::rename(EVIDENCE_FILE, MARKER_AWAY).expect("take the evidence ID record away");
    for args in [&["uninstall"][..], &move_away[..], &same_paths[..]] {
        refused(args, "observer.evidence is missing");
        assert!(!exists(EVIDENCE_FILE), "{args:?} wrote {EVIDENCE_FILE}");
    }
    std::fs::rename(MARKER_AWAY, EVIDENCE_FILE).expect("bring the evidence ID record back");
    // The status directory's filesystem not mounted, then a stand-in made
    // in its place: a new status log there would split the service's log.
    std::fs::rename(STATUS, STATUS_AWAY).expect("take the status directory away");
    refused(&["uninstall"], "observer: No such file");
    refused(&same_paths, "observer: No such file");
    assert!(!exists(STATUS), "the refused install made {STATUS}");
    let out = lifecycle::run("/usr/bin/systemd-tmpfiles", &["--create", TMPFILES_FILE]);
    assert!(out.status.success(), "{}", said(&out));
    refused(
        &["uninstall", "--purge"],
        "has no evidence ID: it is not the status directory install made",
    );
    refused(
        &same_paths,
        "has no evidence ID: it is not the status directory install made",
    );
    assert!(
        !exists(&format!("{STATUS}/evidence-id")),
        "the refused install marked the stand-in"
    );
    assert!(
        exists(&format!("{STATE}/journal")),
        "the refused purge removed the state directory"
    );
    std::fs::remove_dir_all(STATUS).expect("remove the stand-in");
    std::fs::rename(STATUS_AWAY, STATUS).expect("bring the status directory back");
    uninstall(&["--purge"]);
}

/// The repairs uninstall's refusals name, done as they say, let it
/// through (review: S4): the record restored from the state directory,
/// the status directory's evidence ID restored from the record, and a
/// journal no start can reconcile kept out of the journal directory.
fn the_repairs_uninstall_names_let_it_through() {
    const STATE: &str = "/var/lib/playpen/observer";
    const STATUS: &str = "/var/log/playpen/observer";
    put_binary(PLAYPEN);
    install();
    assert!(systemctl(&["stop", UNIT]).status.success());
    let marker = std::fs::read_to_string(EVIDENCE_FILE).expect("the evidence ID");
    // Only the record lost: restored from the state directory.
    std::fs::remove_file(EVIDENCE_FILE).expect("lose the record");
    let repair = format!("install -m 0644 -o root -g root {STATE}/evidence-id {EVIDENCE_FILE}");
    refused(&["uninstall"], &repair);
    assert!(exists(CONFIG), "the refused uninstall removed {CONFIG}");
    repaired(&repair);
    assert_eq!(
        std::fs::read_to_string(EVIDENCE_FILE).expect("the evidence ID"),
        marker
    );
    // The installed status directory, its evidence ID lost: the repair
    // the refusal names (review: S4).
    std::fs::remove_file(format!("{STATUS}/evidence-id")).expect("lose the status directory's ID");
    let repair = format!("install -m 0644 -o root -g root {EVIDENCE_FILE} {STATUS}/evidence-id");
    refused(&["uninstall", "--purge"], &repair);
    assert!(exists(STATE), "the refused purge removed {STATE}");
    repaired(&repair);
    // A journal no start can reconcile: the advice the refusal gives.
    let unreadable = format!("{STATE}/journal/run-00000000000000ff.journal");
    let out = lifecycle::run("/usr/bin/mkfifo", &[&unreadable]);
    assert!(out.status.success(), "{}", said(&out));
    refused(
        &["uninstall", "--purge"],
        "A journal that cannot be read is reconciled by nothing, a start included",
    );
    std::fs::rename(&unreadable, KEPT_JOURNAL).expect("keep it out of the journal directory");
    uninstall(&["--purge"]);
    std::fs::remove_file(KEPT_JOURNAL).expect("remove the kept journal");
    assert!(
        !exists(STATE) && !exists(STATUS),
        "--purge left the evidence"
    );
}

/// Where the unreadable journal is kept, out of the journal directory.
const KEPT_JOURNAL: &str = "/var/lib/playpen-kept-run-00000000000000ff.journal";

/// Runs a repair a refusal names, `install ...`, as root.
fn repaired(command: &str) {
    let args: Vec<&str> = command.split(' ').collect();
    assert_eq!(args[0], "install", "{command}");
    let out = lifecycle::run("/usr/bin/install", &args[1..]);
    show(&format!("{command}: {}", said(&out)));
    assert!(out.status.success(), "{command}: {}", said(&out));
}

/// The installed service, started by hand or by systemd, refuses to start
/// when its state or status directory is not the one install made (its
/// filesystem not mounted, or a stand-in systemd-tmpfiles made in its
/// place), before it makes its tree or recovers: it would find none of
/// the open journals, and what it wrote would be hidden once the
/// filesystem is back (review cr-1xkapb).
fn the_service_does_not_start_on_an_unavailable_evidence_root() {
    const MARKER_AWAY: &str = "/etc/observer.evidence.away";
    put_binary(PLAYPEN);
    install();
    std::fs::hard_link(CONFIG, ALIAS).expect("link the configuration");
    assert!(systemctl(&["stop", UNIT]).status.success());
    let start_refused = |want: &str| {
        // By its path, and by another path to the same file (a hard link:
        // Path equality already folds `/./`).
        for config in [CONFIG, ALIAS] {
            let out = observer(&["serve", "--config", config]);
            show(&format!("serve --config {config} by hand: {}", said(&out)));
            assert_eq!(out.status.code(), Some(2), "{}", said(&out));
            assert!(
                String::from_utf8_lossy(&out.stderr).contains(want),
                "{}",
                said(&out)
            );
        }
        let out = systemctl(&["start", UNIT]);
        show(&format!("systemctl start: {}", said(&out)));
        assert!(!out.status.success(), "the unit started: {}", said(&out));
        let u = unit(&["ActiveState", "ExecMainStatus"]);
        assert_eq!(
            (u["ActiveState"].as_str(), u["ExecMainStatus"].as_str()),
            ("failed", "2"),
            "{u:?}"
        );
        assert!(systemctl(&["reset-failed", UNIT]).status.success());
    };
    for (root, away, missing, stand_in) in [
        (
            "/var/lib/playpen/observer",
            "/var/lib/playpen/observer.away",
            "journal: No such file",
            "it is not the state directory install made",
        ),
        (
            "/var/log/playpen/observer",
            "/var/log/playpen/observer.away",
            "/var/log/playpen/observer: No such file",
            "it is not the status directory install made",
        ),
    ] {
        std::fs::rename(root, away).expect("take the directory away");
        start_refused(missing);
        assert!(!exists(root), "the refused start made {root}");
        let out = lifecycle::run("/usr/bin/systemd-tmpfiles", &["--create", TMPFILES_FILE]);
        assert!(out.status.success(), "{}", said(&out));
        start_refused(stand_in);
        let written: Vec<_> = walk(Path::new(root));
        assert!(
            written.is_empty(),
            "the refused start wrote in the stand-in: {written:?}"
        );
        std::fs::remove_dir_all(root).expect("remove the stand-in");
        std::fs::rename(away, root).expect("bring the directory back");
    }
    // No record of the evidence ID: the roots cannot be told from
    // stand-ins, with the state directory there or not.
    std::fs::rename(EVIDENCE_FILE, MARKER_AWAY).expect("take the evidence ID record away");
    start_refused("observer.evidence is missing");
    std::fs::rename(
        "/var/lib/playpen/observer",
        "/var/lib/playpen/observer.away",
    )
    .expect("take the state directory away");
    start_refused("journal: No such file");
    assert!(
        !exists("/var/lib/playpen/observer"),
        "the refused start made the state directory"
    );
    std::fs::rename(
        "/var/lib/playpen/observer.away",
        "/var/lib/playpen/observer",
    )
    .expect("bring the state directory back");
    std::fs::rename(MARKER_AWAY, EVIDENCE_FILE).expect("bring the evidence ID record back");
    std::fs::remove_file(ALIAS).expect("remove the link");
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    uninstall(&["--purge"]);
}

/// The runtime directory install writes.
const RUNTIME: &str = "/run/playpen/observer";
/// A directory of root's that is not the service's.
const VICTIM: &str = "/var/lib/playpen-rt-victim";

/// Uninstall removes only the runtime directory install writes, and only
/// with nothing mounted there (review cr-1xkapb): an installed
/// configuration edited to name another runtime directory, or a bind mount
/// at the runtime directory, refuses uninstall before it changes anything,
/// and what is there is kept.
fn uninstall_removes_only_the_installed_runtime_directory() {
    put_binary(PLAYPEN);
    install();
    assert!(systemctl(&["stop", UNIT]).status.success());
    std::fs::create_dir_all(VICTIM).expect("mkdir");
    std::fs::write(format!("{VICTIM}/precious"), b"keep").expect("write");
    let kept = || {
        assert_eq!(
            std::fs::read(format!("{VICTIM}/precious")).expect("uninstall removed precious"),
            b"keep"
        );
        for f in [CONFIG, UNIT_FILE, TMPFILES_FILE, EVIDENCE_FILE] {
            assert!(exists(f), "the refused uninstall removed {f}");
        }
    };
    let before = std::fs::read_to_string(CONFIG).expect("the configuration");
    let edited = before.replace(
        &format!("runtime_dir={RUNTIME}\n"),
        &format!("runtime_dir={VICTIM}\n"),
    );
    assert_ne!(edited, before, "no runtime_dir line in {CONFIG}");
    std::fs::write(CONFIG, &edited).expect("edit the configuration");
    refused(
        &["uninstall"],
        &format!("names the runtime directory {VICTIM}"),
    );
    kept();
    std::fs::write(CONFIG, &before).expect("restore the configuration");
    std::fs::create_dir_all(RUNTIME).expect("mkdir");
    bind(VICTIM, RUNTIME);
    refused(&["uninstall"], "is a mount point");
    unmount(RUNTIME);
    kept();
    uninstall(&["--purge"]);
    assert!(!exists(RUNTIME), "uninstall left {RUNTIME}");
    assert_eq!(
        std::fs::read(format!("{VICTIM}/precious")).expect("uninstall removed precious"),
        b"keep"
    );
    std::fs::remove_dir_all(VICTIM).expect("rm");
}

/// Another path to the installed configuration.
const ALIAS: &str = "/etc/playpen-observer-alias.conf";

/// Every file (not directory) below `dir`.
fn walk(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).expect("read_dir").flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// `/usr/bin/systemctl` wrapped: `systemctl disable --now` of the unit
/// waits, after saying so in `/run/uninstall-paused`, until
/// `/run/uninstall-go` exists. Dropping it puts the real one back.
struct PausedStop;

impl PausedStop {
    fn new() -> Self {
        let _ = std::fs::remove_file("/run/uninstall-paused");
        let _ = std::fs::remove_file("/run/uninstall-go");
        std::fs::rename("/usr/bin/systemctl", "/usr/bin/systemctl.real").expect("move systemctl");
        std::fs::write(
            "/usr/bin/systemctl",
            format!(
                "#!/usr/bin/bash\nif [ \"$*\" = \"disable --now {UNIT}\" ]; then\n\t: > /run/uninstall-paused\n\twhile [ ! -e /run/uninstall-go ]; do /usr/bin/sleep 0.1; done\nfi\nexec -a systemctl /usr/bin/systemctl.real \"$@\"\n"
            ),
        )
        .expect("write the wrapper");
        std::fs::set_permissions(
            "/usr/bin/systemctl",
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("chmod the wrapper");
        Self
    }
}

impl Drop for PausedStop {
    fn drop(&mut self) {
        let _ = std::fs::write("/run/uninstall-go", b"");
        let _ = std::fs::rename("/usr/bin/systemctl.real", "/usr/bin/systemctl");
    }
}

/// A run admitted after uninstall's first check, whose service then fails
/// before it closes the run, is found by the check under the lock (review
/// cr-1xkapb): uninstall refuses and removes nothing.
fn a_run_admitted_while_uninstall_stops_the_service_is_kept() {
    put_binary(PLAYPEN);
    install();
    let cfg = config();
    let paused = PausedStop::new();
    let child = Command::new(BIN)
        .args(["observer", "uninstall", "--purge"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start uninstall");
    let end = Instant::now() + Duration::from_secs(30);
    while !exists("/run/uninstall-paused") {
        assert!(Instant::now() < end, "uninstall did not reach its stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Uninstall checked and found nothing open; now a run is admitted.
    let root = Root::start(Path::new("/tmp/run-late-uninstall"));
    let b = admit(&cfg, &root);
    root.write(2);
    wait_journal(&cfg, b.run, "held 2 writes", |s| {
        writes_to(s, root.ino) == 2
    });
    std::fs::write("/run/uninstall-go", b"").expect("let uninstall go on");
    // The stop ends the run, and waits for it to close, which it cannot
    // while its root, ended, is not reaped; the service fails meanwhile.
    wait_state(&["deactivating"], Duration::from_secs(30));
    assert!(
        systemctl(&["kill", "--signal=SIGKILL", UNIT])
            .status
            .success()
    );
    let out = wait_output(child, Duration::from_secs(120));
    drop(paused);
    show(&format!(
        "uninstall with a run admitted in its stop: {}",
        said(&out)
    ));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("run-{}.journal", b.run)),
        "{}",
        said(&out)
    );
    for f in [CONFIG, UNIT_FILE, TMPFILES_FILE] {
        assert!(exists(f), "the refused uninstall removed {f}");
    }
    assert!(
        lifecycle::journal_path(&cfg, b.run).exists(),
        "the run's journal went"
    );
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let s = wait_journal(&cfg, b.run, "lost its epoch", |s| {
        s.records.iter().any(|r| r.kind == Kind::EpochLost)
    });
    show(&format!("run {} after the start: {:?}", b.run, kinds(&s)));
    assert_epoch_lost(&cfg, b.run);
    // Ended by the stop: reaped here.
    drop(root);
    uninstall(&["--purge"]);
}

/// The output of `child`, which must exit within `limit`.
fn wait_output(mut child: std::process::Child, limit: Duration) -> std::process::Output {
    let end = Instant::now() + limit;
    while child.try_wait().expect("wait").is_none() {
        if Instant::now() >= end {
            let _ = child.kill();
            let out = child.wait_with_output().expect("its output");
            panic!("the command did not return in {limit:?}: {}", said(&out));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().expect("its output")
}

/// The administrator's directory the state directory is put below.
const ADMIN_OWN: &str = "/var/lib/admin-own";
/// The top of the directories install makes above the status directory.
/// It is on the guest's second filesystem, mounted at `/var/log/playpen`.
const MADE_ABOVE_STATUS: &str = "/var/log/playpen/pp-made";

/// `--purge` removes only the directories above the evidence roots that
/// install made, never one that was there (review: B1).
fn purge_keeps_a_parent_install_did_not_make() {
    let state = format!("{ADMIN_OWN}/observer");
    let status = format!("{MADE_ABOVE_STATUS}/a/b");
    put_binary(PLAYPEN);
    std::fs::create_dir(ADMIN_OWN).expect("the administrator's directory");
    assert!(!exists(MADE_ABOVE_STATUS), "{MADE_ABOVE_STATUS} is there");
    let out = observer(&[
        "install",
        "--operator",
        "op",
        "--state-dir",
        &state,
        "--status-dir",
        &status,
    ]);
    show(&format!("install: {}", said(&out)));
    assert!(out.status.success(), "install: {}", said(&out));
    wait_active(0, Duration::from_secs(60));
    let cfg = config();
    assert_eq!(
        (cfg.state_dir.as_path(), cfg.status_dir.as_path()),
        (Path::new(&state), Path::new(&status))
    );
    uninstall(&["--purge"]);
    for d in [&state, &status, MADE_ABOVE_STATUS] {
        assert!(!exists(d), "--purge left {d}");
    }
    assert!(
        Path::new(ADMIN_OWN).is_dir(),
        "--purge removed {ADMIN_OWN}, which install did not make"
    );
    std::fs::remove_dir(ADMIN_OWN).expect("remove the administrator's directory");
}

/// A directory of the operator's, above a state directory.
const OP_STATE_UP: &str = "/var/lib/op-owned";
/// A directory of the operator's, above a status directory.
const OP_STATUS_UP: &str = "/var/log/op-owned";

/// Asserts that a refused install changed nothing on a host with no
/// install: none of the installed files is there.
fn nothing_installed() {
    for f in [
        SYSUSERS_FILE,
        TMPFILES_FILE,
        CONFIG,
        UNIT_FILE,
        EVIDENCE_FILE,
    ] {
        assert!(!exists(f), "the refused install wrote {f}");
    }
}

/// Install refuses a state or a status directory below a directory a user
/// other than root can change, which could put a link in a directory's
/// place between root's check and root's act, before it changes anything;
/// `--purge` refuses once a directory above the installed state directory
/// is such a directory, and changes nothing (review: S1).
fn install_refuses_evidence_roots_another_user_can_change() {
    put_binary(PLAYPEN);
    for d in [OP_STATE_UP, OP_STATUS_UP] {
        std::fs::create_dir(d).expect("mkdir");
        std::os::unix::fs::lchown(d, Some(lifecycle::OPERATOR), Some(0)).expect("chown");
    }
    let state = format!("{OP_STATE_UP}/observer");
    let status = format!("{OP_STATUS_UP}/x/observer");
    refused(
        &["install", "--operator", "op", "--state-dir", &state],
        &format!("a directory above {state}"),
    );
    nothing_installed();
    assert!(!exists(&state), "the refused install made {state}");
    refused(
        &["install", "--operator", "op", "--status-dir", &status],
        &format!("a directory above {status}"),
    );
    nothing_installed();
    assert!(
        !exists(&format!("{OP_STATUS_UP}/x")),
        "the refused install made {OP_STATUS_UP}/x"
    );
    // A sticky directory anyone can write, as /var/tmp is: any user can
    // make the missing directory below it first (review: R3).
    std::fs::create_dir(STICKY_UP).expect("mkdir");
    std::fs::set_permissions(
        STICKY_UP,
        std::os::unix::fs::PermissionsExt::from_mode(0o1777),
    )
    .expect("chmod");
    let below_sticky = format!("{STICKY_UP}/pp/observer");
    refused(
        &["install", "--operator", "op", "--state-dir", &below_sticky],
        "in a sticky directory any user can make a missing directory below it first",
    );
    nothing_installed();
    assert!(
        !exists(&format!("{STICKY_UP}/pp")),
        "the refused install made {STICKY_UP}/pp"
    );
    std::fs::remove_dir(STICKY_UP).expect("rmdir");
    // Installed, then a directory above the state directory the operator's.
    install();
    let cfg = config();
    std::os::unix::fs::lchown("/var/lib/playpen", Some(lifecycle::OPERATOR), Some(0))
        .expect("chown");
    refused(
        &["uninstall", "--purge"],
        "--purge: a directory above /var/lib/playpen/observer",
    );
    assert_eq!(unit(&["ActiveState"])["ActiveState"], "active");
    for f in [CONFIG, UNIT_FILE, EVIDENCE_FILE] {
        assert!(exists(f), "the refused purge removed {f}");
    }
    assert!(
        cfg.journal_dir().is_dir() && cfg.status_dir.join("status.log").exists(),
        "the refused purge removed the evidence"
    );
    std::os::unix::fs::lchown("/var/lib/playpen", Some(0), Some(0)).expect("chown back");
    uninstall(&["--purge"]);
    for d in [OP_STATE_UP, OP_STATUS_UP] {
        std::fs::remove_dir_all(d).expect("rm");
    }
}

/// A state or status directory systemd-tmpfiles would read as another
/// path (`%` specifiers, white space) is refused before anything changes
/// (review: N1).
fn install_refuses_paths_tmpfiles_would_misread() {
    put_binary(PLAYPEN);
    for (flag, dir) in [
        ("--state-dir", "/var/lib/pp%H/observer"),
        ("--status-dir", "/var/log/pp observer"),
    ] {
        refused(
            &["install", "--operator", "op", flag, dir],
            "systemd-tmpfiles would read otherwise",
        );
        nothing_installed();
        assert!(!exists(dir), "the refused install made {dir}");
    }
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("the host name");
    let expanded = format!("/var/lib/pp{}", host.trim());
    assert!(!exists(&expanded), "the refused install made {expanded}");
}

/// A sticky directory anyone can write, above a state directory.
const STICKY_UP: &str = "/var/lib/sticky-up";

/// The unit's path, made a directory by
/// [`an_install_that_fails_after_tmpfiles_is_uninstalled_whole`].
const UNIT_AS_DIR: &str = "/usr/local/lib/systemd/system/playpen-observer.service";

/// An install that fails after systemd-tmpfiles made the trees leaves
/// every directory it made in the record, so uninstall removes them all,
/// `/var/lib/playpen` included (review: R2).
fn an_install_that_fails_after_tmpfiles_is_uninstalled_whole() {
    // Made by the case, not by install: the directories down to the
    // unit's path, and the unit's path, a directory.
    let mine: Vec<&str> = [
        "/usr/local/lib",
        "/usr/local/lib/systemd",
        "/usr/local/lib/systemd/system",
        UNIT_AS_DIR,
    ]
    .into_iter()
    .filter(|d| !exists(d))
    .collect();
    std::fs::create_dir_all(UNIT_AS_DIR).expect("mkdir");
    assert!(!exists("/var/lib/playpen"), "/var/lib/playpen is there");
    let out = observer(&["install", "--operator", "op"]);
    show(&format!(
        "install with a directory at the unit's path: {}",
        said(&out)
    ));
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("{UNIT_FILE}: rename")),
        "{}",
        said(&out)
    );
    assert!(
        exists("/var/lib/playpen/observer/evidence-id"),
        "the install failed before systemd-tmpfiles made the state directory"
    );
    assert!(
        !exists("/usr/local/lib/systemd/system/.playpen-observer.service.playpen-new"),
        "the failed install left its temporary unit file"
    );
    for d in mine.iter().rev().filter(|d| **d != "/usr/local/lib") {
        std::fs::remove_dir(d).expect("remove the case's directory");
    }
    uninstall(&["--purge"]);
    assert!(
        !exists("/var/lib/playpen"),
        "--purge left /var/lib/playpen, which the failed install made"
    );
    if mine.contains(&"/usr/local/lib") {
        std::fs::remove_dir("/usr/local/lib").expect("remove the case's /usr/local/lib");
    }
}

/// `BIN observer install --operator op ARGS`, which must succeed; then
/// waits until the service runs.
fn install_with(args: &[&str]) {
    let mut a = vec!["install", "--operator", "op"];
    a.extend_from_slice(args);
    let out = observer(&a);
    show(&format!("install {args:?}: {}", said(&out)));
    assert!(out.status.success(), "install {args:?}: {}", said(&out));
    wait_active(0, Duration::from_secs(60));
}

/// The directory install makes above a status directory, which the
/// administrator makes again.
const AGAIN_UP: &str = "/var/log/playpen/pp-again";

/// A directory made again where one install made was is not install's,
/// though ext4 gives it the same inode: `--purge` keeps it (review: R1).
fn purge_keeps_a_directory_made_again_where_install_made_one() {
    put_binary(PLAYPEN);
    install_with(&["--status-dir", &format!("{AGAIN_UP}/observer")]);
    let ino = std::fs::metadata(AGAIN_UP).expect("stat").ino();
    // A status-only move: the earlier status directory is kept.
    assert!(systemctl(&["stop", UNIT]).status.success());
    install_with(&[]);
    // The administrator removes the earlier status tree, and makes the
    // directory again for something else.
    std::fs::remove_dir_all(AGAIN_UP).expect("remove the earlier status tree");
    std::fs::create_dir(AGAIN_UP).expect("the administrator's directory");
    let again = std::fs::metadata(AGAIN_UP).expect("stat").ino();
    show(&format!(
        "{AGAIN_UP}: inode {ino}, made again: inode {again}"
    ));
    uninstall(&["--purge"]);
    assert!(
        Path::new(AGAIN_UP).is_dir(),
        "--purge removed {AGAIN_UP}, which the administrator made again"
    );
    std::fs::remove_dir(AGAIN_UP).expect("remove the administrator's directory");
}

/// The directory install makes above the status directory of before a
/// move.
const FIRST_UP: &str = "/var/log/playpen/pp-first";

/// After a move of both evidence roots and an uninstall that kept the
/// evidence, `--purge` removes the directories install made above the
/// roots of before the move once those are gone: install carried their
/// record into the new state directory (review: R5).
fn purge_after_a_move_removes_what_install_made_above_the_old_roots() {
    const FIRST: &str = "/var/lib/playpen/first";
    put_binary(PLAYPEN);
    install_with(&[
        "--state-dir",
        FIRST,
        "--status-dir",
        &format!("{FIRST_UP}/observer"),
    ]);
    assert!(systemctl(&["stop", UNIT]).status.success());
    install_with(&[]);
    uninstall(&[]);
    assert!(
        exists(FIRST_UP),
        "uninstall removed {FIRST_UP}, which holds evidence"
    );
    // The administrator removes the evidence of before the move.
    std::fs::remove_dir_all(format!("{FIRST_UP}/observer")).expect("rm");
    std::fs::remove_dir_all(FIRST).expect("rm");
    uninstall(&["--purge"]);
    assert!(
        !exists(FIRST_UP),
        "--purge left {FIRST_UP}, which install made above the status directory of before the move"
    );
    assert!(!exists("/var/lib/playpen"), "--purge left /var/lib/playpen");
}

/// `/usr/bin/systemctl` wrapped: `systemctl reset-failed` of the unit,
/// which uninstall runs after it removed the service's files and before
/// `--purge`'s last check, first makes `/var/lib/playpen` the operator's.
/// Dropping it puts the real one back.
struct ChownAtResetFailed;

impl ChownAtResetFailed {
    fn new() -> Self {
        std::fs::rename("/usr/bin/systemctl", "/usr/bin/systemctl.real").expect("move systemctl");
        std::fs::write(
            "/usr/bin/systemctl",
            format!(
                "#!/usr/bin/bash\nif [ \"$*\" = \"reset-failed {UNIT}\" ]; then\n\t/usr/bin/chown {} /var/lib/playpen\nfi\nexec -a systemctl /usr/bin/systemctl.real \"$@\"\n",
                lifecycle::OPERATOR
            ),
        )
        .expect("write the wrapper");
        std::fs::set_permissions(
            "/usr/bin/systemctl",
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("chmod the wrapper");
        Self
    }
}

impl Drop for ChownAtResetFailed {
    fn drop(&mut self) {
        let _ = std::fs::rename("/usr/bin/systemctl.real", "/usr/bin/systemctl");
    }
}

/// `--purge` refused by its last check, after the service's files went,
/// keeps the evidence, says what uninstall removed, and fails; it leaves
/// no lock and no record (review: R6).
fn a_purge_refused_after_the_service_went_says_what_it_removed() {
    put_binary(PLAYPEN);
    install();
    let cfg = config();
    let wrapped = ChownAtResetFailed::new();
    let out = observer(&["uninstall", "--purge"]);
    drop(wrapped);
    show(&format!("uninstall --purge, refused late: {}", said(&out)));
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    for f in [UNIT_FILE, CONFIG, EVIDENCE_FILE, MADE_FILE, LOCK] {
        assert!(
            stdout.contains(f),
            "it does not say it removed {f}: {}",
            said(&out)
        );
        assert!(!exists(f), "it left {f}");
    }
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("remove them as root"),
        "{}",
        said(&out)
    );
    assert!(
        cfg.journal_dir().is_dir() && cfg.status_dir.join("status.log").exists(),
        "the refused purge removed the evidence"
    );
    std::os::unix::fs::lchown("/var/lib/playpen", Some(0), Some(0)).expect("chown back");
    std::fs::remove_dir_all("/var/lib/playpen").expect("remove the kept evidence");
    std::fs::remove_dir_all(&cfg.status_dir).expect("remove the kept status log");
}

/// The repairs uninstall names for a damaged record and for a status
/// directory lost with its disk, done as they say, let it through (review:
/// R7).
fn the_repairs_for_a_damaged_record_and_a_lost_status_directory() {
    const STATE: &str = "/var/lib/playpen/observer";
    const STATUS: &str = "/var/log/playpen/observer";
    put_binary(PLAYPEN);
    install();
    assert!(systemctl(&["stop", UNIT]).status.success());
    // The record damaged: written again from the state directory.
    std::fs::write(EVIDENCE_FILE, b"not an ID\n").expect("damage the record");
    let repair = format!("install -m 0644 -o root -g root {STATE}/evidence-id {EVIDENCE_FILE}");
    refused(&["uninstall"], &repair);
    repaired(&repair);
    // The status directory lost with its disk: made again empty, then its
    // evidence ID restored, as the two refusals say.
    std::fs::remove_dir_all(STATUS).expect("lose the status directory");
    let make_again = format!("systemd-tmpfiles --create {TMPFILES_FILE}");
    refused(&["uninstall", "--purge"], &make_again);
    let args: Vec<&str> = make_again.split(' ').skip(1).collect();
    let out = lifecycle::run("/usr/bin/systemd-tmpfiles", &args);
    show(&format!("{make_again}: {}", said(&out)));
    assert!(out.status.success(), "{make_again}: {}", said(&out));
    let restore = format!("install -m 0644 -o root -g root {EVIDENCE_FILE} {STATUS}/evidence-id");
    refused(&["uninstall", "--purge"], &restore);
    repaired(&restore);
    uninstall(&["--purge"]);
    assert!(
        !exists(STATE) && !exists(STATUS),
        "--purge left the evidence"
    );
}

/// A state directory and a status directory no install made yet.
const CUSTOM_STATE: &str = "/var/lib/pp-custom/observer";
const CUSTOM_STATUS: &str = "/var/log/playpen/pp-custom/observer";

/// `/usr/bin/systemd-tmpfiles` wrapped: after the real one makes the trees
/// of the installed tmpfiles file, a directory is made at
/// `evidence-id` in [`CUSTOM_STATE`], so that install fails as it reads the
/// state directory's evidence ID: after the roots are made, before the
/// configuration names them. Dropping it puts the real one back.
struct FaultAfterTmpfiles;

impl FaultAfterTmpfiles {
    fn new() -> Self {
        std::fs::rename(
            "/usr/bin/systemd-tmpfiles",
            "/usr/bin/systemd-tmpfiles.real",
        )
        .expect("move systemd-tmpfiles");
        std::fs::write(
            "/usr/bin/systemd-tmpfiles",
            format!(
                "#!/usr/bin/bash\n/usr/bin/systemd-tmpfiles.real \"$@\" || exit\nif [ \"$*\" = \"--create {TMPFILES_FILE}\" ]; then\n\t/usr/bin/install -d {CUSTOM_STATE}/evidence-id\nfi\n"
            ),
        )
        .expect("write the wrapper");
        std::fs::set_permissions(
            "/usr/bin/systemd-tmpfiles",
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("chmod the wrapper");
        Self
    }
}

impl Drop for FaultAfterTmpfiles {
    fn drop(&mut self) {
        let _ = std::fs::rename(
            "/usr/bin/systemd-tmpfiles.real",
            "/usr/bin/systemd-tmpfiles",
        );
    }
}

/// Install to [`CUSTOM_STATE`] and [`CUSTOM_STATUS`] with
/// [`FaultAfterTmpfiles`]: it fails after both roots are made and leaves
/// them recorded in [`ROOTS_FILE`]; then the fault is undone.
fn fail_after_tmpfiles() {
    let fault = FaultAfterTmpfiles::new();
    let out = observer(&[
        "install",
        "--operator",
        "op",
        "--state-dir",
        CUSTOM_STATE,
        "--status-dir",
        CUSTOM_STATUS,
    ]);
    drop(fault);
    show(&format!(
        "install failing after systemd-tmpfiles: {}",
        said(&out)
    ));
    assert!(!out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("{CUSTOM_STATE}/evidence-id")),
        "{}",
        said(&out)
    );
    assert!(
        exists(CUSTOM_STATE) && exists(CUSTOM_STATUS),
        "the install failed before it made the roots"
    );
    assert!(
        exists(ROOTS_FILE),
        "the failed install left no record ({ROOTS_FILE}) of the roots it made"
    );
    std::fs::remove_dir(format!("{CUSTOM_STATE}/evidence-id")).expect("undo the fault");
}

/// A directory at the temporary name of [`MADE_FILE`]: `put` cannot write
/// the record.
const MADE_BLOCK: &str = "/etc/playpen/.observer.made.playpen-new";
/// The same for [`ROOTS_FILE`].
const ROOTS_BLOCK: &str = "/etc/playpen/.observer.roots.playpen-new";

/// Install with `block` at a record's temporary name and `args`: it fails,
/// and says it removed `unmade`, the directory it had just made, again.
fn install_failing_to_record(block: &str, args: &[&str], unmade: &str) {
    std::fs::create_dir_all(block).expect("block the record");
    let mut a = vec!["install", "--operator", "op"];
    a.extend_from_slice(args);
    let out = observer(&a);
    std::fs::remove_dir(block).expect("unblock the record");
    show(&format!("install with {block} in the way: {}", said(&out)));
    assert!(!out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("{unmade} was removed again")),
        "install did not say it removed {unmade} again: {}",
        said(&out)
    );
    assert!(
        !exists(unmade),
        "install left {unmade}, which no record names"
    );
}

/// A directory install makes is removed again when its record cannot be
/// written, so that none is left that no record names (review: th-2seaco):
/// first the record of the directories made (here `/usr/local/lib`, the
/// first install makes), then the record of the evidence roots (here
/// [`CUSTOM_STATE`], after `/var/lib/pp-custom` above it was recorded).
/// `/etc/playpen` is made by the case, so that the records' temporary
/// names can be blocked, and removed by it at the end.
fn a_directory_whose_record_cannot_be_written_is_not_left() {
    put_binary(PLAYPEN);
    assert!(
        !exists("/usr/local/lib"),
        "/usr/local/lib is there before install"
    );
    install_failing_to_record(MADE_BLOCK, &[], "/usr/local/lib");
    assert!(!exists(MADE_FILE), "a record was written: {MADE_FILE}");
    install_failing_to_record(
        ROOTS_BLOCK,
        &["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS],
        CUSTOM_STATE,
    );
    assert!(
        exists("/var/lib/pp-custom"),
        "the directory above the root was not made"
    );
    assert!(
        std::fs::read_to_string(MADE_FILE)
            .is_ok_and(|t| t.lines().any(|l| l.ends_with(" /var/lib/pp-custom"))),
        "/var/lib/pp-custom is not recorded in {MADE_FILE}"
    );
    uninstall(&[]);
    for d in [
        "/var/lib/pp-custom",
        "/usr/local/lib",
        MADE_FILE,
        ROOTS_FILE,
    ] {
        assert!(!exists(d), "uninstall left {d}");
    }
    std::fs::remove_dir("/etc/playpen").expect("the case's /etc/playpen, empty");
}

/// Evidence roots an install made, and that no configuration names
/// because the install stopped first, are removed by uninstall with what
/// install made above them (review: th-1kujmu); one made again at its path
/// since is kept, and so is what is above it (review: th-3ehpk6).
fn roots_an_install_made_before_it_failed_are_removed() {
    let gone = || {
        for d in [
            "/var/lib/pp-custom",
            "/var/log/playpen/pp-custom",
            ROOTS_FILE,
        ] {
            assert!(!exists(d), "uninstall left {d}");
        }
    };
    put_binary(PLAYPEN);
    // A first install: no configuration at all.
    fail_after_tmpfiles();
    assert!(!exists(CONFIG), "the failed install wrote {CONFIG}");
    uninstall(&[]);
    gone();
    // A move: the configuration still names the installed roots.
    install();
    let before = std::fs::read_to_string(CONFIG).expect("the configuration");
    assert!(systemctl(&["stop", UNIT]).status.success());
    fail_after_tmpfiles();
    assert_eq!(
        std::fs::read_to_string(CONFIG).expect("the configuration"),
        before,
        "the failed move changed the configuration"
    );
    uninstall(&["--purge"]);
    gone();
    // The status root made again by root after the failed install: not the
    // directory install made, so uninstall keeps it and says why.
    fail_after_tmpfiles();
    let recorded = std::fs::read_to_string(ROOTS_FILE).expect("the roots record");
    assert!(
        recorded
            .lines()
            .any(|l| l.starts_with("status ") && l.ends_with(&format!(" {CUSTOM_STATUS}"))),
        "the roots record does not hold {CUSTOM_STATUS} with a token: {recorded}"
    );
    std::fs::remove_dir_all(CUSTOM_STATUS).expect("remove the status root");
    std::fs::create_dir(CUSTOM_STATUS).expect("make the status root again");
    let out = observer(&["uninstall"]);
    show(&format!(
        "uninstall, status root made again: {}",
        said(&out)
    ));
    assert!(out.status.success(), "uninstall: {}", said(&out));
    assert!(
        exists(CUSTOM_STATUS),
        "uninstall removed {CUSTOM_STATUS}, which install did not make"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!(
            "kept {CUSTOM_STATUS}: it is not the directory that install made there"
        )),
        "uninstall did not say why it kept {CUSTOM_STATUS}: {}",
        said(&out)
    );
    for d in ["/var/lib/pp-custom", ROOTS_FILE] {
        assert!(!exists(d), "uninstall left {d}");
    }
    std::fs::remove_dir(CUSTOM_STATUS).expect("remove the kept root");
    std::fs::remove_dir("/var/log/playpen/pp-custom").expect("remove the directory above it");
    gone();
}
