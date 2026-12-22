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
//! - `a_mark_without_its_close_keeps_the_run_open`: the service marks a
//!   closed run's journal (`run-<id>.closed`, its own private file naming
//!   the journal's length and its `CLOSE`) once the `CLOSE` is on the
//!   disk. With the `CLOSE` then cut from the journal, as a mark written
//!   before the `CLOSE`'s sync would leave it after a crash, uninstall is
//!   refused naming the mark; a start logs `CLOSED-MARK-BAD` and makes the
//!   run `EPOCHLOST`; uninstall is still refused until the run's files are
//!   moved out, then `--purge` goes through (bn-2wci).
//! - `a_real_service_marks_unmarked_closed_journals_after_its_start`: three
//!   runs closed by the service, their marks removed with it stopped (as
//!   an earlier build left them); after a start it says `to-mark=3`,
//!   writes each mark again (the same line, its own private file) and says
//!   it marked them. A run the stop ends whose mark its close cannot write
//!   is said on the service's stderr before it exits, and the next start
//!   marks it. The service's output is read through a runtime drop-in
//!   (bn-2wci; reviews R1, R5 of its second Mythos review).
//! - `a_collector_behind_the_ring_is_said`: a run of a million one-byte
//!   writes loads the installed service's ring faster than its collector
//!   drains it. The service says so, at most once each `LAG_EVERY`: the
//!   unit's `StatusText` reads `collector behind the ring in N turn(s)`
//!   with the ring's peak fill, the longest journal sync wait and the
//!   sensor's lost socket releases, and the status log has a `LAG` line
//!   with the same; once the ring is drained, `StatusText` says the
//!   collector keeps up (bn-ut3f).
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
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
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
    BIN, EVIDENCE_FILE, KEPT_FILE, MADE_FILE, ROOTS_FILE, SYSUSERS_FILE, SYSUSERS_TEXT,
    TMPFILES_FILE, TMPFILES_STAGED, UNIT, UNIT_FILE, UNIT_TEXT, USER,
};
use playpen::observer::journal::{self, Kind};
use playpen::observer::load::PIN_DIR;
use playpen::observer::service::{CONFIG, LOCK, Owner, drop_defects};

/// The debug binary cargo built with the tests.
const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");

/// The static release binary the staging put in the guest: the upgrade.
const RELEASE: &str = "/etc/guest/playpen-release";

type Case = fn();

const CASES: [(&str, Case); 41] = [
    (
        "a_real_service_marks_unmarked_closed_journals_after_its_start",
        a_real_service_marks_unmarked_closed_journals_after_its_start,
    ),
    (
        "a_collector_behind_the_ring_is_said",
        a_collector_behind_the_ring_is_said,
    ),
    (
        "install_run_clean_uninstall_leaves_nothing",
        install_run_clean_uninstall_leaves_nothing,
    ),
    (
        "a_mark_without_its_close_keeps_the_run_open",
        a_mark_without_its_close_keeps_the_run_open,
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
    (
        "install_keeps_each_status_log_with_its_journals",
        install_keeps_each_status_log_with_its_journals,
    ),
    (
        "two_moves_do_not_join_old_journals_to_a_new_status_log",
        two_moves_do_not_join_old_journals_to_a_new_status_log,
    ),
    (
        "a_purge_finds_the_default_roots_beside_other_roots",
        a_purge_finds_the_default_roots_beside_other_roots,
    ),
    (
        "a_damaged_record_of_made_directories_refuses_before_any_change",
        a_damaged_record_of_made_directories_refuses_before_any_change,
    ),
    (
        "a_purge_that_fails_after_an_evidence_id_went_is_run_again",
        a_purge_that_fails_after_an_evidence_id_went_is_run_again,
    ),
    (
        "install_refuses_before_any_change_and_fails_after_one",
        install_refuses_before_any_change_and_fails_after_one,
    ),
    (
        "a_purge_after_an_uninstall_finds_the_kept_roots",
        a_purge_after_an_uninstall_finds_the_kept_roots,
    ),
    (
        "a_reinstall_that_changes_nothing_keeps_the_configuration",
        a_reinstall_that_changes_nothing_keeps_the_configuration,
    ),
    (
        "a_purge_that_fails_midway_finishes_the_uninstall",
        a_purge_that_fails_midway_finishes_the_uninstall,
    ),
    (
        "unused_roots_that_hold_anything_else_are_kept",
        unused_roots_that_hold_anything_else_are_kept,
    ),
    (
        "a_recorded_root_not_there_keeps_its_record",
        a_recorded_root_not_there_keeps_its_record,
    ),
    (
        "a_purge_that_fails_after_the_status_root_went_is_run_again",
        a_purge_that_fails_after_the_status_root_went_is_run_again,
    ),
    (
        "a_directory_install_cannot_mark_is_made_said_and_kept",
        a_directory_install_cannot_mark_is_made_said_and_kept,
    ),
    (
        "qualifys_state_directory_goes_unless_it_holds_more_than_the_lock",
        qualifys_state_directory_goes_unless_it_holds_more_than_the_lock,
    ),
    (
        "commands_that_remove_the_lock_never_let_two_run",
        commands_that_remove_the_lock_never_let_two_run,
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
        (STATE_AWAY, true),
        ("/var/log/playpen/pp-custom", true),
        (ROOTS_FILE, false),
        (KEPT_FILE, false),
        (TMPFILES_STAGED, false),
        (PROBE_SRC, false),
        (PROBE_VICTIM, false),
        (MOUNT_SRC, true),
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

/// A closed run's mark, and a mark whose `CLOSE` is gone (bn-2wci). See
/// the module documentation.
fn a_mark_without_its_close_keeps_the_run_open() {
    put_binary(PLAYPEN);
    install();
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-marked"));
    let a = admit(&cfg, &root);
    root.write(2);
    root.exit();
    let s = wait_journal(&cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    let dir = cfg.journal_dir();
    let journal_path = dir.join(format!("run-{}.journal", a.run));
    let mark = dir.join(format!("run-{}.closed", a.run));
    let t = Instant::now();
    while !mark.exists() && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let len = std::fs::metadata(&journal_path).expect("the journal").len();
    let close = s.records.last().expect("the CLOSE");
    let at = len - journal::record_len(close.payload.len()) as u64;
    let m = std::fs::symlink_metadata(&mark).expect("the closed mark");
    assert!(
        m.file_type().is_file() && m.uid() == cfg.service_uid && m.mode() & 0o777 == 0o600,
        "{m:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&mark).expect("read the mark"),
        format!(
            "PPCLS1 run={} len={len} at={at} jseq={}\n",
            a.run, close.jseq
        )
    );
    assert!(systemctl(&["stop", UNIT]).status.success());
    // The CLOSE gone from the disk, the mark kept.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&journal_path)
        .and_then(|f| f.set_len(at))
        .expect("cut the CLOSE");
    refused(&["uninstall"], "its closed mark does not match its journal");
    refused(&["uninstall", "--purge"], "CLOSED-MARK-BAD");
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let s = wait_journal(&cfg, a.run, "lost its epoch", |s| {
        s.records.iter().any(|r| r.kind == Kind::EpochLost)
    });
    show(&format!("run {} after the start: {:?}", a.run, kinds(&s)));
    let log = status_log(&cfg);
    assert!(
        log.lines()
            .any(|l| l.starts_with(&format!("CLOSED-MARK-BAD run={} ", a.run))),
        "{log}"
    );
    assert_epoch_lost(&cfg, a.run);
    // The mark stays, as evidence, and the run stays open.
    assert!(mark.exists());
    refused(&["uninstall"], "its closed mark does not match its journal");
    let mut kept = Vec::new();
    for e in std::fs::read_dir(&dir)
        .expect("the journal directory")
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with(&format!("run-{}.", a.run)) {
            let to = format!("/var/lib/playpen-kept-{name}");
            std::fs::rename(e.path(), &to).expect("keep the run's file out");
            kept.push(to);
        }
    }
    show(&format!("kept out: {kept:?}"));
    uninstall(&["--purge"]);
    for k in kept {
        std::fs::remove_file(k).expect("remove a kept file");
    }
    assert!(!cfg.state_dir.exists(), "--purge left the state directory");
}

/// Where [`ServiceLog`] has the service's stdout and stderr appended.
const SERVICE_LOG: &str = "/run/playpen-test-observer.log";

/// The runtime drop-in that sends the service's output to [`SERVICE_LOG`]
/// as well as nowhere else: the guest has no journald, and its console is
/// not readable from a case.
const LOG_DROPIN: &str = "/run/systemd/system/playpen-observer.service.d/test-log.conf";

/// The service's output in [`SERVICE_LOG`] while it lives; dropped, the
/// drop-in and the log are removed and systemd reloaded.
struct ServiceLog;

impl ServiceLog {
    /// Puts the drop-in, reloads systemd and restarts the service, which
    /// `install` started, so its output from now on is in the log.
    fn start() -> Self {
        let dir = Path::new(LOG_DROPIN)
            .parent()
            .expect("the drop-in's directory");
        std::fs::create_dir_all(dir).expect("the drop-in's directory");
        std::fs::write(
            LOG_DROPIN,
            format!(
                "[Service]\nStandardOutput=append:{SERVICE_LOG}\nStandardError=append:{SERVICE_LOG}\n"
            ),
        )
        .expect("the drop-in");
        assert!(systemctl(&["daemon-reload"]).status.success());
        let out = systemctl(&["restart", UNIT]);
        assert!(out.status.success(), "{}", said(&out));
        Self
    }

    /// The log's length now: where the lines said after this start.
    fn len() -> usize {
        std::fs::read_to_string(SERVICE_LOG).map_or(0, |s| s.len())
    }

    /// Waits up to `limit` for a line said after `from` that contains
    /// `want`; the log after `from`.
    fn wait_for(from: usize, want: &str, limit: Duration) -> String {
        let t = Instant::now();
        loop {
            let log = std::fs::read_to_string(SERVICE_LOG).unwrap_or_default();
            let after = log.get(from..).unwrap_or_default().to_owned();
            if after.lines().any(|l| l.contains(want)) {
                return after;
            }
            assert!(
                t.elapsed() < limit,
                "the service did not say {want:?} in {limit:?}; it said: {after}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for ServiceLog {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(LOG_DROPIN);
        let _ = std::fs::remove_dir(Path::new(LOG_DROPIN).parent().expect("parent"));
        let _ = systemctl(&["daemon-reload"]);
        let _ = std::fs::remove_file(SERVICE_LOG);
    }
}

/// Waits up to 10 s for `mark` to exist.
fn wait_mark(mark: &Path) {
    let t = Instant::now();
    while !mark.exists() && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Review R5 of bn-2wci's second Mythos review: a run the stop ends,
/// whose mark its close cannot write (a directory where the mark's
/// temporary file goes): the service says so before it exits, and the
/// next start marks it. The service runs with [`ServiceLog`].
fn a_mark_the_stop_could_not_write_is_said(cfg: &playpen::observer::service::Config, dir: &Path) {
    let mut root = Root::start(Path::new("/tmp/run-m2-stop"));
    let a = admit(cfg, &root);
    root.write(2);
    let tmp = dir.join(format!("run-{}.closed.tmp", a.run));
    std::fs::create_dir(&tmp).expect("a directory at the mark's temporary file");
    let from = ServiceLog::len();
    assert!(systemctl(&["stop", "--no-block", UNIT]).status.success());
    assert!(
        root.ended_within(Duration::from_secs(30)),
        "the stop did not end the run's root"
    );
    let code = root.reap_ended();
    show(&format!("the run's root, ended by the stop: status {code}"));
    wait_state(&["inactive", "failed"], Duration::from_secs(60));
    let s = wait_journal(cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    show(&format!("run {}: {:?}", a.run, kinds(&s)));
    let mark = dir.join(format!("run-{}.closed", a.run));
    assert!(!mark.exists(), "the stop's close wrote its mark");
    let after = ServiceLog::wait_for(
        from,
        &format!(
            "playpen observer: 1 closed mark(s) could not be written since the start (the last: run={} Create errno {}); those journals are read whole until a start marks them",
            a.run,
            libc::EISDIR
        ),
        Duration::from_secs(5),
    );
    show(&format!("the stop: {after}"));
    std::fs::remove_dir(&tmp).expect("remove the directory");
    // The next start marks it.
    let from = ServiceLog::len();
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    ServiceLog::wait_for(
        from,
        "playpen observer: marked 1 closed journal(s); 0 no longer matched their read; 0 could not be marked",
        Duration::from_secs(60),
    );
    assert!(mark.exists(), "the start did not mark the stop's run");
}

/// Reviews R1 and R5 of bn-2wci's second Mythos review (R1 is the
/// reviewer's case, with the service's lines checked): a real service,
/// under systemd, marks unmarked closed journals after its start, and says
/// a mark that a close during its stop could not write.
fn a_real_service_marks_unmarked_closed_journals_after_its_start() {
    put_binary(PLAYPEN);
    install();
    let log = ServiceLog::start();
    let cfg = config();
    let dir = cfg.journal_dir();
    let mut marks = Vec::new();
    for i in 0..3 {
        let file = format!("/tmp/run-m2-{i}");
        let mut root = Root::start(Path::new(&file));
        let a = admit(&cfg, &root);
        root.write(2);
        root.exit();
        wait_journal(&cfg, a.run, "closed", |s| {
            s.records.last().is_some_and(|r| r.kind == Kind::Close)
        });
        let mark = dir.join(format!("run-{}.closed", a.run));
        wait_mark(&mark);
        let text = std::fs::read_to_string(&mark).expect("the close's mark");
        marks.push((mark, text));
    }
    // The journals as an earlier build left them: closed, no mark.
    assert!(systemctl(&["stop", UNIT]).status.success());
    for (mark, _) in &marks {
        std::fs::remove_file(mark).expect("unmark");
    }
    let from = ServiceLog::len();
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", said(&out));
    let started = Instant::now();
    let after = ServiceLog::wait_for(
        from,
        "playpen observer: marked 3 closed journal(s); 0 no longer matched their read; 0 could not be marked",
        Duration::from_secs(60),
    );
    show(&format!(
        "the service, {:?} after its start returned: {after}",
        started.elapsed()
    ));
    assert!(
        after
            .lines()
            .any(|l| l.starts_with("playpen observer: ready ") && l.ends_with(" to-mark=3")),
        "{after}"
    );
    for (mark, text) in &marks {
        let m =
            std::fs::symlink_metadata(mark).expect("the mark the service wrote after its start");
        assert!(
            m.file_type().is_file() && m.uid() == cfg.service_uid && m.mode() & 0o777 == 0o600,
            "{m:?}"
        );
        assert_eq!(&std::fs::read_to_string(mark).expect("read the mark"), text);
    }

    a_mark_the_stop_could_not_write_is_said(&cfg, &dir);

    // A run after the marking: admitted, closed and marked as before.
    let mut root = Root::start(Path::new("/tmp/run-m2-after"));
    let a = admit(&cfg, &root);
    root.write(2);
    root.exit();
    wait_journal(&cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    assert_complete(&cfg, a.run);
    let mark = dir.join(format!("run-{}.closed", a.run));
    wait_mark(&mark);
    assert!(mark.exists(), "the later run has no mark");
    drop(log);
    uninstall(&["--purge"]);
    assert!(!cfg.state_dir.exists(), "--purge left the state directory");
}

/// The value of `word=` in a status-log line, parsed.
fn lag_field(line: &str, word: &str) -> u64 {
    line.split(' ')
        .find_map(|w| w.strip_prefix(word)?.strip_prefix('='))
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("no {word}= in {line:?}"))
}

/// See the module documentation (bn-ut3f).
fn a_collector_behind_the_ring_is_said() {
    use playpen::observer::service::LAG_EVERY;
    put_binary(PLAYPEN);
    install();
    let cfg = config();
    let mut root = Root::start(Path::new("/tmp/run-lag"));
    let a = admit(&cfg, &root);
    // The unit's StatusText, each one seen, from before the writes until
    // the ring is drained again: a line lasts until the next look.
    let done = std::sync::atomic::AtomicBool::new(false);
    let (statuses, wrote) = std::thread::scope(|t| {
        let watch = t.spawn(|| {
            let mut seen: Vec<String> = Vec::new();
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                let st = unit(&["StatusText"])
                    .remove("StatusText")
                    .unwrap_or_default();
                if seen.last() != Some(&st) {
                    seen.push(st);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            seen
        });
        let started = Instant::now();
        root.write(1_000_000);
        let wrote = started.elapsed();
        // Behind turns after the last line are said at the next look, and
        // the look after says the collector keeps up.
        let end = Instant::now() + 3 * LAG_EVERY;
        while Instant::now() < end
            && unit(&["StatusText"])["StatusText"] != "collector keeping up with the ring"
        {
            std::thread::sleep(Duration::from_millis(100));
        }
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        (watch.join().expect("the StatusText watch"), wrote)
    });
    show(&format!(
        "1,000,000 writes in {wrote:?}; StatusText seen: {statuses:#?}"
    ));
    root.exit();
    let s = wait_journal(&cfg, a.run, "closed", |s| {
        s.records.last().is_some_and(|r| r.kind == Kind::Close)
    });
    show(&format!(
        "run {}: {} writes journaled",
        a.run,
        writes_to(&s, root.ino)
    ));
    let log = status_log(&cfg);
    let lags: Vec<&str> = log.lines().filter(|l| l.starts_with("LAG ")).collect();
    show(&format!("LAG lines: {lags:#?}"));
    assert!(!lags.is_empty(), "no LAG line in the status log:\n{log}");
    let ring = 1_u64 << 24;
    for l in &lags {
        assert_eq!(lag_field(l, "ring-bytes"), ring, "{l}");
        assert_eq!(lag_field(l, "release-lost"), 0, "no socket: {l}");
        lag_field(l, "sync-wait-ms");
        assert!(lag_field(l, "peak-bytes") <= ring, "{l}");
    }
    assert!(
        lags.iter()
            .any(|l| lag_field(l, "behind-turns") > 0 && lag_field(l, "peak-bytes") > 0),
        "no LAG line with a turn behind: {lags:?}"
    );
    let behind: Vec<&String> = statuses
        .iter()
        .filter(|s| s.starts_with("collector behind the ring in "))
        .collect();
    assert!(
        !behind.is_empty(),
        "StatusText never said the collector was behind: {statuses:?}"
    );
    for st in &behind {
        assert!(
            st.contains(&format!("% of {ring} bytes, longest journal sync wait "))
                && st.ends_with(" ms, socket releases lost 0"),
            "{st}"
        );
    }
    assert_eq!(
        statuses.last().map(String::as_str),
        Some("collector keeping up with the ring"),
        "once drained: {statuses:?}"
    );
    uninstall(&["--purge"]);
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
/// cr-1xkapb); stopped, with no journal open and no file of a run in the
/// state directory (bn-232i), the move goes through.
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
    // Stopped, the move of the state directory alone is still refused
    // while it holds the probe's journal, which the status log that stays
    // names (bn-232i; install_keeps_each_status_log_with_its_journals).
    // With nothing of a run there, as before any start, it goes through.
    let out = observer(&moved);
    show(&format!(
        "install moving the journals alone, service stopped: {}",
        said(&out)
    ));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("would be parted from it"),
        "{}",
        said(&out)
    );
    assert!(!exists(MOVED), "the refused install made {MOVED}");
    let probe = config().probe_dir();
    for e in std::fs::read_dir(&probe).expect("the probe directory") {
        std::fs::remove_file(e.expect("an entry").path()).expect("empty the probe directory");
    }
    let out = observer(&moved);
    show(&format!(
        "install moving the journals, service stopped, no run's files there: {}",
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

/// bn-1nvn: install and uninstall borrow qualify's state directory for its
/// lock and leave none: not a refused install, nor an uninstall where an
/// earlier playpen left one. (A failed install, plain uninstall and
/// `--purge`: every other case, by [`left_nothing`].) Where it holds more
/// it is kept: a list with no record is named; with a pending-restore
/// record, install and uninstall, `--purge` too, refuse and change nothing.
fn qualifys_state_directory_goes_unless_it_holds_more_than_the_lock() {
    use playpen::qualification::pending::{self, CREATED, DIR, LOCK, RECORD, RESTORE_COMMAND};
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    put_binary(PLAYPEN);
    assert!(!exists(DIR), "{DIR} is there before the case");
    refused(&["install", "--operator", "no-such-user"], "no-such-user");
    assert!(!exists(DIR), "a refused install left {DIR}");

    let earlier = || {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(DIR)
            .expect("mkdir");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(LOCK)
            .expect("the lock");
    };
    for args in [&[][..], &["--purge"][..]] {
        earlier();
        uninstall(args);
        assert!(!exists(DIR), "uninstall {args:?} left {DIR}");
        earlier();
        std::fs::write(CREATED, b"format 2\n").expect("a list");
        let mut a = vec!["uninstall"];
        a.extend_from_slice(args);
        let out = observer(&a);
        show(&format!("{a:?}, a list with no record: {}", said(&out)));
        assert!(out.status.success(), "{}", said(&out));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(&format!(
                "kept {DIR}, qualify's state directory: it holds created"
            )),
            "{}",
            said(&out)
        );
        assert_eq!(
            std::fs::read(CREATED).ok().as_deref(),
            Some(&b"format 2\n"[..])
        );
        std::fs::remove_dir_all(DIR).expect("rm");
    }

    // A filesystem mounted at the directory, which cannot be removed: each
    // command's own result stands, and the directory is said on stderr.
    std::fs::create_dir(DIR).expect("mkdir");
    let out = lifecycle::run(
        "/usr/bin/mount",
        &["-t", "tmpfs", "-o", "mode=0700", "tmpfs", DIR],
    );
    assert!(out.status.success(), "mount a tmpfs: {}", said(&out));
    for (args, want) in [
        (&["install", "--operator", "no-such-user"][..], 2),
        (&["install", "--operator", "op"][..], 0),
        (&["uninstall"][..], 0),
        (&["uninstall", "--purge"][..], 0),
    ] {
        let out = observer(args);
        show(&format!("{args:?}, a tmpfs at {DIR}: {}", said(&out)));
        assert_eq!(out.status.code(), Some(want), "{args:?}: {}", said(&out));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!(
                "kept {DIR}, qualify's state directory: cannot remove {DIR}: "
            )) && stderr.contains("(os error 16)"),
            "{args:?}: {}",
            said(&out)
        );
        assert!(!exists(LOCK), "{args:?} left the lock");
    }
    unmount(DIR);
    std::fs::remove_dir(DIR).expect("rmdir");

    // A qualification that began and was killed: its record, the lock free.
    let pid = install();
    let (_, lock) = pending::begin(pending::exclude().expect("the lock")).expect("a record");
    drop(lock);
    let record = std::fs::read(RECORD).expect("the record");
    let before = footprint();
    for args in [
        &["install", "--operator", "op"][..],
        &["uninstall"][..],
        &["uninstall", "--purge"][..],
    ] {
        refused(args, RESTORE_COMMAND);
        assert_eq!(
            std::fs::read(RECORD).ok().as_ref(),
            Some(&record),
            "{args:?}"
        );
        assert!(exists(CREATED), "{args:?}: the list went");
        assert_eq!(footprint(), before, "{args:?} changed the host");
    }
    assert_eq!(lifecycle::wait_active(0, Duration::from_secs(5)), pid);
    std::fs::remove_dir_all(DIR).expect("rm");
    uninstall(&["--purge"]);
}

/// bn-1nvn: while four processes take the lock and remove it over and over
/// (installs refused for an operator that is not there), this one takes it
/// as a starting qualify does; each time it holds it, no other command gets
/// past it, and the lock it holds is the one at the path. After each time
/// it waits until another command got the lock, then competes again, so
/// that both sides take and remove it.
///
/// It does not show that a taker looks at the path again after its `flock`:
/// without that look it passed four times of four, the window being short.
/// `a_lock_removed_before_it_is_locked_is_not_taken` in `pending.rs` does.
fn commands_that_remove_the_lock_never_let_two_run() {
    use playpen::qualification::pending::{self, DIR, LOCK};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    const HELD: u32 = 200;
    put_binary(PLAYPEN);
    let install = || observer(&["install", "--operator", "no-such-user"]);
    let (stop, passed) = (AtomicBool::new(false), AtomicU32::new(0));
    let odd = std::sync::Mutex::new(Vec::new());
    let (mut held, mut busy, mut wrong) = (0, 0, Vec::new());
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let out = said(&install());
                    // One that held a lock with no name says so at its end.
                    if out.contains("no-such-user") && !out.contains("the qualification lock went")
                    {
                        passed.fetch_add(1, Ordering::Relaxed);
                    } else if !out.contains("is running") {
                        odd.lock().expect("odd").push(out);
                    }
                }
            });
        }
        let end = Instant::now() + Duration::from_secs(120);
        while held < HELD && Instant::now() < end {
            let lock = match pending::exclude() {
                Ok(l) => l,
                Err(e) if e.contains("is running") => {
                    busy += 1;
                    continue;
                }
                Err(e) => {
                    wrong.push(format!("the lock: {e}"));
                    break;
                }
            };
            held += 1;
            let out = said(&install());
            if !out.contains("is running") || !exists(LOCK) {
                wrong.push(format!("held {held}: another command said: {out}"));
            }
            match lock.remove_unused() {
                Ok(others) if others.is_empty() => {}
                other => wrong.push(format!("held {held}: removed: {other:?}")),
            }
            let before = passed.load(Ordering::Relaxed);
            while passed.load(Ordering::Relaxed) == before && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    let passed = passed.load(Ordering::Relaxed);
    wrong.extend(odd.into_inner().expect("odd"));
    show(&format!(
        "held {held} times, found held {busy} times; the others passed the lock {passed} times"
    ));
    assert!(
        wrong.is_empty(),
        "{} wrong: {:#?}",
        wrong.len(),
        &wrong[..wrong.len().min(3)]
    );
    assert_eq!(held, HELD, "the lock was held too seldom in 120 s");
    assert!(passed >= 100, "too few others took the lock: {passed}");
    assert!(!exists(DIR), "{DIR} is left");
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
/// at the runtime directory or at any depth below it, refuses uninstall
/// before it changes anything, and what is there is kept; a tree below it
/// 3000 directories deep goes with an open-file limit of 64 (review: N3 of
/// bn-24co).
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
    // A mount deep below it (review: N3 of bn-24co): the walk that checks
    // the tree finds it at any depth.
    let deep = format!("{RUNTIME}/a/b/c");
    std::fs::create_dir_all(&deep).expect("mkdir");
    bind(VICTIM, &deep);
    refused(&["uninstall"], "(c) is a mount point or on another mount");
    unmount(&deep);
    kept();
    // A file mounted below it, and a file a removal started before the
    // check would take first: the check finds the file mount too, before
    // any change (review cr-2hz8t9).
    let first = format!("{RUNTIME}/a/0-first");
    let file = format!("{RUNTIME}/a/b/file");
    std::fs::write(&first, b"first").expect("write");
    std::fs::write(&file, b"file").expect("write");
    bind(&format!("{VICTIM}/precious"), &file);
    refused(
        &["uninstall"],
        "an entry below it (file) is a mount point or on another mount",
    );
    unmount(&file);
    assert!(exists(&first), "uninstall removed {first}");
    kept();
    // A tree deeper than the open-file limit uninstall runs with, and than
    // a path can name: removed with a few descriptors.
    deep_tree(&format!("{RUNTIME}/a"), 3000);
    with_file_limit(64, || uninstall(&["--purge"]));
    assert!(!exists(RUNTIME), "uninstall left {RUNTIME}");
    assert_eq!(
        std::fs::read(format!("{VICTIM}/precious")).expect("uninstall removed precious"),
        b"keep"
    );
    std::fs::remove_dir_all(VICTIM).expect("rm");
}

/// Makes a tree `depth` directories deep below `top`, each named `d` and
/// holding a file, by `openat` one level at a time.
fn deep_tree(top: &str, depth: usize) {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let mut fd = OwnedFd::from(std::fs::File::open(top).expect("open"));
    for _ in 0..depth {
        // SAFETY: a live directory descriptor and NUL-terminated names;
        // openat returns a descriptor that nothing else owns.
        fd = unsafe {
            assert_eq!(
                libc::mkdirat(fd.as_raw_fd(), c"d".as_ptr(), 0o700),
                0,
                "mkdirat"
            );
            let f = libc::openat(
                fd.as_raw_fd(),
                c"f".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY | libc::O_CLOEXEC,
                0o600,
            );
            assert!(f >= 0, "a file");
            libc::close(f);
            let d = libc::openat(
                fd.as_raw_fd(),
                c"d".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            );
            assert!(d >= 0, "down");
            OwnedFd::from_raw_fd(d)
        };
    }
}

/// Runs `f` with this process's open-file limit, which the commands it
/// runs take, lowered to `limit`, and puts the limit back.
fn with_file_limit(limit: u64, f: impl FnOnce()) {
    let mut was = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a live struct.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut was) },
        0
    );
    let low = libc::rlimit {
        rlim_cur: limit,
        rlim_max: was.rlim_max,
    };
    // SAFETY: a live struct.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const low) },
        0
    );
    f();
    // SAFETY: a live struct.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const was) },
        0
    );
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
    const AGAIN_STATE: &str = "/var/lib/playpen/again";
    put_binary(PLAYPEN);
    install_with(&[
        "--state-dir",
        AGAIN_STATE,
        "--status-dir",
        &format!("{AGAIN_UP}/observer"),
    ]);
    let ino = std::fs::metadata(AGAIN_UP).expect("stat").ino();
    // A move of both roots (a status-only move would part the status log
    // from its journals): the earlier ones are kept.
    assert!(systemctl(&["stop", UNIT]).status.success());
    install_with(&[]);
    // The administrator removes the earlier status tree, and makes the
    // directory again for something else: ext4 gives it the inode freed
    // (review: N1 of bn-3d7x: a check by inode would take it for
    // install's). Made again until it does, as another directory made
    // meanwhile can take that inode.
    std::fs::remove_dir_all(AGAIN_UP).expect("remove the earlier status tree");
    std::fs::create_dir(AGAIN_UP).expect("the administrator's directory");
    let mut again = std::fs::metadata(AGAIN_UP).expect("stat").ino();
    for _ in 0..200 {
        if again == ino {
            break;
        }
        std::fs::remove_dir(AGAIN_UP).expect("rmdir");
        std::fs::create_dir(AGAIN_UP).expect("mkdir");
        again = std::fs::metadata(AGAIN_UP).expect("stat").ino();
    }
    show(&format!(
        "{AGAIN_UP}: inode {ino}, made again: inode {again}"
    ));
    assert_eq!(
        again, ino,
        "the directory made again did not get the inode freed"
    );
    std::fs::remove_dir_all(AGAIN_STATE).expect("remove the earlier state tree");
    let out = observer(&["uninstall", "--purge"]);
    show(&format!("uninstall --purge: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        Path::new(AGAIN_UP).is_dir(),
        "--purge removed {AGAIN_UP}, which the administrator made again"
    );
    // Uninstall says why it keeps it (review: S1 of bn-3d7x).
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!(
            "kept {AGAIN_UP}: install made a directory there, but this one does not hold its mark"
        )),
        "{}",
        said(&out)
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
/// no lock (review: R6), and keeps the record of the directories install
/// made above the evidence, so that `--purge` run again once the cause is
/// gone removes them with it (review: S3 of bn-3d7x).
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
    for f in [UNIT_FILE, CONFIG, EVIDENCE_FILE, LOCK] {
        assert!(
            stdout.contains(f),
            "it does not say it removed {f}: {}",
            said(&out)
        );
        assert!(!exists(f), "it left {f}");
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "uninstall --purge again once only root can change the directories above them"
        ) && stderr.contains("the service is uninstalled"),
        "{}",
        said(&out)
    );
    assert!(
        cfg.journal_dir().is_dir() && cfg.status_dir.join("status.log").exists(),
        "the refused purge removed the evidence"
    );
    assert!(
        std::fs::read_to_string(MADE_FILE)
            .is_ok_and(|t| t.lines().any(|l| l.ends_with(" /var/lib/playpen"))),
        "{MADE_FILE} does not keep /var/lib/playpen, which install made above the kept evidence"
    );
    std::os::unix::fs::lchown("/var/lib/playpen", Some(0), Some(0)).expect("chown back");
    uninstall(&["--purge"]);
    for d in [
        "/var/lib/playpen",
        "/var/log/playpen/observer",
        MADE_FILE,
        "/etc/playpen",
    ] {
        assert!(!exists(d), "--purge run again left {d}");
    }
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
/// of the staged tmpfiles file (install moves it into place only once the
/// configuration names the roots; review: N9 of bn-3d7x), a directory is made at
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
                "#!/usr/bin/bash\n/usr/bin/systemd-tmpfiles.real \"$@\" || exit\nif [ \"$*\" = \"--create {TMPFILES_STAGED}\" ]; then\n\t/usr/bin/install -d {CUSTOM_STATE}/evidence-id\nfi\n"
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
    // The tmpfiles file in place names no root the configuration does not
    // (review: N9 of bn-3d7x): a boot would make them again otherwise.
    assert!(
        std::fs::read_to_string(TMPFILES_FILE).map_or(true, |t| !t.contains(CUSTOM_STATE)),
        "the failed install put a tmpfiles file naming {CUSTOM_STATE} in place"
    );
    std::fs::remove_dir(format!("{CUSTOM_STATE}/evidence-id")).expect("undo the fault");
}

/// A directory at the temporary name of [`MADE_FILE`]: `put` cannot write
/// the record.
const MADE_BLOCK: &str = "/etc/playpen/.observer.made.playpen-new";
/// The same for [`ROOTS_FILE`].
const ROOTS_BLOCK: &str = "/etc/playpen/.observer.roots.playpen-new";

/// Install with `block` at a record's temporary name and `args`: it fails
/// as it writes the record of `unmade`, which it records before it makes
/// it (review: N3 of bn-3d7x), so it never makes `unmade`.
fn install_failing_to_record(block: &str, args: &[&str], unmade: &str) {
    std::fs::create_dir_all(block).expect("block the record");
    let mut a = vec!["install", "--operator", "op"];
    a.extend_from_slice(args);
    let out = observer(&a);
    std::fs::remove_dir(block).expect("unblock the record");
    show(&format!("install with {block} in the way: {}", said(&out)));
    assert!(!out.status.success(), "{}", said(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!("{block}: remove")) && !stderr.contains("removed again"),
        "install did not fail on the record before it made {unmade}: {}",
        said(&out)
    );
    assert!(
        !exists(unmade),
        "install made {unmade}, which no record names"
    );
}

/// A directory install makes is not made when its record cannot be
/// written, so that none is left that no record names (review: th-2seaco,
/// N3 of bn-3d7x):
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
    assert!(
        !exists("/var/lib/pp-custom"),
        "uninstall left /var/lib/pp-custom"
    );
    // The kept root keeps its record, and so does the directory install
    // made above it, so that a later uninstall finds both (review: S2 of
    // bn-3d7x); uninstall says why it keeps that directory.
    let kept_up = "/var/log/playpen/pp-custom";
    assert!(
        std::fs::read_to_string(ROOTS_FILE)
            .is_ok_and(|t| t.lines().any(|l| l.ends_with(&format!(" {CUSTOM_STATUS}")))),
        "{ROOTS_FILE} does not keep {CUSTOM_STATUS}"
    );
    assert!(
        std::fs::read_to_string(MADE_FILE)
            .is_ok_and(|t| t.lines().any(|l| l.ends_with(&format!(" {kept_up}")))),
        "{MADE_FILE} does not keep {kept_up}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!(
            "kept {kept_up}: install made it, and it is above an evidence root uninstall kept"
        )),
        "uninstall did not say why it kept {kept_up}: {}",
        said(&out)
    );
    // Removed by hand, the kept root is not there, which uninstall cannot
    // tell from a filesystem not mounted: it keeps the record, and the
    // directory above, until its line is deleted as it says (review
    // cr-2hz8t9).
    std::fs::remove_dir(CUSTOM_STATUS).expect("remove the kept root");
    let out = observer(&["uninstall"]);
    show(&format!("uninstall, the kept root removed: {}", said(&out)));
    assert!(out.status.success(), "uninstall: {}", said(&out));
    let want = format!(
        "kept the record of {CUSTOM_STATUS} in {ROOTS_FILE}: an install that did not finish recorded an evidence root there, and it is not there now"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&want),
        "want {want:?} in {}",
        said(&out)
    );
    assert!(exists(kept_up), "uninstall removed {kept_up}");
    let roots = std::fs::read_to_string(ROOTS_FILE).expect("the record of the roots");
    assert_eq!(roots.lines().count(), 1, "{roots}");
    assert!(roots.contains(CUSTOM_STATUS), "{roots}");
    std::fs::remove_file(ROOTS_FILE).expect("delete the line, the only one");
    uninstall(&[]);
    gone();
    assert!(!exists(MADE_FILE), "uninstall left {MADE_FILE}");
}

/// A file the cases bind over a status log.
const PROBE_SRC: &str = "/var/lib/probe-log";
/// A file of root's a link in an evidence root names.
const PROBE_VICTIM: &str = "/var/lib/probe-victim";
/// A tree the cases bind over an evidence root.
const MOUNT_SRC: &str = "/var/lib/pp-mount-src";
/// Another status directory.
const N2_STATUS: &str = "/var/log/playpen/n2/observer";
/// Another state directory.
const N2_STATE: &str = "/var/lib/playpen/n2/observer";

/// Install keeps each status log with the journals of its runs, and checks
/// it before it changes anything (review: N2 of bn-24co): a move of the
/// status directory alone, away from a status log that names runs, is
/// refused, and so is a move of the state directory alone, away from the
/// journals of runs that status log names (bn-232i); after an uninstall kept the evidence, an install with another
/// status directory beside the kept journals is refused; and so is one
/// whose roots hold two installs' evidence IDs. Each refusal leaves the
/// host as it was; the installed roots go through.
fn install_keeps_each_status_log_with_its_journals() {
    put_binary(PLAYPEN);
    install();
    assert!(systemctl(&["stop", UNIT]).status.success());
    let config_before = std::fs::read(CONFIG).expect("the configuration");
    refused(
        &["install", "--operator", "op", "--status-dir", N2_STATUS],
        "would be parted from them",
    );
    assert_eq!(
        std::fs::read(CONFIG).expect("the configuration"),
        config_before,
        "the refused move changed the configuration"
    );
    assert!(
        !exists("/var/log/playpen/n2"),
        "the refused move made the directory"
    );
    // The state directory alone, away from the journals of the runs the
    // status log that stays names (bn-232i): the probe's, here.
    let out = observer(&["install", "--operator", "op", "--state-dir", N2_STATE]);
    show(&format!(
        "install moving the state directory alone: {}",
        said(&out)
    ));
    assert_eq!(out.status.code(), Some(2), "{}", said(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    for want in [
        "the status log stays in /var/log/playpen/observer and the journals would move from /var/lib/playpen/observer to /var/lib/playpen/n2/observer: /var/lib/playpen/observer/probe/",
        "would be parted from it. Move both (give --status-dir too",
        "or keep --state-dir /var/lib/playpen/observer; nothing was changed",
    ] {
        assert!(err.contains(want), "want {want:?} in {}", said(&out));
    }
    assert_eq!(
        std::fs::read(CONFIG).expect("the configuration"),
        config_before,
        "the refused move changed the configuration"
    );
    assert!(
        !exists("/var/lib/playpen/n2"),
        "the refused move made the directory"
    );
    uninstall(&[]);
    let before = footprint();
    refused(
        &["install", "--operator", "op", "--status-dir", N2_STATUS],
        "holds no evidence ID: it is not the status directory that was beside it",
    );
    assert_eq!(footprint(), before, "the refused install changed the host");
    // A status directory that holds another install's evidence ID.
    std::fs::create_dir_all(N2_STATUS).expect("mkdir");
    std::fs::write(
        format!("{N2_STATUS}/evidence-id"),
        "0123456789abcdef0123456789abcdef\n",
    )
    .expect("write");
    let before = footprint();
    refused(
        &["install", "--operator", "op", "--status-dir", N2_STATUS],
        "they are two installs' evidence roots",
    );
    assert_eq!(footprint(), before, "the refused install changed the host");
    std::fs::remove_dir_all("/var/log/playpen/n2").expect("rm");
    // The kept roots, both, go through.
    install();
    uninstall(&["--purge"]);
}

/// A move of both evidence roots gives the new pair an evidence ID of its
/// own, so that two installs cannot join the first journals to the second
/// status log: an install that puts the first state directory beside the
/// moved status directory is refused before any change (review: F5 of
/// bn-mjx1, Mythos's probe L3), by the evidence IDs even when the moved
/// state directory holds no file of a run, which the state-only check
/// (bn-232i) would refuse first. Moving both back goes through.
fn two_moves_do_not_join_old_journals_to_a_new_status_log() {
    const S1: &str = "/var/lib/playpen/observer";
    const L1: &str = "/var/log/playpen/observer";
    let id = |root: &str| {
        std::fs::read_to_string(format!("{root}/evidence-id")).expect("an evidence ID")
    };
    put_binary(PLAYPEN);
    install();
    assert!(systemctl(&["stop", UNIT]).status.success());
    install_with(&["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS]);
    assert!(systemctl(&["stop", UNIT]).status.success());
    let (first, second) = (id(S1), id(CUSTOM_STATE));
    show(&format!(
        "the first pair's ID {first:?}, the moved pair's {second:?}"
    ));
    assert_eq!(id(L1), first, "the first status directory's ID changed");
    assert_eq!(id(CUSTOM_STATUS), second, "the moved pair holds two IDs");
    assert_ne!(
        first, second,
        "the move of both kept the installed evidence ID"
    );
    assert_eq!(
        std::fs::read_to_string(EVIDENCE_FILE).expect("the record"),
        second,
        "{EVIDENCE_FILE} does not hold the moved pair's ID"
    );
    let config = std::fs::read(CONFIG).expect("the configuration");
    let first_beside_moved = [
        "install",
        "--operator",
        "op",
        "--state-dir",
        S1,
        "--status-dir",
        CUSTOM_STATUS,
    ];
    // Against the installed configuration this moves the state directory
    // alone, away from the moved pair's probe journal: refused for that
    // first (bn-232i).
    let before = footprint();
    refused(&first_beside_moved, "would be parted from it");
    assert_eq!(footprint(), before, "the refused install changed the host");
    // With nothing of a run in the moved state directory, the evidence IDs
    // still refuse it: the first state directory is another pair's.
    let probe = Path::new(CUSTOM_STATE).join("probe");
    for e in std::fs::read_dir(&probe).expect("the probe directory") {
        std::fs::remove_file(e.expect("an entry").path()).expect("empty the probe directory");
    }
    let before = footprint();
    refused(
        &first_beside_moved,
        "another install's than the installed evidence's",
    );
    assert_eq!(footprint(), before, "the refused install changed the host");
    assert_eq!(
        std::fs::read(CONFIG).expect("the configuration"),
        config,
        "the refused install changed the configuration"
    );
    // Both moved back: the first pair, with its own ID.
    install_with(&["--state-dir", S1, "--status-dir", L1]);
    assert_eq!(
        std::fs::read_to_string(EVIDENCE_FILE).expect("the record"),
        first,
        "moving both back did not take the first pair's ID"
    );
    reset();
}

/// `--purge` finds the default evidence roots beside the roots of a kept
/// record or of the installed configuration, and uninstall never says no
/// file of the service's is left while they are there (review: F2 of
/// bn-mjx1, Mythos's probe L4).
fn a_purge_finds_the_default_roots_beside_other_roots() {
    const S1: &str = "/var/lib/playpen/observer";
    const L1: &str = "/var/log/playpen/observer";
    let custom = ["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS];
    let all = [
        CUSTOM_STATE,
        CUSTOM_STATUS,
        "/var/lib/pp-custom",
        "/var/log/playpen/pp-custom",
        S1,
        L1,
        "/var/lib/playpen",
        KEPT_FILE,
        MADE_FILE,
        "/etc/playpen",
    ];
    let gone = |what: &str| {
        for d in all {
            assert!(!exists(d), "{what} left {d}");
        }
    };
    let none_left = "which no file of the service's owns now";
    put_binary(PLAYPEN);
    // A kept record of custom roots, then the default roots installed and
    // uninstalled: the record names only the custom ones.
    install_with(&custom);
    uninstall(&[]);
    install();
    let out = observer(&["uninstall"]);
    show(&format!("uninstall: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    let said_out = String::from_utf8_lossy(&out.stdout).into_owned();
    for d in [S1, L1, CUSTOM_STATE, CUSTOM_STATUS] {
        assert!(
            said_out.contains(d),
            "uninstall did not name {d}: {said_out}"
        );
    }
    assert!(
        said_out.contains(&format!(
            "{KEPT_FILE} records {CUSTOM_STATE} {CUSTOM_STATUS}, and --purge removes them all"
        )),
        "{said_out}"
    );
    let out = observer(&["uninstall", "--purge"]);
    show(&format!("uninstall --purge: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(none_left),
        "{}",
        said(&out)
    );
    gone("one --purge after a kept record and an install at the default roots");
    // The default roots left by a plain uninstall, then custom roots
    // installed: their --purge removes the default ones too.
    install();
    uninstall(&[]);
    install_with(&custom);
    let out = observer(&["uninstall", "--purge"]);
    show(&format!("uninstall --purge: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(none_left),
        "{}",
        said(&out)
    );
    gone("--purge of custom roots beside the default ones");
    // Default roots that are not the service's: --purge refuses before any
    // change and names them; a plain uninstall names them as kept.
    install_with(&custom);
    uninstall(&[]);
    std::fs::create_dir_all(S1).expect("mkdir");
    std::fs::write(format!("{S1}/not-the-service's"), b"x").expect("write");
    let before = footprint();
    refused(&["uninstall", "--purge"], S1);
    assert_eq!(footprint(), before, "the refused purge changed the host");
    for d in [CUSTOM_STATE, CUSTOM_STATUS, KEPT_FILE] {
        assert!(exists(d), "the refused purge removed {d}");
    }
    let out = observer(&["uninstall"]);
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!(
            "kept the journals, verdicts and status logs in {CUSTOM_STATE} {CUSTOM_STATUS} {S1}"
        )),
        "{}",
        said(&out)
    );
    reset();
}

/// A damaged record of the directories install made (`observer.roots`,
/// `observer.made`, a state directory's `made-above`) refuses install and
/// uninstall before any change, names the record and its repair, and is
/// not removed or written again; the record repaired, uninstall removes
/// what it named (review: F3 of bn-mjx1, Mythos's probes L1 and L2).
fn a_damaged_record_of_made_directories_refuses_before_any_change() {
    let repair = "getfattr -n trusted.playpen.made PATH";
    // A line that does not parse, or the record cut to nothing, which
    // install never leaves (review th-2mjpyr).
    let damage = |record: &str, cut: bool| -> Vec<u8> {
        let good = std::fs::read(record).expect("the record");
        assert!(!good.is_empty(), "{record} was empty before it was damaged");
        let mut bad = if cut { Vec::new() } else { good.clone() };
        if !cut {
            bad.extend_from_slice(b"not a line\n");
        }
        std::fs::write(record, &bad).expect("damage the record");
        good
    };
    let still_refused = |args: &[&str], record: &str, active: bool| {
        let bad = std::fs::read(record).expect("the record");
        let before = footprint();
        refused(args, record);
        let out = observer(args);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(repair),
            "{}",
            said(&out)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("nothing was changed"),
            "{}",
            said(&out)
        );
        assert_eq!(footprint(), before, "{args:?} changed the host");
        assert_eq!(
            std::fs::read(record).expect("the record"),
            bad,
            "{args:?} wrote {record}"
        );
        assert_eq!(
            systemctl(&["is-active", "--quiet", UNIT]).status.success(),
            active,
            "{args:?} changed the service's state"
        );
    };
    put_binary(PLAYPEN);
    // observer.roots, of an install that did not finish (L1).
    fail_after_tmpfiles();
    for cut in [false, true] {
        let good = damage(ROOTS_FILE, cut);
        for args in [&["uninstall"][..], &["uninstall", "--purge"][..]] {
            still_refused(args, ROOTS_FILE, false);
        }
        for d in [CUSTOM_STATE, CUSTOM_STATUS] {
            assert!(exists(d), "a refused uninstall removed {d}");
        }
        still_refused(&["install", "--operator", "op"], ROOTS_FILE, false);
        std::fs::write(ROOTS_FILE, &good).expect("repair");
    }
    uninstall(&[]);
    for d in [
        CUSTOM_STATE,
        CUSTOM_STATUS,
        ROOTS_FILE,
        MADE_FILE,
        "/etc/playpen",
    ] {
        assert!(!exists(d), "uninstall with the record repaired left {d}");
    }
    reset();
    // observer.made, of an installed service (L2).
    put_binary(PLAYPEN);
    install();
    for cut in [false, true] {
        let good = damage(MADE_FILE, cut);
        for args in [&["uninstall"][..], &["uninstall", "--purge"][..]] {
            still_refused(args, MADE_FILE, true);
        }
        still_refused(&["install", "--operator", "op"], MADE_FILE, true);
        std::fs::write(MADE_FILE, &good).expect("repair");
    }
    uninstall(&["--purge"]);
    for d in [
        "/var/lib/playpen",
        "/var/log/playpen/observer",
        MADE_FILE,
        "/etc/playpen",
    ] {
        assert!(!exists(d), "--purge with the record repaired left {d}");
    }
    // made-above in a kept state directory: --purge is refused, a plain
    // uninstall does not read it.
    install_with(&["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS]);
    uninstall(&[]);
    let above = format!("{CUSTOM_STATE}/made-above");
    for cut in [false, true] {
        let good = damage(&above, cut);
        still_refused(&["uninstall", "--purge"], &above, false);
        std::fs::write(&above, &good).expect("repair");
    }
    uninstall(&["--purge"]);
    for d in [
        "/var/lib/pp-custom",
        "/var/log/playpen/pp-custom",
        KEPT_FILE,
        MADE_FILE,
    ] {
        assert!(!exists(d), "--purge with the record repaired left {d}");
    }
    reset();
}

/// `FS_IOC_SETFLAGS` and the immutable flag.
const FS_IOC_SETFLAGS: libc::c_ulong = 0x4008_6602;
const FS_IMMUTABLE_FL: libc::c_long = 0x10;

/// Sets or clears the immutable flag of the directory `p`.
fn immutable(p: &str, on: bool) {
    use std::os::fd::AsRawFd as _;
    let f = std::fs::File::open(p).unwrap_or_else(|e| panic!("open {p}: {e}"));
    let flags: libc::c_long = if on { FS_IMMUTABLE_FL } else { 0 };
    // SAFETY: FS_IOC_SETFLAGS reads a long from a live value.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_SETFLAGS, &raw const flags) };
    assert_eq!(r, 0, "chattr {p}: {}", std::io::Error::last_os_error());
}

/// A kept root that `--purge` cannot remove once its evidence ID went (the
/// directory above it immutable, so its entry cannot go) gets its ID back:
/// the purge fails and keeps the record, and run again once the cause is
/// gone it finds the root the record names and finishes (review
/// th-ipbwf8).
fn a_purge_that_fails_after_an_evidence_id_went_is_run_again() {
    const ABOVE: &str = "/var/log/playpen/pp-custom";
    put_binary(PLAYPEN);
    install_with(&["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS]);
    uninstall(&[]);
    let id = std::fs::read_to_string(format!("{CUSTOM_STATUS}/evidence-id")).expect("the ID");
    let record = std::fs::read(KEPT_FILE).expect("the record of the kept roots");
    immutable(ABOVE, true);
    let out = observer(&["uninstall", "--purge"]);
    immutable(ABOVE, false);
    show(&format!(
        "uninstall --purge, {ABOVE} immutable: {}",
        said(&out)
    ));
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("uninstall --purge again once the cause is gone"),
        "{}",
        said(&out)
    );
    assert_eq!(
        std::fs::read_to_string(format!("{CUSTOM_STATUS}/evidence-id")).ok(),
        Some(id.clone()),
        "the status root's evidence ID was not written back"
    );
    let m = std::fs::metadata(format!("{CUSTOM_STATUS}/evidence-id")).expect("the ID");
    assert_eq!(
        (m.uid(), m.mode() & 0o7777),
        (0, 0o644),
        "the ID written back"
    );
    assert_eq!(
        std::fs::read_to_string(format!("{CUSTOM_STATE}/evidence-id")).ok(),
        Some(id),
        "the state root's evidence ID changed"
    );
    assert_eq!(
        std::fs::read(KEPT_FILE).expect("the record"),
        record,
        "the failed purge changed {KEPT_FILE}"
    );
    uninstall(&["--purge"]);
    for d in [
        CUSTOM_STATE,
        CUSTOM_STATUS,
        "/var/lib/pp-custom",
        ABOVE,
        KEPT_FILE,
        MADE_FILE,
        "/etc/playpen",
    ] {
        assert!(!exists(d), "the purge run again left {d}");
    }
    reset();
}

/// Removes the service user and group from the user database, as
/// `userdel` would.
fn delete_service_user() {
    for f in ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow"] {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        let mut kept = String::new();
        for l in text.lines().filter(|l| !l.starts_with(&format!("{USER}:"))) {
            kept.push_str(l);
            kept.push('\n');
        }
        std::fs::write(f, kept).expect("write the user database");
    }
    assert!(
        nix::unistd::User::from_name(USER)
            .expect("getpwnam")
            .is_none(),
        "the user is still there"
    );
}

/// Every check install can run before it changes the host runs then
/// (review: N6 of bn-24co): with the service user there already, an ID of
/// it in an operator's subordinate range refuses install, which changes
/// nothing. With no user yet, the range is checked once systemd-sysusers
/// made it; that late refusal exits 1, not with the refused status, and
/// says what to run (review: N11 of bn-3d7x), which removes what it made.
fn install_refuses_before_any_change_and_fails_after_one() {
    put_binary(PLAYPEN);
    let saved = std::fs::read_to_string("/etc/subuid").expect("/etc/subuid");
    let uid = service_user();
    std::fs::write("/etc/subuid", format!("{saved}op:{uid}:1\n")).expect("write /etc/subuid");
    let before = footprint();
    refused(
        &["install", "--operator", "op"],
        &format!("the user {USER}'s ID {uid} is in operator 1000's subordinate range {uid}-{uid}"),
    );
    assert_eq!(footprint(), before, "the refused install changed the host");
    delete_service_user();
    std::fs::write("/etc/subuid", format!("{saved}op:1:999\n")).expect("write /etc/subuid");
    let out = observer(&["install", "--operator", "op"]);
    std::fs::write("/etc/subuid", &saved).expect("restore /etc/subuid");
    show(&format!("install, a range found late: {}", said(&out)));
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("subordinate range")
            && stderr.contains(&format!(
                "install had already changed the host (the files and directories it made so far are recorded): run {BIN} observer uninstall"
            )),
        "{}",
        said(&out)
    );
    assert!(exists(SYSUSERS_FILE), "the late refusal changed nothing");
    uninstall(&[]);
    left_nothing(&before);
}

/// An uninstall that keeps the evidence of custom roots records them
/// ([`KEPT_FILE`]), so that a later `--purge`, with no configuration left
/// to name them, purges them and not the default ones (review: N7 of
/// bn-24co); a root the record names that is not the kept one any more
/// refuses it; an install that names the kept roots takes them from the
/// record.
fn a_purge_after_an_uninstall_finds_the_kept_roots() {
    let custom = ["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS];
    put_binary(PLAYPEN);
    install_with(&custom);
    let out = observer(&["uninstall"]);
    show(&format!("uninstall: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&format!(
            "{KEPT_FILE} records them, and --purge removes them"
        )),
        "{}",
        said(&out)
    );
    let record = std::fs::read_to_string(KEPT_FILE).expect("the record of the kept roots");
    assert!(
        record.contains(&format!(" {CUSTOM_STATE} {CUSTOM_STATUS}\n")),
        "{record}"
    );
    kept_record_damaged(&record);
    // A status root put in the kept one's place.
    std::fs::rename(CUSTOM_STATUS, format!("{CUSTOM_STATUS}.kept")).expect("move");
    std::fs::create_dir(CUSTOM_STATUS).expect("mkdir");
    refused(
        &["uninstall", "--purge"],
        &format!(
            "has no evidence ID: it is not the directory an earlier uninstall kept ({KEPT_FILE}); nothing was changed. If the kept directory was moved, put it back; if it was removed and nothing that was in it is wanted, remove the line of {CUSTOM_STATE} {CUSTOM_STATUS} from {KEPT_FILE} as root"
        ),
    );
    // An install that names one directory of the kept pair is refused
    // before any change (review: N-b of bn-mjx1).
    std::fs::remove_dir(CUSTOM_STATUS).expect("rmdir");
    std::fs::rename(format!("{CUSTOM_STATUS}.kept"), CUSTOM_STATUS).expect("move back");
    let before = footprint();
    for args in [
        &["--state-dir", CUSTOM_STATE, "--status-dir", N2_STATUS][..],
        &[
            "--state-dir",
            "/var/lib/pp-other/observer",
            "--status-dir",
            CUSTOM_STATUS,
        ][..],
        &["--state-dir", CUSTOM_STATUS, "--status-dir", CUSTOM_STATE][..],
    ] {
        let mut a = vec!["install", "--operator", "op"];
        a.extend_from_slice(args);
        refused(
            &a,
            &format!(
                "{KEPT_FILE} records the journals in {CUSTOM_STATE} and the status log in {CUSTOM_STATUS}, which an earlier uninstall kept together"
            ),
        );
        assert_eq!(footprint(), before, "{a:?} changed the host");
    }
    std::fs::rename(CUSTOM_STATUS, format!("{CUSTOM_STATUS}.kept")).expect("move");
    std::fs::create_dir(CUSTOM_STATUS).expect("mkdir");
    std::fs::remove_dir(CUSTOM_STATUS).expect("rmdir");
    std::fs::rename(format!("{CUSTOM_STATUS}.kept"), CUSTOM_STATUS).expect("move back");
    // A kept root not there, its filesystem perhaps not mounted: --purge
    // is refused and the record stays (review cr-2hz8t9).
    let before = std::fs::read(KEPT_FILE).expect("the record");
    std::fs::rename(CUSTOM_STATUS, format!("{CUSTOM_STATUS}.away")).expect("move");
    refused(
        &["uninstall", "--purge"],
        &format!("--purge: {CUSTOM_STATUS} is not there, though {KEPT_FILE} records it"),
    );
    assert_eq!(
        std::fs::read(KEPT_FILE).expect("the record"),
        before,
        "the refused purge changed {KEPT_FILE}"
    );
    assert!(
        exists(&format!("{CUSTOM_STATE}/evidence-id")),
        "the refused purge changed {CUSTOM_STATE}"
    );
    std::fs::rename(format!("{CUSTOM_STATUS}.away"), CUSTOM_STATUS).expect("move back");
    // Installed again on the kept roots: the record no longer names them.
    install_with(&custom);
    assert!(
        !exists(KEPT_FILE),
        "install left {KEPT_FILE} naming its own roots"
    );
    // With a configuration installed, a damaged record is refused before
    // the service is stopped, as without one (review cr-2hz8t9).
    std::fs::write(KEPT_FILE, b"").expect("write");
    for args in [&["uninstall"][..], &["uninstall", "--purge"][..]] {
        refused(args, &format!("{KEPT_FILE} is empty"));
        assert!(
            systemctl(&["is-active", "--quiet", UNIT]).status.success(),
            "{args:?} stopped the service"
        );
        for f in [UNIT_FILE, CONFIG, KEPT_FILE] {
            assert!(exists(f), "{args:?} removed {f}");
        }
    }
    std::fs::remove_file(KEPT_FILE).expect("rm");
    uninstall(&[]);
    uninstall(&["--purge"]);
    for d in [
        CUSTOM_STATE,
        CUSTOM_STATUS,
        "/var/lib/pp-custom",
        "/var/log/playpen/pp-custom",
        KEPT_FILE,
        MADE_FILE,
        "/etc/playpen",
    ] {
        assert!(!exists(d), "--purge after an uninstall left {d}");
    }
}

/// An install that changes nothing in the configuration does not write it
/// again (review: N9 of bn-24co): the running service's guard protects the
/// file's inode, which stays the same.
fn a_reinstall_that_changes_nothing_keeps_the_configuration() {
    use std::os::unix::fs::MetadataExt as _;
    put_binary(PLAYPEN);
    let pid = install();
    let before = std::fs::metadata(CONFIG).expect("stat").ino();
    let out = observer(&["install", "--operator", "op"]);
    show(&format!("install again: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    assert_eq!(
        std::fs::metadata(CONFIG).expect("stat").ino(),
        before,
        "an install with the same options wrote the configuration again"
    );
    wait_active(pid, Duration::from_secs(120));
    uninstall(&["--purge"]);
}

/// `--purge` that fails midway, after the service's files went, finishes
/// the uninstall, says what it removed and that the service is
/// uninstalled, removes the lock, and fails; it keeps what is left of the
/// evidence with the records of it, so that `--purge` run again once the
/// cause is gone finishes (review: S3 of bn-3d7x): with the default roots,
/// and with custom ones, which only the record of the kept roots names
/// then. The cause here: the status log is a mount point.
fn a_purge_that_fails_midway_finishes_the_uninstall() {
    put_binary(PLAYPEN);
    for (args, state, status) in [
        (
            vec![],
            "/var/lib/playpen/observer",
            "/var/log/playpen/observer",
        ),
        (
            vec!["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS],
            CUSTOM_STATE,
            CUSTOM_STATUS,
        ),
    ] {
        // A file that cannot be removed in the status root, which is
        // emptied first, then in the state root: both roots are emptied
        // before either goes, so both are there, marked, for the purge run
        // again (review cr-2hz8t9).
        for in_state in [false, true] {
            install_with(&args);
            assert!(systemctl(&["stop", UNIT]).status.success());
            let uid = service_user();
            std::fs::write(PROBE_SRC, b"a log\n").expect("write");
            std::os::unix::fs::lchown(PROBE_SRC, Some(uid), Some(uid)).expect("chown");
            let over = if in_state {
                let f = format!("{state}/journal/pp-held");
                std::fs::write(&f, b"held\n").expect("write");
                std::os::unix::fs::lchown(&f, Some(uid), Some(uid)).expect("chown");
                f
            } else {
                format!("{status}/status.log")
            };
            assert!(exists(&over), "nothing at {over}");
            bind(PROBE_SRC, &over);
            let out = observer(&["uninstall", "--purge"]);
            show(&format!(
                "uninstall --purge, {over} a mount point: {}",
                said(&out)
            ));
            unmount(&over);
            std::fs::remove_file(PROBE_SRC).expect("rm");
            assert_eq!(out.status.code(), Some(1), "{}", said(&out));
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("uninstall --purge again once the cause is gone")
                    && stderr.contains("the service is uninstalled"),
                "{}",
                said(&out)
            );
            for f in [UNIT_FILE, CONFIG, LOCK] {
                assert!(
                    stdout.contains(f),
                    "it does not say it removed {f}: {}",
                    said(&out)
                );
                assert!(!exists(f), "it left {f}");
            }
            for r in [state, status] {
                assert!(
                    exists(&format!("{r}/evidence-id")),
                    "the failed purge removed {r} or its evidence ID"
                );
            }
            if !args.is_empty() {
                assert!(exists(KEPT_FILE), "no record of the kept custom roots");
            }
            uninstall(&["--purge"]);
            for d in [
                state,
                status,
                MADE_FILE,
                KEPT_FILE,
                "/etc/playpen",
                "/var/lib/playpen",
            ] {
                assert!(!exists(d), "--purge run again left {d}");
            }
        }
    }
}

/// The roots of an install that did not finish are removed only when they
/// hold only what install put there (review: S4 of bn-3d7x): one holding
/// a file a service would write, one holding a link named as the evidence
/// ID, one that is a mount point and one below a directory another user
/// can change are each kept with what they hold, and uninstall says why;
/// once the cause is gone, an uninstall removes them and the directories
/// install made above them.
fn unused_roots_that_hold_anything_else_are_kept() {
    let done = || {
        for d in [
            "/var/lib/pp-custom",
            "/var/log/playpen/pp-custom",
            ROOTS_FILE,
            MADE_FILE,
        ] {
            assert!(!exists(d), "uninstall left {d}");
        }
    };
    let kept = |root: &str, why: &str| {
        let out = observer(&["uninstall"]);
        show(&format!("uninstall, {why}: {}", said(&out)));
        assert!(out.status.success(), "{}", said(&out));
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(
            stdout.contains(&format!("kept {root}: {why}")),
            "want 'kept {root}: {why}' in {stdout}"
        );
        assert!(exists(root), "uninstall removed {root}");
    };
    put_binary(PLAYPEN);
    // Files a service would have written.
    fail_after_tmpfiles();
    let uid = service_user();
    let log = format!("{CUSTOM_STATUS}/status.log");
    std::fs::write(&log, b"evidence\n").expect("write");
    std::os::unix::fs::lchown(&log, Some(uid), Some(uid)).expect("chown");
    let journal = format!("{CUSTOM_STATE}/journal/run-00000000000000aa.journal");
    std::fs::write(&journal, b"evidence\n").expect("write");
    std::os::unix::fs::lchown(&journal, Some(uid), Some(uid)).expect("chown");
    kept(
        CUSTOM_STATUS,
        &format!("it holds {log}, which install does not leave there"),
    );
    assert!(exists(CUSTOM_STATE), "uninstall removed {CUSTOM_STATE}");
    assert_eq!(std::fs::read(&log).expect("the log"), b"evidence\n");
    assert_eq!(std::fs::read(&journal).expect("the journal"), b"evidence\n");
    std::fs::remove_file(&log).expect("rm");
    std::fs::remove_file(&journal).expect("rm");
    uninstall(&[]);
    done();
    // A link named as the evidence ID, to a file of root's.
    fail_after_tmpfiles();
    std::fs::write(PROBE_VICTIM, b"precious\n").expect("write");
    let link = format!("{CUSTOM_STATUS}/evidence-id");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(PROBE_VICTIM, &link).expect("symlink");
    std::os::unix::fs::lchown(&link, Some(uid), Some(uid)).expect("chown");
    kept(
        CUSTOM_STATUS,
        &format!("it holds {link}, which install does not leave there"),
    );
    assert_eq!(
        std::fs::read(PROBE_VICTIM).expect("the file"),
        b"precious\n"
    );
    std::fs::remove_file(&link).expect("rm");
    std::fs::remove_file(PROBE_VICTIM).expect("rm");
    uninstall(&[]);
    done();
    // A mount point.
    fail_after_tmpfiles();
    // Another directory mounted there: its mark is missing, so it is kept
    // as not the directory install made.
    std::fs::create_dir_all(MOUNT_SRC).expect("mkdir");
    std::fs::write(format!("{MOUNT_SRC}/keep"), b"keep").expect("write");
    bind(MOUNT_SRC, CUSTOM_STATUS);
    let out = observer(&["uninstall"]);
    show(&format!("uninstall, a root a mount point: {}", said(&out)));
    unmount(CUSTOM_STATUS);
    assert!(out.status.success(), "{}", said(&out));
    let why = format!("kept {CUSTOM_STATUS}: it is not the directory that install made there");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&why),
        "want {why:?} in {}",
        said(&out)
    );
    assert_eq!(
        std::fs::read(format!("{MOUNT_SRC}/keep")).expect("read"),
        b"keep"
    );
    std::fs::remove_dir_all(MOUNT_SRC).expect("rm");
    assert!(
        exists(CUSTOM_STATUS),
        "uninstall removed the root below the mount"
    );
    uninstall(&[]);
    done();
    // The root mounted on itself: its mark is there, and only the mount
    // keeps it.
    fail_after_tmpfiles();
    bind(CUSTOM_STATUS, CUSTOM_STATUS);
    kept(CUSTOM_STATUS, "it is a mount point");
    unmount(CUSTOM_STATUS);
    uninstall(&[]);
    done();
    // Below a directory another user can change.
    fail_after_tmpfiles();
    let up = "/var/log/playpen/pp-custom";
    std::fs::set_permissions(up, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    kept(
        CUSTOM_STATUS,
        &format!("{up} (UID 0, mode 0777) can be changed by a user other than root"),
    );
    std::fs::set_permissions(up, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    uninstall(&[]);
    done();
}

/// A root an install that did not finish recorded and that is not there,
/// its filesystem perhaps not mounted, keeps its record and the directory
/// install made above it until it is there again (review cr-2hz8t9); and
/// a root whose mkdir fails leaves no record.
fn a_recorded_root_not_there_keeps_its_record() {
    let done = || {
        for d in [
            "/var/lib/pp-custom",
            "/var/log/playpen/pp-custom",
            ROOTS_FILE,
            MADE_FILE,
        ] {
            assert!(!exists(d), "uninstall left {d}");
        }
    };
    put_binary(PLAYPEN);
    // A root not there, its filesystem perhaps not mounted: its record,
    // and the directory install made above it, stay until it is there
    // again (review cr-2hz8t9).
    fail_after_tmpfiles();
    std::fs::rename(CUSTOM_STATE, STATE_AWAY).expect("move");
    let out = observer(&["uninstall"]);
    show(&format!("uninstall, a root not there: {}", said(&out)));
    assert!(out.status.success(), "{}", said(&out));
    let want = format!("kept the record of {CUSTOM_STATE} in {ROOTS_FILE}");
    assert!(
        String::from_utf8_lossy(&out.stdout).contains(&want),
        "want {want:?} in {}",
        said(&out)
    );
    let roots = std::fs::read_to_string(ROOTS_FILE).expect("the record of the roots");
    assert!(roots.contains(CUSTOM_STATE), "{roots}");
    assert!(
        exists("/var/lib/pp-custom"),
        "uninstall removed the directory install made above a root not there"
    );
    let made = std::fs::read_to_string(MADE_FILE).expect("the record of what install made");
    assert!(made.contains(" /var/lib/pp-custom\n"), "{made}");
    std::fs::rename(STATE_AWAY, CUSTOM_STATE).expect("move back");
    uninstall(&[]);
    done();
    // A root whose mkdir fails, the directory above it read-only: install
    // fails, and the record of the root it did not make goes again.
    let up = "/var/lib/pp-custom";
    std::fs::create_dir(up).expect("mkdir");
    bind(up, up);
    let ro = lifecycle::run("/usr/bin/mount", &["-o", "remount,bind,ro", up]);
    assert!(ro.status.success(), "remount read-only: {}", said(&ro));
    let out = observer(&[
        "install",
        "--operator",
        "op",
        "--state-dir",
        CUSTOM_STATE,
        "--status-dir",
        CUSTOM_STATUS,
    ]);
    show(&format!(
        "install, a root that cannot be made: {}",
        said(&out)
    ));
    unmount(up);
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(&format!("{CUSTOM_STATE}: mkdir")),
        "{}",
        said(&out)
    );
    assert!(
        std::fs::read_to_string(ROOTS_FILE).map_or(true, |r| !r.contains(CUSTOM_STATE)),
        "{ROOTS_FILE} records {CUSTOM_STATE}, which install did not make"
    );
    std::fs::remove_dir(up).expect("rmdir");
    uninstall(&[]);
    done();
}

/// A record of the kept roots that is damaged (empty, cut short or with a
/// line that does not parse), or not root's, refuses
/// `uninstall --purge` and install, changing nothing: uninstall would act
/// on the default roots otherwise, and lose the record of these (review
/// cr-2hz8t9). `record` is the record as uninstall wrote it, put back at
/// the end.
fn kept_record_damaged(record: &str) {
    // Old evidence at the default roots, which uninstall would act on with
    // no record.
    let mut made = Vec::new();
    for d in [
        "/var/lib/playpen",
        "/var/lib/playpen/observer",
        "/var/log/playpen/observer",
    ] {
        if !exists(d) {
            std::fs::create_dir(d).expect("mkdir");
            made.push(d);
        }
    }
    let old = [
        "/var/lib/playpen/observer/evidence-id",
        "/var/log/playpen/observer/evidence-id",
        "/var/log/playpen/observer/status.log",
    ];
    for f in old {
        std::fs::write(f, b"0123456789abcdef0123456789abcdef\n").expect("write");
    }
    // The status log the service's, as it writes it, so that a purge
    // would take this pair for its evidence.
    let uid = service_user();
    std::os::unix::fs::lchown(old[2], Some(uid), Some(uid)).expect("chown");
    let half = &record[..record.len() / 2];
    for (bad, owner) in [
        (String::new(), 0),
        (half.to_owned(), 0),
        (format!("{record}not a pair\n"), 0),
        (record.to_owned(), 1000),
    ] {
        std::fs::write(KEPT_FILE, &bad).expect("write");
        std::os::unix::fs::lchown(KEPT_FILE, Some(owner), Some(owner)).expect("chown");
        for args in [
            &["uninstall", "--purge"][..],
            &["install", "--operator", "op"][..],
        ] {
            refused(args, KEPT_FILE);
            assert_eq!(
                std::fs::read_to_string(KEPT_FILE).expect("the record"),
                bad,
                "{args:?} changed the damaged record"
            );
            for d in [CUSTOM_STATE, CUSTOM_STATUS] {
                assert!(exists(&format!("{d}/evidence-id")), "{args:?} changed {d}");
            }
            assert!(!exists(CONFIG), "{args:?} installed");
            for f in old {
                assert!(exists(f), "{args:?} removed {f}");
            }
        }
    }
    for f in old {
        std::fs::remove_file(f).expect("rm");
    }
    for d in made.iter().rev() {
        std::fs::remove_dir(d).expect("rmdir");
    }
    std::fs::write(KEPT_FILE, record).expect("write");
    std::os::unix::fs::lchown(KEPT_FILE, Some(0), Some(0)).expect("chown");
}

/// A purge that fails after it removed the status root, here on the state
/// root's evidence ID, records that root as purged: the purge run again
/// finishes, though the status root is not there, and refuses a directory
/// made again in its place (review cr-2hz8t9).
fn a_purge_that_fails_after_the_status_root_went_is_run_again() {
    put_binary(PLAYPEN);
    install_with(&["--state-dir", CUSTOM_STATE, "--status-dir", CUSTOM_STATUS]);
    assert!(systemctl(&["stop", UNIT]).status.success());
    let id = format!("{CUSTOM_STATE}/evidence-id");
    bind(&id, &id);
    let out = observer(&["uninstall", "--purge"]);
    show(&format!(
        "uninstall --purge, the state root's evidence ID a mount point: {}",
        said(&out)
    ));
    unmount(&id);
    assert_eq!(out.status.code(), Some(1), "{}", said(&out));
    assert!(
        !exists(CUSTOM_STATUS),
        "the purge did not remove the status root"
    );
    assert!(
        exists(&id),
        "the purge removed the state root's evidence ID"
    );
    let record = std::fs::read_to_string(KEPT_FILE).expect("the record of the kept roots");
    assert!(
        record.contains(&format!(" {CUSTOM_STATE} {CUSTOM_STATUS} status-purged\n")),
        "{record}"
    );
    // A directory made again where the status root was.
    std::fs::create_dir(CUSTOM_STATUS).expect("mkdir");
    refused(
        &["uninstall", "--purge"],
        "was removed by an earlier --purge, as /etc/playpen/observer.kept records, and a directory is there again",
    );
    std::fs::remove_dir(CUSTOM_STATUS).expect("rmdir");
    uninstall(&["--purge"]);
    for d in [
        CUSTOM_STATE,
        CUSTOM_STATUS,
        "/var/lib/pp-custom",
        "/var/log/playpen/pp-custom",
        KEPT_FILE,
        MADE_FILE,
        "/etc/playpen",
    ] {
        assert!(!exists(d), "the purge run again left {d}");
    }
}

/// Where [`a_recorded_root_not_there_keeps_its_record`] moves a root
/// so that it is not there.
const STATE_AWAY: &str = "/var/lib/pp-state-away";

/// A directory install makes where the filesystem has no `trusted.`
/// attributes (here ramfs at `/usr/local/lib`) is made and kept unmarked
/// (review: S4 of bn-3d7x): install says so on stderr and goes on, and
/// takes it out of its record again, as uninstall, which removes only a
/// directory with its mark, can never remove it; uninstall keeps each.
fn a_directory_install_cannot_mark_is_made_said_and_kept() {
    const LIB: &str = "/usr/local/lib";
    put_binary(PLAYPEN);
    let made_lib = !exists(LIB);
    if made_lib {
        std::fs::create_dir(LIB).expect("mkdir");
    }
    let out = lifecycle::run("/usr/bin/mount", &["-t", "ramfs", "none", LIB]);
    assert!(out.status.success(), "mount ramfs: {}", said(&out));
    let installed = observer(&["install", "--operator", "op"]);
    show(&format!("install on ramfs: {}", said(&installed)));
    if installed.status.success() {
        wait_active(0, Duration::from_secs(60));
    }
    let record = std::fs::read_to_string(MADE_FILE).unwrap_or_default();
    show(&format!("{MADE_FILE}: {record:?}"));
    let removed = observer(&["uninstall", "--purge"]);
    show(&format!("uninstall --purge: {}", said(&removed)));
    let dirs: Vec<(&str, bool)> = [
        "/usr/local/lib/sysusers.d",
        "/usr/local/lib/tmpfiles.d",
        "/usr/local/lib/systemd/system",
    ]
    .into_iter()
    .map(|p| (p, exists(p)))
    .collect();
    for d in ["systemd/system", "systemd", "sysusers.d", "tmpfiles.d"] {
        let _ = std::fs::remove_dir(format!("{LIB}/{d}"));
    }
    unmount(LIB);
    if made_lib {
        std::fs::remove_dir(LIB).expect("rmdir");
    }
    let _ = systemctl(&["daemon-reload"]);
    assert!(installed.status.success(), "{}", said(&installed));
    assert!(
        String::from_utf8_lossy(&installed.stderr).contains(
            "playpen observer: made /usr/local/lib/sysusers.d but cannot mark it as install's"
        ),
        "{}",
        said(&installed)
    );
    assert!(removed.status.success(), "{}", said(&removed));
    assert!(
        dirs.iter().all(|(_, there)| *there),
        "an unmarked directory was removed: {dirs:?}"
    );
    for (d, _) in &dirs {
        assert!(
            !record.lines().any(|l| l.ends_with(&format!(" {d}"))),
            "{MADE_FILE} names {d}, which install could not mark: {record}"
        );
        assert!(
            !String::from_utf8_lossy(&removed.stdout).contains(&format!(" {d} ")),
            "uninstall says it removed {d}: {}",
            said(&removed)
        );
    }
}
