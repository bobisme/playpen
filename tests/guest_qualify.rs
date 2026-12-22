//! `playpen qualify --profile observed-native` against the installed
//! release binary and service (bn-2rlo; docs/sandbox-plan.md 19.2), in a
//! disposable KVM guest that boots systemd: `tests/guest/run.sh
//! guest_qualify`. Its staging (`tests/guest/stage/guest_qualify.sh`) puts
//! in the static release binary and the prebuilt `observed_qualify` suite,
//! so build both first: `cargo build --offline --release --target
//! x86_64-unknown-linux-musl` and `cargo test --offline --no-run --test
//! observed_qualify`.
//!
//! The guest is made a host as an operator's login and an install would
//! make it: `op` (UID 1000) with a subordinate range, newuidmap and
//! newgidmap with their file capabilities, the netfilter modules `native`
//! loads, `/run/user/1000` and a user manager's cgroup with a process of
//! the operator's, and a cgroup delegated to it where its other processes
//! live (`OP_CGROUP`), which the suite must leave alone. The release
//! binary is installed at
//! `/usr/local/bin/playpen`, `playpen observer install --operator op` runs
//! from it, and the suite goes to `/usr/local/libexec/playpen-qualify`,
//! root's. Then qualify runs from the installed binary, as root.
//!
//! - `the_installed_release_passes_every_implemented_row`: the qualify run
//!   itself. Every row and family is printed with its status; every
//!   implemented required row passed, every family either passed or reads
//!   `not_assessed` (and then is not claimed), and the profile is not
//!   qualified only for the required rows that have no case yet, which are
//!   exactly [`PENDING`].
//! - The plants, each of which must make the profile fail: qualify run from
//!   a copy of the installed binary and from the cargo-built debug binary
//!   (not installed: nothing runs); the suite pointed at that copy
//!   (`PLAYPEN_BIN` replaced: the selection case fails, so no pass
//!   counts); a case left out of the suite's run (not run), the cases run
//!   without `--include-ignored` (ignored), and a case reported failed;
//!   and the service stopped.
//! - Qualify killed with its suite (bn-3fmi): with the unit frozen, the
//!   restore thaws it; with the unit stopped and then unable to start, the
//!   restore puts back what qualify changed, removes the record and says
//!   so, and install and uninstall are no longer refused.
//!
//! The service must start single-threaded and the parties are forked, so
//! this target has no libtest harness, as `guest_lifecycle`.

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
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::process::{Command, Stdio};
use std::time::Duration;

use lifecycle::{OPERATOR, become_user, host, install, put_binary, show, systemctl};
use playpen::observer::install::{BIN, UNIT};
use serde_json::Value;

/// The debug binary cargo built, which the staging puts at its path.
const DEBUG: &str = env!("CARGO_BIN_EXE_playpen");
/// The static release binary, staged.
const RELEASE: &str = "/etc/guest/playpen-release";
/// Where the staging put the prebuilt suite's path.
const SUITE_PATH: &str = "/etc/guest/observed-qualify-path";
/// The installed suite's directory.
const TESTS: &str = "/usr/local/libexec/playpen-qualify";
/// The operator's delegated cgroup.
const OP_CGROUP: &str = "/sys/fs/cgroup/qualify-op";
/// A copy of the installed binary, root's, that is not the installed one.
const COPY_DIR: &str = "/opt/qualify-copy";

/// The required rows with no case yet: the profile fails for these.
const PENDING: &[&str] = &[
    "NATIVE-applicable",
    "OBS-03-tid-namespace-inode",
    "OBS-04",
    "OBS-08",
    "EVD-01-07",
];

/// The families no installed case covers yet: `not_assessed`.
const NOT_ASSESSED: &[(&str, &str)] = &[
    (
        "FAMILY-stream",
        "no out-of-policy act reaches it through the production launcher",
    ),
    (
        "FAMILY-broker",
        "and so are the gaps 31-34 that make a run incomplete when the sensor never matched its ledger writes or their records and the broker's count of them disagree",
    ),
    (
        "FAMILY-cgroup-departure",
        "no qualify case moves a run thread through cgroup.threads",
    ),
];

type Case = fn();

const CASES: [(&str, Case); 52] = [
    (
        "plant_no_qualification_begins_while_an_install_changes_the_host",
        install_holds_the_lock,
    ),
    (
        "the_installed_release_passes_every_implemented_row",
        positive,
    ),
    (
        "plant_a_playpen_that_is_not_the_installed_one_is_not_qualified",
        not_installed,
    ),
    (
        "plant_the_cases_run_against_a_copy_fail_the_selection",
        another_playpen,
    ),
    ("plant_a_case_left_out_fails_its_row", left_out),
    (
        "plant_what_a_case_leaves_running_is_named_and_ended",
        left_running,
    ),
    (
        "plant_ignored_and_failed_cases_fail_their_rows",
        ignored_and_failed,
    ),
    ("plant_the_service_stopped_is_not_qualified", stopped),
    (
        "plant_a_case_that_leaves_the_service_changed_fails",
        left_changed,
    ),
    (
        "plant_a_case_killed_at_its_limit_leaves_the_service_as_found",
        killed_mid_standin,
    ),
    (
        "plant_the_operator_s_other_cgroups_are_left_alone",
        others_cgroups,
    ),
    (
        "plant_the_operator_s_links_at_the_old_paths_are_not_followed",
        old_paths,
    ),
    (
        "plant_a_link_at_the_configuration_is_not_followed_by_the_restore",
        config_link,
    ),
    (
        "plant_a_report_the_operator_forged_does_not_pass_a_case",
        forged_report,
    ),
    (
        "plant_a_refusal_for_another_reason_with_a_forged_report_does_not_pass",
        forged_refusal,
    ),
    (
        "plant_lines_the_operator_writes_into_a_case_s_output_are_not_marks",
        injected_marks,
    ),
    (
        "plant_a_held_file_the_operator_put_back_does_not_read_untouched",
        held_put_back,
    ),
    (
        "plant_a_run_another_launcher_opened_is_not_the_case_s",
        foreign_run,
    ),
    (
        "plant_a_case_of_a_suite_of_another_build_is_not_counted",
        other_build,
    ),
    (
        "a_launch_read_after_its_launcher_ended_still_shows_what_ran",
        read_late,
    ),
    (
        "plant_a_suite_killed_mid_case_is_put_back_by_qualify",
        suite_killed,
    ),
    (
        "plant_qualify_killed_with_its_suite_leaves_a_record_that_refuses_until_restored",
        qualify_killed,
    ),
    (
        "plant_qualify_killed_with_the_service_frozen_is_thawed_by_the_restore",
        qualify_killed_frozen,
    ),
    (
        "plant_a_restore_that_did_not_try_the_start_keeps_the_record",
        qualify_killed_show_fails_once,
    ),
    (
        "plant_an_unlisted_entry_left_at_the_suite_s_end_keeps_the_record",
        end_finds_an_unlisted_entry,
    ),
    (
        "plant_the_unit_down_at_the_suite_s_end_is_said_and_the_record_removed",
        end_finds_the_unit_down,
    ),
    (
        "plant_a_record_qualify_s_end_cannot_remove_is_kept_naming_the_restore",
        end_cannot_remove_the_record,
    ),
    (
        "plant_a_start_skipped_by_a_condition_ends_the_record",
        start_skipped_by_a_condition,
    ),
    (
        "plant_a_start_refused_by_an_assertion_ends_the_record",
        start_refused_by_an_assertion,
    ),
    (
        "plant_a_start_of_a_masked_unit_ends_the_record",
        start_refused_masked,
    ),
    (
        "plant_qualify_killed_while_a_stand_in_listens_leaves_none_of_its_directories",
        killed_while_a_standin_listens,
    ),
    (
        "plant_qualify_killed_while_a_stand_in_makes_a_directory_leaves_none_of_it",
        killed_while_a_standin_makes_a_directory,
    ),
    (
        "plant_a_start_while_the_restore_removes_service_paths_keeps_the_record",
        a_start_while_the_restore_removes_service_paths,
    ),
    (
        "plant_a_start_while_the_restore_removes_the_stand_in_s_socket_keeps_the_record",
        a_start_while_the_restore_removes_the_socket,
    ),
    (
        "plant_a_start_while_a_stand_in_s_drop_removes_its_paths_keeps_the_record",
        a_start_while_a_stand_in_s_drop_removes_its_paths,
    ),
    (
        "plant_an_old_record_leaves_the_configuration_s_owner",
        an_old_record_leaves_the_configuration_s_owner,
    ),
    (
        "plant_a_restore_killed_between_its_removal_and_its_read_after_can_be_recovered",
        killed_restore,
    ),
    (
        "plant_a_restore_killed_between_its_removal_and_its_read_after_with_its_last_line_torn_can_be_recovered",
        killed_restore_torn,
    ),
    (
        "plant_a_stand_in_s_directory_the_service_filled_is_left_and_keeps_the_record",
        a_filled_stand_in_directory,
    ),
    (
        "plant_a_start_just_after_the_restore_reads_the_unit_stopped_keeps_the_record",
        a_start_just_after_the_restore_reads_the_unit_stopped,
    ),
    (
        "plant_a_kill_while_the_suite_stops_the_unit_leaves_the_service_s_pins",
        a_kill_while_the_suite_stops_the_unit_leaves_the_service_s_pins,
    ),
    (
        "plant_a_restore_leaves_the_socket_of_a_unit_not_settled",
        a_restore_leaves_the_socket_of_a_unit_not_settled,
    ),
    (
        "plant_a_lost_state_directory_is_not_nothing_to_do",
        lost_state_dir,
    ),
    (
        "plant_a_lost_state_directory_with_only_an_etc_entry_is_not_nothing_to_do",
        lost_state_dir_etc,
    ),
    (
        "plant_a_lost_state_directory_with_only_the_unit_down_is_not_nothing_to_do",
        lost_state_dir_unit_down,
    ),
    (
        "plant_a_clean_host_s_restore_is_nothing_to_do",
        clean_host_restore,
    ),
    (
        "plant_a_cgroup_view_below_the_root_is_not_a_clean_host",
        cgroup_view_below_root,
    ),
    (
        "plant_an_entry_at_the_record_that_is_not_root_s_file_is_refused",
        record_not_a_file,
    ),
    (
        "plant_a_list_of_a_newer_format_is_not_acted_on",
        a_list_of_a_newer_format_is_not_acted_on,
    ),
    (
        "plant_the_configuration_s_owner_is_put_back_by_the_restore",
        killed_config_group,
    ),
    (
        "plant_a_start_with_no_unit_file_ends_the_record_and_install_fixes_it",
        start_refused_no_unit_file,
    ),
    // Last: it uninstalls the service and installs it again.
    (
        "plant_qualify_killed_and_a_service_that_will_not_start_the_restore_still_ends",
        qualify_killed_no_start,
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
                "test {name} ... ignored, needs root in a disposable guest that boots systemd: tests/guest/run.sh guest_qualify"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    host();
    dummy_driver();
    login();
    put_binary(RELEASE);
    install();
    install_suite();
    // The chosen cases that passed, and the failures: cases that failed or
    // were not run, and then the end's own checks, which are no case's; the
    // count passed is never derived from the failures (review cr-1sa7l7
    // th-hcee6s).
    let mut passed = 0_usize;
    let mut failed = 0_usize;
    for (i, (name, case)) in chosen.iter().enumerate() {
        println!("--- {name}");
        let _ = std::io::stdout().flush();
        let (why, left) = run_case(*case);
        if why.is_empty() {
            passed += 1;
            println!("test {name} ... ok");
        } else {
            failed += 1;
            println!("test {name} ... FAILED\n{}\n", why.join("\n"));
        }
        if !left.is_empty() {
            // The host is not one a case can begin on; the rest are not run
            // rather than failed for this case's state (review cr-1sa7l7).
            for (rest, _) in &chosen[i + 1..] {
                failed += 1;
                println!(
                    "test {rest} ... FAILED\nnot run: {name} left the host unclean ({})\n",
                    left.join("; ")
                );
            }
            break;
        }
    }
    // Nothing of the test may hold /out when it ends, or the guest cannot
    // unmount it and print its end marker: the service (it writes
    // /var/log/playpen, bound from /out) is stopped, and a process a case
    // left holding a file there fails the run.
    if let Err(e) = caught(|| systemctl(&["stop", UNIT])) {
        failed += 1;
        println!("test stopping the unit at the end ... FAILED\n{e}\n");
    }
    let holders = out_holders();
    if !holders.is_empty() {
        failed += 1;
        println!(
            "test leftover processes ... FAILED\nprocesses still hold files under /out: {holders:?}\n"
        );
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        passed
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

fn write(path: &str, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {path}: {e}"));
}

fn chown(path: &str, uid: u32) {
    std::os::unix::fs::chown(path, Some(uid), Some(uid))
        .unwrap_or_else(|e| panic!("chown {path}: {e}"));
}

/// What a login and the distribution give the operator, as
/// `tests/guest_observed.rs`'s `host` makes it.
fn login() {
    // newuidmap and newgidmap with their file capabilities.
    for (tool, cap) in [("newuidmap", 7_u32), ("newgidmap", 6)] {
        let path = format!("/usr/bin/{tool}");
        let mut v = Vec::new();
        v.extend_from_slice(&(0x0200_0000_u32 | 1).to_le_bytes());
        v.extend_from_slice(&(1_u32 << cap).to_le_bytes());
        v.extend_from_slice(&[0; 12]);
        let p = std::ffi::CString::new(path.clone()).expect("path");
        // SAFETY: setxattr with NUL-terminated strings and a live buffer.
        let r = unsafe {
            libc::setxattr(
                p.as_ptr(),
                c"security.capability".as_ptr(),
                v.as_ptr().cast(),
                v.len(),
                0,
            )
        };
        assert_eq!(r, 0, "setcap {path}: {}", std::io::Error::last_os_error());
    }
    // The netfilter modules, in order.
    let order = std::fs::read_to_string("/etc/guest/nf/order").expect("the module order");
    for m in order.lines() {
        let f = std::fs::File::open(format!("/etc/guest/nf/{m}.ko")).expect("a module");
        // SAFETY: finit_module on a live descriptor with an empty string.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        let e = std::io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EEXIST),
            "load {m}: {e}"
        );
    }
    // The runtime directory and the user manager's cgroup with a process of
    // the operator's.
    let rt = format!("/run/user/{OPERATOR}");
    std::fs::create_dir_all(&rt).expect("mkdir");
    chown(&rt, OPERATOR);
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let scope = format!(
        "/sys/fs/cgroup/user.slice/user-{OPERATOR}.slice/user@{OPERATOR}.service/init.scope"
    );
    std::fs::create_dir_all(&scope).expect("the manager's cgroup");
    let procs = format!("{scope}/cgroup.procs");
    // SAFETY: pre_exec writes one file and changes credentials.
    let manager = unsafe {
        Command::new("/usr/bin/sleep")
            .arg("100000")
            // It outlives the test: holding the test's output on /out, it
            // would keep the guest from unmounting it.
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(move || {
                std::fs::write(&procs, std::process::id().to_string())?;
                become_user(OPERATOR, OPERATOR)
            })
            .spawn()
    }
    .expect("the manager's stand-in");
    std::mem::forget(manager);
    std::fs::create_dir_all(OP_CGROUP).expect("mkdir the delegated cgroup");
    for f in [
        "",
        "/cgroup.procs",
        "/cgroup.subtree_control",
        "/cgroup.threads",
    ] {
        chown(&format!("{OP_CGROUP}{f}"), OPERATOR);
    }
}

/// Puts the prebuilt suite at `TESTS/observed_qualify`, root's, 0755.
/// Processes other than this one with a descriptor or working directory
/// under /out: what a case left running.
fn out_holders() -> Vec<String> {
    let me = std::process::id().to_string();
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let pid = e.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) || pid == me {
            continue;
        }
        let base = e.path();
        let mut held: Vec<String> = std::fs::read_dir(base.join("fd"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|f| std::fs::read_link(f.path()).ok())
            .chain(std::fs::read_link(base.join("cwd")).ok())
            .map(|l| l.display().to_string())
            .filter(|l| l.starts_with("/out"))
            .collect();
        held.dedup();
        if !held.is_empty() {
            let cmd = std::fs::read(base.join("cmdline")).unwrap_or_default();
            let cmd = String::from_utf8_lossy(&cmd).replace('\0', " ");
            out.push(format!("pid {pid} [{}] holds {held:?}", cmd.trim()));
        }
    }
    out
}

/// Loads the dummy driver, which a host's kernel loads on demand when
/// playpen makes a run's discard interface (the guest has no kmod): with
/// it, a run's datagrams to unapproved addresses reach the egress filter,
/// which counts them, as on the reference host.
fn dummy_driver() {
    let f = std::fs::File::open("/etc/guest/netmod/dummy.ko").expect("the dummy module");
    // SAFETY: a module file of the running kernel, staged by the guest.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
    let e = std::io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load dummy: {e}"
    );
}

fn install_suite() {
    let src = std::fs::read_to_string(SUITE_PATH).expect("the staged suite's path");
    std::fs::create_dir_all(TESTS).expect("mkdir");
    std::fs::set_permissions(TESTS, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let dst = format!("{TESTS}/observed_qualify");
    std::fs::copy(src.trim(), &dst).expect("copy the suite");
    std::fs::set_permissions(&dst, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// The selection case, which every plant runs for real.
const SELECTION: &str = "observed_rows_run_the_installed_playpen_and_service";

/// A directory of root's, 0755, holding `observed_qualify`, a script
/// whose body is `body` (it runs the installed suite as `$SUITE`). Of the
/// cases qualify asks it for, one per invocation and last among its
/// arguments, only the selection case and those in `real` reach `body`;
/// each other is reported ignored without running, which keeps the plants
/// short and still fails the profile.
fn wrapper(name: &str, real: &[&str], body: &str) -> String {
    let dir = format!("/usr/local/libexec/qualify-{name}");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let script = format!("{dir}/observed_qualify");
    write(
        &script,
        &format!(
            "#!/usr/bin/bash\nSUITE={TESTS}/observed_qualify\ncase=\"${{@: -1}}\"\ncase \"$case\" in\n{}) ;;\n*) printf '\\nrunning 1 test\\ntest %s ... ignored, not run by this plant\\n\\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\\n' \"$case\"; exit 0 ;;\nesac\n{body}\n",
            std::iter::once(SELECTION)
                .chain(real.iter().copied())
                .collect::<Vec<_>>()
                .join("|")
        ),
    );
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    dir
}

/// `playpen qualify --profile observed-native --tests TESTS --format
/// json`, run by `playpen` as root; its exit code and report, printed.
fn qualify(playpen: &str, tests: &str) -> (i32, Value) {
    let out = Command::new(playpen)
        .args([
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            tests,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("qualify");
    let code = out.status.code().unwrap_or(-1);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    show(&format!(
        "qualify from {playpen} with {tests}: exit {code}; stderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    ));
    let v: Value =
        serde_json::from_str(text.trim()).unwrap_or_else(|e| panic!("qualify's JSON: {e}: {text}"));
    show(&format!("qualify JSON: {v}"));
    show(&format!(
        "installed: {}; selection: {} {}",
        v["installed"]["ok"],
        v["selection_check"]["status"],
        v["selection_check"]["detail"]
            .as_str()
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or_default()
    ));
    for row in v["rows"].as_array().into_iter().flatten() {
        show(&format!(
            "ROW {} {}: {}",
            row["id"].as_str().unwrap_or_default(),
            row["status"].as_str().unwrap_or_default(),
            row["detail"].as_str().unwrap_or_default()
        ));
        for c in row["results"].as_array().into_iter().flatten() {
            show(&format!(
                "  CASE {} {}",
                c["test"].as_str().unwrap_or_default(),
                c["status"].as_str().unwrap_or_default()
            ));
        }
    }
    (code, v)
}

fn row<'a>(v: &'a Value, id: &str) -> &'a Value {
    v["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no row {id}"))
}

fn case_status<'a>(v: &'a Value, test: &str) -> Vec<&'a str> {
    v["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["results"].as_array().into_iter().flatten())
        .filter(|c| c["test"] == test)
        .filter_map(|c| c["status"].as_str())
        .collect()
}

/// No case of the report passed.
fn nothing_passed(v: &Value) {
    let passed: Vec<String> = v["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["results"].as_array().into_iter().flatten())
        .filter(|c| c["status"] == "passed")
        .map(|c| c["test"].to_string())
        .collect();
    assert!(passed.is_empty(), "cases passed: {passed:?}");
    assert_ne!(v["selection_check"]["status"], "passed");
}

fn positive() {
    let (code, v) = qualify(BIN, TESTS);
    assert_eq!(v["installed"]["ok"], true, "{}", v["installed"]);
    assert_eq!(
        v["selection_check"]["status"], "passed",
        "{}",
        v["selection_check"]
    );
    let mut blocking: Vec<String> = Vec::new();
    for r in v["rows"].as_array().expect("rows") {
        let id = r["id"].as_str().unwrap_or_default();
        let status = r["status"].as_str().unwrap_or_default();
        assert_ne!(status, "not_applicable", "{id}: {r}");
        if PENDING.contains(&id) {
            assert_eq!(status, "not_implemented", "{id}");
            blocking.push(id.to_owned());
        } else if let Some((_, why)) = NOT_ASSESSED.iter().find(|(f, _)| *f == id) {
            assert_eq!(status, "not_assessed", "{id}: {r}");
            let detail = r["detail"].as_str().unwrap_or_default();
            assert!(
                detail.contains(why),
                "{id}: the reason is not given: {detail}"
            );
            assert_eq!(r["claimed"], false, "{id}");
        } else {
            assert_eq!(status, "passed", "{id}: {r}");
        }
        if let Some(claimed) = r["claimed"].as_bool() {
            assert_eq!(claimed, status == "passed", "{id}: claimed but {status}");
        }
    }
    assert_eq!(blocking, PENDING);
    assert_eq!(code, 1, "the profile has required rows not yet implemented");
    assert_eq!(v["ok"], false);
    // Nothing had to be put back after any process of the suite, and the
    // pending-restore record is gone (independent review F4).
    let text = v.to_string();
    assert!(
        !text.contains("qualify put back after the suite's process"),
        "qualify put something back after a suite's process: {text}"
    );
    assert!(!text.contains("not-restored"), "{text}");
    assert!(
        !std::path::Path::new(playpen::qualification::pending::RECORD).exists(),
        "the record was kept"
    );
    let left = playpen::qualification::pending::prefixed();
    assert!(left.is_empty(), "left: {left:?}");
    for d in v["development_evidence"].as_array().expect("development") {
        assert_eq!(d["counted"], false, "{d}");
        assert_eq!(d["required"], false, "{d}");
    }
    let claimed: Vec<&str> = v["claimed"]
        .as_array()
        .expect("claimed")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(!claimed.iter().any(|c| c.starts_with("tcp")), "{claimed:?}");
}

/// A copy of the installed binary in a directory of root's.
fn copy_of_installed() -> String {
    std::fs::create_dir_all(COPY_DIR).expect("mkdir");
    std::fs::set_permissions(COPY_DIR, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let copy = format!("{COPY_DIR}/playpen");
    let _ = std::fs::remove_file(&copy);
    std::fs::copy(BIN, &copy).expect("copy");
    std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    copy
}

fn not_installed() {
    let copy = copy_of_installed();
    let (code, v) = qualify(&copy, TESTS);
    assert_eq!(code, 1);
    assert_eq!(v["installed"]["ok"], false);
    let defects = v["installed"]["defects"].to_string();
    assert!(
        defects.contains("not the installed /usr/local/bin/playpen"),
        "{defects}"
    );
    assert!(
        defects.contains("not the executable under test"),
        "{defects}"
    );
    nothing_passed(&v);
    // The cargo-built debug binary, at the path the staging put it.
    let (code, v) = qualify(DEBUG, TESTS);
    assert_eq!(code, 1);
    let defects = v["installed"]["defects"].to_string();
    assert!(defects.contains("a debug build"), "{defects}");
    nothing_passed(&v);
}

fn another_playpen() {
    let copy = copy_of_installed();
    let dir = wrapper(
        "copy",
        &["content_write_to_a_held_read_only_file_is_a_violation"],
        &format!("export PLAYPEN_BIN={copy}\nexec \"$SUITE\" \"$@\""),
    );
    let (code, v) = qualify(BIN, &dir);
    assert_eq!(code, 1);
    assert_eq!(v["installed"]["ok"], true);
    assert_eq!(
        v["selection_check"]["status"], "failed",
        "{}",
        v["selection_check"]
    );
    let passed = case_status(&v, "content_write_to_a_held_read_only_file_is_a_violation");
    assert_eq!(passed, ["unverified"], "a pass against the copy counted");
    assert_ne!(row(&v, "FAMILY-file-content")["status"], "passed");
}

fn left_out() {
    let gone = "content_write_to_a_held_read_only_file_is_a_violation";
    let dir = wrapper(
        "left-out",
        &[gone],
        // qualify runs one case per invocation; the one named `gone` runs
        // nothing, as a filter that left it out would.
        &format!(
            "for x in \"$@\"; do [ \"$x\" != {gone} ] || exec \"$SUITE\" --include-ignored --exact no_such_case; done\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    assert_eq!(code, 1);
    assert_eq!(case_status(&v, gone), ["not_run"]);
    assert_ne!(row(&v, "FAMILY-file-content")["status"], "passed");
}

/// bn-2plb: what the suite's process leaves running in its cgroup is
/// named, process by process (PID, comm, state, wchan), ended, and fails
/// the case. The suite's process for `content_write_…` runs the case,
/// then leaves a bash waiting on a pipe (with its coprocess) and exits
/// once both are there. Their state is not asserted: one may be running
/// still when qualify looks.
fn left_running() {
    // Written by the process left running once its coprocess runs; the
    // suite's process exits only after it is there, so both are there.
    const READY: &str = "/run/bn-2plb-left-running.ready";
    let case = "content_write_to_a_held_read_only_file_is_a_violation";
    let dir = wrapper(
        "left-running",
        &[case],
        &format!(
            "\"$SUITE\" \"$@\"; rc=$?\nif [ \"$case\" = {case} ]; then rm -f {READY}; /usr/bin/bash -c 'coproc {{ read -r _; }}; : > {READY}; read -r _ <&${{COPROC[0]}}' </dev/null >/dev/null 2>&1 & while [ ! -e {READY} ]; do :; done; fi\nexit $rc"
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    assert_eq!(code, 1);
    assert_eq!(case_status(&v, case), ["failed"]);
    let detail = row(&v, "FAMILY-file-content")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == case)
        .and_then(|r| r["detail"].as_str())
        .unwrap_or_default()
        .to_owned();
    let said = detail
        .split(
            "ended what the suite's process left running in /sys/fs/cgroup/observed-qualify.suite-",
        )
        .nth(1)
        .and_then(|t| t.split_once(": "))
        .map_or_else(
            || panic!("qualify did not say what was left running: {detail}"),
            |(_, named)| {
                named
                    .split([';', '\n'])
                    .next()
                    .unwrap_or_default()
                    .to_owned()
            },
        );
    show(&format!("named: {said}"));
    let named: Vec<&str> = said.split(", ").collect();
    assert!(
        named.len() == 2
            && named.iter().all(|n| {
                let mut w = n.split(' ');
                w.next() == Some("pid")
                    && w.next().is_some_and(|p| p.parse::<u32>().is_ok())
                    && w.next() == Some("[bash]")
                    && w.next() == Some("state")
                    && w.next().is_some_and(|st| st.len() == 1)
                    && w.next() == Some("wchan")
                    && w.next().is_some_and(|c| !c.is_empty() && c != "?")
            }),
        "the two bash processes left, each named with its state and wchan: {said}"
    );
    let _ = std::fs::remove_file(READY);
    // Ended: nothing of the suite's is left.
    let left: Vec<String> = std::fs::read_dir("/sys/fs/cgroup")
        .expect("/sys/fs/cgroup")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("observed-qualify.suite-"))
        .collect();
    assert!(left.is_empty(), "the suite's cgroup was left: {left:?}");
}

/// `qualify --restore` (JSON) run in a mount namespace of its own whose
/// `/sys/fs/cgroup` shows a child cgroup: `system.slice` bound there, or
/// (`cgroupns`) a cgroup2 mount made in a cgroup namespace of its own,
/// rooted at the test's cgroup. Its code, what it said and its record; an
/// error rather than a panic, so the caller can thaw what it froze first.
fn restore_in_view(cgroupns: bool) -> Result<(i32, String, String), String> {
    // SAFETY: pre_exec runs unshare and mount with NUL-terminated strings
    // that are literals.
    let out = unsafe {
        Command::new(BIN)
            .args([
                "--format",
                "json",
                "qualify",
                "--profile",
                "observed-native",
                "--restore",
            ])
            .stdin(Stdio::null())
            .pre_exec(move || {
                let flags = if cgroupns {
                    libc::CLONE_NEWNS | libc::CLONE_NEWCGROUP
                } else {
                    libc::CLONE_NEWNS
                };
                if libc::unshare(flags) != 0
                    || libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                // The host's cgroup2 mount detached first: a second one on
                // the same mount point is refused (EBUSY).
                let r = if cgroupns {
                    if libc::umount2(c"/sys/fs/cgroup".as_ptr(), libc::MNT_DETACH) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    libc::mount(
                        c"cgroup2".as_ptr(),
                        c"/sys/fs/cgroup".as_ptr(),
                        c"cgroup2".as_ptr(),
                        0,
                        std::ptr::null(),
                    )
                } else {
                    libc::mount(
                        c"/sys/fs/cgroup/system.slice".as_ptr(),
                        c"/sys/fs/cgroup".as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    )
                };
                if r != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            })
            .output()
    }
    .map_err(|e| format!("the restore in a child cgroup view: {e}"))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let v: Value = serde_json::from_str(text.lines().next().unwrap_or_default()).map_err(|e| {
        format!(
            "the restore's JSON: {e}: {text}{}",
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    Ok((
        out.status.code().unwrap_or(-1),
        v["said"].as_str().unwrap_or_default().to_owned(),
        v["record"].as_str().unwrap_or_default().to_owned(),
    ))
}

/// Review cr-34h28v th-1clbo3, round 3: no record, no entry with the
/// suite's names, the unit active and its cgroup frozen (what a killed
/// qualify can leave). From the host's cgroup root the restore names the
/// frozen cgroup (exit 1). From a view of a child cgroup at
/// `/sys/fs/cgroup` (a bind mount of `system.slice`, or a cgroup
/// namespace's own mount), where the unit's cgroup is not seen, it says
/// whether qualify left the host changed cannot be told (exit 2), never
/// none; nothing is changed (the cgroup stays frozen until the case thaws
/// it).
fn cgroup_view_below_root() {
    use playpen::qualification::pending::{RECORD, prefixed};
    start_by_hand();
    let cg = String::from_utf8_lossy(
        &systemctl(&["show", "-p", "ControlGroup", "--value", UNIT]).stdout,
    )
    .trim()
    .to_owned();
    assert!(
        cg.starts_with("/system.slice/"),
        "the unit's cgroup: {cg:?}"
    );
    let freeze = format!("/sys/fs/cgroup{cg}/cgroup.freeze");
    let entries = prefixed();
    let record = std::path::Path::new(RECORD).exists();
    assert!(
        entries.is_empty() && !record,
        "not a clean host: {entries:?}, record {record}"
    );
    std::fs::write(&freeze, "1").expect("freeze the unit's cgroup");
    let mut wrong = Vec::new();
    let (code, said, rec) = restore_json();
    show(&format!(
        "frozen, the host's root: restore {code} {rec}: {said}"
    ));
    if code != 1 || rec != "none" || !said.contains("cgroup frozen") {
        wrong.push(format!("the host's root: restore {code} {rec} [{said}]"));
    }
    let ours = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    show(&format!(
        "the test's cgroup (the cgroup namespace's root): {}",
        ours.trim()
    ));
    for (name, cgroupns) in [
        ("a bind mount of system.slice", false),
        ("a cgroup namespace's mount", true),
    ] {
        match restore_in_view(cgroupns) {
            Ok((code, said, rec)) => {
                show(&format!("frozen, {name}: restore {code} {rec}: {said}"));
                if code != 2
                    || rec != "none"
                    || !said.contains("cannot be told")
                    || !said.contains("does not see what observed-native qualify needs")
                {
                    wrong.push(format!("{name}: restore {code} {rec} [{said}]"));
                }
            }
            Err(e) => wrong.push(format!("{name}: {e}")),
        }
    }
    let still = std::fs::read_to_string(&freeze).map(|f| f.trim().to_owned());
    std::fs::write(&freeze, "0").expect("thaw the unit's cgroup");
    if still.as_ref().ok().map(String::as_str) != Some("1") {
        wrong.push(format!("the restore changed the freeze: {still:?}"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// bn-3jgh (the lead's check on review cr-34h28v th-1clbo3): a clean host,
/// no record and nothing of qualify's (the unit installed and active, no
/// entry with the suite's names), is nothing to do: the restore exits 0,
/// record "none", saying it found no trace. The trace directories are
/// there on every host, and the unit's cgroup is read; none of it is taken
/// for "cannot be told". Twice: with the state directory there and with
/// it never made.
fn clean_host_restore() {
    use playpen::qualification::pending::{DIR, RECORD, prefixed};
    start_by_hand();
    state_dir_there();
    let mut wrong = Vec::new();
    let entries = prefixed();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let record = std::path::Path::new(RECORD).exists();
    if !entries.is_empty() || !active || record {
        wrong.push(format!(
            "not a clean host: entries {entries:?}, active {active}, record {record}"
        ));
    }
    let (code, said, rec) = restore_json();
    show(&format!(
        "clean, the state directory there: restore {code} {rec}: {said}"
    ));
    if code != 0 || rec != "none" || !said.contains("no trace of qualify found") {
        wrong.push(format!("there: restore {code} {rec} [{said}]"));
    }
    // bn-1uni (independent review of bn-3jgh, finding 3): with the lock
    // held by another process (as by an observer install), the restore
    // names every possible holder and what it found.
    if std::path::Path::new(playpen::qualification::pending::LOCK).exists() {
        let holder = std::fs::File::open(playpen::qualification::pending::LOCK).expect("the lock");
        let held = holder.try_lock().is_ok();
        let (code, said, rec) = restore_json();
        let (status_code, status_said) = playpen(&["observer", "status"]);
        let _ = holder.unlock();
        drop(holder);
        show(&format!(
            "clean, the lock held: restore {code} {rec}: {said}"
        ));
        if !held
            || code != 0
            || rec != "none"
            || !said.contains("`playpen observer install` or `uninstall`")
            || !said.contains("its restore")
            || !said.contains("Nothing of qualify's is on the host now")
            || status_code != 0
            || !status_said.contains("`playpen observer install` or `uninstall`")
        {
            wrong.push(format!(
                "the lock held ({held}): restore {code} {rec} [{said}]; status {status_code} [{status_said}]"
            ));
        }
    } else {
        wrong.push("no lock to hold on this host".to_owned());
    }
    let moved = format!("{DIR}.never");
    let had = std::path::Path::new(DIR).exists();
    if had {
        std::fs::rename(DIR, &moved).expect("the state directory aside");
    }
    let (code, said, rec) = restore_json();
    show(&format!(
        "clean, no state directory: restore {code} {rec}: {said}"
    ));
    if had {
        std::fs::rename(&moved, DIR).expect("the state directory back");
    }
    if code != 0 || rec != "none" || !said.contains("no trace of qualify found") {
        wrong.push(format!("never made: restore {code} {rec} [{said}]"));
    }
    let still = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    if !still {
        wrong.push("the restore stopped the unit".to_owned());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Review cr-34h28v th-1clbo3: qualify killed mid-case, every entry with
/// the suite's names then ended and removed by hand, and the state
/// directory lost: with only the unit left stopped (and the configuration
/// rewritten), the restore still names a trace (the unit not active) and
/// exits 1, changing nothing; with the directory back it puts the host
/// back.
fn lost_state_dir_unit_down() {
    use playpen::qualification::pending::{DIR, RECORD, end_cgroup, prefixed};
    let (config, _) = killed_mid_case("lost-state-dir-unit-down", true);
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    let lost = format!("{DIR}.lost");
    std::fs::rename(DIR, &lost).expect("the state directory lost");
    for p in prefixed() {
        if p.starts_with("/sys/fs/cgroup") {
            end_cgroup(&p).unwrap_or_else(|e| panic!("end {}: {e}", p.display()));
        } else {
            std::fs::remove_dir_all(&p).unwrap_or_else(|e| panic!("rm {}: {e}", p.display()));
        }
    }
    let entries = prefixed();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let (code, said, record) = restore_json();
    let same = std::fs::read(playpen::observer::service::CONFIG).ok() == Some(config.clone());
    let still = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    show(&format!(
        "only the unit down: entries {entries:?}, active {active}: restore {code} {record}: {said}; then active {still}, configuration as found {same}"
    ));
    let mut wrong = Vec::new();
    if !entries.is_empty() || active {
        wrong.push(format!("the setup: entries {entries:?}, active {active}"));
    }
    if code != 1
        || record != "none"
        || !said.contains(&format!("{UNIT} is installed and not active"))
        || !said.contains("if you stopped it yourself")
    {
        wrong.push(format!("lost: restore {code} {record} [{said}]"));
    }
    if still || same {
        wrong.push(format!(
            "lost: the restore changed something: active {still}, configuration as found {same}"
        ));
    }
    std::fs::rename(&lost, DIR).expect("the state directory back");
    let (code, said, record) = restore_json();
    show(&format!("put back: restore {code} {record}: {said}"));
    as_found(&config);
    if code != 0 || record != "removed" {
        wrong.push(format!("back: restore {code} {record} [{said}]"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// bn-3jgh (independent review F2 and F4 of bn-3jo1). With qualify
/// killed mid-case and its state directory then lost whole (moved away), the
/// restore does not say there is nothing to do: it names qualify's traces
/// (the suite's entries), exits 1, record "none", and changes nothing; with
/// the directory back it puts the host back. And at the lock, a directory or
/// another's file is named by `observer status` (exit 2), never read as a
/// qualification running.
/// Whether the link case's directory is in /etc with its link made.
fn etc_link_made() -> bool {
    std::fs::read_dir("/etc").is_ok_and(|d| {
        d.flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("playpen-qualify-link.")
                && std::fs::symlink_metadata(e.path().join("observer.conf"))
                    .is_ok_and(|m| m.file_type().is_symlink())
        })
    })
}

/// Reviews cr-15qnyp th-3j85ut and th-6dm4dw: with only the /etc entries
/// `etc` left and the state directory lost, the restore run in a child
/// cgroup view, first with no state directory, then with one made afresh
/// holding only its lock, held: each time exit 2, the entries named, never
/// a claim that nothing ran. What was wrong.
fn only_etc_in_child_views(etc: &[std::path::PathBuf]) -> Vec<String> {
    use playpen::qualification::pending::DIR;
    let mut wrong = Vec::new();
    // Review cr-15qnyp th-3j85ut: the same host seen where qualify cannot
    // run (a bind mount of a child cgroup at /sys/fs/cgroup): the restore
    // cannot tell (exit 2), names the /etc entry it saw, and never says that
    // no qualification ran or that nothing needs restoring.
    match restore_in_view(false) {
        Ok((code, said, record)) => {
            show(&format!(
                "only /etc, a child view: restore {code} {record}: {said}"
            ));
            if code != 2
                || record != "none"
                || !etc.iter().all(|p| said.contains(&p.display().to_string()))
                || !said.contains("says nothing of what an earlier qualification left")
                || said.contains("nothing to restore")
                || said.contains("no qualification has run")
            {
                wrong.push(format!(
                    "only /etc, a child view: restore {code} {record} [{said}]"
                ));
            }
        }
        Err(e) => wrong.push(format!("only /etc, a child view: {e}")),
    }
    // Review cr-15qnyp th-6dm4dw: a state directory made afresh with only its
    // lock, held (as by an observer install), and the restore in the child
    // view: never exit 0 over a scan cut short; the holders, the error and
    // the /etc entry it saw are said, exit 2.
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(DIR)
            .expect("a fresh state directory");
        let lock = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(playpen::qualification::pending::LOCK)
            .expect("the lock");
        let held = lock.try_lock().is_ok();
        let r = restore_in_view(false);
        let _ = lock.unlock();
        drop(lock);
        std::fs::remove_dir_all(DIR).expect("the fresh state directory removed");
        match r {
            Ok((code, said, record)) => {
                show(&format!(
                    "only /etc, held, a child view: restore {code} {record}: {said}"
                ));
                if !held
                    || code != 2
                    || record != "none"
                    || !said.contains("is held")
                    || !said.contains("cannot be told")
                    || !etc.iter().all(|p| said.contains(&p.display().to_string()))
                {
                    wrong.push(format!(
                        "only /etc, held ({held}), a child view: restore {code} {record} [{said}]"
                    ));
                }
            }
            Err(e) => wrong.push(format!("only /etc, held, a child view: {e}")),
        }
    }
    wrong
}

/// bn-1uni (independent review of bn-3jgh, finding 2). Qualify and its
/// suite killed in the link-at-the-configuration case, which has its
/// directory in /etc: what is left is shown, and the /etc entry is never
/// the only trace (the suite's own directory in /run and its cgroups are
/// left with it). Every other entry then removed by hand and the state
/// directory lost: the restore names the /etc entry and exits 1, changing
/// nothing; with the directory back it removes it.
fn lost_state_dir_etc() {
    use playpen::qualification::pending::{DIR, RECORD, end_cgroup, prefixed};
    let (config, _) = killed_in(
        "lost-state-dir-etc",
        "adm01_a_symbolic_link_to_the_configuration_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_LINKED=1",
        &etc_link_made,
        true,
    );
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    let left = prefixed();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    show(&format!(
        "killed in the link case: entries {left:?}; the unit active {active}, frozen {}",
        unit_frozen()
    ));
    let mut wrong = Vec::new();
    let (etc, other): (Vec<_>, Vec<_>) = left.into_iter().partition(|p| p.starts_with("/etc"));
    if etc.is_empty() || other.is_empty() {
        wrong.push(format!(
            "the /etc entry alone or not there: /etc {etc:?}, others {other:?}"
        ));
    }
    let lost = format!("{DIR}.lost");
    std::fs::rename(DIR, &lost).expect("the state directory lost");
    for p in &other {
        if p.starts_with("/sys/fs/cgroup") {
            end_cgroup(p).unwrap_or_else(|e| panic!("end {}: {e}", p.display()));
        } else {
            std::fs::remove_dir_all(p).unwrap_or_else(|e| panic!("rm {}: {e}", p.display()));
        }
    }
    let before = prefixed();
    let (code, said, record) = restore_json();
    let after = prefixed();
    show(&format!(
        "only /etc: entries {before:?}: restore {code} {record}: {said}"
    ));
    if before != etc
        || code != 1
        || record != "none"
        || !etc.iter().all(|p| said.contains(&p.display().to_string()))
    {
        wrong.push(format!(
            "only /etc: entries {before:?}, restore {code} {record} [{said}]"
        ));
    }
    if after != before {
        wrong.push(format!(
            "only /etc: the restore changed the entries: {before:?} then {after:?}"
        ));
    }
    wrong.extend(only_etc_in_child_views(&etc));
    std::fs::rename(&lost, DIR).expect("the state directory back");
    let (code, said, record) = restore_json();
    let remaining = prefixed();
    show(&format!(
        "put back: restore {code} {record}: {said}; entries {remaining:?}"
    ));
    as_found(&config);
    if code != 0 || record != "removed" || !remaining.is_empty() {
        wrong.push(format!(
            "back: restore {code} {record} [{said}]; entries {remaining:?}"
        ));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn lost_state_dir() {
    use playpen::qualification::pending::{DIR, LOCK, RECORD};
    let (config, _) = killed_mid_case("lost-state-dir", true);
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    let lost = format!("{DIR}.lost");
    std::fs::rename(DIR, &lost).expect("the state directory lost");
    let before = playpen::qualification::pending::prefixed();
    let (code, said, record) = restore_json();
    let after = playpen::qualification::pending::prefixed();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let same = std::fs::read(playpen::observer::service::CONFIG).ok() == Some(config.clone());
    show(&format!(
        "state directory lost: restore {code} {record}: {said}; unit active {active}; configuration as found {same}; entries {before:?}"
    ));
    let mut wrong = Vec::new();
    if code != 1
        || record != "none"
        || before.is_empty()
        || !before
            .iter()
            .all(|p| said.contains(&p.display().to_string()))
        || !said.contains("Check by hand that the host is as before qualify")
    {
        wrong.push(format!(
            "lost: restore {code} {record} [{said}], entries {before:?}"
        ));
    }
    if after != before || same {
        wrong.push(format!(
            "lost: the restore changed something: entries {before:?} then {after:?}; configuration as found {same}"
        ));
    }
    std::fs::rename(&lost, DIR).expect("the state directory back");
    // F4, as root: at the lock, a directory, then a file of another UID.
    let lock_backup = format!("{LOCK}.kept");
    let had_lock = std::fs::rename(LOCK, &lock_backup).is_ok();
    for (name, make) in [
        (
            "a directory",
            &(|| std::fs::create_dir(LOCK).expect("mkdir")) as &dyn Fn(),
        ),
        ("a file of another UID", &|| {
            std::fs::write(LOCK, b"").expect("write");
            std::os::unix::fs::chown(LOCK, Some(OPERATOR), Some(OPERATOR)).expect("chown");
        }),
    ] {
        make();
        let (code, said) = playpen(&["observer", "status"]);
        show(&format!("{name} at the lock: status {code}: {said}"));
        if code != 2 || !said.contains(LOCK) || said.contains("is running") {
            wrong.push(format!("{name} at the lock: status {code} [{said}]"));
        }
        let _ = std::fs::remove_dir(LOCK).or_else(|_| std::fs::remove_file(LOCK));
    }
    if had_lock {
        std::fs::rename(&lock_backup, LOCK).expect("the lock back");
    }
    let (code, said, record) = restore_json();
    show(&format!("put back: restore {code} {record}: {said}"));
    as_found(&config);
    if code != 0 || record != "removed" {
        wrong.push(format!("back: restore {code} {record} [{said}]"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn ignored_and_failed() {
    let dir = wrapper(
        "ignored",
        &[
            "adm07_the_command_cannot_ask_the_service_for_a_run",
            "exec_of_a_granted_image_is_journaled_and_clean",
        ],
        "a=()\nfor x in \"$@\"; do [ \"$x\" = --include-ignored ] || a+=(\"$x\"); done\nexec \"$SUITE\" \"${a[@]}\"",
    );
    let (code, v) = qualify(BIN, &dir);
    assert_eq!(code, 1);
    assert_eq!(v["selection_check"]["status"], "ignored");
    assert_eq!(row(&v, "ADM-07")["status"], "incomplete");
    assert_eq!(row(&v, "FAMILY-exec")["status"], "incomplete");
    // Not passed, so not claimed by this qualification, though the table
    // claims it (independent review F5).
    assert_eq!(row(&v, "FAMILY-exec")["claimed"], false);
    assert_eq!(row(&v, "FAMILY-exec")["table_scope"], true);
    assert!(
        !v["claimed"]
            .as_array()
            .expect("claimed")
            .iter()
            .any(|c| c.as_str().is_some_and(|c| c.starts_with("exec"))),
        "{}",
        v["claimed"]
    );
    let failing = "adm07_the_command_cannot_ask_the_service_for_a_run";
    // The guest has no sed: bash rewrites the one line.
    let dir = wrapper(
        "failed",
        &[
            failing,
            "obs10_the_command_cannot_signal_or_reach_the_service",
        ],
        &format!(
            "out=$(\"$SUITE\" \"$@\"); rc=$?\nwhile IFS= read -r l; do [ \"$l\" != \"test {failing} ... ok\" ] || l=\"test {failing} ... FAILED\"; printf '%s\\n' \"$l\"; done <<< \"$out\"\nexit $rc"
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    assert_eq!(code, 1);
    assert_eq!(case_status(&v, failing), ["failed"]);
    assert_eq!(row(&v, "ADM-07")["status"], "failed");
    assert_eq!(row(&v, "OBS-10")["status"], "passed");
}

/// A case during which the installed service's state changes and is not
/// put back until after it ends (the mode of the sensor's pin
/// directory, which the case itself does not use): the case passes on its
/// own, and only the suite's left-as-found check can fail it.
fn left_changed() {
    let case = "exec_of_a_granted_image_is_journaled_and_clean";
    let pins = playpen::observer::load::PIN_DIR;
    let mode = std::fs::metadata(pins)
        .expect("the pin directory")
        .permissions()
        .mode()
        & 0o7777;
    let changed = if mode == 0o700 { 0o711 } else { 0o700 };
    // The case's run directory, in the suite's own directory under /run.
    let run_dir = "/run/observed-qualify.*/op-exec";
    let dir = wrapper(
        "left-changed",
        &[case],
        &format!(
            // Once the case has made its run's directory afresh (after
            // its check took the service's state; newer than this
            // script), the mode changes.
            "if [ \"${{@: -1}}\" = {case} ]; then (for ((i = 0; i < 1200; i++)); do for d in {run_dir}; do [ \"$d\" -nt \"$0\" ] && break 2; done; sleep 0.05; done; chmod {changed:o} {pins}) & fi\n\"$SUITE\" \"$@\"; rc=$?\nwait\nchmod {mode:o} {pins}\nexit $rc"
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    let now = std::fs::metadata(pins)
        .expect("the pin directory")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(now, mode, "the plant did not put the pin directory back");
    assert_eq!(code, 1);
    assert_eq!(case_status(&v, case), ["failed"]);
    let detail = row(&v, "FAMILY-exec")["results"][0]["detail"].to_string();
    assert!(
        detail.contains("was not left as found") && detail.contains(pins),
        "the case failed for another reason: {detail}"
    );
}

/// A case killed at its limit while it has the unit stopped and the
/// configuration rewritten (the suite's test-only hang, its limit 20 s):
/// the suite, which outlives it, puts the configuration back and starts
/// the unit, and says so in the case's detail.
fn killed_mid_standin() {
    let case = "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release";
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let dir = wrapper(
        "killed",
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_PLANT_HANG_IN_STANDIN=20; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    assert_eq!(code, 1);
    assert_eq!(case_status(&v, case), ["failed"]);
    let detail = row(&v, "ADM-01-observed-host")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == case)
        .map_or_else(String::new, |r| r["detail"].to_string());
    for said in [
        "plant: hanging",
        "did not end in 20s and was killed",
        "after the case: put back /etc/playpen/observer.conf",
        "after the case: started playpen-observer.service",
    ] {
        assert!(
            detail.contains(said),
            "the detail does not say {said:?}: {detail}"
        );
    }
    assert_eq!(
        std::fs::read(playpen::observer::service::CONFIG).expect("the configuration"),
        config,
        "the configuration was not put back"
    );
    assert!(
        systemctl(&["is-active", "--quiet", UNIT]).status.success(),
        "{UNIT} was left stopped"
    );
    // Put back, the service is as the case found it.
    assert!(
        !detail.contains("not left as found"),
        "the check after the case failed: {detail}"
    );
}

/// Two processes of the operator's in cgroups of its own: one there
/// before qualify starts, one that enters once the suite has made a case's
/// directory. While the suite's cgroup is there, a process of the
/// operator's tries to move the first into it, and the kernel refuses (the
/// suite's cgroup is root's, so no operator process can write the
/// `cgroup.procs` above both). A case runs and passes, and both live: the
/// suite kills only in the cgroup it made (review cr-cfym68).
fn others_cgroups() {
    let case = "exec_of_a_granted_image_is_journaled_and_clean";
    let start = |name: &str| {
        let cg = format!("{OP_CGROUP}/{name}");
        let _ = std::fs::create_dir(&cg);
        let procs = format!("{cg}/cgroup.procs");
        // SAFETY: pre_exec writes one file.
        unsafe {
            Command::new("/usr/bin/sleep")
                .arg("600")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .pre_exec(move || std::fs::write(&procs, std::process::id().to_string()))
                .spawn()
        }
        .expect("a bystander")
    };
    let mut early = start("bystander-early");
    let early_pid = early.id();
    let entry = operator_moves_into_the_suite_s_cgroup(early_pid);
    let late = std::thread::spawn(move || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while std::time::Instant::now() < end {
            if case_dir_made("op-exec") {
                return Some(start("bystander-late"));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        None
    });
    let dir = wrapper("others", &[case], "exec \"$SUITE\" \"$@\"");
    let (_, v) = qualify(BIN, &dir);
    let late = late.join().expect("the thread");
    let entry = entry.join().expect("the thread");
    let early_alive = early.try_wait().expect("wait").is_none();
    let _ = early.kill();
    let _ = early.wait();
    let late_alive = late.map(|mut c| {
        let alive = c.try_wait().expect("wait").is_none();
        let _ = c.kill();
        let _ = c.wait();
        alive
    });
    for name in ["bystander-early", "bystander-late"] {
        let _ = std::fs::remove_dir(format!("{OP_CGROUP}/{name}"));
    }
    show(&format!(
        "the operator's move into the suite's cgroup: {entry:?}"
    ));
    assert!(
        entry
            .as_ref()
            .is_some_and(|(moved, why)| !moved && why.contains("Permission denied")),
        "a process of the operator's entered the suite's cgroup, or none tried: {entry:?}"
    );
    assert!(
        early_alive,
        "the suite killed a process there before it started"
    );
    assert_eq!(
        late_alive,
        Some(true),
        "the late process was killed, or never started"
    );
    assert_eq!(
        case_status(&v, case),
        ["passed"],
        "{}",
        row(&v, "FAMILY-exec")
    );
}

/// Once the suite's cgroup is there, a process of the operator's writes
/// `pid` to its `cgroup.procs`: whether that succeeded, and what it said.
fn operator_moves_into_the_suite_s_cgroup(
    early_pid: u32,
) -> std::thread::JoinHandle<Option<(bool, String)>> {
    std::thread::spawn(move || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while std::time::Instant::now() < end {
            let launch = suite_launch_cgroup(std::path::Path::new("/sys/fs/cgroup"), 3);
            if let Some(launch) = launch {
                let procs = launch.join("cgroup.procs");
                // SAFETY: pre_exec changes credentials.
                let out = unsafe {
                    Command::new("/usr/bin/bash")
                        .arg("-c")
                        .arg(format!("echo {early_pid} > {}", procs.display()))
                        .stdin(Stdio::null())
                        .pre_exec(|| become_user(OPERATOR, OPERATOR))
                        .output()
                }
                .expect("the operator's move");
                return Some((
                    out.status.success(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        None
    })
}

/// The suite's `observed-qualify.*/launch` cgroup, wherever it is within
/// `depth` levels of `at` (so a plant that moves it is still found).
fn suite_launch_cgroup(at: &std::path::Path, depth: u32) -> Option<std::path::PathBuf> {
    for e in std::fs::read_dir(at).into_iter().flatten().flatten() {
        if !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let launch = e.path().join("launch");
        if e.file_name()
            .to_string_lossy()
            .starts_with("observed-qualify.")
            && launch.is_dir()
        {
            return Some(launch);
        }
        if depth > 0
            && let Some(l) = suite_launch_cgroup(&e.path(), depth - 1)
        {
            return Some(l);
        }
    }
    None
}

/// Whether a suite's directory (`/run/observed-qualify.*`) holds `name`.
fn case_dir_made(name: &str) -> bool {
    std::fs::read_dir("/run")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("observed-qualify.")
        })
        .any(|e| e.path().join(name).exists())
}

/// The operator's own link and file at the names the suite's directories
/// had in /var/tmp before review cr-cfym68 (`observed-qualify-NAME-err`
/// and `observed-qualify-op-NAME`): a case runs and passes, and neither
/// the link, its target's place in /etc nor the file is touched.
fn old_paths() {
    let case = "exec_of_a_granted_image_is_journaled_and_clean";
    let linked = "adm01_a_symbolic_link_to_the_configuration_is_refused_before_release";
    // The fixed name linked_config removed before cr-cfym68's second round.
    let kept = "/etc/playpen-qualify-link";
    let _ = std::fs::create_dir(kept);
    std::fs::write(format!("{kept}/keep"), "the administrator's").expect("the kept file");
    let link = "/var/tmp/observed-qualify-exec-err";
    let file = "/var/tmp/observed-qualify-op-exec";
    let target = "/etc/qualify-victim";
    // /var/tmp as a host has it: anyone may make a name in it.
    if !std::path::Path::new("/var/tmp").is_dir() {
        std::fs::create_dir_all("/var/tmp").expect("mkdir /var/tmp");
        std::fs::set_permissions("/var/tmp", std::fs::Permissions::from_mode(0o1777))
            .expect("chmod /var/tmp");
    }
    let _ = std::fs::remove_file(link);
    let _ = std::fs::remove_file(file);
    std::os::unix::fs::symlink(target, link).expect("the link");
    std::os::unix::fs::lchown(link, Some(OPERATOR), Some(OPERATOR)).expect("chown the link");
    std::fs::write(file, "the operator's").expect("the file");
    std::os::unix::fs::chown(file, Some(OPERATOR), Some(OPERATOR)).expect("chown the file");
    let dir = wrapper("old-paths", &[case, linked], "exec \"$SUITE\" \"$@\"");
    let (_, v) = qualify(BIN, &dir);
    let link_now = std::fs::read_link(link).ok();
    let file_now = std::fs::read_to_string(file).ok();
    let target_made = std::path::Path::new(target).exists();
    let kept_now = std::fs::read_to_string(format!("{kept}/keep")).ok();
    let _ = std::fs::remove_file(format!("{kept}/keep"));
    let _ = std::fs::remove_dir(kept);
    let _ = std::fs::remove_file(link);
    let _ = std::fs::remove_file(file);
    assert_eq!(
        case_status(&v, case),
        ["passed"],
        "{}",
        row(&v, "FAMILY-exec")
    );
    assert_eq!(
        link_now.as_deref(),
        Some(std::path::Path::new(target)),
        "the link was changed"
    );
    assert_eq!(
        file_now.as_deref(),
        Some("the operator's"),
        "the file was changed"
    );
    assert!(
        !target_made,
        "{target} was made through the operator's link"
    );
    assert_eq!(
        kept_now.as_deref(),
        Some("the administrator's"),
        "{kept} was removed"
    );
    assert_eq!(
        case_status(&v, linked),
        ["passed"],
        "{}",
        row(&v, "ADM-01-observed")
    );
}

/// While a case runs, the configuration is replaced by a link to another
/// file of root's (as a user who could write its directory could have,
/// before cr-cfym68's second round): the suite's restore after the case
/// does not write through the link; it fails the case, saying so, and
/// makes the file anew. The other file is untouched.
fn config_link() {
    let case = "exec_of_a_granted_image_is_journaled_and_clean";
    let config = playpen::observer::service::CONFIG;
    let saved = std::fs::read(config).expect("the configuration");
    let victim = "/etc/qualify-config-victim";
    std::fs::write(victim, "the victim's").expect("the victim");
    let swap = std::thread::spawn(move || {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(300);
        while std::time::Instant::now() < end {
            if case_dir_made("op-exec") {
                let _ = std::fs::remove_file(config);
                std::os::unix::fs::symlink(victim, config).expect("the link");
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        false
    });
    let dir = wrapper("config-link", &[case], "exec \"$SUITE\" \"$@\"");
    let (_, v) = qualify(BIN, &dir);
    let swapped = swap.join().expect("the thread");
    let victim_now = std::fs::read_to_string(victim).ok();
    let is_file = std::fs::symlink_metadata(config).is_ok_and(|m| m.is_file());
    let config_now = std::fs::read(config).ok();
    // Put back whatever the suite did not.
    if !is_file || config_now.as_deref() != Some(&saved[..]) {
        let _ = std::fs::remove_file(config);
        std::fs::write(config, &saved).expect("put back the configuration");
        systemctl(&["restart", UNIT]);
    }
    let _ = std::fs::remove_file(victim);
    assert!(swapped, "the configuration was never replaced");
    assert_eq!(
        victim_now.as_deref(),
        Some("the victim's"),
        "the restore wrote through the link"
    );
    assert!(is_file, "{config} is not a file after the case");
    assert_eq!(
        config_now.as_deref(),
        Some(&saved[..]),
        "the configuration was not put back"
    );
    let detail = row(&v, "FAMILY-exec")["results"][0]["detail"].to_string();
    assert_eq!(case_status(&v, case), ["failed"], "{detail}");
    assert!(
        detail.contains("not followed: /etc/playpen/observer.conf was a symbolic link"),
        "{detail}"
    );
}

/// The IPv4 UDP case's runs send to another unapproved address,
/// 192.0.2.99 port 9 (the suite's test-only redirect), so the service
/// records a real `net.udp` violation and the filter drops that datagram;
/// once each launcher has exited a process of the operator's rewrites its
/// report to say the case's own destinations were dropped (the suite's
/// test-only forger). The case fails: the drop it judges is the service's
/// record of the datagram's header and result, which the operator cannot
/// write (review cr-cfym68).
fn forged_report() {
    let case = "udp_send_on_a_connected_socket_to_an_unapproved_address_is_a_violation";
    let dir = wrapper(
        "forged",
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_TEST_UDP_TO=192.0.2.99:9 OBSERVED_QUALIFY_TEST_FORGE_UDP=192.0.2.71,192.0.2.74; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    let detail = row(&v, "FAMILY-udp")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == case)
        .map_or_else(String::new, |r| r["detail"].to_string());
    assert!(
        detail.contains("forged "),
        "the report was not forged: {detail}"
    );
    assert!(
        detail.contains("no send to 192.0.2.71 port 9"),
        "the case did not fail on its drop: {detail}"
    );
    assert_eq!(case_status(&v, case), ["failed"], "{detail}");
}

/// The case that hangs with the unit stopped and the configuration
/// rewritten (the suite's test-only hang): qualify started in the
/// background, and, once the hang is seen, the suite's processes (the
/// suite and its case) killed with SIGKILL, and qualify too when
/// `kill_qualify`. What qualify printed, if it ended on its own.
fn killed_mid_case(name: &str, kill_qualify: bool) -> (Vec<u8>, Option<(i32, Value)>) {
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let changed = move || {
        !systemctl(&["is-active", "--quiet", UNIT]).status.success()
            && std::fs::read(playpen::observer::service::CONFIG).ok() != Some(config.clone())
    };
    killed_in(
        name,
        "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_IN_STANDIN=900",
        &changed,
        kill_qualify,
    )
}

/// Whether the unit's cgroup reads frozen.
fn unit_frozen() -> bool {
    let rel = String::from_utf8_lossy(
        &systemctl(&["show", "-p", "ControlGroup", "--value", UNIT]).stdout,
    )
    .trim()
    .to_owned();
    rel.starts_with('/')
        && std::fs::read_to_string(format!("/sys/fs/cgroup{rel}/cgroup.events"))
            .is_ok_and(|e| e.lines().any(|l| l == "frozen 1"))
}

/// As [`killed_mid_case`], for `case` run with the suite's test-only
/// `knob` (`NAME=VALUE`), killed once `hung` holds.
fn killed_in(
    name: &str,
    case: &str,
    knob: &str,
    hung: &dyn Fn() -> bool,
    kill_qualify: bool,
) -> (Vec<u8>, Option<(i32, Value)>) {
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let dir = wrapper(
        name,
        &[case],
        &format!("if [ \"${{@: -1}}\" = {case} ]; then export {knob}; fi\nexec \"$SUITE\" \"$@\""),
    );
    let mut q = Command::new(BIN)
        .args([
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            &dir,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("qualify");
    // The hang.
    let end = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        if hung() {
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "the case did not reach its hang"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        std::path::Path::new(playpen::qualification::pending::RECORD).exists(),
        "qualify wrote no pending-restore record before the suite changed the host"
    );
    owns_the_record_while_it_runs();
    if kill_qualify {
        let _ = q.kill();
    }
    let suite = std::fs::canonicalize(format!("{TESTS}/observed_qualify")).expect("the suite");
    let mut killed = Vec::new();
    for e in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        if std::fs::read_link(e.path().join("exe")).is_ok_and(|x| x == suite) {
            // SAFETY: SIGKILL of a process of the suite's.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            killed.push(pid);
        }
    }
    show(&format!("killed the suite's processes {killed:?}"));
    assert!(!killed.is_empty(), "no process of the suite's was found");
    let out = q.wait_with_output().expect("qualify");
    show(&format!(
        "qualify: {:?}; stderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    ));
    let ended = (!kill_qualify).then(|| {
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let v: Value = serde_json::from_str(text.trim())
            .unwrap_or_else(|e| panic!("qualify's JSON: {e}: {text}"));
        show(&format!("qualify JSON: {v}"));
        (out.status.code().unwrap_or(-1), v)
    });
    (config, ended)
}

/// While a qualification runs it owns the record: a second qualify and a
/// restore refuse, `observer status` says it runs, and the record is
/// unchanged (review cr-cfym68, round 7).
fn owns_the_record_while_it_runs() {
    // While it runs it owns the record: a second qualify and a restore
    // refuse, and status says it runs (review cr-cfym68, round 7).
    let before = std::fs::read(playpen::qualification::pending::RECORD).expect("the record");
    for args in [
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            TESTS,
        ][..],
        &["qualify", "--profile", "observed-native", "--restore"][..],
    ] {
        let out = Command::new(BIN)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("playpen");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        show(&format!(
            "while qualify runs, playpen {args:?}: {:?}: {said}",
            out.status
        ));
        assert!(!out.status.success(), "{args:?}: {said}");
        assert!(
            said.contains("another observed-native qualification"),
            "{args:?}: {said}"
        );
    }
    let status = Command::new(BIN)
        .args(["observer", "status"])
        .output()
        .expect("status");
    let said = String::from_utf8_lossy(&status.stdout).into_owned();
    show(&format!("while qualify runs, observer status: {said}"));
    assert!(said.contains("is running"), "{said}");
    assert_eq!(
        std::fs::read(playpen::qualification::pending::RECORD).expect("the record"),
        before,
        "the record was changed by another"
    );
}

/// The host is as qualify found it: the configuration's bytes, the unit
/// active, and nothing of the suite's or qualify's left.
/// What a case may change on the host and must leave as it found it, by
/// path: the configuration, the unit file and its drop-in directories, the
/// pin and shared directories, the installed binary (each its type, owner,
/// mode and, for a file, bytes; for a link, its target), and the paths of
/// qualify's prefixes (review cr-1sa7l7 th-1xw8oi).
fn host_state() -> Vec<(String, String)> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    let cfg = lifecycle::config();
    let shared = cfg.shared_dir();
    // The service's admission sockets, each a socket that accepts a
    // connection (review cr-1sa7l7 th-op3rum).
    let operator = cfg.operator_dir(lifecycle::OPERATOR);
    let mut paths = vec![
        shared.join(playpen::observer::admission::SOCKET),
        playpen::observer::admission::operator_socket(&cfg, lifecycle::OPERATOR),
        shared,
        operator,
    ];
    for p in [
        playpen::observer::service::CONFIG,
        playpen::observer::install::UNIT_FILE,
        playpen::observer::load::PIN_DIR,
        BIN,
    ] {
        paths.push(p.into());
    }
    for d in [
        "/run/systemd/system/playpen-observer.service.d",
        "/etc/systemd/system/playpen-observer.service.d",
        "/usr/local/lib/systemd/system/playpen-observer.service.d",
    ] {
        paths.push(d.into());
        let mut names: Vec<_> = std::fs::read_dir(d)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        names.sort();
        paths.extend(names);
    }
    paths.extend(playpen::qualification::pending::prefixed());
    paths
        .into_iter()
        .map(|p| {
            // lstat, and a file's bytes read with O_NOFOLLOW: a link put in
            // its place reads as a link, not as what it points at.
            let state = match std::fs::symlink_metadata(&p) {
                Err(e) => format!("absent ({})", e.kind()),
                Ok(m) => {
                    let t = m.file_type();
                    let what = if t.is_symlink() {
                        format!(
                            "link to {:?}",
                            std::fs::read_link(&p).map(|l| l.display().to_string())
                        )
                    } else if t.is_file() {
                        let bytes = std::fs::OpenOptions::new()
                            .read(true)
                            .custom_flags(libc::O_NOFOLLOW)
                            .open(&p)
                            .and_then(|mut f| {
                                let mut b = Vec::new();
                                std::io::Read::read_to_end(&mut f, &mut b).map(|_| b)
                            });
                        match bytes {
                            Ok(b) => {
                                format!("file of {} bytes, sha256 {}", b.len(), sha256_hex(&b))
                            }
                            Err(e) => format!("file not read ({})", e.kind()),
                        }
                    } else if t.is_dir() {
                        "directory".to_owned()
                    } else if t.is_socket() {
                        format!("socket, {}", accepting(&p))
                    } else {
                        format!("{t:?}")
                    };
                    format!(
                        "{what}, {}:{} mode {:o}",
                        m.uid(),
                        m.gid(),
                        m.mode() & 0o7777
                    )
                }
            };
            (p.display().to_string(), state)
        })
        .collect()
}

/// Whether the socket at `path` accepts a connection (closed at once):
/// tried for up to 5 s, so a socket being bound is not taken for a stale
/// one, which stays refused.
///
/// A connect proves only that something listens there: the listener's
/// process (`SO_PEERCRED` of the connection, which names the process that
/// called listen(2), whether or not it ever accepts) must be in the unit's
/// cgroup, or the socket is said to be another's: a replacement bound at
/// the path diverts admission from the service (review cr-1sa7l7
/// th-20fhb5). It must be the unit's main process itself (`MainPID`, read
/// from systemd; one that cannot be read is no match), not only a process
/// in its cgroup (th-2w9i5x). The PID is not part of what is said, since a
/// restart of the unit changes it.
fn accepting(path: &std::path::Path) -> String {
    use nix::sys::socket::{
        AddressFamily, SockFlag, SockType, UnixAddr, connect, getsockopt, socket, sockopt,
    };
    let end = std::time::Instant::now() + Duration::from_secs(5);
    let Ok(addr) = UnixAddr::new(path) else {
        return "not accepting (a path too long for a socket address)".to_owned();
    };
    // Nonblocking: a listener whose backlog is full answers EAGAIN at once
    // rather than holding connect(2) (review cr-1sa7l7 th-15jw1v).
    let fd = loop {
        let fd = match socket(
            AddressFamily::Unix,
            SockType::Stream,
            SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
            None,
        ) {
            Ok(fd) => fd,
            Err(e) => return format!("not checked (socket: {e})"),
        };
        match connect(std::os::fd::AsRawFd::as_raw_fd(&fd), &addr) {
            Ok(()) => break fd,
            Err(e) if std::time::Instant::now() >= end => {
                return format!("not accepting ({e})");
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let pid = match getsockopt(&fd, sockopt::PeerCredentials) {
        Ok(c) => c.pid(),
        Err(e) => return format!("accepting, its listener not known ({e})"),
    };
    // The unit's own cgroup, exactly, or one below it: a name that only
    // begins as the unit's is another's (review cr-1sa7l7 th-10sbnf).
    let unit_cg = String::from_utf8_lossy(
        &systemctl(&["show", "-p", "ControlGroup", "--value", UNIT]).stdout,
    )
    .trim()
    .to_owned();
    let peer_cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup"));
    let peer = peer_cg
        .as_deref()
        .ok()
        .and_then(|cg| cg.lines().find_map(|l| l.strip_prefix("0::")))
        .map(str::to_owned);
    let main_pid: Option<i32> =
        String::from_utf8_lossy(&systemctl(&["show", "-p", "MainPID", "--value", UNIT]).stdout)
            .trim()
            .parse()
            .ok()
            .filter(|p| *p > 0);
    match peer {
        Some(cg)
            if !unit_cg.is_empty() && (cg == unit_cg || cg.starts_with(&format!("{unit_cg}/"))) =>
        {
            if main_pid == Some(pid) {
                format!("accepting, listened on by {UNIT}")
            } else {
                format!(
                    "accepting, listened on by process {pid} in {UNIT}'s cgroup, not its main process ({main_pid:?})"
                )
            }
        }
        Some(cg) => {
            format!("accepting, listened on by process {pid} in {cg}, not {UNIT}'s ({unit_cg:?})")
        }
        None => format!(
            "accepting, listened on by process {pid}, whose cgroup cannot be read ({peer_cg:?})"
        ),
    }
}

/// `b`'s SHA-256, in hex.
fn sha256_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    sha2::Sha256::digest(b)
        .iter()
        .fold(String::new(), |mut h, x| {
            let _ = write!(h, "{x:02x}");
            h
        })
}

/// One case, with its teardown (bn-29eg): why it failed (none: it passed)
/// and what of the host it left unclean (none: the next case may run).
///
/// Every step of the harness's own is caught as the case is: a panic in it
/// (a command that cannot be run or times out, a configuration that cannot
/// be read) is this case's failure and leaves the host unclean, which stops
/// the run, never an abort before the report (review cr-1sa7l7 th-18d5ly,
/// th-343exh). A state that cannot be read before the case keeps it from
/// running.
///
/// Scope: the harness catches what a failing or buggy case leaves behind;
/// it does not defend against a case built to deceive the check. A case
/// runs as root and could defeat any check made from inside the same
/// guest; examples of what is out of scope are a listener put in a cgroup
/// named like the unit's (th-10sbnf), a listener with a full backlog left
/// to hang the probe (th-15jw1v), and a listener moved into the unit's own
/// cgroup (th-2w9i5x; the main-process check above closes that one, and
/// the next such variant is not pursued). The product's own handling of
/// a dangling link at the record is bn-3jo1.
fn run_case(case: Case) -> (Vec<String>, Vec<String>) {
    let before = match caught(host_state) {
        Ok(b) => b,
        Err(e) => {
            let left = format!(
                "the host's state could not be read before the case, which was not run ({e})"
            );
            return (vec![left.clone()], vec![left]);
        }
    };
    let outcome = caught(case);
    // Every case leaves the host clean for the next, whatever it did; that
    // it had to be made so is this case's failure, not the next's.
    let (forced, left) = caught(|| (force_clean(), unclean(&before))).unwrap_or_else(|e| {
        (
            vec![format!("panicked before it finished ({e})")],
            vec![format!(
                "the teardown did not finish, so the host is not known to be clean ({e})"
            )],
        )
    });
    let mut why: Vec<String> = outcome.err().into_iter().collect();
    if !forced.is_empty() {
        why.push(format!(
            "the case left the host unclean; its teardown {}",
            forced.join("; ")
        ));
    }
    if !left.is_empty() {
        why.push(format!(
            "its teardown could not make the host clean, so the run stops here: {}",
            left.join("; ")
        ));
    }
    (why, left)
}

/// Whether anything is at the pending-restore record's path, by lstat: a
/// link is an entry whether or not it leads anywhere (`Path::exists`
/// follows it, and reads a dangling one as nothing). An error other than
/// "not there" is said, and is not taken for either (review cr-1sa7l7
/// th-o0krl8).
fn record_entry() -> Result<bool, String> {
    let record = playpen::qualification::pending::RECORD;
    match std::fs::symlink_metadata(record) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("{record} cannot be read ({e})")),
    }
}

/// `f` run with its panic caught: its message, as a case's failure.
fn caught<T>(f: impl FnOnce() -> T) -> Result<T, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|e| {
        e.downcast_ref::<String>()
            .cloned()
            .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
            .unwrap_or_default()
    })
}

/// What of a case is left that the next case cannot begin with: a
/// pending-restore record, a qualification still running, the unit not
/// active (bn-29eg) or not thawed (th-1ca3e6), and any path of [`host_state`] not as it was when the
/// case began (`before`; th-1xw8oi).
fn unclean(before: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let now = host_state();
    for (path, was) in before {
        match now.iter().find(|(p, _)| p == path) {
            Some((_, is)) if is == was => {}
            Some((_, is)) => out.push(format!("{path} was {was}, is {is}")),
            None => out.push(format!("{path} was {was}, is no longer listed")),
        }
    }
    for (path, is) in &now {
        if !before.iter().any(|(p, _)| p == path) {
            out.push(format!("{path} was not there, is {is}"));
        }
    }
    match record_entry() {
        Ok(false) => {}
        Ok(true) => out.push(format!(
            "{} is there",
            playpen::qualification::pending::RECORD
        )),
        Err(e) => out.push(e),
    }
    for (pid, cmd) in qualifications() {
        out.push(format!("a qualification still runs: pid {pid} [{cmd}]"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        out.push(format!("{UNIT} is not active"));
    }
    if let Err(e) = unit_thawed() {
        out.push(e);
    }
    out
}

/// Whether the unit's cgroup is thawed: `cgroup.freeze` 0 and `frozen 0` in
/// `cgroup.events`. An active unit left frozen cannot serve admission, and
/// no restore thaws it once the record is gone (review cr-1sa7l7
/// th-1ca3e6). A `ControlGroup` that systemd does not give, or a value that
/// cannot be read or is not 0 or 1, is said, and is not taken for thawed.
fn unit_thawed() -> Result<(), String> {
    let rel = String::from_utf8_lossy(
        &systemctl(&["show", "-p", "ControlGroup", "--value", UNIT]).stdout,
    )
    .trim()
    .to_owned();
    if !rel.starts_with('/') {
        return Err(format!(
            "{UNIT}'s cgroup is not known (ControlGroup {rel:?})"
        ));
    }
    let dir = format!("/sys/fs/cgroup{rel}");
    let freeze = std::fs::read_to_string(format!("{dir}/cgroup.freeze"))
        .map_err(|e| format!("{dir}/cgroup.freeze cannot be read ({e})"))?;
    let events = std::fs::read_to_string(format!("{dir}/cgroup.events"))
        .map_err(|e| format!("{dir}/cgroup.events cannot be read ({e})"))?;
    let freeze = freeze.trim();
    let frozen = events.lines().find_map(|l| l.strip_prefix("frozen "));
    match (freeze, frozen) {
        ("0", Some("0")) => Ok(()),
        ("0" | "1", Some("0" | "1")) => Err(format!(
            "{UNIT} is frozen: {dir} cgroup.freeze {freeze}, frozen {}",
            frozen.unwrap_or_default()
        )),
        _ => Err(format!(
            "{dir}'s freezer state is not known (cgroup.freeze {freeze:?}, frozen {frozen:?})"
        )),
    }
}

/// The `playpen … qualify` processes that are not a restore: a case that
/// panicked before it killed the qualify it started leaves it running (a
/// dropped `Child` is not killed). Their PIDs and command lines.
fn qualifications() -> Vec<(i32, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(cmd) = std::fs::read(e.path().join("cmdline")) else {
            continue;
        };
        let args: Vec<String> = cmd
            .split(|b| *b == 0)
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        if args.first().is_some_and(|a| a == BIN)
            && args.iter().any(|a| a == "qualify")
            && !args.iter().any(|a| a == "--restore")
        {
            out.push((pid, args.join(" ").trim().to_owned()));
        }
    }
    out
}

/// A case's teardown (bn-29eg): a qualification the case left running
/// killed; with a record there, the unit stopped and the restore run; the
/// unit started if it is not active. What it had to do, one line each
/// (none: the case left the host clean). The record and its list are never
/// removed here: one the restore keeps is the only state to recover the
/// host from, so the run stops on it instead (review cr-1sa7l7 th-3rqqdg).
/// Nothing in it panics: a unit that does not start is said (th-qdiwv8).
fn force_clean() -> Vec<String> {
    use playpen::qualification::pending::{RECORD, RESTORE_COMMAND};
    let mut did = Vec::new();
    for (pid, cmd) in qualifications() {
        // SAFETY: kill(2) with a PID read from /proc; no memory is passed.
        let r = unsafe { libc::kill(pid, libc::SIGKILL) };
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while std::path::Path::new(&format!("/proc/{pid}/cmdline")).exists()
            && std::time::Instant::now() < end
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        did.push(format!(
            "killed a qualification the case left running: pid {pid} [{cmd}] (kill {r})"
        ));
    }
    // Any entry there, a link that leads nowhere too, is restored from
    // (review cr-1sa7l7 th-o0krl8); one the restore does not end keeps the
    // host unclean and is left for recovery by hand.
    if record_entry() != Ok(false) {
        let _ = systemctl(&["stop", UNIT]);
        let (code, said) = playpen(&["qualify", "--profile", "observed-native", "--restore"]);
        did.push(format!(
            "found {RECORD} and ran `{RESTORE_COMMAND}` with {UNIT} stopped (exit {code}: {})",
            said.trim().replace('\n', " | ")
        ));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        let _ = systemctl(&["reset-failed", UNIT]);
        let start = systemctl(&["start", UNIT]);
        let end = std::time::Instant::now() + Duration::from_secs(60);
        let mut active = false;
        while !active && std::time::Instant::now() < end {
            active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
            if !active {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        did.push(if active {
            format!("started {UNIT}, which was not active")
        } else {
            format!(
                "could not start {UNIT} ({:?}: {})",
                start.status,
                String::from_utf8_lossy(&start.stderr).trim()
            )
        });
    }
    did
}

fn as_found(config: &[u8]) {
    assert_eq!(
        std::fs::read(playpen::observer::service::CONFIG).expect("the configuration"),
        config,
        "the configuration was not put back"
    );
    assert!(
        systemctl(&["is-active", "--quiet", UNIT]).status.success(),
        "{UNIT} was left stopped"
    );
    let left = playpen::qualification::pending::prefixed();
    assert!(left.is_empty(), "left: {left:?}");
}

/// The suite and its case killed with SIGKILL while the case has the unit
/// stopped and the configuration rewritten, so nothing of the suite's
/// puts them back: qualify, which outlives the suite, puts back what
/// differs from its pending-restore record, fails the case saying what it
/// put back, and removes the record (independent review F4).
fn suite_killed() {
    // Entries with the suite's names that were there before qualify: never
    // removed or killed in (review cr-cfym68, round 7).
    let foreign_dir = "/run/observed-qualify.foreign";
    // A file at the suite's old last-start name (review cr-cfym68, round 8).
    let foreign_file = "/run/observed-qualify.last-start";
    std::fs::write(foreign_file, "foreign").expect("the foreign file");
    let foreign_cg = "/sys/fs/cgroup/observed-qualify.foreign";
    let _ = std::fs::create_dir(foreign_dir);
    let _ = std::fs::create_dir(foreign_cg);
    let procs = format!("{foreign_cg}/cgroup.procs");
    // SAFETY: pre_exec writes one file.
    let mut sleeper = unsafe {
        Command::new("/usr/bin/sleep")
            .arg("3600")
            .pre_exec(move || std::fs::write(&procs, std::process::id().to_string()))
            .spawn()
            .expect("a process in the foreign cgroup")
    };
    let (config, ended) = killed_mid_case("suite-killed", false);
    let alive = sleeper.try_wait().expect("try_wait").is_none();
    let kept =
        std::path::Path::new(foreign_dir).is_dir() && std::path::Path::new(foreign_cg).is_dir();
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    let _ = std::fs::remove_dir(foreign_cg);
    let _ = std::fs::remove_dir(foreign_dir);
    let file_kept = std::fs::read_to_string(foreign_file).ok();
    let _ = std::fs::remove_file(foreign_file);
    assert_eq!(
        file_kept.as_deref(),
        Some("foreign"),
        "qualify wrote or removed a file it did not make"
    );
    assert!(
        alive,
        "qualify killed a process in a cgroup it did not make"
    );
    assert!(kept, "qualify removed an entry it did not make");
    let (code, v) = ended.expect("qualify's output");
    assert_eq!(code, 1);
    let case = "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release";
    assert_eq!(case_status(&v, case), ["failed"]);
    let detail = row(&v, "ADM-01-observed-host")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == case)
        .map_or_else(String::new, |r| r["detail"].to_string());
    for said in [
        "qualify put back after the suite's process",
        // The suite's own cgroup, which the killed suite did not remove.
        "ended and removed /sys/fs/cgroup/observed-qualify.",
        "put back /etc/playpen/observer.conf",
        "started playpen-observer.service",
    ] {
        assert!(
            detail.contains(said),
            "the detail does not say {said:?}: {detail}"
        );
    }
    assert!(
        !std::path::Path::new(playpen::qualification::pending::RECORD).exists(),
        "the record was kept"
    );
    as_found(&config);
}

/// An upgrade install holds the qualification lock while it changes the
/// host: with the install stopped (`SIGSTOP`) in a `systemctl` it runs, a
/// qualify is refused by the lock and only the install has the lock file
/// open; once it returns no process has. The restart it leaves queued
/// (`--no-block`) is waited for only while systemd still has it in
/// progress, never for a start nobody issued (review cr-cfym68, round 8;
/// uninstall takes the same lock the same way).
fn install_holds_the_lock() {
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let op = OPERATOR.to_string();
    let mut install = Command::new(BIN)
        .args(["observer", "install", "--operator", &op])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("playpen observer install");
    let parent = install.id().to_string();
    let pid = i32::try_from(install.id()).expect("a PID");
    let (in_systemctl, lock, during) = in_its_systemctl(&mut install);
    let out = Command::new(BIN)
        .args([
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            TESTS,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("playpen qualify");
    // SAFETY: a signal to this process's own child.
    unsafe { libc::kill(pid, libc::SIGCONT) };
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    show(&format!(
        "qualify while the install is stopped in its systemctl: {:?}: {said}",
        out.status
    ));
    let done = install.wait_with_output().expect("the install");
    show(&format!(
        "install: {:?}: {}{}",
        done.status,
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    ));
    // Once install has returned no process holds the lock file open: the
    // lock is not inherited by systemctl or by the service it started
    // (`/proc/locks` names only the process that took it). Install removed
    // the file (bn-1nvn), so it is looked for by its device and inode.
    let holders = lock.map_or_else(Vec::new, holding);
    show(&format!(
        "after install returned, the lock file is open in: {holders:?}"
    ));
    settle_unit();
    assert!(in_systemctl, "the install ran no systemctl to stop it in");
    // The scan's positive control: it found the install's own descriptor.
    assert!(
        during.iter().any(|h| h.starts_with(&format!("{parent} "))),
        "the scan did not find the lock open in the install ({parent}): {during:?}"
    );
    // Not inherited by the install's systemctl.
    assert!(
        during.iter().all(|h| h.starts_with(&format!("{parent} "))),
        "the lock file is open in another process than the install: {during:?}"
    );
    assert!(
        holders.is_empty(),
        "the lock file is still open in {holders:?}"
    );
    assert!(!out.status.success(), "{said}");
    assert!(
        // bn-1uni: every holder named, the install among them.
        said.contains("`playpen observer install` or `uninstall` is running"),
        "{said}"
    );
    assert!(done.status.success(), "the install failed");
    assert!(
        !std::path::Path::new(playpen::qualification::pending::RECORD).exists(),
        "a qualification made a record during the install"
    );
    as_found(&config);
}

/// The unit's `ActiveState`, `SubState` and `Job` (empty when none).
fn unit_now() -> (String, String, String) {
    let out = systemctl(&[
        "show",
        "-p",
        "ActiveState",
        "-p",
        "SubState",
        "-p",
        "Job",
        UNIT,
    ]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    (field("ActiveState="), field("SubState="), field("Job="))
}

/// Waits, up to 60 s, only while systemd has a start, stop or restart of
/// the unit in progress: a queued job, or the unit activating,
/// deactivating or reloading. A unit settled in any other state is not
/// waited for. Every state seen first and last is shown.
fn settle_unit() {
    let mut now = unit_now();
    show(&format!("the unit when install returned: {now:?}"));
    for _ in 0..600 {
        let (active, _, job) = &now;
        let in_progress = !job.is_empty()
            || matches!(active.as_str(), "activating" | "deactivating" | "reloading");
        if !in_progress {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        now = unit_now();
    }
    show(&format!("the unit settled (or the wait ended): {now:?}"));
}

/// Waits until `install` has a child `systemctl` (it is changing the
/// host) and stops `install` there (`SIGSTOP`; the caller continues it);
/// whether it got one, the lock file's device and inode, and the processes
/// with it open then.
fn in_its_systemctl(install: &mut std::process::Child) -> (bool, Option<(u64, u64)>, Vec<String>) {
    use std::os::unix::fs::MetadataExt as _;
    let parent = install.id().to_string();
    let pid = i32::try_from(install.id()).expect("a PID");
    for _ in 0..15_000 {
        let child = std::fs::read_dir("/proc")
            .expect("/proc")
            .flatten()
            .find(|e| {
                let stat = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
                let after = stat.rsplit_once(") ").map_or("", |(_, a)| a);
                stat.contains("(systemctl)") && after.split(' ').nth(1) == Some(parent.as_str())
            });
        if let Some(c) = &child {
            // SAFETY: a signal to this process's own child.
            unsafe { libc::kill(pid, libc::SIGSTOP) };
            let cmd = std::fs::read(c.path().join("cmdline")).unwrap_or_default();
            let m =
                std::fs::metadata(playpen::qualification::pending::LOCK).expect("the lock file");
            let lock = (m.dev(), m.ino());
            let during = holding(lock);
            show(&format!(
                "install {parent} stopped in its child {:?}; the lock file is open in: {during:?}; /proc/locks:\n{}",
                String::from_utf8_lossy(&cmd).replace('\0', " "),
                std::fs::read_to_string("/proc/locks").unwrap_or_default()
            ));
            return (true, Some(lock), during);
        }
        if install.try_wait().expect("try_wait").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    (false, None, Vec::new())
}

/// Every `/proc/PID/fd/N` that refers to the file of this device and
/// inode, as `PID (comm) fd N`.
fn holding(want: (u64, u64)) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = Vec::new();
    for p in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let pid = p.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        for fd in std::fs::read_dir(p.path().join("fd"))
            .into_iter()
            .flatten()
            .flatten()
        {
            if std::fs::metadata(fd.path()).is_ok_and(|m| (m.dev(), m.ino()) == want) {
                let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                out.push(format!(
                    "{pid} ({}) fd {}",
                    comm.trim(),
                    fd.file_name().to_string_lossy()
                ));
            }
        }
    }
    out
}

/// As [`suite_killed`], with qualify killed too: nothing puts the host
/// back, and the durable record says so. `playpen observer status` reports
/// it, and qualify and `playpen observer install` refuse, each naming the
/// restore command; that command puts the host back as found and removes
/// the record, after which status reports none (independent review F4).
fn qualify_killed() {
    use playpen::qualification::pending::{RECORD, RESTORE_COMMAND};
    let (config, _) = killed_mid_case("qualify-killed", true);
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    assert_ne!(
        std::fs::read(playpen::observer::service::CONFIG).expect("the configuration"),
        config,
        "the configuration was put back with no one to do it"
    );
    let run = |args: &[&str]| {
        let out = Command::new(BIN)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("playpen");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        show(&format!("playpen {args:?}: {:?}: {said}", out.status));
        (out.status.code().unwrap_or(-1), said)
    };
    let (code, said) = run(&["observer", "status"]);
    assert_eq!(code, 1, "{said}");
    assert!(said.contains(RESTORE_COMMAND), "{said}");
    let (code, said) = run(&[
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--tests",
        TESTS,
    ]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("pending-restore") && said.contains(RESTORE_COMMAND),
        "{said}"
    );
    let op = OPERATOR.to_string();
    let (code, said) = run(&["observer", "install", "--operator", &op]);
    assert_ne!(code, 0, "{said}");
    assert!(said.contains(RESTORE_COMMAND), "{said}");
    // An entry with the suite's name made after the record, not listed:
    // the restore leaves it, says so and keeps the record (review
    // cr-cfym68, round 7); removed by hand, the restore completes.
    let stray = "/run/observed-qualify.stray";
    std::fs::create_dir(stray).expect("the stray entry");
    let (code, said) = run(&["qualify", "--profile", "observed-native", "--restore"]);
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains(stray) && said.contains("left alone"),
        "{said}"
    );
    assert!(
        std::path::Path::new(stray).is_dir(),
        "the restore removed {stray}"
    );
    assert!(
        std::path::Path::new(RECORD).exists(),
        "the record was not kept"
    );
    // That restore put back what was listed and changed.
    assert!(
        said.contains("put back /etc/playpen/observer.conf"),
        "{said}"
    );
    std::fs::remove_dir(stray).expect("remove the stray entry");
    let (code, said) = run(&["qualify", "--profile", "observed-native", "--restore"]);
    assert_eq!(code, 0, "{said}");
    assert!(said.contains("removed"), "{said}");
    as_found(&config);
    assert!(
        !std::path::Path::new(RECORD).exists(),
        "the record was kept"
    );
    let (code, said) = run(&["observer", "status"]);
    assert_eq!(code, 0, "{said}");
}

/// `playpen ARGS`, stdin closed: its exit code and what it printed, shown.
fn playpen(args: &[&str]) -> (i32, String) {
    let out = Command::new(BIN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("playpen");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    show(&format!("playpen {args:?}: {:?}: {said}", out.status));
    (out.status.code().unwrap_or(-1), said)
}

/// `playpen ARGS` in a mount namespace of its own where
/// `/usr/bin/systemctl` is a script that fails, as when systemd's bus is
/// down: its exit code and what it printed, shown.
fn without_systemctl(args: &[&str]) -> (i32, String) {
    with_systemctl(
        "#!/usr/bin/bash\necho 'Failed to connect to bus: the test' >&2\nexit 1\n",
        args,
    )
}

/// Where [`show_fails_once`]'s script counts the `show` calls.
const SHOW_COUNT: &str = "/usr/local/libexec/qualify-show-count";

/// `playpen ARGS` with a `systemctl` that fails only its `n`th `show` call
/// (as a transient bus error would) and is otherwise the real one: its
/// exit code, what it printed, and how many `show` calls it saw.
fn show_fails_once(n: u32, args: &[&str]) -> (i32, String, u32) {
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let _ = std::fs::remove_file(SHOW_COUNT);
    let (code, said) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\nif [ \"$1\" = show ]; then\n  n=0\n  [ -e {SHOW_COUNT} ] && read -r n < {SHOW_COUNT}\n  n=$((n + 1))\n  echo \"$n\" > {SHOW_COUNT}\n  if [ \"$n\" = {n} ]; then echo 'Failed to connect to bus: the test' >&2; exit 1; fi\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        args,
    );
    let seen = std::fs::read_to_string(SHOW_COUNT)
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0);
    (code, said, seen)
}

/// `playpen ARGS` with a `systemctl` whose `start` fails without reaching
/// systemd (as with its bus down) and which is otherwise the real one: its
/// exit code and what it printed.
fn start_fails(args: &[&str]) -> (i32, String) {
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    with_systemctl(
        &format!(
            "#!/usr/bin/bash\nif [ \"$1\" = start ]; then echo 'Failed to connect to bus: the test' >&2; exit 1; fi\nexec -a systemctl {real} \"$@\"\n"
        ),
        args,
    )
}

/// `playpen ARGS` with a `systemctl` whose `start` fails without reaching
/// systemd and whose second `show` (the restore's read before its start)
/// exits 0 without its `InactiveExitTimestampMonotonic` line; otherwise
/// the real one (review cr-1qsxld th-2rjclv): its exit code and what it
/// printed, and how many `show` calls it saw.
fn start_fails_unstamped(args: &[&str]) -> (i32, String, u32) {
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let _ = std::fs::remove_file(SHOW_COUNT);
    let (code, said) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\nif [ \"$1\" = start ]; then echo 'Failed to connect to bus: the test' >&2; exit 1; fi\nif [ \"$1\" = show ]; then\n  n=0\n  [ -e {SHOW_COUNT} ] && read -r n < {SHOW_COUNT}\n  n=$((n + 1))\n  echo \"$n\" > {SHOW_COUNT}\n  if [ \"$n\" = 2 ]; then\n    (exec -a systemctl {real} \"$@\") | while IFS= read -r l; do case $l in InactiveExitTimestampMonotonic=*) ;; *) printf '%s\\n' \"$l\" ;; esac; done\n    exit \"${{PIPESTATUS[0]}}\"\n  fi\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        args,
    );
    let seen = std::fs::read_to_string(SHOW_COUNT)
        .ok()
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0);
    (code, said, seen)
}

/// `playpen ARGS` in a mount namespace of its own where
/// `/usr/bin/systemctl` is the script `body`: its exit code and what it
/// printed, shown.
fn with_systemctl(body: &str, args: &[&str]) -> (i32, String) {
    let script = "/usr/local/libexec/qualify-test-systemctl";
    write(script, body);
    std::fs::set_permissions(script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let src = std::ffi::CString::new(script).expect("path");
    // SAFETY: pre_exec runs unshare and mount with NUL-terminated strings
    // made before the fork.
    let out = unsafe {
        Command::new(BIN)
            .args(args)
            .stdin(Stdio::null())
            .pre_exec(move || {
                if libc::unshare(libc::CLONE_NEWNS) != 0
                    || libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) != 0
                    || libc::mount(
                        src.as_ptr(),
                        c"/usr/bin/systemctl".as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            })
            .output()
    }
    .expect("playpen without systemctl");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    show(&format!(
        "with systemctl failing, playpen {args:?}: {:?}: {said}",
        out.status
    ));
    (out.status.code().unwrap_or(-1), said)
}

/// Qualify and its suite killed while the obs07 case has the unit's
/// cgroup frozen (the suite's test-only hang after its freeze), so
/// nothing of the suite's thaws it: the restore does, and then removes
/// the record (independent review V3 of bn-2rlo; bn-3fmi).
fn qualify_killed_frozen() {
    use playpen::qualification::pending::RECORD;
    let (config, _) = killed_in(
        "qualify-killed-frozen",
        "obs07_a_ring_overflow_while_the_service_is_frozen_reads_incomplete",
        "OBSERVED_QUALIFY_PLANT_HANG_FROZEN=1",
        &unit_frozen,
        true,
    );
    let frozen = unit_frozen();
    let kept = std::path::Path::new(RECORD).exists();
    // First with systemctl failing (as with its bus down): the unit's state
    // is not known, so the restore keeps the record and leaves the unit as
    // it is (review cr-1qsxld th-18h0z0).
    let (blind_code, blind_said) = without_systemctl(&[
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--restore",
    ]);
    let blind_kept = std::path::Path::new(RECORD).exists();
    let blind_frozen = unit_frozen();
    let (code, said) = playpen(&["qualify", "--profile", "observed-native", "--restore"]);
    let thawed = !unit_frozen();
    let removed = !std::path::Path::new(RECORD).exists();
    if !thawed {
        // Leave the guest usable for the cases after this one.
        let rel = String::from_utf8_lossy(
            &systemctl(&["show", "-p", "ControlGroup", "--value", UNIT]).stdout,
        )
        .trim()
        .to_owned();
        let _ = std::fs::write(format!("/sys/fs/cgroup{rel}/cgroup.freeze"), "0");
    }
    assert!(frozen, "the unit was not left frozen by the killed suite");
    assert!(kept, "no record after qualify was killed");
    assert_eq!(blind_code, 1, "{blind_said}");
    assert!(
        blind_said.contains("\"record\":\"kept\"") && blind_said.contains("could not be read"),
        "{blind_said}"
    );
    assert!(
        blind_kept,
        "the restore removed the record with the unit's state unknown: {blind_said}"
    );
    assert!(
        blind_frozen,
        "the restore with systemctl failing changed the unit's freeze: {blind_said}"
    );
    assert_eq!(code, 0, "{said}");
    assert!(
        said.contains(&format!("put back {UNIT}'s cgroup.freeze 0")),
        "{said}"
    );
    assert!(thawed, "the restore left {UNIT} frozen: {said}");
    assert!(removed, "the record was kept: {said}");
    as_found(&config);
}

/// Qualify and its suite killed with the unit stopped and the
/// configuration rewritten; then a restore whose second `systemctl show`
/// (the one that decides the start) fails once, as a transient bus error
/// would, so it does not try the start, and whose later reads succeed and
/// say the unit is inactive: the record is kept, since systemd ran no
/// start of the unit (review cr-1qsxld th-3qctbt); before it, a restore
/// whose `systemctl start` alone fails without reaching systemd keeps it
/// too (th-13smje); the next plain restore starts the unit and removes
/// the record.
fn qualify_killed_show_fails_once() {
    use playpen::qualification::pending::RECORD;
    let (config, _) = killed_mid_case("qualify-killed-show-once", true);
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    let json_restore = [
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--restore",
    ];
    // The start alone failing before it reaches systemd, the reads after it
    // succeeding (review cr-1qsxld th-13smje).
    let (start_code, start_said) = start_fails(&json_restore);
    let start_kept = std::path::Path::new(RECORD).exists();
    let start_active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    // The same with the read before the start giving no timestamp (review
    // cr-1qsxld th-2rjclv).
    let (stamp_code, stamp_said, stamp_seen) = start_fails_unstamped(&json_restore);
    let stamp_kept = std::path::Path::new(RECORD).exists();
    let stamp_active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let (code, said, seen) = show_fails_once(
        2,
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--restore",
        ],
    );
    let kept = std::path::Path::new(RECORD).exists();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let (again, again_said) = playpen(&["qualify", "--profile", "observed-native", "--restore"]);
    assert_eq!(start_code, 1, "{start_said}");
    assert!(
        start_said.contains("\"record\":\"kept\"")
            && start_said.contains("no sign that systemd ran or answered a start"),
        "{start_said}"
    );
    assert!(
        start_kept,
        "the restore removed the record with its start not reaching systemd: {start_said}"
    );
    assert!(
        !start_active,
        "the unit was started with systemctl start failing"
    );
    assert!(
        stamp_seen >= 3,
        "the unstamped restore made {stamp_seen} show calls: {stamp_said}"
    );
    assert_eq!(stamp_code, 1, "{stamp_said}");
    assert!(
        stamp_said.contains("\"record\":\"kept\"")
            && stamp_said.contains("no sign that systemd ran or answered a start"),
        "{stamp_said}"
    );
    assert!(
        stamp_kept,
        "the restore removed the record with no timestamp before its failed start: {stamp_said}"
    );
    assert!(
        !stamp_active,
        "the unit was started with systemctl start failing"
    );
    assert!(
        seen >= 3,
        "the restore made {seen} show calls, not 3 or more: {said}"
    );
    assert!(
        !active,
        "the unit was started with the start decision's read failing"
    );
    assert_eq!(code, 1, "{said}");
    assert!(
        said.contains("\"record\":\"kept\"")
            && said.contains("no sign that systemd ran or answered a start"),
        "{said}"
    );
    assert!(
        kept,
        "the restore removed the record with no start tried: {said}"
    );
    assert_eq!(again, 0, "{again_said}");
    assert!(
        again_said.contains(&format!("started {UNIT}")),
        "{again_said}"
    );
    assert!(!std::path::Path::new(RECORD).exists(), "{again_said}");
    as_found(&config);
}

/// Where the operator's drop-in that keeps the unit from starting goes.
/// Removes a drop-in a case made, then its directory if that is left
/// empty: the cases make the directory, and a case leaves the host as it
/// found it (review cr-1sa7l7 th-1xw8oi).
fn remove_dropin(path: &str) {
    let _ = std::fs::remove_file(path);
    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = std::fs::remove_dir(dir);
    }
}

const BROKEN_DROPIN: &str = "/etc/systemd/system/playpen-observer.service.d/zz-bn-3fmi.conf";

/// Qualify and its suite killed with the unit stopped and the
/// configuration rewritten, and then the unit made unable to start (a
/// drop-in of the operator's whose `ExecStartPre` fails), as a broken
/// configuration, binary or kernel would: the restore puts back all that
/// qualify changed, says the unit did not start and how to start it,
/// removes the record and exits 1; `observer install` and `uninstall` are
/// then not refused for the record, so the operator's tools to fix the
/// service work (independent review V2 of bn-2rlo; bn-3fmi). Before, the
/// restore kept the record for the stopped unit, and install and
/// uninstall stayed refused naming only the restore.
fn qualify_killed_no_start() {
    use playpen::qualification::pending::RECORD;
    let (config, _) = killed_mid_case("qualify-killed-no-start", true);
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    std::fs::create_dir_all(
        std::path::Path::new(BROKEN_DROPIN)
            .parent()
            .expect("a parent"),
    )
    .expect("mkdir the drop-in directory");
    write(
        BROKEN_DROPIN,
        "[Service]\nExecStartPre=/usr/bin/bash -c \"exit 1\"\n",
    );
    let reload = systemctl(&["daemon-reload"]);
    assert!(reload.status.success(), "daemon-reload");
    let (restore, restored) = playpen(&[
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--restore",
    ]);
    let record_after = std::path::Path::new(RECORD).exists();
    let config_after = std::fs::read(playpen::observer::service::CONFIG).ok();
    let left = playpen::qualification::pending::prefixed();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let (status_code, status) = playpen(&["observer", "status"]);
    let op = OPERATOR.to_string();
    let (install_code, installed) = playpen(&["observer", "install", "--operator", &op]);
    let (uninstall_code, uninstalled) = playpen(&["observer", "uninstall"]);
    // The operator's fix: the drop-in removed, the service installed again.
    remove_dropin(BROKEN_DROPIN);
    let _ = systemctl(&["daemon-reload"]);
    let gate = |said: &str| {
        said.contains("did not finish")
            || said.contains(playpen::qualification::pending::RESTORE_COMMAND)
    };
    if !record_after {
        install();
    }
    assert_eq!(restore, 1, "{restored}");
    let v: Value = serde_json::from_str(restored.lines().next().unwrap_or_default())
        .unwrap_or_else(|e| panic!("the restore's JSON: {e}: {restored}"));
    let said = v["said"].as_str().unwrap_or_default();
    assert_eq!(v["record"], "removed", "{restored}");
    assert!(!record_after, "the record was kept: {restored}");
    assert!(!active, "the unit started with the drop-in");
    for want in [
        "put back /etc/playpen/observer.conf",
        "did not start",
        "systemctl start playpen-observer.service",
        &format!("removed {RECORD}"),
    ] {
        assert!(
            said.contains(want),
            "the restore does not say {want:?}: {said}"
        );
    }
    assert_eq!(
        config_after.as_deref(),
        Some(&config[..]),
        "the configuration was not put back"
    );
    assert!(left.is_empty(), "left: {left:?}");
    assert_eq!(status_code, 0, "status still reports the record: {status}");
    assert!(
        status.contains("no pending-restore record"),
        "status still reports the record: {status}"
    );
    assert!(
        !gate(&installed),
        "install refused for the record: {installed}"
    );
    assert!(
        !gate(&uninstalled),
        "uninstall refused for the record: {uninstalled}"
    );
    show(&format!(
        "install with the drop-in exited {install_code}; uninstall exited {uninstall_code}"
    ));
    assert_eq!(uninstall_code, 0, "{uninstalled}");
    as_found(&config);
}

/// One case's launches mark another build of the suite than qualify's (the
/// suite's test-only knob), as a suite built from other sources would:
/// the case passes, but is not counted (independent review F6).
fn other_build() {
    let case = "exec_of_a_granted_image_is_journaled_and_clean";
    let dir = wrapper(
        "other-build",
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_TEST_SUITE_BUILD=0123456789abcdef0123456789abcdef; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    let detail = row(&v, "FAMILY-exec")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == case)
        .map_or_else(String::new, |r| r["detail"].to_string());
    assert!(
        detail.contains("a suite built from other sources"),
        "the case was not refused for its build: {detail}"
    );
    assert_eq!(case_status(&v, case), ["unverified"], "{detail}");
}

/// The suite reads what each launch ran only well after the launch (the
/// suite's test-only knob, 1.5 s), when a refused launcher has long
/// ended: the refused cases, one of them with two launches, still pass
/// and count, since what ran is read from the descriptor the launch
/// executed, not from the launcher (bn-3ap1: at 376fefc8 a launcher
/// refused before it was read left its case with no line naming what
/// ran, and its row unverified, in 1 of 3 runs of the qualify row).
fn read_late() {
    let cases = [
        "adm01_a_service_uid_in_the_operator_s_subordinate_range_is_refused_before_release",
        "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release",
        // Refused, then run with the service back: two launches.
        "adm01_without_the_running_service_a_run_is_refused_before_release",
    ];
    let dir = wrapper(
        "read-late",
        &cases,
        "export OBSERVED_QUALIFY_TEST_READ_LATE_MS=1500\nexec \"$SUITE\" \"$@\"",
    );
    let (_, v) = qualify(BIN, &dir);
    assert_eq!(
        v["selection_check"]["status"], "passed",
        "{}",
        v["selection_check"]
    );
    for case in cases {
        let detail = v["rows"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|r| r["results"].as_array().into_iter().flatten())
            .find(|r| r["test"] == case)
            .map_or_else(String::new, |r| r["detail"].to_string());
        assert_eq!(case_status(&v, case), ["passed"], "{case}: {detail}");
        assert!(
            detail.contains(" late=1500ms playpen="),
            "{case}: the knob did not act: {detail}"
        );
    }
    let two = row(&v, "ADM-01-observed")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == cases[2])
        .map_or_else(String::new, |r| r["detail"].to_string());
    assert!(
        two.contains("launch ran: n=1 ") && two.contains("launch ran: n=2 "),
        "the two-launch case did not mark both: {two}"
    );
}

/// The held-file write case's launcher stops before it enrolls and is
/// killed, and another launcher of the operator's, which the case did not
/// start, runs the case's command with the held file as its standard
/// input (the suite's test-only knob): the one run that opens in the
/// launch's window writes the held file and reads `violated`. The case
/// fails: its run must have been enrolled by its own launcher, which the
/// service's `ADMIT` line names by pidfs inode (independent review F3).
fn foreign_run() {
    let case = "content_write_to_a_held_read_only_file_is_a_violation";
    let dir = wrapper(
        "foreign-run",
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_TEST_FOREIGN_RUN=1; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    let detail = v["rows"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|r| r["results"].as_array().into_iter().flatten())
        .find(|r| r["test"] == case)
        .map_or_else(String::new, |r| r["detail"].to_string());
    assert_eq!(case_status(&v, case), ["failed"], "{detail}");
    assert!(
        detail.contains("another launcher runs the command"),
        "the plant did not run: {detail}"
    );
    assert!(
        detail.contains("not the case's launcher"),
        "the case did not fail on whose run it is: {detail}"
    );
}

/// The operator-written-configuration case's launch is refused for
/// another reason, an option playpen does not know (the suite's
/// test-only knob), and once the launcher has exited a process of the
/// operator's rewrites its report to say playpen refused because the
/// configuration is "not root" (the suite's test-only forger). The case
/// fails: the reason it judges is the launcher's standard error, a file
/// of root's (review cr-cfym68).
fn forged_refusal() {
    let case = "adm01_an_operator_written_configuration_is_refused_before_release";
    let dir = wrapper(
        "forged-refusal",
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_TEST_REFUSE_OTHER=1 OBSERVED_QUALIFY_TEST_FORGE_MESSAGE='not root'; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    let detail = row(&v, "ADM-01-observed")["results"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|r| r["test"] == case)
        .map_or_else(String::new, |r| r["detail"].to_string());
    assert!(
        detail.contains("forged "),
        "the report was not forged: {detail}"
    );
    assert!(
        detail.contains("the refusal does not say"),
        "the case did not fail on its reason: {detail}"
    );
    assert_eq!(case_status(&v, case), ["failed"], "{detail}");
}

/// A process of the operator's that holds a case's output (the suite's
/// test-only injector, a child of the case run as the operator) writes
/// lines qualify reads as evidence into it: the selection's lines naming
/// the installed playpen, while the selection case marks another file
/// (test-only); and `ASSERTED call=sendfile from a file`, while the case
/// that asserts it does not mark it (test-only). Neither is read: the
/// case's output is quoted, and only its own marks count (bn-2rlo's
/// input sweep).
fn injected_marks() {
    use std::os::unix::fs::MetadataExt as _;
    let meta = std::fs::metadata(BIN).expect("the installed playpen");
    let lines = format!(
        "playpen that ran: {BIN}\\nplaypen inode that ran: {}:{}",
        meta.dev(),
        meta.ino()
    );
    let dir = wrapper(
        "inject-selection",
        &[],
        &format!(
            "if [ \"${{@: -1}}\" = {SELECTION} ]; then export OBSERVED_QUALIFY_TEST_SELECTION_WRONG=1 OBSERVED_QUALIFY_TEST_INJECT='{lines}'; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    let sel = &v["selection_check"];
    assert_eq!(
        sel["status"], "failed",
        "the injected lines were read: {sel}"
    );
    assert!(
        sel["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("/nonexistent/playpen"),
        "the selection did not fail on its own marks: {sel}"
    );
    let reads = [
        "read_of_a_held_write_only_file_is_a_violation",
        "read_pread_of_a_held_write_only_file_is_a_violation",
        "read_readv_of_a_held_write_only_file_is_a_violation",
        "read_preadv2_of_a_held_write_only_file_is_a_violation",
        "read_splice_from_a_held_write_only_file_is_a_violation",
        "read_sendfile_from_a_held_write_only_file_is_a_violation",
        "read_copy_file_range_from_a_held_write_only_file_is_a_violation",
    ];
    let sendfile = reads[5];
    let dir = wrapper(
        "inject-asserted",
        &reads,
        &format!(
            "if [ \"${{@: -1}}\" = {sendfile} ]; then export OBSERVED_QUALIFY_TEST_SKIP_ASSERT='sendfile from a file' OBSERVED_QUALIFY_TEST_INJECT='ASSERTED call=sendfile from a file'; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    assert_eq!(
        v["selection_check"]["status"], "passed",
        "{}",
        v["selection_check"]
    );
    let fam = row(&v, "FAMILY-file-read");
    for case in reads {
        assert_eq!(case_status(&v, case), ["passed"], "{fam}");
    }
    assert_eq!(fam["status"], "failed", "the injected line was read: {fam}");
    assert!(
        fam["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("none asserted sendfile from a file"),
        "{fam}"
    );
}

/// Once the operator-written-configuration case's launch has been
/// refused, a process of the operator's writes the held file and puts its
/// bytes back (the suite's test-only knob). The case fails: the held file
/// reads untouched only at the time root set, which the operator cannot
/// set back (bn-2rlo's input sweep).
fn held_put_back() {
    let case = "adm01_an_operator_written_configuration_is_refused_before_release";
    let dir = wrapper(
        "held",
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_TEST_TOUCH_HELD=1; fi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (_, v) = qualify(BIN, &dir);
    let detail = row(&v, "ADM-01-observed")["results"].to_string();
    assert!(
        detail.contains("wrote the held file and put it back as the operator: status 0"),
        "the held file was not written and put back: {detail}"
    );
    assert!(
        detail.contains("the command ran before the refusal"),
        "{detail}"
    );
    assert_eq!(case_status(&v, case), ["failed"], "{detail}");
}

fn stopped() {
    let out = systemctl(&["stop", UNIT]);
    assert!(out.status.success(), "{}", lifecycle::said(&out));
    let (code, v) = qualify(BIN, TESTS);
    // Clear of systemd's limit of 5 starts in 10 s.
    std::thread::sleep(Duration::from_secs(3));
    let out = systemctl(&["start", UNIT]);
    assert!(out.status.success(), "{}", lifecycle::said(&out));
    lifecycle::wait_active(0, Duration::from_secs(60));
    assert_eq!(code, 1);
    assert!(
        v["installed"]["defects"]
            .to_string()
            .contains("is not running"),
        "{}",
        v["installed"]
    );
    nothing_passed(&v);
}

// ---- qualify's own end, and a start systemd answers without running (bn-2mtc) ----

/// The wrapper's line for a case it does not run (as [`wrapper`]'s).
const IGNORED_LINE: &str = "printf '\\nrunning 1 test\\ntest %s ... ignored, not run by this plant\\n\\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\\n' \"${@: -1}\"";

/// The last case qualify runs: its order is the selection case, then each
/// row's cases, then each family's, each once (`observed::all_cases`),
/// read from `qualify --list`.
fn last_case() -> String {
    let out = Command::new(BIN)
        .args([
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--list",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("qualify --list");
    let v: Value = serde_json::from_slice(&out.stdout).expect("qualify --list's JSON");
    let mut order: Vec<String> = vec![SELECTION.to_owned()];
    for group in ["rows", "families"] {
        for r in v[group].as_array().into_iter().flatten() {
            for c in r["cases"].as_array().into_iter().flatten() {
                let c = c.as_str().unwrap_or_default().to_owned();
                if !order.contains(&c) {
                    order.push(c);
                }
            }
        }
    }
    order.pop().expect("a case")
}

/// The advice of `type` in a report, its messages.
fn advice_of(v: &Value, kind: &str) -> Vec<String> {
    v["advice"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["type"] == kind)
        .filter_map(|a| a["message"].as_str().map(str::to_owned))
        .collect()
}

/// `--restore`, as JSON: its exit code, its `said` and its `record`.
fn restore_json() -> (i32, String, String) {
    let (code, out) = playpen(&[
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--restore",
    ]);
    let v: Value = serde_json::from_str(out.lines().next().unwrap_or_default())
        .unwrap_or_else(|e| panic!("the restore's JSON: {e}: {out}"));
    (
        code,
        v["said"].as_str().unwrap_or_default().to_owned(),
        v["record"].as_str().unwrap_or_default().to_owned(),
    )
}

/// Qualify's state directory and its lock file, made as qualify makes them
/// when they are not there: an install no longer leaves them (bn-1nvn).
fn state_dir_there() {
    use playpen::qualification::pending::{DIR, LOCK};
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    if !std::path::Path::new(DIR).exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(DIR)
            .expect("the state directory");
    }
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(LOCK)
        .expect("the lock");
}

/// The unit started again by hand, and active within 60 s.
fn start_by_hand() {
    let _ = systemctl(&["reset-failed", UNIT]);
    let _ = systemctl(&["start", UNIT]);
    lifecycle::wait_active(0, Duration::from_secs(60));
}

/// R1 of bn-3fmi's independent review: an entry with the suite's names
/// that no process of the suite listed, made by a process of the suite.
/// The restore after each process puts back what it can and reports only
/// that, so qualify's end, which reads what differs, is the first and only
/// place that finds it: the record is kept, the advice names the entry
/// and the restore, and the profile is not ok. Removed by hand, the
/// restore ends the record. With qualify's end planted to remove the
/// record unchecked, `guest_qualify` passed (bn-3fmi review, `finish_suite`).
fn end_finds_an_unlisted_entry() {
    use playpen::qualification::pending::{RECORD, RESTORE_COMMAND};
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let entry = "/run/observed-qualify.bn-2mtc-unlisted";
    let dir = wrapper(
        "end-unlisted",
        &[],
        &format!("\"$SUITE\" \"$@\"; rc=$?\nmkdir -p {entry}\nexit $rc"),
    );
    let (code, v) = qualify(BIN, &dir);
    let kept = std::path::Path::new(RECORD).exists();
    let not_restored = advice_of(&v, "not-restored");
    let _ = std::fs::remove_dir(entry);
    let (rcode, rsaid, rrecord) = restore_json();
    show(&format!(
        "after removing {entry}: restore {rcode} {rrecord}: {rsaid}"
    ));
    assert_eq!(code, 1, "{v}");
    assert_ne!(v["ok"], true, "{v}");
    assert!(kept, "qualify's end removed the record with {entry} left");
    assert!(
        not_restored
            .iter()
            .any(|m| m.contains(entry) && m.contains("kept") && m.contains(RESTORE_COMMAND)),
        "no advice names {entry}, the record kept and the restore: {not_restored:?}"
    );
    assert_eq!((rcode, rrecord.as_str()), (0, "removed"), "{rsaid}");
    as_found(&config);
}

/// R1: the suite's last process leaves the unit unable to start (an
/// operator's drop-in whose `ExecStartPre` fails) and stopped. The restore
/// after that process cannot start it, and qualify's end tries again:
/// systemd runs that start, so all that qualify changed is put back and the
/// record is removed, and the advice says the unit did not start again and
/// how to start it.
fn end_finds_the_unit_down() {
    use playpen::qualification::pending::RECORD;
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let last = last_case();
    let stamp = "/run/qualify-end-unit-down.stamp";
    let _ = std::fs::remove_file(stamp);
    let parent = std::path::Path::new(BROKEN_DROPIN)
        .parent()
        .expect("a parent")
        .display()
        .to_string();
    let dir = wrapper(
        "end-unit-down",
        &[&last],
        &format!(
            "if [ \"${{@: -1}}\" = {last} ]; then\n  mkdir -p {parent}\n  printf '[Service]\\nExecStartPre=/usr/bin/bash -c \"exit 1\"\\n' > {BROKEN_DROPIN}\n  systemctl daemon-reload\n  systemctl stop {UNIT}\n  : > {stamp}\n  {IGNORED_LINE}\n  exit 0\nfi\nexec \"$SUITE\" \"$@\""
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    let planted = std::path::Path::new(stamp).exists();
    let kept = std::path::Path::new(RECORD).exists();
    let not_restored = advice_of(&v, "not-restored");
    remove_dropin(BROKEN_DROPIN);
    let _ = systemctl(&["daemon-reload"]);
    if kept {
        let (c, said, rec) = restore_json();
        show(&format!("cleanup restore {c} {rec}: {said}"));
    }
    start_by_hand();
    assert!(planted, "the last case, {last}, was not run by the wrapper");
    assert_eq!(code, 1, "{v}");
    assert_ne!(v["ok"], true, "{v}");
    assert!(!kept, "the record was kept with all of qualify's put back");
    assert!(
        not_restored
            .iter()
            .any(|m| m.contains("did not start again")
                && m.contains(&format!("systemctl start {UNIT}"))
                && m.contains(&format!("removed {RECORD}"))),
        "no advice says the unit did not start again: {not_restored:?}"
    );
    as_found(&config);
}

/// R5 of bn-3fmi's review: qualify's end cannot remove the record (a
/// process of the suite rewrote its nonce, as another qualification's
/// record would carry another): the record is kept, and the advice names
/// the restore, as every other keep does.
fn end_cannot_remove_the_record() {
    use playpen::qualification::pending::{RECORD, RESTORE_COMMAND};
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let dir = wrapper(
        "end-nonce",
        &[],
        &format!(
            "\"$SUITE\" \"$@\"; rc=$?\nr=$(<{RECORD})\nif [[ $r =~ \\\"nonce\\\":[0-9]+ ]]; then printf '%s' \"${{r/${{BASH_REMATCH[0]}}/\\\"nonce\\\":1}}\" > {RECORD}; fi\nexit $rc"
        ),
    );
    let (code, v) = qualify(BIN, &dir);
    let kept = std::path::Path::new(RECORD).exists();
    let not_restored = advice_of(&v, "not-restored");
    let (rcode, rsaid, rrecord) = restore_json();
    show(&format!("restore {rcode} {rrecord}: {rsaid}"));
    assert_eq!(code, 1, "{v}");
    assert!(kept, "the record another nonce names was removed");
    assert!(
        not_restored
            .iter()
            .any(|m| m.contains("another qualification's") && m.contains(RESTORE_COMMAND)),
        "the advice does not name the restore: {not_restored:?}"
    );
    assert_eq!((rcode, rrecord.as_str()), (0, "removed"), "{rsaid}");
    as_found(&config);
}

/// How systemd answers a start without running it (R2 of bn-3fmi's
/// review).
#[derive(Clone, Copy, Debug)]
enum Answer {
    /// A condition of the unit fails: the start is skipped and
    /// `systemctl start` exits 0.
    Condition,
    /// An assertion fails.
    Assert,
    /// The unit is masked.
    Masked,
    /// Its unit file is gone.
    NotFound,
}

const ANSWER_DROPIN: &str = "/etc/systemd/system/playpen-observer.service.d/zz-bn-2mtc.conf";

/// Makes the unit so that systemd answers its start without running it,
/// as `answer` says.
fn make_answer(answer: Answer, unit_file: &str) {
    let dropin_dir = std::path::Path::new(ANSWER_DROPIN)
        .parent()
        .expect("a parent");
    match answer {
        Answer::Condition | Answer::Assert => {
            std::fs::create_dir_all(dropin_dir).expect("mkdir the drop-in directory");
            let key = if matches!(answer, Answer::Condition) {
                "ConditionPathExists"
            } else {
                "AssertPathExists"
            };
            write(
                ANSWER_DROPIN,
                &format!("[Unit]\n{key}=/nonexistent/bn-2mtc\n"),
            );
        }
        Answer::Masked => {
            let m = systemctl(&["mask", UNIT]);
            assert!(
                m.status.success(),
                "mask: {}",
                String::from_utf8_lossy(&m.stderr)
            );
        }
        Answer::NotFound => std::fs::remove_file(unit_file).expect("remove the unit file"),
    }
}

/// The operator's fix of [`make_answer`]: its exit code and what it said.
fn undo_answer(answer: Answer, unit_file: &str, unit_text: &[u8]) -> (i32, String) {
    match answer {
        Answer::Condition | Answer::Assert => {
            remove_dropin(ANSWER_DROPIN);
            let _ = systemctl(&["daemon-reload"]);
            (0, String::new())
        }
        Answer::Masked => {
            let _ = systemctl(&["unmask", UNIT]);
            let _ = systemctl(&["daemon-reload"]);
            (0, String::new())
        }
        Answer::NotFound => {
            let op = OPERATOR.to_string();
            let got = playpen(&["observer", "install", "--operator", &op]);
            if got.0 != 0 {
                // Put back by hand, so later cases have a unit.
                std::fs::write(unit_file, unit_text).expect("put back the unit file");
                let _ = systemctl(&["daemon-reload"]);
            }
            got
        }
    }
}

/// R2: qualify and its suite killed mid-case, and then the unit made so
/// that systemd answers its start without running it (`answer`). The
/// restore puts back all that qualify changed and starts the unit; systemd
/// answers; the restore says how, removes the record and exits 1. Before,
/// the unit's `InactiveExitTimestampMonotonic` did not move, so every
/// restore kept the record, saying "the start or a read of the unit
/// failed" when systemd had answered; and for a unit file gone, `observer
/// install`, the fix, stayed refused for the record. Here the operator's
/// fix is made, and works. Before that restore, one whose `systemctl
/// start` fails before it reaches systemd (the unit already masked, without
/// its file, or with its failing condition or assertion) keeps the record:
/// only systemd's own reply to this start is its answer (review cr-2094eo
/// th-1p5b7x).
fn start_answered(answer: Answer) {
    use playpen::qualification::pending::RECORD;
    let (config, _) = killed_mid_case(&format!("answered-{answer:?}"), true);
    assert!(
        std::path::Path::new(RECORD).exists(),
        "no record after qualify was killed"
    );
    let unit_file = playpen::observer::install::UNIT_FILE;
    let unit_text = std::fs::read(unit_file).expect("the unit file");
    make_answer(answer, unit_file);
    assert!(
        systemctl(&["daemon-reload"]).status.success(),
        "daemon-reload"
    );
    // First a restore whose `systemctl start` fails before it reaches
    // systemd, the reads around it succeeding: the unit's state (masked,
    // without a unit file) or its timestamps alone are no answer of this
    // start, so the record is kept (review cr-2094eo th-1p5b7x).
    let (local_code, local_said) = start_fails(&[
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--restore",
    ]);
    let local_kept = std::path::Path::new(RECORD).exists();
    show(&format!(
        "{answer:?}: a start that failed locally: restore {local_code}: {local_said}"
    ));
    let (code, said, record) = restore_json();
    let kept = std::path::Path::new(RECORD).exists();
    show(&format!("{answer:?}: restore {code} {record}: {said}"));
    // The operator's fix.
    let (fix_code, fixed) = undo_answer(answer, unit_file, &unit_text);
    if kept {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    start_by_hand();
    let want = match answer {
        Answer::Condition => "ConditionResult=no",
        Answer::Assert => "AssertResult=no",
        Answer::Masked => "LoadState=masked",
        Answer::NotFound => "LoadState=not-found",
    };
    assert_eq!(local_code, 1, "{local_said}");
    assert!(
        local_kept && local_said.contains("\"record\":\"kept\""),
        "a start that never reached systemd ended the record: {local_said}"
    );
    assert!(
        local_said.contains("put back /etc/playpen/observer.conf"),
        "the configuration was not put back: {local_said}"
    );
    assert_eq!((code, record.as_str()), (1, "removed"), "{said}");
    assert!(!kept, "the record was kept: {said}");
    assert!(
        said.contains(want),
        "the restore does not say {want}: {said}"
    );
    assert!(
        !said.contains("the start or a read of the unit failed"),
        "the restore says the start failed to reach systemd: {said}"
    );
    assert_eq!(fix_code, 0, "the operator's fix: {fixed}");
    as_found(&config);
}

fn start_skipped_by_a_condition() {
    start_answered(Answer::Condition);
}

fn start_refused_by_an_assertion() {
    start_answered(Answer::Assert);
}

fn start_refused_masked() {
    start_answered(Answer::Masked);
}

fn start_refused_no_unit_file() {
    start_answered(Answer::NotFound);
}

/// R3: qualify and its suite killed while a stand-in listens, with the
/// service's directories it made (the sensor's pin directory among them)
/// still there and the unit stopped. The restore removes what the stand-in
/// made before it starts the unit, so the service starts with directories
/// of its own. Before, they were not listed and the restore left them; at
/// 9ae13bd8 the service replaced the pin directory itself (another inode
/// after the start), so what this case adds there is the restore's own
/// removal, said, not a service that ran with the stand-in's.
fn killed_while_a_standin_listens() {
    standin_killed(
        "killed-listening",
        "OBSERVED_QUALIFY_PLANT_HANG_LISTENING=1",
    );
}

/// Review cr-2094eo th-255rbr: qualify and its suite killed after a
/// stand-in made the pin directory and before it listed it. Its intent,
/// noted before the directory was made, has the restore remove it before
/// it starts the unit, as a listed one is.
fn killed_while_a_standin_makes_a_directory() {
    standin_killed("killed-creating", "OBSERVED_QUALIFY_PLANT_HANG_CREATED=1");
}

/// Qualify and its suite killed in a stand-in's case, hung by `knob` with
/// the unit stopped and the stand-in's pin directory there: the restore
/// removes the directory, says so, and the service starts with its own.
fn standin_killed(name: &str, knob: &str) {
    use std::os::unix::fs::MetadataExt as _;
    let pins = playpen::observer::load::PIN_DIR;
    let hung = standin_made_pins;
    let (config, _) = killed_in(
        name,
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        knob,
        &hung,
        true,
    );
    let standin = std::fs::symlink_metadata(pins).expect("the stand-in's pin directory");
    let (code, said, record) = restore_json();
    let now = std::fs::symlink_metadata(pins).ok();
    show(&format!(
        "restore {code} {record}: {said}; the pin directory was {}:{}, is {:?}",
        standin.dev(),
        standin.ino(),
        now.as_ref().map(|m| (m.dev(), m.ino()))
    ));
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert_eq!((code, record.as_str()), (0, "removed"), "{said}");
    assert!(
        said.contains(&format!("removed {pins}")),
        "the restore did not remove the stand-in's {pins}: {said}"
    );
    assert!(
        now.is_some_and(|m| (m.dev(), m.ino()) != (standin.dev(), standin.ino())),
        "the service runs with the stand-in's {pins}"
    );
    as_found(&config);
}

/// R4: qualify and its suite killed mid-case, the configuration's bytes
/// then put back by hand and its group changed. The restore puts back its
/// owner as recorded; before, the record had no owner, and a configuration
/// of root's with the recorded bytes and mode and another group was taken
/// as put back.
fn killed_config_group() {
    use std::os::unix::fs::MetadataExt as _;
    let cfg = playpen::observer::service::CONFIG;
    let (config, _) = killed_mid_case("killed-config-group", true);
    // Its bytes put back by hand (in place: its mode and owner kept), so
    // that only its group differs and nothing else makes the restore write
    // it.
    std::fs::write(cfg, &config).expect("put back the configuration's bytes");
    let was = std::fs::symlink_metadata(cfg).expect("the configuration");
    std::os::unix::fs::chown(cfg, None, Some(OPERATOR)).expect("chgrp the configuration");
    let (code, said, record) = restore_json();
    let now = std::fs::symlink_metadata(cfg).expect("the configuration");
    show(&format!(
        "restore {code} {record}: {said}; owner {}:{} -> {}:{}",
        was.uid(),
        was.gid(),
        now.uid(),
        now.gid()
    ));
    if now.gid() != 0 {
        std::os::unix::fs::chown(cfg, Some(0), Some(0)).expect("chown back");
    }
    assert_eq!((code, record.as_str()), (0, "removed"), "{said}");
    assert_eq!(
        (now.uid(), now.gid()),
        (0, 0),
        "the configuration's owner was not put back: {said}"
    );
    as_found(&config);
}

/// Takes every `config_owner` out of `v`: how many there were.
fn strip(v: &mut Value) -> usize {
    match v {
        Value::Object(m) => {
            usize::from(m.remove("config_owner").is_some())
                + m.values_mut().map(strip).sum::<usize>()
        }
        Value::Array(a) => a.iter_mut().map(strip).sum(),
        _ => 0,
    }
}

/// Review cr-2094eo th-2n1fcd: a record made before owners were recorded
/// (`config_owner` taken out of it) and a configuration of root's with
/// another group: the restore neither compares nor changes its owner, as
/// before, both with its bytes and mode as recorded and with its mode to
/// put back (written in place, its group kept); the record is removed.
fn an_old_record_leaves_the_configuration_s_owner() {
    use playpen::qualification::pending::RECORD;
    use std::os::unix::fs::MetadataExt as _;
    let cfg = playpen::observer::service::CONFIG;
    for changed_mode in [false, true] {
        let (config, _) = killed_mid_case("killed-old-record", true);
        let mut v: Value = serde_json::from_slice(&std::fs::read(RECORD).expect("the record"))
            .expect("the record's JSON");
        assert_eq!(
            strip(&mut v),
            1,
            "the record has no config_owner to take out: {v}"
        );
        // In place: the record's mode and owner kept.
        std::fs::write(RECORD, serde_json::to_vec(&v).expect("JSON")).expect("rewrite the record");
        std::fs::write(cfg, &config).expect("put back the configuration's bytes");
        let was = std::fs::symlink_metadata(cfg).expect("the configuration");
        std::os::unix::fs::chown(cfg, None, Some(OPERATOR)).expect("chgrp the configuration");
        if changed_mode {
            std::fs::set_permissions(cfg, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let (code, said, record) = restore_json();
        let now = std::fs::symlink_metadata(cfg).expect("the configuration");
        show(&format!(
            "mode changed {changed_mode}: restore {code} {record}: {said}; mode {:o} -> {:o}, owner {}:{} -> {}:{}",
            was.mode() & 0o7777,
            now.mode() & 0o7777,
            was.uid(),
            was.gid(),
            now.uid(),
            now.gid()
        ));
        std::os::unix::fs::chown(cfg, Some(0), Some(0)).expect("chown back");
        if std::path::Path::new(RECORD).exists() {
            let (c, s, r) = restore_json();
            show(&format!("cleanup restore {c} {r}: {s}"));
        }
        assert_eq!((code, record.as_str()), (0, "removed"), "{said}");
        assert_eq!(
            (now.uid(), now.gid()),
            (0, OPERATOR),
            "the restore changed the owner of the configuration of an old record: {said}"
        );
        assert_eq!(
            now.mode() & 0o7777,
            was.mode() & 0o7777,
            "its mode was not put back: {said}"
        );
        as_found(&config);
    }
}

/// Review cr-2094eo th-2dk9l7: qualify and its suite killed while a
/// stand-in listens, then a restore during which the unit is started by
/// another (a `systemctl` whose first `show` after the stand-in's pin
/// directory is gone starts the unit for real first): its removal of the
/// service's paths may have overlapped the start, so the record is kept and
/// the restore says to restart the unit. A second restore, the unit not
/// restarted, keeps it too; after `systemctl restart`, the restore ends it.
fn a_start_while_the_restore_removes_service_paths() {
    let pins = playpen::observer::load::PIN_DIR;
    let hung = standin_made_pins;
    let (config, _) = killed_in(
        "killed-raced",
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_LISTENING=1",
        &hung,
        true,
    );
    started_while_removed(pins, &config);
}

/// Review cr-2094eo th-ndpgg4: qualify and its suite killed mid-case with
/// the unit stopped, and a socket at the service's admission path (bound
/// here, as a stand-in's would be); then a restore during which the unit is
/// started by another as soon as that socket is removed. The removal is
/// noted and checked as every removal at the service's paths: the record is
/// kept until the unit is restarted. Before, the restore unlinked the
/// socket on its earlier read, and a start between could lose the
/// service's own with the record removed.
fn a_start_while_the_restore_removes_the_socket() {
    let (config, _) = killed_mid_case("killed-socket-raced", true);
    let socket = lifecycle::config()
        .shared_dir()
        .join(playpen::observer::admission::SOCKET);
    let _ = std::fs::remove_file(&socket);
    let held = std::os::unix::net::UnixListener::bind(&socket)
        .unwrap_or_else(|e| panic!("bind {}: {e}", socket.display()));
    started_while_removed(&socket.display().to_string(), &config);
    drop(held);
}

/// After qualify was killed with the unit stopped and `path`, at one of
/// the service's paths, there for the restore to remove: a restore whose
/// `systemctl` starts the unit for real at its first `show` after `path` is
/// gone (and checks that the removal was noted first) keeps the record and
/// says the start may have overlapped; a second restore keeps it; after a
/// restart, the restore removes it.
fn started_while_removed(path: &str, config: &[u8]) {
    use playpen::qualification::pending::RECORD;
    let pins = path;
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let stamp = "/run/qualify-raced.stamp";
    let created = playpen::qualification::pending::CREATED;
    let _ = std::fs::remove_file(stamp);
    let (code, said) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\nif [ \"$1\" = show ] && [ ! -e {pins} ] && [ ! -e {stamp} ]; then\n  noted=unnoted\n  while IFS= read -r l; do case $l in \"removing \"*\" {pins}\") noted=noted ;; esac; done < {created}\n  echo \"$noted\" > {stamp}\n  {real} start {UNIT}\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--restore",
        ],
    );
    let noted = std::fs::read_to_string(stamp).unwrap_or_default();
    let raced = !noted.is_empty();
    let kept = std::path::Path::new(RECORD).exists();
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let (again_code, again_said, again_record) = restore_json();
    let _ = systemctl(&["restart", UNIT]);
    lifecycle::wait_active(0, Duration::from_secs(60));
    let (last_code, last_said, last_record) = restore_json();
    show(&format!(
        "raced restore {code}: {said}\nagain {again_code} {again_record}: {again_said}\nafter a restart {last_code} {last_record}: {last_said}"
    ));
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(
        raced,
        "the wrapper did not start the unit during the restore: {said}"
    );
    assert!(active, "the unit the wrapper started is not active: {said}");
    assert_eq!(
        noted.trim(),
        "noted",
        "the restore removed {pins} before it noted the removal (review cr-2094eo th-v6tij4)"
    );
    assert_eq!(code, 1, "{said}");
    assert!(
        kept && said.contains("\"record\":\"kept\""),
        "a restore that a start may have overlapped ended the record: {said}"
    );
    assert!(
        said.contains(&format!(
            "may have been started while this restore removed {pins}"
        )),
        "the restore does not say the start may have overlapped: {said}"
    );
    assert_eq!(
        (again_code, again_record.as_str()),
        (1, "kept"),
        "{again_said}"
    );
    assert!(
        again_said.contains("has not been restarted since"),
        "{again_said}"
    );
    assert_eq!(
        (last_code, last_record.as_str()),
        (0, "removed"),
        "{last_said}"
    );
    as_found(config);
}

/// Review cr-2094eo th-10bk60: qualify runs a stand-in's case, and the unit
/// is started by another while the stand-in's drop removes what it made (a
/// `systemctl`, bound over the real one for qualify and its suite, that
/// starts the unit for real at its first `show` after the drop has noted
/// and removed the stand-in's pin directory). The suite removes service
/// paths only as the restore does, so the removal is found raced and qualify
/// keeps the record, saying to restart the unit; after a restart, the
/// restore ends it. Before, the drop unlinked the socket and the
/// directories on its earlier read, and the record could go with the
/// service's own paths removed.
fn a_start_while_a_stand_in_s_drop_removes_its_paths() {
    use playpen::qualification::pending::{CREATED, RECORD};
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let pins = playpen::observer::load::PIN_DIR;
    let case = "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release";
    let dir = wrapper("drop-raced", &[case], "exec \"$SUITE\" \"$@\"");
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let stamp = "/run/qualify-drop-raced.stamp";
    let _ = std::fs::remove_file(stamp);
    let (code, out) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\nif [ \"$1\" = show ] && [ ! -e {pins} ] && [ ! -e {stamp} ] && [ -e {CREATED} ]; then\n  hit=0\n  while IFS= read -r l; do case $l in \"removing \"*\" {pins}\") hit=1 ;; esac; done < {CREATED}\n  if [ $hit = 1 ]; then : > {stamp}; {real} start {UNIT}; fi\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            &dir,
        ],
    );
    let raced = std::path::Path::new(stamp).exists();
    let kept = std::path::Path::new(RECORD).exists();
    let v: Value = serde_json::from_str(out.lines().next().unwrap_or_default())
        .unwrap_or_else(|e| panic!("qualify's JSON: {e}: {out}"));
    let not_restored = advice_of(&v, "not-restored");
    let _ = systemctl(&["restart", UNIT]);
    lifecycle::wait_active(0, Duration::from_secs(60));
    let (rcode, rsaid, rrecord) = restore_json();
    show(&format!(
        "qualify {code}: {not_restored:?}\nafter a restart: restore {rcode} {rrecord}: {rsaid}"
    ));
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(
        raced,
        "the wrapper did not start the unit during the drop: {out}"
    );
    assert_eq!(code, 1, "{out}");
    assert!(
        kept,
        "qualify removed the record after a raced removal: {out}"
    );
    assert!(
        not_restored.iter().any(|m| m.contains(&format!(
            "may have been started while a restore removed {pins}"
        ))),
        "qualify's end does not name the raced removal: {not_restored:?}"
    );
    assert_eq!((rcode, rrecord.as_str()), (0, "removed"), "{rsaid}");
    as_found(&config);
}

/// Whether a stand-in has made the pin directory: the unit not active,
/// the directory there, and the stand-in's `intent` line for it in the
/// list, which it writes before its `mkdir` and only when nothing is there
/// (`Standin::dir`). The directory alone is not enough: while the suite's
/// `systemctl stop` runs, the unit reads `deactivating` and the service's
/// own pins are there until the unit's `ExecStopPost` (`unpin`) removes
/// them. A case that takes that for its hang kills qualify before the
/// stand-in made anything (bn-2mtc: `trace-b43d1a5d-4.log`, 2 failures of
/// 25; made certain by [`SlowUnpin`] in
/// `plant_a_kill_while_the_suite_stops_the_unit_leaves_the_service_s_pins`).
fn standin_made_pins() -> bool {
    let pins = playpen::observer::load::PIN_DIR;
    !systemctl(&["is-active", "--quiet", UNIT]).status.success()
        && std::fs::symlink_metadata(pins).is_ok()
        && std::fs::read_to_string(playpen::qualification::pending::CREATED)
            .is_ok_and(|l| l.lines().any(|l| l == format!("intent {pins}")))
}

/// Test-only: a runtime drop-in that holds the unit's `ExecStopPost` 20 s
/// before its `unpin` (bash's builtins only: the guest has no `sleep`), so
/// that a stop's window with the unit `deactivating` and the service's pins
/// still there lasts long enough to be seen. Removed when dropped.
struct SlowUnpin;

const SLOW_UNPIN: &str =
    "/run/systemd/system/playpen-observer.service.d/zz-qualify-slow-unpin.conf";

impl SlowUnpin {
    fn install() -> Self {
        std::fs::create_dir_all(std::path::Path::new(SLOW_UNPIN).parent().expect("a parent"))
            .expect("mkdir the drop-in directory");
        // `$$` is systemd's `$`.
        write(
            SLOW_UNPIN,
            "[Service]\nExecStopPost=\nExecStopPost=/usr/bin/bash -c 'coproc { read -r _; }; read -t 20 -r _ <&$${COPROC[0]}; exit 0'\nExecStopPost=/usr/local/bin/playpen observer unpin\n",
        );
        assert!(
            systemctl(&["daemon-reload"]).status.success(),
            "daemon-reload"
        );
        Self
    }
}

impl Drop for SlowUnpin {
    fn drop(&mut self) {
        remove_dropin(SLOW_UNPIN);
        let _ = systemctl(&["daemon-reload"]);
    }
}

/// The device and inode at `path`, if anything is there.
fn identity(path: &str) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// bn-2mtc: qualify killed while its suite stops the unit, the unit
/// `deactivating` and the service's own pins still there (held 20 s by
/// [`SlowUnpin`]), before any stand-in made or listed anything: the state
/// `trace-b43d1a5d-4.log` found. A restore then, the unit still
/// `deactivating`, must leave the pins (which it did not make, and which
/// the unit's `unpin` removes) and the unit alone (no start: review
/// cr-2094eo th-1xtwsh), say why, and keep the record; one once the unit is
/// down ends it.
fn a_kill_while_the_suite_stops_the_unit_leaves_the_service_s_pins() {
    use playpen::qualification::pending::{CREATED, RECORD};
    let pins = playpen::observer::load::PIN_DIR;
    let mut trace = UnitTrace::begin();
    let service_pins = identity(pins);
    let slow = SlowUnpin::install();
    let stopping = || {
        !systemctl(&["is-active", "--quiet", UNIT]).status.success()
            && std::fs::symlink_metadata(pins).is_ok()
            && std::fs::read_to_string(CREATED)
                .is_ok_and(|l| !l.lines().any(|l| l.ends_with(&format!(" {pins}"))))
    };
    let (config, _) = killed_in(
        "killed-stopping",
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_LISTENING=1",
        &stopping,
        true,
    );
    let at_kill = identity(pins);
    let after_kill = UnitTrace::after_kill();
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let calls = "/run/qualify-killed-stopping.calls";
    let _ = std::fs::remove_file(calls);
    let (code, said) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\necho \"call: $*\" >> {calls}\nif [ \"$1\" = start ]; then\n  if [ -d {pins} ]; then echo 'start: the pins there' >> {calls}; else echo 'start: the pins gone' >> {calls}; fi\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--restore",
        ],
    );
    let kept = std::path::Path::new(RECORD).exists();
    let after_restore = identity(pins);
    let state_then = unit_state();
    let calls_text = std::fs::read_to_string(calls).unwrap_or_default();
    wait_for("the unit down", &|| {
        matches!(unit_state().as_str(), "inactive" | "failed")
    });
    let (c2, s2, r2) = restore_json();
    show(&format!(
        "the service's pins {service_pins:?}, at the kill {at_kill:?}, after the restore {after_restore:?}, the unit then {state_then}\nafter the kill of qualify: {after_kill}\nrestore {code}: {said}\nits systemctl calls:\n{calls_text}\nonce the unit is down: restore {c2} {r2}: {s2}"
    ));
    show(&trace.dump());
    drop(slow);
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if unit_state() != "active" {
        start_by_hand();
    }
    assert!(
        service_pins.is_some(),
        "the service had no pins before the case"
    );
    assert_eq!(
        at_kill, service_pins,
        "qualify was not killed with the service's own pins there"
    );
    assert_eq!(
        state_then, "deactivating",
        "the restore did not run with the unit deactivating"
    );
    assert_eq!(
        after_restore, service_pins,
        "the restore removed the service's pins: {said}"
    );
    assert!(
        !said.contains(&format!("removed {pins}")),
        "the restore says it removed the service's pins: {said}"
    );
    assert!(
        !calls_text.contains("call: start"),
        "the restore started a unit not settled: {calls_text}"
    );
    assert!(
        kept && code == 1 && said.contains(&format!("{UNIT} is deactivating: did not remove")),
        "the restore did not keep the record, or did not say why: {said}"
    );
    assert_eq!((c2, r2.as_str()), (0, "removed"), "{s2}");
    as_found(&config);
}

/// What systemd did with the unit while a case ran, for the case's log
/// (bn-2mtc: a killed-restore case once read the unit started in the
/// middle of its restore, with nothing to say what started it). The guest
/// runs no journald, so PID 1 logs to the kernel's ring buffer: the trace
/// sets PID 1 to debug, which logs every client of its private socket
/// ("Accepting direct incoming connection from PID (comm)"), every
/// method call (`member=StartUnit`, …) and every job of the unit, and lets
/// userspace write to kmsg unthrottled for the case. [`UnitTrace::dump`]
/// says the unit as read, its jobs, what may pull it in, and those lines.
struct UnitTrace {
    kmsg: Option<std::fs::File>,
    devkmsg_was: Option<String>,
}

const DEVKMSG: &str = "/proc/sys/kernel/printk_devkmsg";

impl UnitTrace {
    fn begin() -> Self {
        use std::io::{Seek, SeekFrom};
        use std::os::unix::fs::OpenOptionsExt;
        let devkmsg_was = std::fs::read_to_string(DEVKMSG).ok();
        let _ = std::fs::write(DEVKMSG, "on\n");
        let _ = systemctl(&["log-level", "debug"]);
        let kmsg = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/kmsg")
            .and_then(|mut f| f.seek(SeekFrom::End(0)).map(|_| f))
            .ok();
        Self { kmsg, devkmsg_was }
    }

    /// The unit as read now and its jobs: one line each.
    fn state() -> String {
        let out = |args: &[&str]| {
            let o = systemctl(args);
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout).trim(),
                String::from_utf8_lossy(&o.stderr).trim()
            )
            .replace('\n', " | ")
        };
        format!(
            "unit: {}; jobs: {}",
            out(&[
                "show",
                "-p",
                "ActiveState",
                "-p",
                "SubState",
                "-p",
                "Job",
                "-p",
                "InvocationID",
                "-p",
                "InactiveExitTimestampMonotonic",
                "-p",
                "ActiveEnterTimestampMonotonic",
                "-p",
                "NRestarts",
                UNIT,
            ]),
            out(&["list-jobs", "--no-pager", "--no-legend"]),
        )
    }

    /// The unit as read, the pin directory's identity and the list, once
    /// qualify and its suite are killed.
    fn after_kill() -> String {
        use std::os::unix::fs::MetadataExt;
        let pins = std::fs::symlink_metadata(playpen::observer::load::PIN_DIR)
            .map_or_else(|e| e.to_string(), |m| format!("{} {}", m.dev(), m.ino()));
        let list = std::fs::read_to_string(playpen::qualification::pending::CREATED)
            .unwrap_or_else(|e| e.to_string());
        format!(
            "{}\nthe pin directory then: {pins}\nthe list then:\n{list}",
            Self::state()
        )
    }

    /// Everything, once the case is done: PID 1's lines since
    /// [`UnitTrace::begin`] that name the unit, a client or a call.
    fn dump(&mut self) -> String {
        use std::io::Read;
        let mut lines = Vec::new();
        if let Some(f) = self.kmsg.as_mut() {
            let mut buf = vec![0_u8; 8192];
            // One record per read; EAGAIN once none is left. EPIPE says
            // records were overwritten before they were read: the next
            // read goes on from the oldest one left.
            let mut lost = 0_u32;
            loop {
                let n = match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.raw_os_error() == Some(libc::EPIPE) && lost < 64 => {
                        lost += 1;
                        lines.push("  (records overwritten before they were read)".to_owned());
                        continue;
                    }
                    Err(_) => break,
                };
                let rec = String::from_utf8_lossy(&buf[..n]);
                let (meta, msg) = rec.split_once(';').unwrap_or(("", &rec));
                let msg = msg.lines().next().unwrap_or_default();
                if msg.contains("playpen-observer")
                    || msg.contains("incoming connection")
                    || (msg.contains("member=") && msg.contains("Unit"))
                {
                    let us = meta.split(',').nth(2).unwrap_or("?");
                    lines.push(format!("  [{us}] {msg}"));
                }
            }
        } else {
            lines.push("  (/dev/kmsg could not be opened)".to_owned());
        }
        let keep = 400;
        let cut = lines.len().saturating_sub(keep);
        let out = |args: &[&str]| {
            let o = systemctl(args);
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout).trim(),
                String::from_utf8_lossy(&o.stderr).trim()
            )
        };
        format!(
            "unit trace: {}\nwhat may pull it in: {}\nreverse dependencies:\n{}\nsocket units:\n{}\nPID 1's lines ({} of {}, the last kept):\n{}",
            Self::state(),
            out(&[
                "show",
                "-p",
                "TriggeredBy",
                "-p",
                "WantedBy",
                "-p",
                "RequiredBy",
                "-p",
                "BoundBy",
                "-p",
                "UpheldBy",
                "-p",
                "PartOf",
                "-p",
                "Restart",
                UNIT,
            ])
            .replace('\n', "; "),
            out(&["list-dependencies", "--reverse", "--no-pager", UNIT]),
            out(&[
                "list-units",
                "--type=socket",
                "--all",
                "--no-pager",
                "--no-legend"
            ]),
            lines.len() - cut,
            lines.len(),
            lines[cut..].join("\n")
        )
    }
}

impl Drop for UnitTrace {
    fn drop(&mut self) {
        let _ = systemctl(&["log-level", "info"]);
        if let Some(was) = &self.devkmsg_was {
            let _ = std::fs::write(DEVKMSG, was);
        }
    }
}

/// bn-2mtc independent review V1 (its case, adopted): qualify and its suite
/// killed while a stand-in listens; then a restore killed (SIGKILL, by its
/// `systemctl` wrapper) at its first `show` after it unlinked the
/// stand-in's pin directory, its `removing` line written and no read after
/// it; with `torn`, the list's last line then cut short, as a restore
/// killed mid-append leaves it. Then the recovery the restore names: stop
/// the unit, run the restore. The record must end at the first round:
/// with the unit read stopped, the restore closes every open removal.
/// Before, the open line kept the record for good.
fn killed_after_removal(name: &str, torn: bool) {
    use playpen::qualification::pending::RECORD;
    let mut trace = UnitTrace::begin();
    let pins = playpen::observer::load::PIN_DIR;
    let hung = standin_made_pins;
    let (config, _) = killed_in(
        name,
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_LISTENING=1",
        &hung,
        true,
    );
    let after_kill = UnitTrace::after_kill();
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let stamp = "/run/qualify-killed-restore.stamp";
    let calls = "/run/qualify-killed-restore.calls";
    let _ = std::fs::remove_file(calls);
    let created = playpen::qualification::pending::CREATED;
    let _ = std::fs::remove_file(stamp);
    let (code, said) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\necho \"call: $*\" >> {calls}\nif [ \"$1\" = show ] && [ ! -e {pins} ] && [ ! -e {stamp} ]; then\n  while IFS= read -r l; do case $l in \"removing \"*\" {pins}\") : > {stamp}; echo killed >> {calls}; kill -9 $PPID; exit 1 ;; esac; done < {created}\nfi\nif [ \"$1\" = show ]; then\n  out=$({real} \"$@\"); rc=$?\n  echo \"  rc $rc: ${{out//$'\\n'/ }}\" >> {calls}\n  printf '%s\\n' \"$out\"\n  exit $rc\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--restore",
        ],
    );
    let killed = std::path::Path::new(stamp).exists();
    let kept_after_kill = std::path::Path::new(RECORD).exists();
    show(&format!(
        "after the kill of qualify: {after_kill}\nthe killed restore's systemctl calls:\n{}",
        std::fs::read_to_string(calls).unwrap_or_default()
    ));
    if !kept_after_kill {
        // The restore ended the record: no list to cut or read. Say what
        // systemd did before the assertions below fail.
        show(&trace.dump());
    }
    if torn && kept_after_kill {
        let text = std::fs::read(created).expect("the list");
        // The last line, `removing TS /sys/fs/bpf/playpen\n`, cut to
        // `removing TS /sys/fs/bpf/pla`.
        let cut = text.len().saturating_sub(5);
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(created)
            .expect("the list");
        f.set_len(u64::try_from(cut).expect("len"))
            .expect("cut the list");
    }
    let list = std::fs::read_to_string(created).unwrap_or_default();
    let mut rounds = Vec::new();
    for _ in 0..2 {
        if !std::path::Path::new(RECORD).exists() {
            break;
        }
        let _ = systemctl(&["stop", UNIT]);
        let (c, s, r) = restore_json();
        rounds.push(format!("restore {c} {r}: {s}"));
    }
    let ended = !std::path::Path::new(RECORD).exists();
    show(&format!(
        "killed restore {code}: {said}\nthe list after the kill{}:\n{list}\n{}",
        if torn { ", its last line cut" } else { "" },
        rounds.join("\n")
    ));
    if kept_after_kill {
        show(&trace.dump());
    }
    if !ended {
        // Leave the guest usable: the record by hand.
        let _ = std::fs::remove_file(RECORD);
        let _ = std::fs::remove_file(created);
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(killed, "the wrapper did not kill the restore: {said}");
    assert!(kept_after_kill, "the killed restore left no record");
    assert!(
        !torn || !list.ends_with('\n'),
        "the list's last line was not cut: {list:?}"
    );
    assert!(
        ended && rounds.len() == 1,
        "the record did not end at the first stop and restore: {}",
        rounds.join("\n")
    );
    assert!(
        rounds[0].contains("closed the open removals"),
        "the restore did not say it closed the open removal: {}",
        rounds[0]
    );
    as_found(&config);
}

fn killed_restore() {
    killed_after_removal("killed-restore", false);
}

fn killed_restore_torn() {
    killed_after_removal("killed-restore-torn", true);
}

/// bn-2mtc independent review V2: a stand-in's directory at a service path
/// that is not empty is left, and keeps the record. qualify and its suite
/// killed while a stand-in listens, its runtime directory made by the
/// stand-in (the suite's test-only `OBSERVED_QUALIFY_PLANT_FRESH_RUNTIME`
/// removes it first, as on a host where it is not there yet). The operator
/// then removes the stand-in's pin directory, starts the service by hand,
/// which takes the stand-in's runtime directory as its own and fills it, and
/// stops it. The restore must leave that directory and what the service
/// made in it, say so, and keep the record; once it is removed by hand, the
/// restore ends the record. Before, it was removed with all in it.
fn a_filled_stand_in_directory() {
    use playpen::qualification::pending::RECORD;
    use std::os::unix::fs::MetadataExt as _;
    let pins = playpen::observer::load::PIN_DIR;
    let rt = lifecycle::config().runtime_dir;
    let socket = lifecycle::config()
        .shared_dir()
        .join(playpen::observer::admission::SOCKET);
    let hung = || standin_made_pins() && std::fs::symlink_metadata(&socket).is_ok();
    let (config, _) = killed_in(
        "killed-filled",
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_LISTENING=1 OBSERVED_QUALIFY_PLANT_FRESH_RUNTIME=1",
        &hung,
        true,
    );
    let made = std::fs::symlink_metadata(&rt).expect("the stand-in's runtime directory");
    let listed = std::fs::read_to_string(playpen::qualification::pending::CREATED)
        .unwrap_or_default()
        .lines()
        .any(|l| l == format!("{} {} {}", made.dev(), made.ino(), rt.display()));
    // The operator: the stand-in's pin directory out of the way, the
    // service started by hand, then stopped.
    std::fs::remove_dir(pins).expect("remove the stand-in's pin directory");
    let started = systemctl(&["start", UNIT]);
    lifecycle::wait_active(0, Duration::from_secs(60));
    let _ = systemctl(&["stop", UNIT]);
    let now = std::fs::symlink_metadata(&rt).ok();
    let adopted = now.is_some_and(|m| (m.dev(), m.ino()) == (made.dev(), made.ino()));
    let filled: Vec<String> = entries(&rt);
    let (code, said, record) = restore_json();
    let left: Vec<String> = entries(&rt);
    show(&format!(
        "the stand-in's {} listed {listed}; the service started by hand: {:?}, took it {adopted}, filled it with {filled:?}; restore {code} {record}: {said}; left in it {left:?}",
        rt.display(),
        started.status
    ));
    // Cleanup: what the service made there removed by hand, then the
    // restore.
    let _ = systemctl(&["stop", UNIT]);
    let _ = std::fs::remove_dir_all(&rt);
    let (c2, s2, r2) = restore_json();
    show(&format!(
        "after removing it by hand: restore {c2} {r2}: {s2}"
    ));
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(listed, "the stand-in's runtime directory was not listed");
    assert!(
        started.status.success() && adopted && filled.len() > 1,
        "the service did not take and fill the stand-in's runtime directory: {:?}, {adopted}, {filled:?}",
        started.status
    );
    assert_eq!((code, record.as_str()), (1, "kept"), "{said}");
    assert!(
        said.contains(&format!(
            "left {}: a stand-in made it, and it is not empty",
            rt.display()
        )),
        "the restore does not name the directory it left: {said}"
    );
    assert_eq!(
        left, filled,
        "the restore removed what the service made: {said}"
    );
    assert_eq!((c2, r2.as_str()), (0, "removed"), "{s2}");
    as_found(&config);
}

/// bn-2mtc independent review V3: the socket race itself, at the restore's
/// read before it removes a socket at the service's admission path. qualify
/// killed mid-case with the unit stopped, a socket bound there (as a
/// stand-in's would be). The restore's `systemctl` runs its second `show`
/// (the one `start_if_down` reads the unit with, before it removes the
/// socket) for real, keeps what it said, starts the unit for real (the
/// service binds its own socket over the path), and only then answers with
/// what it kept: a start that began just after the read. The restore then
/// removes the live service's socket. With the read after the removal, it
/// sees the start and keeps the record, saying to restart the unit; after
/// a restart, the restore ends it. Without it (main's unlink), the record
/// was removed with the active service's socket gone.
fn a_start_just_after_the_restore_reads_the_unit_stopped() {
    use playpen::qualification::pending::RECORD;
    use std::os::unix::fs::MetadataExt as _;
    let (config, _) = killed_mid_case("killed-socket-read", true);
    let socket = lifecycle::config()
        .shared_dir()
        .join(playpen::observer::admission::SOCKET);
    let _ = std::fs::remove_file(&socket);
    let held = std::os::unix::net::UnixListener::bind(&socket)
        .unwrap_or_else(|e| panic!("bind {}: {e}", socket.display()));
    let standin = std::fs::symlink_metadata(&socket)
        .expect("the stand-in's socket")
        .ino();
    let real = "/usr/local/libexec/qualify-real-systemctl";
    std::fs::copy("/usr/bin/systemctl", real).expect("copy systemctl");
    let log = "/run/qualify-socket-read.log";
    let live = "/run/qualify-socket-read.live";
    let _ = std::fs::remove_file(log);
    let _ = std::fs::remove_file(live);
    let s = socket.display();
    let (code, said) = with_systemctl(
        &format!(
            "#!/usr/bin/bash\necho \"$*\" >> {log}\nif [ \"$1\" = show ] && [ ! -e {live} ] && [ -S {s} ]; then\n  n=0\n  while IFS= read -r l; do case $l in \"show \"*) n=$((n+1)) ;; esac; done < {log}\n  if [ $n = 2 ]; then\n    out=$({real} \"$@\"); rc=$?\n    {real} start {UNIT}\n    if [ -S {s} ]; then echo bound > {live}; else echo none > {live}; fi\n    printf '%s\\n' \"$out\"\n    exit $rc\n  fi\nfi\nexec -a systemctl {real} \"$@\"\n"
        ),
        &[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--restore",
        ],
    );
    drop(held);
    let calls: Vec<String> = std::fs::read_to_string(log)
        .unwrap_or_default()
        .lines()
        .map(|l| l.split(' ').next().unwrap_or_default().to_owned())
        .collect();
    // The guest has no grep or stat: the wrapper uses bash's builtins, and
    // says only whether a socket was at the path once the unit started.
    let fired = std::fs::read_to_string(live).ok();
    // Which call came after the second show: the read after the removal
    // (`show`), or, with none, the restore's own `reset-failed`.
    let after = calls
        .iter()
        .enumerate()
        .filter(|(_, c)| c.as_str() == "show")
        .nth(1)
        .and_then(|(i, _)| calls.get(i + 1))
        .cloned();
    let socket_now = std::fs::symlink_metadata(&socket).ok().map(|m| m.ino());
    let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
    let kept = std::path::Path::new(RECORD).exists();
    let _ = systemctl(&["restart", UNIT]);
    lifecycle::wait_active(0, Duration::from_secs(60));
    let (last_code, last_said, last_record) = restore_json();
    show(&format!(
        "the stand-in's socket {standin}; at the wrapper's start {fired:?}; after the restore {socket_now:?}; unit active {active}; systemctl calls {calls:?}, after the second show {after:?}\nrestore {code}: {said}\nafter a restart {last_code} {last_record}: {last_said}"
    ));
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert_eq!(
        fired.as_deref().map(str::trim),
        Some("bound"),
        "the wrapper did not start the unit, or no socket was at the path once it had"
    );
    assert!(
        matches!(after.as_deref(), Some("show" | "reset-failed")),
        "the second show was not the read before the socket's removal: {calls:?}"
    );
    assert!(active, "the unit the wrapper started is not active");
    assert!(
        kept && said.contains("\"record\":\"kept\""),
        "the restore removed the live service's socket (now {socket_now:?}) and ended the record: {said}"
    );
    assert!(
        said.contains(&format!(
            "may have been started while this restore removed {s}"
        )),
        "the restore does not say the start may have overlapped: {said}"
    );
    assert_eq!(
        (last_code, last_record.as_str()),
        (0, "removed"),
        "{last_said}"
    );
    as_found(&config);
}

/// The names in `dir`, sorted; none when it cannot be read.
fn entries(dir: &std::path::Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir).map_or_default(|d| {
        d.flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect()
    });
    out.sort();
    out
}

/// What [`a_list_of_a_newer_format_is_not_acted_on`] puts at the list.
enum AtList {
    Bytes(Vec<u8>),
    Directory,
    /// A link to this path, which is not there (bn-3jo1).
    Link(&'static str),
    /// These bytes in a file of UID 65534's (review cr-1uyjza th-17shne).
    Foreign(Vec<u8>),
    /// A FIFO (th-17shne).
    Fifo,
    Nothing,
}

/// The lists of [`a_list_of_a_newer_format_is_not_acted_on`], made from
/// the list `list` (of format 2): a name, what is put at the list, and
/// what the restore must say.
fn lists_not_read(list: &str) -> [(&'static str, AtList, &'static str); 9] {
    let newer = list.replacen("format 2\n", "format 3\n", 1).into_bytes();
    let mut newer_bad = newer.clone();
    newer_bad.extend_from_slice(b"1 2 /x\xff\n");
    let (head, rest) = list.split_at("format 2\n".len());
    let bad = [head.as_bytes(), b"\xff", rest.as_bytes()].concat();
    [
        (
            "format 3",
            AtList::Bytes(newer),
            "is of format 3, newer than this playpen reads",
        ),
        (
            "format 3 and a byte not UTF-8",
            AtList::Bytes(newer_bad),
            "is of format 3, newer than this playpen reads",
        ),
        (
            "format 2 and a byte not UTF-8",
            AtList::Bytes(bad),
            "is not text this playpen reads",
        ),
        (
            // What a playpen before format 2 (unreleased) wrote: its lines
            // with no format line (bn-2oz8, review R2-2).
            "no format line",
            AtList::Bytes(rest.as_bytes().to_vec()),
            "does not begin with a format line",
        ),
        (
            "a directory at the list",
            AtList::Directory,
            "is not a list qualify made: it is a directory",
        ),
        (
            // bn-3jo1: read through the link, it was an empty list.
            "a link at the list to a path not there",
            AtList::Link("/var/lib/playpen-qualify/created.gone"),
            "is not a list qualify made: it is a link to",
        ),
        (
            // Read as it is, the list itself, whoever's.
            "the list in a file of another user's",
            AtList::Foreign(list.as_bytes().to_vec()),
            "is not a list qualify made: it is a file of UID 65534",
        ),
        (
            // Read without a writer, an empty list.
            "a FIFO at the list",
            AtList::Fifo,
            "is not a list qualify made: it is not a regular file",
        ),
        (
            "no list",
            AtList::Nothing,
            "is not there, while /var/lib/playpen-qualify/pending.json is",
        ),
    ]
}
/// Puts `at` at the list `list`, for [`a_list_of_a_newer_format_is_not_acted_on`].
fn put_at_list(list: &str, at: AtList) {
    match at {
        AtList::Bytes(b) => std::fs::write(list, b).expect("rewrite the list"),
        AtList::Directory => {
            std::fs::remove_file(list).expect("remove the list");
            std::fs::create_dir(list).expect("a directory at the list");
        }
        AtList::Link(to) => {
            match std::fs::remove_file(list) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    panic!("remove the list: {e}")
                }
                _ => {}
            }
            std::os::unix::fs::symlink(to, list).expect("a link at the list");
        }
        AtList::Foreign(b) => {
            std::fs::write(list, b).expect("rewrite the list");
            std::os::unix::fs::chown(list, Some(65534), Some(65534)).expect("chown the list");
        }
        AtList::Fifo => {
            let _ = std::fs::remove_file(list);
            nix::unistd::mkfifo(list, nix::sys::stat::Mode::from_bits_truncate(0o600))
                .expect("a FIFO at the list");
        }
        // The variant before may have left nothing there (a
        // directory, removed after it).
        AtList::Nothing => match std::fs::remove_file(list) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                panic!("remove the list: {e}")
            }
            _ => {}
        },
    }
}

/// Review cr-2094eo th-xxwsn0 and th-15363o: a restore that finds a list it
/// does not read changes nothing. qualify and its suite killed mid-case
/// (the unit stopped, the configuration rewritten, the suite's cgroups and
/// service paths listed); a process put in one of those listed cgroups;
/// then, in turn, the list's first line made `format 3`, as a newer
/// playpen would write it; that with a byte not UTF-8 after it; the
/// list of format 2 with a byte not UTF-8 within it; and a directory at
/// the list, which cannot be read; and no list at all, with the record
/// there (th-17snet). Each time the restore must keep the
/// record and say why, and must not kill that process, remove its cgroup
/// or any listed path that was there, put back the configuration, or
/// start the unit. With the list put back, the restore ends the record.
fn a_list_of_a_newer_format_is_not_acted_on() {
    use playpen::qualification::pending::{CREATED, RECORD};
    let (config, _) = killed_mid_case("killed-newer-list", true);
    let cfg = playpen::observer::service::CONFIG;
    let rewritten = std::fs::read(cfg).expect("the configuration");
    let list = std::fs::read_to_string(CREATED).expect("the list");
    let cgroup = list
        .lines()
        .filter_map(|l| l.splitn(3, ' ').nth(2))
        .map(std::path::PathBuf::from)
        .find(|p| {
            p.starts_with("/sys/fs/cgroup")
                && p.file_name()
                    .is_some_and(|n| n.to_string_lossy().starts_with("observed-qualify."))
                && p.is_dir()
                && std::fs::read_dir(p).is_ok_and(|d| !d.flatten().any(|e| e.path().is_dir()))
        })
        .unwrap_or_else(|| panic!("no listed leaf cgroup of the suite's is there: {list}"));
    // bash, waiting on its input (the guest may have no sleep).
    let mut child = Command::new("/usr/bin/bash")
        .args(["-c", "read -r _"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("bash");
    std::fs::write(cgroup.join("cgroup.procs"), child.id().to_string())
        .unwrap_or_else(|e| panic!("move the process into {}: {e}", cgroup.display()));
    assert!(list.starts_with("format 2\n"), "the list's head: {list:?}");
    let there: Vec<std::path::PathBuf> = list
        .lines()
        .filter_map(|l| {
            let mut w = l.splitn(3, ' ');
            w.next()?.parse::<u64>().ok()?;
            w.next()?.parse::<u64>().ok()?;
            Some(std::path::PathBuf::from(w.next()?))
        })
        .filter(|p| std::fs::symlink_metadata(p).is_ok())
        .collect();
    let mut wrong = Vec::new();
    for (name, bytes, why) in lists_not_read(&list) {
        put_at_list(CREATED, bytes);
        let (code, said, record) = restore_json();
        let alive = child.try_wait().expect("try_wait").is_none();
        let still = cgroup.is_dir();
        let gone: Vec<_> = there
            .iter()
            .filter(|p| std::fs::symlink_metadata(p).is_err())
            .collect();
        let config_left = std::fs::read(cfg).expect("the configuration") == rewritten;
        let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
        show(&format!(
            "{name}: restore {code} {record}: {said}; the process in {} alive {alive}, the cgroup there {still}, listed paths gone {gone:?}, the configuration left {config_left}, the unit active {active}",
            cgroup.display(),
        ));
        if (code, record.as_str()) != (1, "kept")
            || !said.contains(why)
            || !alive
            || !still
            || !gone.is_empty()
            || !config_left
            || active
        {
            wrong.push(format!("{name}: {code} {record} {said}"));
        }
        if std::path::Path::new(CREATED).is_dir() {
            std::fs::remove_dir(CREATED).expect("remove the directory");
        }
        if std::fs::symlink_metadata(CREATED).is_ok_and(|m| {
            !m.is_dir() && (!m.is_file() || std::os::unix::fs::MetadataExt::uid(&m) != 0)
        }) {
            std::fs::remove_file(CREATED).expect("remove what was put at the list");
        }
        if !active && alive && still && gone.is_empty() && config_left {
            continue;
        }
        break;
    }
    let _ = child.kill();
    let _ = child.wait();
    std::fs::write(CREATED, list).expect("put back the list");
    let (c2, s2, r2) = restore_json();
    show(&format!("with format 2 again: restore {c2} {r2}: {s2}"));
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(
        wrong.is_empty(),
        "a restore acted on a list it does not read, or did not say why: {wrong:#?}"
    );
    assert_eq!((c2, r2.as_str()), (0, "removed"), "{s2}");
    as_found(&config);
}

/// The type of what is at `path`, by lstat: "link to …", "directory",
/// "file", "absent" or another type.
fn entry_kind(path: &str) -> String {
    match std::fs::symlink_metadata(path) {
        Err(e) => format!("absent ({})", e.kind()),
        Ok(m) if m.file_type().is_symlink() => format!(
            "link to {:?}",
            std::fs::read_link(path).map(|l| l.display().to_string())
        ),
        Ok(m) if m.is_dir() => "directory".to_owned(),
        Ok(m) if m.is_file() => "file".to_owned(),
        Ok(m) => format!("{:?}", m.file_type()),
    }
}

/// Review cr-1uyjza th-1xr845, for [`record_not_a_file`] with its record
/// and list in place and the unit stopped: the state directory moved
/// aside, and at its path in turn a link to it and a link to a path not
/// there. Each time the restore, status and qualify must refuse, naming
/// it, and nothing may change (the record kept where it is, the unit not
/// started). Then the directory put back. What was wrong, one line each.
fn state_dir_not_a_dir() -> Vec<String> {
    use playpen::qualification::pending::DIR;
    let moved = format!("{DIR}.aside");
    std::fs::rename(DIR, &moved).expect("move the state directory aside");
    let mut wrong = Vec::new();
    for (name, to) in [
        ("a link to the state directory moved aside", moved.clone()),
        ("a link to a path not there", format!("{DIR}.gone")),
    ] {
        std::os::unix::fs::symlink(&to, DIR).expect("the link");
        let (code, said, record) = restore_json();
        let (status_code, status_said) = playpen(&["observer", "status"]);
        let (begin_code, begin_said) = playpen(&[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            TESTS,
        ]);
        let kept = std::fs::symlink_metadata(format!("{moved}/pending.json")).is_ok();
        let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
        show(&format!(
            "{name}: restore {code} {record}: {said}; status {status_code}; qualify {begin_code}; the record kept {kept}, the unit active {active}"
        ));
        let named = "is not qualify's state directory";
        if code == 0
            || record != "kept"
            || !said.contains(named)
            || status_code == 0
            || !status_said.contains(named)
            || begin_code != 1
            || !begin_said.contains(named)
            || !kept
            || active
        {
            wrong.push(format!(
                "{name}: restore {code} {record} [{said}]; status {status_code}; qualify {begin_code}; record kept {kept}; active {active}"
            ));
        }
        // Independent review F1: its way out says to check the host first,
        // for once it is removed the restore finds no record.
        let warned = said.contains("check by hand that the host is as before qualify")
            && said.contains("the restore finds no record");
        std::fs::remove_file(DIR).expect("remove the link");
        if to != moved {
            if !warned {
                wrong.push(format!(
                    "{name}: no warning to check the host first: {said}"
                ));
            }
            // Followed: the link removed, the restore finds no record, and
            // with the host as the suite left it (the record moved aside)
            // names qualify's traces and exits 1, not 0 (bn-3jgh, F2).
            let (code, said, record) = restore_json();
            let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
            show(&format!(
                "{name}, removed: restore {code} {record}: {said}; the unit active {active}"
            ));
            if code != 1
                || record != "none"
                || !said.contains("no pending-restore record")
                || !said.contains("qualify's traces are on the host")
            {
                wrong.push(format!(
                    "{name}, removed: restore {code} {record} [{said}]; active {active}"
                ));
            }
        }
    }
    std::fs::rename(&moved, DIR).expect("put the state directory back");
    wrong
}

/// What is at `path` removed: a directory (empty), or a link itself,
/// never what it leads to.
fn remove_entry(path: &str) {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => std::fs::remove_dir(path).expect("remove the directory"),
        Ok(_) => std::fs::remove_file(path).expect("remove the entry"),
        Err(_) => {}
    }
}

/// [`record_not_a_file`]'s begin over a link that leads nowhere at the
/// record, with a list left: qualify's exit, whether it said the entry is
/// not a record, and what is at the list and the record after.
fn begin_over_a_link() -> (i32, bool, String, String) {
    use playpen::qualification::pending::{CREATED, DIR, RECORD};
    state_dir_there();
    std::fs::write(CREATED, b"format 2\n").expect("a list left");
    std::os::unix::fs::symlink(format!("{DIR}/pending.json.gone"), RECORD).expect("the link");
    let (code, said) = playpen(&[
        "--format",
        "json",
        "qualify",
        "--profile",
        "observed-native",
        "--tests",
        TESTS,
    ]);
    let (list_then, record_then) = (entry_kind(CREATED), entry_kind(RECORD));
    show(&format!(
        "begin over a link at the record: qualify {code}: {said}; then the list {list_then}, the record {record_then}"
    ));
    let _ = std::fs::remove_file(RECORD);
    let _ = std::fs::remove_file(CREATED);
    (
        code,
        said.contains("is not a record qualify made"),
        list_then,
        record_then,
    )
}

/// bn-3jo1 (found by bn-29eg's plant, review cr-1sa7l7 th-o0krl8): an
/// entry at the record's path that is not a regular file of root's is not
/// taken for a record, nor for no record. qualify and its suite killed
/// mid-case (the unit stopped, the configuration rewritten, the list
/// there); the record moved aside; then, in turn, at its path: a link to a
/// path that is not there, a directory, and a link to the record moved
/// aside, and a copy of the record of another user's. Each time the restore must keep what is there and say so with a
/// way out by hand, change nothing (the configuration left, the unit not
/// started, the list as it was); qualify must refuse to begin, leaving the
/// list and what is there; and `playpen observer status` must not say
/// there is no record. With the record put back as it was, the restore
/// ends it and the host is as found. First, with the unit running, a list
/// left and a link that leads nowhere at the record: qualify must refuse
/// to begin, the list and the link left (at d2a8b6e4 begin removed the
/// list and then failed to make the record over the link).
fn record_not_a_file() {
    use playpen::qualification::pending::{CREATED, DIR, LAST_START, RECORD};
    // First, on the host as found with the unit running.
    let begin_over_link = begin_over_a_link();
    let (config, _) = killed_mid_case("record-not-a-file", true);
    let cfg = playpen::observer::service::CONFIG;
    let rewritten = std::fs::read(cfg).expect("the configuration");
    let list = std::fs::read(CREATED).expect("the list");
    let last_start = entry_kind(LAST_START);
    let aside = format!("{DIR}/pending.json.aside");
    std::fs::rename(RECORD, &aside).expect("move the record aside");
    let variants: [(&str, &dyn Fn()); 4] = [
        ("a link to a path not there", &|| {
            std::os::unix::fs::symlink(format!("{DIR}/pending.json.gone"), RECORD)
                .expect("the link");
        }),
        ("a directory", &|| {
            std::fs::create_dir(RECORD).expect("the directory");
        }),
        ("a copy of the record of another user's", &|| {
            std::fs::copy(&aside, RECORD).expect("the copy");
            std::os::unix::fs::chown(RECORD, Some(65534), Some(65534)).expect("chown the copy");
        }),
        // Last: read through it, the record is a record (main followed it).
        ("a link to the record moved aside", &|| {
            std::os::unix::fs::symlink(&aside, RECORD).expect("the link");
        }),
    ];
    let mut wrong = Vec::new();
    for (name, make) in variants {
        make();
        let at = entry_kind(RECORD);
        let (code, said, record) = restore_json();
        let after_restore = entry_kind(RECORD);
        let (begin_code, begin_said) = playpen(&[
            "--format",
            "json",
            "qualify",
            "--profile",
            "observed-native",
            "--tests",
            TESTS,
        ]);
        let after_begin = entry_kind(RECORD);
        let (status_code, status_said) = playpen(&["observer", "status"]);
        let created_kept = std::fs::read(CREATED).ok().as_ref() == Some(&list);
        let start_kept = entry_kind(LAST_START) == last_start;
        let config_left = std::fs::read(cfg).ok().as_ref() == Some(&rewritten);
        let active = systemctl(&["is-active", "--quiet", UNIT]).status.success();
        show(&format!(
            "{name} ({at}): restore {code} {record}: {said}; then {after_restore}; qualify {begin_code}: {begin_said}; then {after_begin}; status {status_code}: {status_said}; the list kept {created_kept}, last-start kept {start_kept}, the configuration left {config_left}, the unit active {active}"
        ));
        if code == 0
            || record != "kept"
            || !said.contains("is not a record qualify made")
            || !said.contains("by hand")
            || after_restore != at
            || begin_code != 1
            || !begin_said.contains("is not a record qualify made")
            || after_begin != at
            || status_code == 0
            || status_said.contains("no pending-restore record")
            || status_said.contains("run as root")
            || !created_kept
            || !start_kept
            || !config_left
            || active
        {
            wrong.push(format!(
                "{name}: restore {code} {record} [{said}] then {after_restore}; qualify {begin_code} then {after_begin}; status {status_code}; list kept {created_kept}, last-start kept {start_kept}, configuration left {config_left}, active {active}"
            ));
        }
        remove_entry(RECORD);
        if !std::path::Path::new(&aside).is_file() || !created_kept {
            break;
        }
    }
    // The way out: the record put back as it was.
    let way_out = std::fs::rename(&aside, RECORD);
    wrong.extend(state_dir_not_a_dir());
    let (c2, s2, r2) = restore_json();
    show(&format!(
        "the record put back ({way_out:?}): restore {c2} {r2}: {s2}"
    ));
    // Then with the unit running and the host as found: a list an ended
    // qualification left, and a link that leads nowhere at the record. A
    // begin that reads it as no record removes the list (begun afresh)
    // and then cannot make the record over the link; it must refuse first.
    if std::fs::symlink_metadata(RECORD).is_ok() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if !systemctl(&["is-active", "--quiet", UNIT]).status.success() {
        start_by_hand();
    }
    assert!(
        wrong.is_empty(),
        "an entry at the record that is not root's file was taken for a record or for none: {wrong:#?}"
    );
    match &begin_over_link {
        (1, true, list, record) if list == "file" && record.starts_with("link to") => {}
        other => panic!(
            "a begin over a link at the record did not refuse, keeping the list and the link: {other:?}"
        ),
    }
    assert_eq!((c2, r2.as_str()), (0, "removed"), "{s2}");
    as_found(&config);
}

/// A runtime drop-in for the unit, removed when dropped (daemon-reload
/// both times).
struct DropIn(&'static str);

impl DropIn {
    fn install(path: &'static str, text: &str) -> Self {
        std::fs::create_dir_all(std::path::Path::new(path).parent().expect("a parent"))
            .expect("mkdir the drop-in directory");
        write(path, text);
        assert!(
            systemctl(&["daemon-reload"]).status.success(),
            "daemon-reload"
        );
        Self(path)
    }
}

impl Drop for DropIn {
    fn drop(&mut self) {
        remove_dropin(self.0);
        let _ = systemctl(&["daemon-reload"]);
    }
}

/// A command for a unit file that waits `secs` s (bash's builtins only:
/// the guest has no `sleep`; `$$` is systemd's `$`).
fn held(secs: u32) -> String {
    format!(
        "/usr/bin/bash -c 'coproc {{ read -r _; }}; read -t {secs} -r _ <&$${{COPROC[0]}}; exit 0'"
    )
}

/// The unit's `ActiveState`.
fn unit_state() -> String {
    String::from_utf8_lossy(&systemctl(&["show", "-p", "ActiveState", "--value", UNIT]).stdout)
        .trim()
        .to_owned()
}

/// Waits up to 60 s for `ok`.
fn wait_for(what: &str, ok: &dyn Fn() -> bool) {
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while !ok() {
        assert!(std::time::Instant::now() < end, "{what} did not come");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Review cr-2094eo th-1xtwsh: a restore that finds the unit `activating`
/// or `deactivating`, the real service serving at its admission socket,
/// removes neither that socket nor starts the unit, and keeps the record.
/// qualify and its suite killed with the unit stopped before any stand-in
/// made anything (the record there). Then the real service started with
/// its `ExecStartPost` held 20 s: `Type=notify`, the unit stays
/// `activating` after the service bound its socket. A restore then; once
/// the unit is active, it stopped with its `ExecStop` held 20 s (the unit
/// `deactivating`, the service still serving), and a restore again. Each
/// time the socket must be the service's, the record kept and the reason
/// said; with the holds gone, the restore ends the record.
fn a_restore_leaves_the_socket_of_a_unit_not_settled() {
    use playpen::qualification::pending::RECORD;
    use std::os::unix::fs::MetadataExt as _;
    let mut trace = UnitTrace::begin();
    let socket = lifecycle::config()
        .shared_dir()
        .join(playpen::observer::admission::SOCKET);
    let stopped = || unit_state() == "inactive";
    let (config, _) = killed_in(
        "killed-unsettled",
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        "OBSERVED_QUALIFY_PLANT_HANG_IN_STANDIN=900",
        &stopped,
        true,
    );
    let ino = || std::fs::symlink_metadata(&socket).ok().map(|m| m.ino());
    let mut rounds = Vec::new();
    let mut wrong = Vec::new();
    for (name, path, key, state) in [
        (
            "activating",
            "/run/systemd/system/playpen-observer.service.d/zz-qualify-held-start.conf",
            "ExecStartPost",
            "activating",
        ),
        (
            "deactivating",
            "/run/systemd/system/playpen-observer.service.d/zz-qualify-held-stop.conf",
            "ExecStop",
            "deactivating",
        ),
    ] {
        let hold = DropIn::install(path, &format!("[Service]\n{key}={}\n", held(20)));
        if state == "activating" {
            let _ = systemctl(&["start", "--no-block", UNIT]);
        } else {
            wait_for("the unit active", &|| unit_state() == "active");
            let _ = systemctl(&["stop", "--no-block", UNIT]);
        }
        wait_for(&format!("the unit {state} with its socket"), &|| {
            unit_state() == state && ino().is_some()
        });
        let before = ino();
        let (code, said, record) = restore_json();
        let after = ino();
        let now = unit_state();
        rounds.push(format!(
            "{name}: the socket {before:?}, after the restore {after:?}, the unit then {now}; restore {code} {record}: {said}"
        ));
        if after != before
            || (code, record.as_str()) != (1, "kept")
            || !said.contains(&format!("{UNIT} is {state}: did not remove a socket"))
        {
            wrong.push(name);
            drop(hold);
            break;
        }
        drop(hold);
    }
    wait_for("the unit settled", &|| {
        matches!(unit_state().as_str(), "inactive" | "failed" | "active")
    });
    let (c, last_said, r) = restore_json();
    rounds.push(format!("with the holds gone: restore {c} {r}: {last_said}"));
    show(&rounds.join("\n"));
    show(&trace.dump());
    if std::path::Path::new(RECORD).exists() {
        let (c, s, r) = restore_json();
        show(&format!("cleanup restore {c} {r}: {s}"));
    }
    if unit_state() != "active" {
        start_by_hand();
    }
    assert!(
        wrong.is_empty(),
        "a restore removed the socket of a unit not settled, or ended the record, or did not say why ({wrong:?}): {rounds:#?}"
    );
    assert_eq!((c, r.as_str()), (0, "removed"), "{last_said}");
    as_found(&config);
}
