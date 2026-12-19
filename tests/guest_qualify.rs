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
//!
//! The service must start single-threaded and the parties are forked, so
//! this target has no libtest harness, as `guest_lifecycle`.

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

const CASES: [(&str, Case); 20] = [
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
        "plant_a_suite_killed_mid_case_is_put_back_by_qualify",
        suite_killed,
    ),
    (
        "plant_qualify_killed_with_its_suite_leaves_a_record_that_refuses_until_restored",
        qualify_killed,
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
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
        let _ = std::io::stdout().flush();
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
                let _ = systemctl(&["start", UNIT]);
            }
        }
    }
    // Nothing of the test may hold /out when it ends, or the guest cannot
    // unmount it and print its end marker: the service (it writes
    // /var/log/playpen, bound from /out) is stopped, and a process a case
    // left holding a file there fails the run.
    let _ = systemctl(&["stop", UNIT]);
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
        chosen.len() - failed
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
    let case = "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release";
    let config = std::fs::read(playpen::observer::service::CONFIG).expect("the configuration");
    let dir = wrapper(
        name,
        &[case],
        &format!(
            "if [ \"${{@: -1}}\" = {case} ]; then export OBSERVED_QUALIFY_PLANT_HANG_IN_STANDIN=900; fi\nexec \"$SUITE\" \"$@\""
        ),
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
    // The hang: the unit stopped and the configuration rewritten.
    let end = std::time::Instant::now() + Duration::from_secs(600);
    loop {
        let stopped = !systemctl(&["is-active", "--quiet", UNIT]).status.success();
        let changed =
            std::fs::read(playpen::observer::service::CONFIG).ok() != Some(config.clone());
        if stopped && changed {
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
    let (in_systemctl, during) = in_its_systemctl(&mut install);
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
    // (`/proc/locks` names only the process that took it).
    let holders = holding(std::path::Path::new(playpen::qualification::pending::LOCK));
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
        said.contains("observer install or uninstall is running"),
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
/// whether it got one, and the processes with the lock file open then.
fn in_its_systemctl(install: &mut std::process::Child) -> (bool, Vec<String>) {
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
            let during = holding(std::path::Path::new(playpen::qualification::pending::LOCK));
            show(&format!(
                "install {parent} stopped in its child {:?}; the lock file is open in: {during:?}; /proc/locks:\n{}",
                String::from_utf8_lossy(&cmd).replace('\0', " "),
                std::fs::read_to_string("/proc/locks").unwrap_or_default()
            ));
            return (true, during);
        }
        if install.try_wait().expect("try_wait").is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    (false, Vec::new())
}

/// Every `/proc/PID/fd/N` that refers to `path`'s file (same device and
/// inode), as `PID (comm) fd N`; panics if `path` cannot be read.
fn holding(path: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    let want = std::fs::metadata(path).expect("the lock file");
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
            if std::fs::metadata(fd.path())
                .is_ok_and(|m| m.dev() == want.dev() && m.ino() == want.ino())
            {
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
