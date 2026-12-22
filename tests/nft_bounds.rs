//! bn-2u0e: an `nft` that does not answer, errs or prints garbage costs a
//! bounded wait and a nonzero exit, never a hung launcher or a run that
//! exits 0 not knowing whether `--on-drop stop` should have stopped it.
//!
//! `PLAYPEN_NFT` is a shell wrapper around the real `nft` that misbehaves
//! in one way at one kind of call (the ruleset load, the live readings of
//! the `dropped` counter, or the listings of the table after the first),
//! and is the real `nft` otherwise. These are failures of a real nft the
//! plan defends against (§14.35): it hangs, errs or prints garbage; it does
//! not fork escaping children.
//!
//! Each run is bounded by the test itself: playpen is the leader of a
//! session, and a run past its limit is killed with everything in that
//! session, and the test fails saying so.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::Read as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
use nix::unistd::Pid;
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

/// Why the sandbox cannot run here, if it cannot.
fn skip_reason() -> Option<String> {
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces").unwrap_or_default();
    if max.trim().is_empty() || max.trim() == "0" {
        return Some("user namespaces are not available".into());
    }
    real_nft().map_or_else(|| Some("nft is not installed".into()), |_| None)
}

macro_rules! require {
    () => {
        if let Some(why) = skip_reason() {
            eprintln!("SKIPPED: {why}");
            return;
        }
    };
}

fn real_nft() -> Option<PathBuf> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .into_iter()
        .map(|d| Path::new(d).join("nft"))
        .find(|p| p.is_file())
}

fn tmpdir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nft-bounds-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
    dir
}

/// The wrapper, in `dir`, misbehaving as `mode` says:
/// - `load-sleep`: `nft -f` reads the ruleset, then sleeps;
/// - `counter-error`, `counter-garbage`, `counter-sleep`: a listing of the
///   `dropped` counter (each live reading) fails, prints what is not JSON,
///   or sleeps;
/// - `final-error`: a listing of the table after the first (the
///   verification) fails;
/// - `counter-sleep-once`: the first listing of the `dropped` counter
///   sleeps (and is killed at its deadline), the rest are real (bn-j5kv);
/// - `cut-sleep`: the cut (`add element`) sleeps (bn-j5kv);
/// - `cut-slow`: the cut takes 1.35 s of its 1.5 s and succeeds; each
///   read-back (`list set`) is counted in `dir/readbacks` (bn-3cwg).
///
/// Each process that sleeps writes its PID to `dir/sleepers`.
fn wrapper(dir: &Path, mode: &str) -> PathBuf {
    let real = real_nft().unwrap_or_else(|| panic!("no nft"));
    let script = format!(
        r#"#!/bin/sh
D='{dir}'; MODE='{mode}'
case " $* " in
*" -f "*)
    if [ "$MODE" = load-sleep ]; then cat >/dev/null; echo $$ >>"$D/sleepers"; exec sleep 600; fi ;;
*" list counter "*)
    case "$MODE" in
    counter-error) echo 'simulated: the counter listing failed' >&2; exit 1 ;;
    counter-garbage) echo 'this is not JSON'; exit 0 ;;
    counter-sleep) echo $$ >>"$D/sleepers"; exec sleep 600 ;;
    counter-sleep-once)
        if mkdir "$D/slept" 2>/dev/null; then echo $$ >>"$D/sleepers"; exec sleep 600; fi ;;
    esac ;;
*" add element "*)
    if [ "$MODE" = cut-sleep ]; then echo $$ >>"$D/sleepers"; exec sleep 600; fi
    if [ "$MODE" = cut-slow ]; then sleep 1.35; fi ;;
*" list set "*)
    echo $$ >>"$D/readbacks" ;;
*" list table "*)
    n=$(cat "$D/tables" 2>/dev/null || echo 0); n=$((n + 1)); echo $n >"$D/tables"
    if [ "$MODE" = final-error ] && [ $n -gt 1 ]; then echo 'simulated: the table listing failed' >&2; exit 1; fi ;;
esac
exec '{real}' "$@"
"#,
        dir = dir.display(),
        real = real.display()
    );
    let path = dir.join("nft");
    std::fs::write(&path, script).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));
    path
}

/// What a run left.
struct Ran {
    /// `None` when it had not exited within the test's limit.
    code: Option<i32>,
    took: Duration,
    stderr: String,
    report: Value,
    /// The wrapper's sleepers still alive once playpen had exited.
    sleepers_left: Vec<String>,
}

/// Runs `playpen run --report DIR/report.json ARGS` with `nft` as
/// `PLAYPEN_NFT`, for at most `limit`; then kills what is left of its
/// session.
fn run(dir: &Path, nft: &Path, args: &[&str], limit: Duration) -> Ran {
    let err_path = dir.join("stderr");
    let mut cmd = Command::new(BIN);
    cmd.args(["run", "--report"])
        .arg(dir.join("report.json"))
        .args(args)
        .env("PLAYPEN_NFT", nft)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&err_path).unwrap_or_else(|e| panic!("{e}")));
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let start = Instant::now();
    let mut child = cmd.spawn().unwrap_or_else(|e| panic!("{e}"));
    let sid = child.id().to_string();
    let leader = i32::try_from(child.id()).unwrap_or_else(|e| panic!("{e}"));
    // Seen to end but not reaped (WNOWAIT): until then nobody else can get
    // its PID, which is the session's number for the pkill below.
    let ended = loop {
        let st = waitid(
            Id::Pid(Pid::from_raw(leader)),
            WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
        )
        .unwrap_or_else(|e| panic!("{e}"));
        if st != WaitStatus::StillAlive {
            break true;
        }
        if start.elapsed() > limit {
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let took = start.elapsed();
    let sleepers_left: Vec<String> = std::fs::read_to_string(dir.join("sleepers"))
        .unwrap_or_default()
        .lines()
        .filter(|p| Path::new(&format!("/proc/{p}")).exists())
        .map(str::to_owned)
        .collect();
    // Whatever is left of the session, playpen itself when it hung. A
    // sleeper outside it is only named, in `sleepers_left`: its PID alone
    // does not show that it is this test's.
    let _ = Command::new("pkill").args(["-KILL", "-s", &sid]).status();
    let st = child.wait().unwrap_or_else(|e| panic!("{e}"));
    let code = ended.then(|| st.code().unwrap_or(-1));
    let mut stderr = String::new();
    let _ = std::fs::File::open(&err_path).and_then(|mut f| f.read_to_string(&mut stderr));
    let report = std::fs::read_to_string(dir.join("report.json"))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    Ran {
        code,
        took,
        stderr,
        report,
        sleepers_left,
    }
}

/// An `nft -f` that does not answer refuses the run within the load's
/// bound, starts nothing, says so, and leaves no nft behind (NIT 5 of the
/// bn-1wqu review). At b282f3fb playpen waited for it without bound.
#[test]
fn a_ruleset_load_that_does_not_answer_refuses_the_run_in_a_bounded_time() {
    require!();
    let dir = tmpdir("load");
    let nft = wrapper(&dir, "load-sleep");
    let marker = dir.join("ran");
    let r = run(
        &dir,
        &nft,
        &["--no-network", "--", "touch", marker.to_str().unwrap_or("")],
        Duration::from_secs(60),
    );
    println!(
        "load-sleep: exit {:?} in {:?}; sleepers left {:?}; stderr:\n{}",
        r.code, r.took, r.sleepers_left, r.stderr
    );
    assert!(
        r.code.is_some(),
        "playpen did not exit within 60 s while nft -f did not answer; stderr: {}",
        r.stderr
    );
    assert_eq!(r.code, Some(1), "{}", r.stderr);
    assert!(r.stderr.contains("nothing was run"), "{}", r.stderr);
    assert!(
        r.stderr
            .contains("did not load the ruleset within 10 s and was killed"),
        "{}",
        r.stderr
    );
    assert!(!marker.exists(), "the command ran");
    assert!(
        r.sleepers_left.is_empty(),
        "nft was left running: {:?}",
        r.sleepers_left
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With `--on-drop stop`, a run whose `dropped` counter cannot be read at
/// the end does not know whether a packet tripped the cut, and so never
/// exits 0, as a run whose cut tripped does not (NIT 6 of the bn-1wqu
/// review). With `--on-drop cut` the command's status stands, as it does
/// when the cut tripped. At b282f3fb both exited 0.
#[test]
fn stop_with_the_counters_unread_at_the_end_never_exits_0() {
    require!();
    for (on_drop, want) in [("stop", 1), ("cut", 0)] {
        let dir = tmpdir(&format!("final-{on_drop}"));
        let nft = wrapper(&dir, "final-error");
        let r = run(
            &dir,
            &nft,
            &["--no-network", "--on-drop", on_drop, "--", "true"],
            Duration::from_secs(60),
        );
        println!(
            "final-error, --on-drop {on_drop}: exit {:?}; dropped_error {}; stderr:\n{}",
            r.code, r.report["dropped_error"], r.stderr
        );
        assert!(
            r.report["dropped_error"]
                .as_str()
                .is_some_and(|e| e.contains("simulated: the table listing failed")),
            "the end listing did not fail as planted: {}",
            r.report
        );
        assert_eq!(r.report["exit_code"], 0, "{}", r.report);
        assert!(r.report["egress_cut"].is_null(), "{}", r.report);
        assert_eq!(r.code, Some(want), "--on-drop {on_drop}: {}", r.stderr);
        assert_eq!(r.report["playpen_exit_status"], want, "{}", r.report);
        let why = "with --on-drop stop, a run whose drop counters could not be read at its end never exits 0: a dropped packet may have tripped the cut";
        let line = format!("playpen: exiting with status 1: {why}");
        assert_eq!(
            r.stderr.contains(&line),
            on_drop == "stop",
            "--on-drop {on_drop}: {}",
            r.stderr
        );
        // bn-j5kv: the report says why too, for a reader of the JSON.
        let message = r.report["message"].as_str().unwrap_or_default();
        assert_eq!(
            message.contains(why),
            on_drop == "stop",
            "--on-drop {on_drop}: the report's message {message:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// What [`readings_that_keep_failing`] checks of a run whose every live
/// reading failed as `mode`: playpen stopped the command (60 s) as at a
/// drop within `within`, said so, and does not exit 0.
fn readings_that_keep_failing(mode: &str, within: Duration) {
    let dir = tmpdir(mode);
    let nft = wrapper(&dir, mode);
    let r = run(
        &dir,
        &nft,
        &["--no-network", "--on-drop", "stop", "--", "sleep", "60"],
        Duration::from_secs(120),
    );
    println!(
        "{mode}: exit {:?} in {:?}; stop_reason {}; sleepers left {:?}; stderr:\n{}",
        r.code, r.took, r.report["stop_reason"], r.sleepers_left, r.stderr
    );
    assert!(
        r.took < within,
        "{mode}: the command was not stopped: playpen exited {:?} after {:?}",
        r.code,
        r.took
    );
    assert!(
        r.stderr
            .contains("--on-drop stop cannot see a drop, so the command is stopped"),
        "{mode}: {}",
        r.stderr
    );
    assert!(
        r.report["stop_reason"]
            .as_str()
            .is_some_and(|s| s.starts_with(
                "the drop counters could no longer be read (the readings have failed for "
            ) && s.ends_with("so a drop could not be seen (--on-drop stop)")),
        "{mode}: {}",
        r.report["stop_reason"]
    );
    assert_eq!(r.code, Some(143), "{mode}: {}", r.stderr);
    assert!(
        r.sleepers_left.is_empty(),
        "{mode}: nft was left running: {:?}",
        r.sleepers_left
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// SHOULD 1 of the bn-1wqu review, round 2: `--on-drop stop` with every
/// live reading failing (nft errs) stops the command as when a listing is
/// left running, rather than run on blind. At b282f3fb the command ran its
/// 60 s.
#[test]
fn stop_stops_the_command_when_every_reading_errs() {
    require!();
    readings_that_keep_failing("counter-error", Duration::from_secs(30));
}

/// As above, with nft printing what is not JSON at every reading.
#[test]
fn stop_stops_the_command_when_every_reading_prints_garbage() {
    require!();
    readings_that_keep_failing("counter-garbage", Duration::from_secs(30));
}

/// As above, with nft sleeping at every reading until it is killed at its
/// 10 s deadline: still a nft that dies, so none is left running.
#[test]
fn stop_stops_the_command_when_every_reading_sleeps() {
    require!();
    readings_that_keep_failing("counter-sleep", Duration::from_secs(45));
}

/// The stop because the readings keep failing never exits 0: a command
/// that catches SIGTERM and exits 0 makes playpen exit 1, its own 0 kept in
/// the report (the round-2 review: this branch was not tested on its own).
#[test]
fn a_stop_for_failing_readings_exits_1_when_the_command_exits_0() {
    require!();
    let dir = tmpdir("exit0");
    let nft = wrapper(&dir, "counter-error");
    let r = run(
        &dir,
        &nft,
        &[
            "--no-network",
            "--on-drop",
            "stop",
            "--",
            "sh",
            "-c",
            "trap 'exit 0' TERM; sleep 60 & wait $!; exit 3",
        ],
        Duration::from_secs(120),
    );
    println!(
        "exit0: exit {:?} in {:?}; stop_reason {}; stderr:\n{}",
        r.code, r.took, r.report["stop_reason"], r.stderr
    );
    assert!(
        r.took < Duration::from_secs(30),
        "not stopped: {:?}",
        r.took
    );
    assert_eq!(r.report["exit_code"], 0, "{}", r.report);
    assert_eq!(r.code, Some(1), "{}", r.stderr);
    assert_eq!(r.report["playpen_exit_status"], 1, "{}", r.report);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The PIDs the wrapper wrote to `dir/sleepers`, alive or not.
fn sleepers(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("sleepers"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// bn-j5kv (NIT 3 of the bn-2u0e review): one reading that fails, here by
/// not answering until it is killed at its 10 s deadline, does not stop a
/// healthy run under `--on-drop stop`: the next reading succeeds, and the
/// command runs its 20 s and exits 0. Its failure alone lasts the bound
/// ([`FAILING_BLIND`] in `live_drops`), so a rule that counted one failure
/// would stop it.
#[test]
fn one_reading_that_fails_does_not_stop_a_healthy_run() {
    require!();
    let dir = tmpdir("sleep-once");
    let nft = wrapper(&dir, "counter-sleep-once");
    let r = run(
        &dir,
        &nft,
        &["--no-network", "--on-drop", "stop", "--", "sleep", "20"],
        Duration::from_secs(90),
    );
    println!(
        "counter-sleep-once: exit {:?} in {:?}; stop_reason {}; sleepers {:?}, left {:?}; stderr:\n{}",
        r.code,
        r.took,
        r.report["stop_reason"],
        sleepers(&dir),
        r.sleepers_left,
        r.stderr
    );
    assert_eq!(
        sleepers(&dir).len(),
        1,
        "the first reading did not fail as planted"
    );
    assert!(
        !r.stderr
            .contains("--on-drop stop cannot see a drop, so the command is stopped"),
        "the run was stopped: {}",
        r.stderr
    );
    assert!(r.report["stop_reason"].is_null(), "{}", r.report);
    assert_eq!(r.report["exit_code"], 0, "{}", r.report);
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    assert!(r.took >= Duration::from_secs(20), "{:?}", r.took);
    assert!(
        r.sleepers_left.is_empty(),
        "nft was left running: {:?}",
        r.sleepers_left
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// bn-j5kv (NIT 4 of the bn-2u0e review): stage C's cut is bounded like
/// every other nft. With `--on-drop stop`, a dropped packet trips the cut,
/// and the nft adding it does not answer: C kills it at its deadline,
/// under P's, and answers why; playpen kills the command without the
/// grace, says why the cut failed, and leaves no nft. At 620e9695 C waited
/// for that nft without bound, and P said only that the sandbox did not
/// confirm the cut.
#[test]
fn a_cut_whose_nft_does_not_answer_is_killed_and_said() {
    require!();
    let dir = tmpdir("cut-sleep");
    let nft = wrapper(&dir, "cut-sleep");
    let r = run(
        &dir,
        &nft,
        &[
            "--no-network",
            "--lo-addr",
            "192.0.2.2",
            "--on-drop",
            "stop",
            "--",
            "sh",
            "-c",
            "\"$0\" probe send 192.0.2.2:9581/udp --every-ms 60000 >/dev/null & sleep 30",
            BIN,
        ],
        Duration::from_secs(60),
    );
    println!(
        "cut-sleep: exit {:?} in {:?}; stop_reason {}; sleepers {:?}, left {:?}; stderr:\n{}",
        r.code,
        r.took,
        r.report["stop_reason"],
        sleepers(&dir),
        r.sleepers_left,
        r.stderr
    );
    assert_eq!(sleepers(&dir).len(), 1, "the cut was not asked once");
    assert!(r.code.is_some(), "playpen did not exit within 60 s");
    let want = "egress could not be closed in the firewall (nft add element did not finish in time and was killed with its process group), so the command is killed now with SIGKILL, without the grace";
    assert!(r.stderr.contains(want), "{want:?} not in: {}", r.stderr);
    assert!(
        r.sleepers_left.is_empty(),
        "nft was left running: {:?}",
        r.sleepers_left
    );
    assert!(r.took < Duration::from_secs(20), "{:?}", r.took);
    assert_ne!(r.code, Some(0), "{}", r.stderr);
    let _ = std::fs::remove_dir_all(&dir);
}

/// NIT 2 of bn-j5kv's independent review (bn-3cwg): a cut whose add takes
/// nearly all of C's 1.5 s is not read back by an nft started only to be
/// killed; it fails closed at once, and says why.
#[test]
fn a_cut_left_no_time_to_read_back_starts_no_read_back() {
    require!();
    let dir = tmpdir("cut-slow");
    let nft = wrapper(&dir, "cut-slow");
    let r = run(
        &dir,
        &nft,
        &[
            "--no-network",
            "--lo-addr",
            "192.0.2.2",
            "--on-drop",
            "stop",
            "--",
            "sh",
            "-c",
            "\"$0\" probe send 192.0.2.2:9581/udp --every-ms 60000 >/dev/null & sleep 30",
            BIN,
        ],
        Duration::from_secs(60),
    );
    let readbacks = std::fs::read_to_string(dir.join("readbacks")).unwrap_or_default();
    println!(
        "cut-slow: exit {:?} in {:?}; readbacks {readbacks:?}; stderr:\n{}",
        r.code, r.took, r.stderr
    );
    assert!(r.code.is_some(), "playpen did not exit within 60 s");
    assert_eq!(readbacks, "", "a read-back was started");
    let want = "egress could not be closed in the firewall (the cut could not be confirmed: nft add element left less than 250 ms of the 1500 ms to read it back), so the command is killed now with SIGKILL, without the grace";
    assert!(r.stderr.contains(want), "{want:?} not in: {}", r.stderr);
    assert_ne!(r.code, Some(0), "{}", r.stderr);
    let _ = std::fs::remove_dir_all(&dir);
}
