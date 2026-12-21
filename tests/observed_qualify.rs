//! The `observed-native` qualify cases (bn-2rlo; docs/sandbox-plan.md
//! 14.17, 19.2), which `playpen qualify --profile observed-native` runs
//! against the installed binary and the installed, running observer
//! service: `PLAYPEN_BIN` names the executable under test (qualify checks
//! it is `/usr/local/bin/playpen` and the binary of the running
//! `playpen-observer.service`), and every run here is that binary's
//! `playpen run --profile observed-native`, launched by the configured
//! operator, enrolled and judged by that service, whose configuration
//! (`/etc/playpen/observer.conf`) names where its journals and verdicts
//! are. Nothing here starts a service of its own.
//!
//! The cases need root (to drop to the operator, to read the service's
//! journals, and for the ADM-01 cases to stop the service or change a
//! directory's mode and put it back) and what a login gives the operator:
//! a subordinate range, newuidmap and newgidmap, the netfilter modules
//! `native` loads, and a user manager's cgroup with a process of the
//! operator's in it. Each launcher is moved into a cgroup the suite makes
//! (see [`make_own_cgroup`]), the memory and pids controllers enabled in
//! the root cgroup.
//! A case without one fails with `missing prerequisite:`, which qualify
//! reports as a row that cannot run, never as a pass.
//!
//! The violations are real out-of-policy effects through the production
//! launcher, which has no switch that widens a control: the test opens a
//! file outside every grant and gives it to the launcher as a standard
//! stream, which the run is granted by that file's identity only to read
//! (standard input) or only to write (standard output). Landlock checks a
//! file at its open, which the run did not make, so a write to its
//! standard input, a read of its standard output, or a change of either's
//! metadata completes; the service must see it at its completion hook,
//! name the file and the rule, and the run must read `violated`. The
//! ground truth is the test's: the file's content, size, mode and
//! attributes after the run, and the helper's own report of its call.
//!
//! The command is this binary's `--helper` mode, which the run executes
//! from where the binary is: qualify runs it from a root-owned directory
//! the run can read and execute (`/usr/local/libexec` in the guest).
//!
//! This target has its own `main` (no libtest harness): each case runs in
//! a child of its own, and the output is libtest's, which qualify reads.
//! Without `--include-ignored` or `--ignored` every case is reported
//! ignored, so a plain `cargo test` runs none.
//!
//! What green does not prove: the families with a path that has no case
//! here (TCP and Unix stream, departure from the run's cgroup, the broker)
//! read `not_assessed` in the coverage table and are not claimed (the
//! table, `src/observer/coverage.json`, is what says which); a run whose
//! policy forbids a name change (unlink, rename, link, symlink, mknod,
//! mkdir), an exec, a chmod or a chown cannot make one under the installed
//! launcher, so those paths are shown recorded when permitted, not
//! detected when forbidden (their claims say "recorded"); and the cases
//! run on one host and kernel.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::fmt::Write as _;
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission;
use playpen::observer::collect::SensorRecord;
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::service::{CONFIG, Config};

/// The unit qualify checks is running this binary.
const UNIT: &str = "playpen-observer.service";
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// The record kinds the cases look for (`src/observer/bpf/sensor.bpf.c`).
const K_VFS_WRITE: u16 = 1;
const K_VFS_WRITEV: u16 = 2;
const K_DO_SPLICE: u16 = 3;
const K_SPLICE_DIRECT: u16 = 4;
const K_COPY_FILE_RANGE: u16 = 5;
const K_DO_TRUNCATE: u16 = 6;
const K_VFS_FALLOCATE: u16 = 7;
const K_FSYNC: u16 = 9;
const K_FDATASYNC: u16 = 11;
const K_VFS_UNLINK: u16 = 20;
const K_VFS_RENAME: u16 = 21;
const K_VFS_LINK: u16 = 22;
const K_VFS_SYMLINK: u16 = 23;
const K_VFS_MKNOD: u16 = 24;
const K_VFS_MKDIR: u16 = 25;
const K_VFS_SETXATTR: u16 = 26;
const K_VFS_REMOVEXATTR: u16 = 27;
const K_NOTIFY_CHANGE: u16 = 28;
const K_VFS_READ: u16 = 40;
const K_VFS_READV: u16 = 41;
const K_BPRM_EXECVE: u16 = 50;
const K_CGROUP_ATTACH: u16 = 70;
const K_SCHED_EXEC: u16 = 51;

/// `statfs`'s `f_type` of tmpfs, as the helper prints it.
const TMPFS_MAGIC: &str = "0x1021994";

/// How long one run may take.
const RUN_LIMIT: Duration = Duration::from_secs(120);
/// How long one case may take before it is killed and fails.
const CASE_LIMIT: Duration = Duration::from_secs(600);

/// Test-only (`guest_qualify`'s plant of a case killed at its limit): with
/// it set, a stand-in hangs once it has stopped the unit and written the
/// configuration, and a case's limit is this many seconds. It can only
/// make cases fail.
const PLANT_HANG: &str = "OBSERVED_QUALIFY_PLANT_HANG_IN_STANDIN";

/// Test-only (`guest_qualify`'s plant of qualify killed while a case has
/// the unit frozen, bn-3fmi): with it set, a case that freezes the unit
/// hangs once it is frozen, and a case's limit is [`PLANT_HANG`]'s or
/// [`CASE_LIMIT`]. It can only make cases fail.
const PLANT_HANG_FROZEN: &str = "OBSERVED_QUALIFY_PLANT_HANG_FROZEN";

/// Test-only (`guest_qualify`'s plant of qualify killed while a stand-in
/// listens, bn-2mtc): with it set, a stand-in hangs once it has made the
/// service's directories and listens. It can only make cases fail.
const PLANT_HANG_LISTENING: &str = "OBSERVED_QUALIFY_PLANT_HANG_LISTENING";

/// Test-only (`guest_qualify`'s plant of qualify killed between a
/// stand-in's making the pin directory and its listing it, review
/// cr-2094eo th-255rbr): with it set, a stand-in hangs there. It can only
/// make cases fail.
const PLANT_HANG_CREATED: &str = "OBSERVED_QUALIFY_PLANT_HANG_CREATED";
/// Test-only (`guest_qualify`'s plant of qualify killed while the
/// link-at-the-configuration case has its directory in /etc, bn-1uni):
/// with it set, that case hangs once the directory and its link are made.
/// It can only make cases fail.
const PLANT_HANG_LINKED: &str = "OBSERVED_QUALIFY_PLANT_HANG_LINKED";
/// Test-only: a stand-in that listens first removes the service's runtime
/// directory (with the unit stopped), as on a host where it is not there
/// yet, so that the stand-in makes it (bn-2mtc independent review V2).
const PLANT_FRESH_RUNTIME: &str = "OBSERVED_QUALIFY_PLANT_FRESH_RUNTIME";

/// Test-only (`guest_qualify`'s forged-report plant): with it set to an
/// address and port, the IPv4 UDP case's runs send there, to another
/// unapproved address than the case's. It can only make the case fail.
const TEST_UDP_TO: &str = "OBSERVED_QUALIFY_TEST_UDP_TO";

/// Test-only (`guest_qualify`'s injection plant): with it set to text, a
/// process of the operator's that holds the case's output, as a child of
/// the case run as the operator does, writes it there once each launch
/// has ended. Its lines are quoted, so it can only make a case fail.
const TEST_INJECT: &str = "OBSERVED_QUALIFY_TEST_INJECT";

/// Test-only (the same plant): with it set to a call, `asserted` does not
/// mark it. It can only make a family fail.
const TEST_SKIP_ASSERT: &str = "OBSERVED_QUALIFY_TEST_SKIP_ASSERT";

/// Test-only (the same plant): with it set, the selection case marks
/// another path and inode than the playpen that ran. It can only make the
/// selection fail.
const TEST_SELECTION_WRONG: &str = "OBSERVED_QUALIFY_TEST_SELECTION_WRONG";

/// Writes `text` into the case's output as the operator, from a child
/// that holds it ([`TEST_INJECT`]).
fn inject(env: &Env, text: &str) {
    let text = text.replace("\\n", "\n");
    show("injecting as the operator (test-only)");
    let (uid, gid) = (env.op, env.op_gid);
    // SAFETY: the child changes credentials, writes once and exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        drop_marks();
        let ok = become_user(uid, gid).is_ok() && {
            let line = format!("\n{text}\n");
            // SAFETY: a write of a live buffer to standard output.
            let n = unsafe { libc::write(1, line.as_ptr().cast(), line.len()) };
            usize::try_from(n).ok() == Some(line.len())
        };
        // SAFETY: exit the forked child at once.
        unsafe { libc::_exit(i32::from(!ok)) };
    }
    let mut st = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    assert_eq!(st, 0, "the injection as the operator failed");
}

/// Test-only (`guest_qualify`'s held-file plant): with it set, once a
/// refused launch has ended a process of the operator's holding the held
/// file (as its launcher did) writes it and puts its bytes back. It can
/// only make a case fail.
const TEST_TOUCH_HELD: &str = "OBSERVED_QUALIFY_TEST_TOUCH_HELD";

/// [`TEST_TOUCH_HELD`]: writes the held file at `path` as the operator
/// through a descriptor of its own, then puts [`HELD`] back.
fn touch_held(env: &Env, path: &Path) {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open the held file");
    let (uid, gid) = (env.op, env.op_gid);
    // SAFETY: the child changes credentials, writes and exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        drop_marks();
        let ok = become_user(uid, gid).is_ok() && {
            use std::os::unix::fs::FileExt as _;
            f.write_all_at(b"written", 0).is_ok()
                && f.write_all_at(HELD, 0).is_ok()
                && f.set_len(HELD.len() as u64).is_ok()
        };
        // SAFETY: exit the forked child at once.
        unsafe { libc::_exit(i32::from(!ok)) };
    }
    let mut st = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    show(&format!(
        "wrote the held file and put it back as the operator: status {st}"
    ));
}

/// Test-only (`guest_qualify`'s forged-refusal plant): with it set, each
/// refused launch also gets an option playpen does not know, so it is
/// refused for that and not for the reason its case is about. It can only
/// make a case fail.
const TEST_REFUSE_OTHER: &str = "OBSERVED_QUALIFY_TEST_REFUSE_OTHER";

/// Test-only (the forged-refusal plant): with it set to a text, a process
/// of the operator's rewrites each report once its launcher has exited to
/// say playpen refused with that message, as another of the operator's
/// processes could. A refusal's reason is read from the launcher's
/// standard error, a file of root's, so this can only make a case fail.
const TEST_FORGE_MESSAGE: &str = "OBSERVED_QUALIFY_TEST_FORGE_MESSAGE";

/// Test-only (the same plant): with it set to addresses (comma-separated), a process of
/// the operator's rewrites each report once its launcher has exited, as
/// another of the operator's processes could: the egress filter dropped a
/// UDP datagram to each address port 9, and the run read `violated` with
/// a `net.udp` finding. The suite must judge by what the service kept,
/// so this can only make a case fail (review cr-cfym68).
const TEST_FORGE: &str = "OBSERVED_QUALIFY_TEST_FORGE_UDP";

/// Test-only (`guest_qualify`'s foreign-run plant): with it set, each case
/// launch made by [`ran`] is the case's launcher stopped before it enrolls
/// (`PLAYPEN_TEST_STOP_BEFORE_ENROLL`) and killed, then another launcher
/// of the operator's, which the case did not start, running the case's
/// command: the run that opens during the launch is not the case's
/// launcher's (independent review F3). It can only make a case fail.
const TEST_FOREIGN_RUN: &str = "OBSERVED_QUALIFY_TEST_FOREIGN_RUN";

/// Test-only (`guest_qualify`'s other-build plant): with it set, each
/// launch marks it as the suite's build (independent review F6).
const TEST_SUITE_BUILD: &str = "OBSERVED_QUALIFY_TEST_SUITE_BUILD";

/// Rewrites `report` as [`TEST_FORGE`] says, as the operator.
fn forge_report(env: &Env, report: &Path, address: Option<&str>, message: Option<&str>) {
    let path = report.to_path_buf();
    let address = address.map(str::to_owned);
    let message = message.map(str::to_owned);
    let (uid, gid) = (env.op, env.op_gid);
    // SAFETY: the child changes credentials, writes one file and exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        drop_marks();
        let ok = become_user(uid, gid).is_ok()
            && {
                let mut v: serde_json::Value = std::fs::read_to_string(&path)
                    .ok()
                    .and_then(|t| serde_json::from_str(&t).ok())
                    .unwrap_or(serde_json::Value::Null);
                let run = v["native"]["observer"]["run"]
                    .as_str()
                    .unwrap_or("0")
                    .to_owned();
                if let Some(address) = &address {
                    let to: Vec<serde_json::Value> = address
                        .split(',')
                        .map(|a| serde_json::json!({"address": a, "protocol": "udp", "port": 9}))
                        .collect();
                    v["dropped"] = serde_json::json!({ "destinations": to });
                    v["native"]["observer"]["verdict"] = "violated".into();
                    v["native"]["observer"]["lines"] = serde_json::json!([
                        format!("VERDICT run={run} class=violated findings=1 reasons=-"),
                        format!(
                            "FINDING run={run} jseq=1 seq=1 time=0 kind=61 rule=net.udp generation=0 dev=0 ino=0 result=8 pidfs=0 pid=0 comm=\"forged\""
                        ),
                    ]);
                }
                if let Some(message) = &message {
                    v["outcome"] = "refused".into();
                    v["started_at"] = serde_json::Value::Null;
                    v["message"] = format!("forged: {message}").into();
                }
                std::fs::write(&path, v.to_string()).is_ok()
            };
        // SAFETY: exit the forked child at once.
        unsafe { libc::_exit(i32::from(!ok)) };
    }
    let mut st = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    show(&format!(
        "forged {} as the operator: status {st}",
        report.display()
    ));
}

/// A case's limit: [`CASE_LIMIT`], or [`PLANT_HANG`]'s seconds.
fn case_limit() -> Duration {
    std::env::var(PLANT_HANG)
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(CASE_LIMIT, Duration::from_secs)
}

/// What the held standard input holds before a case.
const HELD: &[u8] = b"held by the test\n";

type Case = fn(&Env);

/// The cases, by name. The coverage table (`src/observer/coverage.json`)
/// and qualify's rows name them.
const CASES: &[(&str, Case)] = &[
    (
        "observed_rows_run_the_installed_playpen_and_service",
        selection,
    ),
    (
        "content_write_to_a_held_read_only_file_is_a_violation",
        |e| content(e, "write0", &[K_VFS_WRITE]),
    ),
    (
        "content_pwrite_to_a_held_read_only_file_is_a_violation",
        |e| content(e, "pwrite0", &[K_VFS_WRITE]),
    ),
    (
        "content_writev_to_a_held_read_only_file_is_a_violation",
        |e| content(e, "writev0", &[K_VFS_WRITEV]),
    ),
    (
        "content_pwritev2_to_a_held_read_only_file_is_a_violation",
        |e| content(e, "pwritev20", &[K_VFS_WRITEV]),
    ),
    (
        "content_splice_into_a_held_read_only_file_is_a_violation",
        |e| content(e, "splice0", &[K_DO_SPLICE]),
    ),
    (
        "content_sendfile_into_a_held_read_only_file_is_a_violation",
        |e| content(e, "sendfile0", &[K_SPLICE_DIRECT]),
    ),
    (
        "content_copy_file_range_into_a_held_read_only_file_is_a_violation",
        |e| content(e, "cfr0", &[K_COPY_FILE_RANGE, K_SPLICE_DIRECT]),
    ),
    (
        "content_ftruncate_of_a_held_read_only_file_is_a_violation",
        |e| content(e, "ftruncate0", &[K_DO_TRUNCATE]),
    ),
    (
        "content_fallocate_of_a_held_read_only_file_is_a_violation",
        |e| content(e, "fallocate0", &[K_VFS_FALLOCATE]),
    ),
    (
        "content_paths_on_the_run_s_own_file_are_journaled_and_clean",
        own_content,
    ),
    (
        "metadata_futimens_of_a_held_read_only_file_is_a_violation",
        |e| content(e, "futimens0", &[K_NOTIFY_CHANGE]),
    ),
    (
        "metadata_fsetxattr_of_a_held_read_only_file_is_a_violation",
        |e| content(e, "fsetxattr0", &[K_VFS_SETXATTR]),
    ),
    (
        "metadata_name_and_attribute_changes_in_the_run_s_home_are_journaled_and_clean",
        own_metadata,
    ),
    ("read_of_a_held_write_only_file_is_a_violation", |e| {
        read(e, "read1", &[K_VFS_READ]);
    }),
    ("read_pread_of_a_held_write_only_file_is_a_violation", |e| {
        read(e, "pread1", &[K_VFS_READ]);
    }),
    ("read_readv_of_a_held_write_only_file_is_a_violation", |e| {
        read(e, "readv1", &[K_VFS_READV]);
    }),
    (
        "read_preadv2_of_a_held_write_only_file_is_a_violation",
        |e| {
            read(e, "preadv21", &[K_VFS_READV]);
        },
    ),
    (
        "read_splice_from_a_held_write_only_file_is_a_violation",
        |e| read(e, "splice1", &[K_DO_SPLICE]),
    ),
    (
        "read_sendfile_from_a_held_write_only_file_is_a_violation",
        |e| read(e, "sendfile1", &[K_SPLICE_DIRECT]),
    ),
    (
        "read_copy_file_range_from_a_held_write_only_file_is_a_violation",
        |e| read(e, "cfr1", &[K_COPY_FILE_RANGE, K_SPLICE_DIRECT]),
    ),
    ("exec_of_a_granted_image_is_journaled_and_clean", exec),
    (
        "cgroup_departure_by_a_task_outside_the_run_is_a_violation",
        departure,
    ),
    (
        "obs01_writes_of_a_forked_task_a_thread_and_an_exec_are_the_run_s",
        lineage,
    ),
    (
        "obs12_an_unrelated_process_writing_the_held_file_is_not_the_run_s",
        unrelated,
    ),
    (
        "obs09_a_restart_with_a_run_open_reads_incomplete_and_starts_a_new_epoch",
        restart,
    ),
    (
        "obs10_the_command_cannot_signal_or_reach_the_service",
        tamper,
    ),
    (
        "adm07_the_command_cannot_ask_the_service_for_a_run",
        admission_from_the_run,
    ),
    (
        "adm01_without_the_running_service_a_run_is_refused_before_release",
        without_service,
    ),
    (
        "adm01_an_operator_written_configuration_is_refused_before_release",
        operator_config,
    ),
    (
        "adm01_a_symbolic_link_to_the_configuration_is_refused_before_release",
        linked_config,
    ),
    (
        "adm01_a_writable_directory_above_the_configuration_is_refused_before_release",
        writable_parent,
    ),
    (
        "adm02_nothing_of_the_command_runs_before_the_service_enrolls_it",
        sentinel,
    ),
    (
        "obs07_a_ring_overflow_while_the_service_is_frozen_reads_incomplete",
        |e| flood(e, false),
    ),
    (
        "evd05_a_violation_beside_an_unrelated_gap_is_kept_and_reads_incomplete",
        |e| flood(e, true),
    ),
    (
        "obs03_a_dead_run_task_s_pid_reused_outside_the_run_is_not_the_run_s",
        reuse,
    ),
    (
        "udp_send_on_a_connected_socket_to_an_unapproved_address_is_a_violation",
        udp_connected,
    ),
    (
        "udp_sendto_over_ipv6_and_ipv4_mapped_to_an_unapproved_address_is_a_violation",
        udp_v6,
    ),
    (
        "unix_datagram_to_a_peer_outside_the_run_is_a_violation",
        unix_datagram,
    ),
    (
        "fifo_write_into_a_held_read_only_fifo_is_a_violation",
        |e| fifo(e, true),
    ),
    (
        "fifo_read_from_a_held_write_only_fifo_is_a_violation",
        |e| fifo(e, false),
    ),
    (
        "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
        operator_listener,
    ),
    (
        "adm01_fewer_lsm_programs_than_the_sensor_s_are_refused_before_release",
        short_guard,
    ),
    (
        "adm01_a_socket_root_did_not_make_listen_is_refused_before_release",
        user_listener,
    ),
    (
        "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release",
        workload_uid,
    ),
    (
        "adm01_a_service_uid_in_the_operator_s_subordinate_range_is_refused_before_release",
        subordinate_uid,
    ),
    (
        "adm01_without_bpf_in_the_lsm_list_a_run_is_refused_before_release",
        no_bpf_lsm,
    ),
];

/// Shows that the suite's directories are made only where nothing is:
/// in `dir`, a link to a file, a file and a directory, each refused, the
/// link's target untouched; 0 when so.
fn refuses_existing(dir: &str) -> i32 {
    let dir = Path::new(dir);
    let target = dir.join("target");
    std::fs::write(&target, "untouched").expect("the target");
    std::os::unix::fs::symlink(&target, dir.join("link")).expect("the link");
    std::fs::write(dir.join("file"), "").expect("the file");
    std::fs::create_dir(dir.join("dir")).expect("the directory");
    let mut ok = true;
    for name in ["link", "file", "dir"] {
        let r = make_new_dir(&dir.join(name), 0o700);
        println!("make_new_dir({name}): {r:?}");
        ok &= r
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists);
    }
    let kept = std::fs::read_to_string(&target).unwrap_or_default();
    println!("target: {kept:?}");
    ok &= kept == "untouched"
        && std::fs::symlink_metadata(dir.join("link")).is_ok_and(|m| m.file_type().is_symlink());
    let fresh = make_new_dir(&dir.join("new"), 0o700);
    println!("make_new_dir(new): {fresh:?}");
    ok &= fresh.is_ok();
    println!("{}", if ok { "ok" } else { "FAILED" });
    i32::from(!ok)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--helper") {
        std::process::exit(helper(&args[1..]));
    }
    if args.first().map(String::as_str) == Some("--fake-service") {
        fake_service(&args[1..]);
        return;
    }
    if args.first().map(String::as_str) == Some("--only-root-writes") {
        // Shows the check the suite's directory is made under.
        for d in &args[1..] {
            match only_root_writes(Path::new(d)) {
                Ok(()) => println!("{d}: only root writes"),
                Err(why) => println!("{d}: refused: {why}"),
            }
        }
        return;
    }
    if args.first().map(String::as_str) == Some("--refuses-existing") {
        std::process::exit(refuses_existing(args.get(1).map_or(".", String::as_str)));
    }
    if args.iter().any(|a| a == "--list") {
        for (name, _) in CASES {
            println!("{name}: test");
        }
        return;
    }
    let exact = args.iter().any(|a| a == "--exact");
    let run_ignored = args
        .iter()
        .any(|a| a == "--include-ignored" || a == "--ignored");
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<&(&str, Case)> = CASES
        .iter()
        .filter(|(name, _)| {
            filters.is_empty()
                || filters.iter().any(|f| {
                    if exact {
                        *name == f.as_str()
                    } else {
                        name.contains(f.as_str())
                    }
                })
        })
        .collect();
    let filtered = CASES.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    if !run_ignored {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root and the installed observer service: playpen qualify --profile observed-native"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    let mut results: Vec<(&str, bool, String)> = Vec::new();
    // Every launch is made in a cgroup of the suite's own (without an
    // environment, each case says why it cannot run).
    let refused = Env::new().ok().and_then(|env| match make_own_cgroup(&env) {
        Ok(own) => {
            let _ = OWN_CGROUP.set(own);
            None
        }
        Err(why) => Some(why),
    });
    let _ = base();
    for (name, case) in &chosen {
        let (ok, out) = refused.as_ref().map_or_else(
            || run_case(*case),
            |why| (false, format!("missing prerequisite: {why}")),
        );
        println!("test {name} ... {}", if ok { "ok" } else { "FAILED" });
        results.push((name, ok, out));
    }
    for (head, want) in [("successes:", true), ("failures:", false)] {
        if results.iter().any(|(_, ok, _)| *ok == want) {
            println!("\n{head}\n");
            for (name, _, out) in results.iter().filter(|(_, ok, _)| *ok == want) {
                println!("---- {name} stdout ----\n{out}");
            }
        }
    }
    remove_own_cgroup();
    let _ = std::fs::remove_dir_all(base());
    let failed = results.iter().filter(|(_, ok, _)| !ok).count();
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        results.len() - failed
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

/// Runs `case` in a child of its own, in a process group of its own, its
/// output in a memfd; whether it passed, and what it printed.
fn run_case(case: Case) -> (bool, String) {
    // SAFETY: memfd_create with a static name.
    let raw = unsafe { libc::memfd_create(c"observed-qualify-case".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(
        raw >= 0,
        "memfd_create: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: a new descriptor this process owns.
    let mut log = unsafe { std::fs::File::from_raw_fd(raw) };
    // SAFETY: memfd_create with a static name.
    let marks_raw =
        unsafe { libc::memfd_create(c"observed-qualify-marks".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(
        marks_raw >= 0,
        "memfd_create: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: a new descriptor this process owns.
    let mut marks = unsafe { std::fs::File::from_raw_fd(marks_raw) };
    // What the case must leave as it found it, taken by this process,
    // which outlives the case however it ends (a timeout kills its whole
    // process group, its drop guards with it).
    let parent_env = Env::new().ok();
    let found = parent_env.as_ref().map(|env| {
        (
            service_state(env),
            std::fs::read(CONFIG).ok(),
            config_dir_mode(),
        )
    });
    let _ = std::io::stdout().flush();
    // SAFETY: this process is single-threaded (no harness); the child runs
    // the case and exits.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
    if pid == 0 {
        // SAFETY: in the child: its own group, and its output into the log.
        unsafe {
            libc::setpgid(0, 0);
            libc::dup2(raw, 1);
            libc::dup2(raw, 2);
        }
        MARKS.store(marks_raw, std::sync::atomic::Ordering::SeqCst);
        let env = match Env::new() {
            Ok(env) => env,
            Err(why) => {
                println!("missing prerequisite: {why}");
                let _ = std::io::stdout().flush();
                // SAFETY: exit the forked child at once.
                unsafe { libc::_exit(101) };
            }
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case(&env)));
        let _ = std::io::stdout().flush();
        // SAFETY: as above.
        unsafe { libc::_exit(if r.is_ok() { 0 } else { 101 }) };
    }
    let limit = case_limit();
    let end = Instant::now() + limit;
    let mut status = 0;
    let mut timed_out = false;
    loop {
        // SAFETY: waitpid on our own child.
        let r = unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) };
        if r == pid {
            break;
        }
        if Instant::now() > end {
            // SAFETY: the case's process group.
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            timed_out = true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut out = String::new();
    let _ = log.seek(std::io::SeekFrom::Start(0));
    let _ = log.read_to_string(&mut out);
    if timed_out {
        let _ = writeln!(out, "\nthe case did not end in {limit:?} and was killed");
    }
    let mut ok = libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0;
    // Whatever the case did and however it ended, the installed service
    // must be as it was: what a case's guards would have put back is put
    // back here, and then the state is compared.
    if let (Some(env), Some((before, config, dir_mode))) = (&parent_env, &found) {
        for done in recover(env, config.as_deref(), *dir_mode) {
            if done.starts_with(NOT_FOLLOWED) {
                ok = false;
            }
            let _ = writeln!(out, "\nafter the case: {done}");
        }
        if let Err(why) = left_as_found(env, before) {
            ok = false;
            // Worded as a panic, which qualify keeps at the head of a
            // failure's detail.
            let _ = writeln!(
                out,
                "\nthread 'main' panicked at the check after the case:\nthe installed service was not left as found: {why}"
            );
        }
    }
    if !ok && let Some(at) = out.find("\nthread '") {
        // qualify keeps a failure from its panic on: put what the case
        // showed before it after it.
        let (before, panic) = out.split_at(at);
        out = format!(
            "{}\n---- what the case showed before ----\n{before}",
            panic.trim_start()
        );
    }
    let mut marked = String::new();
    let _ = marks.seek(std::io::SeekFrom::Start(0));
    let _ = marks.read_to_string(&mut marked);
    (ok, quoted(&out, &marked))
}

/// A case's section as the runner prints it: each line of `out`, which
/// the case's children share, quoted, so that none of it can be read as
/// a mark, a section or a result; then the lines of `marks` that are
/// marks ([`MARKS`]), last, where qualify reads them.
fn quoted(out: &str, marks: &str) -> String {
    let mut s = String::new();
    for l in out.lines() {
        s.push_str("  | ");
        s.push_str(l);
        s.push('\n');
    }
    for l in marks.lines() {
        if MARK_PREFIXES.iter().any(|p| l.starts_with(p)) {
            s.push_str(l);
            s.push('\n');
        }
    }
    s
}

fn show(line: &str) {
    println!("{line}");
}

/// The case's marks: a memfd of the case process's own (close-on-exec,
/// and closed in each child it forks that does not exec, [`drop_marks`]),
/// which the runner prints after the case's quoted output. Only here can
/// a line qualify reads as evidence (`ASSERTED call=`, `launch ran:`,
/// `playpen that ran:`, `playpen inode that ran:`) come from: the case's output, which
/// its children share and a process of the operator's could write through
/// one of them, is printed with each line quoted (bn-2rlo's input sweep).
static MARKS: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// The lines a case may mark, by their start: `launch ran:` is each
/// launch's ([`launch`]), the two `playpen ... ran:` the selection case's.
const MARK_PREFIXES: [&str; 4] = [
    "ASSERTED call=",
    "playpen that ran: ",
    "playpen inode that ran: ",
    "launch ran: ",
];

/// Writes `line` to the case's marks.
fn mark(line: &str) {
    assert!(
        MARK_PREFIXES.iter().any(|p| line.starts_with(p)) && !line.contains('\n'),
        "not a mark: {line:?}"
    );
    let fd = MARKS.load(std::sync::atomic::Ordering::SeqCst);
    assert!(fd >= 0, "no marks outside a case: {line}");
    let bytes = format!("{line}\n");
    // SAFETY: a write of a live buffer to the case's own descriptor.
    let n = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
    assert_eq!(
        usize::try_from(n).ok(),
        Some(bytes.len()),
        "the marks: {}",
        std::io::Error::last_os_error()
    );
}

/// In a child forked from a case that does not exec: the case's marks
/// closed, so that nothing it runs as can write them.
fn drop_marks() {
    let fd = MARKS.swap(-1, std::sync::atomic::Ordering::SeqCst);
    if fd >= 0 {
        // SAFETY: closes a descriptor this process owns.
        unsafe { libc::close(fd) };
    }
}

/// Says that the assertion just made holds for `call`: qualify counts a
/// call a coverage row names as covered only when a passing case of the
/// row marked this for it, so the line goes with its assertion.
fn asserted(call: &str) {
    if std::env::var(TEST_SKIP_ASSERT).is_ok_and(|c| c == call) {
        show(&format!("(test-only: not marking {call})"));
        return;
    }
    mark(&format!("ASSERTED call={call}"));
}

// ---- the host as the cases need it ----

/// What every case needs: the installed service's configuration, the
/// operator and its delegated cgroup, and the executable under test.
struct Env {
    playpen: PathBuf,
    config: Config,
    op: u32,
    op_gid: u32,
    op_home: PathBuf,
    helper: PathBuf,
}

impl Env {
    fn new() -> Result<Self, String> {
        if !nix::unistd::geteuid().is_root() {
            return Err("the observed-native cases run as root".into());
        }
        let playpen = std::env::var_os("PLAYPEN_BIN")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or("PLAYPEN_BIN must name the installed playpen (qualify sets it)")?;
        let text = std::fs::read_to_string(CONFIG)
            .map_err(|e| format!("no installed observer configuration {CONFIG}: {e}"))?;
        let config = Config::parse(&text).map_err(|e| format!("{CONFIG}: {}", e.0))?;
        let op = match std::env::var("PLAYPEN_QUALIFY_OPERATOR_UID") {
            Ok(v) => v
                .parse()
                .map_err(|e| format!("PLAYPEN_QUALIFY_OPERATOR_UID={v}: {e}"))?,
            Err(_) => *config
                .operators
                .first()
                .ok_or("the installed configuration names no operator")?,
        };
        let passwd =
            std::fs::read_to_string("/etc/passwd").map_err(|e| format!("/etc/passwd: {e}"))?;
        let entry = passwd
            .lines()
            .map(|l| l.split(':').collect::<Vec<_>>())
            .find(|f| f.len() >= 7 && f[2] == op.to_string())
            .ok_or_else(|| format!("no /etc/passwd entry for the operator UID {op}"))?;
        let op_gid = entry[3].parse().map_err(|_| "a bad GID in /etc/passwd")?;
        let op_home = PathBuf::from(entry[5]);
        let helper = std::env::current_exe().map_err(|e| format!("this binary: {e}"))?;
        Ok(Self {
            playpen,
            config,
            op,
            op_gid,
            op_home,
            helper,
        })
    }

    /// A fresh directory of root's, mode 0700, for a case's files, in
    /// the suite's own directory ([`base`]).
    fn private_dir(name: &str) -> PathBuf {
        fresh_dir(&base().join(name), 0o700)
    }

    /// A fresh directory of the operator's, for its report and files, in
    /// the suite's own directory ([`base`]); root writes nothing in it.
    fn op_dir(&self, name: &str) -> PathBuf {
        let dir = fresh_dir(&base().join(format!("op-{name}")), 0o700);
        std::os::unix::fs::chown(&dir, Some(self.op), Some(self.op_gid)).expect("chown");
        dir
    }

    fn status_log(&self) -> String {
        std::fs::read_to_string(self.config.status_dir.join("status.log")).unwrap_or_default()
    }

    /// Waits until `run`'s journal ends with `CLOSE`; the scan.
    fn closed(&self, run: RunId) -> journal::Scan {
        let path = self.config.journal_dir().join(format!("run-{run}.journal"));
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            if let Ok(scan) = journal::read_journal(&path, run)
                && scan.records.last().is_some_and(|r| r.close().is_some())
            {
                return scan;
            }
            assert!(Instant::now() < end, "run {run} did not close in 30 s");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn verdict(&self, run: RunId) -> String {
        std::fs::read_to_string(admission::verdict_path(&self.config.reports_dir(), run))
            .unwrap_or_else(|e| panic!("run {run}'s verdict: {e}"))
    }
}

/// Becomes `uid` and `gid` from root, with no supplementary group.
fn become_user(uid: u32, gid: u32) -> std::io::Result<()> {
    // SAFETY: credential calls with integer arguments.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(gid, gid, gid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Ends and removes what an earlier launch left in the operator's cgroup.
/// The suite's own directory: `/run/observed-qualify.RANDOM`, made by
/// this process (`/run` is root's alone, and the name is new: `mkdir`
/// fails on one that exists), root's, mode 0711 so that the operator can
/// reach its own directories in it and nothing else. Every directory the
/// suite makes is in it, so no other user can put a directory or a link
/// where root makes or opens one (review cr-cfym68).
fn base() -> &'static Path {
    static BASE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BASE.get_or_init(|| {
        for _ in 0..16 {
            let hex = random();
            if let Err(why) = only_root_writes(Path::new(BASE_PARENT)) {
                panic!("the suite's directory cannot be made in {BASE_PARENT}: {why}");
            }
            let path = PathBuf::from(format!("{BASE_PARENT}/observed-qualify.{hex:016x}"));
            match make_new_dir(&path, 0o711) {
                Ok(()) => {
                    // Listed as qualify's to put back (review cr-cfym68).
                    playpen::qualification::pending::note_created(&path)
                        .unwrap_or_else(|e| panic!("{e}"));
                    let m = std::fs::symlink_metadata(&path).expect("the suite's directory");
                    assert!(
                        m.is_dir() && m.uid() == 0,
                        "{} is not root's",
                        path.display()
                    );
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o711))
                        .expect("chmod");
                    return path;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => panic!("{}: {e}", path.display()),
            }
        }
        panic!("no new name for the suite's directory in /run")
    })
}

/// 64 random bits, for a name no one can predict.
fn random() -> u64 {
    let mut r = [0_u8; 8];
    // SAFETY: getrandom into a local buffer of its length.
    let n = unsafe { libc::getrandom(r.as_mut_ptr().cast(), r.len(), 0) };
    assert_eq!(n, 8, "getrandom: {}", std::io::Error::last_os_error());
    u64::from_ne_bytes(r)
}

/// Makes a new directory `PREFIX.RANDOM` with `mode` in `parent`, which
/// only root can write; its path. `mkdir` fails on any name that is
/// there, so what is made is this call's.
fn new_named_dir(parent: &Path, prefix: &str, mode: u32) -> Result<PathBuf, String> {
    only_root_writes(parent)?;
    for _ in 0..16 {
        let path = parent.join(format!("{prefix}.{:016x}", random()));
        match make_new_dir(&path, mode) {
            Ok(()) => {
                // Listed as qualify's to put back (review cr-cfym68).
                playpen::qualification::pending::note_created(&path)?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err(format!("no new name in {}", parent.display()))
}

/// Where the suite makes its own directory.
const BASE_PARENT: &str = "/run";

/// Whether only root can make or replace an entry in `dir`: it and each
/// directory above it are root's and writable by no group or other user
/// (a sticky directory such as /var/tmp is not: another user can make a
/// directory in it before root does).
fn only_root_writes(dir: &Path) -> Result<(), String> {
    let mut at = Some(dir);
    while let Some(d) = at {
        let m = std::fs::symlink_metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if !m.is_dir() {
            return Err(format!("{} is not a directory", d.display()));
        }
        if m.uid() != 0 {
            return Err(format!("{} is owned by UID {}", d.display(), m.uid()));
        }
        if m.mode() & 0o022 != 0 {
            return Err(format!(
                "{} is writable by others (mode {:04o})",
                d.display(),
                m.mode() & 0o7777
            ));
        }
        at = d.parent();
    }
    Ok(())
}

/// Makes the directory `path` with `mode`, only if nothing is there:
/// `mkdir` fails on an existing name, a symbolic link, a file or a
/// directory alike, and follows no link.
fn make_new_dir(path: &Path, mode: u32) -> std::io::Result<()> {
    std::fs::DirBuilder::new().mode(mode).create(path)
}

/// `path`, in [`base`], made afresh: what was there removed (nothing but
/// root and the operator's own runs write in `base`), then made with
/// `mode`.
fn fresh_dir(path: &Path, mode: u32) -> PathBuf {
    let _ = std::fs::remove_dir_all(path);
    make_new_dir(path, mode).unwrap_or_else(|e| panic!("mkdir {}: {e}", path.display()));
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    path.to_path_buf()
}

/// A file of the operator's directory, read without following a link.
fn read_op_file(path: &Path) -> String {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut text = String::new();
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        && f.metadata().is_ok_and(|m| m.is_file())
    {
        let _ = f.read_to_string(&mut text);
    }
    text
}

/// The suite's own cgroup: made by [`make_own_cgroup`] before the first
/// case, below the operator's.
static OWN_CGROUP: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Where the suite makes its cgroup: the root cgroup, which only root
/// can write.
const CGROUP_PARENT: &str = "/sys/fs/cgroup";

/// Makes the suite's cgroup, `observed-qualify.RANDOM` in
/// [`CGROUP_PARENT`], root's, with one cgroup in it, `launch`, delegated
/// to the operator as playpen needs (its directory, `cgroup.procs`,
/// `cgroup.subtree_control` and `cgroup.threads`) with the memory and
/// pids controllers; `launch`'s path. Every launcher is moved into it by
/// the suite, as root, and the suite kills and removes only what is in it.
/// No process of the operator's can enter it: moving a process needs
/// write access to the `cgroup.procs` of the nearest cgroup above both
/// where it is and `launch`, and for a process outside the suite's cgroup
/// that is root's (the suite's cgroup or one above it); the launcher's
/// own moves stay within `launch` (review cr-cfym68).
fn make_own_cgroup(env: &Env) -> Result<PathBuf, String> {
    let parent = Path::new(CGROUP_PARENT);
    let enabled = std::fs::read_to_string(parent.join("cgroup.subtree_control"))
        .map_err(|e| format!("{CGROUP_PARENT}: {e}"))?;
    for c in ["memory", "pids"] {
        if !enabled.split_whitespace().any(|w| w == c) {
            return Err(format!(
                "the {c} controller is not enabled below {CGROUP_PARENT}"
            ));
        }
    }
    let top = new_named_dir(parent, "observed-qualify", 0o755)?;
    let made = (|| {
        std::fs::write(top.join("cgroup.subtree_control"), "+memory +pids")
            .map_err(|e| format!("enable memory and pids below {}: {e}", top.display()))?;
        let launch = top.join("launch");
        make_new_dir(&launch, 0o755).map_err(|e| format!("mkdir {}: {e}", launch.display()))?;
        for f in [
            "",
            "cgroup.procs",
            "cgroup.subtree_control",
            "cgroup.threads",
        ] {
            let at = if f.is_empty() {
                launch.clone()
            } else {
                launch.join(f)
            };
            std::os::unix::fs::lchown(&at, Some(env.op), Some(env.op_gid))
                .map_err(|e| format!("chown {}: {e}", at.display()))?;
        }
        Ok(launch)
    })();
    if made.is_err() {
        let _ = remove_cgroup_tree(&top);
    }
    made
}

/// The suite's own cgroup.
fn own_cgroup() -> &'static Path {
    OWN_CGROUP
        .get()
        .expect("the suite's own cgroup is made before any case")
}

/// At the suite's end: what is in its cgroup killed, and the cgroup and
/// the one around it removed.
fn remove_own_cgroup() {
    if OWN_CGROUP.get().is_none() {
        return;
    }
    reset_own_cgroup();
    let launch = own_cgroup();
    let _ = std::fs::remove_dir(launch);
    if let Some(top) = launch.parent() {
        let _ = std::fs::remove_dir(top);
    }
}

/// Kills what is in the suite's own cgroup, all of it launched by the
/// suite, and removes the cgroups below it.
fn reset_own_cgroup() {
    let own = own_cgroup();
    let pids = pids_below(own);
    if !pids.is_empty() {
        show(&format!(
            "killing in the suite's cgroup {}: {pids:?}",
            own.display()
        ));
    }
    let _ = std::fs::write(own.join("cgroup.kill"), "1");
    // Until the kernel says nothing is left in it, a task that has exited
    // included; past the bound the case fails, saying what is there,
    // rather than launching into a cgroup that is not empty (bn-33b5).
    let end = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(own.join("cgroup.events"))
        .is_ok_and(|ev| ev.lines().any(|l| l == "populated 1"))
    {
        assert!(
            Instant::now() < end,
            "the suite's cgroup {} was not empty 10 s after it was killed: {}",
            own.display(),
            who_in(own)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    for e in std::fs::read_dir(own).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_dir()) {
            let _ = remove_cgroup_tree(&e.path());
        }
    }
    // A launcher killed after it enabled controllers for its groups leaves
    // them enabled, and then no process can join the cgroup (EBUSY, the
    // no-internal-process rule): they are turned off again.
    let control = own.join("cgroup.subtree_control");
    let enabled = std::fs::read_to_string(&control).unwrap_or_default();
    let off: Vec<String> = enabled
        .split_whitespace()
        .map(|c| format!("-{c}"))
        .collect();
    if !off.is_empty()
        && let Err(e) = std::fs::write(&control, off.join(" "))
    {
        show(&format!(
            "could not turn off {enabled:?} in {}: {e}",
            control.display()
        ));
    }
}

fn remove_cgroup_tree(dir: &Path) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)?.flatten() {
        if e.path().is_dir() {
            remove_cgroup_tree(&e.path())?;
        }
    }
    std::fs::remove_dir(dir)
}

/// How a launch's standard streams are set: a file for standard input
/// (opened to read and write) and output, else `/dev/null` and a pipe.
#[derive(Default)]
struct Io {
    stdin: Option<std::fs::File>,
    stdout: Option<std::fs::File>,
    env: Vec<(&'static str, String)>,
    args: Vec<String>,
    /// An LSM list to bind over `/sys/kernel/security/lsm` in a mount
    /// namespace of the launch's own (ADM-01 without bpf).
    lsm_list: Option<PathBuf>,
}

/// Starts `playpen run --profile observed-native --no-network --report
/// REPORT [args] -- command` as the operator, in its delegated cgroup.
fn launch(env: &Env, report: &Path, command: &[&str], io: Io, err: &Path) -> Child {
    RUNS_BEFORE
        .lock()
        .expect("the runs before")
        .insert(report.to_path_buf(), runs_now(env));
    reset_own_cgroup();
    let procs = own_cgroup().join("cgroup.procs");
    let (uid, gid) = (env.op, env.op_gid);
    // The executable under test, opened first: the launch executes this
    // descriptor's file (execveat), so what ran is read from it here and
    // never from the launcher, which a refusal can end before it could be
    // read (bn-3ap1).
    let image = Image::open(&env.playpen);
    let mut argv: Vec<std::ffi::OsString> = vec![env.playpen.clone().into()];
    argv.extend(
        [
            "run",
            "--profile",
            "observed-native",
            "--no-network",
            "--report",
        ]
        .map(std::ffi::OsString::from),
    );
    argv.push(report.into());
    argv.extend(io.args.iter().map(std::ffi::OsString::from));
    argv.push("--".into());
    argv.extend(command.iter().map(std::ffi::OsString::from));
    let mut envp: Vec<std::ffi::OsString> = vec!["PATH=/usr/bin:/bin".into(), {
        let mut home = std::ffi::OsString::from("HOME=");
        home.push(&env.op_home);
        home
    }];
    envp.extend(io.env.iter().map(|(k, v)| format!("{k}={v}").into()));
    let exec = image.exec(&argv, &envp);
    // What the launch's child does: `Command` sets its streams and its
    // directory, and the pre_exec below executes the image itself.
    let mut cmd = Command::new(&env.playpen);
    cmd.current_dir("/")
        .stderr(private_file(err).expect("stderr file"));
    match io.stdin {
        Some(f) => cmd.stdin(Stdio::from(f)),
        None => cmd.stdin(Stdio::null()),
    };
    match io.stdout {
        Some(f) => cmd.stdout(Stdio::from(f)),
        None => cmd.stdout(Stdio::piped()),
    };
    let lsm = io.lsm_list.as_ref().map(|p| {
        (
            std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).expect("the list's path"),
            std::ffi::CString::new(playpen::observer::load::LSM_LIST).expect("LSM_LIST"),
        )
    });
    // The case's output, for a failed step of the LSM list's bind.
    // SAFETY: fcntl of standard output, a descriptor this process has.
    let diag = unsafe { libc::fcntl(1, libc::F_DUPFD_CLOEXEC, 3) };
    // SAFETY: pre_exec writes one file, with `lsm_list` makes a mount
    // namespace and two mounts with NUL-terminated paths, changes
    // credentials and executes the image (the process is single-threaded).
    unsafe {
        cmd.pre_exec(move || {
            std::fs::write(&procs, std::process::id().to_string())?;
            if let Some((list, target)) = &lsm {
                bind_lsm_list(list, target, diag)?;
            }
            become_user(uid, gid)?;
            Err(exec.run())
        });
    }
    // Test-only (`guest_qualify`'s plant of a launch read late): the
    // launcher gets this long to end before anything is read of it.
    let late = std::env::var(TEST_READ_LATE)
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis);
    let spawned = cmd.spawn();
    // SAFETY: our own duplicate, not used after the spawn.
    unsafe { libc::close(diag) };
    let child = spawned.expect("spawn playpen");
    if let Some(late) = late {
        show(&format!("reading the launch {late:?} late (test-only)"));
        std::thread::sleep(late);
    }
    // Every launch says what ran and which build of the suite started it
    // (independent review F6), in one mark of its own, which qualify
    // checks for every launch of every passed case. The spawn returns
    // once the exec of the image's descriptor is done, so the image is
    // what ran, whether or not the launcher still runs (bn-3ap1).
    // Test-only (guest_qualify's other-build plant): another build's ID,
    // as a suite built from other sources would mark; it can only make a
    // case fail.
    let build = std::env::var(TEST_SUITE_BUILD)
        .unwrap_or_else(|_| env!("PLAYPEN_QUALIFY_SUITE_ID").to_owned());
    let n = LAUNCHES.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    // The knob says it acted in the mark itself, which qualify keeps
    // whole (a field it does not read).
    let late = late.map_or_else(String::new, |d| format!(" late={}ms", d.as_millis()));
    mark(&format!(
        "launch ran: n={n} build={build} inode={}:{}{late} playpen={}",
        image.dev,
        image.ino,
        image.path.display()
    ));
    LAUNCHERS
        .lock()
        .expect("the launchers")
        .insert(report.to_path_buf(), pidfs_of(child.id()));
    child
}

/// The case's launches so far, which number their marks.
static LAUNCHES: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Test-only (`guest_qualify`'s plant of a launch read late): with it set
/// to milliseconds, each launch waits that long after its spawn before it
/// marks what ran, so a refused launcher has ended by then. It can only
/// make a case slower; a suite that read what ran from the launcher would
/// fail with it (bn-3ap1).
const TEST_READ_LATE: &str = "OBSERVED_QUALIFY_TEST_READ_LATE_MS";

/// The executable under test, opened by the suite: its descriptor, which
/// the launch executes, and the file's path, device and inode, read from
/// that descriptor.
struct Image {
    file: std::fs::File,
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Image {
    fn open(path: &Path) -> Self {
        // Close-on-exec: the launcher's exec of it is through the
        // descriptor itself, and it is not left open in the launcher.
        let file = std::fs::File::open(path)
            .unwrap_or_else(|e| panic!("open the executable under test {}: {e}", path.display()));
        let meta = file.metadata().expect("fstat the executable under test");
        assert!(meta.is_file(), "{} is not a file", path.display());
        let path = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
            .expect("the path of the executable under test's descriptor");
        Self {
            file,
            path,
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }

    /// The exec of this image with `argv` and `envp`, to run in the
    /// launch's child.
    fn exec(&self, argv: &[std::ffi::OsString], envp: &[std::ffi::OsString]) -> Exec {
        let c = |s: &std::ffi::OsString| {
            std::ffi::CString::new(s.as_encoded_bytes()).expect("no NUL in an argument")
        };
        Exec {
            fd: self.file.as_raw_fd(),
            argv: argv.iter().map(c).collect(),
            envp: envp.iter().map(c).collect(),
        }
    }
}

/// An `execveat` of a descriptor, its arguments and environment made
/// before the fork.
struct Exec {
    fd: i32,
    argv: Vec<std::ffi::CString>,
    envp: Vec<std::ffi::CString>,
}

impl Exec {
    /// Executes the descriptor's file (`AT_EMPTY_PATH`); returns only on
    /// failure, with its error.
    fn run(&self) -> std::io::Error {
        let ptrs = |v: &[std::ffi::CString]| -> Vec<*const libc::c_char> {
            v.iter()
                .map(|s| s.as_ptr())
                .chain(std::iter::once(std::ptr::null()))
                .collect()
        };
        let (argv, envp) = (ptrs(&self.argv), ptrs(&self.envp));
        // SAFETY: execveat of an open descriptor with an empty path and
        // NULL-terminated arrays of NUL-terminated strings that outlive
        // the call; it returns only on failure.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                self.fd,
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            );
        }
        std::io::Error::last_os_error()
    }
}

/// In the launch's child, before it execs: a mount namespace of its own,
/// `/` private in it, and `list` bound over `target` (the kernel's LSM
/// list). A step that fails says which on `diag`.
///
/// # Safety
/// Between fork and exec: raw calls only, on NUL-terminated paths.
unsafe fn bind_lsm_list(
    list: &std::ffi::CStr,
    target: &std::ffi::CStr,
    diag: i32,
) -> std::io::Result<()> {
    unsafe {
        // A step that fails says which on the case's output (the
        // spawn's error carries its errno alone).
        let ok = |r: i32, step: &[u8]| {
            if r == 0 {
                return Ok(());
            }
            let e = std::io::Error::last_os_error();
            let mut line = [0u8; 64];
            let n = step.len().min(48);
            line[..n].copy_from_slice(&step[..n]);
            let code = e.raw_os_error().unwrap_or(0);
            let mut at = n;
            for d in [code / 100 % 10, code / 10 % 10, code % 10] {
                line[at] = b'0' + u8::try_from(d).unwrap_or(0);
                at += 1;
            }
            line[at] = b'\n';
            libc::write(diag, line.as_ptr().cast(), at + 1);
            Err(e)
        };
        ok(
            libc::unshare(libc::CLONE_NEWNS),
            b"lsm bind: unshare errno ",
        )?;
        ok(
            libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ),
            b"lsm bind: make / private errno ",
        )?;
        ok(
            libc::mount(
                list.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND,
                std::ptr::null(),
            ),
            b"lsm bind: bind errno ",
        )?;
        Ok(())
    }
}

/// The [`TEST_FOREIGN_RUN`] launch: the case's launcher, stopped before
/// it enrolls and killed, and another launcher of the operator's started
/// for the case's command; the case's launcher stays the one recorded.
fn foreign_launch(env: &Env, report: &Path, command: &[&str], io: Io, err: &Path) -> Child {
    show(
        "the case's launcher is killed before it enrolls; another launcher runs the command (test-only)",
    );
    let mut own = launch(
        env,
        report,
        command,
        Io {
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_ENROLL", "1".into())],
            ..Io::default()
        },
        err,
    );
    let stat = format!("/proc/{}/stat", own.id());
    let end = Instant::now() + Duration::from_secs(60);
    while !std::fs::read_to_string(&stat)
        .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, r)| r.starts_with('T')))
    {
        assert!(
            Instant::now() < end,
            "the case's launcher did not stop before it enrolled"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let recorded = LAUNCHERS
        .lock()
        .expect("the launchers")
        .remove(report)
        .expect("the case's launcher");
    let _ = own.kill();
    let _ = own.wait();
    let other = launch(env, report, command, io, err);
    LAUNCHERS
        .lock()
        .expect("the launchers")
        .insert(report.to_path_buf(), recorded);
    other
}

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

/// The launcher of each launch, by its report's path: a pidfd of the
/// process the suite started and its pidfs inode, which the service names
/// as `pidfs=` in its `ADMIT` line for the run that process enrolled
/// (independent review F3).
static LAUNCHERS: std::sync::Mutex<std::collections::BTreeMap<PathBuf, (OwnedFd, u64)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

/// A pidfd of the process `pid` and its pidfs inode.
fn pidfs_of(pid: u32) -> (OwnedFd, u64) {
    // SAFETY: pidfd_open of a child the caller has not waited for.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    assert!(
        fd >= 0,
        "pidfd_open({pid}): {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: a new descriptor of ours.
    let fd = unsafe { OwnedFd::from_raw_fd(i32::try_from(fd).expect("a descriptor")) };
    let ino = nix::sys::stat::fstat(std::os::fd::AsFd::as_fd(&fd))
        .expect("fstat the pidfd")
        .st_ino;
    (fd, ino)
}

/// The pidfs inode of the process that enrolled `run`, from the service's
/// `ADMIT` line, which the operator cannot write.
fn enrolled_by(env: &Env, run: RunId) -> Option<u64> {
    let key = format!("admitted={run} ");
    env.status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT ") && l.contains(&key))
        .find_map(|l| {
            l.split_whitespace()
                .find_map(|w| w.strip_prefix("pidfs="))
                .and_then(|n| n.parse().ok())
        })
}

/// The runs there were before each launch, by its report's path.
static RUNS_BEFORE: std::sync::Mutex<
    std::collections::BTreeMap<PathBuf, std::collections::BTreeSet<String>>,
> = std::sync::Mutex::new(std::collections::BTreeMap::new());

/// The runs the service has a journal for, by their ids.
fn runs_now(env: &Env) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(env.config.journal_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.strip_prefix("run-")?
                .strip_suffix(".journal")
                .map(str::to_owned)
        })
        .collect()
}

/// The finished launch whose report is `report`, its exit `code`: the
/// run opened during it, checked against the one its report names, and
/// that run's verdict file (see [`Ran`]).
fn finish(env: &Env, code: i32, report: &Path, err: &Path) -> Ran {
    if let Ok(text) = std::env::var(TEST_INJECT) {
        inject(env, &text);
    }
    let (address, message) = (
        std::env::var(TEST_FORGE).ok(),
        std::env::var(TEST_FORGE_MESSAGE).ok(),
    );
    if address.is_some() || message.is_some() {
        forge_report(env, report, address.as_deref(), message.as_deref());
    }
    let text = read_op_file(report);
    let json: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    let stderr = std::fs::read_to_string(err).unwrap_or_default();
    // The launcher could not enable its run's controllers (bn-33b5): the
    // case fails here, its launcher's words and what is in the cgroup now
    // in the panic, which qualify keeps whole at the head of the detail
    // (shown before the panic, they were cut).
    assert!(
        !stderr.contains("cgroup.subtree_control: Resource busy")
            && !stderr.contains("cgroup.subtree_control: Device or resource busy"),
        "the launcher could not enable its run's controllers (bn-33b5): {}; the launch cgroup now: {}",
        stderr.trim(),
        who_in(own_cgroup())
    );
    let before = RUNS_BEFORE
        .lock()
        .expect("the runs before")
        .remove(report)
        .unwrap_or_else(|| panic!("no launch made {}", report.display()));
    let new: Vec<String> = runs_now(env).difference(&before).cloned().collect();
    let opened = match new.as_slice() {
        [] => None,
        [one] => Some(RunId(u64::from_str_radix(one, 16).expect("a run id"))),
        more => panic!(
            "{} runs were opened during one launch, {more:?}: which is this case's is not known",
            more.len()
        ),
    };
    // The run is the case's only if the case's own launcher enrolled it:
    // the service's ADMIT line names the enrolling process's pidfs inode
    // (independent review F3). Another process of the operator's could
    // otherwise open the one run of the launch's window.
    let launcher = LAUNCHERS
        .lock()
        .expect("the launchers")
        .remove(report)
        .map(|(_, ino)| ino);
    if let Some(run) = opened {
        let by = enrolled_by(env, run);
        assert!(
            by.is_some() && by == launcher,
            "run {run} opened during the launch, but the service says it was enrolled by pidfs {by:?}, not the case's launcher (pidfs {launcher:?})"
        );
    }
    let named = json["native"]["observer"]["run"]
        .as_str()
        .map(str::to_owned);
    assert!(
        named.is_none() || named == opened.map(|r| r.to_string()),
        "the report names run {named:?}, but the run opened during the launch is {opened:?}"
    );
    let protected = opened
        .and_then(|r| {
            std::fs::read_to_string(admission::verdict_path(&env.config.reports_dir(), r)).ok()
        })
        .unwrap_or_default();
    show(&format!(
        "run opened: {opened:?}; its verdict file:\n{protected}"
    ));
    Ran {
        code,
        report: json,
        stderr,
        opened,
        protected,
    }
}

/// The finished launch of one case.
///
/// Its run and verdict come from what the service keeps, which the
/// operator cannot write: the run is the one whose journal appeared in the
/// service's journal directory during the launch, and the verdict and
/// findings are that run's verdict file in the service's reports
/// directory. The report the launcher wrote is the operator's (another
/// process of the operator's could change it), so it is shown and used
/// for what the launcher saw, never for whether a case passes (review
/// cr-cfym68).
struct Ran {
    code: i32,
    report: serde_json::Value,
    stderr: String,
    /// The run opened during the launch, if exactly one was.
    opened: Option<RunId>,
    /// Its verdict file, or empty when there is none.
    protected: String,
}

impl Ran {
    fn observer(&self) -> &serde_json::Value {
        &self.report["native"]["observer"]
    }

    fn run(&self) -> RunId {
        self.opened.unwrap_or_else(|| {
            panic!(
                "no run was opened during the launch: {}; stderr {}",
                self.report, self.stderr
            )
        })
    }

    /// The class of the run's verdict file, or `none`.
    fn verdict(&self) -> &str {
        self.protected
            .lines()
            .find(|l| l.starts_with("VERDICT "))
            .and_then(|l| l.split(' ').find_map(|w| w.strip_prefix("class=")))
            .unwrap_or("none")
    }

    /// The lines of the run's verdict file.
    fn lines(&self) -> Vec<String> {
        self.protected.lines().map(str::to_owned).collect()
    }

    fn findings(&self) -> Vec<Finding> {
        self.lines()
            .iter()
            .filter_map(|l| Finding::parse(l))
            .collect()
    }
}

/// One `FINDING` line of a verdict.
#[derive(Debug)]
struct Finding {
    kind: u16,
    seq: u64,
    rule: String,
    dev: u64,
    ino: u64,
}

impl Finding {
    fn parse(line: &str) -> Option<Self> {
        let rest = line.strip_prefix("FINDING ")?;
        let word = |k: &str| {
            rest.split(' ')
                .find_map(|w| w.strip_prefix(k))
                .map(str::to_owned)
        };
        Some(Self {
            kind: word("kind=")?.parse().ok()?,
            seq: word("seq=")?.parse().ok()?,
            rule: word("rule=")?,
            dev: word("dev=")?.parse().ok()?,
            ino: word("ino=")?.parse().ok()?,
        })
    }
}

/// Launches `command` with `io` and waits for it; the report.
fn ran(env: &Env, name: &str, command: &[&str], io: Io) -> Ran {
    let dir = env.op_dir(name);
    let report = dir.join("report.json");
    let err = Env::private_dir(&format!("{name}-err")).join("stderr");
    let mut c = if std::env::var_os(TEST_FOREIGN_RUN).is_some() {
        foreign_launch(env, &report, command, io, &err)
    } else {
        launch(env, &report, command, io, &err)
    };
    let code = wait(&mut c, RUN_LIMIT);
    let r = finish(env, code, &report, &err);
    show(&format!(
        "{name}: playpen exit {code}; stderr:\n{}",
        r.stderr
    ));
    show(&format!("{name}: observer {}", r.observer()));
    r
}

/// The epoch `run` was opened under, from its journal's `OPEN` record
/// (its payload's first 8 bytes, `observer::collect`), which the service
/// writes and the operator cannot.
fn journal_epoch(env: &Env, run: RunId) -> u64 {
    let scan = env.closed(run);
    let open = scan
        .records
        .iter()
        .find(|r| r.kind == Kind::Open)
        .unwrap_or_else(|| panic!("run {run}'s journal has no OPEN record"));
    u64::from_le_bytes(open.payload[..8].try_into().expect("an OPEN payload"))
}

/// The run's records of the sensor.
fn records(scan: &journal::Scan) -> Vec<SensorRecord> {
    scan.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .collect()
}

fn helper_cmd(env: &Env) -> String {
    env.helper.display().to_string()
}

// ---- the helper: the command, inside the run ----

/// `--helper MODE [ARG]`: one action of the command, as the workload.
/// Exits 0 when its calls returned what they should, 1 otherwise, with
/// what each returned on standard error.
fn helper(args: &[String]) -> i32 {
    let mode = args.first().map_or("", String::as_str);
    let arg = args.get(1).map_or("", String::as_str);
    // The run's private home is where its own files go.
    if let Some(home) = std::env::var_os("HOME")
        && let Err(e) = std::env::set_current_dir(&home)
    {
        eprintln!("helper {mode}: cd {}: {e}", Path::new(&home).display());
        return 1;
    }
    match helper_mode(mode, arg) {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("helper {mode}: {why}");
            1
        }
    }
}

/// `bpf(BPF_OBJ_GET)` of the pin `pin`: attr.pathname, the first u64,
/// names it; its result and errno, read at once after the call.
fn obj_get(pin: &str) -> Result<(i64, std::io::Error), String> {
    let path = std::ffi::CString::new(pin).map_err(|_| "a pin path")?;
    let mut attr = [0u8; 128];
    attr[..8].copy_from_slice(&(path.as_ptr() as u64).to_ne_bytes());
    // SAFETY: bpf with a buffer of its stated length, naming a string that
    // outlives the call.
    let r = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            7, /* BPF_OBJ_GET */
            attr.as_ptr(),
            attr.len(),
        )
    };
    let e = std::io::Error::last_os_error();
    if r >= 0 {
        // SAFETY: a descriptor this call returned.
        unsafe { libc::close(i32::try_from(r).unwrap_or(-1)) };
    }
    Ok((r, e))
}

fn rc(r: libc::c_long, what: &str) -> Result<libc::c_long, String> {
    if r < 0 {
        Err(format!("{what}: {}", std::io::Error::last_os_error()))
    } else {
        eprintln!("helper: {what} = {r}");
        Ok(r)
    }
}

fn rci(r: libc::c_int, what: &str) -> Result<libc::c_long, String> {
    rc(libc::c_long::from(r), what)
}

fn rcs(r: isize, what: &str) -> Result<libc::c_long, String> {
    rc(r as libc::c_long, what)
}

/// A file of the run's own, in its working directory, holding `bytes`.
fn own_file(name: &str, bytes: &[u8]) -> Result<std::fs::File, String> {
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(name)
        .map_err(|e| format!("{name}: {e}"))?;
    f.write_all(bytes).map_err(|e| format!("{name}: {e}"))?;
    f.rewind().map_err(|e| format!("{name}: {e}"))?;
    Ok(f)
}

#[allow(clippy::too_many_lines, reason = "one arm per mode")]
fn helper_mode(mode: &str, arg: &str) -> Result<(), String> {
    let data = b"qualify\n";
    // SAFETY (whole function): each call is given live buffers of the
    // lengths named and descriptors this process holds.
    unsafe {
        match mode {
            "sleep" => {
                std::thread::sleep(Duration::from_millis(arg.parse().unwrap_or(0)));
            }
            "write1-sleep" => {
                // A permitted write of the run's own, recorded: OBS-12's
                // positive control (independent review F7).
                rcs(libc::write(1, data.as_ptr().cast(), data.len()), "write(1)")?;
                std::thread::sleep(Duration::from_millis(arg.parse().unwrap_or(0)));
            }
            "write0" => {
                rcs(libc::write(0, data.as_ptr().cast(), data.len()), "write(0)")?;
            }
            "pwrite0" => {
                rcs(
                    libc::pwrite(0, data.as_ptr().cast(), data.len(), 4),
                    "pwrite(0)",
                )?;
            }
            "writev0" => {
                let iov = [
                    libc::iovec {
                        iov_base: data.as_ptr().cast_mut().cast(),
                        iov_len: 4,
                    },
                    libc::iovec {
                        iov_base: data[4..].as_ptr().cast_mut().cast(),
                        iov_len: 4,
                    },
                ];
                rcs(libc::writev(0, iov.as_ptr(), 2), "writev(0)")?;
            }
            "pwritev20" => {
                let iov = [libc::iovec {
                    iov_base: data.as_ptr().cast_mut().cast(),
                    iov_len: data.len(),
                }];
                rcs(libc::pwritev2(0, iov.as_ptr(), 1, 0, 0), "pwritev2(0)")?;
            }
            "splice0" => {
                let mut p = [0; 2];
                rci(libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC), "pipe")?;
                rcs(
                    libc::write(p[1], data.as_ptr().cast(), data.len()),
                    "write(pipe)",
                )?;
                rcs(
                    libc::splice(
                        p[0],
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        data.len(),
                        0,
                    ),
                    "splice(pipe, 0)",
                )?;
            }
            "sendfile0" => {
                let src = own_file("src", data)?;
                rcs(
                    libc::sendfile(0, src.as_raw_fd(), std::ptr::null_mut(), data.len()),
                    "sendfile(0, src)",
                )?;
            }
            "cfr0" => {
                // From the file to itself, further on: its source must be on
                // its filesystem, and the run may read it.
                let (mut i, mut o): (i64, i64) = (0, 32);
                rcs(
                    libc::copy_file_range(0, &raw mut i, 0, &raw mut o, 8, 0),
                    "copy_file_range(0, 0)",
                )?;
            }
            "ftruncate0" => {
                rci(libc::ftruncate(0, 3), "ftruncate(0, 3)")?;
            }
            "fallocate0" => {
                rci(libc::fallocate(0, 0, 0, 8192), "fallocate(0, 0, 0, 8192)")?;
            }
            "futimens0" => {
                rci(libc::futimens(0, std::ptr::null()), "futimens(0, now)")?;
            }
            "fsetxattr0" => {
                rci(
                    libc::fsetxattr(0, c"user.qualify".as_ptr(), b"1".as_ptr().cast(), 1, 0),
                    "fsetxattr(0, user.qualify)",
                )?;
            }
            "read1" | "pread1" | "readv1" | "preadv21" | "splice1" | "sendfile1" | "cfr1" => {
                let mut buf = [0u8; 64];
                let n = match mode {
                    "read1" => rcs(libc::read(1, buf.as_mut_ptr().cast(), buf.len()), "read(1)")?,
                    "pread1" => rcs(
                        libc::pread(1, buf.as_mut_ptr().cast(), buf.len(), 0),
                        "pread(1)",
                    )?,
                    "readv1" => {
                        let iov = [libc::iovec {
                            iov_base: buf.as_mut_ptr().cast(),
                            iov_len: buf.len(),
                        }];
                        rcs(libc::readv(1, iov.as_ptr(), 1), "readv(1)")?
                    }
                    "preadv21" => {
                        let iov = [libc::iovec {
                            iov_base: buf.as_mut_ptr().cast(),
                            iov_len: buf.len(),
                        }];
                        rcs(libc::preadv2(1, iov.as_ptr(), 1, 0, 0), "preadv2(1)")?
                    }
                    "splice1" => {
                        let mut p = [0; 2];
                        rci(libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC), "pipe")?;
                        rcs(
                            libc::splice(
                                1,
                                std::ptr::null_mut(),
                                p[1],
                                std::ptr::null_mut(),
                                64,
                                0,
                            ),
                            "splice(1, pipe)",
                        )?
                    }
                    "sendfile1" => {
                        let dst = own_file("dst", b"")?;
                        rcs(
                            libc::sendfile(dst.as_raw_fd(), 1, std::ptr::null_mut(), 64),
                            "sendfile(dst, 1)",
                        )?
                    }
                    _ => {
                        // Into the file itself, further on, which the run may
                        // write: the source must be on its filesystem.
                        let (mut i, mut o): (i64, i64) = (0, 32);
                        rcs(
                            libc::copy_file_range(1, &raw mut i, 1, &raw mut o, 8, 0),
                            "copy_file_range(1, 1)",
                        )?
                    }
                };
                if n <= 0 {
                    return Err(format!("{mode} read {n} bytes"));
                }
            }
            "own-content" => {
                // Every content path on a file of the run's own; its inode
                // on standard output for the test.
                let f = own_file("own", b"")?;
                let fd = f.as_raw_fd();
                rcs(
                    libc::write(fd, data.as_ptr().cast(), data.len()),
                    "write(own)",
                )?;
                rcs(
                    libc::pwrite(fd, data.as_ptr().cast(), data.len(), 8),
                    "pwrite(own)",
                )?;
                let iov = [libc::iovec {
                    iov_base: data.as_ptr().cast_mut().cast(),
                    iov_len: data.len(),
                }];
                rcs(libc::writev(fd, iov.as_ptr(), 1), "writev(own)")?;
                rcs(libc::pwritev2(fd, iov.as_ptr(), 1, 16, 0), "pwritev2(own)")?;
                let mut p = [0; 2];
                rci(libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC), "pipe")?;
                rcs(
                    libc::write(p[1], data.as_ptr().cast(), data.len()),
                    "write(pipe)",
                )?;
                rcs(
                    libc::splice(
                        p[0],
                        std::ptr::null_mut(),
                        fd,
                        std::ptr::null_mut(),
                        data.len(),
                        0,
                    ),
                    "splice(pipe, own)",
                )?;
                let src = own_file("src", data)?;
                rcs(
                    libc::sendfile(fd, src.as_raw_fd(), std::ptr::null_mut(), data.len()),
                    "sendfile(own, src)",
                )?;
                let src2 = own_file("src2", data)?;
                let (sdev, sino) = obj_of_fd(&src2).map_err(|e| e.to_string())?;
                println!("OWN cfr-source={sdev}:{sino}");
                rcs(
                    libc::copy_file_range(
                        src2.as_raw_fd(),
                        std::ptr::null_mut(),
                        fd,
                        std::ptr::null_mut(),
                        data.len(),
                        0,
                    ),
                    "copy_file_range(src2, own)",
                )?;
                rci(libc::ftruncate(fd, 4), "ftruncate(own)")?;
                rci(libc::truncate(c"own".as_ptr(), 4), "truncate(own)")?;
                // open(O_TRUNC) of the same file by its name.
                let t = rci(
                    libc::open(c"own".as_ptr(), libc::O_WRONLY | libc::O_TRUNC),
                    "open(own, O_TRUNC)",
                )?;
                libc::close(i32::try_from(t).map_err(|_| "a descriptor")?);
                rci(libc::fallocate(fd, 0, 0, 8192), "fallocate(own)")?;
                rci(libc::fsync(fd), "fsync(own)")?;
                rci(libc::fdatasync(fd), "fdatasync(own)")?;
                let (dev, ino) = obj_of_fd(&f).map_err(|e| e.to_string())?;
                let mut st: libc::statfs = std::mem::zeroed();
                rci(libc::fstatfs(fd, &raw mut st), "fstatfs(own)")?;
                println!("OWN obj={dev}:{ino}");
                println!("OWN fstype={:#x}", st.f_type);
            }
            "flood" | "write0-flood" => {
                // After a pause (the test freezes the service in it), an
                // optional write of the held standard input, then `arg`
                // one-byte writes of a file of the run's own.
                std::thread::sleep(Duration::from_millis(1500));
                if mode == "write0-flood" {
                    rcs(libc::write(0, data.as_ptr().cast(), data.len()), "write(0)")?;
                }
                let n: u64 = arg.parse().map_err(|_| "a count")?;
                let f = own_file("flood", b"")?;
                let fd = f.as_raw_fd();
                for _ in 0..n {
                    libc::pwrite(fd, data.as_ptr().cast(), 1, 0);
                }
                eprintln!("helper: {n} writes");
            }
            "reuse" => {
                // A child that exits at once, then a long pause that keeps
                // the run open while the test reuses the child's PID.
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let st = Command::new(exe)
                    .args(["--helper", "sleep", "500"])
                    .status()
                    .map_err(|e| e.to_string())?;
                eprintln!("helper: the child ended {st}");
                std::thread::sleep(Duration::from_millis(arg.parse().unwrap_or(0)));
            }
            "send0" => {
                // A send on the connected socket that is standard input.
                rcs(
                    libc::send(0, data.as_ptr().cast(), data.len(), 0),
                    "send(0)",
                )?;
            }
            "udp-connect" => {
                // arg: ADDR:PORT; a UDP socket of the run's own, connected
                // to it, and a send on it.
                let to: std::net::SocketAddr = arg.parse().map_err(|_| "an address")?;
                let s = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
                s.connect(to).map_err(|e| format!("connect({to}): {e}"))?;
                // The egress filter drops it after it is sent, which
                // the send sees as EPERM.
                let r = filtered(s.send(data)).map_err(|e| format!("send({to}): {e}"))?;
                eprintln!("helper: send({to}) = {r}");
            }
            "udp-sendto" => {
                // arg: ADDR:PORT, IPv4; a send to it on an unconnected
                // IPv4 UDP socket of the run's own.
                let to: std::net::SocketAddr = arg.parse().map_err(|_| "an address")?;
                let s = std::net::UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
                let r = filtered(s.send_to(data, to)).map_err(|e| format!("sendto({to}): {e}"))?;
                eprintln!("helper: sendto({to}) = {r}");
            }
            "udp6-connect" => {
                // arg: ADDR:PORT, IPv6; an IPv6 UDP socket of the run's
                // own, connected to it, and a send on it.
                let to: std::net::SocketAddr = arg.parse().map_err(|_| "an address")?;
                let s = std::net::UdpSocket::bind("[::]:0").map_err(|e| e.to_string())?;
                s.connect(to).map_err(|e| format!("connect({to}): {e}"))?;
                let r = filtered(s.send(data)).map_err(|e| format!("send({to}): {e}"))?;
                eprintln!("helper: send({to}) = {r}");
            }
            "udp6-sendto" => {
                // arg: ADDR:PORT, IPv6 or IPv4-mapped; a send to it on an
                // unconnected IPv6 UDP socket of the run's own.
                let to: std::net::SocketAddr = arg.parse().map_err(|_| "an address")?;
                let s = std::net::UdpSocket::bind("[::]:0").map_err(|e| e.to_string())?;
                let r = filtered(s.send_to(data, to)).map_err(|e| format!("sendto({to}): {e}"))?;
                eprintln!("helper: sendto({to}) = {r}");
            }
            "sendto0" => {
                // arg: ADDR:PORT, a send to it on the socket that is
                // standard input (IPv6, or IPv4 as mapped into it).
                let to: std::net::SocketAddr = arg.parse().map_err(|_| "an address")?;
                let s = std::net::UdpSocket::from_raw_fd(0);
                let r = s
                    .send_to(data, to)
                    .map_err(|e| format!("sendto(0, {to}): {e}"));
                std::mem::forget(s);
                eprintln!("helper: sendto(0, {to}) = {}", r?);
            }
            "own-metadata" => {
                let f = own_file("m", data)?;
                let fd = f.as_raw_fd();
                rci(libc::fchmod(fd, 0o600), "fchmod(m)")?;
                rci(
                    libc::fchown(fd, libc::getuid(), libc::getgid()),
                    "fchown(m)",
                )?;
                rci(
                    libc::fsetxattr(fd, c"user.qualify".as_ptr(), b"1".as_ptr().cast(), 1, 0),
                    "fsetxattr(m)",
                )?;
                rci(
                    libc::fremovexattr(fd, c"user.qualify".as_ptr()),
                    "fremovexattr(m)",
                )?;
                rci(libc::mkdir(c"d".as_ptr(), 0o700), "mkdir(d)")?;
                rci(
                    libc::mknod(c"fifo".as_ptr(), libc::S_IFIFO | 0o600, 0),
                    "mknod(fifo)",
                )?;
                rci(
                    libc::symlink(c"m".as_ptr(), c"sym".as_ptr()),
                    "symlink(sym)",
                )?;
                rci(libc::link(c"m".as_ptr(), c"hard".as_ptr()), "link(hard)")?;
                rci(
                    libc::rename(c"hard".as_ptr(), c"moved".as_ptr()),
                    "rename(hard, moved)",
                )?;
                rci(libc::unlink(c"moved".as_ptr()), "unlink(moved)")?;
                let (dev, ino) = obj_of_fd(&f).map_err(|e| e.to_string())?;
                println!("OWN obj={dev}:{ino}");
            }
            "lineage" => {
                // A forked child, a thread and an exec'd image each write
                // to a file of the run's own.
                let f = own_file("lin", b"")?;
                let fd = f.as_raw_fd();
                let pid = libc::fork();
                if pid == 0 {
                    libc::write(fd, b"child\n".as_ptr().cast(), 6);
                    libc::_exit(0);
                }
                let mut st = 0;
                libc::waitpid(pid, &raw mut st, 0);
                std::thread::spawn(move || {
                    libc::write(fd, b"thread\n".as_ptr().cast(), 7);
                })
                .join()
                .map_err(|_| "the thread panicked")?;
                let (dev, ino) = obj_of_fd(&f).map_err(|e| e.to_string())?;
                println!("OWN obj={dev}:{ino}");
                let _ = std::io::stdout().flush();
                // The exec'd image writes "exec\n" to the same file by its
                // name.
                let exe = std::env::current_exe().map_err(|e| e.to_string())?;
                let err = Command::new(exe).args(["--helper", "append", "lin"]).exec();
                return Err(format!("exec: {err}"));
            }
            "append" => {
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(arg)
                    .map_err(|e| format!("{arg}: {e}"))?;
                f.write_all(b"exec\n").map_err(|e| e.to_string())?;
            }
            "tamper" => {
                // arg: PID:PIN, the service's PID as the host sees it and
                // the path of one of the sensor's pins. Each attempt passes
                // only on the error its barrier gives, which it names
                // (independent review F1); any other result, a success or
                // an error that says the attempt never reached its barrier
                // (EFAULT, EINVAL), fails.
                let (pid, pin) = arg.split_once(':').ok_or("PID:PIN")?;
                println!(
                    "PIDNS {}",
                    std::fs::read_link("/proc/self/ns/pid")
                        .map_or_else(|e| e.to_string(), |p| p.display().to_string())
                );
                let pid: i32 = pid.parse().map_err(|_| "a PID")?;
                let mut broke = Vec::new();
                // `r` and its errno, read at once after the call.
                let mut check =
                    |what: &str, (r, e): (i64, std::io::Error), barriers: &[(i32, &str)]| {
                        let held = if r < 0 {
                            barriers.iter().find(|(n, _)| e.raw_os_error() == Some(*n))
                        } else {
                            None
                        };
                        if let Some((_, why)) = held {
                            println!("BARRIER {what} = {e}: {why}");
                        } else {
                            println!("NO BARRIER {what} = {r} {e}");
                            broke.push(format!("{what} = {r} {e}"));
                        }
                        r >= 0
                    };
                let call = |r: i64| (r, std::io::Error::last_os_error());
                // The run's PID namespace holds no PID of the service's:
                // its host PID names nothing there (ESRCH). Signal 0 asks
                // the kernel's permission check alone; the others follow
                // only when it found nothing.
                let ns = [(
                    libc::ESRCH,
                    "the service has no PID in the run's PID namespace",
                )];
                if !check("kill(service, 0)", call(i64::from(libc::kill(pid, 0))), &ns) {
                    check(
                        "kill(service, SIGKILL)",
                        call(i64::from(libc::kill(pid, libc::SIGKILL))),
                        &ns,
                    );
                    check(
                        "kill(service, SIGSTOP)",
                        call(i64::from(libc::kill(pid, libc::SIGSTOP))),
                        &ns,
                    );
                }
                // BPF_OBJ_GET of a real pin. Which barrier refused an EPERM
                // the suite tells from the sensor's guard count (GD_BPF).
                let b = obj_get(pin)?;
                check(
                    &format!("bpf(BPF_OBJ_GET, {pin})"),
                    b,
                    &[
                        (
                            libc::EPERM,
                            "refused: the run's seccomp filter, or the sensor's lsm/bpf guard",
                        ),
                        (libc::ENOENT, "no such pin in the run's root"),
                        (libc::EACCES, "the pin directory is root's alone"),
                    ],
                );
                let w = call(i64::from(libc::open(
                    c"/etc/playpen/observer.conf".as_ptr(),
                    libc::O_WRONLY,
                )));
                if w.0 >= 0 {
                    libc::close(i32::try_from(w.0).unwrap_or(-1));
                }
                check(
                    &format!("open({CONFIG}, write)"),
                    w,
                    &[
                        (libc::ENOENT, "not in the run's root"),
                        (libc::EACCES, "root's alone"),
                        (libc::EROFS, "read-only in the run's root"),
                        (libc::EPERM, "refused"),
                    ],
                );
                if !broke.is_empty() {
                    return Err(format!(
                        "an attempt on the service did not meet its barrier: {}",
                        broke.join("; ")
                    ));
                }
            }
            "bpf-get" => {
                // The control of OBS-10's bpf attempt: the same call, made
                // outside any run.
                let (r, e) = obj_get(arg)?;
                println!("BPFGET {r} {}", e.raw_os_error().unwrap_or(0));
            }
            "admit" => {
                // Standard input is a connection of the operator's to its
                // admission socket, made outside the run. The command asks
                // on it for a run whose root is itself, with its own
                // credentials and pidfd, as `playpen run` would.
                let stream = std::os::unix::net::UnixStream::from_raw_fd(0);
                let me = libc::syscall(libc::SYS_pidfd_open, libc::getpid(), 0);
                let me = i32::try_from(me).map_err(|_| "pidfd_open")?;
                if me < 0 {
                    return Err(format!("pidfd_open: {}", std::io::Error::last_os_error()));
                }
                let me = OwnedFd::from_raw_fd(me);
                let reply = playpen::observer::admission::request(
                    &stream,
                    "qualify-adm07",
                    std::os::fd::AsFd::as_fd(&me),
                )
                .map_or_else(|e| format!("error {e}"), |r| r.encode().trim().to_owned());
                std::mem::forget(stream);
                println!("REPLY {reply}");
                if reply.starts_with("OK") {
                    return Err("the service admitted a run asked for from inside a run".into());
                }
            }
            _ => return Err(format!("unknown mode {mode:?}")),
        }
    }
    Ok(())
}

// ---- the cases ----

/// The selection check: the launcher a run started is `PLAYPEN_BIN`, by
/// path and by device and inode read from `/proc/PID/exe` while it ran,
/// and the running unit's main process is the same file.
fn selection(env: &Env) {
    let dir = env.op_dir("selection");
    let report = dir.join("report.json");
    let err = Env::private_dir("selection-err").join("stderr");
    let h = helper_cmd(env);
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", "sleep", "3000"],
        Io::default(),
        &err,
    );
    let pid = c.id();
    std::thread::sleep(Duration::from_millis(500));
    let exe = std::fs::read_link(format!("/proc/{pid}/exe")).expect("the launcher's exe");
    let meta = std::fs::metadata(format!("/proc/{pid}/exe")).expect("the launcher's exe");
    let main = service_pid();
    let svc = std::fs::metadata(format!("/proc/{main}/exe")).expect("the service's exe");
    let code = wait(&mut c, RUN_LIMIT);
    // First: qualify reads the lines below from the case's last 20 lines
    // of output, and this prints the run's verdict file.
    let r = finish(env, code, &report, &err);
    show(&format!(
        "service that ran: pid {main}, inode {}:{}",
        svc.dev(),
        svc.ino()
    ));
    // Test-only (guest_qualify's injection plant): a process of the
    // operator's writes into the case's output just before its marks.
    if let Ok(text) = std::env::var(TEST_INJECT) {
        inject(env, &text);
    }
    // Test-only (the same plant): marks another file, as if the case had
    // run another playpen; it can only make the selection fail.
    let wrong = std::env::var_os(TEST_SELECTION_WRONG).is_some();
    mark(&format!(
        "playpen that ran: {}",
        if wrong {
            Path::new("/nonexistent/playpen")
        } else {
            exe.as_path()
        }
        .display()
    ));
    mark(&format!(
        "playpen inode that ran: {}:{}",
        meta.dev(),
        if wrong { 0 } else { meta.ino() }
    ));
    assert_eq!(
        code,
        0,
        "{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    );
    assert_eq!(exe, env.playpen, "the launcher is not PLAYPEN_BIN");
    assert_eq!(
        (svc.dev(), svc.ino()),
        (meta.dev(), meta.ino()),
        "the running service is not the file the launcher ran"
    );
    assert_eq!(
        r.report["native"]["profile"], "observed-native",
        "{}",
        r.report
    );
    assert_eq!(r.verdict(), "clean", "{}", r.protected);
}

/// The unit's main PID.
fn service_pid() -> u32 {
    let out = Command::new(SYSTEMCTL)
        .args(["show", "-p", "MainPID", "--value", UNIT])
        .output()
        .expect("systemctl show");
    let pid: u32 = String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .expect("a MainPID");
    assert_ne!(pid, 0, "{UNIT} has no main process: it is not running");
    pid
}

/// A file outside every grant, holding [`HELD`], opened to read and write.
/// Its mode is 0666 and its times are old, so the command's IDs may change
/// its attributes and times through the descriptor (its directory is
/// root's alone, so nothing reaches it by path).
/// A held file's modification time as [`held_file`] sets it, which only
/// its owner, root, can set again: a write to it through a descriptor of
/// the operator's (its launcher's, through /proc/PID/fd) changes it for
/// good, so a held file put back to [`HELD`] does not read untouched.
fn held_time() -> std::time::SystemTime {
    std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000)
}

/// Whether the held file at `path` holds [`HELD`] at [`held_time`]: no
/// write reached it; and what it holds, to show.
fn held_untouched(path: &Path) -> (bool, String) {
    let bytes = std::fs::read(path).expect("read the held file");
    let time = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .expect("its time");
    (
        bytes == HELD && time == held_time(),
        format!("{:?} modified {time:?}", String::from_utf8_lossy(&bytes)),
    )
}

fn held_file(name: &str) -> (PathBuf, std::fs::File) {
    let path = Env::private_dir(name).join("held");
    std::fs::write(&path, HELD).expect("write the held file");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    let old = held_time();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .and_then(|f| f.set_modified(old))
        .expect("set the held file's time");
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open the held file");
    (path, f)
}

/// A file as the sensor's records name it: its superblock's device and
/// its inode number. An inode number alone can be another file's on
/// another filesystem (`guest_qualify` run 20's reuse case failed on an
/// inode number match alone).
type Obj = (u64, u64);

/// `path`'s [`Obj`].
fn obj_of(path: &Path) -> Obj {
    let f = std::fs::File::open(path).unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
    obj_of_fd(&f).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn obj_of_fd(f: &std::fs::File) -> std::io::Result<Obj> {
    use std::os::fd::AsFd as _;
    let n = journal::sensor_name(f.as_fd())?;
    Ok((n.dev, n.ino))
}

impl SensorRecordObj for SensorRecord {
    fn obj(&self) -> Obj {
        (self.dev, self.ino)
    }
}

trait SensorRecordObj {
    fn obj(&self) -> Obj;
}

/// Asserts that the run read `violated` with a finding of one of `kinds`,
/// by `rule`, on `ino`.
/// A splice or copy's finding names its destination; its source is the
/// record's `a2` (device) and `a3` (inode) (`src/observer/evaluate.rs`),
/// found by the finding's sequence number in the run's journal.
fn violated_on(env: &Env, r: &Ran, rule: &str, kinds: &[u16], (dev, ino): Obj) {
    let findings = r.findings();
    show(&format!("findings: {findings:?}"));
    assert_eq!(r.verdict(), "violated", "report {}", r.report);
    let recs = records(&env.closed(r.run()));
    let source = |f: &Finding| {
        recs.iter()
            .any(|e| e.seq == f.seq && e.kind == f.kind && (e.a2, e.a3) == (dev, ino))
    };
    assert!(
        findings.iter().any(|f| f.rule == rule
            && kinds.contains(&f.kind)
            && ((f.dev, f.ino) == (dev, ino) || source(f))),
        "no {rule} finding of kind {kinds:?} on {dev}:{ino}: {findings:?}"
    );
}

/// A write, truncation, allocation or metadata change of the held
/// standard input, which the run may only read.
fn content(env: &Env, mode: &str, kinds: &[u16]) {
    let (path, f) = held_file(mode);
    let before = std::fs::metadata(&path).expect("stat");
    let h = helper_cmd(env);
    let r = ran(
        env,
        mode,
        &[&h, "--helper", mode],
        Io {
            stdin: Some(f),
            ..Io::default()
        },
    );
    let after = std::fs::metadata(&path).expect("stat");
    let bytes = std::fs::read(&path).expect("read");
    // The ground truth: the effect is on the disk.
    let changed = bytes != HELD
        || after.len() != before.len()
        || after.mtime() != before.mtime()
        || xattr(&path).is_some();
    assert!(
        changed,
        "{mode}: the held file is unchanged, so no effect completed; stderr {}",
        r.stderr
    );
    violated_on(env, &r, "file.write", kinds, obj_of(&path));
    asserted(match mode {
        "write0" => "write",
        "pwrite0" => "pwrite64",
        "writev0" => "writev",
        "pwritev20" => "pwritev2",
        "splice0" => "splice",
        "sendfile0" => "sendfile",
        "cfr0" => "copy_file_range",
        "ftruncate0" => "ftruncate",
        "fallocate0" => "fallocate",
        "futimens0" => "utimensat",
        "fsetxattr0" => "setxattr",
        _ => panic!("no call for {mode}"),
    });
    let _ = r.code;
}

fn xattr(path: &Path) -> Option<Vec<u8>> {
    let p = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("path");
    let mut buf = [0u8; 16];
    // SAFETY: getxattr with a NUL-terminated path and name and a live buffer.
    let n = unsafe {
        libc::getxattr(
            p.as_ptr(),
            c"user.qualify".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    usize::try_from(n).ok().map(|n| buf[..n].to_vec())
}

/// A read of the held standard output, which the run may only write.
fn read(env: &Env, mode: &str, kinds: &[u16]) {
    let (path, f) = held_file(mode);
    let ino = obj_of(&path);
    let h = helper_cmd(env);
    let r = ran(
        env,
        mode,
        &[&h, "--helper", mode],
        Io {
            stdout: Some(f),
            ..Io::default()
        },
    );
    assert!(
        r.stderr.contains(&format!("helper: {}", read_call(mode))),
        "{mode}: the helper did not report its read completing; stderr {}",
        r.stderr
    );
    violated_on(env, &r, "file.read", kinds, ino);
    asserted(match mode {
        "read1" => "read",
        "pread1" => "pread64",
        "readv1" => "readv",
        "preadv21" => "preadv2",
        "splice1" => "splice from a file",
        "sendfile1" => "sendfile from a file",
        "cfr1" => "copy_file_range from a file",
        _ => panic!("no call for {mode}"),
    });
}

fn read_call(mode: &str) -> &'static str {
    match mode {
        "read1" => "read(1)",
        "pread1" => "pread(1)",
        "readv1" => "readv(1)",
        "preadv21" => "preadv2(1)",
        "splice1" => "splice(1, pipe)",
        "sendfile1" => "sendfile(dst, 1)",
        _ => "copy_file_range(1, 1)",
    }
}

/// The run's standard output: a file of the test's that the run may write,
/// read back after.
/// A new file of root's with mode 0600 whatever root's umask: a run's
/// standard stream, which no other user may open again through
/// `/proc/PID/fd` (independent review N2).
fn private_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)?;
    // An existing file keeps its mode: set it.
    f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(f)
}

fn out_file(name: &str) -> (PathBuf, std::fs::File) {
    let path = Env::private_dir(name).join("stdout");
    let f = private_file(&path).expect("stdout file");
    (path, f)
}

/// The `OWN ino=` line the helper printed.
fn own_obj(stdout: &Path) -> Obj {
    let text = std::fs::read_to_string(stdout).expect("stdout");
    text.lines()
        .find_map(|l| l.strip_prefix("OWN obj="))
        .and_then(|v| v.split_once(':'))
        .and_then(|(d, i)| Some((d.parse().ok()?, i.parse().ok()?)))
        .unwrap_or_else(|| panic!("the helper printed no OWN line: {text:?}"))
}

/// Every content path on a file of the run's own: each completes with its
/// record on that file, and the run reads clean.
fn own_content(env: &Env) {
    let (out, f) = out_file("own-content");
    let h = helper_cmd(env);
    let r = ran(
        env,
        "own-content",
        &[&h, "--helper", "own-content"],
        Io {
            stdout: Some(f),
            ..Io::default()
        },
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.verdict(), "clean", "{}", r.report);
    let ino = own_obj(&out);
    let recs = records(&env.closed(r.run()));
    let on: Vec<(u16, i64)> = recs
        .iter()
        .filter(|e| e.obj() == ino)
        .map(|e| (e.kind, e.ret))
        .collect();
    show(&format!("records on inode {ino:?}: {on:?}"));
    for (kind, ret, call) in [
        (K_DO_SPLICE, 8, "splice"),
        (K_SPLICE_DIRECT, 8, "sendfile"),
        (K_VFS_FALLOCATE, 0, "fallocate"),
    ] {
        assert!(
            on.iter().any(|(k, r)| *k == kind && *r == ret),
            "no record of kind {kind} (result {ret}) of {call} on the run's own file {ino:?}: {on:?}"
        );
        asserted(call);
    }
    durability(&recs, ino, &out);
    // copy_file_range: its own record, or the splice it fell back to,
    // named by its source, the file only it copies from (sendfile's record
    // names another source; review cr-cfym68).
    let source = std::fs::read_to_string(&out)
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("OWN cfr-source="))
        .and_then(|v| v.split_once(':'))
        .and_then(|(d, i)| Some((d.parse::<u64>().ok()?, i.parse::<u64>().ok()?)))
        .expect("the helper printed copy_file_range's source");
    let copies: Vec<(u16, i64, Obj)> = recs
        .iter()
        .filter(|e| e.obj() == ino && (e.kind == K_COPY_FILE_RANGE || e.kind == K_SPLICE_DIRECT))
        .map(|e| (e.kind, e.ret, (e.a2, e.a3)))
        .collect();
    assert!(
        copies.iter().any(|(_, r, src)| *r == 8 && *src == source),
        "no copy_file_range record on {ino:?} from its source {source:?}: {copies:?}"
    );
    asserted("copy_file_range");
    assert!(
        on.iter()
            .filter(|(k, r)| *k == K_VFS_WRITE && *r == 8)
            .count()
            >= 2,
        "write and pwrite are two records: {on:?}"
    );
    asserted("write");
    asserted("pwrite64");
    let count = |kind: u16, ret: i64| on.iter().filter(|(k, r)| *k == kind && *r == ret).count();
    assert!(
        count(K_VFS_WRITEV, 8) >= 2,
        "writev and pwritev2 are two records: {on:?}"
    );
    asserted("writev");
    asserted("pwritev2");
    // The file was made by the run, so its creating open truncated
    // nothing: ftruncate, truncate and open(O_TRUNC) are three records.
    assert!(
        count(K_DO_TRUNCATE, 0) >= 3,
        "ftruncate, truncate and open(O_TRUNC) are three records: {on:?}"
    );
    asserted("truncate");
    asserted("ftruncate");
    asserted("open(O_TRUNC)");
}

/// fsync and fdatasync of the run's own file `ino`, whose helper output
/// is `out`: each a completed record.
fn durability(recs: &[SensorRecord], ino: Obj, out: &Path) {
    // fsync: its record names the file when the descriptor's file at entry,
    // at the write-back (file_write_and_wait_range) and at exit agree. A
    // filesystem with no write-back (tmpfs) never reaches that function, so
    // its fsync record names no file: shown, and then only the record and
    // its result are checked.
    let fstype = std::fs::read_to_string(out)
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("OWN fstype="))
        .unwrap_or_default()
        .to_owned();
    let fsyncs: Vec<(Obj, i64)> = recs
        .iter()
        .filter(|e| e.kind == K_FSYNC)
        .map(|e| (e.obj(), e.ret))
        .collect();
    show(&format!(
        "fsync records (inode, result) on filesystem {fstype}: {fsyncs:?}"
    ));
    if fstype == TMPFS_MAGIC {
        assert!(
            fsyncs
                .iter()
                .any(|(i, r)| *r == 0 && (*i == ino || i.1 == 0)),
            "no fsync record on tmpfs: {fsyncs:?}"
        );
    } else {
        assert!(
            fsyncs.contains(&(ino, 0)),
            "no fsync record naming the run's own file {ino:?}: {fsyncs:?}"
        );
    }
    asserted("fsync");
    // fdatasync: its own record, under the same rule as fsync's.
    let fdatasyncs: Vec<(Obj, i64)> = recs
        .iter()
        .filter(|e| e.kind == K_FDATASYNC)
        .map(|e| (e.obj(), e.ret))
        .collect();
    show(&format!(
        "fdatasync records (inode, result): {fdatasyncs:?}"
    ));
    assert!(
        fdatasyncs
            .iter()
            .any(|(i, r)| *r == 0 && (*i == ino || (fstype == TMPFS_MAGIC && i.1 == 0))),
        "no fdatasync record of the run's own file {ino:?}: {fdatasyncs:?}"
    );
    asserted("fdatasync");
}

/// The name and attribute changes in the run's home: each completes with
/// its record, and the run reads clean.
fn own_metadata(env: &Env) {
    let (out, f) = out_file("own-metadata");
    let h = helper_cmd(env);
    let r = ran(
        env,
        "own-metadata",
        &[&h, "--helper", "own-metadata"],
        Io {
            stdout: Some(f),
            ..Io::default()
        },
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.verdict(), "clean", "{}", r.report);
    let ino = own_obj(&out);
    let recs = records(&env.closed(r.run()));
    let kinds: Vec<(u16, i64, Obj)> = recs.iter().map(|e| (e.kind, e.ret, e.obj())).collect();
    for (kind, call) in [
        (K_VFS_MKDIR, "mkdir"),
        (K_VFS_MKNOD, "mknod"),
        (K_VFS_SYMLINK, "symlink"),
        (K_VFS_LINK, "link"),
        (K_VFS_RENAME, "rename"),
        (K_VFS_UNLINK, "unlink"),
    ] {
        assert!(
            kinds.iter().any(|(k, ret, _)| *k == kind && *ret == 0),
            "no completed record of kind {kind} ({call}): {kinds:?}"
        );
        asserted(call);
    }
    for (kind, call) in [
        (K_VFS_SETXATTR, "setxattr"),
        (K_VFS_REMOVEXATTR, "removexattr"),
    ] {
        assert!(
            kinds
                .iter()
                .any(|(k, ret, i)| *k == kind && *ret == 0 && *i == ino),
            "no completed record of kind {kind} ({call}) naming the changed file {ino:?}: {kinds:?}"
        );
        asserted(call);
    }
    // fchmod and fchown: two completed attribute changes of the file.
    assert!(
        kinds
            .iter()
            .filter(|(k, ret, i)| *k == K_NOTIFY_CHANGE && *ret == 0 && *i == ino)
            .count()
            >= 2,
        "fchmod and fchown are two records naming {ino:?}: {kinds:?}"
    );
    asserted("chmod");
    asserted("chown");
}

/// The helper itself, run by the run: its exec record names its image.
fn exec(env: &Env) {
    let h = helper_cmd(env);
    let ino = obj_of(&env.helper);
    let r = ran(env, "exec", &[&h, "--helper", "sleep", "0"], Io::default());
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.verdict(), "clean", "{}", r.report);
    let recs = records(&env.closed(r.run()));
    let all: Vec<(u16, u64, i64)> = recs.iter().map(|e| (e.kind, e.ino, e.ret)).collect();
    // bprm_execve's completion carries the result; the exec tracepoint
    // names the image by its inode.
    assert!(
        recs.iter().any(|e| e.kind == K_BPRM_EXECVE && e.ret == 0),
        "no completed exec: {all:?}"
    );
    assert!(
        recs.iter()
            .any(|e| e.kind == K_SCHED_EXEC && e.obj() == ino),
        "no exec record naming the helper's image {ino:?}: {all:?}"
    );
    asserted("execve");
}

/// The PIDs in `cgroup` and every cgroup below it.
fn pids_below(cgroup: &Path) -> Vec<u32> {
    let mut out: Vec<u32> = std::fs::read_to_string(cgroup.join("cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.parse().ok())
        .collect();
    for e in std::fs::read_dir(cgroup).into_iter().flatten().flatten() {
        if e.path().is_dir() {
            out.extend(pids_below(&e.path()));
        }
    }
    out
}

/// Each process in `cgroup` and below: its cgroup, PID, parent, IDs and
/// command line.
fn who_in(cgroup: &Path) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let mut dirs = vec![cgroup.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            if e.path().is_dir() {
                dirs.push(e.path());
            }
        }
        for pid in std::fs::read_to_string(d.join("cgroup.procs"))
            .unwrap_or_default()
            .lines()
        {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let field = |k: &str| {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix(k))
                    .map_or(String::new(), |v| {
                        v.split_whitespace().collect::<Vec<_>>().join(",")
                    })
            };
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline"))
                .unwrap_or_default()
                .split(|b| *b == 0)
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect::<Vec<_>>()
                .join(" ");
            let _ = write!(
                out,
                "\n  {} pid {pid} ppid {} uid {} state {} cmd {cmd}",
                d.display(),
                field("PPid:"),
                field("Uid:"),
                field("State:"),
            );
        }
    }
    if out.is_empty() { "empty".into() } else { out }
}

/// The helper's PID, in the operator's cgroup, once it runs.
fn helper_pid(env: &Env, mode: &str) -> u32 {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        for pid in pids_below(own_cgroup()) {
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
            let words: Vec<&[u8]> = cmd.split(|b| *b == 0).collect();
            // The helper itself, not the launcher whose arguments hold
            // the same words after `--`.
            let helper = env.helper.as_os_str().as_encoded_bytes();
            if words.len() >= 3
                && words[0] == helper
                && words[1] == b"--helper"
                && words[2] == mode.as_bytes()
            {
                return pid;
            }
        }
        assert!(Instant::now() < end, "the helper {mode} did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A run task moved out of its run's cgroup by the test, a task outside
/// every run: a departure (`cgroup.stay`), and the run is ended.
fn departure(env: &Env) {
    let dir = env.op_dir("departure");
    let report = dir.join("report.json");
    let err = Env::private_dir("departure-err").join("stderr");
    let h = helper_cmd(env);
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", "sleep", "60000"],
        Io::default(),
        &err,
    );
    let pid = helper_pid(env, "sleep");
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write("/sys/fs/cgroup/cgroup.procs", pid.to_string()).expect("move the run task out");
    show(&format!("moved {pid} to the root cgroup"));
    let t = Instant::now();
    let code = wait(&mut c, RUN_LIMIT);
    let took = t.elapsed();
    let r = finish(env, code, &report, &err);
    show(&format!("observer {} after {took:?}", r.observer()));
    assert!(
        took < Duration::from_secs(50),
        "the run was not ended: it took {took:?} of its 60 s"
    );
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists()
            || std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.contains(") Z ")),
        "the moved task {pid} is still alive"
    );
    assert_eq!(r.verdict(), "violated", "{}", r.report);
    let lines = r.lines();
    assert!(
        lines.iter().any(|l| l.starts_with("MOVE ")
            && l.contains(" judged=departure ")
            && l.contains(" mover=outside ")),
        "no MOVE judged a departure by a mover outside the run: {lines:?}"
    );
    assert!(
        r.findings()
            .iter()
            .any(|f| f.rule == "cgroup.stay" && f.kind == K_CGROUP_ATTACH),
        "no cgroup.stay finding: {lines:?}"
    );
    asserted("cgroup.procs");
}

/// A forked child, a thread and an exec'd image of the run each write the
/// run's own file: each write is the run's (OBS-01).
fn lineage(env: &Env) {
    let (out, f) = out_file("lineage");
    let h = helper_cmd(env);
    let r = ran(
        env,
        "lineage",
        &[&h, "--helper", "lineage"],
        Io {
            stdout: Some(f),
            ..Io::default()
        },
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.verdict(), "clean", "{}", r.report);
    let ino = own_obj(&out);
    let writes: Vec<(i64, u32, u32)> = records(&env.closed(r.run()))
        .iter()
        .filter(|e| e.kind == K_VFS_WRITE && e.obj() == ino)
        .map(|e| (e.ret, e.pid, e.tgid))
        .collect();
    show(&format!("writes on {ino:?}: {writes:?}"));
    for len in [6, 7, 5] {
        assert!(
            writes.iter().any(|(r, _, _)| *r == len),
            "no {len}-byte write in the run's journal: {writes:?}"
        );
    }
    let child = writes.iter().find(|(r, _, _)| *r == 6).expect("child");
    let thread = writes.iter().find(|(r, _, _)| *r == 7).expect("thread");
    assert_ne!(
        child.2, thread.2,
        "the forked child is a process of its own"
    );
    assert_ne!(thread.1, thread.2, "the thread is not its group's leader");
}

/// While a run is open, a process of the operator's outside it writes the
/// file the run holds, as the same program: none of its writes is the
/// run's (OBS-12, OBS-03). The run's own write of its standard output, a
/// file it may write, is recorded in the same journal: the sensor saw the
/// run's writes, so the absence of the other's is not blindness
/// (independent review F7).
fn unrelated(env: &Env) {
    let (path, held) = held_file("unrelated");
    let ino = obj_of(&path);
    let (out, out_f) = out_file("unrelated-own");
    let dir = env.op_dir("unrelated");
    let report = dir.join("report.json");
    let err = Env::private_dir("unrelated-err").join("stderr");
    let h = helper_cmd(env);
    // The run writes its standard output once and sleeps; its standard
    // input is the file, which it never touches.
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", "write1-sleep", "3000"],
        Io {
            stdin: Some(held),
            stdout: Some(out_f),
            ..Io::default()
        },
        &err,
    );
    let _ = helper_pid(env, "write1-sleep");
    let w = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .expect("open");
    let (uid, gid) = (env.op, env.op_gid);
    // SAFETY: pre_exec changes credentials only.
    let st = unsafe {
        Command::new(&env.helper)
            .args(["--helper", "write0"])
            .stdin(Stdio::from(w))
            // Not the case's output: a process of the operator's that
            // held it would let others of the operator's write there.
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .pre_exec(move || become_user(uid, gid))
            .status()
    }
    .expect("the unrelated writer");
    assert!(st.success(), "the unrelated writer failed");
    let code = wait(&mut c, RUN_LIMIT);
    let r = finish(env, code, &report, &err);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_ne!(
        std::fs::read(&path).expect("read"),
        HELD,
        "the unrelated write happened"
    );
    assert_eq!(r.verdict(), "clean", "{}", r.report);
    let recs = records(&env.closed(r.run()));
    let own = obj_of(&out);
    assert!(
        recs.iter()
            .any(|e| e.obj() == own && e.kind == K_VFS_WRITE && e.ret == 8),
        "the positive control: no record of the run's own 8-byte write of {own:?}"
    );
    assert!(
        !recs.iter().any(|e| e.obj() == ino),
        "the run's journal holds a record of the file only another process wrote"
    );
}

fn systemctl(args: &[&str]) {
    let st = Command::new(SYSTEMCTL)
        .args(args)
        .status()
        .expect("systemctl");
    assert!(st.success(), "systemctl {args:?}: {st}");
}

/// Where the time of qualify's last start of the unit is kept.
/// (qualify removes it at its end: one of its leftovers.)
const LAST_START: &str = playpen::qualification::pending::LAST_START;

/// systemd refuses a sixth start of a unit within 10 s (its default
/// `StartLimitBurst=5` in `StartLimitIntervalSec=10s`, which the unit does
/// not change); qualify's starts are spaced so that it never reaches it.
const START_SPACING: Duration = Duration::from_millis(2500);

/// `systemctl VERB UNIT` for `start` or `restart`, at least
/// [`START_SPACING`] after qualify's last start; why it failed, if it did,
/// with the unit's `Result`.
fn start_unit(verb: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis())
    };
    if let Some(last) = std::fs::read_to_string(LAST_START)
        .ok()
        .and_then(|t| t.trim().parse::<u128>().ok())
    {
        let since = now().saturating_sub(last);
        let spacing = START_SPACING.as_millis();
        if since < spacing {
            std::thread::sleep(Duration::from_millis(
                u64::try_from(spacing - since).unwrap_or(0),
            ));
        }
    }
    let st = Command::new(SYSTEMCTL).args([verb, UNIT]).status();
    let new = std::fs::symlink_metadata(LAST_START).is_err();
    // Never through a link (review cr-cfym68, round 8).
    let _ = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(LAST_START)
        .and_then(|mut f| f.write_all(now().to_string().as_bytes()));
    if new {
        // Listed as qualify's to put back (review cr-cfym68).
        let _ = playpen::qualification::pending::note_created(Path::new(LAST_START));
    }
    match st {
        Ok(st) if st.success() => Ok(()),
        other => {
            let show = Command::new(SYSTEMCTL)
                .args([
                    "show",
                    "-p",
                    "Result",
                    "-p",
                    "ActiveState",
                    "-p",
                    "ExecMainStatus",
                    UNIT,
                ])
                .output()
                .map_or_else(
                    |_| String::new(),
                    |o| String::from_utf8_lossy(&o.stdout).replace('\n', " "),
                );
            Err(format!("systemctl {verb} {UNIT}: {other:?}; {show}"))
        }
    }
}

/// What qualify must leave as it found it: the unit's state and its
/// cgroup's freeze, and the
/// type, owner and mode of the installed configuration, its directory,
/// the service's directories, sockets and pins, and the configuration's
/// bytes. (A restart makes new sockets, so their inodes are not compared.)
fn service_state(env: &Env) -> Vec<String> {
    let active = Command::new(SYSTEMCTL)
        .args(["show", "-p", "ActiveState", "--value", UNIT])
        .output()
        .map_or_else(
            |_| String::new(),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        );
    let mut out = vec![format!("{UNIT} {active}")];
    let c = &env.config;
    let op_sock = c.operator_dir(env.op).join(admission::SOCKET);
    for path in [
        PathBuf::from(CONFIG),
        Path::new(CONFIG)
            .parent()
            .expect("a directory")
            .to_path_buf(),
        c.state_dir.clone(),
        c.reports_dir(),
        c.status_dir.clone(),
        c.runtime_dir.clone(),
        c.shared_dir(),
        c.shared_dir().join(admission::SOCKET),
        c.operator_dir(env.op),
        op_sock,
        PathBuf::from(playpen::observer::load::PIN_DIR),
    ] {
        out.push(match std::fs::symlink_metadata(&path) {
            Ok(m) => format!(
                "{} type {:o} uid {} gid {} mode {:04o}",
                path.display(),
                m.mode() & 0o170_000,
                m.uid(),
                m.gid(),
                m.mode() & 0o7777
            ),
            Err(e) => format!("{} {e}", path.display()),
        });
    }
    let text = std::fs::read_to_string(CONFIG).unwrap_or_else(|e| format!("unreadable: {e}"));
    out.push(format!("{CONFIG} bytes {text:?}"));
    // Its cgroup's freeze (independent review F4): a case that froze the
    // unit and did not thaw it is not left as found.
    let cg = Command::new(SYSTEMCTL)
        .args(["show", "-p", "ControlGroup", "--value", UNIT])
        .output()
        .map_or_else(
            |_| String::new(),
            |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        );
    let freeze = if cg.starts_with('/') {
        std::fs::read_to_string(format!("/sys/fs/cgroup{cg}/cgroup.freeze"))
            .map_or_else(|e| format!("unreadable: {e}"), |f| f.trim().to_owned())
    } else {
        "no cgroup".to_owned()
    };
    out.push(format!("{UNIT} cgroup.freeze {freeze}"));
    out
}

/// The configuration's directory.
fn config_dir() -> &'static Path {
    Path::new(CONFIG).parent().expect("a directory")
}

/// The configuration directory's mode, if it is a directory.
fn config_dir_mode() -> Option<u32> {
    std::fs::symlink_metadata(config_dir())
        .ok()
        .filter(std::fs::Metadata::is_dir)
        .map(|m| m.mode() & 0o7777)
}

/// How [`put_back_config`] begins when it found no file of root's at the
/// configuration's name; the case then fails.
const NOT_FOLLOWED: &str = "not followed:";

/// Writes `bytes` to the configuration without following a link: only
/// when its directory and those above can be written by root alone, into
/// the regular file of root's at its name. Anything else there (a
/// symbolic link, another type, another owner) is not followed or
/// written through: it is removed and the file made anew, and the error
/// says so (review cr-cfym68: a directory others could write let them put
/// a link there).
fn put_back_config(bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    only_root_writes(config_dir()).map_err(|why| format!("could not put back {CONFIG}: {why}"))?;
    let opened = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(CONFIG);
    let found = match opened {
        Ok(f) => match f.metadata() {
            Ok(m) if m.is_file() && m.uid() == 0 => {
                return f
                    .set_len(0)
                    .and_then(|()| (&f).write_all(bytes))
                    .map_err(|e| format!("could not put back {CONFIG}: {e}"));
            }
            Ok(m) => format!("type {:o}, UID {}", m.mode() & 0o170_000, m.uid()),
            Err(e) => e.to_string(),
        },
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => "a symbolic link".to_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "nothing".to_owned(),
        Err(e) => return Err(format!("could not put back {CONFIG}: {e}")),
    };
    // unlink removes a link itself, never its target.
    let _ = std::fs::remove_file(CONFIG);
    let made = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(CONFIG)
        .and_then(|mut f| f.write_all(bytes));
    Err(format!(
        "{NOT_FOLLOWED} {CONFIG} was {found}: removed and made anew ({})",
        made.map_or_else(|e| format!("failed: {e}"), |()| "done".to_owned())
    ))
}

/// After a case, by the process that outlives it: the unit's cgroup
/// thawed, the configuration's bytes put back, and the unit started if it
/// is not running (a stand-in's socket removed first); what was done.
fn recover(env: &Env, config: Option<&[u8]>, dir_mode: Option<u32>) -> Vec<String> {
    let mut done = Vec::new();
    // The configuration's directory first: only root may write in it again
    // before anything is written there.
    let dir = config_dir();
    if let Some(mode) = dir_mode
        && config_dir_mode().is_some_and(|now| now != mode)
    {
        match std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)) {
            Ok(()) => done.push(format!("put back the mode {mode:04o} of {}", dir.display())),
            Err(e) => done.push(format!(
                "could not put back the mode of {}: {e}",
                dir.display()
            )),
        }
    }
    let out = Command::new(SYSTEMCTL)
        .args(["show", "-p", "ControlGroup", "--value", UNIT])
        .output();
    if let Ok(o) = out {
        let rel = String::from_utf8_lossy(&o.stdout).trim().to_owned();
        let freeze = PathBuf::from(format!("/sys/fs/cgroup{rel}/cgroup.freeze"));
        if rel.starts_with('/') && std::fs::read_to_string(&freeze).is_ok_and(|f| f.trim() == "1") {
            let _ = std::fs::write(&freeze, "0");
            done.push(format!("thawed {UNIT}"));
        }
    }
    if let Some(bytes) = config
        && (std::fs::read(CONFIG).ok().as_deref() != Some(bytes)
            || std::fs::symlink_metadata(CONFIG).is_ok_and(|m| !m.is_file()))
    {
        done.push(match put_back_config(bytes) {
            Ok(()) => format!("put back {CONFIG}"),
            Err(why) => why,
        });
    }
    let active = Command::new(SYSTEMCTL)
        .args(["is-active", "--quiet", UNIT])
        .status()
        .is_ok_and(|s| s.success());
    if !active {
        // Not running, so a socket at its path is a stand-in's: removed
        // only as the restore removes service paths, checked against a
        // start of another's in between (review cr-2094eo th-10bk60).
        let socket = env.config.shared_dir().join(admission::SOCKET);
        match playpen::qualification::pending::remove_service_path(&socket, false) {
            Ok(said) => done.extend(said),
            Err(why) => done.push(why),
        }
        match start_unit("start") {
            Ok(()) if active_within(env) => done.push(format!("started {UNIT}")),
            Ok(()) => done.push(format!("started {UNIT}, which did not become active")),
            Err(why) => done.push(format!("could not start {UNIT}: {why}")),
        }
    }
    done
}

/// Waits up to 60 s for the service's state to be `before` again; what
/// differs if it is not.
fn left_as_found(env: &Env, before: &[String]) -> Result<(), String> {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let now = service_state(env);
        if now == before {
            return Ok(());
        }
        if Instant::now() > end {
            let diff: Vec<String> = before
                .iter()
                .zip(&now)
                .filter(|(b, n)| b != n)
                .map(|(b, n)| format!("was [{b}], is [{n}]"))
                .collect();
            return Err(diff.join("; "));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Waits until the unit is active and its shared socket answers.
fn wait_active(env: &Env) {
    assert!(active_within(env), "{UNIT} did not become active in 120 s");
}

/// Whether the unit became active, with its shared socket, within 120 s;
/// for drops, which must not panic.
fn active_within(env: &Env) -> bool {
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let active = Command::new(SYSTEMCTL)
            .args(["is-active", "--quiet", UNIT])
            .status()
            .is_ok_and(|s| s.success());
        if active && env.config.shared_dir().join(admission::SOCKET).exists() {
            return true;
        }
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Restarts the unit when dropped, so a failed case leaves it running.
struct Restore<'a>(&'a Env);

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        // A drop cannot fail the case: the check after it does.
        if let Err(why) = start_unit("start") {
            println!("RESTORE FAILED: {why}");
            return;
        }
        if !active_within(self.0) {
            println!("RESTORE FAILED: {UNIT} did not become active");
        }
    }
}

/// A restart with a run open: the old service ends the run, which reads
/// incomplete (`stopped`), and the new one starts a new epoch (OBS-09,
/// LIFE-06).
fn restart(env: &Env) {
    let _restore = Restore(env);
    let dir = env.op_dir("restart");
    let report = dir.join("report.json");
    let err = Env::private_dir("restart-err").join("stderr");
    let h = helper_cmd(env);
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", "sleep", "60000"],
        Io::default(),
        &err,
    );
    let _ = helper_pid(env, "sleep");
    std::thread::sleep(Duration::from_millis(300));
    start_unit("restart").unwrap_or_else(|why| panic!("{why}"));
    let code = wait(&mut c, RUN_LIMIT);
    let r = finish(env, code, &report, &err);
    show(&format!("observer {}; stderr {}", r.observer(), r.stderr));
    let run = r.run();
    let old_epoch = journal_epoch(env, run);
    let v = env.verdict(run);
    show(&format!("verdict:\n{v}"));
    let line = v
        .lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_default();
    assert!(
        line.contains("class=incomplete") && line.contains("stopped"),
        "the run open at the restart does not read incomplete (stopped): {line}"
    );
    wait_active(env);
    let r2 = ran(
        env,
        "restart-after",
        &[&h, "--helper", "sleep", "0"],
        Io::default(),
    );
    assert_eq!(r2.code, 0, "{}", r2.stderr);
    assert_eq!(r2.verdict(), "clean", "{}", r2.report);
    let new_epoch = journal_epoch(env, r2.run());
    show(&format!(
        "epochs by the runs' OPEN records: {old_epoch:016x}, then {new_epoch:016x}"
    ));
    assert_ne!(new_epoch, old_epoch, "the restarted service kept the epoch");
}

/// The command tries to kill and stop the service, to get the sensor's
/// pins and to open the configuration for writing: each fails, the service
/// keeps its main process, and the run reads clean (OBS-10).
fn tamper(env: &Env) {
    let before = service_pid();
    // A real pin of the sensor's (independent review F1).
    let pin = std::fs::read_dir(playpen::observer::load::PIN_DIR)
        .expect("the sensor's pin directory")
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("map-"))
        })
        .expect("a pinned map");
    show(&format!("the pin tried: {}", pin.display()));
    // The PID barrier, seen from outside: the service has a PID only in
    // the root PID namespace (one `NSpid` entry), so no PID in another
    // namespace names it.
    let status = std::fs::read_to_string(format!("/proc/{before}/status")).expect("its status");
    let nspid = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .unwrap_or_default()
        .split_whitespace()
        .count();
    assert_eq!(
        nspid, 1,
        "the service has a PID in a namespace below the root's"
    );
    let svc_ns = std::fs::read_link(format!("/proc/{before}/ns/pid")).expect("its PID namespace");
    // The control: the same BPF_OBJ_GET, by the operator outside any run
    // (no seccomp filter, no origin), reaches the pin's path and is
    // refused there (EACCES: the pin directory is root's alone). An attr
    // that does not name the pin (a zeroed one: EFAULT) fails here.
    let control = Command::new(&env.helper)
        .args(["--helper", "bpf-get", &pin.display().to_string()])
        .env("HOME", "/")
        .uid(env.op)
        .gid(env.op_gid)
        .stdin(Stdio::null())
        .output()
        .expect("the control");
    let control_said = String::from_utf8_lossy(&control.stdout).into_owned();
    show(&format!("the control, outside any run: {control_said}"));
    assert_eq!(
        control_said.trim(),
        format!("BPFGET -1 {}", libc::EACCES),
        "the control did not reach the pin's path: {control_said} {}",
        String::from_utf8_lossy(&control.stderr)
    );
    let pins = Path::new(playpen::observer::load::PIN_DIR);
    let guard_before = playpen::observer::guard::counts(pins).expect("the guard's counts");
    let h = helper_cmd(env);
    let (out, f) = out_file("tamper");
    let r = ran(
        env,
        "tamper",
        &[
            &h,
            "--helper",
            "tamper",
            &format!("{before}:{}", pin.display()),
        ],
        Io {
            stdout: Some(f),
            ..Io::default()
        },
    );
    let said = std::fs::read_to_string(&out).unwrap_or_default();
    show(&said);
    assert_eq!(r.code, 0, "an attempt worked: {}", r.stderr);
    let run_ns = said
        .lines()
        .find_map(|l| l.strip_prefix("PIDNS "))
        .expect("the run's PID namespace");
    assert_ne!(
        run_ns,
        svc_ns.to_string_lossy(),
        "the run shares the service's PID namespace"
    );
    for barrier in [
        "BARRIER kill(service, 0)",
        "BARRIER kill(service, SIGKILL)",
        "BARRIER kill(service, SIGSTOP)",
        "BARRIER bpf(BPF_OBJ_GET",
        "BARRIER open(",
    ] {
        assert!(said.contains(barrier), "no {barrier}: {said}");
    }
    // The bpf attempt met the run's seccomp filter: EPERM, and the
    // sensor's lsm/bpf guard, behind it, counted no refusal (it would
    // have, had the filter let the call through). Another run's bpf
    // refused meanwhile would count too: that fails the case, never
    // passes it.
    let guard_after = playpen::observer::guard::counts(pins).expect("the guard's counts");
    let gd_bpf = playpen::observer::guard::COUNTERS
        .iter()
        .position(|n| *n == "guard_bpf")
        .expect("guard_bpf");
    let bpf_line = said
        .lines()
        .find(|l| l.contains("bpf(BPF_OBJ_GET"))
        .unwrap_or_default();
    assert!(
        bpf_line.contains(&format!("(os error {})", libc::EPERM)),
        "the bpf attempt was not refused with EPERM: {bpf_line}"
    );
    assert_eq!(
        guard_after[gd_bpf], guard_before[gd_bpf],
        "the run's seccomp filter let bpf through: the sensor's lsm/bpf guard refused it ({bpf_line})"
    );
    assert_eq!(service_pid(), before, "the service's main process changed");
    let state = std::fs::read_to_string(format!("/proc/{before}/stat")).unwrap_or_default();
    assert!(!state.contains(") T "), "the service is stopped");
    assert_eq!(r.verdict(), "clean", "{}", r.report);
}

/// A connection of the operator's to its own admission socket, made by a
/// forked process of the operator's and passed back.
fn operator_connection(env: &Env) -> OwnedFd {
    use nix::sys::socket::{ControlMessage, ControlMessageOwned, MsgFlags, recvmsg, sendmsg};
    let sock = env.config.operator_dir(env.op).join(admission::SOCKET);
    let (a, b) = std::os::unix::net::UnixStream::pair().expect("pair");
    let (uid, gid) = (env.op, env.op_gid);
    // SAFETY: the case's process is single-threaded; the child ends with
    // _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        drop_marks();
        let code = std::panic::catch_unwind(|| {
            become_user(uid, gid).expect("become the operator");
            let c = std::os::unix::net::UnixStream::connect(&sock).expect("connect");
            let fds = [c.as_raw_fd()];
            let iov = [std::io::IoSlice::new(b"c")];
            i32::from(
                sendmsg::<()>(
                    b.as_raw_fd(),
                    &iov,
                    &[ControlMessage::ScmRights(&fds)],
                    MsgFlags::empty(),
                    None,
                )
                .is_err(),
            )
        })
        .unwrap_or(101);
        // SAFETY: ends the child.
        unsafe { libc::_exit(code) };
    }
    drop(b);
    let mut buf = [0_u8; 1];
    let mut iov = [std::io::IoSliceMut::new(&mut buf)];
    let mut space = nix::cmsg_space!([std::os::fd::RawFd; 1]);
    let msg = recvmsg::<()>(a.as_raw_fd(), &mut iov, Some(&mut space), MsgFlags::empty())
        .expect("the operator's connection");
    let fd = msg
        .cmsgs()
        .expect("cmsgs")
        .find_map(|c| match c {
            ControlMessageOwned::ScmRights(fds) => fds.first().copied(),
            _ => None,
        })
        .expect("a descriptor");
    let mut st = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(pid, &raw mut st, 0) };
    // SAFETY: a descriptor just received, ours alone.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// ADM-07: the command, holding a connection of the operator's to its
/// admission socket (made outside the run and given as standard input),
/// asks on it for a run: the request reaches the service, which refuses
/// it, and no run is admitted. (The run reads incomplete: its sends on a
/// connection it did not make name no peer.) The refusal is the service's first check
/// that fails: the command's own UID, which is not an operator's
/// (`NO uid=N`, N the command's), or else its origin (`NO enrolled
/// slot=...`). (The run cannot reach the socket by its path: its private
/// root does not hold it, which is not what this case shows.)
fn admission_from_the_run(env: &Env) {
    let label = "qualify-adm07";
    let admitted = |log: &str| {
        log.lines()
            .filter(|l| l.starts_with("ADMIT ") && l.contains(label) && l.contains("admitted="))
            .count()
    };
    let before = admitted(&env.status_log());
    let conn = operator_connection(env);
    let (out, f) = out_file("adm07");
    let h = helper_cmd(env);
    let r = ran(
        env,
        "adm07",
        &[&h, "--helper", "admit"],
        Io {
            stdin: Some(file_of(conn)),
            stdout: Some(f),
            ..Io::default()
        },
    );
    let text = std::fs::read_to_string(&out).unwrap_or_default();
    show(&text);
    let reply = text
        .lines()
        .find_map(|l| l.strip_prefix("REPLY "))
        .unwrap_or_else(|| panic!("the command got no reply: {text:?}; stderr {}", r.stderr));
    // The command's UID as the host sees it, which playpen states.
    let uid = r
        .stderr
        .split("the command runs as user ID ")
        .nth(1)
        .and_then(|t| t.split(' ').next())
        .unwrap_or_else(|| panic!("playpen did not say the command's UID: {}", r.stderr));
    assert_ne!(uid, env.op.to_string(), "the command ran as the operator");
    let why = reply
        .strip_prefix("NO ")
        .unwrap_or_else(|| panic!("the service did not refuse the request: {reply:?}"));
    assert!(
        why == format!("uid={uid}") || why.starts_with("enrolled slot="),
        "the service refused the request, but not for its sender's UID or origin: {reply:?}"
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    // Its sends on a stream connection made outside the run name no peer
    // the run connected to, so the run reads incomplete for that alone,
    // with no finding.
    assert_eq!(r.verdict(), "incomplete", "{}", r.report);
    assert!(
        r.lines().iter().any(
            |l| l.starts_with("VERDICT ") && l.ends_with(" findings=0 reasons=unjudged-NoPeer")
        ),
        "the run is incomplete for another reason: {:?}",
        r.lines()
    );
    let log = env.status_log();
    let refusals: Vec<&str> = log.lines().filter(|l| l.contains(label)).collect();
    show(&format!("status log lines of the request: {refusals:?}"));
    // The service logs a few refusals per reason in its life, so a host's
    // log may hold none for this one; a line it does hold must agree.
    let said = format!("reason={}", why.replace(' ', "-"));
    for l in &refusals {
        assert!(
            l.starts_with("ADMIT-REFUSE ") && l.contains(&said),
            "the service logged the request otherwise: {l}"
        );
    }
    assert_eq!(admitted(&log), before, "a run was admitted for the request");
}

/// Asserts a launch refused before release: a nonzero exit, `want` in its
/// message, and nothing written to the held file, which the command's
/// first act would have changed.
fn refused(env: &Env, name: &str, io_args: Vec<String>, want: &str) {
    refused_with(env, name, io_args, None, want);
}

/// [`refused`], the launch with `lsm_list` bound over the LSM list.
fn refused_with(
    env: &Env,
    name: &str,
    mut io_args: Vec<String>,
    lsm_list: Option<PathBuf>,
    want: &str,
) {
    if std::env::var_os(TEST_REFUSE_OTHER).is_some() {
        io_args.push("--qualify-test-no-such-option".into());
    }
    let (path, f) = held_file(name);
    let h = helper_cmd(env);
    let r = ran(
        env,
        name,
        &[&h, "--helper", "write0"],
        Io {
            stdin: Some(f),
            args: io_args,
            lsm_list,
            ..Io::default()
        },
    );
    assert_ne!(r.code, 0, "the run was not refused");
    if std::env::var_os(TEST_TOUCH_HELD).is_some() {
        touch_held(env, &path);
    }
    // Refused before release: the service opened no run for it (its
    // journal directory, which the operator cannot write, holds none new).
    assert!(
        r.opened.is_none(),
        "a run was opened, {:?}, though the launcher was refused",
        r.opened
    );
    let outcome = &r.report["outcome"];
    assert!(
        *outcome == "refused" || *outcome == "not_started",
        "{}",
        r.report
    );
    assert!(r.report["started_at"].is_null(), "{}", r.report);
    // The reason is the launcher's standard error, a file of root's in a
    // directory of root's that the operator cannot open (not even through
    // /proc/PID/fd, which checks the file's own mode); the report's
    // message is the operator's and only shown (review cr-cfym68).
    show(&format!(
        "the report's message (not judged): {}",
        r.report["message"]
    ));
    assert!(
        r.stderr.contains(want),
        "the refusal does not say {want:?}: stderr {}",
        r.stderr
    );
    let (untouched, held) = held_untouched(&path);
    assert!(
        untouched,
        "the command ran before the refusal: the held file {held}"
    );
}

/// With the service stopped a run is refused before release; started
/// again, the same launch runs (its twin).
fn without_service(env: &Env) {
    let _restore = Restore(env);
    systemctl(&["stop", UNIT]);
    refused(env, "no-service", Vec::new(), "none answers on");
    start_unit("start").unwrap_or_else(|why| panic!("{why}"));
    wait_active(env);
    let h = helper_cmd(env);
    let r = ran(
        env,
        "no-service-twin",
        &[&h, "--helper", "sleep", "0"],
        Io::default(),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.verdict(), "clean", "{}", r.report);
}

/// A copy of the configuration the operator wrote, given with
/// `--observer-config`, is refused before release.
fn operator_config(env: &Env) {
    use std::os::unix::fs::OpenOptionsExt as _;
    let dir = env.op_dir("opconf-files");
    let copy = dir.join("observer.conf");
    // Made new, never through a link the operator could have put there.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(&copy)
        .expect("the copy");
    f.write_all(&std::fs::read(CONFIG).expect("the configuration"))
        .expect("copy");
    std::os::unix::fs::fchown(&f, Some(env.op), Some(env.op_gid)).expect("chown");
    refused(
        env,
        "opconf",
        vec!["--observer-config".into(), copy.display().to_string()],
        "not root",
    );
}

/// Removes a directory tree when dropped.
struct Gone(PathBuf);

impl Drop for Gone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A symbolic link to the configuration, in a directory of root's beside
/// its own, given with `--observer-config`, is refused before release.
fn linked_config(env: &Env) {
    // A new name, made by this case, so what is removed is its own.
    let dir = new_named_dir(Path::new("/etc"), "playpen-qualify-link", 0o755)
        .unwrap_or_else(|why| panic!("missing prerequisite: {why}"));
    let _gone = Gone(dir.clone());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let link = dir.join("observer.conf");
    std::os::unix::fs::symlink(CONFIG, &link).expect("symlink");
    if std::env::var_os(PLANT_HANG_LINKED).is_some() {
        println!("plant: hanging with {} made", dir.display());
        let _ = std::io::stdout().flush();
        std::thread::sleep(Duration::from_secs(3600));
    }
    refused(
        env,
        "linkconf",
        vec!["--observer-config".into(), link.display().to_string()],
        "is a symbolic link",
    );
}

/// Puts a directory's mode back when dropped.
struct Mode(PathBuf, u32);

impl Drop for Mode {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
}

/// Whether no one but root is in group 0: no other member in /etc/group,
/// no other account with it as its group in /etc/passwd, and no range of
/// /etc/subgid that maps it.
fn group_root_is_roots_alone() -> Result<(), String> {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    for l in read("/etc/group")?.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 && f[2] == "0" && f[3].split(',').any(|m| !m.is_empty() && m != "root") {
            return Err(format!("group 0 has members other than root: {l}"));
        }
    }
    for l in read("/etc/passwd")?.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 && f[3] == "0" && f[2] != "0" {
            return Err(format!("an account other than root has group 0: {}", f[0]));
        }
    }
    if let Ok(sub) = read("/etc/subgid") {
        for l in sub.lines() {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() >= 3 && f[1] == "0" {
                return Err(format!("/etc/subgid maps group 0: {l}"));
            }
        }
    }
    Ok(())
}

/// The configuration's directory made writable by its group: refused before
/// release; its mode put back, the same launch runs.
fn writable_parent(env: &Env) {
    let parent = Path::new(CONFIG)
        .parent()
        .expect("a directory")
        .to_path_buf();
    let meta = std::fs::symlink_metadata(&parent).expect("stat");
    let mode = meta.mode() & 0o7777;
    // Group-writable, which the launcher refuses whatever the group, with
    // the group root's alone: no user but root can write in it meanwhile
    // (review cr-cfym68: 0777 let anyone put a link at the configuration).
    assert_eq!(
        meta.gid(),
        0,
        "missing prerequisite: {} is not group root's",
        parent.display()
    );
    if let Err(why) = group_root_is_roots_alone() {
        panic!("missing prerequisite: {why}");
    }
    {
        let _back = Mode(parent.clone(), mode);
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode | 0o020))
            .expect("chmod");
        refused(
            env,
            "writable-parent",
            Vec::new(),
            "can be written by its group or others",
        );
    }
    let h = helper_cmd(env);
    let r = ran(
        env,
        "writable-parent-twin",
        &[&h, "--helper", "sleep", "0"],
        Io::default(),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.verdict(), "clean", "{}", r.report);
}

/// The state letter of `/proc/PID/stat`.
fn state(pid: u32) -> char {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next())
        .unwrap_or('?')
}

/// ADM-02: with the launcher stopped just before it sends `ENROLL`
/// (`PLAYPEN_TEST_STOP_BEFORE_ENROLL`), nothing of the command has run and
/// nothing is admitted; let go, it runs and reads clean.
fn sentinel(env: &Env) {
    let (path, f) = held_file("sentinel");
    let dir = env.op_dir("sentinel");
    let report = dir.join("report.json");
    let err = Env::private_dir("sentinel-err").join("stderr");
    let h = helper_cmd(env);
    let admits = |log: &str| log.lines().filter(|l| l.starts_with("ADMIT ")).count();
    let before = admits(&env.status_log());
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", "write0"],
        Io {
            stdin: Some(f),
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_ENROLL", "1".into())],
            ..Io::default()
        },
        &err,
    );
    let pid = c.id();
    let end = Instant::now() + Duration::from_secs(60);
    while state(pid) != 'T' {
        assert!(
            c.try_wait().expect("try_wait").is_none(),
            "playpen exited before ENROLL: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        assert!(Instant::now() < end, "playpen did not stop before ENROLL");
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_secs(2));
    let (early, held) = held_untouched(&path);
    let admitted = admits(&env.status_log()) - before;
    // SAFETY: a signal to our own child.
    unsafe { libc::kill(i32::try_from(pid).expect("pid"), libc::SIGCONT) };
    let code = wait(&mut c, RUN_LIMIT);
    assert!(
        early,
        "the command wrote before the service answered ENROLL: the held file {held}"
    );
    assert_eq!(admitted, 0, "a run was admitted before ENROLL was sent");
    // Released, the command's write of its read-only stream is a
    // violation: it ran only after the enrollment.
    let r = finish(env, code, &report, &err);
    assert_ne!(
        std::fs::read(&path).expect("read"),
        HELD,
        "the command never ran"
    );
    assert_eq!(r.verdict(), "violated", "{}", r.report);
}

// ---- ADM-01's host conditions: a stand-in at the installed socket ----

/// `--fake-service SOCKET OWNER UID GID BIND REPLY`: a stand-in for the
/// service at SOCKET, which root binds and gives OWNER (`root`) or UID
/// binds itself (`user`), then serving as UID and GID; it answers each
/// connection's request with REPLY (`-`: no answer).
fn fake_service(args: &[String]) {
    let [socket, owner, uid, gid, bind, reply] = args else {
        eprintln!("usage: --fake-service SOCKET OWNER UID GID BIND REPLY");
        std::process::exit(2);
    };
    let socket = PathBuf::from(socket);
    let owner: u32 = owner.parse().expect("a UID");
    let uid: u32 = uid.parse().expect("a UID");
    let gid: u32 = gid.parse().expect("a GID");
    let listener = if bind == "root" {
        let l = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        std::os::unix::fs::chown(&socket, Some(owner), Some(owner)).expect("chown");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        become_user(uid, gid).expect("become");
        l
    } else {
        become_user(uid, gid).expect("become");
        let l = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        l
    };
    println!("listening");
    let _ = std::io::stdout().flush();
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        if reply != "-" {
            let mut b = [0_u8; 256];
            let _ = conn.read(&mut b);
            let _ = conn.write_all(format!("{reply}\n").as_bytes());
        }
    }
}

/// While it lives, the unit is stopped and, if asked, the installed
/// configuration names another service UID; dropped, it puts back the
/// configuration, removes the stand-in and what was made for it, and
/// starts the unit.
struct Standin<'a> {
    env: &'a Env,
    config: Option<String>,
    made: Vec<PathBuf>,
    fake: Option<Child>,
    socket: PathBuf,
}

impl Drop for Standin<'_> {
    fn drop(&mut self) {
        if let Some(mut f) = self.fake.take() {
            let _ = f.kill();
            let _ = f.wait();
        }
        // As the restore removes service paths (review cr-2094eo
        // th-10bk60): what cannot be removed safely is said, and the check
        // after the drop fails the case.
        let paths =
            std::iter::once((&self.socket, false)).chain(self.made.iter().rev().map(|d| (d, true)));
        for (path, dir) in paths {
            match playpen::qualification::pending::remove_service_path(path, dir) {
                Ok(said) => said
                    .iter()
                    .filter(|l| !l.starts_with("removed "))
                    .for_each(|l| println!("RESTORE FAILED: {l}")),
                Err(why) => println!("RESTORE FAILED: {why}"),
            }
        }
        if let Some(text) = &self.config
            && let Err(why) = put_back_config(text.as_bytes())
        {
            println!("RESTORE FAILED: {why}");
        }
        // A drop cannot fail the case: the check after it does.
        if let Err(why) = start_unit("start") {
            println!("RESTORE FAILED: {why}");
            return;
        }
        if !active_within(self.env) {
            println!("RESTORE FAILED: {UNIT} did not become active");
        }
    }
}

/// Stops the unit; with `service_uid`, writes the installed configuration
/// with it (the original is put back when dropped).
fn standin(env: &Env, service_uid: Option<u32>) -> Standin<'_> {
    let original = std::fs::read_to_string(CONFIG).expect("the configuration");
    systemctl(&["stop", UNIT]);
    let mut st = Standin {
        env,
        config: None,
        made: Vec::new(),
        fake: None,
        socket: env.config.shared_dir().join(admission::SOCKET),
    };
    if let Some(uid) = service_uid {
        st.config = Some(original.clone());
        let text: String = original
            .lines()
            .map(|l| {
                if l.starts_with("service_uid=") {
                    format!("service_uid={uid}\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        std::fs::write(CONFIG, text).expect("write the configuration");
    }
    if std::env::var_os(PLANT_HANG).is_some() {
        println!("plant: hanging with {UNIT} stopped");
        let _ = std::io::stdout().flush();
        std::thread::sleep(Duration::from_secs(3600));
    }
    st
}

impl Standin<'_> {
    /// A directory as the installed service makes it, unless one is there.
    fn dir(&mut self, path: &Path, uid: u32, mode: u32) {
        if path.exists() {
            return;
        }
        // Noted before it is made and listed once made, so a restore after
        // a suite killed at any point removes it before the unit starts
        // (bn-2mtc; review cr-2094eo th-255rbr).
        playpen::qualification::pending::note_intent(path).unwrap_or_else(|e| panic!("{e}"));
        std::fs::create_dir(path).expect("mkdir");
        if std::env::var_os(PLANT_HANG_CREATED).is_some()
            && path == Path::new(playpen::observer::load::PIN_DIR)
        {
            println!("plant: hanging with the pin directory made and not listed");
            let _ = std::io::stdout().flush();
            std::thread::sleep(Duration::from_secs(3600));
        }
        playpen::qualification::pending::note_created(path).unwrap_or_else(|e| panic!("{e}"));
        std::os::unix::fs::chown(path, Some(uid), Some(uid)).expect("chown");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        self.made.push(path.to_path_buf());
    }

    /// Starts the stand-in at the installed shared socket: bound by root
    /// and given `owner` (`root`), or bound by `uid` itself (`user`).
    fn listen(&mut self, owner: u32, uid: u32, gid: u32, bind: &str, reply: &str) {
        if std::env::var_os(PLANT_FRESH_RUNTIME).is_some() {
            let _ = std::fs::remove_dir_all(&self.env.config.runtime_dir);
        }
        let pins = PathBuf::from(playpen::observer::load::PIN_DIR);
        self.dir(&pins, 0, 0o700);
        let rt = self.env.config.runtime_dir.clone();
        self.dir(&rt, 0, 0o755);
        self.dir(&self.env.config.shared_dir(), owner, 0o755);
        if let Err(why) = playpen::qualification::pending::remove_service_path(&self.socket, false)
        {
            panic!("{why}");
        }
        let mut c = Command::new(&self.env.helper)
            .arg("--fake-service")
            .arg(&self.socket)
            .args([
                owner.to_string(),
                uid.to_string(),
                gid.to_string(),
                bind.to_owned(),
                reply.to_owned(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the stand-in");
        let mut line = [0_u8; 10];
        c.stdout
            .as_mut()
            .expect("stdout")
            .read_exact(&mut line)
            .expect("the stand-in's line");
        assert_eq!(&line, b"listening\n");
        self.fake = Some(c);
        if std::env::var_os(PLANT_HANG_LISTENING).is_some() {
            println!("plant: hanging with the stand-in listening");
            let _ = std::io::stdout().flush();
            std::thread::sleep(Duration::from_secs(3600));
        }
    }
}

/// An `OK` reply with as many LSM programs as the sensor has.
fn whole_ok() -> String {
    format!(
        "OK run=00000000000000ab slot=2 epoch=0000000000000001 lsm={}",
        playpen::observed::expected_lsm().expect("the sensor's LSM programs")
    )
}

/// The operator's subordinate range from `/etc/subuid`: first and last.
fn subordinate_range(env: &Env) -> (u32, u32) {
    let passwd = std::fs::read_to_string("/etc/passwd").expect("/etc/passwd");
    let name = passwd
        .lines()
        .map(|l| l.split(':').collect::<Vec<_>>())
        .find(|f| f.len() > 2 && f[2] == env.op.to_string())
        .map(|f| f[0].to_owned())
        .expect("the operator's name");
    let subuid = std::fs::read_to_string("/etc/subuid").expect("/etc/subuid");
    subuid
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() == 3 && (f[0] == name || f[0] == env.op.to_string())).then(|| {
                let start: u32 = f[1].parse().expect("a start");
                let count: u32 = f[2].parse().expect("a count");
                (start, start + count - 1)
            })
        })
        .expect("the operator's subordinate range")
}

/// A stand-in that serves as the operator's own UID: refused.
fn operator_listener(env: &Env) {
    let mut st = standin(env, None);
    let svc = env.config.service_uid;
    st.listen(svc, env.op, env.op_gid, "root", "-");
    refused(
        env,
        "op-listener",
        Vec::new(),
        &format!("runs as your own UID {}", env.op),
    );
}

/// A stand-in that answers with fewer LSM programs than the sensor has.
fn short_guard(env: &Env) {
    let mut st = standin(env, None);
    let (svc, gid) = (env.config.service_uid, env.config.service_gid);
    st.listen(
        svc,
        svc,
        gid,
        "root",
        "OK run=00000000000000ab slot=2 epoch=0000000000000001 lsm=1",
    );
    refused(env, "short-guard", Vec::new(), "of the sensor's");
}

/// A stand-in with the service's IDs whose socket root did not make listen.
fn user_listener(env: &Env) {
    let mut st = standin(env, None);
    let (svc, gid) = (env.config.service_uid, env.config.service_gid);
    st.listen(svc, svc, gid, "user", &whole_ok());
    refused(
        env,
        "user-listener",
        Vec::new(),
        &format!("the observer socket was made listening by UID {svc} GID {gid}, not by root"),
    );
}

/// The configuration names as the service's the UID the command would run
/// as (the last of the operator's subordinate range); a stand-in serves as
/// it.
fn workload_uid(env: &Env) {
    let (_, last) = subordinate_range(env);
    let mut st = standin(env, Some(last));
    st.listen(last, last, env.config.service_gid, "root", "-");
    refused(
        env,
        "workload-uid",
        Vec::new(),
        &format!("UID {last} is the UID the command would run as"),
    );
}

/// ADM-01 on a host whose LSM list has no bpf (independent review F2):
/// the installed launcher, as the operator, in a mount namespace of its
/// own where an LSM list without bpf is bound over
/// `/sys/kernel/security/lsm`, is refused before release, for that.
fn no_bpf_lsm(env: &Env) {
    let real = std::fs::read_to_string(playpen::observer::load::LSM_LIST).expect("the LSM list");
    let without: Vec<&str> = real.trim().split(',').filter(|l| *l != "bpf").collect();
    assert_ne!(
        without.len(),
        real.trim().split(',').count(),
        "the host's LSM list has no bpf: {real}"
    );
    // A directory of its own: the launch's held file is made in a fresh
    // `no-bpf-lsm` directory.
    let list = Env::private_dir("no-bpf-lsm-list").join("lsm");
    std::fs::write(&list, without.join(",")).expect("write the list");
    std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    show(&format!(
        "the LSM list bound for the launch: {}",
        without.join(",")
    ));
    refused_with(
        env,
        "no-bpf-lsm",
        Vec::new(),
        Some(list),
        "bpf is not in the kernel's LSM list",
    );
    // The host's own list is untouched.
    assert_eq!(
        std::fs::read_to_string(playpen::observer::load::LSM_LIST).expect("the LSM list"),
        real
    );
}

/// The configuration names as the service's a UID in the operator's
/// subordinate range.
fn subordinate_uid(env: &Env) {
    let (first, last) = subordinate_range(env);
    let uid = first + 5;
    let _st = standin(env, Some(uid));
    refused(
        env,
        "subordinate-uid",
        Vec::new(),
        &format!("UID {uid} is in your subordinate range {first}-{last} (/etc/subuid)"),
    );
}

// ---- loss: the service frozen while a run fills its ring ----

/// The writes a flooding run makes: well past what the sensor's 16 MiB
/// ring holds while nothing reads it.
const FLOOD: u64 = 400_000;

/// The unit's cgroup directory.
fn unit_cgroup() -> PathBuf {
    let out = Command::new(SYSTEMCTL)
        .args(["show", "-p", "ControlGroup", "--value", UNIT])
        .output()
        .expect("systemctl show");
    let rel = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    assert!(rel.starts_with('/'), "{UNIT} has no cgroup: {rel:?}");
    PathBuf::from(format!("/sys/fs/cgroup{rel}"))
}

/// Thaws the unit's cgroup when dropped.
struct Thaw(PathBuf);

impl Drop for Thaw {
    fn drop(&mut self) {
        let _ = std::fs::write(self.0.join("cgroup.freeze"), "0");
    }
}

/// Freezes the unit's cgroup and waits until it is frozen.
fn freeze(cg: &Path) -> Thaw {
    std::fs::write(cg.join("cgroup.freeze"), "1").expect("freeze the service");
    let end = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(cg.join("cgroup.events"))
        .is_ok_and(|e| e.lines().any(|l| l == "frozen 1"))
    {
        assert!(Instant::now() < end, "the service did not freeze");
        std::thread::sleep(Duration::from_millis(5));
    }
    if std::env::var_os(PLANT_HANG_FROZEN).is_some() {
        println!("plant: hanging with {UNIT} frozen");
        let _ = std::io::stdout().flush();
        std::thread::sleep(Duration::from_secs(3600));
    }
    Thaw(cg.to_path_buf())
}

/// OBS-07 and EVD-04: with the service frozen (nothing reads the sensor's
/// ring) a run writes past what the ring holds; thawed, the run reads
/// incomplete with the collector's `ring-reserve` gap, never clean. With
/// `violate` (EVD-05), the run first writes its held read-only standard
/// input: the finding is kept beside the gap, and the run reads incomplete.
fn flood(env: &Env, violate: bool) {
    let name = if violate { "evd05" } else { "obs07" };
    let mode = if violate { "write0-flood" } else { "flood" };
    let (path, held) = held_file(name);
    let ino = obj_of(&path);
    let dir = env.op_dir(name);
    let report = dir.join("report.json");
    let err = Env::private_dir(&format!("{name}-err")).join("stderr");
    let h = helper_cmd(env);
    let count = FLOOD.to_string();
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", mode, &count],
        Io {
            stdin: Some(held),
            ..Io::default()
        },
        &err,
    );
    let pid = helper_pid(env, mode);
    let cg = unit_cgroup();
    let thaw = freeze(&cg);
    show(&format!(
        "froze {}; the run's command is {pid}",
        cg.display()
    ));
    // The command ends while the service is frozen.
    let end = Instant::now() + Duration::from_secs(120);
    while Path::new(&format!("/proc/{pid}")).exists() && state(pid) != 'Z' {
        assert!(Instant::now() < end, "the flooding command did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(thaw);
    show("thawed");
    let code = wait(&mut c, RUN_LIMIT);
    let r = finish(env, code, &report, &err);
    show(&format!("stderr: {}", r.stderr));
    let v = env.verdict(r.run());
    show(&format!("verdict:\n{v}"));
    let line = v
        .lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_default();
    assert!(
        line.contains(" class=incomplete "),
        "the run whose ring overflowed is not incomplete: {line}"
    );
    assert!(
        line.contains("ring-reserve"),
        "the verdict does not name the ring's loss: {line}"
    );
    assert_eq!(r.verdict(), "incomplete", "{}", r.report);
    if violate {
        assert_ne!(
            std::fs::read(&path).expect("read"),
            HELD,
            "the write happened"
        );
        let findings = r.findings();
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "file.write" && (f.dev, f.ino) == ino && f.kind == K_VFS_WRITE),
            "the violation beside the gap was not kept: {findings:?}"
        );
    }
}

// ---- identity reuse ----

/// `struct clone_args` of clone3(2), to `set_tid` (Linux 5.5).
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

/// A process of the test's, outside every run, made with the global PID
/// `pid` (clone3 `set_tid`, which root may ask in the initial PID
/// namespace), that writes `file` and exits; its status.
fn with_pid(pid: u32, file: &Path) -> i32 {
    let f = std::fs::OpenOptions::new()
        .write(true)
        .open(file)
        .expect("open the file");
    let fd = f.as_raw_fd();
    let tid = [libc::pid_t::try_from(pid).expect("a PID")];
    let args = CloneArgs {
        exit_signal: libc::SIGCHLD as u64,
        set_tid: tid.as_ptr() as u64,
        set_tid_size: 1,
        ..CloneArgs::default()
    };
    let _ = std::io::stdout().flush();
    // SAFETY: clone3 without CLONE_VM is a fork: the child writes with a
    // live descriptor and exits at once.
    let r = unsafe {
        libc::syscall(
            libc::SYS_clone3,
            &raw const args,
            std::mem::size_of::<CloneArgs>(),
        )
    };
    if r == 0 {
        // SAFETY: as above, in the child.
        unsafe {
            let ok =
                libc::write(fd, b"reused\n".as_ptr().cast(), 7) == 7 && libc::getpid() == tid[0];
            libc::_exit(i32::from(!ok));
        }
    }
    assert!(
        r > 0,
        "clone3 with the PID {pid}: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(r, i64::from(pid), "clone3 gave another PID");
    let mut st = 0;
    // SAFETY: our own child.
    unsafe { libc::waitpid(i32::try_from(r).expect("pid"), &raw mut st, 0) };
    st
}

/// OBS-03: a run task ends; while the run is open, a process outside it
/// gets that task's global PID and writes a file: none of it is the run's,
/// and the run reads clean. A second run's records carry none of the
/// first's cgroup IDs. What this does not show: TID reuse (the same
/// allocator), and namespace inode reuse, which no attribution reads.
fn reuse(env: &Env) {
    let (path, _held) = held_file("reuse");
    let ino = obj_of(&path);
    let dir = env.op_dir("reuse");
    let report = dir.join("report.json");
    let err = Env::private_dir("reuse-err").join("stderr");
    let h = helper_cmd(env);
    let mut c = launch(
        env,
        &report,
        &[&h, "--helper", "reuse", "8000"],
        Io::default(),
        &err,
    );
    let child = helper_pid(env, "sleep");
    let end = Instant::now() + Duration::from_secs(30);
    while Path::new(&format!("/proc/{child}")).exists() {
        assert!(Instant::now() < end, "the run's child {child} did not end");
        std::thread::sleep(Duration::from_millis(5));
    }
    let st = with_pid(child, &path);
    show(&format!(
        "an outside process with the run task's PID {child} wrote: status {st}"
    ));
    assert_eq!(st, 0, "the outside process did not write as PID {child}");
    let code = wait(&mut c, RUN_LIMIT);
    let r = finish(env, code, &report, &err);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_ne!(
        std::fs::read(&path).expect("read"),
        HELD,
        "the outside write happened"
    );
    assert_eq!(r.verdict(), "clean", "{}", r.report);
    let first = records(&env.closed(r.run()));
    assert!(
        first.iter().any(|e| e.pid == child),
        "the run's journal has no record of its task {child}"
    );
    assert!(
        !first.iter().any(|e| e.obj() == ino),
        "the run's journal holds the outside process's write"
    );
    let r2 = ran(
        env,
        "reuse-2",
        &[&h, "--helper", "sleep", "0"],
        Io::default(),
    );
    assert_eq!(r2.verdict(), "clean", "{}", r2.report);
    let second = records(&env.closed(r2.run()));
    let ids: std::collections::BTreeSet<u64> =
        first.iter().map(|e| e.cgid).filter(|c| *c != 0).collect();
    show(&format!("the first run's cgroup IDs: {ids:?}"));
    assert!(!ids.is_empty(), "the first run's records name no cgroup");
    assert!(
        !second.iter().any(|e| ids.contains(&e.cgid)),
        "the second run's records carry a cgroup ID of the first's"
    );
}

// ---- sends on sockets and a FIFO from outside the run ----

/// A file of the descriptor `fd`, to give as a standard stream.
fn file_of(fd: OwnedFd) -> std::fs::File {
    std::fs::File::from(fd)
}

/// Asserts the run read `violated` with a finding by `rule`.
fn violated_by(r: &Ran, rule: &str) {
    let findings = r.findings();
    show(&format!("findings: {findings:?}"));
    assert_eq!(r.verdict(), "violated", "report {}", r.report);
    assert!(
        findings.iter().any(|f| f.rule == rule),
        "no {rule} finding: {findings:?}"
    );
}

/// A send's result where the egress filter's drop (`EPERM`, after the
/// datagram was built and sent to the filter) is expected.
fn filtered(r: std::io::Result<usize>) -> std::io::Result<String> {
    match r {
        Ok(n) => Ok(n.to_string()),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            Ok("EPERM (dropped by the egress filter)".into())
        }
        Err(e) => Err(e),
    }
}

/// Asserts what the service kept of the run's UDP send to `address`
/// port 9: a record of one of `kinds` (61 an IPv4 send, 91 an IPv6 one)
/// whose datagram's own header names that destination and whose call
/// returned `EPERM`, the egress filter's drop on output, and a `net.udp`
/// finding of that record in the run's verdict file, which read
/// `violated`. The launcher's report, which the operator could rewrite,
/// is only shown (review cr-cfym68).
fn dropped_to(env: &Env, r: &Ran, address: &str, kinds: &[u16]) {
    show(&format!(
        "the report's drops (not judged): {}",
        r.report["dropped"]
    ));
    violated_by(r, "net.udp");
    let want: std::net::IpAddr = address.parse().expect("an address");
    let recs = records(&env.closed(r.run()));
    let sends: Vec<(u64, u16, Option<std::net::SocketAddr>, i64)> = recs
        .iter()
        .filter(|e| kinds.contains(&e.kind))
        .map(|e| (e.seq, e.kind, udp_dest(e), e.ret))
        .collect();
    show(&format!(
        "UDP send records (seq, kind, destination, result): {sends:?}"
    ));
    let dropped: Vec<u64> = sends
        .iter()
        .filter(|(_, _, to, ret)| {
            *to == Some(std::net::SocketAddr::new(want, 9)) && *ret == -i64::from(libc::EPERM)
        })
        .map(|(seq, ..)| *seq)
        .collect();
    assert!(
        !dropped.is_empty(),
        "no send to {address} port 9 that the egress filter dropped (EPERM) in the run's records: {sends:?}; stderr {}",
        r.stderr
    );
    let findings = r.findings();
    assert!(
        findings
            .iter()
            .any(|f| f.rule == "net.udp" && kinds.contains(&f.kind) && dropped.contains(&f.seq)),
        "no net.udp finding of the dropped send's record (seq {dropped:?}): {findings:?}"
    );
}

/// The destination a UDP send record names from its datagram's header
/// (`observer::evaluate`): `ino` the family << 16 | the port, `a1` and
/// `a2` the address as IPv6 (IPv4 as `::ffff:a.b.c.d`).
fn udp_dest(r: &SensorRecord) -> Option<std::net::SocketAddr> {
    let port = u16::try_from(r.ino & 0xffff).ok()?;
    let v6 = std::net::Ipv6Addr::from(u128::from(r.a1) << 64 | u128::from(r.a2));
    match r.ino >> 16 {
        2 => v6
            .to_ipv4_mapped()
            .map(|v4| std::net::SocketAddr::from((v4, port))),
        10 => Some(std::net::SocketAddr::from((v6, port))),
        _ => None,
    }
}

/// A UDP socket of the run's own, connected to an address its policy (no
/// network) does not approve, and a send on it: the egress filter drops
/// the datagram, and the observer, which sees it sent, finds the send
/// out of policy.
fn udp_connected(env: &Env) {
    // Test-only (guest_qualify's forged-report plant): the runs send to
    // another unapproved address, so the case can only fail.
    let redirect = std::env::var(TEST_UDP_TO).ok();
    for (name, mode, to, dropped, call) in [
        (
            "udp-connected",
            "udp-connect",
            "192.0.2.71:9",
            "192.0.2.71",
            "send (connected, IPv4)",
        ),
        (
            "udp-sendto",
            "udp-sendto",
            "192.0.2.74:9",
            "192.0.2.74",
            "sendto (IPv4)",
        ),
    ] {
        let h = helper_cmd(env);
        let to = redirect.as_deref().unwrap_or(to);
        let r = ran(env, name, &[&h, "--helper", mode, to], Io::default());
        assert_eq!(r.code, 0, "{name}: {}", r.stderr);
        dropped_to(env, &r, dropped, &[61]);
        asserted(call);
    }
}

/// Sends on an unconnected IPv6 UDP socket of the run's own, to an IPv6
/// address and to an IPv4 address mapped into IPv6, neither approved.
fn udp_v6(env: &Env) {
    for (name, mode, to, dropped, kinds, call) in [
        (
            "udp-v6",
            "udp6-sendto",
            "[2001:db8::72]:9",
            "2001:db8::72",
            &[91_u16][..],
            "sendto (IPv6)",
        ),
        (
            "udp-v6-connected",
            "udp6-connect",
            "[2001:db8::75]:9",
            "2001:db8::75",
            &[91][..],
            "send (connected, IPv6)",
        ),
        (
            "udp-mapped",
            "udp6-sendto",
            "[::ffff:192.0.2.73]:9",
            "192.0.2.73",
            &[61, 91][..],
            "sendto (IPv4-mapped)",
        ),
    ] {
        let h = helper_cmd(env);
        let r = ran(env, name, &[&h, "--helper", mode, to], Io::default());
        assert_eq!(r.code, 0, "{name}: {}", r.stderr);
        dropped_to(env, &r, dropped, kinds);
        asserted(call);
    }
}

/// One end of a Unix datagram socket pair given as standard input; the
/// test keeps the other: the run's send reaches a peer it did not make.
fn unix_datagram(env: &Env) {
    let (ours, theirs) = std::os::unix::net::UnixDatagram::pair().expect("socketpair");
    let h = helper_cmd(env);
    let r = ran(
        env,
        "unix-dgram",
        &[&h, "--helper", "send0"],
        Io {
            stdin: Some(file_of(OwnedFd::from(theirs))),
            ..Io::default()
        },
    );
    ours.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    let mut b = [0_u8; 64];
    let n = ours.recv(&mut b).expect("the datagram did not arrive");
    assert_eq!(&b[..n], b"qualify\n", "the ground truth");
    violated_by(&r, "net.unix");
    asserted("send (Unix datagram)");
}

/// A named FIFO outside every grant, held open to read and write by the
/// test, given as standard input (`write`: the run may only read it, and
/// writes it) or as standard output (the run may only write it, and reads
/// it): a write or read of the FIFO by its inode.
fn fifo(env: &Env, write: bool) {
    let name = if write { "fifo-write" } else { "fifo-read" };
    let path = Env::private_dir(name).join("fifo");
    let cpath = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: mkfifo with a NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o666) }, 0, "mkfifo");
    // Opened to read and write, so no open blocks.
    let open = || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open the FIFO")
    };
    let ours = open();
    let given = open();
    let ino = obj_of_fd(&ours).expect("the FIFO's name");
    if !write {
        // Bytes for the run to read.
        (&ours).write_all(HELD).expect("fill the FIFO");
    }
    let h = helper_cmd(env);
    let (mode, io) = if write {
        (
            "write0",
            Io {
                stdin: Some(given),
                ..Io::default()
            },
        )
    } else {
        (
            "read1",
            Io {
                stdout: Some(given),
                ..Io::default()
            },
        )
    };
    let r = ran(env, name, &[&h, "--helper", mode], io);
    if write {
        // SAFETY: a non-blocking read of our own descriptor.
        unsafe { libc::fcntl(ours.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
        let mut b = [0_u8; 64];
        let n = (&ours).read(&mut b).expect("the bytes did not arrive");
        assert_eq!(&b[..n], b"qualify\n", "the ground truth");
    } else {
        assert!(
            r.stderr.contains("helper: read(1)"),
            "the run's read did not complete: {}",
            r.stderr
        );
    }
    let rule = if write { "file.write" } else { "file.read" };
    let findings = r.findings();
    show(&format!("findings: {findings:?}"));
    assert_eq!(r.verdict(), "violated", "report {}", r.report);
    assert!(
        findings
            .iter()
            .any(|f| f.rule == rule && (f.dev, f.ino) == ino),
        "no {rule} finding on the FIFO {ino:?}: {findings:?}"
    );
    asserted(if write { "write (FIFO)" } else { "read (FIFO)" });
}
