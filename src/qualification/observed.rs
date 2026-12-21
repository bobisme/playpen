//! `qualify --profile observed-native` (bn-2rlo; docs/sandbox-plan.md
//! 14.17, 19.2): the profile's required rows, run as root against the
//! installed binary and the installed, running observer service.
//!
//! What makes a result qualification and not development evidence:
//!
//! - **The executable under test is installed** ([`installed_defects`]):
//!   it is `/usr/local/bin/playpen` (where install puts it and the unit
//!   starts it), a file of root's that no one else can write, below
//!   directories only root can change; a release build (no debug
//!   assertions, no test plants); and the file the running
//!   `playpen-observer.service`'s main process executes, by device and
//!   inode, with the installed configuration readable as the service reads
//!   it. Otherwise no case runs and every row is `unsupported`.
//! - **The cases run that executable against that service**: they are the
//!   tests of `tests/observed_qualify.rs`, prebuilt (a guest has no cargo)
//!   and given with `--tests DIR`, a directory of root's below directories
//!   only root can change; each run they make is `PLAYPEN_BIN`'s
//!   `playpen run --profile observed-native`, which only the installed
//!   service can enroll. The selection case reads the launcher's and the
//!   service's `/proc/PID/exe` while a run is open; it must show this file,
//!   or no case's pass counts.
//! - **The families come from the coverage table** (`observer::coverage`),
//!   which the run report reads too: a family whose every path names a
//!   test is claimed, and its row passes only when all those tests passed;
//!   a family with a path that names none reads `not_assessed`, which
//!   neither passes nor fails the profile and is not claimed by the report.
//! - **The guest suites are development evidence** ([`DEVELOPMENT`]): they
//!   start a service of their own (the debug binary), a test launcher or a
//!   planted sensor. They are listed, never run here and never counted.
//!
//! A required row without cases is `not_implemented` and fails the
//! profile: no row is made optional to let it pass.

use std::fmt::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;

use serde::Serialize;
use serde_json::{Value, json};

use super::profile::{
    CaseStatus, Identity, classify, executable, exit_of, push_advice, row_status, row_word,
    selection_mismatch, sha256_of, status_word,
};
use crate::cli::discovery::{self, Format};
use crate::observer::coverage::{self, QUALIFY_SUITE, Table};

/// The selection case: a run's launcher and the service are this file.
pub(super) const SELECTION: &str = "observed_rows_run_the_installed_playpen_and_service";

/// ADM-01 on a host whose LSM list has no bpf. A qualifying host has bpf
/// ([`installed_defects`] requires it), so its case shows the installed
/// launcher's refusal with an LSM list without bpf bound over
/// `/sys/kernel/security/lsm` in a mount namespace of the launch's own
/// (independent review F2; no row reads `not_applicable`).
pub(super) const NO_BPF_LSM: &str = "ADM-01-observed-no-bpf-lsm";

/// The bone that adds the cases of the rows that have none.
/// The bone of each row with no case yet; all block bn-ddi3, which
/// carries "every required row passes".
const PENDING: &[(&str, &str)] = &[
    ("NATIVE-applicable", "bn-1fbh"),
    ("OBS-03-tid-namespace-inode", "bn-1o8q"),
    ("OBS-04", "bn-3zof"),
    ("OBS-08", "bn-afz5"),
    ("EVD-01-07", "bn-39jx"),
];

/// The bone that adds `id`'s cases.
fn pending(id: &str) -> &'static str {
    PENDING
        .iter()
        .find(|(r, _)| *r == id)
        .map_or("bn-ddi3", |(_, b)| b)
}

/// A required row of §19.2 for `observed-native`, beside the families.
#[derive(Debug, Clone, Copy)]
pub(super) struct Row {
    pub(super) id: &'static str,
    pub(super) claim: &'static str,
    pub(super) cases: &'static [&'static str],
}

/// The required rows (plan 19.2, "observed-native with a completed
/// file-write claim"), each with its cases of `observed_qualify`. A row
/// without cases is required and not implemented: it fails the profile.
pub(super) const ROWS: &[Row] = &[
    Row {
        id: "NATIVE-applicable",
        claim: "the applicable native rows (ADM-01, ADM-02, OBJ-01, OBJ-02, OBJ-03, NET-03, LIFE-01, LIFE-02 and the offline workload) pass against this executable",
        cases: &[],
    },
    Row {
        id: "WRITE-oracle",
        claim: "every content path the run makes on its own file completes with its record, naming the file and the byte count the call returned, and the run reads clean",
        cases: &["content_paths_on_the_run_s_own_file_are_journaled_and_clean"],
    },
    Row {
        id: "ADM-01-observed",
        claim: "refused before release, with one sentence and nothing of the command run, without the service, with an operator-written configuration, with a symbolic link to it, and with a directory above it others can write; with the service and the directory restored the same launch runs and reads clean",
        cases: &[
            "adm01_without_the_running_service_a_run_is_refused_before_release",
            "adm01_an_operator_written_configuration_is_refused_before_release",
            "adm01_a_symbolic_link_to_the_configuration_is_refused_before_release",
            "adm01_a_writable_directory_above_the_configuration_is_refused_before_release",
        ],
    },
    Row {
        id: "ADM-01-observed-host",
        claim: "refused before release, with nothing of the command run, with a listener at the installed socket under the operator's UID, with fewer LSM programs than the sensor has, with a socket root did not make listen, and with a configured service UID that is the command's or in the operator's subordinate range",
        cases: &[
            "adm01_a_listener_under_the_operator_s_uid_is_refused_before_release",
            "adm01_fewer_lsm_programs_than_the_sensor_s_are_refused_before_release",
            "adm01_a_socket_root_did_not_make_listen_is_refused_before_release",
            "adm01_a_service_uid_that_is_the_command_s_is_refused_before_release",
            "adm01_a_service_uid_in_the_operator_s_subordinate_range_is_refused_before_release",
        ],
    },
    Row {
        id: NO_BPF_LSM,
        claim: "refused before release on a host whose LSM list has no bpf",
        cases: &["adm01_without_bpf_in_the_lsm_list_a_run_is_refused_before_release"],
    },
    Row {
        id: "ADM-02-observed",
        claim: "nothing of the command runs and nothing is admitted before the service answers ENROLL",
        cases: &["adm02_nothing_of_the_command_runs_before_the_service_enrolls_it"],
    },
    Row {
        id: "ADM-07",
        claim: "the command cannot ask the service for a run",
        cases: &["adm07_the_command_cannot_ask_the_service_for_a_run"],
    },
    Row {
        id: "OBS-01",
        claim: "the writes of a forked task, a thread and an exec'd image are the run's",
        cases: &["obs01_writes_of_a_forked_task_a_thread_and_an_exec_are_the_run_s"],
    },
    Row {
        id: "OBS-02",
        claim: "a run task moved out of the run's cgroup by a task outside the run is a departure the verdict keeps, and the run is ended",
        cases: &["cgroup_departure_by_a_task_outside_the_run_is_a_violation"],
    },
    Row {
        id: "OBS-03-pid-cgroup",
        claim: "a dead run task's global PID reused by a process outside the run gives the run none of its effects, and a later run's records carry none of an earlier run's cgroup IDs",
        cases: &["obs03_a_dead_run_task_s_pid_reused_outside_the_run_is_not_the_run_s"],
    },
    Row {
        id: "OBS-03-tid-namespace-inode",
        claim: "no false attribution across TID, namespace or inode reuse",
        cases: &[],
    },
    Row {
        id: "OBS-07",
        claim: "a shared-ring overflow (the service frozen while a run writes past its ring) makes the run incomplete, naming the loss",
        cases: &["obs07_a_ring_overflow_while_the_service_is_frozen_reads_incomplete"],
    },
    Row {
        id: "OBS-04",
        claim: "a missing fork or origin insertion makes the affected run incomplete",
        cases: &[],
    },
    Row {
        id: "OBS-08",
        claim: "an export or persistence drop makes the affected runs incomplete",
        cases: &[],
    },
    Row {
        id: "OBS-09",
        claim: "a restart with a run open leaves it incomplete (stopped) and the new service starts a new epoch",
        cases: &["obs09_a_restart_with_a_run_open_reads_incomplete_and_starts_a_new_epoch"],
    },
    Row {
        id: "OBS-10",
        claim: "the command cannot signal or stop the service (it has no PID in the run's PID namespace), get the sensor's pins (the run's seccomp filter refuses bpf) or write the configuration, and the service keeps running",
        cases: &["obs10_the_command_cannot_signal_or_reach_the_service"],
    },
    Row {
        id: "OBS-12",
        claim: "a process outside the run, of the same program and user, writing the run's held file is not the run's",
        cases: &["obs12_an_unrelated_process_writing_the_held_file_is_not_the_run_s"],
    },
    Row {
        id: "EVD-04",
        claim: "a gap before an otherwise clean end is never read clean",
        cases: &["obs07_a_ring_overflow_while_the_service_is_frozen_reads_incomplete"],
    },
    Row {
        id: "EVD-05",
        claim: "a violation beside an unrelated gap is kept, and the run reads incomplete",
        cases: &["evd05_a_violation_beside_an_unrelated_gap_is_kept_and_reads_incomplete"],
    },
    Row {
        id: "EVD-01-07",
        claim: "a journal failure, and a final record not durably accounted, are never read clean",
        cases: &[],
    },
];

/// The guest suites whose cases are development evidence for
/// `observed-native`: each starts a service of its own from the debug
/// binary, a test launcher or a planted sensor, so none is a run against
/// the installed artifacts. Listed, not run, not counted.
pub(super) const DEVELOPMENT: &[(&str, &str)] = &[
    (
        "guest_observed",
        "launcher refusals and the verdict, against a service the test starts",
    ),
    (
        "guest_controls",
        "positive controls through a test launcher that widens one control",
    ),
    ("guest_collect", "the collector against a loaded sensor"),
    (
        "guest_admission",
        "admission under floods, planted services",
    ),
    ("guest_sensor", "the sensor's load and pins"),
    (
        "guest_tamper",
        "S09's attempts against a service the test starts",
    ),
    ("guest_btrfs", "the guard on btrfs and overlays"),
    (
        "guest_effects",
        "S07's effect paths against a loaded sensor",
    ),
    ("guest_origin_corpus", "S06's origin corpus"),
    ("guest_send_backstop", "unhooked sends"),
    (
        "guest_lifecycle",
        "install, upgrade and uninstall of the debug binary",
    ),
    ("guest_service", "the service's start and drop"),
];

/// The facts [`installed_defects`] judges, read from the host.
#[derive(Debug, Clone, Serialize)]
pub(super) struct Installed {
    /// The executable's canonical path.
    pub(super) path: String,
    /// Its owner and mode.
    pub(super) uid: u32,
    pub(super) mode: u32,
    /// Why a directory above it is not root's alone, if one is not.
    pub(super) ancestors: Option<String>,
    /// Whether it was built with debug assertions or the test plants.
    pub(super) debug_build: bool,
    pub(super) test_plants: bool,
    /// Why the installed configuration cannot be read, if it cannot.
    pub(super) config: Option<String>,
    /// The unit's `ActiveState` and main PID.
    pub(super) unit_state: String,
    pub(super) main_pid: u32,
    /// The unit's queued job (`Job`), empty when none: a start, stop or
    /// restart still in progress, such as an upgrade's `--no-block`
    /// restart after `playpen observer install` returned.
    pub(super) job: String,
    /// `DEV:INO` of the main process's executable, or why it is unknown.
    pub(super) service_exe: Result<String, String>,
    /// `DEV:INO` of the executable under test.
    pub(super) dev_ino: String,
    /// The kernel's LSM list (`/sys/kernel/security/lsm`), or why it is
    /// unknown.
    pub(super) lsm: Result<String, String>,
}

impl Installed {
    /// Whether the host's LSM list names bpf.
    pub(super) fn bpf_lsm(&self) -> bool {
        self.lsm
            .as_ref()
            .is_ok_and(|l| l.trim().split(',').any(|m| m == "bpf"))
    }
}

/// Why the executable under test is not the installed binary of the
/// running service; empty when it is.
pub(super) fn installed_defects(i: &Installed) -> Vec<String> {
    let mut out = Vec::new();
    let bin = crate::observer::install::BIN;
    if i.path != bin {
        out.push(format!(
            "the executable under test is {}, not the installed {bin}",
            i.path
        ));
    }
    if i.uid != 0 || i.mode & 0o022 != 0 {
        out.push(format!(
            "{} is not root's alone (UID {}, mode {:04o})",
            i.path,
            i.uid,
            i.mode & 0o7777
        ));
    }
    if let Some(why) = &i.ancestors {
        out.push(format!(
            "a directory above {} is not root's alone: {why}",
            i.path
        ));
    }
    if i.debug_build {
        out.push("the executable under test is a debug build, not a release".into());
    }
    if i.test_plants {
        out.push("the executable under test was built with the test plants".into());
    }
    if let Some(why) = &i.config {
        out.push(format!("the installed configuration: {why}"));
    }
    if !i.bpf_lsm() {
        out.push(match &i.lsm {
            Ok(l) => format!("the host's LSM list has no bpf ({})", l.trim()),
            Err(e) => format!("cannot read the host's LSM list: {e}"),
        });
    }
    let unit = crate::observer::install::UNIT;
    if !i.job.is_empty() {
        // Review cr-cfym68, round 8: never read or change a unit that
        // systemd is still starting, stopping or restarting.
        out.push(format!(
            "{unit} has a queued job ({}): a start, stop or restart is in progress; run qualify once it has settled",
            i.job
        ));
    }
    if i.unit_state != "active" || i.main_pid == 0 {
        out.push(format!(
            "{unit} is not running (ActiveState {}, MainPID {})",
            i.unit_state, i.main_pid
        ));
    } else {
        match &i.service_exe {
            Ok(svc) if *svc == i.dev_ino => {}
            Ok(svc) => out.push(format!(
                "{unit}'s main process {} runs the file {svc}, not the executable under test {}",
                i.main_pid, i.dev_ino
            )),
            Err(why) => out.push(format!(
                "cannot read {unit}'s main process {}: {why}",
                i.main_pid
            )),
        }
    }
    out
}

/// [`Installed`] for `identity` on this host.
fn installed_here(identity: &Identity) -> Installed {
    let meta = std::fs::metadata(&identity.path).ok();
    let (unit_state, main_pid, job) = unit_state();
    let service_exe = if main_pid == 0 {
        Err("no main process".into())
    } else {
        std::fs::metadata(format!("/proc/{main_pid}/exe"))
            .map(|m| format!("{}:{}", m.dev(), m.ino()))
            .map_err(|e| e.to_string())
    };
    Installed {
        path: identity.path.display().to_string(),
        uid: meta
            .as_ref()
            .map_or(u32::MAX, std::os::unix::fs::MetadataExt::uid),
        mode: meta
            .as_ref()
            .map_or(0o777, std::os::unix::fs::MetadataExt::mode),
        ancestors: crate::observer::service::ancestors_guarded(&identity.path).err(),
        debug_build: cfg!(debug_assertions),
        test_plants: cfg!(feature = "test-plants"),
        config: crate::observer::service::read_config(Path::new(crate::observer::service::CONFIG))
            .err()
            .map(|e| e.message),
        unit_state,
        main_pid,
        job,
        service_exe,
        dev_ino: identity.dev_ino(),
        lsm: std::fs::read_to_string("/sys/kernel/security/lsm").map_err(|e| e.to_string()),
    }
}

/// The unit's `ActiveState`, `MainPID` and `Job`, from `systemctl show`.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn unit_state() -> (String, u32, String) {
    let out = Command::new("/usr/bin/systemctl")
        .args([
            "show",
            "-p",
            "ActiveState",
            "-p",
            "MainPID",
            "-p",
            "Job",
            crate::observer::install::UNIT,
        ])
        .output();
    let Ok(out) = out else {
        return ("unknown (no systemctl)".into(), 0, String::new());
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    (
        field("ActiveState="),
        field("MainPID=").parse().unwrap_or(0),
        field("Job="),
    )
}

/// The prebuilt suite: `DIR/observed_qualify`, in a directory of root's
/// below directories only root can change, itself root's alone.
#[derive(Debug, Serialize)]
pub(super) struct Suite {
    pub(super) path: String,
    pub(super) sha256: String,
}

fn suite_in(dir: &Path) -> Result<Suite, String> {
    let dir = dir
        .canonicalize()
        .map_err(|e| format!("--tests {}: {e}", dir.display()))?;
    let path = dir.join(QUALIFY_SUITE);
    let guarded = |p: &Path| -> Result<(), String> {
        let m = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
            return Err(format!(
                "{} is not root's alone (UID {}, mode {:04o})",
                p.display(),
                m.uid(),
                m.mode() & 0o7777
            ));
        }
        Ok(())
    };
    crate::observer::service::ancestors_guarded(&path)
        .map_err(|why| format!("--tests {}: {why}", dir.display()))?;
    guarded(&dir)?;
    guarded(&path)?;
    let (sha256, _) = sha256_of(&path)?;
    Ok(Suite {
        path: path.display().to_string(),
        sha256,
    })
}

/// One case's result.
#[derive(Debug, Clone, Serialize)]
pub(super) struct CaseResult {
    pub(super) test: &'static str,
    pub(super) status: CaseStatus,
    pub(super) detail: String,
}

/// A row's result, a family's included.
#[derive(Debug, Serialize)]
pub(super) struct RowResult {
    pub(super) id: String,
    pub(super) claim: String,
    pub(super) required: bool,
    /// `installed`: run against the installed binary and service;
    /// `coverage_table`: a family, run as `installed` too.
    pub(super) evidence: &'static str,
    /// `passed`, `failed`, `unsupported`, `incomplete`, `not_implemented`,
    /// or for a family with an untested path `not_assessed`.
    pub(super) status: &'static str,
    /// For a family: whether this qualification establishes its claim:
    /// the table claims it ([`Self::table_scope`]) and its row passed
    /// (independent review F5 of bn-2rlo).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) claimed: Option<bool>,
    /// For a family: whether the embedded table claims it, every path
    /// with a test, which is what a run report claims ([`Table::claimed`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) table_scope: Option<bool>,
    /// For a family: its paths with no test.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) not_assessed: Vec<String>,
    pub(super) detail: String,
    pub(super) results: Vec<CaseResult>,
}

impl RowResult {
    /// Whether it keeps the profile from passing.
    fn blocks(&self) -> bool {
        self.required && !matches!(self.status, "passed" | "not_assessed")
    }
}

/// The family rows of `table`: one per family, its cases its rows' tests.
/// A family with an untested path reads `not_assessed` unless one of its
/// tests did not pass, which fails it whatever else it has.
pub(super) fn family_rows(
    table: &Table,
    find: &dyn Fn(&str) -> (CaseStatus, String),
    asserted: &dyn Fn(&str) -> Vec<String>,
) -> Vec<RowResult> {
    table
        .families
        .iter()
        .map(|f| {
            let claimed = table.family_claimed(&f.id);
            let tests = table.family_tests(&f.id);
            let results: Vec<CaseResult> = tests
                .iter()
                .map(|t| {
                    let (status, detail) = find(t);
                    CaseResult {
                        test: leak(t),
                        status,
                        detail,
                    }
                })
                .collect();
            let statuses: Vec<CaseStatus> = results.iter().map(|r| r.status).collect();
            let untested: Vec<String> = table
                .rows_of(&f.id)
                .filter(|r| r.tests.is_empty())
                .map(|r| r.path.clone())
                .collect();
            // Each call a tested path names must be asserted by one of its
            // tests that passed (its `ASSERTED call=` line).
            let unasserted: Vec<String> = table
                .rows_of(&f.id)
                .filter(|r| !r.tests.is_empty())
                .flat_map(|r| {
                    let said: Vec<String> = r
                        .tests
                        .iter()
                        .map(|t| case_name(t))
                        .filter(|t| find(t).0 == CaseStatus::Passed)
                        .flat_map(asserted)
                        .collect();
                    r.calls
                        .iter()
                        .filter(move |c| !said.contains(c))
                        .map(|c| format!("{} ({})", c, r.path))
                        .collect::<Vec<_>>()
                })
                .collect();
            let mut status = if statuses.is_empty()
                || (!claimed && statuses.iter().all(|s| *s == CaseStatus::Passed))
            {
                "not_assessed"
            } else {
                row_word(row_status(&statuses))
            };
            if status == "passed" && !unasserted.is_empty() {
                status = "failed";
            }
            let detail = if status == "not_assessed" {
                format!(
                    "not assessed: {} of its paths name no test{}{}",
                    untested.len(),
                    if results.is_empty() {
                        String::new()
                    } else {
                        format!("; its {} tests passed", results.len())
                    },
                    f.unassessed
                        .as_ref()
                        .map_or_else(String::new, |why| format!(": {why}"))
                )
            } else if status == "failed" && !unasserted.is_empty() {
                // Only a passed case's assertions count, so a call is
                // unasserted when the case that asserts it failed too:
                // the failure is said first (bn-3ap1).
                if statuses.iter().all(|s| *s == CaseStatus::Passed) {
                    format!(
                        "its cases passed, but none asserted {}",
                        unasserted.join(", ")
                    )
                } else {
                    format!(
                        "{}; no passed case asserted {}",
                        case_summary(&results),
                        unasserted.join(", ")
                    )
                }
            } else {
                case_summary(&results)
            };
            RowResult {
                id: format!("FAMILY-{}", f.id),
                claim: f.claim.clone(),
                required: true,
                evidence: "coverage_table",
                status,
                claimed: Some(claimed && status == "passed"),
                table_scope: Some(claimed),
                not_assessed: untested,
                detail,
                results,
            }
        })
        .collect()
}

/// A `&'static str` for a test name of the embedded table, which lives for
/// the whole process.
fn leak(name: &str) -> &'static str {
    coverage::table()
        .rows
        .iter()
        .flat_map(|r| &r.tests)
        .find_map(|t| {
            t.ends_with(&format!("::{name}"))
                .then(|| &t[t.len() - name.len()..])
        })
        .unwrap_or("unknown")
}

fn case_summary(results: &[CaseResult]) -> String {
    let failing: Vec<&CaseResult> = results
        .iter()
        .filter(|r| r.status != CaseStatus::Passed)
        .collect();
    let all_passed = failing.is_empty();
    if all_passed {
        return format!("all {} cases passed", results.len());
    }
    format!(
        "{} of {} cases did not pass: {}",
        failing.len(),
        results.len(),
        failing
            .iter()
            .map(|r| format!("{} {}", r.test, status_word(r.status)))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// The required rows' results.
pub(super) fn required_rows(find: &dyn Fn(&str) -> (CaseStatus, String)) -> Vec<RowResult> {
    ROWS.iter()
        .map(|row| {
            let results: Vec<CaseResult> = row
                .cases
                .iter()
                .map(|t| {
                    let (status, detail) = find(t);
                    CaseResult {
                        test: t,
                        status,
                        detail,
                    }
                })
                .collect();
            let statuses: Vec<CaseStatus> = results.iter().map(|r| r.status).collect();
            let status = row_word(row_status(&statuses));
            RowResult {
                id: row.id.into(),
                claim: row.claim.into(),
                required: true,
                evidence: "installed",
                status,
                claimed: None,
                table_scope: None,
                not_assessed: Vec::new(),
                detail: if results.is_empty() {
                    format!(
                        "required, not yet implemented (pending: {}; acceptance in bn-ddi3)",
                        pending(row.id)
                    )
                } else {
                    case_summary(&results)
                },
                results,
            }
        })
        .collect()
}

/// Every case the profile runs: the selection case, the rows' and the
/// families', each once.
pub(super) fn all_cases(table: &Table) -> Vec<&str> {
    let mut out: Vec<&str> = vec![SELECTION];
    for c in ROWS.iter().flat_map(|r| r.cases.iter().copied()) {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    for f in &table.families {
        for c in table.family_tests(&f.id) {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

/// Whether the profile passed: installed, the selection case passed, and
/// no required row blocks.
pub(super) fn profile_ok(installed: bool, selection: CaseStatus, rows: &[RowResult]) -> bool {
    installed && selection == CaseStatus::Passed && !rows.iter().any(RowResult::blocks)
}

/// Runs the suite once per case, as root, so that one case's failure is
/// its own and no other's; each case's result.
/// A table entry's case: `observed_qualify::NAME` is `NAME`, the name
/// the suite runs and its results are found by.
fn case_name(test: &str) -> &str {
    test.strip_prefix(coverage::QUALIFY_SUITE)
        .and_then(|t| t.strip_prefix("::"))
        .unwrap_or(test)
}

/// The calls a case's output says it asserted (`ASSERTED call=CALL`
/// lines, printed by the suite after each assertion).
fn asserted_calls(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.strip_prefix("ASSERTED call="))
        .map(str::to_owned)
        .collect()
}

/// The lines of a case's whole output that are marks: each starts with a
/// mark's prefix at the line's start (the case's own output is quoted, so
/// none of its lines does). Kept whole, since a passed case's detail
/// keeps only its last lines (independent review F6).
fn mark_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter(|l| {
            [
                "ASSERTED call=",
                "playpen that ran: ",
                "playpen inode that ran: ",
                LAUNCH_MARK,
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
        .map(str::to_owned)
        .collect()
}

fn run_suite(
    suite: &Suite,
    exe: &Path,
    cases: &[&str],
    record: &super::pending::Record,
) -> Vec<((CaseStatus, String), Vec<String>)> {
    cases
        .iter()
        .map(|case| {
            let (r, cgroup) = run_one(suite, exe, case);
            // Whatever the suite's process did and however it ended (a
            // suite killed outright puts nothing back), what it left
            // running in its cgroup is ended, and what differs from the
            // record is put back now; the case fails if anything had to be
            // (independent review F4).
            let mut put_back = Vec::new();
            if let Some(cg) = cgroup {
                if super::pending::populated(&cg) {
                    // Each named before it is ended (bn-2plb).
                    put_back.push(format!(
                        "ended what the suite's process left running in {}: {}",
                        cg.display(),
                        super::pending::tasks_in(&cg).join(", ")
                    ));
                }
                if let Err(e) = super::pending::end_cgroup(&cg) {
                    put_back.push(format!("could not end {}: {e}", cg.display()));
                }
            }
            put_back.extend(super::pending::restore(record, false));
            if put_back.is_empty() {
                r
            } else {
                let ((_, detail), calls) = r;
                (
                    (
                        CaseStatus::Failed,
                        format!(
                            "qualify put back after the suite's process: {}\n{detail}",
                            put_back.join("; ")
                        ),
                    ),
                    calls,
                )
            }
        })
        .collect()
}

/// A cgroup of its own for one process of the suite, under
/// `/sys/fs/cgroup` ([`super::pending::SUITE_CGROUP`]): what a killed
/// suite leaves running is ended with it.
fn suite_cgroup() -> Result<std::path::PathBuf, String> {
    for _ in 0..16 {
        let mut r = [0_u8; 8];
        // SAFETY: getrandom into a local buffer of its length.
        let n = unsafe { libc::getrandom(r.as_mut_ptr().cast(), r.len(), 0) };
        if n != 8 {
            return Err(format!("getrandom: {}", std::io::Error::last_os_error()));
        }
        let path = std::path::PathBuf::from(format!(
            "/sys/fs/cgroup/{}{:016x}",
            super::pending::SUITE_CGROUP,
            u64::from_ne_bytes(r)
        ));
        match std::fs::create_dir(&path) {
            Ok(()) => {
                // Listed, so that only it is put back (review cr-cfym68).
                super::pending::note_created(&path)?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Err("no new name for the suite's cgroup".into())
}

/// The build of the suite this qualify was built with: a hash of the
/// suite's, the coverage table's and the rows' sources (`build.rs`).
pub(super) const SUITE_ID: &str = env!("PLAYPEN_QUALIFY_SUITE_ID");

/// The start of the mark each launch of a case makes:
/// `launch ran: n=N build=ID inode=DEV:INO playpen=PATH`, the image it
/// executed as the suite read it from the descriptor it executed through
/// (bn-3ap1), and the suite's build.
const LAUNCH_MARK: &str = "launch ran: ";

/// Why a passed case's launches do not show the executable under test,
/// run by a suite of this build: there must be a `launch ran:` mark for
/// each of its launches, numbered from 1 with none missing, and each must
/// name `suite_id`, `dev_ino` and `exe` (independent review F6; bn-3ap1:
/// one launch's marks never stand for another's).
pub(super) fn launch_mismatch(
    detail: &str,
    exe: &Path,
    dev_ino: &str,
    suite_id: &str,
) -> Option<String> {
    let launches: Vec<&str> = detail
        .lines()
        .map(|l| l.trim().trim_start_matches("passed: "))
        .filter_map(|l| l.strip_prefix(LAUNCH_MARK))
        .collect();
    if launches.is_empty() {
        return Some(format!(
            "the case marked no `{}` line",
            LAUNCH_MARK.trim_end()
        ));
    }
    let exe = exe.to_string_lossy();
    for (at, line) in launches.iter().enumerate() {
        let n = at + 1;
        // The path is last, so that it may hold spaces.
        let field = |key: &str| -> Option<&str> {
            let (head, path) = line.split_once(" playpen=")?;
            if key == "playpen" {
                return Some(path);
            }
            head.split(' ')
                .find_map(|w| w.strip_prefix(key)?.strip_prefix('='))
        };
        if field("n") != Some(&*n.to_string()) {
            return Some(format!(
                "its launch marks are not each launch's, numbered from 1: mark {n} is `{LAUNCH_MARK}{line}`"
            ));
        }
        for (key, want, what) in [
            ("build", suite_id, "a suite built from other sources"),
            ("inode", dev_ino, "a launch of another file"),
            ("playpen", &*exe, "a launch of another playpen"),
        ] {
            match field(key) {
                None => {
                    return Some(format!("launch {n} marked no {key}: `{LAUNCH_MARK}{line}`"));
                }
                Some(got) if got != want => {
                    return Some(format!("{what}: launch {n} `{key}={got}`, not {want}"));
                }
                Some(_) => {}
            }
        }
    }
    None
}

/// A case's status and detail, and its mark lines ([`mark_lines`]).
type CaseOutcome = ((CaseStatus, String), Vec<String>);

/// One process of the suite, for `case`, in a cgroup of its own; its
/// result, and the cgroup, for the caller to end.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify, never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn run_one(suite: &Suite, exe: &Path, case: &str) -> (CaseOutcome, Option<std::path::PathBuf>) {
    use std::os::unix::process::CommandExt as _;
    let cgroup = match suite_cgroup() {
        Ok(c) => c,
        Err(e) => {
            return (
                (
                    (
                        CaseStatus::Unsupported,
                        format!("cannot make the suite's cgroup: {e}"),
                    ),
                    Vec::new(),
                ),
                None,
            );
        }
    };
    let procs = cgroup.join("cgroup.procs");
    let mut cmd = Command::new(&suite.path);
    // SAFETY: pre_exec writes one file.
    unsafe {
        cmd.pre_exec(move || std::fs::write(&procs, std::process::id().to_string()));
    }
    let output = cmd
        .env("PLAYPEN_BIN", exe)
        .env("RUST_BACKTRACE", "0")
        .args([
            "--include-ignored",
            "--exact",
            "--show-output",
            "--test-threads=1",
            case,
        ])
        .current_dir("/")
        .output();
    let r = match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            (
                classify(
                    &exit_of(out.status),
                    &stdout,
                    &String::from_utf8_lossy(&out.stderr),
                    &[case],
                )
                .remove(0),
                mark_lines(&stdout),
            )
        }
        Err(e) => (
            (
                CaseStatus::Unsupported,
                format!("cannot run {}: {e}", suite.path),
            ),
            Vec::new(),
        ),
    };
    (r, Some(cgroup))
}

/// Before the suite changes anything: says that it interrupts the
/// service's open runs, and writes the pending-restore record
/// (independent review F4).
fn begin_suite(
    lock: super::pending::Lock,
) -> Result<(super::pending::Record, super::pending::Lock), String> {
    sayln!(
        "qualify --profile observed-native: the suite stops, restarts and freezes {} and rewrites {}; the open observed runs of every operator are interrupted (their journals read incomplete). Its record of what it found is {}; if qualify is killed, run `{}` as root.",
        crate::observer::install::UNIT,
        crate::observer::service::CONFIG,
        super::pending::RECORD,
        super::pending::RESTORE_COMMAND,
    );
    super::pending::begin(lock)
}

/// After the suite's last process: what differs put back, the record
/// removed once nothing does, and otherwise kept and said.
fn finish_suite(
    record: &super::pending::Record,
    lock: super::pending::Lock,
    advice: &mut Vec<Value>,
) {
    let restored = super::pending::restore_tried(record, true);
    let put_back = restored.said;
    if !put_back.is_empty() {
        sayln!("qualify put back at the end: {}", put_back.join("; "));
    }
    // The record goes once nothing qualify changed differs, also when the
    // unit did not start again, which is said (bn-3fmi).
    match super::pending::settle(record, lock, true, restored.start_ran) {
        (super::pending::Outcome::AsFound | super::pending::Outcome::None, _) => {}
        (super::pending::Outcome::UnitDown, said) => {
            push_advice(advice, "not-restored", &said);
        }
        (super::pending::Outcome::Kept, why) => {
            let mut said = format!("{why}; the record {} is kept", super::pending::RECORD);
            // Every keep names the way out (bn-2mtc, review R5 of bn-3fmi).
            if !said.contains(super::pending::RESTORE_COMMAND) {
                said = format!(
                    "{said}; run `{}` as root once that is fixed",
                    super::pending::RESTORE_COMMAND
                );
            }
            push_advice(advice, "not-restored", &said);
        }
    }
}

/// The claims this qualification establishes: those of the families whose
/// row passed and which the table claims (independent review F5).
fn claimed_by(rows: &[RowResult]) -> Vec<&str> {
    rows.iter()
        .filter(|r| r.claimed == Some(true))
        .map(|r| r.claim.as_str())
        .collect()
}

/// `qualify --profile observed-native --list`.
pub fn list(format: Format) -> i32 {
    let table = coverage::table();
    let fams = family_rows(table, &|_| (CaseStatus::NotRun, "listed".into()), &|_| {
        Vec::new()
    });
    if format == Format::Json {
        let rows: Vec<Value> = ROWS
            .iter()
            .map(|r| {
                json!({"id": r.id, "claim": r.claim, "required": true, "evidence": "installed",
                    "implementation": if r.cases.is_empty() { "not_implemented" } else { "implemented" },
                    "cases": r.cases})
            })
            .collect();
        let families: Vec<Value> = fams
            .iter()
            .map(|f| {
                json!({"id": f.id, "claim": f.claim, "required": true, "evidence": "coverage_table",
                    "table_scope": f.table_scope, "not_assessed": f.not_assessed,
                    "cases": f.results.iter().map(|r| r.test).collect::<Vec<_>>()})
            })
            .collect();
        outln!(
            "{}",
            json!({
                "profile": "observed-native",
                "selection_check": {"suite": QUALIFY_SUITE, "test": SELECTION},
                "rows": rows,
                "families": families,
                "development_evidence": development(),
                "advice": [],
            })
        );
    } else {
        for r in ROWS {
            outln!(
                "{}  {}  {}",
                r.id,
                if r.cases.is_empty() {
                    "not_implemented"
                } else {
                    "implemented"
                },
                r.cases.join(", ")
            );
        }
        for f in &fams {
            outln!(
                "{}  {}  {}",
                f.id,
                if f.table_scope == Some(true) {
                    "claimed"
                } else {
                    "not_assessed"
                },
                f.results
                    .iter()
                    .map(|r| r.test)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        for (suite, what) in DEVELOPMENT {
            outln!("{suite}  development_evidence  {what}");
        }
    }
    0
}

fn development() -> Vec<Value> {
    DEVELOPMENT
        .iter()
        .map(|(suite, what)| {
            json!({"suite": suite, "what": what, "required": false,
                "evidence": "development", "status": "development_evidence",
                "counted": false})
        })
        .collect()
}

/// `qualify --profile observed-native --tests DIR`. Exit 0 only when the
/// profile passed, 1 otherwise, 2 when the request is invalid.
#[allow(
    clippy::too_many_lines,
    reason = "one pass: the installed checks, the run, the selection and the rows"
)]
pub fn run(tests: Option<&Path>, format: Format) -> i32 {
    let Some(tests) = tests else {
        return discovery::error(
            format,
            "invalid-request",
            "--profile observed-native runs the prebuilt observed_qualify suite: give --tests DIR (cargo test --no-run --test observed_qualify builds it)",
            2,
        );
    };
    let (identity, executable) = match executable() {
        Ok(found) => found,
        Err(e) => return discovery::error(format, "executable", &e, 1),
    };
    let mut advice: Vec<Value> = Vec::new();
    let root = nix::unistd::geteuid().is_root();
    // As root, the lock first, before the host is read: no install,
    // uninstall, restore or other qualification runs while this one reads
    // or changes it (review cr-cfym68, round 8), and an earlier one that
    // did not finish refuses until the host is put back (independent
    // review F4).
    let mut lock = None;
    if root {
        match super::pending::exclude() {
            Ok(l) => lock = Some(l),
            Err(e) => return discovery::error(format, "pending-restore", &e, 1),
        }
    }
    let facts = installed_here(&identity);
    let mut defects = installed_defects(&facts);
    if !root {
        defects.push("qualify --profile observed-native runs as root".into());
    }
    let suite = suite_in(tests);
    if let Err(why) = &suite {
        push_advice(&mut advice, "missing-tests", why);
    }
    for d in &defects {
        push_advice(&mut advice, "not-installed", d);
    }
    let table = coverage::table();
    let cases = all_cases(table);
    let outcome: Vec<((CaseStatus, String), Vec<String>)> = match (&suite, defects.is_empty()) {
        (Ok(suite), true) => match lock
            .take()
            .ok_or_else(|| "no lock".to_string())
            .and_then(begin_suite)
        {
            Ok((record, lock)) => {
                let outcome = run_suite(suite, &identity.path, &cases, &record);
                finish_suite(&record, lock, &mut advice);
                outcome
            }
            Err(e) => return discovery::error(format, "pending-restore", &e, 1),
        },
        (_, false) => vec![
            (
                (
                    CaseStatus::Unsupported,
                    format!("not run: {}", defects.join("; "))
                ),
                Vec::new()
            );
            cases.len()
        ],
        (Err(why), true) => vec![((CaseStatus::Unsupported, why.clone()), Vec::new()); cases.len()],
    };
    // The file must still be what was hashed after the suite ran.
    let drift = identity.drift();
    if let Some(why) = &drift {
        push_advice(&mut advice, "executable-drift", why);
    }
    let find = |name: &str| -> (CaseStatus, String) {
        cases
            .iter()
            .zip(&outcome)
            .find(|(c, _)| **c == name)
            .map_or_else(
                || (CaseStatus::NotRun, "not started".into()),
                |(_, r)| r.0.clone(),
            )
    };
    let asserted = |name: &str| -> Vec<String> {
        cases
            .iter()
            .zip(&outcome)
            .find(|(c, _)| **c == name)
            .map_or_else(Vec::new, |(_, r)| asserted_calls(&r.1.join("\n")))
    };
    let marks = |name: &str| -> String {
        cases
            .iter()
            .zip(&outcome)
            .find(|(c, _)| **c == name)
            .map_or_else(String::new, |(_, r)| r.1.join("\n"))
    };
    let (mut sel_status, mut sel_detail) = find(SELECTION);
    // The selection case's own lines, read from the launcher while it
    // ran, and its launch's mark, from the descriptor it executed.
    if sel_status == CaseStatus::Passed
        && let Some(why) = selection_mismatch(
            &marks(SELECTION),
            &identity.path,
            &identity.dev_ino(),
            "the observed cases",
        )
        .or_else(|| {
            launch_mismatch(
                &marks(SELECTION),
                &identity.path,
                &identity.dev_ino(),
                SUITE_ID,
            )
        })
    {
        sel_status = CaseStatus::Failed;
        sel_detail = why;
    }
    if let Some(why) = drift {
        sel_status = CaseStatus::Failed;
        sel_detail = why;
    }
    // Unless the selection case showed this file ran, no pass counts; nor
    // does a case's whose launches did not all run it, or whose suite was
    // built from other sources (independent review F6).
    let verified = |name: &str| {
        let (status, detail) = find(name);
        let launches = (status == CaseStatus::Passed)
            .then(|| launch_mismatch(&marks(name), &identity.path, &identity.dev_ino(), SUITE_ID))
            .flatten();
        if let Some(why) = launches {
            (
                CaseStatus::Unverified,
                format!("passed, but {why}\n{detail}"),
            )
        } else if status == CaseStatus::Passed && sel_status != CaseStatus::Passed {
            (
                CaseStatus::Unverified,
                format!(
                    "passed, but the selection case {}: not shown to be the executable under test\n{detail}",
                    status_word(sel_status)
                ),
            )
        } else {
            (status, detail)
        }
    };
    let mut rows = required_rows(&verified);
    rows.extend(family_rows(table, &verified, &asserted));
    // A host qualify did not leave as found is not qualified.
    let ok = profile_ok(defects.is_empty(), sel_status, &rows)
        && !advice.iter().any(|a| a["type"] == "not-restored");
    let pending: Vec<&str> = rows
        .iter()
        .filter(|r| r.status == "not_implemented")
        .map(|r| r.id.as_str())
        .collect();
    if !pending.is_empty() {
        push_advice(
            &mut advice,
            "not-implemented",
            &format!("required rows not yet implemented: {}", pending.join(", ")),
        );
    }
    let report = json!({
        "ok": ok,
        "profile": "observed-native",
        "executable": executable,
        "installed": {"ok": defects.is_empty(), "facts": facts, "defects": defects},
        "tests": suite.as_ref().ok(),
        "selection_check": {"suite": QUALIFY_SUITE, "test": SELECTION,
            "status": sel_status, "detail": sel_detail},
        "rows": rows,
        "claimed": claimed_by(&rows),
        "table_scope": table.claimed(),
        "not_assessed": table.not_assessed(),
        "development_evidence": development(),
        "advice": advice,
    });
    if format == Format::Json {
        outln!("{report}");
    } else {
        print_text(&report, &rows, ok);
    }
    i32::from(!ok)
}

fn print_text(report: &Value, rows: &[RowResult], ok: bool) {
    let exe = &report["executable"];
    outln!(
        "executable under test: {} (sha256 {}, device:inode {})",
        exe["path"].as_str().unwrap_or_default(),
        exe["sha256"].as_str().unwrap_or_default(),
        exe["dev_ino"].as_str().unwrap_or_default()
    );
    if report["installed"]["ok"] == true {
        outln!("installed: the installed binary of the running observer service");
    } else {
        for d in report["installed"]["defects"]
            .as_array()
            .into_iter()
            .flatten()
        {
            outln!("not installed: {}", d.as_str().unwrap_or_default());
        }
    }
    let sel = &report["selection_check"];
    outln!(
        "{} selection check {}: {}",
        sel["status"].as_str().unwrap_or_default(),
        SELECTION,
        sel["detail"]
            .as_str()
            .unwrap_or_default()
            .lines()
            .next()
            .unwrap_or_default()
    );
    for row in rows {
        let mut line = format!(
            "{} {} [{}]: {}",
            row.status,
            row.id,
            if row.required {
                "required"
            } else {
                "development"
            },
            row.detail
        );
        if row.claimed == Some(false) {
            let _ = write!(line, " (not claimed)");
        }
        outln!("{line}");
        for case in row
            .results
            .iter()
            .filter(|c| c.status != CaseStatus::Passed)
        {
            outln!(
                "  {} {}: {}",
                status_word(case.status),
                case.test,
                case.detail.lines().next().unwrap_or_default()
            );
        }
    }
    for (suite, what) in DEVELOPMENT {
        outln!("development_evidence {suite} [not counted]: {what}");
    }
    for a in report["advice"].as_array().into_iter().flatten() {
        sayln!(
            "playpen: {}: {}",
            a["type"].as_str().unwrap_or_default(),
            a["message"].as_str().unwrap_or_default()
        );
    }
    outln!(
        "{}",
        if ok {
            "playpen observed-native profile qualified."
        } else {
            "playpen observed-native profile not qualified."
        }
    );
}

#[cfg(test)]
mod tests {
    use super::{
        CaseStatus, DEVELOPMENT, Installed, ROWS, SELECTION, all_cases, claimed_by, family_rows,
        installed_defects, launch_mismatch, profile_ok, required_rows,
    };
    use crate::observer::coverage::{self, Family, QUALIFY_SUITE, Row, Table};

    fn installed() -> Installed {
        Installed {
            path: crate::observer::install::BIN.into(),
            uid: 0,
            mode: 0o100_755,
            ancestors: None,
            debug_build: false,
            test_plants: false,
            config: None,
            unit_state: "active".into(),
            job: String::new(),
            main_pid: 42,
            service_exe: Ok("2049:77".into()),
            dev_ino: "2049:77".into(),
            lsm: Ok("capability,landlock,lockdown,yama,bpf\n".into()),
        }
    }

    #[test]
    fn the_installed_release_binary_of_the_running_service_has_no_defect() {
        assert_eq!(installed_defects(&installed()), Vec::<String>::new());
    }

    #[test]
    fn each_way_of_not_being_installed_is_a_defect() {
        type Plant = Box<dyn Fn(&mut Installed)>;
        let plants: Vec<(&str, Plant)> = vec![
            (
                "another path",
                Box::new(|i| i.path = "/home/op/target/release/playpen".into()),
            ),
            ("not root's", Box::new(|i| i.uid = 1000)),
            ("group-writable", Box::new(|i| i.mode = 0o100_775)),
            (
                "a writable directory above",
                Box::new(|i| i.ancestors = Some("/usr/local/bin mode 777".into())),
            ),
            ("a debug build", Box::new(|i| i.debug_build = true)),
            ("the test plants", Box::new(|i| i.test_plants = true)),
            (
                "no configuration",
                Box::new(|i| i.config = Some("missing".into())),
            ),
            (
                "the unit stopped",
                Box::new(|i| i.unit_state = "inactive".into()),
            ),
            ("no main process", Box::new(|i| i.main_pid = 0)),
            (
                "a restart queued while the unit still reads active",
                Box::new(|i| i.job = "2078221".into()),
            ),
            (
                "the service runs another file",
                Box::new(|i| i.service_exe = Ok("2049:78".into())),
            ),
            (
                "the service unreadable",
                Box::new(|i| i.service_exe = Err("EACCES".into())),
            ),
            (
                "no bpf in the LSM list",
                Box::new(|i| i.lsm = Ok("capability,landlock,yama\n".into())),
            ),
            (
                "a bpf-like name",
                Box::new(|i| i.lsm = Ok("capability,bpfx,yama".into())),
            ),
            (
                "the LSM list unreadable",
                Box::new(|i| i.lsm = Err("ENOENT".into())),
            ),
        ];
        for (what, plant) in plants {
            let mut i = installed();
            plant(&mut i);
            assert_eq!(
                installed_defects(&i).len(),
                1,
                "{what}: {:?}",
                installed_defects(&i)
            );
        }
    }

    fn table(rows: Vec<Row>) -> Table {
        Table {
            about: String::new(),
            families: vec![
                Family {
                    id: "a".into(),
                    claim: "claim a".into(),
                    unassessed: None,
                },
                Family {
                    id: "b".into(),
                    claim: "claim b".into(),
                    unassessed: None,
                },
            ],
            rows,
        }
    }

    fn row(family: &str, tests: &[&str]) -> Row {
        Row {
            family: family.into(),
            path: format!("{family}-{}", tests.join("+")),
            calls: if tests.is_empty() {
                vec![]
            } else {
                vec!["call".into()]
            },
            hooks: vec![],
            stage: String::new(),
            refusal: String::new(),
            identity: String::new(),
            tests: tests
                .iter()
                .map(|t| format!("{QUALIFY_SUITE}::{t}"))
                .collect(),
            development: vec![],
        }
    }

    /// A row's sentence says how many of its cases did not pass, never
    /// "all passed" when one did not (review cr-cfym68).
    #[test]
    fn a_row_s_summary_names_the_cases_that_did_not_pass() {
        let r = |test: &'static str, status| super::CaseResult {
            test,
            status,
            detail: String::new(),
        };
        assert_eq!(
            super::case_summary(&[r("a", CaseStatus::Passed), r("b", CaseStatus::Passed)]),
            "all 2 cases passed"
        );
        assert_eq!(
            super::case_summary(&[r("a", CaseStatus::Passed), r("b", CaseStatus::Failed)]),
            "1 of 2 cases did not pass: b failed"
        );
        assert_eq!(
            super::case_summary(&[r("a", CaseStatus::Ignored)]),
            "1 of 1 cases did not pass: a ignored"
        );
    }

    /// Every launch's mark must name the executable under test and this
    /// build of the suite, and each launch must have its own, numbered
    /// from 1 (independent review F6; bn-3ap1); lines in the case's
    /// quoted output are not marks.
    #[test]
    fn every_launch_of_a_passed_case_must_be_the_executable_under_test_from_this_build() {
        let exe = std::path::Path::new("/usr/local/bin/playpen");
        let launch = |n: u32| {
            format!("launch ran: n={n} build=abc inode=1:2 playpen=/usr/local/bin/playpen")
        };
        let check = |d: &str| launch_mismatch(d, exe, "1:2", "abc");
        let good = launch(1);
        assert_eq!(check(&good), None);
        let two = format!("passed: {good}\nASSERTED call=x\n{}", launch(2));
        assert_eq!(check(&two), None);
        // Another launch's mark stands for no other: a second launch with
        // a mark missing a field, or a launch with none.
        let partial = format!("{good}\nlaunch ran: n=2 build=abc playpen=/usr/local/bin/playpen");
        assert!(
            check(&partial).is_some_and(|w| w.contains("launch 2 marked no inode")),
            "{:?}",
            check(&partial)
        );
        let skipped = format!("{good}\n{}", launch(3));
        assert!(check(&skipped).is_some_and(|w| w.contains("numbered from 1")));
        let repeated = format!("{good}\n{good}");
        assert!(check(&repeated).is_some_and(|w| w.contains("numbered from 1")));
        let other = format!("{good}\nlaunch ran: n=2 build=abc inode=1:2 playpen=/tmp/playpen");
        assert!(check(&other).is_some_and(|w| w.contains("another playpen")));
        let inode =
            format!("{good}\nlaunch ran: n=2 build=abc inode=1:3 playpen=/usr/local/bin/playpen");
        assert!(check(&inode).is_some_and(|w| w.contains("another file")));
        let build = good.replace("build=abc", "build=abd");
        assert!(check(&build).is_some_and(|w| w.contains("other sources")));
        // The lines of before bn-3ap1 are no launch's mark.
        let old = "playpen that ran: /usr/local/bin/playpen\nplaypen inode that ran: 1:2\nsuite build: abc";
        assert!(check(old).is_some_and(|w| w.contains("no `launch ran:`")));
        let quoted = format!("  | {good}");
        assert!(check(&quoted).is_some());
    }

    /// A family whose case failed says so first; "its cases passed" is
    /// only for a family whose cases all passed (bn-3ap1).
    #[test]
    fn a_family_with_a_failed_case_does_not_say_its_cases_passed() {
        let t = table(vec![row("a", &["x"]), row("a", &["y"])]);
        let find = |n: &str| {
            if n.ends_with('y') {
                (CaseStatus::Failed, "failed".to_owned())
            } else {
                (CaseStatus::Passed, "passed".to_owned())
            }
        };
        let said = |_: &str| vec!["call".to_owned()];
        let rows = family_rows(&t, &find, &said);
        assert_eq!(rows[0].status, "failed");
        assert!(
            !rows[0].detail.contains("its cases passed"),
            "{}",
            rows[0].detail
        );
        assert!(
            rows[0].detail.contains("1 of 2 cases did not pass")
                && rows[0].detail.contains("no passed case asserted"),
            "{}",
            rows[0].detail
        );
        let all = |_: &str| (CaseStatus::Passed, "passed".to_owned());
        let none = |_: &str| Vec::new();
        let rows = family_rows(&t, &all, &none);
        assert!(
            rows[0]
                .detail
                .starts_with("its cases passed, but none asserted"),
            "{}",
            rows[0].detail
        );
    }

    #[test]
    fn a_family_whose_row_did_not_pass_is_not_claimed_by_the_qualification() {
        // Independent review F5: a family the table claims is claimed by a
        // qualification only when its row passed, here and in the
        // top-level list; the table's scope is kept as `table_scope`.
        let t = table(vec![row("a", &["x"])]);
        let said = |_: &str| vec!["call".to_owned()];
        for (case, word) in [
            (CaseStatus::Failed, "failed"),
            (CaseStatus::Ignored, "incomplete"),
            (CaseStatus::Unverified, "incomplete"),
        ] {
            let find = move |_: &str| (case, "x".into());
            let rows = family_rows(&t, &find, &said);
            assert_eq!(rows[0].status, word, "{case:?}");
            assert_eq!(rows[0].claimed, Some(false), "{case:?}");
            assert_eq!(rows[0].table_scope, Some(true), "{case:?}");
            assert!(claimed_by(&rows).is_empty(), "{case:?}");
        }
        // Passed, but a call no passing case asserted: failed, not claimed.
        let pass = |_: &str| (CaseStatus::Passed, "x".into());
        let rows = family_rows(&t, &pass, &|_: &str| Vec::new());
        assert_eq!(rows[0].status, "failed");
        assert_eq!(rows[0].claimed, Some(false));
        let rows = family_rows(&t, &pass, &said);
        assert_eq!(rows[0].claimed, Some(true));
        assert_eq!(claimed_by(&rows), [rows[0].claim.as_str()]);
    }

    #[test]
    fn a_family_passes_only_when_its_tests_passed_and_one_without_a_test_is_not_assessed() {
        let t = table(vec![row("a", &["x"]), row("b", &[])]);
        let all_pass = |_: &str| (CaseStatus::Passed, "passed".into());
        let said = |_: &str| vec!["call".to_owned()];
        let rows = family_rows(&t, &all_pass, &said);
        assert_eq!(rows[0].status, "passed");
        assert_eq!(rows[0].claimed, Some(true));
        assert_eq!(rows[0].table_scope, Some(true));
        assert_eq!(rows[1].status, "not_assessed");
        assert_eq!(rows[1].claimed, Some(false));
        assert_eq!(rows[1].table_scope, Some(false));
        assert!(profile_ok(true, CaseStatus::Passed, &rows));
        // A failed, skipped, ignored or missing test fails its family and
        // the profile; it is never covered.
        for bad in [
            CaseStatus::Failed,
            CaseStatus::Skipped,
            CaseStatus::Ignored,
            CaseStatus::NotRun,
            CaseStatus::Unverified,
            CaseStatus::Unsupported,
        ] {
            let rows = family_rows(&t, &|_: &str| (bad, "bad".into()), &said);
            assert_ne!(rows[0].status, "passed", "{bad:?}");
            assert!(!profile_ok(true, CaseStatus::Passed, &rows), "{bad:?}");
        }
    }

    /// A path's call that no passing test asserted fails its family, even
    /// when every test passed (review cr-cfym68): a test that stops
    /// asserting a call stops covering it.
    #[test]
    fn a_call_no_passing_test_asserted_fails_its_family() {
        let mut r = row("a", &["x"]);
        r.calls = vec!["write".into(), "pwritev2".into()];
        let t = table(vec![r]);
        // Keyed on the case's name as the suite runs it, `x`, as qualify's
        // own lookups are (guest_qualify run 21: the table's
        // `observed_qualify::x` found nothing, and every family failed).
        let pass = |n: &str| {
            if n == "x" {
                (CaseStatus::Passed, "passed".to_owned())
            } else {
                (CaseStatus::NotRun, "not started".to_owned())
            }
        };
        let both = |n: &str| {
            if n == "x" {
                vec!["write".to_owned(), "pwritev2".to_owned()]
            } else {
                vec![]
            }
        };
        assert_eq!(family_rows(&t, &pass, &both)[0].status, "passed");
        let one = |n: &str| {
            if n == "x" {
                vec!["write".to_owned()]
            } else {
                vec![]
            }
        };
        let rows = family_rows(&t, &pass, &one);
        assert_eq!(rows[0].status, "failed");
        assert!(rows[0].detail.contains("pwritev2"), "{}", rows[0].detail);
        assert!(!profile_ok(true, CaseStatus::Passed, &rows));
        // A failed test's lines count for nothing.
        let failed = |_: &str| (CaseStatus::Failed, "failed".to_owned());
        assert_eq!(family_rows(&t, &failed, &both)[0].status, "failed");
    }

    /// The suite's lines, read from a case's output.
    /// Marks are read from the whole output, never from quoted lines, and
    /// the selection's lines must all name the same file (independent
    /// review F6).
    #[test]
    fn marks_come_from_the_whole_output_and_every_selection_line_must_agree() {
        let out = "test x ... ok\n  | playpen that ran: /fake\n  | launch ran: n=1 fake\nplaypen that ran: /usr/local/bin/playpen\nlaunch ran: n=1 build=a inode=1:2 playpen=/p\nsuite build: a\nASSERTED call=write\n";
        assert_eq!(
            super::mark_lines(out),
            [
                "playpen that ran: /usr/local/bin/playpen",
                "launch ran: n=1 build=a inode=1:2 playpen=/p",
                "ASSERTED call=write"
            ]
        );
        let exe = std::path::Path::new("/usr/local/bin/playpen");
        let one = "playpen that ran: /usr/local/bin/playpen\nplaypen inode that ran: 1:2";
        assert_eq!(super::selection_mismatch(one, exe, "1:2", "x"), None);
        let two =
            format!("{one}\nplaypen that ran: /nonexistent/playpen\nplaypen inode that ran: 1:0");
        assert!(super::selection_mismatch(&two, exe, "1:2", "x").is_some());
    }

    #[test]
    fn asserted_calls_are_read_from_their_lines_only() {
        let out = "x\nASSERTED call=write\n  ASSERTED call=fake\nASSERTED call=open(O_TRUNC)\n";
        assert_eq!(
            super::asserted_calls(out),
            vec!["write".to_owned(), "open(O_TRUNC)".to_owned()]
        );
    }

    #[test]
    fn a_family_with_one_untested_path_is_not_claimed_and_a_failure_still_fails_it() {
        let t = table(vec![row("a", &["x"]), row("a", &[])]);
        let said = |_: &str| vec!["call".to_owned()];
        let rows = family_rows(&t, &|_: &str| (CaseStatus::Passed, "passed".into()), &said);
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(rows[0].claimed, Some(false));
        let rows = family_rows(&t, &|_: &str| (CaseStatus::Failed, "failed".into()), &said);
        assert_eq!(rows[0].status, "failed");
        assert!(!profile_ok(true, CaseStatus::Passed, &rows));
    }

    #[test]
    fn a_required_row_without_cases_or_not_passed_fails_the_profile() {
        let rows = required_rows(&|_: &str| (CaseStatus::Passed, "passed".into()));
        assert!(rows.iter().any(|r| r.status == "not_implemented"));
        assert!(!profile_ok(true, CaseStatus::Passed, &rows));
        let implemented: Vec<_> = rows
            .into_iter()
            .filter(|r| r.status != "not_implemented")
            .collect();
        assert!(profile_ok(true, CaseStatus::Passed, &implemented));
        assert!(!profile_ok(false, CaseStatus::Passed, &implemented));
        assert!(!profile_ok(true, CaseStatus::Unverified, &implemented));
        let failing = required_rows(&|t: &str| {
            if t.starts_with("adm02") {
                (CaseStatus::Ignored, "ignored".into())
            } else {
                (CaseStatus::Passed, "passed".into())
            }
        });
        let failing: Vec<_> = failing
            .into_iter()
            .filter(|r| r.status != "not_implemented")
            .collect();
        assert!(!profile_ok(true, CaseStatus::Passed, &failing));
    }

    /// Each required row with no case names its own bone.
    #[test]
    fn each_row_without_cases_names_its_bone() {
        for row in ROWS.iter().filter(|r| r.cases.is_empty()) {
            assert_ne!(
                super::pending(row.id),
                "bn-ddi3",
                "{} names no bone",
                row.id
            );
        }
    }

    /// Every case a row or family names is a case of the suite, and every
    /// case of the suite is named by a row, a family or the selection.
    #[test]
    fn the_rows_and_the_suite_name_the_same_cases() {
        const SUITE: &str = include_str!("../../tests/observed_qualify.rs");
        let cases = all_cases(coverage::table());
        let start = SUITE.find("const CASES").expect("CASES");
        let end = start + SUITE[start..].find("\n];").expect("end of CASES");
        let mut listed: Vec<&str> = SUITE[start..end]
            .split('"')
            .skip(1)
            .step_by(2)
            .filter(|s| {
                s.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            })
            .filter(|s| s.contains('_') && s.len() > 20)
            .collect();
        listed.sort_unstable();
        let mut named = cases.clone();
        named.sort_unstable();
        assert_eq!(named, listed);
        assert_eq!(cases[0], SELECTION);
        assert!(ROWS.iter().all(|r| !r.cases.contains(&SELECTION)));
        assert!(DEVELOPMENT.iter().all(|(s, _)| s.starts_with("guest_")));
    }
}
