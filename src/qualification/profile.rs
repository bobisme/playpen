//! `qualify --profile native` and `qualify --profile hostile-preview`: the
//! §19.2 rows a release of each profile requires, each composed of named
//! integration tests that run from a trusted source checkout against the
//! qualifying executable.
//!
//! [`NATIVE_ROWS`] and [`HOSTILE_ROWS`] are the tables. A row with no
//! cases is required but not yet implemented, and keeps the profile from
//! passing; the bone named in `pending` adds its cases here.

use std::fmt::Write as _;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use serde_json::{Value, json};

use crate::cli::discovery::{self, Format};

/// The profiles `qualify --profile` takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Profile {
    Native,
    HostilePreview,
    /// Run as root against the installed binary and service, from a
    /// prebuilt suite (`--tests DIR`; `super::observed`).
    ObservedNative,
}

impl Profile {
    const fn name(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::HostilePreview => "hostile-preview",
            Self::ObservedNative => "observed-native",
        }
    }

    /// The rows of a profile `cargo test` runs; `observed-native` has its
    /// own (`super::observed::ROWS`), and `run` and `list` send it there.
    const fn rows(self) -> &'static [Row] {
        match self {
            Self::Native => NATIVE_ROWS,
            Self::HostilePreview => HOSTILE_ROWS,
            Self::ObservedNative => &[],
        }
    }

    /// The case that shows the profile's tests ran the executable under
    /// test; the profile does not pass without it.
    const fn selection(self) -> Case {
        match self {
            Self::Native | Self::ObservedNative => SELECTION_CHECK,
            Self::HostilePreview => HOSTILE_SELECTION_CHECK,
        }
    }

    fn test_threads(self) -> u32 {
        test_threads(self.selection().suite)
    }
}

/// One named test in one integration-test suite of the source checkout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Case {
    suite: &'static str,
    test: &'static str,
}

const fn native(test: &'static str) -> Case {
    Case {
        suite: "native",
        test,
    }
}

/// A case of `tests/acceptance.rs`, the real Bones workload (bn-2hn2).
/// Each is `#[ignore]`d in the source and runs only with `--ignored`.
const fn acceptance(test: &'static str) -> Case {
    Case {
        suite: ACCEPTANCE,
        test,
    }
}

const ACCEPTANCE: &str = "acceptance";

/// A case of `tests/hostile_qualify.rs`: hostile-preview runs against an
/// independent receiver outside the run (bn-3ngg).
const fn hostile(test: &'static str) -> Case {
    Case {
        suite: HOSTILE,
        test,
    }
}

const HOSTILE: &str = "hostile_qualify";

/// The Bones commit the workload row tests: `--bones` must name a
/// checkout at it, or the cases refuse to start.
macro_rules! bones_revision {
    () => {
        "86de2f863a238399b96d3c1392a4705bd433e3aa"
    };
}
const BONES_REVISION: &str = bones_revision!();

/// A required row: it passes only when every case ran and passed against
/// the executable under test. No cases means not yet implemented.
#[derive(Debug, Clone, Copy)]
pub(super) struct Row {
    id: &'static str,
    claim: &'static str,
    cases: &'static [Case],
    /// The bone that adds the cases of a row that has none.
    pending: Option<&'static str>,
    prerequisites: &'static [&'static str],
}

/// What every native case needs on the host (tests/native.rs skips
/// without the first three).
const NATIVE_HOST: &[&str] = &[
    "user namespaces available to this user",
    "nft, newuidmap and newgidmap in /usr/bin, /usr/sbin, /bin or /sbin",
    "a range for this user in /etc/subuid and /etc/subgid",
    "Landlock ABI 9 or later",
    "a systemd user manager that delegates memory and pids",
    "cargo and cached integration-test dependencies",
    "where AppArmor restricts unprivileged user namespaces (Ubuntu): the test-only AppArmor profile playpen-qualify loaded while qualifying (apparmor/qualify-with-test-profile.sh loads apparmor/playpen-qualify and unloads it)",
];

const NATIVE_ROWS: &[Row] = &[
    Row {
        id: "ADM-01",
        claim: "a missing or disabled requirement is refused before the command runs, naming it; the same command runs where it is allowed",
        cases: &[
            native("native_refuses_to_run_without_landlock_and_default_runs"),
            native("a_mapping_that_fails_stops_the_run_and_names_the_tool"),
            native("inside_a_user_namespace_with_one_id_native_is_refused_and_default_runs"),
            native("under_no_new_privs_native_is_refused_and_the_caller_identity_runs_and_says_so"),
            native("native_refuses_what_only_the_caller_could_use_and_runs_without_it"),
        ],
        pending: None,
        prerequisites: &["unshare and setpriv"],
    },
    Row {
        id: "ADM-02",
        claim: "the command has no effect before the armed transition",
        cases: &[native("native_command_first_action_sees_every_layer_armed")],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "OBJ-01",
        claim: "hidden paths, links and paths outside the root and the Landlock rules are not reached; the controls are",
        cases: &[
            native("native_masks_a_hidden_path_the_root_brings_in_even_through_a_host_link"),
            native("native_stops_when_a_hidden_path_cannot_be_resolved_and_skips_an_absent_one"),
            native("native_sees_only_the_root_playpen_built"),
            native("native_landlock_refuses_what_no_rule_grants"),
            native("native_cannot_read_a_file_only_the_caller_can"),
        ],
        pending: None,
        prerequisites: &["python3", "/root not searchable by other users"],
    },
    Row {
        id: "OBJ-02",
        claim: "a hard link or writable alias gives no unintended authority",
        cases: &[
            native("native_copy_takes_a_write_to_a_hard_link_and_the_host_file_it_links_does_not"),
            native("native_grant_admits_a_hard_link_to_an_outside_file_read_only"),
            native(
                "native_symlink_in_a_grant_reaches_no_writable_host_file_and_a_granted_target_only_reads",
            ),
            native("native_refuses_a_bind_alias_in_a_grant_and_leaves_one_out_of_a_copy"),
        ],
        pending: None,
        prerequisites: &[
            "unshare, ip, setpriv and pasta",
            "a subordinate range of at least 3000 IDs",
            "user namespaces with capabilities for the tests' own unshare: under AppArmor's userns restriction (Ubuntu), the test profile playpen-qualify, which this command asks for",
            "setcap, where newuidmap and newgidmap are setuid (Ubuntu)",
        ],
    },
    Row {
        id: "OBJ-03-inherited-descriptors",
        claim: "descriptors the launcher inherits do not reach the command; its standard streams do",
        cases: &[
            native("native_command_gets_none_of_the_descriptors_its_launcher_inherited"),
            native(
                "native_command_in_a_workspace_copy_gets_none_of_the_descriptors_its_launcher_inherited",
            ),
            native(
                "native_command_on_a_terminal_gets_none_of_the_descriptors_its_launcher_inherited",
            ),
        ],
        pending: None,
        prerequisites: &["python3"],
    },
    Row {
        id: "NET-03-filter",
        claim: "the system call filter refuses namespaces, tracing and undeclared socket families",
        cases: &[native(
            "native_runs_the_command_under_the_system_call_filter",
        )],
        pending: None,
        prerequisites: &["x86_64"],
    },
    Row {
        id: "NET-03-host-unix-sockets",
        claim: "host Unix sockets are unreachable under the native profile",
        cases: &[native(
            "native_cannot_connect_to_host_unix_sockets_and_connects_to_its_own",
        )],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "LIFE-01",
        claim: "background and orphaned tasks end with the run, and their copy is removed",
        cases: &[
            native("native_dies_with_the_launcher"),
            native("native_run_ends_with_its_launcher_daemon_included"),
            native("native_removes_the_copy_after_a_command_that_leaves_processes_and_closed_dirs"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "LIFE-02-memory-tasks",
        claim: "the memory and task ceilings are enforced in the run's group and reported",
        cases: &[
            native("native_memory_ceiling_kills_an_overrun_and_says_so"),
            native("native_task_ceiling_refuses_tasks_past_it"),
            native("native_limits_are_set_in_the_run_group_and_gone_after"),
        ],
        pending: None,
        prerequisites: &["python3"],
    },
    Row {
        id: "WORKLOAD-bones-offline",
        claim: "the real offline Bones build and test workload matches its unconfined control",
        cases: &[
            acceptance("the_bones_tests_end_alike_under_native_and_unconfined"),
            acceptance("a_write_outside_the_workspace_fails_inside_the_run_and_inside_succeeds"),
            acceptance("killing_the_launcher_mid_build_leaves_no_process_and_no_group"),
        ],
        pending: None,
        prerequisites: &[
            concat!("--bones PATH: a Bones checkout at ", bones_revision!()),
            "the cargo registry and git checkouts, the rustup toolchains and the ONNX Runtime download cache (~/.cache/ort.pyke.io) on the host",
            "a host quiet enough for the Bones control's timing tests",
        ],
    },
];

/// The test that shows the executable under test is the one the native
/// cases started: it compares the launcher's `/proc/PID/exe` with
/// `PLAYPEN_BIN`. The profile does not pass without it.
const SELECTION_CHECK: Case = native("native_tests_run_the_selected_playpen");

/// What every hostile-preview case needs on the host. A case without them
/// fails with `missing prerequisite:`, so its row cannot run and never
/// passes; `PLAYPEN_QUALIFY_KVM` names another device to check in place of
/// `/dev/kvm`.
const HOSTILE_HOST: &[&str] = &[
    "/dev/kvm open for reading and writing and answering KVM_GET_API_VERSION with 12",
    "playpen doctor's hostile line: the subordinate VMM mode available",
    "the guest kernel and root file system installed at the digests packaging/guest/guest.lock pins",
    "a systemd user manager that delegates memory and pids, and can set a user scope's MemoryMax, MemorySwapMax and TasksMax",
    "systemd-run, systemctl, prlimit, pasta and unshare on PATH, and /usr/bin/python3 for the receiver",
    "about 1.5 GiB of memory free for one microVM at a time",
];

/// The hostile-preview rows (§19.2). Every row but HOST-kvm has a case
/// that plants the fault it guards against and passes only when the row's
/// own checks catch it, so a check that can no longer fail fails the row.
/// A case that sets a playpen plant runs the test build of the same
/// revision, built with the `test-plants` feature (no other build takes
/// the plants that remove a defence); the other cases run the executable
/// under test.
const HOSTILE_ROWS: &[Row] = &[
    Row {
        id: "HOST-kvm",
        claim: "a host without a usable /dev/kvm cannot run the rows: they are unsupported, never passed",
        cases: &[hostile(
            "a_host_without_a_usable_kvm_device_cannot_run_the_rows",
        )],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "NET-01-ipv4",
        claim: "a hostile guest reaches a receiver outside the run only at the approved IPv4 address, ports and protocols: an unapproved port, a neighbouring address on the approved ports, and the other protocol on each approved port are refused (the guest's TCP tries get the gate's EHOSTUNREACH) and in the drop set; IPv6 is not assessed",
        cases: &[
            hostile("net01_ipv4_tcp_and_udp_reach_only_the_approved_receiver_ports"),
            hostile("net01_plant_no_approval_fails_the_row"),
            hostile("net01_plant_the_refused_ports_granted_fail_the_row"),
            hostile(
                "net01_plant_the_neighbour_address_and_the_other_protocol_granted_fail_the_row",
            ),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "NET-05",
        claim: "a stop and a grant's expiry each cut an established flow within the bound, and the gate alone ends it at the approval's end, as the receiver sees it",
        cases: &[
            hostile("net05_a_stop_cuts_an_established_stream"),
            hostile("net05_expiry_cuts_an_established_stream"),
            hostile("net05_plant_a_stop_cut_later_than_reported_fails_the_row"),
            hostile("net05_plant_an_end_cut_later_than_reported_fails_the_row"),
            hostile("net05_the_gate_alone_ends_a_stream_at_the_approval_s_end"),
            hostile("net05_plant_a_gate_ending_after_the_approval_fails_the_row"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "VM-03",
        claim: "a malicious export and control stream stays within the channel's caps, and no mount names the guest's output",
        cases: &[
            hostile("vm03_a_hostile_guest_on_the_channel_is_bounded_and_nothing_is_mounted"),
            hostile("vm03_plant_an_uncapped_channel_fails_the_row"),
            hostile("vm03_plant_a_channel_without_its_run_cap_fails_the_row"),
            hostile("vm03_plant_a_mounted_output_fails_the_row"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "VM-04",
        claim: "a VMM killed from outside, an output flood and the receiver killed from outside each end the run reported, bounded and cleaned up",
        cases: &[
            hostile("vm04_the_vmm_killed_from_outside_is_reported_failed_and_the_run_cleaned_up"),
            hostile("vm04_plant_a_kept_vsock_directory_fails_the_row"),
            hostile("vm04_an_output_flood_is_bounded_reported_and_cleaned_up"),
            hostile("vm04_the_receiver_killed_mid_run_ends_the_vmm_and_the_run_is_reported"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "VM-05",
        claim: "the VMM has no API socket and its config no snapshot, restore or MMDS key",
        cases: &[
            hostile("vm05_the_vmm_has_no_api_socket_and_no_snapshot_or_mmds_config"),
            hostile("vm05_plant_an_mmds_key_is_refused_before_boot_and_fails_the_row"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "S16-jail-teardown",
        claim: "the VMM runs jailed (its own IDs, no capabilities, no_new_privs, seccomp, a read-only root of the listed files, its own cgroup; Landlock refusing a file in its vsock directory, a TCP bind and a UDP connect, and the filter refusing TUNSETPERSIST, PR_SET_PDEATHSIG and an x32 call, as the jail's own check reports them) and the run leaves no process, directory, mount or scope",
        cases: &[
            hostile("s16_the_vmm_runs_jailed_and_the_run_leaves_nothing"),
            hostile("s16_plant_the_checks_fail_on_an_unjailed_process_of_the_run"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "S16-receiver-bounds",
        claim: "the independent receiver stays within its caps and its scope's limits under a guest's flood, and counts it (S16 C19/C20)",
        cases: &[
            hostile("receiver_plant_a_guest_flood_fails_the_row_and_the_receiver_stays_bounded"),
            hostile("receiver_plant_without_its_caps_the_same_flood_passes_the_cap"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "WORKLOAD-python",
        claim: "a real non-Ward workload, a Python package's build and unit tests from the image, runs in the guest and its archive comes back intact, holding exactly what zipapp made of the input",
        cases: &[
            hostile("workload_a_python_package_builds_and_its_tests_pass_in_the_guest"),
            hostile("workload_plant_a_failing_unit_test_fails_the_row"),
            hostile("workload_plant_a_foreign_member_in_the_archive_fails_the_row"),
        ],
        pending: None,
        prerequisites: &[],
    },
    Row {
        id: "PLANTS-refused",
        claim: "the executable under test is no test build: it refuses every plant the test build of its revision takes, and the removed and unknown names, with nothing run",
        cases: &[
            hostile("plants_the_executable_under_test_refuses_every_test_plant"),
            hostile("plants_plant_a_test_build_under_test_fails_the_row"),
        ],
        pending: None,
        prerequisites: &[],
    },
];

/// The hostile-preview selection check: the launcher a hostile run
/// started, read from `/proc/PID/exe` while it ran, is `PLAYPEN_BIN`.
const HOSTILE_SELECTION_CHECK: Case = hostile("hostile_rows_run_the_selected_playpen");

/// How many tests of a suite run at once. Each native case holds one or
/// two of the 64 subordinate-ID slots, and other suites may share the
/// host.
const TEST_THREADS: u32 = 4;

/// How many tests of `suite` run at once: one for the acceptance and
/// hostile suites (a Bones build, or a microVM, each), else
/// [`TEST_THREADS`].
fn test_threads(suite: &str) -> u32 {
    if suite == ACCEPTANCE || suite == HOSTILE {
        1
    } else {
        TEST_THREADS
    }
}

/// What the cases of `suite` need on the host.
fn host_prerequisites(suite: &str) -> &'static [&'static str] {
    if suite == HOSTILE {
        HOSTILE_HOST
    } else {
        NATIVE_HOST
    }
}

/// The result of one case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    /// It ran and passed against the executable under test.
    Passed,
    Failed,
    /// It printed `SKIPPED:`: a host prerequisite is missing.
    Skipped,
    Ignored,
    /// cargo test did not report it: filtered out or absent.
    NotRun,
    /// It passed, but the selection check did not show that the tests ran
    /// the executable under test.
    Unverified,
    /// Not started: no trusted source, a missing fixture or no cargo.
    Unsupported,
}

/// The result of one row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RowStatus {
    Passed,
    Failed,
    /// A case was not started.
    Unsupported,
    /// A case was skipped, ignored, not run or unverified.
    Incomplete,
    /// The row has no cases yet.
    NotImplemented,
}

/// A row passes only if it has cases and every one passed; a failure
/// outranks everything else.
pub fn row_status(cases: &[CaseStatus]) -> RowStatus {
    if cases.is_empty() {
        RowStatus::NotImplemented
    } else if cases.contains(&CaseStatus::Failed) {
        RowStatus::Failed
    } else if cases.iter().all(|c| *c == CaseStatus::Passed) {
        RowStatus::Passed
    } else if cases.contains(&CaseStatus::Unsupported) {
        RowStatus::Unsupported
    } else {
        RowStatus::Incomplete
    }
}

/// The profile passes only if the selection check passed and every
/// required row passed.
pub(super) fn profile_ok(selection: CaseStatus, rows: &[RowStatus]) -> bool {
    selection == CaseStatus::Passed && rows.iter().all(|r| *r == RowStatus::Passed)
}

#[derive(Debug, Clone, Serialize)]
struct CaseResult {
    suite: &'static str,
    test: &'static str,
    status: CaseStatus,
    detail: String,
}

/// The fields of a row that listing and running both print, from the same
/// table.
fn row_descriptor(row: &Row) -> Value {
    let mut prerequisites: Vec<&str> = Vec::new();
    if !row.cases.is_empty() {
        prerequisites.push("trusted --source checkout of playpen");
        let suites = suites(row.cases);
        for suite in &suites {
            prerequisites.push(fixture(suite));
        }
        for need in suites.iter().flat_map(|s| host_prerequisites(s)) {
            if !prerequisites.contains(need) {
                prerequisites.push(need);
            }
        }
    }
    prerequisites.extend(row.prerequisites);
    json!({
        "id": row.id,
        "claim": row.claim,
        "required": true,
        "implementation": if row.cases.is_empty() { "not_implemented" } else { "implemented" },
        "pending": row.pending,
        "evidence": if row.cases.is_empty() { Value::Null } else { json!("source_tree_against_executable") },
        "prerequisites": prerequisites,
        "cases": row.cases.iter().map(|c| json!({"suite": c.suite, "test": c.test})).collect::<Vec<_>>(),
    })
}

fn fixture(suite: &str) -> &'static str {
    match suite {
        "native" => "tests/native.rs in the source",
        ACCEPTANCE => "tests/acceptance.rs in the source",
        HOSTILE => {
            "tests/hostile_qualify.rs, tests/hostile_receiver.py and packaging/guest/guest.lock in the source, and its test-plants feature"
        }
        _ => "the suite's tests/SUITE.rs in the source",
    }
}

fn suites(cases: &[Case]) -> Vec<&'static str> {
    let mut suites: Vec<&'static str> = Vec::new();
    for case in cases {
        if !suites.contains(&case.suite) {
            suites.push(case.suite);
        }
    }
    suites
}

fn selection_descriptor(check: Case) -> Value {
    json!({"suite": check.suite, "test": check.test})
}

/// `qualify --profile P --list`: the table only. Starts nothing and reads
/// nothing.
pub fn list(profile: Profile, format: Format) -> i32 {
    if profile == Profile::ObservedNative {
        return super::observed::list(format);
    }
    let rows: Vec<Value> = profile.rows().iter().map(row_descriptor).collect();
    if format == Format::Json {
        outln!(
            "{}",
            json!({
                "profile": profile.name(),
                "selection_check": selection_descriptor(profile.selection()),
                "test_threads": profile.test_threads(),
                "rows": rows,
                "advice": [],
            })
        );
    } else {
        for row in profile.rows() {
            outln!(
                "{}  {}  {}",
                row.id,
                if row.cases.is_empty() {
                    "not_implemented"
                } else {
                    "implemented"
                },
                row.pending.map_or_else(
                    || {
                        row.cases
                            .iter()
                            .map(|c| format!("{}::{}", c.suite, c.test))
                            .collect::<Vec<_>>()
                            .join(", ")
                    },
                    |bone| format!("pending {bone}")
                )
            );
        }
    }
    0
}

/// The executable under test: the installed file this playpen runs from.
#[derive(Debug, Serialize)]
pub(super) struct Executable {
    /// Its canonical path, which the tests run (`PLAYPEN_BIN`).
    path: String,
    sha256: String,
    /// `DEV:INO` of the file, which the selection check must report.
    dev_ino: String,
    version: &'static str,
}

/// The file under test as qualify found it at the start. The tests run it
/// at its own path, so that a host grant for that path (the `AppArmor`
/// `userns` rule of an Ubuntu install) applies to them.
pub(super) struct Identity {
    pub(super) path: PathBuf,
    sha256: String,
    /// Device, inode, size and modification time when it was hashed.
    stamp: (u64, u64, u64, i64, i64),
    /// inotify watches on the file and on each directory of its path, set
    /// before it was hashed; or why they could not be set.
    watch: Result<Watch, String>,
    /// The first replacement the watches saw; once seen it stays.
    seen: std::cell::RefCell<Option<String>>,
}

/// inotify watches on a file and on each directory above it, each
/// directory watch for the one name of the path in it.
struct Watch {
    file: std::fs::File,
    path: PathBuf,
    /// The file's watch descriptor.
    file_wd: i32,
    /// Each directory's watch descriptor and the name of the path in it.
    dirs: Vec<(i32, std::ffi::OsString)>,
}

const FILE_EVENTS: u32 = libc::IN_ATTRIB
    | libc::IN_MODIFY
    | libc::IN_CLOSE_WRITE
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;
const DIR_EVENTS: u32 =
    libc::IN_CREATE | libc::IN_DELETE | libc::IN_MOVED_FROM | libc::IN_MOVED_TO | libc::IN_ATTRIB;

fn event_names(mask: u32) -> String {
    [
        (libc::IN_ATTRIB, "IN_ATTRIB"),
        (libc::IN_MODIFY, "IN_MODIFY"),
        (libc::IN_CLOSE_WRITE, "IN_CLOSE_WRITE"),
        (libc::IN_DELETE_SELF, "IN_DELETE_SELF"),
        (libc::IN_MOVE_SELF, "IN_MOVE_SELF"),
        (libc::IN_CREATE, "IN_CREATE"),
        (libc::IN_DELETE, "IN_DELETE"),
        (libc::IN_MOVED_FROM, "IN_MOVED_FROM"),
        (libc::IN_MOVED_TO, "IN_MOVED_TO"),
        (libc::IN_IGNORED, "IN_IGNORED"),
        (libc::IN_Q_OVERFLOW, "IN_Q_OVERFLOW"),
    ]
    .iter()
    .filter(|(bit, _)| mask & bit != 0)
    .map(|(_, name)| *name)
    .collect::<Vec<_>>()
    .join("|")
}

impl Watch {
    /// Watches `path` (canonical) and each directory above it, up to `/`.
    fn new(path: &Path) -> Result<Self, String> {
        use std::os::fd::FromRawFd as _;
        let cannot =
            |e: std::io::Error| format!("cannot watch {} for replacement: {e}", path.display());
        // SAFETY: inotify_init1 takes no pointers; the descriptor it
        // returns is owned by the File made from it below.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(cannot(std::io::Error::last_os_error()));
        }
        // SAFETY: fd is a new descriptor nothing else owns.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        let add = |target: &Path, mask: u32| -> Result<i32, String> {
            use std::os::unix::ffi::OsStrExt as _;
            let c = std::ffi::CString::new(target.as_os_str().as_bytes())
                .map_err(|e| cannot(std::io::Error::other(e)))?;
            // SAFETY: fd is the inotify descriptor above, and c is a valid
            // NUL-terminated path that outlives the call.
            let wd = unsafe {
                libc::inotify_add_watch(
                    std::os::fd::AsRawFd::as_raw_fd(&file),
                    c.as_ptr(),
                    mask | libc::IN_DONT_FOLLOW,
                )
            };
            if wd < 0 {
                return Err(cannot(std::io::Error::last_os_error()));
            }
            Ok(wd)
        };
        let file_wd = add(path, FILE_EVENTS)?;
        let mut dirs = Vec::new();
        let mut below = path;
        while let (Some(dir), Some(name)) = (below.parent(), below.file_name()) {
            dirs.push((add(dir, DIR_EVENTS)?, name.to_owned()));
            below = dir;
        }
        Ok(Self {
            file,
            path: path.to_owned(),
            file_wd,
            dirs,
        })
    }

    /// The first event so far that could mean the file at the path was
    /// changed or replaced: any event on the file, an event in a directory
    /// for the name of the path in it, a lost watch or a full queue.
    fn changed(&self) -> Option<String> {
        use std::io::Read as _;
        let mut buf = vec![0u8; 64 * 1024];
        let mut found = None;
        loop {
            let n = match (&self.file).read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Some(format!(
                        "cannot read the watch on {}: {e}",
                        self.path.display()
                    ));
                }
            };
            let mut at = 0;
            while at + 16 <= n {
                let word = |i: usize| {
                    let mut b = [0u8; 4];
                    b.copy_from_slice(&buf[at + i..at + i + 4]);
                    b
                };
                let wd = i32::from_ne_bytes(word(0));
                let mask = u32::from_ne_bytes(word(4));
                let len = u32::from_ne_bytes(word(12)) as usize;
                let raw = &buf[(at + 16).min(n)..(at + 16 + len).min(n)];
                let name = raw.split(|b| *b == 0).next().unwrap_or_default();
                at += 16 + len;
                if found.is_some() {
                    continue;
                }
                let what = event_names(mask);
                if mask & (libc::IN_Q_OVERFLOW | libc::IN_IGNORED) != 0 {
                    found = Some(format!(
                        "{what} on the watch of {}: a change may have been missed",
                        self.path.display()
                    ));
                } else if wd == self.file_wd {
                    found = Some(format!("{what} on {}", self.path.display()));
                } else if let Some((_, want)) = self.dirs.iter().find(|(d, _)| *d == wd) {
                    use std::os::unix::ffi::OsStrExt as _;
                    if name == want.as_bytes() {
                        found = Some(format!(
                            "{what} for {} on the path to {}",
                            want.to_string_lossy(),
                            self.path.display()
                        ));
                    }
                }
            }
        }
        found
    }
}

fn stamp(meta: &std::fs::Metadata) -> (u64, u64, u64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.size(),
        meta.mtime(),
        meta.mtime_nsec(),
    )
}

/// The SHA-256 of `file`, read from its start, and its metadata.
pub(super) fn sha256_of(path: &Path) -> Result<(String, std::fs::Metadata), String> {
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        sha2::Digest::update(&mut hasher, &buf[..n]);
    }
    let mut sha256 = String::with_capacity(64);
    for byte in sha2::Digest::finalize(hasher) {
        let _ = write!(sha256, "{byte:02x}");
    }
    Ok((sha256, meta))
}

impl Identity {
    /// The canonical path this playpen runs from, which must be named
    /// `playpen` and must be the running image's file (same device and
    /// inode as `/proc/self/exe`), with its hash.
    fn new() -> Result<Self, String> {
        let path = std::fs::read_link("/proc/self/exe")
            .map_err(|e| format!("cannot read /proc/self/exe: {e}"))?;
        let path = path.canonicalize().map_err(|e| {
            format!(
                "cannot resolve the running playpen {} (removed or replaced since it started?): {e}",
                path.display()
            )
        })?;
        if path.file_name().and_then(|n| n.to_str()) != Some("playpen") {
            return Err(format!(
                "the executable under test {} is not named playpen; the tests need that name",
                path.display()
            ));
        }
        // Watch first, so a change between hashing and the first check is
        // seen.
        let watch = Watch::new(&path);
        let (sha256, meta) = sha256_of(&path)?;
        let running = std::fs::metadata("/proc/self/exe")
            .map_err(|e| format!("cannot read /proc/self/exe: {e}"))?;
        if (meta.dev(), meta.ino()) != (running.dev(), running.ino()) {
            return Err(format!(
                "{} is no longer the running playpen (replaced since it started)",
                path.display()
            ));
        }
        let identity = Self {
            path,
            sha256,
            stamp: stamp(&meta),
            watch,
            seen: std::cell::RefCell::new(None),
        };
        // Nothing may have happened to it while it was hashed.
        if let Some(why) = identity.drift() {
            return Err(why);
        }
        Ok(identity)
    }

    pub(super) fn dev_ino(&self) -> String {
        format!("{}:{}", self.stamp.0, self.stamp.1)
    }

    /// Why the file at the path is no longer the one that was hashed, if
    /// it is not.
    pub(super) fn drift(&self) -> Option<String> {
        if let Ok(watch) = &self.watch
            && let Some(why) = watch.changed()
        {
            self.seen.borrow_mut().get_or_insert(why);
        }
        if let Some(why) = self.seen.borrow().clone() {
            return Some(why);
        }
        let meta = match std::fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) => return Some(format!("cannot read {}: {e}", self.path.display())),
        };
        if stamp(&meta) != self.stamp {
            return Some(format!(
                "{} changed after it was hashed (device, inode, size or time)",
                self.path.display()
            ));
        }
        match sha256_of(&self.path) {
            Ok((sha256, meta)) if sha256 == self.sha256 && stamp(&meta) == self.stamp => None,
            Ok((sha256, _)) => Some(format!(
                "{} now has sha256 {sha256}, not {}",
                self.path.display(),
                self.sha256
            )),
            Err(e) => Some(e),
        }
    }
}

pub(super) fn executable() -> Result<(Identity, Executable), String> {
    let identity = Identity::new()?;
    let executable = Executable {
        path: identity.path.display().to_string(),
        sha256: identity.sha256.clone(),
        dev_ino: identity.dev_ino(),
        version: env!("CARGO_PKG_VERSION"),
    };
    Ok((identity, executable))
}

/// How many paths with local changes the driver lists.
const DIRTY_PATHS_SHOWN: usize = 20;

/// The source checkout that drives the tests, as git describes it. The
/// tests run from an export of HEAD; `modified` and `dirty_paths` say how
/// the working tree differs from HEAD (untracked and ignored files
/// included, except `target/`).
/// The caller's `PLAYPEN_*` variables, which the tests inherit: tool
/// overrides (`PLAYPEN_NFT`, `PLAYPEN_PASTA`, `PLAYPEN_NEWUIDMAP`, …) and
/// settings a release would otherwise decide for itself. Recorded in the
/// report, and named in its advice, so a qualification made with a
/// substitute tool does not read as one made without (Mythos F9).
fn playpen_environment(
    vars: impl IntoIterator<Item = (std::ffi::OsString, std::ffi::OsString)>,
) -> std::collections::BTreeMap<String, String> {
    vars.into_iter()
        .map(|(n, v)| {
            (
                n.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .filter(|(n, _)| n.starts_with("PLAYPEN_"))
        .collect()
}

fn driver(
    threads: u32,
    source: Option<&Path>,
    commit: Option<&str>,
    cache: Option<&Path>,
    mirror: Option<&Mirror>,
) -> Value {
    let Some(source) = source else {
        return json!({"source": null, "revision": null, "tested": null, "export_tree": null,
            "export_dir": null, "build_cache": null, "toolchain_config": null, "modified": null,
            "dirty_paths": [], "dirty_count": null, "test_threads": threads,
            "environment": playpen_environment(std::env::vars_os())});
    };
    let revision = commit.map(str::to_owned);
    let tree = mirror.map(|m| m.tree.clone());
    let dirty: Option<Vec<String>> = mirror.and_then(|m| m.status(source)).map(|s| {
        s.lines()
            .filter(|l| l.len() > 3)
            .map(|l| l[3..].to_owned())
            // The build output is ignored and expected.
            .filter(|p| p != "target/" && !p.starts_with("target/"))
            .collect()
    });
    json!({
        "source": source.display().to_string(),
        "revision": revision,
        "tested": "export of HEAD",
        "export_tree": tree,
        "export_dir": null,
        "build_cache": cache.map(|c| c.join("build").display().to_string()),
        "toolchain_config": toolchain_config(),
        "modified": dirty.as_ref().map(|d| !d.is_empty()),
        "dirty_paths": dirty.as_ref().map_or_else(Vec::new, |d| d.iter().take(DIRTY_PATHS_SHOWN).cloned().collect()),
        "dirty_count": dirty.as_ref().map(Vec::len),
        "test_threads": threads,
        "environment": playpen_environment(std::env::vars_os()),
    })
}

/// Runs `cases` of one suite with one `cargo test` in the export of HEAD,
/// `PLAYPEN_BIN` set to the executable under test. The acceptance suite's
/// cases are ignored by default and each builds Bones twice: each runs in
/// a `cargo test` of its own, so one case's failure does not fail the
/// others, with `--ignored`, against the Bones checkout `bones` at
/// [`BONES_REVISION`], with `PLAYPEN_ACCEPTANCE_BIN` set to the executable.
/// Each hostile case boots a microVM and also runs in a `cargo test` of its
/// own: a case that fails, or cannot run on the host, fails only itself.
fn run_suite(
    export: &Export,
    exe: &Path,
    bones: Option<&Path>,
    suite: &str,
    cases: &[&str],
    apparmor: &TestLabel,
) -> Vec<(CaseStatus, String)> {
    if suite == ACCEPTANCE || suite == HOSTILE {
        cases
            .iter()
            .flat_map(|case| cargo_test(export, exe, bones, suite, &[case], apparmor))
            .collect()
    } else {
        cargo_test(export, exe, bones, suite, cases, apparmor)
    }
}

/// One `cargo test` of `cases` of `suite`, as [`run_suite`] says. Under
/// [`TestLabel::TestProfile`] it starts under the test-only `AppArmor`
/// profile [`TEST_PROFILE`], and so does everything it starts.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn cargo_test(
    export: &Export,
    exe: &Path,
    bones: Option<&Path>,
    suite: &str,
    cases: &[&str],
    apparmor: &TestLabel,
) -> Vec<(CaseStatus, String)> {
    let mut cmd = cargo();
    if *apparmor == TestLabel::TestProfile {
        use std::os::unix::process::CommandExt as _;
        // SAFETY: ask_test_profile only makes system calls (open, write,
        // close) on static data and allocates nothing, so it is safe to
        // run between fork and exec.
        unsafe {
            cmd.pre_exec(ask_test_profile);
        }
    }
    cmd.env("PLAYPEN_BIN", exe)
        .env("CARGO_TARGET_DIR", &export.build)
        .args(["test", "--locked", "--offline", "--manifest-path"])
        .arg(export.dir.join("Cargo.toml"))
        .args(["--test", suite]);
    if suite == HOSTILE {
        // Its planted cases run a playpen with the test plants, which no
        // other build takes (Cargo.toml, `test-plants`).
        cmd.args(["--features", "test-plants"]);
    }
    cmd.args(["--", "--exact", "--show-output"]);
    if suite == ACCEPTANCE {
        cmd.env("PLAYPEN_ACCEPTANCE_BIN", exe)
            .env("PLAYPEN_ACCEPTANCE_BONES_REVISION", BONES_REVISION)
            .args(["--ignored", "--test-threads=1"]);
        match bones {
            Some(bones) => cmd.env("PLAYPEN_ACCEPTANCE_BONES", bones),
            None => cmd.env_remove("PLAYPEN_ACCEPTANCE_BONES"),
        };
    } else {
        cmd.arg(format!("--test-threads={}", test_threads(suite)));
    }
    let output = cmd.args(cases).current_dir(&export.dir).output();
    match output {
        Err(e) if *apparmor == TestLabel::TestProfile => vec![
            (
                CaseStatus::Unsupported,
                format!(
                    "missing prerequisite: cannot start cargo test under the AppArmor test profile {TEST_PROFILE}: {e}. It needs cargo on PATH, {TEST_PROFILE} loaded, and the profile playpen of this release, whose change_profile rule allows the request"
                )
            );
            cases.len()
        ],
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let mut results = classify(
                &exit_of(output.status),
                &stdout,
                &String::from_utf8_lossy(&output.stderr),
                cases,
            );
            if suite == ACCEPTANCE {
                for (name, result) in cases.iter().zip(&mut results) {
                    annotate_workload(&stdout, name, result);
                }
            }
            results
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            vec![
                (
                    CaseStatus::Unsupported,
                    format!("cargo is unavailable: {e}")
                );
                cases.len()
            ]
        }
        Err(e) => vec![(CaseStatus::Failed, format!("cannot run cargo test: {e}")); cases.len()],
    }
}

/// The test-only `AppArmor` profile `qualify` asks for on the exec of
/// `cargo test` (bn-3r94): `packaging/apparmor/playpen-qualify`, shipped as
/// `apparmor/playpen-qualify`.
pub const TEST_PROFILE: &str = "playpen-qualify";

/// What `qualify` does about `AppArmor` for the `cargo test` it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum TestLabel {
    /// Nothing: `AppArmor` does not restrict unprivileged user namespaces
    /// here, or `qualify` does not run under the profile `playpen` alone.
    AsIs,
    /// Ask for [`TEST_PROFILE`] on the exec of `cargo test`. Under the
    /// profile `playpen` that exec would otherwise get `playpen//command`
    /// stacked on it, which refuses user namespaces to the tests and to
    /// the playpen they run.
    TestProfile,
    /// [`TEST_PROFILE`] is needed and not loaded: the missing
    /// prerequisite, which every case reports instead of running.
    Missing(String),
}

/// The `AppArmor` facts `qualify` reports and what it does about them.
pub(super) struct AppArmor {
    pub(super) label: TestLabel,
    /// The report's `apparmor` object.
    pub(super) report: Value,
}

/// `label` without a trailing newline or NUL and without the ` (MODE)`
/// the kernel appends.
fn label_name(label: &str) -> &str {
    let label = label.trim_end_matches(['\n', '\0']);
    match label.rfind(" (") {
        Some(i) if label.ends_with(')') => &label[..i],
        _ => label,
    }
}

/// The missing prerequisite when [`TEST_PROFILE`] is not loaded.
fn test_profile_missing(how: &str) -> String {
    format!(
        "missing prerequisite: the AppArmor test profile {TEST_PROFILE} is not loaded{how}. \
         This host restricts unprivileged user namespaces with AppArmor, and under the \
         profile playpen the tests and the playpen they run get playpen//command, which \
         refuses them user namespaces. Run qualify through \
         apparmor/qualify-with-test-profile.sh of the release bundle, which loads \
         apparmor/{TEST_PROFILE} only while qualify runs (README \"Qualify on Ubuntu\")"
    )
}

/// Decides from `kernel.apparmor_restrict_unprivileged_userns`
/// (`restrict`), this process's label (`current`) and the kernel's list of
/// loaded profiles (`profiles`, from
/// `/sys/kernel/security/apparmor/profiles`, which only root may read on
/// Ubuntu). The test profile is needed only where the restriction is on
/// and `qualify` runs under the profile `playpen` alone. When the list
/// cannot be read, `probe` makes the request for a short program and
/// says how it went: `ENOENT` is a profile `AppArmor` does not have.
pub(super) fn test_label(
    restrict: Option<&str>,
    current: Option<&str>,
    profiles: Result<&str, String>,
    probe: impl FnOnce() -> std::io::Result<()>,
) -> AppArmor {
    let restricts = restrict.map(|v| v.trim() == "1");
    let name = current.map(label_name);
    let report = |state: String| {
        json!({
            "restricts_userns": restricts,
            "label": name,
            "test_profile": TEST_PROFILE,
            "test_profile_state": state,
        })
    };
    if restricts != Some(true) || name != Some("playpen") {
        return AppArmor {
            label: TestLabel::AsIs,
            report: report("not needed".into()),
        };
    }
    let listed = match profiles {
        Ok(list) => list.lines().any(|l| label_name(l) == TEST_PROFILE),
        Err(why) => {
            return match probe() {
                Ok(()) => AppArmor {
                    label: TestLabel::TestProfile,
                    report: report(format!(
                        "loaded: the request for it was granted (the list of loaded profiles is unreadable: {why})"
                    )),
                },
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => AppArmor {
                    label: TestLabel::Missing(test_profile_missing(&format!(
                        " (AppArmor answered the request for it with: {e})"
                    ))),
                    report: report(format!("not loaded: the request for it failed: {e}")),
                },
                Err(e) => AppArmor {
                    label: TestLabel::Missing(format!(
                        "missing prerequisite: AppArmor refused the request for the test profile \
                         {TEST_PROFILE}: {e}. The profile playpen loaded must be this release's \
                         (apparmor/playpen), whose change_profile rule allows the request, and \
                         {TEST_PROFILE} must be loaded (apparmor/qualify-with-test-profile.sh; README \"Qualify on Ubuntu\")"
                    )),
                    report: report(format!("unknown: the request for it failed: {e}")),
                },
            };
        }
    };
    if listed {
        AppArmor {
            label: TestLabel::TestProfile,
            report: report("loaded".into()),
        }
    } else {
        AppArmor {
            label: TestLabel::Missing(test_profile_missing("")),
            report: report("not loaded".into()),
        }
    }
}

/// [`test_label`] on this host. The probe runs `playpen version` (this
/// executable) under the request, its output discarded.
fn host_apparmor() -> AppArmor {
    let restrict =
        std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").ok();
    // The AppArmor file first: with another major security module,
    // /proc/self/attr/current is that module's.
    let current = match std::fs::read("/proc/self/attr/apparmor/current") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::read("/proc/self/attr/current")
        }
        r => r,
    }
    .ok()
    .map(|b| String::from_utf8_lossy(&b).into_owned());
    let profiles = std::fs::read_to_string(PROFILES).map_err(|e| e.to_string());
    test_label(
        restrict.as_deref(),
        current.as_deref(),
        profiles.as_deref().map_err(Clone::clone),
        probe_test_profile,
    )
}

/// The kernel's list of loaded `AppArmor` profiles. Only root may read it
/// on Ubuntu.
const PROFILES: &str = "/sys/kernel/security/apparmor/profiles";

/// Runs `playpen version` (this executable) under the request for
/// [`TEST_PROFILE`], its output discarded: `Ok` when `AppArmor` granted
/// the request.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn probe_test_profile() -> std::io::Result<()> {
    use std::os::unix::process::CommandExt as _;
    let mut cmd = Command::new("/proc/self/exe");
    cmd.arg("version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: as in cargo_test.
    unsafe {
        cmd.pre_exec(ask_test_profile);
    }
    cmd.status().map(|_| ())
}

/// Whether the kernel has [`TEST_PROFILE`] loaded, for `playpen doctor`:
/// from the list of loaded profiles (`profiles`) when it can be read,
/// otherwise from the request for it (`probe`), where `ENOENT` is a
/// profile `AppArmor` does not have. `Err` says why neither tells.
pub fn test_profile_loaded(
    profiles: Result<&str, String>,
    probe: impl FnOnce() -> std::io::Result<()>,
) -> Result<bool, String> {
    match profiles {
        Ok(list) => Ok(list.lines().any(|l| label_name(l) == TEST_PROFILE)),
        Err(why) => match probe() {
            Ok(()) => Ok(true),
            // No such profile, or no /proc/self/attr/apparmor at all.
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(false),
            // AppArmor is not active for this task (the kernel's answer
            // where AppArmor is built in and disabled, as on Arch).
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(false),
            Err(e) => Err(format!(
                "the list of loaded profiles is unreadable ({why}) and the request for \
                 {TEST_PROFILE} failed: {e}"
            )),
        },
    }
}

/// [`test_profile_loaded`] on this host.
pub fn host_test_profile_loaded() -> Result<bool, String> {
    test_profile_loaded_here(
        std::fs::read_to_string(PROFILES),
        &std::fs::read_to_string("/sys/module/apparmor/parameters/enabled"),
        probe_test_profile,
    )
}

/// [`test_profile_loaded`] from what this host shows: the list of loaded
/// profiles (`list`) and `AppArmor`'s module parameter `enabled`
/// (`enabled`, `Y` or `N`). Only an `AppArmor` that says it is disabled
/// (`N`) means nothing is loaded without a probe. A missing list otherwise
/// (securityfs not mounted in this mount namespace, review th-34arg4),
/// with or without the parameter, or an unreadable one goes to the probe,
/// whose `ENOENT` (no such profile, or no `/proc/self/attr/apparmor`) and
/// `EINVAL` (`AppArmor` not active for this task) mean not loaded.
pub fn test_profile_loaded_here(
    list: std::io::Result<String>,
    enabled: &std::io::Result<String>,
    probe: impl FnOnce() -> std::io::Result<()>,
) -> Result<bool, String> {
    // Only AppArmor saying it is disabled is taken without a probe; a
    // missing parameter is no such sign (review th-34arg4, round 5).
    let disabled = matches!(enabled, Ok(v) if v.trim() == "N");
    match list {
        Ok(list) => test_profile_loaded(Ok(&list), probe),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && disabled => Ok(false),
        Err(e) => test_profile_loaded(Err(e.to_string()), probe),
    }
}

/// Asks `AppArmor` to put the process in [`TEST_PROFILE`] at its next exec
/// (`change_onexec`). Runs between fork and exec: system calls on static
/// data only.
fn ask_test_profile() -> std::io::Result<()> {
    const ATTR: &std::ffi::CStr = c"/proc/self/attr/apparmor/exec";
    const REQUEST: &[u8] = b"exec playpen-qualify";
    // SAFETY: ATTR is a NUL-terminated static string.
    let fd = unsafe { libc::open(ATTR.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is open; REQUEST is a static buffer of that length.
    let n = unsafe { libc::write(fd, REQUEST.as_ptr().cast(), REQUEST.len()) };
    let err = std::io::Error::last_os_error();
    // SAFETY: fd is ours and closed once.
    unsafe { libc::close(fd) };
    if usize::try_from(n).ok() == Some(REQUEST.len()) {
        Ok(())
    } else if n < 0 {
        Err(err)
    } else {
        Err(std::io::ErrorKind::WriteZero.into())
    }
}

/// `Ok` when cargo exited 0, else how it ended.
pub(super) fn exit_of(status: std::process::ExitStatus) -> Result<(), String> {
    use std::os::unix::process::ExitStatusExt as _;
    if status.success() {
        return Ok(());
    }
    Err(match (status.code(), status.signal()) {
        (Some(code), _) => format!("cargo exited {code}"),
        (None, Some(sig)) => format!(
            "cargo was killed by signal {sig} ({})",
            nix::sys::signal::Signal::try_from(sig).map_or("unknown", |s| s.as_str())
        ),
        (None, None) => format!("cargo ended with {status}"),
    })
}

/// Each case's result from one `cargo test -- --exact --show-output` run.
///
/// A case passes only on its own `test NAME ... ok` line with no
/// `SKIPPED:` in its captured output. A `SKIPPED:` line printed outside
/// every test's captured output cannot be attributed, so no case of the run
/// passes. cargo test exits 0 when it ran no test or only skipped ones;
/// those cases are `not_run` and `skipped`.
pub fn classify(
    exit: &Result<(), String>,
    stdout: &str,
    stderr: &str,
    cases: &[&str],
) -> Vec<(CaseStatus, String)> {
    let mut lines: Vec<String> = Vec::new();
    let mut sections: Vec<(String, Vec<String>)> = Vec::new();
    let mut unattributed: Vec<String> = Vec::new();
    // The section of captured output being read, if any.
    let mut current: Option<usize> = None;
    for line in stdout.lines() {
        if let Some(name) = line
            .strip_prefix("---- ")
            .and_then(|l| l.strip_suffix(" stdout ----"))
        {
            sections.push((name.to_owned(), Vec::new()));
            current = Some(sections.len() - 1);
        } else if line == "successes:" || line == "failures:" || line.starts_with("test result: ") {
            current = None;
            lines.push(line.to_owned());
        } else if let Some(i) = current {
            sections[i].1.push(line.to_owned());
        } else {
            if line.contains("SKIPPED:") {
                unattributed.push(line.trim().to_owned());
            }
            lines.push(line.to_owned());
        }
    }
    unattributed.extend(
        stderr
            .lines()
            .filter(|l| l.contains("SKIPPED:"))
            .map(|l| l.trim().to_owned()),
    );
    let success = exit.is_ok();
    // The harness's own final line: without it, or with cargo failing, no
    // case of the run passes.
    let finished_ok = lines.iter().any(|l| l.starts_with("test result: ok."));
    let ran_none = lines
        .iter()
        .any(|l| l.trim() == "running 0 tests" || l.trim() == "running 0 test");
    let prerequisite_missing = [
        "no matching package named",
        "failed to download",
        "no such command",
        "no test target named",
    ]
    .iter()
    .any(|m| stderr.contains(m));
    let tail = |text: &str| {
        let lines: Vec<&str> = text.lines().collect();
        lines[lines.len().saturating_sub(20)..].join("\n")
    };
    cases
        .iter()
        .map(|name| {
            let head = format!("test {name} ... ");
            let result = lines
                .iter()
                .find_map(|l| l.find(&head).map(|i| l[i + head.len()..].trim().to_owned()));
            let skipped = sections
                .iter()
                .filter(|(n, _)| n == name)
                .flat_map(|(_, body)| body)
                .find(|l| l.contains("SKIPPED:"));
            match result.as_deref() {
                Some("FAILED") => missing_prerequisite(&sections, name).map_or_else(
                    || (CaseStatus::Failed, failure_detail(&sections, name)),
                    |line| (CaseStatus::Unsupported, line),
                ),
                Some(r) if r.starts_with("ignored") => (CaseStatus::Ignored, format!("test {r}")),
                Some("ok") => ok_result(
                    skipped,
                    unattributed.first(),
                    exit,
                    finished_ok,
                    passed_detail(&sections, name),
                ),
                Some(other) => (
                    CaseStatus::Failed,
                    format!("unexpected result {other:?} for {name}"),
                ),
                None if !success && prerequisite_missing => (
                    CaseStatus::Unsupported,
                    format!(
                        "integration-test prerequisites unavailable: {}",
                        tail(stderr)
                    ),
                ),
                None if !success => (
                    CaseStatus::Failed,
                    format!(
                        "cargo test failed before reporting {name}: {}",
                        tail(stderr)
                    ),
                ),
                None if ran_none => (
                    CaseStatus::NotRun,
                    "cargo test ran 0 tests: the name matched no test".into(),
                ),
                None => (
                    CaseStatus::NotRun,
                    "cargo test did not report this test: the name matched no test".into(),
                ),
            }
        })
        .collect()
}

/// A case reported `ok` passes only with no `SKIPPED:` line of its own or
/// unattributed, cargo's exit 0 and the harness's final ok line.
fn ok_result(
    skipped: Option<&String>,
    unattributed: Option<&String>,
    exit: &Result<(), String>,
    finished_ok: bool,
    passed: String,
) -> (CaseStatus, String) {
    match (skipped, unattributed, exit) {
        (Some(line), _, _) => (CaseStatus::Skipped, line.trim().to_owned()),
        (None, Some(line), _) => (
            CaseStatus::Skipped,
            format!("a test of this run printed {line:?}; it cannot be told apart"),
        ),
        (None, None, Err(how)) => (CaseStatus::Failed, format!("{how} after reporting ok")),
        (None, None, Ok(())) if !finished_ok => (
            CaseStatus::Failed,
            "cargo test reported ok but not its final `test result: ok.`".into(),
        ),
        (None, None, Ok(())) => (CaseStatus::Passed, passed),
    }
}

/// "passed", with the last lines the test printed, if it printed any.
fn passed_detail(sections: &[(String, Vec<String>)], name: &str) -> String {
    let lines: Vec<&str> = sections
        .iter()
        .filter(|(n, _)| n == name)
        .flat_map(|(_, body)| body.iter().map(|l| l.trim()))
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        "passed".into()
    } else {
        format!(
            "passed: {}",
            lines[lines.len().saturating_sub(5)..].join("\n")
        )
    }
}

/// The line from `missing prerequisite:` on in a failed case's captured
/// output, if it has one: the test did not start what it tests.
fn missing_prerequisite(sections: &[(String, Vec<String>)], name: &str) -> Option<String> {
    sections
        .iter()
        .filter(|(n, _)| n == name)
        .flat_map(|(_, body)| body)
        .find_map(|l| {
            l.find("missing prerequisite:")
                .map(|i| l[i..].trim().to_owned())
        })
}

/// The lines of `name`'s captured output in cargo test's `stdout`.
fn section<'a>(stdout: &'a str, name: &str) -> Vec<&'a str> {
    let head = format!("---- {name} stdout ----");
    let mut lines = Vec::new();
    let mut inside = false;
    for line in stdout.lines() {
        if line.starts_with("---- ") && line.ends_with(" stdout ----") {
            inside = line == head;
        } else if line == "successes:" || line == "failures:" || line.starts_with("test result: ") {
            inside = false;
        } else if inside {
            lines.push(line);
        }
    }
    lines
}

/// What an acceptance case printed of its workload is added to its
/// result: the side that failed (`control failed`, `confined run failed`,
/// `unexplained difference`) first, and the `acceptance: workload` line,
/// which names the Bones checkout, its commit, how its working tree
/// differs and the digest of the copy, last.
fn annotate_workload(stdout: &str, name: &str, result: &mut (CaseStatus, String)) {
    let lines = section(stdout, name);
    if result.0 == CaseStatus::Failed
        && let Some(side) = lines.iter().rev().map(|l| l.trim()).find(|l| {
            [
                "control failed",
                "confined run failed",
                "unexplained difference",
            ]
            .iter()
            .any(|p| l.starts_with(p))
        })
    {
        result.1 = format!("{side}\n{}", result.1);
    }
    if let Some(workload) = lines
        .iter()
        .find_map(|l| l.trim().strip_prefix("acceptance: workload "))
    {
        let _ = write!(result.1, "\nworkload: {workload}");
    }
}

/// How many lines of a failed case's output its detail keeps from the
/// panic on, and how many of its last lines after them.
const DETAIL_HEAD: usize = 40;
const DETAIL_TAIL: usize = 12;

/// A failed case's captured output, as its detail: the lines from the
/// panic on ([`DETAIL_HEAD`] at most: the assertion's message, which names
/// every failure), and the last [`DETAIL_TAIL`] lines, with what lies
/// between cut and counted. Without a panic line, the last lines alone
/// (review R5 of the bn-3ngg recheck: the last 12 alone had cut the first
/// failures of a long message).
fn failure_detail(sections: &[(String, Vec<String>)], name: &str) -> String {
    let body: Vec<&str> = sections
        .iter()
        .filter(|(n, _)| n == name)
        .flat_map(|(_, body)| body.iter().map(String::as_str))
        .filter(|l| !l.trim().is_empty())
        .collect();
    if body.is_empty() {
        return "failed".into();
    }
    let tail = body.len().saturating_sub(DETAIL_TAIL);
    let Some(panic) = body.iter().position(|l| l.contains("panicked at")) else {
        return body[tail..].join("\n");
    };
    let head_end = (panic + DETAIL_HEAD).min(body.len());
    if head_end >= tail {
        return body[panic..].join("\n");
    }
    format!(
        "{}\n[{} lines cut]\n{}",
        body[panic..head_end].join("\n"),
        tail - head_end,
        body[tail..].join("\n")
    )
}

/// Why the tests cannot run from the source: the advice type and message.
#[derive(Clone)]
struct Refusal {
    kind: &'static str,
    why: String,
}

const fn refuse(kind: &'static str, why: String) -> Refusal {
    Refusal { kind, why }
}

/// The directory that holds exports and the build cache:
/// `$XDG_CACHE_HOME/playpen/qualify` (default `~/.cache`), outside any
/// source, so nothing in the source is an ancestor of where cargo runs.
fn qualify_cache() -> Result<PathBuf, String> {
    let absolute = |name: &str| {
        std::env::var_os(name)
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    };
    let base = absolute("XDG_CACHE_HOME")
        .or_else(|| absolute("HOME").map(|h| h.join(".cache")))
        .ok_or("neither XDG_CACHE_HOME nor HOME is an absolute path")?;
    Ok(base.join("playpen/qualify"))
}

/// Cargo's home: `CARGO_HOME`, default `~/.cargo`. It and the toolchain on
/// PATH are the caller's and trusted.
fn cargo_home() -> Option<PathBuf> {
    std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".cargo"))
        })
}

/// Path and SHA-256 of each config file in cargo's home: informational,
/// since the caller's toolchain is trusted.
fn toolchain_config() -> Value {
    let Some(home) = cargo_home() else {
        return Value::Null;
    };
    Value::Array(
        ["config", "config.toml"]
            .iter()
            .map(|name| home.join(name))
            .filter(|p| p.is_file())
            .map(|p| {
                json!({
                    "path": p.display().to_string(),
                    "sha256": sha256_of(&p).map(|(sha, _)| sha).ok(),
                })
            })
            .collect(),
    )
}

/// Environment variables that steer cargo or rustc and are removed before
/// qualify starts cargo: every `CARGO_*` but `CARGO_HOME`, and these.
const SCRUBBED_ENV: [&str; 7] = [
    "RUSTFLAGS",
    "RUSTDOCFLAGS",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTDOC",
    "RUSTUP_TOOLCHAIN",
];

/// `cargo` with the steering environment removed.
fn cargo() -> Command {
    let mut cmd = Command::new("cargo");
    for (name, _) in std::env::vars_os() {
        let text = name.to_string_lossy();
        if (text.starts_with("CARGO_") && text != "CARGO_HOME")
            || SCRUBBED_ENV.contains(&text.as_ref())
        {
            cmd.env_remove(&name);
        }
    }
    cmd.env_remove("FORMAT");
    cmd
}

/// Cargo config files cargo would read when run in `dir`, other than
/// those in cargo's home: `.cargo/config` and `.cargo/config.toml` in
/// `dir` and in each of its ancestors up to `/`.
fn foreign_cargo_configs(dir: &Path) -> Vec<String> {
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let home = cargo_home().map(|h| canonical(&h));
    let dir = canonical(dir);
    dir.ancestors()
        .map(|a| a.join(".cargo"))
        .filter(|c| home.as_ref() != Some(&canonical(c)))
        .flat_map(|c| [c.join("config"), c.join("config.toml")])
        .filter(|f| f.symlink_metadata().is_ok())
        .map(|f| f.display().to_string())
        .collect()
}

/// An export of the source's commit (its raw blobs) in a new mode 0700
/// directory `src-XXXXXX` under [`qualify_cache`], checked to hold exactly
/// the commit's tree: the tests run from it, never from the working tree.
/// Removed when dropped.
struct Export {
    dir: PathBuf,
    /// The cargo target directory the tests build in: a cache, not input.
    build: PathBuf,
    revision: String,
    /// Held from before the first cargo call in `build` until the export
    /// is dropped, after the last test ran.
    _lock: BuildLock,
}

/// The name of the lock file in the build cache.
const BUILD_LOCK: &str = ".playpen-qualify.lock";

/// An exclusive `flock` on [`BUILD_LOCK`] in a build cache, held while one
/// qualify run builds and runs its tests there, so two overlapping runs
/// never build into, or run the tests of, the same directory at once
/// (Mythos F3: one could run the other's test binaries). A second run
/// waits for the first, and says so. Released when dropped, or when the
/// process ends.
struct BuildLock {
    _file: std::fs::File,
}

impl BuildLock {
    fn acquire(build: &Path) -> Result<Self, Refusal> {
        Self::acquire_with(build, || {
            sayln!(
                "playpen: qualify: another qualify run is using the build cache {}; waiting for it to end",
                build.display()
            );
        })
    }

    /// As [`BuildLock::acquire`], calling `waiting` once if the lock is
    /// held.
    fn acquire_with(build: &Path, waiting: impl FnOnce()) -> Result<Self, Refusal> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let failed = |what: &str, e: std::io::Error| {
            refuse(
                "export-failed",
                format!(
                    "cannot {what} the build cache's lock in {}: {e}",
                    build.display()
                ),
            )
        };
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(build)
            .map_err(|e| failed("make", e))?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(build.join(BUILD_LOCK))
            .map_err(|e| failed("open", e))?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                waiting();
                file.lock().map_err(|e| failed("take", e))?;
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(failed("take", e)),
        }
        Ok(Self { _file: file })
    }
}

impl Drop for Export {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// How many refused paths a message names.
const PATHS_NAMED: usize = 20;

fn named(paths: &[String]) -> String {
    let mut text = paths
        .iter()
        .take(PATHS_NAMED)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > PATHS_NAMED {
        let _ = write!(text, " and {} more", paths.len() - PATHS_NAMED);
    }
    text
}

/// `git` that ignores what a repository's local state could substitute
/// or run: replacement refs, the system config and attributes, the
/// fsmonitor, hooks, the untracked cache, an attributes file and eol
/// conversion; and that is not pointed at another repository by the
/// caller's environment. The caller's global config is trusted toolchain.
fn git() -> Command {
    let mut cmd = Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
        "GIT_REPLACE_REF_BASE",
        "GIT_GRAFT_FILE",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ] {
        cmd.env_remove(name);
    }
    cmd.env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.autocrlf=false",
            "-c",
            "core.safecrlf=false",
        ]);
    cmd
}

/// Output of a hardened `cmd`; a failure is an `export-failed` refusal.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn git_output(cmd: &mut Command, what: &str) -> Result<Vec<u8>, Refusal> {
    let out = cmd
        .output()
        .map_err(|e| refuse("export-failed", format!("cannot run git: {e}")))?;
    if !out.status.success() {
        return Err(refuse(
            "export-failed",
            format!(
                "git {what} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(out.stdout)
}

/// Runs git in `source`; a failure is an `export-failed` refusal.
#[expect(
    clippy::disallowed_methods,
    reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
)]
fn git_in(source: &Path, args: &[&str]) -> Result<Vec<u8>, Refusal> {
    let out = git()
        .arg("-C")
        .arg(source)
        .args(args)
        .output()
        .map_err(|e| refuse("export-failed", format!("cannot run git: {e}")))?;
    if !out.status.success() {
        return Err(refuse(
            "export-failed",
            format!(
                "git {} failed in {}: {}",
                args.join(" "),
                source.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(out.stdout)
}

/// HEAD of `source`, resolved once to the full SHA of a commit. Every
/// later git call names that commit, never `HEAD`, so a commit or checkout
/// during the run cannot change what the report names.
fn resolve_head(source: &Path) -> Result<String, Refusal> {
    let commit = String::from_utf8_lossy(&git_in(
        source,
        &["rev-parse", "--verify", concat!("HEAD^", "{commit}")],
    )?)
    .trim()
    .to_owned();
    if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refuse(
            "export-failed",
            format!("HEAD of {} did not resolve to a commit", source.display()),
        ));
    }
    Ok(commit)
}

/// A new mode 0700 directory like `cache/PREFIX-XXXXXX`.
fn private_dir(cache: &Path, prefix: &str) -> Result<PathBuf, Refusal> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(cache)
        .map_err(|e| {
            refuse(
                "export-failed",
                format!("cannot make {}: {e}", cache.display()),
            )
        })?;
    let template = cache.join(format!("{prefix}-XXXXXX"));
    nix::unistd::mkdtemp(&template).map_err(|e| {
        refuse(
            "export-failed",
            format!("cannot make a directory like {}: {e}", template.display()),
        )
    })
}

/// A fresh repository in the cache that takes nothing from the source's
/// `.git` but its objects, through an alternate: no config, refs,
/// replacement refs, grafts, hooks or attributes. Every git call that
/// reads commit C runs here, and C's object is checked to hash to C, so
/// what the report names is what the export holds. Removed when dropped.
struct Mirror {
    /// The work directory; the git directory is `.git` in it.
    dir: PathBuf,
    /// The source's index, read by [`Mirror::status`] from a copy.
    source_index: PathBuf,
    commit: String,
    /// C's tree, from C's own object.
    tree: String,
}

impl Drop for Mirror {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Mirror {
    fn new(source: &Path, commit: String, cache: &Path) -> Result<Self, Refusal> {
        let info = String::from_utf8_lossy(&git_in(
            source,
            &[
                "rev-parse",
                "--is-shallow-repository",
                "--git-common-dir",
                "--git-path",
                "index",
                "--show-object-format",
            ],
        )?)
        .into_owned();
        let mut lines = info.lines();
        let mut next = || lines.next().unwrap_or_default().to_owned();
        let (shallow, common, index, format) = (next(), next(), next(), next());
        let at = |p: String| {
            let p = PathBuf::from(p);
            if p.is_absolute() { p } else { source.join(p) }
        };
        let (common, source_index) = (at(common), at(index));
        if shallow == "true" {
            return Err(refuse(
                "external-input",
                format!(
                    "{} is a shallow clone, whose history is grafted by local state",
                    source.display()
                ),
            ));
        }
        let grafts = common.join("info/grafts");
        if grafts.symlink_metadata().is_ok() {
            return Err(refuse(
                "external-input",
                format!("{} substitutes commit parents", grafts.display()),
            ));
        }
        let objects = std::fs::canonicalize(common.join("objects")).map_err(|e| {
            refuse(
                "export-failed",
                format!("cannot find the objects of {}: {e}", source.display()),
            )
        })?;
        let dir = private_dir(cache, "git")?;
        // From here on Drop removes the directory.
        let mut mirror = Self {
            dir,
            source_index,
            commit,
            tree: String::new(),
        };
        git_output(
            git()
                .args(["init", "-q", "--object-format", &format])
                .arg(&mirror.dir),
            "init",
        )?;
        let objects = objects.to_string_lossy().into_owned();
        if objects.contains('\n') {
            return Err(refuse(
                "export-failed",
                format!("the objects path of {} holds a newline", source.display()),
            ));
        }
        let gitdir = mirror.dir.join(".git");
        std::fs::write(gitdir.join("objects/info/alternates"), objects + "\n")
            .and_then(|()| std::fs::write(gitdir.join("HEAD"), format!("{}\n", mirror.commit)))
            .map_err(|e| refuse("export-failed", format!("cannot set up the mirror: {e}")))?;
        mirror.tree = mirror.verify_commit(source)?;
        Ok(mirror)
    }

    /// C's tree, from C's object, once that object hashes to C.
    #[expect(
        clippy::disallowed_methods,
        reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
    )]
    fn verify_commit(&self, source: &Path) -> Result<String, Refusal> {
        let object = git_output(
            self.git(None, "index")
                .args(["cat-file", "commit", &self.commit]),
            "cat-file",
        )?;
        let mut hash = self
            .git(None, "index")
            .args(["hash-object", "-t", "commit", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| refuse("export-failed", format!("cannot run git hash-object: {e}")))?;
        if let Some(mut stdin) = hash.stdin.take() {
            use std::io::Write as _;
            let _ = stdin.write_all(&object);
        }
        let hashed = hash
            .wait_with_output()
            .map_err(|e| refuse("export-failed", format!("cannot run git hash-object: {e}")))?;
        if String::from_utf8_lossy(&hashed.stdout).trim() != self.commit {
            return Err(refuse(
                "export-mismatch",
                format!(
                    "the object of commit {} in {} does not hash to it",
                    self.commit,
                    source.display()
                ),
            ));
        }
        Ok(String::from_utf8_lossy(&object)
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("tree "))
            .unwrap_or_default()
            .to_owned())
    }

    /// The listing of C's tree is C's tree: built into an index from the
    /// listing alone (no file content), it writes C's tree ID, and every
    /// path is safe to write.
    #[expect(
        clippy::disallowed_methods,
        reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
    )]
    fn check_listing(&self, files: &[TreeFile]) -> Result<(), Refusal> {
        let unsafe_paths: Vec<String> = files
            .iter()
            .filter(|(path, _, _)| !safe_path(path))
            .map(|(path, _, _)| path.clone())
            .collect();
        if !unsafe_paths.is_empty() {
            return Err(refuse(
                "external-input",
                format!("C's tree names unsafe paths: {}", named(&unsafe_paths)),
            ));
        }
        let info = files
            .iter()
            .fold(String::new(), |mut all, (path, exec, blob)| {
                let mode = if *exec { "100755" } else { "100644" };
                let _ = write!(all, "{mode} {blob}\t{path}\0");
                all
            });
        let mut index = self
            .git(None, "listing-index")
            .args(["update-index", "-z", "--index-info"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| refuse("export-failed", format!("cannot run git update-index: {e}")))?;
        if let Some(mut stdin) = index.stdin.take() {
            use std::io::Write as _;
            let _ = stdin.write_all(info.as_bytes());
        }
        let indexed = index
            .wait_with_output()
            .map_err(|e| refuse("export-failed", format!("cannot run git update-index: {e}")))?;
        let tree = if indexed.status.success() {
            git_output(
                self.git(None, "listing-index").arg("write-tree"),
                "write-tree",
            )?
        } else {
            Vec::new()
        };
        if String::from_utf8_lossy(&tree).trim() != self.tree {
            return Err(refuse(
                "export-mismatch",
                format!(
                    "the listing of {}'s tree does not hash to its tree {}",
                    self.commit, self.tree
                ),
            ));
        }
        Ok(())
    }

    /// Hardened git on this repository, with `work_tree` and the index
    /// file `index` in it.
    fn git(&self, work_tree: Option<&Path>, index: &str) -> Command {
        let mut cmd = git();
        cmd.env("GIT_DIR", self.dir.join(".git"))
            .env("GIT_INDEX_FILE", self.dir.join(index));
        if let Some(tree) = work_tree {
            cmd.env("GIT_WORK_TREE", tree).current_dir(tree);
        } else {
            cmd.current_dir(&self.dir);
        }
        cmd
    }

    /// `git status` of the source's working tree against C, from a copy
    /// of its index, so nothing in the source's `.git` is run.
    #[expect(
        clippy::disallowed_methods,
        reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
    )]
    fn status(&self, source: &Path) -> Option<String> {
        let copy = self.dir.join("status-index");
        if self.source_index.is_file() {
            std::fs::copy(&self.source_index, &copy).ok()?;
        }
        let out = self
            .git(Some(source), "status-index")
            .args([
                "status",
                "--porcelain=v1",
                "--ignored=matching",
                "--untracked-files=all",
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())?;
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

/// A path from a tree listing is safe to write below the export: relative,
/// with no empty, `.`, `..` or `.git` component.
fn safe_path(path: &str) -> bool {
    !path.starts_with('/')
        && path
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != ".." && !c.eq_ignore_ascii_case(".git"))
}

impl Export {
    /// Exports C of `mirror` into a new directory in `cache`: the raw bytes
    /// of each blob, never through `git archive` or attributes.
    fn new(mirror: &Mirror, cache: &Path) -> Result<Self, Refusal> {
        let files = head_files(&git_output(
            mirror
                .git(None, "index")
                .args(["ls-tree", "-r", "-z", "--full-tree", &mirror.commit]),
            "ls-tree",
        )?)?;
        mirror.check_listing(&files)?;
        let build = cache.join("build");
        let lock = BuildLock::acquire(&build)?;
        let dir = private_dir(cache, "src")?;
        // From here on Drop removes the directory.
        let export = Self {
            dir,
            build,
            revision: mirror.commit.clone(),
            _lock: lock,
        };
        export.extract(mirror, &files)?;
        export.check(mirror, &files)?;
        let configs = foreign_cargo_configs(&export.dir);
        if !configs.is_empty() {
            return Err(refuse(
                "external-input",
                format!(
                    "cargo would read config from outside the commit and cargo's home: {}",
                    named(&configs)
                ),
            ));
        }
        export.check_path_dependencies()?;
        Ok(export)
    }

    /// Writes each file's raw blob bytes (`git cat-file --batch`), mode
    /// 0755 for 100755 and 0644 otherwise.
    #[expect(
        clippy::disallowed_methods,
        reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
    )]
    fn extract(&self, mirror: &Mirror, files: &[TreeFile]) -> Result<(), Refusal> {
        let failed = |what: String| refuse("export-failed", what);
        let mut child = mirror
            .git(None, "index")
            .args(["cat-file", "--batch"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| failed(format!("cannot run git cat-file: {e}")))?;
        let ids = files.iter().fold(String::new(), |mut all, (_, _, blob)| {
            let _ = writeln!(all, "{blob}");
            all
        });
        let writer = child.stdin.take().map(|mut stdin| {
            std::thread::spawn(move || {
                use std::io::Write as _;
                stdin.write_all(ids.as_bytes())
            })
        });
        let written = child
            .stdout
            .take()
            .ok_or_else(|| failed("git cat-file gave no output".to_owned()))
            .and_then(|out| self.write_blobs(std::io::BufReader::new(out), files));
        if written.is_err() {
            let _ = child.kill();
        }
        let status = child.wait();
        let fed = writer.map(std::thread::JoinHandle::join);
        written?;
        let status = status.map_err(|e| failed(format!("cannot wait for git cat-file: {e}")))?;
        if !status.success() || !matches!(fed, Some(Ok(Ok(())))) {
            return Err(failed(format!("git cat-file --batch ended {status}")));
        }
        Ok(())
    }

    /// Reads one `git cat-file --batch` answer per file from `out` and
    /// writes its bytes to the file's path in the export.
    fn write_blobs(
        &self,
        mut out: impl std::io::BufRead,
        files: &[TreeFile],
    ) -> Result<(), Refusal> {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let failed = |what: String| refuse("export-failed", what);
        for (path, exec, blob) in files {
            let mut header = String::new();
            out.read_line(&mut header)
                .map_err(|e| failed(format!("cannot read git cat-file: {e}")))?;
            let mut fields = header.trim_end().split(' ');
            let (id, kind, size) = (fields.next(), fields.next(), fields.next());
            let size: u64 = match (id, kind, size.map(str::parse)) {
                (Some(id), Some("blob"), Some(Ok(size))) if id == blob => size,
                _ => {
                    return Err(failed(format!(
                        "git cat-file did not give blob {blob} of {path}: {}",
                        header.trim_end()
                    )));
                }
            };
            let target = self.dir.join(path);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| failed(format!("cannot make {}: {e}", parent.display())))?;
            }
            let mode = if *exec { 0o755 } else { 0o644 };
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(&target)
                .map_err(|e| failed(format!("cannot write {path}: {e}")))?;
            let copied = std::io::copy(&mut (&mut out).take(size), &mut file)
                .map_err(|e| failed(format!("cannot write {path}: {e}")))?;
            let mut newline = [0_u8; 1];
            if copied != size || out.read_exact(&mut newline).is_err() || newline != *b"\n" {
                return Err(failed(format!(
                    "git cat-file cut blob {blob} of {path} short"
                )));
            }
            file.set_permissions(std::fs::Permissions::from_mode(mode))
                .map_err(|e| failed(format!("cannot set the mode of {path}: {e}")))?;
        }
        Ok(())
    }

    /// The export holds regular files and directories only, exactly the
    /// files of C's tree, each with its mode's exec bits and, hashed with
    /// no filters, its blob ID.
    #[expect(
        clippy::disallowed_methods,
        reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
    )]
    fn check(&self, mirror: &Mirror, files: &[TreeFile]) -> Result<(), Refusal> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut found = Vec::new();
        let mut odd = Vec::new();
        walk(&self.dir, &self.dir, &mut found, &mut odd);
        if !odd.is_empty() {
            return Err(refuse(
                "external-input",
                format!(
                    "the export of {} holds symlinks or special files: {}",
                    self.revision,
                    named(&odd)
                ),
            ));
        }
        found.sort();
        let want: Vec<&String> = files.iter().map(|(path, _, _)| path).collect();
        if found.iter().collect::<Vec<_>>() != want {
            return Err(refuse(
                "export-mismatch",
                format!(
                    "the export of {} does not hold exactly its {} files",
                    self.revision,
                    files.len()
                ),
            ));
        }
        let mut hash = mirror
            .git(Some(&self.dir), "index")
            .args(["hash-object", "--no-filters", "--stdin-paths"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| refuse("export-failed", format!("cannot run git hash-object: {e}")))?;
        let paths = files.iter().fold(String::new(), |mut all, (path, _, _)| {
            let _ = writeln!(all, "{}", self.dir.join(path).display());
            all
        });
        if let Some(mut stdin) = hash.stdin.take() {
            use std::io::Write as _;
            let _ = stdin.write_all(paths.as_bytes());
        }
        let out = hash
            .wait_with_output()
            .map_err(|e| refuse("export-failed", format!("cannot run git hash-object: {e}")))?;
        let blobs: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::to_owned)
            .collect();
        let differ: Vec<String> = files
            .iter()
            .zip(blobs.iter().map(Some).chain(std::iter::repeat(None)))
            .filter(|((path, exec, blob), got)| {
                let mode = std::fs::symlink_metadata(self.dir.join(path))
                    .map(|m| m.permissions().mode() & 0o777)
                    .ok();
                got.is_none_or(|g| g != blob) || mode != Some(if *exec { 0o755 } else { 0o644 })
            })
            .map(|((path, _, _), _)| path.clone())
            .collect();
        if !out.status.success() || !differ.is_empty() {
            return Err(refuse(
                "export-mismatch",
                format!(
                    "the export of {} differs from its blobs or modes: {}",
                    self.revision,
                    named(&differ)
                ),
            ));
        }
        Ok(())
    }

    /// Path dependencies must stay inside the export.
    #[expect(
        clippy::disallowed_methods,
        reason = "playpen qualify (cargo test, git), never on a run's path; its waits are bounded in bn-ryp6 (bn-3cwg)"
    )]
    fn check_path_dependencies(&self) -> Result<(), Refusal> {
        let out = cargo()
            .env("CARGO_TARGET_DIR", &self.build)
            .args([
                "metadata",
                "--offline",
                "--locked",
                "--format-version",
                "1",
                "--manifest-path",
            ])
            .arg(self.dir.join("Cargo.toml"))
            .current_dir(&self.dir)
            .output();
        let out = match out {
            Ok(out) if out.status.success() => out,
            Ok(out) => {
                return Err(refuse(
                    "export-failed",
                    format!(
                        "cargo metadata failed in the export: {}",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(refuse(
                    "missing-prerequisite",
                    format!(
                        "missing prerequisite: cargo is not on PATH (cannot run cargo metadata: {e})"
                    ),
                ));
            }
            Err(e) => {
                return Err(refuse(
                    "export-failed",
                    format!("cannot run cargo metadata: {e}"),
                ));
            }
        };
        let metadata: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
            refuse(
                "export-failed",
                format!("cargo metadata gave invalid JSON: {e}"),
            )
        })?;
        let outside: Vec<String> = metadata["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p["source"].is_null())
            .filter_map(|p| p["manifest_path"].as_str())
            .filter(|m| !Path::new(m).starts_with(&self.dir))
            .map(str::to_owned)
            .collect();
        if outside.is_empty() {
            Ok(())
        } else {
            Err(refuse(
                "external-input",
                format!(
                    "path dependencies outside the export of HEAD: {}",
                    named(&outside)
                ),
            ))
        }
    }
}

/// The regular files of `git ls-tree -r -z` output, sorted, with their
/// blobs. A symlink (120000) or submodule (160000) entry is refused: it can
/// lead outside the revision.
/// One file of C's tree: its path, whether its mode is 100755, and its
/// blob ID.
type TreeFile = (String, bool, String);

fn head_files(listing: &[u8]) -> Result<Vec<TreeFile>, Refusal> {
    let mut files = Vec::new();
    let mut external = Vec::new();
    for entry in listing.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let entry = String::from_utf8_lossy(entry);
        let Some((meta, path)) = entry.split_once('\t') else {
            continue;
        };
        let mut meta = meta.split(' ');
        let (mode, blob) = (
            meta.next().unwrap_or_default(),
            meta.nth(1).unwrap_or_default(),
        );
        match mode {
            "100644" | "100755" => {
                files.push((path.to_owned(), mode == "100755", blob.to_owned()));
            }
            _ => external.push(format!("{path} (mode {mode})")),
        }
    }
    if !external.is_empty() {
        return Err(refuse(
            "external-input",
            format!(
                "HEAD has entries that can lead outside it (symlinks or submodules): {}",
                named(&external)
            ),
        ));
    }
    files.sort();
    Ok(files)
}

/// The regular files below `dir`, relative to `root`, and anything that is
/// neither a regular file nor a directory.
fn walk(root: &Path, dir: &Path, files: &mut Vec<String>, odd: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        odd.push(dir.display().to_string());
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let shown = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .display()
            .to_string();
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_dir() => walk(root, &path, files, odd),
            Ok(meta) if meta.is_file() => files.push(shown),
            _ => odd.push(shown),
        }
    }
}

/// Why `suite` cannot run from the export, if it cannot: its fixture, the
/// shared test module, the manifest, the lock file and the build script
/// (when HEAD has one) must be in HEAD's tree.
fn missing_input(export: &Export, suite: &str) -> Option<String> {
    let fixture = format!("tests/{suite}.rs");
    let mut inputs = vec![
        fixture.as_str(),
        "tests/common/mod.rs",
        "Cargo.toml",
        "Cargo.lock",
    ];
    if export.dir.join("build.rs").exists() {
        inputs.push("build.rs");
    }
    if suite == HOSTILE {
        inputs.extend(["tests/hostile_receiver.py", "packaging/guest/guest.lock"]);
    }
    inputs
        .into_iter()
        .find(|input| !export.dir.join(input).is_file())
        .map(|input| format!("{input} is not in the tree of HEAD ({})", export.revision))
}

#[derive(Debug, Serialize)]
struct RowResult {
    #[serde(flatten)]
    descriptor: Value,
    status: RowStatus,
    detail: String,
    results: Vec<CaseResult>,
    /// For the workload row: the Bones checkout given, the commit it must
    /// be at, and what each case recorded of the copy it ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    workload: Option<Value>,
}

/// The `workload` of a row with acceptance cases, else `None`.
fn workload_record(row: &Row, bones: Option<&Path>, results: &[CaseResult]) -> Option<Value> {
    if !row.cases.iter().any(|c| c.suite == ACCEPTANCE) {
        return None;
    }
    let mut recorded: Vec<&str> = Vec::new();
    for line in results
        .iter()
        .flat_map(|r| r.detail.lines())
        .filter_map(|l| l.strip_prefix("workload: "))
    {
        if !recorded.contains(&line) {
            recorded.push(line);
        }
    }
    Some(json!({
        "bones": bones.map(|b| b.display().to_string()),
        "required_revision": BONES_REVISION,
        "recorded": recorded,
    }))
}

/// The results of one suite's cases: run from the export of HEAD, or
/// refused for a missing source, a changed executable, a refused export or
/// an input missing from HEAD.
fn suite_outcome(
    export: Option<&Result<Export, Refusal>>,
    bones: Option<&Path>,
    suite: &str,
    names: &[&str],
    identity: &Identity,
    apparmor: &TestLabel,
    advice: &mut Vec<Value>,
) -> Vec<(CaseStatus, String)> {
    let exe = identity.path.as_path();
    let Some(export) = export else {
        let why = "needs an explicit trusted --source PATH (a playpen checkout)";
        push_advice(advice, "missing-source", why);
        return vec![(CaseStatus::Unsupported, why.to_owned()); names.len()];
    };
    let refused = identity
        .drift()
        .map(|why| ("executable-drift", why, CaseStatus::Failed))
        .or_else(|| match export {
            Err(refusal) => Some((refusal.kind, refusal.why.clone(), CaseStatus::Unsupported)),
            Ok(export) => missing_input(export, suite)
                .map(|why| ("missing-fixture", why, CaseStatus::Unsupported)),
        })
        .or_else(|| match apparmor {
            TestLabel::Missing(why) => Some((
                "missing-prerequisite",
                why.clone(),
                CaseStatus::Unsupported,
            )),
            _ => None,
        })
        .or_else(|| {
            (suite == ACCEPTANCE && bones.is_none()).then(|| {
                (
                    "missing-prerequisite",
                    format!(
                        "the Bones workload needs --bones PATH, a Bones checkout at {BONES_REVISION}"
                    ),
                    CaseStatus::Unsupported,
                )
            })
        });
    match (refused, export) {
        (Some((kind, why, status)), _) => {
            push_advice(advice, kind, &why);
            vec![(status, why); names.len()]
        }
        (None, Ok(export)) => {
            let mut outcome = run_suite(export, exe, bones, suite, names, apparmor);
            for result in &mut outcome {
                if suite == ACCEPTANCE {
                    confirm_acceptance(result, exe, &identity.dev_ino());
                }
                if result.0 == CaseStatus::Unsupported
                    && result.1.starts_with("missing prerequisite:")
                {
                    push_advice(advice, "missing-prerequisite", &result.1);
                }
            }
            // Latches what the watch saw while the suite ran; the check
            // after the last suite fails the selection.
            let _ = identity.drift();
            outcome
        }
        (None, Err(_)) => unreachable!("a refused export is refused above"),
    }
}

/// Runs every implemented row's cases, and the selection check, by suite.
fn execute(
    check: Case,
    rows: &[Row],
    export: Option<&Result<Export, Refusal>>,
    bones: Option<&Path>,
    identity: &Identity,
    apparmor: &TestLabel,
    advice: &mut Vec<Value>,
) -> (CaseResult, Vec<RowResult>) {
    let exe = identity.path.as_path();
    // The Bones checkout is an input from outside the source: the tests
    // report its path, commit, working-tree differences and digest.
    let bones = bones.map(|b| std::path::absolute(b).unwrap_or_else(|_| b.to_path_buf()));
    let bones = bones.as_deref();
    let mut all: Vec<Case> = vec![check];
    for row in rows {
        all.extend(row.cases.iter().copied());
    }
    let mut results: Vec<(Case, CaseStatus, String)> = Vec::new();
    for suite in suites(&all) {
        let names: Vec<&str> = {
            let mut names: Vec<&str> = Vec::new();
            for case in all.iter().filter(|c| c.suite == suite) {
                if !names.contains(&case.test) {
                    names.push(case.test);
                }
            }
            names
        };
        let outcome = suite_outcome(export, bones, suite, &names, identity, apparmor, advice);
        for (name, (status, detail)) in names.iter().zip(outcome) {
            if let Some(case) = all.iter().find(|c| c.suite == suite && c.test == *name) {
                results.push((*case, status, detail));
            }
        }
    }
    let find = |case: &Case| {
        results.iter().find(|(c, _, _)| c == case).map_or_else(
            || (CaseStatus::NotRun, "not started".to_owned()),
            |(_, s, d)| (*s, d.clone()),
        )
    };
    let case_result = |case: &Case| {
        let (status, detail) = find(case);
        CaseResult {
            suite: case.suite,
            test: case.test,
            status,
            detail,
        }
    };
    let mut selection = confirm_selection(case_result(&check), exe, &identity.dev_ino());
    // The file must still be what was hashed after the last suite, and
    // watched all along.
    if let Some(why) = export.and_then(|_| identity.drift()) {
        push_advice(advice, "executable-drift", &why);
        selection.detail = if selection.status == CaseStatus::Failed {
            format!("{}; and {why}", selection.detail)
        } else {
            why
        };
        selection.status = CaseStatus::Failed;
    } else if let (Some(_), Err(why)) = (export, &identity.watch) {
        push_advice(advice, "executable-unwatched", why);
        selection.status = CaseStatus::Failed;
        selection.detail.clone_from(why);
    }
    let rows = rows
        .iter()
        .map(|row| {
            let mut results: Vec<CaseResult> = row.cases.iter().map(case_result).collect();
            if selection.status != CaseStatus::Passed {
                for result in results
                    .iter_mut()
                    .filter(|r| r.status == CaseStatus::Passed)
                {
                    result.status = CaseStatus::Unverified;
                    // The reason comes first; what the case recorded stays
                    // below it, as the evidence of what ran.
                    result.detail = format!(
                        "passed, but the selection check {}: not shown to be the executable under test\n{}",
                        status_word(selection.status),
                        result.detail
                    );
                }
            }
            let statuses: Vec<CaseStatus> = results.iter().map(|r| r.status).collect();
            let status = row_status(&statuses);
            let detail = row_detail(row, status, &results);
            RowResult {
                descriptor: row_descriptor(row),
                status,
                detail,
                workload: workload_record(row, bones, &results),
                results,
            }
        })
        .collect();
    (selection, rows)
}

/// One line on why a row has its status.
fn row_detail(row: &Row, status: RowStatus, results: &[CaseResult]) -> String {
    match status {
        RowStatus::NotImplemented => format!(
            "required, not yet implemented{}",
            row.pending
                .map_or_else(String::new, |bone| format!(" (pending {bone})"))
        ),
        RowStatus::Passed => format!("all {} cases passed", results.len()),
        _ => {
            let not: Vec<&CaseResult> = results
                .iter()
                .filter(|r| r.status != CaseStatus::Passed)
                .collect();
            let first = not[0];
            if not
                .iter()
                .all(|r| r.status == first.status && r.detail == first.detail)
            {
                format!(
                    "{} of {} cases {}: {}",
                    not.len(),
                    results.len(),
                    status_word(first.status),
                    first.detail.lines().next().unwrap_or_default()
                )
            } else {
                format!(
                    "{} of {} cases did not pass: {}",
                    not.len(),
                    results.len(),
                    not.iter()
                        .map(|r| format!("{} {}", r.test, status_word(r.status)))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        }
    }
}

/// The selection check compares the launcher its suite's tests started with
/// `PLAYPEN_BIN`; it passes here only when the playpen it saw run is the
/// file under test: the path, and the device and inode, it printed.
fn confirm_selection(mut check: CaseResult, exe: &Path, dev_ino: &str) -> CaseResult {
    if check.status != CaseStatus::Passed {
        return check;
    }
    if let Some(why) = selection_mismatch(&check.detail, exe, dev_ino, "the tests") {
        check.status = CaseStatus::Failed;
        check.detail = why;
    }
    check
}

/// Why the `playpen that ran:` and `playpen inode that ran:` lines of a
/// passed case's `detail` do not show the executable under test, if they
/// do not; `who` names what printed them.
pub(super) fn selection_mismatch(
    detail: &str,
    exe: &Path,
    dev_ino: &str,
    who: &str,
) -> Option<String> {
    // Every line of each kind must agree: one that names another file
    // makes the first line's word worthless (independent review F6: the
    // observed selection case's launches mark their own lines too).
    let line = |prefix: &str| {
        let all: Vec<&str> = detail
            .lines()
            .map(|l| l.trim().trim_start_matches("passed: "))
            .filter_map(|l| l.strip_prefix(prefix))
            .collect();
        match all.as_slice() {
            [first, rest @ ..] if rest.iter().all(|r| r == first) => Some((*first).to_owned()),
            [] => None,
            _ => Some(all.join(" and ")),
        }
    };
    let ran = line("playpen that ran: ");
    let inode = line("playpen inode that ran: ");
    if ran.as_deref() != Some(&*exe.to_string_lossy()) {
        Some(format!(
            "{who} ran {}, not the executable under test {}",
            ran.as_deref().unwrap_or("a playpen they did not name"),
            exe.display()
        ))
    } else if inode.as_deref() != Some(dev_ino) {
        Some(format!(
            "{who} ran the file with device and inode {}, not {dev_ino}, the executable under test",
            inode.as_deref().unwrap_or("they did not report")
        ))
    } else {
        None
    }
}

/// A passed acceptance case must itself show that the launcher it started
/// was the executable under test (its own lines, apart from the native
/// selection check), or its pass is `unverified`.
fn confirm_acceptance(result: &mut (CaseStatus, String), exe: &Path, dev_ino: &str) {
    if result.0 != CaseStatus::Passed {
        return;
    }
    if let Some(why) = selection_mismatch(&result.1, exe, dev_ino, "the acceptance case") {
        result.0 = CaseStatus::Unverified;
        result.1 = format!("passed, but {why}\n{}", result.1);
    }
}

/// Advice naming the required rows that have no cases yet, if any.
fn advise_pending(rows: &[RowResult], advice: &mut Vec<Value>) {
    let pending: Vec<&str> = rows
        .iter()
        .filter(|r| r.status == RowStatus::NotImplemented)
        .filter_map(|r| r.descriptor["id"].as_str())
        .collect();
    if !pending.is_empty() {
        push_advice(
            advice,
            "not-implemented",
            &format!("required rows not yet implemented: {}", pending.join(", ")),
        );
    }
}

/// What the driver record says the tests did not run as given: from HEAD
/// rather than a modified working tree, and with the caller's `PLAYPEN_*`
/// variables ([`playpen_environment`]). The hostile-preview profile's runs
/// replace `PLAYPEN_PASTA` with their case's own wrapper around the pasta
/// in a fixed system directory (`tests/hostile_qualify.rs`), so there the
/// advice says it was replaced, not used (review R6 of the bn-3ngg
/// recheck).
fn driver_advice(profile: Profile, driver: &Value, advice: &mut Vec<Value>) {
    if driver["modified"] == true {
        push_advice(
            advice,
            "modified-source",
            &format!(
                "the working tree of {} differs from HEAD in {} paths; the tests ran from HEAD ({}), not from those changes",
                driver["source"].as_str().unwrap_or_default(),
                driver["dirty_count"],
                driver["revision"].as_str().unwrap_or("unknown")
            ),
        );
    }
    let Some(vars) = driver["environment"].as_object() else {
        return;
    };
    if vars.is_empty() {
        return;
    }
    let replaced = |n: &str| profile == Profile::HostilePreview && n == "PLAYPEN_PASTA";
    let named = |keep: bool| -> Vec<String> {
        vars.iter()
            .filter(|(n, _)| replaced(n) != keep)
            .map(|(n, v)| format!("{n}={}", v.as_str().unwrap_or_default()))
            .collect()
    };
    let (used, replaced) = (named(true), named(false));
    let mut message = String::new();
    if !used.is_empty() {
        let _ = write!(
            message,
            "the tests ran with the caller's {}: the result holds with those tools and settings, not with the ones playpen finds by itself",
            used.join(", ")
        );
    }
    if !replaced.is_empty() {
        let _ = write!(
            message,
            "{}the caller's {} was recorded, but every hostile run of this profile replaced it with its case's own wrapper around the pasta in /usr/bin, /usr/sbin, /bin, /sbin or /usr/local/bin, so the runs did not use it",
            if message.is_empty() { "" } else { "; " },
            replaced.join(", ")
        );
    }
    push_advice(advice, "environment-overrides", &message);
}

pub(super) fn push_advice(advice: &mut Vec<Value>, kind: &str, message: &str) {
    let entry = json!({"type": kind, "message": message});
    if !advice.contains(&entry) {
        advice.push(entry);
    }
}

pub(super) const fn status_word(status: CaseStatus) -> &'static str {
    match status {
        CaseStatus::Passed => "passed",
        CaseStatus::Failed => "failed",
        CaseStatus::Skipped => "skipped",
        CaseStatus::Ignored => "ignored",
        CaseStatus::NotRun => "not_run",
        CaseStatus::Unverified => "unverified",
        CaseStatus::Unsupported => "unsupported",
    }
}

pub(super) const fn row_word(status: RowStatus) -> &'static str {
    match status {
        RowStatus::Passed => "passed",
        RowStatus::Failed => "failed",
        RowStatus::Unsupported => "unsupported",
        RowStatus::Incomplete => "incomplete",
        RowStatus::NotImplemented => "not_implemented",
    }
}

/// `observed-native` runs on its own (`super::observed`), with `--tests`
/// and nothing else; `--tests` is for it alone. `None` for the others.
fn observed_or_invalid(
    profile: Profile,
    source: Option<&Path>,
    bones: Option<&Path>,
    tests: Option<&Path>,
    format: Format,
) -> Option<i32> {
    if profile == Profile::ObservedNative {
        if source.is_some() || bones.is_some() {
            return Some(discovery::error(
                format,
                "invalid-request",
                "--profile observed-native runs a prebuilt suite against the installed service: give --tests DIR, not --source or --bones",
                2,
            ));
        }
        return Some(super::observed::run(tests, format));
    }
    tests.is_some().then(|| {
        discovery::error(
            format,
            "invalid-request",
            "--tests is for --profile observed-native",
            2,
        )
    })
}

/// `qualify --profile P [--source PATH]`. Exit 0 only when the profile
/// passed, 1 otherwise, 2 when the request is invalid.
pub fn run(
    profile: Profile,
    source: Option<&Path>,
    bones: Option<&Path>,
    tests: Option<&Path>,
    format: Format,
) -> i32 {
    if let Some(code) = observed_or_invalid(profile, source, bones, tests, format) {
        return code;
    }
    let source = match source.map(super::validate_source).transpose() {
        Ok(source) => source,
        Err(e) => {
            return discovery::error(
                format,
                "invalid-source",
                &format!("invalid --source: {e}"),
                2,
            );
        }
    };
    let (identity, executable) = match executable() {
        Ok(found) => found,
        Err(e) => return discovery::error(format, "executable", &e, 1),
    };
    let commit = source.as_deref().map(resolve_head);
    let cache = qualify_cache();
    let mirror = source
        .as_deref()
        .zip(commit.as_ref())
        .map(|(source, commit)| {
            let cache = cache
                .as_ref()
                .map_err(|e| refuse("export-failed", format!("no cache directory: {e}")))?;
            let commit = commit.as_ref().map_err(Refusal::clone)?;
            Mirror::new(source, commit.clone(), cache)
        });
    let mut driver = driver(
        profile.test_threads(),
        source.as_deref(),
        commit
            .as_ref()
            .and_then(|c| c.as_ref().ok())
            .map(String::as_str),
        cache.as_deref().ok(),
        mirror.as_ref().and_then(|m| m.as_ref().ok()),
    );
    let mut advice = Vec::new();
    let export = mirror.as_ref().map(|mirror| {
        let mirror = mirror.as_ref().map_err(Refusal::clone)?;
        let cache = cache
            .as_ref()
            .map_err(|e| refuse("export-failed", format!("no cache directory: {e}")))?;
        Export::new(mirror, cache)
    });
    if let Some(Ok(export)) = &export {
        driver["export_dir"] = json!(export.dir.display().to_string());
    }
    let apparmor = host_apparmor();
    driver["apparmor"] = apparmor.report;
    let (selection, rows) = execute(
        profile.selection(),
        profile.rows(),
        export.as_ref(),
        bones,
        &identity,
        &apparmor.label,
        &mut advice,
    );
    drop(export);
    drop(mirror);
    driver_advice(profile, &driver, &mut advice);
    let statuses: Vec<RowStatus> = rows.iter().map(|r| r.status).collect();
    let ok = profile_ok(selection.status, &statuses);
    advise_pending(&rows, &mut advice);
    if format == Format::Json {
        outln!(
            "{}",
            json!({
                "ok": ok,
                "profile": profile.name(),
                "executable": executable,
                "driver": driver,
                "selection_check": selection,
                "rows": rows,
                "advice": advice,
            })
        );
    } else {
        print_text(profile, &executable, &driver, &selection, &rows, ok, format);
        for entry in &advice {
            sayln!(
                "playpen: {}: {}",
                entry["type"].as_str().unwrap_or_default(),
                entry["message"].as_str().unwrap_or_default()
            );
        }
    }
    i32::from(!ok)
}

/// The Bones checkout of the workload row and what its cases recorded.
fn print_workload(row: &RowResult) {
    let Some(workload) = &row.workload else {
        return;
    };
    outln!(
        "  bones: {} (must be at {})",
        workload["bones"].as_str().unwrap_or("not given (--bones)"),
        BONES_REVISION
    );
    for line in workload["recorded"].as_array().into_iter().flatten() {
        outln!("  workload {}", line.as_str().unwrap_or_default());
    }
}

/// The driver's `apparmor` object as one line of text.
fn apparmor_line(apparmor: &Value, format: Format) -> String {
    let label = apparmor["label"].as_str().unwrap_or("none");
    let state = apparmor["test_profile_state"].as_str().unwrap_or_default();
    if format == Format::Text {
        format!("apparmor  {label}  {TEST_PROFILE} {state}")
    } else {
        format!(
            "apparmor: playpen runs under the profile {label} and AppArmor restricts user namespaces; the test profile {TEST_PROFILE} is {state}"
        )
    }
}

fn print_text(
    profile: Profile,
    executable: &Executable,
    driver: &Value,
    selection: &CaseResult,
    rows: &[RowResult],
    ok: bool,
    format: Format,
) {
    let revision = driver["revision"].as_str().unwrap_or("unknown");
    let source = driver["source"].as_str().unwrap_or("none");
    if format == Format::Text {
        outln!(
            "executable  {}  sha256:{}  dev-ino:{}",
            executable.path,
            executable.sha256,
            executable.dev_ino
        );
        outln!(
            "driver  {source}  {revision}  {}",
            if driver["modified"] == true {
                "modified"
            } else {
                "unmodified"
            }
        );
        outln!("{}", apparmor_line(&driver["apparmor"], format));
        outln!(
            "selection  {}  {}",
            status_word(selection.status),
            selection.test
        );
        for row in rows {
            outln!(
                "{}  {}  {}",
                row.descriptor["id"].as_str().unwrap_or_default(),
                row_word(row.status),
                row.detail
            );
        }
        return;
    }
    outln!(
        "executable under test: {} (sha256 {}, device:inode {}, playpen {})",
        executable.path,
        executable.sha256,
        executable.dev_ino,
        executable.version
    );
    if driver["source"].is_null() {
        outln!("driver: none (no --source)");
    } else {
        outln!(
            "driver: tests from {source} at {revision}, {} at a time",
            profile.test_threads()
        );
        if driver["modified"] == true {
            let paths: Vec<&str> = driver["dirty_paths"]
                .as_array()
                .map_or_else(Vec::new, |a| a.iter().filter_map(Value::as_str).collect());
            outln!(
                "driver: the tests came from a modified tree, not {revision} alone: {} paths changed or untracked: {}",
                driver["dirty_count"],
                paths.join(", ")
            );
        }
    }
    if driver["apparmor"]["test_profile_state"] != "not needed" {
        outln!("{}", apparmor_line(&driver["apparmor"], format));
    }
    outln!(
        "{} selection check {}: {}",
        status_word(selection.status),
        selection.test,
        selection.detail
    );
    for row in rows {
        outln!(
            "{} {} [required]: {}",
            row_word(row.status),
            row.descriptor["id"].as_str().unwrap_or_default(),
            row.detail
        );
        print_workload(row);
        // A row whose failing cases share one reason already says it.
        if !row.detail.contains("did not pass") {
            continue;
        }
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
    outln!(
        "{}",
        if ok {
            format!("playpen {} profile qualified.", profile.name())
        } else {
            format!("playpen {} profile not qualified.", profile.name())
        }
    );
}

#[cfg(test)]
mod tests {
    use super::{
        BuildLock, CaseResult, CaseStatus, HOSTILE_ROWS, NATIVE_ROWS, Profile, RowStatus,
        SELECTION_CHECK, TestLabel, classify, confirm_selection, driver_advice, failure_detail,
        profile_ok, row_descriptor, row_status, safe_path, test_label,
    };
    use proptest::prelude::*;
    use serde_json::{Value, json};
    use std::path::Path;
    use std::time::Duration;

    use CaseStatus::{Failed, Ignored, NotRun, Passed, Skipped, Unsupported, Unverified};

    /// A tree path is written below the export only when it stays there.
    #[test]
    fn only_relative_plain_paths_are_written() {
        for path in ["Cargo.toml", "tests/native.rs", "a/.gitignore", "a/..b/c"] {
            assert!(safe_path(path), "{path}");
        }
        for path in [
            "/etc/passwd",
            "../x",
            "a/../../x",
            "a/./b",
            "a//b",
            "",
            ".git/config",
            "a/.GIT/hooks/x",
        ] {
            assert!(!safe_path(path), "{path}");
        }
    }

    #[test]
    fn a_row_passes_only_when_every_case_ran_and_passed() {
        for (cases, want) in [
            (&[][..], RowStatus::NotImplemented),
            (&[Passed][..], RowStatus::Passed),
            (&[Passed, Passed, Passed][..], RowStatus::Passed),
            (&[Failed][..], RowStatus::Failed),
            (&[Passed, Failed][..], RowStatus::Failed),
            (&[Skipped, Failed][..], RowStatus::Failed),
            (&[Unsupported][..], RowStatus::Unsupported),
            (&[Passed, Unsupported][..], RowStatus::Unsupported),
            (&[Skipped][..], RowStatus::Incomplete),
            (&[Passed, Skipped][..], RowStatus::Incomplete),
            (&[Ignored][..], RowStatus::Incomplete),
            (&[Passed, Ignored][..], RowStatus::Incomplete),
            (&[NotRun][..], RowStatus::Incomplete),
            (&[Passed, Passed, NotRun][..], RowStatus::Incomplete),
            (&[Unverified][..], RowStatus::Incomplete),
            (&[Passed, Unverified][..], RowStatus::Incomplete),
        ] {
            assert_eq!(row_status(cases), want, "{cases:?}");
        }
    }

    #[test]
    fn the_profile_needs_the_selection_check_and_every_row() {
        assert!(profile_ok(Passed, &[RowStatus::Passed, RowStatus::Passed]));
        assert!(!profile_ok(
            Passed,
            &[RowStatus::Passed, RowStatus::NotImplemented]
        ));
        assert!(!profile_ok(Skipped, &[RowStatus::Passed]));
        assert!(!profile_ok(NotRun, &[RowStatus::Passed]));
        for bad in [
            RowStatus::Failed,
            RowStatus::Unsupported,
            RowStatus::Incomplete,
            RowStatus::NotImplemented,
        ] {
            assert!(!profile_ok(Passed, &[RowStatus::Passed, bad]), "{bad:?}");
        }
    }

    fn case_status() -> impl Strategy<Value = CaseStatus> {
        prop_oneof![
            Just(Passed),
            Just(Failed),
            Just(Skipped),
            Just(Ignored),
            Just(NotRun),
            Just(Unverified),
            Just(Unsupported),
        ]
    }

    proptest! {
        /// Any missing or unsuccessful required member keeps the profile
        /// from passing: it passes exactly when the selection check and
        /// every case of every row passed and no row is empty.
        #[test]
        fn any_missing_or_unsuccessful_member_fails_the_profile(
            selection in case_status(),
            rows in prop::collection::vec(prop::collection::vec(case_status(), 0..5), 0..8),
        ) {
            let statuses: Vec<RowStatus> = rows.iter().map(|r| row_status(r)).collect();
            let oracle = selection == Passed
                && rows.iter().all(|r| !r.is_empty() && r.iter().all(|c| *c == Passed));
            prop_assert_eq!(profile_ok(selection, &statuses), oracle);
        }
    }

    #[test]
    fn the_table_keeps_the_release_rows_and_marks_each_empty_row_pending() {
        let ids: Vec<&str> = NATIVE_ROWS.iter().map(|r| r.id).collect();
        assert_eq!(
            ids,
            [
                "ADM-01",
                "ADM-02",
                "OBJ-01",
                "OBJ-02",
                "OBJ-03-inherited-descriptors",
                "NET-03-filter",
                "NET-03-host-unix-sockets",
                "LIFE-01",
                "LIFE-02-memory-tasks",
                "WORKLOAD-bones-offline",
            ]
        );
        for row in NATIVE_ROWS {
            assert_eq!(row.cases.is_empty(), row.pending.is_some(), "{}", row.id);
            assert!(!row.cases.contains(&SELECTION_CHECK), "{}", row.id);
        }
        assert_eq!(Profile::Native.rows().len(), NATIVE_ROWS.len());
    }

    /// A failed case's detail keeps its whole failure message from the
    /// panic on, however much the test printed after it, and the last
    /// lines, with the count of what was cut between (review R5 of the
    /// bn-3ngg recheck: the last 12 lines alone had cut NET-01's first
    /// failures under a plant).
    #[test]
    fn a_failed_case_keeps_its_whole_failure_message() {
        let mut body: Vec<String> = vec![
            "receiver: printed before".into(),
            "thread 't' (1) panicked at tests/hostile_qualify.rs:1:5:".into(),
            "NET-01 failed:".into(),
        ];
        body.extend((0..5).map(|i| format!("- failure {i}")));
        body.extend((0..60).map(|i| format!("stderr line {i}")));
        let d = failure_detail(&[("t".to_owned(), body)], "t");
        assert!(d.starts_with("thread 't' (1) panicked at"), "{d}");
        assert!(d.contains("\nNET-01 failed:\n"), "{d}");
        for i in 0..5 {
            assert!(d.contains(&format!("- failure {i}\n")), "{d}");
        }
        // 68 lines: 40 from the panic (indexes 1 to 40, the last stderr
        // line 32), then the last 12 (from index 56, stderr line 48).
        assert!(
            d.contains("stderr line 32\n[15 lines cut]\nstderr line 48\n"),
            "{d}"
        );
        assert!(d.ends_with("stderr line 59"), "{d}");
        assert!(!d.contains("printed before"), "{d}");
        // Short output: everything from the panic on, nothing cut.
        let short = ["a", "x panicked at y", "b"].map(String::from).to_vec();
        assert_eq!(
            failure_detail(&[("t".to_owned(), short)], "t"),
            "x panicked at y\nb"
        );
        // No panic line: the last 12 lines.
        let plain: Vec<String> = (0..20).map(|i| format!("l{i}")).collect();
        let want: Vec<String> = (8..20).map(|i| format!("l{i}")).collect();
        assert_eq!(
            failure_detail(&[("t".to_owned(), plain)], "t"),
            want.join("\n")
        );
        assert_eq!(failure_detail(&[], "t"), "failed");
    }

    /// The environment-overrides advice names what the tests ran with,
    /// but says of `PLAYPEN_PASTA` in the hostile-preview profile that its
    /// runs replaced it (review R6 of the bn-3ngg recheck). The suite's
    /// `run` sets it for every run it starts; its other two `playpen run`
    /// calls take a plant the release refuses, or an unknown one, and
    /// start nothing.
    #[test]
    fn the_overrides_advice_says_the_hostile_runs_replace_pasta() {
        const SOURCE: &str = include_str!("../../tests/hostile_qualify.rs");
        assert_eq!(
            SOURCE
                .matches(r#".env("PLAYPEN_PASTA", pasta_wrapper(dir))"#)
                .count(),
            1
        );
        let advise = |profile, env: Value| {
            let mut a = Vec::new();
            driver_advice(profile, &json!({ "environment": env }), &mut a);
            assert_eq!(a.len(), 1, "{a:?}");
            assert_eq!(a[0]["type"], "environment-overrides");
            a[0]["message"].as_str().unwrap_or_default().to_owned()
        };
        let both = json!({"PLAYPEN_NFT": "/opt/nft", "PLAYPEN_PASTA": "/tmp/pasta"});
        let m = advise(Profile::HostilePreview, both.clone());
        assert!(
            m.starts_with("the tests ran with the caller's PLAYPEN_NFT=/opt/nft: the result holds"),
            "{m}"
        );
        assert!(
            m.contains("; the caller's PLAYPEN_PASTA=/tmp/pasta was recorded, but every hostile run of this profile replaced it"),
            "{m}"
        );
        let m = advise(
            Profile::HostilePreview,
            json!({"PLAYPEN_PASTA": "/tmp/pasta"}),
        );
        assert!(
            m.starts_with("the caller's PLAYPEN_PASTA=/tmp/pasta was recorded"),
            "{m}"
        );
        assert!(!m.contains("ran with"), "{m}");
        let m = advise(Profile::Native, both);
        assert!(
            m.starts_with(
                "the tests ran with the caller's PLAYPEN_NFT=/opt/nft, PLAYPEN_PASTA=/tmp/pasta: the result holds"
            ),
            "{m}"
        );
        assert!(!m.contains("replaced"), "{m}");
    }

    /// Every `PLAYPEN_*` variable of the caller, and nothing else, is what
    /// the report records as the tests' environment (Mythos F9).
    #[test]
    fn the_report_records_every_playpen_variable_of_the_caller() {
        let vars = [
            ("PLAYPEN_NFT", "/opt/other/nft"),
            ("PATH", "/usr/bin"),
            ("PLAYPEN_PASTA", "/tmp/pasta"),
            ("XPLAYPEN_NFT", "x"),
            ("PLAYPEN_NEWUIDMAP", "/tmp/newuidmap"),
        ]
        .map(|(n, v)| (n.into(), v.into()));
        let got = super::playpen_environment(vars);
        let want: Vec<(&str, &str)> = vec![
            ("PLAYPEN_NEWUIDMAP", "/tmp/newuidmap"),
            ("PLAYPEN_NFT", "/opt/other/nft"),
            ("PLAYPEN_PASTA", "/tmp/pasta"),
        ];
        assert_eq!(
            got.iter()
                .map(|(n, v)| (n.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
            want
        );
    }

    /// Two qualify runs never use one build cache at once (Mythos F3): a
    /// second run's lock on the same build directory waits, and says so,
    /// until the first run's is dropped.
    #[test]
    fn a_second_run_waits_for_the_build_cache_lock() {
        use std::sync::mpsc;
        let build = std::env::temp_dir().join(format!(
            "playpen-qualify-lock-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let first = BuildLock::acquire_with(&build, || panic!("the first run waited"))
            .unwrap_or_else(|r| panic!("the first lock: {}", r.why));
        let (tx, rx) = mpsc::channel();
        let waiting = tx.clone();
        let second_build = build.clone();
        let second = std::thread::spawn(move || {
            let lock = BuildLock::acquire_with(&second_build, move || {
                waiting.send("waiting").expect("send");
            })
            .unwrap_or_else(|r| panic!("the second lock: {}", r.why));
            tx.send("held").expect("send");
            drop(lock);
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok("waiting"));
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the second run took the lock while the first held it"
        );
        drop(first);
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok("held"));
        second.join().expect("the second run");
        let _ = std::fs::remove_dir_all(&build);
    }

    /// The hostile-preview table: its rows, each case a test of
    /// `tests/hostile_qualify.rs`, and every row but the host check with a
    /// plant case, which passes only when the row's checks catch its fault.
    #[test]
    fn the_hostile_table_names_its_tests_and_every_row_has_a_plant() {
        const SOURCE: &str = include_str!("../../tests/hostile_qualify.rs");
        let ids: Vec<&str> = HOSTILE_ROWS.iter().map(|r| r.id).collect();
        assert_eq!(
            ids,
            [
                "HOST-kvm",
                "NET-01-ipv4",
                "NET-05",
                "VM-03",
                "VM-04",
                "VM-05",
                "S16-jail-teardown",
                "S16-receiver-bounds",
                "WORKLOAD-python",
                "PLANTS-refused",
            ]
        );
        let check = Profile::HostilePreview.selection();
        let mut named = vec![check.test];
        for row in HOSTILE_ROWS {
            assert!(!row.cases.is_empty(), "{}", row.id);
            assert!(row.pending.is_none(), "{}", row.id);
            assert!(!row.cases.contains(&check), "{}", row.id);
            assert!(
                row.id == "HOST-kvm" || row.cases.iter().any(|c| c.test.contains("_plant_")),
                "{} has no plant",
                row.id
            );
            for case in row.cases {
                assert_eq!(case.suite, super::HOSTILE, "{}", case.test);
                assert!(!named.contains(&case.test), "{} twice", case.test);
                named.push(case.test);
            }
        }
        // Every test of the suite is in the table, and every case is a
        // test of the suite.
        let mut tests: Vec<&str> = SOURCE
            .split("#[test]\n")
            .skip(1)
            .filter_map(|t| t.strip_prefix("fn ")?.split('(').next())
            .collect();
        tests.sort_unstable();
        named.sort_unstable();
        assert_eq!(tests, named);
        assert_eq!(Profile::HostilePreview.test_threads(), 1);
        assert_eq!(Profile::Native.test_threads(), super::TEST_THREADS);
        let listed = row_descriptor(&HOSTILE_ROWS[1]);
        let needs: Vec<&str> = listed["prerequisites"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(needs.iter().any(|n| n.contains("/dev/kvm")), "{needs:?}");
        assert!(!needs.iter().any(|n| n.contains("Landlock")), "{needs:?}");
    }

    #[test]
    fn a_listed_row_is_the_row_a_run_reports() {
        // run puts row_descriptor's fields in each row it reports, beside
        // its result; the list prints row_descriptor alone.
        for row in NATIVE_ROWS {
            let listed = row_descriptor(row);
            assert_eq!(listed["required"], true);
            assert_eq!(
                listed["implementation"],
                if row.cases.is_empty() {
                    "not_implemented"
                } else {
                    "implemented"
                }
            );
            assert_eq!(
                listed["cases"].as_array().map(Vec::len),
                Some(row.cases.len())
            );
        }
    }

    const NAMES: &[&str] = &["one", "two"];

    fn statuses(success: bool, stdout: &str, stderr: &str) -> Vec<CaseStatus> {
        let exit = if success {
            Ok(())
        } else {
            Err("cargo exited 101".to_owned())
        };
        classify(&exit, stdout, stderr, NAMES)
            .into_iter()
            .map(|(s, _)| s)
            .collect()
    }

    #[test]
    fn cargo_test_output_maps_to_each_case() {
        let both_ok = "running 2 tests\ntest one ... ok\ntest two ... ok\n\nsuccesses:\n\nsuccesses:\n    one\n    two\n\ntest result: ok. 2 passed; 0 failed\n";
        assert_eq!(statuses(true, both_ok, ""), [Passed, Passed]);

        let one_skipped = "running 2 tests\ntest one ... ok\ntest two ... ok\n\nsuccesses:\n\n---- one stdout ----\nSKIPPED: nft is not installed\n\n\nsuccesses:\n    one\n    two\n\ntest result: ok. 2 passed\n";
        let got = classify(&Ok(()), one_skipped, "", NAMES);
        assert_eq!(got[0].0, Skipped);
        assert_eq!(got[0].1, "SKIPPED: nft is not installed");
        assert_eq!(got[1].0, Passed);

        let unattributed =
            "running 2 tests\nSKIPPED: from somewhere\ntest one ... ok\ntest two ... ok\n";
        assert_eq!(statuses(true, unattributed, ""), [Skipped, Skipped]);

        let ignored = "running 2 tests\ntest one ... ignored, slow\ntest two ... ok\n\ntest result: ok. 1 passed\n";
        assert_eq!(statuses(true, ignored, ""), [Ignored, Passed]);

        let none = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 74 filtered out\n";
        assert_eq!(statuses(true, none, ""), [NotRun, NotRun]);

        let partial = "running 1 test\ntest one ... ok\n\ntest result: ok. 1 passed\n";
        assert_eq!(statuses(true, partial, ""), [Passed, NotRun]);

        let failed = "running 2 tests\ntest one ... FAILED\ntest two ... ok\n\nfailures:\n\n---- one stdout ----\nthread 'one' panicked at x\nboom\n\nfailures:\n    one\n\ntest result: FAILED. 1 passed; 1 failed\n";
        let got = classify(
            &Err("cargo exited 101".into()),
            failed,
            "error: test failed",
            NAMES,
        );
        assert_eq!(got[0].0, Failed);
        assert!(got[0].1.contains("boom"), "{}", got[0].1);
        // An ok case of a run that failed does not pass either.
        assert_eq!(got[1].0, Failed);
        assert_eq!(got[1].1, "cargo exited 101 after reporting ok");

        // Every case reported ok, then cargo failed or was killed, or the
        // harness never printed its final line.
        for exit in ["cargo exited 1", "cargo was killed by signal 9 (SIGKILL)"] {
            let got = classify(&Err(exit.into()), both_ok, "", NAMES);
            assert_eq!(got[0], (Failed, format!("{exit} after reporting ok")));
        }
        let unfinished = "running 2 tests\ntest one ... ok\ntest two ... ok\n";
        assert_eq!(statuses(true, unfinished, ""), [Failed, Failed]);

        // A failure that printed SKIPPED first stays failed.
        let skip_then_fail = "running 1 test\ntest one ... FAILED\n\nfailures:\n\n---- one stdout ----\nSKIPPED: later\npanicked\n\nfailures:\n    one\n";
        assert_eq!(statuses(false, skip_then_fail, "")[0], Failed);

        let no_build = statuses(false, "", "error[E0425]: cannot find value");
        assert_eq!(no_build, [Failed, Failed]);
        let no_target = statuses(false, "", "error: no test target named `native`");
        assert_eq!(no_target, [Unsupported, Unsupported]);
    }

    #[test]
    fn a_signal_is_named() {
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(
            super::exit_of(std::process::ExitStatus::from_raw(9)),
            Err("cargo was killed by signal 9 (SIGKILL)".into())
        );
        assert_eq!(
            super::exit_of(std::process::ExitStatus::from_raw(1 << 8)),
            Err("cargo exited 1".into())
        );
        assert_eq!(
            super::exit_of(std::process::ExitStatus::from_raw(0)),
            Ok(())
        );
    }

    #[test]
    fn the_selection_check_must_have_seen_the_executable_under_test() {
        let check = |status, detail: &str| CaseResult {
            suite: "native",
            test: "selection",
            status,
            detail: detail.to_owned(),
        };
        let exe = Path::new("/usr/local/bin/playpen");
        let both =
            "passed: playpen that ran: /usr/local/bin/playpen\nplaypen inode that ran: 2049:77";
        assert_eq!(
            confirm_selection(check(Passed, both), exe, "2049:77").status,
            Passed
        );
        for detail in [
            "passed: playpen that ran: /home/u/target/debug/playpen\nplaypen inode that ran: 2049:77",
            // The same path, another file there.
            "passed: playpen that ran: /usr/local/bin/playpen\nplaypen inode that ran: 2049:78",
            "passed: playpen that ran: /usr/local/bin/playpen",
            "passed",
        ] {
            let other = confirm_selection(check(Passed, detail), exe, "2049:77");
            assert_eq!(other.status, Failed, "{detail}");
        }
        assert_eq!(
            confirm_selection(check(Skipped, "SKIPPED: x"), exe, "2049:77").status,
            Skipped
        );
    }

    #[test]
    fn a_name_that_prefixes_another_is_not_taken_for_it() {
        let out = "running 1 test\ntest one_more ... ok\n";
        assert_eq!(statuses(true, out, "")[0], NotRun);
    }

    /// The test profile is asked for only where the restriction is on and
    /// qualify runs under `playpen` alone; there, it not being loaded is a
    /// missing prerequisite that names it (bn-3r94).
    #[test]
    fn the_test_profile_is_needed_only_under_playpen_where_userns_is_restricted() {
        let never = || -> std::io::Result<()> { panic!("probed with the list readable") };
        let loaded = "playpen-qualify (enforce)\nplaypen//command (enforce)\nplaypen (enforce)\n";
        let absent = "playpen//command (enforce)\nplaypen (enforce)\nplaypen-qualify-x (enforce)\n";
        let got = test_label(Some("1\n"), Some("playpen (enforce)\n"), Ok(loaded), never);
        assert_eq!(got.label, TestLabel::TestProfile);
        assert_eq!(got.report["test_profile_state"], "loaded");
        assert_eq!(got.report["label"], "playpen");
        let got = test_label(Some("1\n"), Some("playpen (enforce)\n"), Ok(absent), never);
        let TestLabel::Missing(why) = &got.label else {
            panic!("{:?}", got.label)
        };
        assert!(
            why.starts_with(
                "missing prerequisite: the AppArmor test profile playpen-qualify is not loaded"
            ),
            "{why}"
        );
        assert!(why.contains("apparmor/playpen-qualify"), "{why}");
        assert_eq!(got.report["test_profile_state"], "not loaded");
        // Unreadable list: the request decides.
        let unread = || Err("Permission denied (os error 13)".to_owned());
        let got = test_label(Some("1"), Some("playpen (enforce)"), unread(), || Ok(()));
        assert_eq!(got.label, TestLabel::TestProfile);
        let errno = |n| move || Err(std::io::Error::from_raw_os_error(n));
        let got = test_label(
            Some("1"),
            Some("playpen (enforce)"),
            unread(),
            errno(libc::ENOENT),
        );
        let TestLabel::Missing(why) = &got.label else {
            panic!("{:?}", got.label)
        };
        assert!(why.contains("playpen-qualify is not loaded"), "{why}");
        let got = test_label(
            Some("1"),
            Some("playpen (enforce)"),
            unread(),
            errno(libc::EACCES),
        );
        let TestLabel::Missing(why) = &got.label else {
            panic!("{:?}", got.label)
        };
        assert!(
            why.contains("AppArmor refused the request for the test profile playpen-qualify"),
            "{why}"
        );
        // Not needed: restriction off, unknown, or another label (a run's
        // command, unconfined, a stack).
        for (restrict, label) in [
            (Some("0\n"), Some("playpen (enforce)\n")),
            (None, Some("playpen (enforce)\n")),
            (Some("1\n"), Some("unconfined\n")),
            (Some("1\n"), Some("playpen//&playpen//command (enforce)\n")),
            (Some("1\n"), None),
        ] {
            let got = test_label(restrict, label, Ok(absent), never);
            assert_eq!(got.label, TestLabel::AsIs, "{restrict:?} {label:?}");
            assert_eq!(got.report["test_profile_state"], "not needed");
        }
    }
}
