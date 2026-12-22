//! `playpen run --profile observed-native` against the installed observer
//! service (bn-1szh; docs/sandbox-plan.md 14.17, 19.2 ADM-01, ADM-02,
//! EVD-02). Run as root in a disposable KVM guest booted with `bpf` in its
//! LSM list: `tests/guest/run.sh guest_observed`.
//!
//! The service (`playpen observer serve`, the debug binary) runs under
//! UID 990 in a cgroup of its own; the operator is UID 1000 (`op`). Each
//! case starts its own service, as root, and runs the launcher as the
//! operator, rootless, with no capability. The guest gives the operator
//! what a host's login gives it, made by the test as root before the
//! first case ([`host`]):
//!
//! - an `/etc/passwd` naming `op` and a subordinate range for it (staged),
//!   and copies of `newuidmap` and `newgidmap` with their file capabilities;
//! - the netfilter modules `native`'s ruleset needs, loaded;
//! - `/run/user/1000` and a process of UID 1000 in the user manager's
//!   cgroup, which `native` checks before it takes a subordinate ID;
//! - a cgroup delegated to the operator (`/sys/fs/cgroup/obs-op`, its
//!   directory and `cgroup.procs`, `cgroup.subtree_control` and
//!   `cgroup.threads` the operator's), into which the test moves each
//!   launcher before it runs: the launcher makes the run's cgroup there,
//!   from outside the run. On a real host the user manager's transient
//!   scope (`Delegate=yes`) is that cgroup instead.
//!
//! The cases: the positive run (`sh -c 'echo hi > out; echo held'`, its
//! standard output a regular file the launcher holds), whose verdict the
//! service writes from the journal and the report carries; nothing of
//! the command before the service answers `ENROLL` (ADM-02, with
//! `PLAYPEN_TEST_STOP_BEFORE_ENROLL`); the refusals before release (no
//! service, a listener under the operator's UID, a service with fewer LSM
//! programs attached than the sensor has, no `bpf` in the LSM list); a
//! stalled `--events-fd` and an unwritable report leaving the verdict as
//! the journal makes it (EVD-02); and an enrolled task refused `mkdir` and
//! `open` in its own run cgroup, which the service registered with the
//! guard before it answered (comment 2 of bn-1szh).
//!
//! The trust anchors (review th-27gcfn, plan 14.17): refusals before
//! release for the reviewer's attack (an operator-written configuration
//! and a listener under a subordinate UID answering with a whole
//! sensor), a writable directory above the configuration, a symbolic
//! link in its path, a service UID that is the command's or in the
//! operator's subordinate range, an `/etc/subuid` line of the operator's
//! that does not parse (bn-etm4), and a socket root did not make listen;
//! and a verdict replaced by a symbolic link, which is not read
//! (`PLAYPEN_TEST_STOP_BEFORE_VERDICT`). The stand-in service binds the
//! shared socket in a tree the test makes as the installed service would.
//!
//! The stop (bn-3aka): `SIGTERM` to a service with a run open, one of whose
//! tasks the test moved out of the run's cgroup, ends every task of the
//! run, the moved one too; the service exits 0, the run's verdict reads
//! incomplete (`stopped`), and the launcher's report names the stop as its
//! stop reason. Since bn-g5qr the released sensor records that move, a
//! departure the live response ends first (below), so the stop's case
//! runs the service with a sensor that records no move
//! (`--planted-service nomove`): the task is then outside the cgroup
//! unseen, and only the stop can end it. The same check against a planted
//! service that also does not respond at a stop (`nostop-nomove`) finds
//! the tasks alive.
//!
//! A departure (bn-g5qr): the test, a task outside every run, moves one of
//! a run's tasks out of the run's cgroup. The released service records the
//! move as the run task's departure, a `cgroup.stay` violation, responds,
//! and ends every task of the run by origin, the moved one too; the
//! verdict is violated by that one finding and lists the move, its mover
//! outside. A write of a run task's PID into the run's own `cgroup.procs`
//! (a move the kernel raises without moving anything) is a stay: the
//! service grants each run its own cgroup, so nothing responds and the
//! run reads clean.
//!
//! Review S5 of bn-3aka: a run its violation's response ended, whose root
//! the test moved out of the run's cgroup and whose signals are forced to
//! fail from that response for 15 s (`vsurvive`), keeps a stopped service
//! up past its 5 s settle, is killed by the stop's retry once the signals
//! work, and its verdict has its findings and no reason of the stop's; the
//! service then exits 0. Since bn-g5qr the violation that starts the
//! response is the test's move of the root (its departure), and the
//! root's forbidden write is a second finding.
//!
//! Review th-i1k8ul: a stop whose drain of the ring timed out (forced,
//! `nodrain`) ends an enrolled run with the unjudged stop record, and the
//! run reads incomplete for it (`stopped-unjudged`) as well as for the
//! stop; with a violation queued at the stop it reads violated, by its own
//! response or with both reasons and the finding, never `stopped` only. The planted service that so timed out writes the plain
//! record (`unmarked`) and fails the check. The drain's timeout is forced
//! in the service's procedure: green does not prove the drain can time out
//! on a real ring, only what follows when it does.
//!
//! bn-1wy5: the sensor writes a record when a socket that held a
//! connection's serial, or a Unix socket a run task created, is destroyed,
//! so the live detector's table and the judge's creation budget hold live
//! sockets. Runs that make and close 34,000 socket pairs (68,000 sockets,
//! past the creation budget) or 34,000 loopback TCP connections (68,000
//! serials, past the detector's table), with a TCP connection and a pair
//! made first and sent on last, read clean and are never ended; a run of
//! 200,000 of each is never ended and never reads incomplete for the
//! budget. The same run under this binary as a planted service whose
//! sensor writes no release (`--planted-service norelease`) is ended as
//! bn-1yt3's eviction ends a run (`unjudged reason=evicted`), never read
//! clean. The cases of bn-1yt3's eviction (`stale_connection`,
//! `many_connections`) run on that planted service, since releases now
//! keep their tables small.
//!
//! bn-31ov (review O1 of bn-1wy5): a run of this binary's `--net mptcp`
//! mode under the profile's filter is refused an MPTCP socket and
//! `TCP_ULP` with `EPERM`, and its plain TCP send beside them is recorded
//! once and reads clean.
//!
//! bn-sfo4 (bn-31ov's review F1): an MPTCP socket the test made outside the
//! run, connected to its own listener and passed with `SCM_RIGHTS` over the
//! Unix socket that is the command's standard input (`playpen run` refuses
//! a TCP socket there, not a Unix one), which the helper receives and
//! writes on (`--net stdin-fd`): the filter never sees its `socket()`, and
//! no hooked function its send.
//! The service's sensor checks every send (`lsm/socket_sendmsg`), and the
//! run reads incomplete, `unhooked-send-mptcp`, while the listener got
//! every byte. The planted service whose sensor has no such check
//! (`--planted-service nobackstop`) reads the same run clean.
//!
//! bn-1zpi: a tun descriptor (its interface made by the test) given to
//! `playpen run` as a standard stream is refused under every profile, by
//! any path, dup or `O_PATH`, with `/sys/dev` hidden, and no packet reaches
//! the interface; a misc device no driver registered is refused (fail
//! closed); `/dev/null` runs. The staged packet modules let the case check
//! every name `src/packet_device.rs` refuses by against the running kernel.
//!
//! The service must start single-threaded and the parties are forked, so
//! this target has no libtest harness, as `guest_admission`.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use playpen::observer::admission::{self, EnrollFds, Reply};
use playpen::observer::collect::{self, K_SK_RELEASE, R_PERMITTED, SensorRecord};
use playpen::observer::journal::{self, Kind, RunId};
use playpen::observer::judge;
use playpen::observer::load::PIN_DIR;
use playpen::observer::policy::{self, PolicyDoc};
use playpen::observer::respond::{self, Forcing, OnStop, Procedure};

/// The test LSM that refuses one UID's writes to `cgroup.freeze` and
/// `cgroup.kill` (build/sensor.rs).
static REFUSE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/refuse_cgroup_write.bpf.o"));

/// The sensor that writes no socket release (`SENSOR_PLANT_NO_RELEASE`,
/// build/sensor.rs; bn-1wy5): the planted service `norelease` loads it.
static NO_RELEASE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_release.bpf.o"));

/// The sensor whose check of each send writes nothing
/// (`SENSOR_PLANT_NO_BACKSTOP`, build/sensor.rs; bn-sfo4): the planted
/// service `nobackstop` loads it.
static NO_BACKSTOP_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_backstop.bpf.o"));

/// The sensor that writes no cgroup move record
/// (`SENSOR_PLANT_NO_CGROUP_ATTACH`, build/sensor.rs; bn-g5qr): the
/// planted services `nomove` and `nostop-nomove` load it, so that the stop
/// cases' move of a task out of its run's cgroup goes unseen and only the
/// stop can end that task.
static NO_MOVE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_cgroup_attach.bpf.o"));

/// The sensor whose helper threads' calls get no `vfs_write` session, as
/// when the tracer skips a task with no return stack
/// (`SENSOR_TEST_HELPER_NO_SESSION`, build/sensor.rs; review th-3jwom3 of
/// bn-285i): the planted service `helpernosession` loads it.
static HELPER_NO_SESSION_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_helper_no_session.bpf.o"));

const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");
const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR: u32 = 1000;
/// The first of the operator's subordinate UIDs, as the attacker's.
const ATTACKER: u32 = 100_000;
/// `K_VFS_WRITE`.
const K_VFS_WRITE: u16 = 1;
/// The operator's delegated cgroup.
const OP_CGROUP: &str = "/sys/fs/cgroup/obs-op";
/// The services' cgroup.
const SVC_CGROUP: &str = "/sys/fs/cgroup/obs-svc";
/// Where the test keeps the copies and files it makes.
const OBS: &str = "/run/obs";

type Case = fn();

#[path = "guest_observed/run_stuck.rs"]
mod run_stuck;
#[path = "guest_observed/setup_stuck.rs"]
mod setup_stuck;
#[path = "guest_observed/start_stuck.rs"]
mod start_stuck;
/// The cases, by name.
#[path = "guest_observed/teardown.rs"]
mod teardown;

const CASES: [(&str, Case); 99] = [
    (
        "a_launcher_s_exited_threads_and_processes_never_block_its_run_s_controllers",
        vacated_setup,
    ),
    (
        "the_launcher_leaves_its_delegated_cgroup_before_it_starts_anything_and_puts_it_back",
        early_move,
    ),
    (
        "observed_native_runs_clean_and_its_journal_holds_the_write",
        positive,
    ),
    (
        "adm02_nothing_of_the_command_runs_before_the_enroll_reply",
        sentinel,
    ),
    ("refused_before_release_without_a_service", no_service),
    (
        "refused_before_release_with_a_service_under_the_operators_uid",
        operator_uid_service,
    ),
    (
        "refused_before_release_when_a_guard_program_is_not_attached",
        short_guard,
    ),
    (
        "refused_before_release_without_bpf_in_the_lsm_list",
        no_bpf_lsm,
    ),
    (
        "evd02_a_stalled_event_reader_or_unwritable_report_leaves_the_verdict",
        evd02,
    ),
    (
        "an_enrolled_task_cannot_open_or_make_anything_in_its_run_cgroup",
        cgroup_guarded,
    ),
    (
        "refused_before_release_with_an_operator_written_config_and_a_subordinate_listener",
        attack,
    ),
    (
        "refused_before_release_when_a_directory_above_the_config_is_writable",
        writable_parent,
    ),
    (
        "refused_before_release_with_a_symbolic_link_in_the_config_path",
        linked_config,
    ),
    (
        "refused_before_release_when_the_service_uid_is_the_workloads",
        workload_uid,
    ),
    (
        "refused_before_release_when_the_service_uid_is_a_subordinate_id",
        subordinate_uid,
    ),
    (
        "refused_before_release_when_a_subuid_line_of_the_operators_does_not_parse",
        malformed_subuid,
    ),
    (
        "refused_before_release_when_root_did_not_make_the_socket_listen",
        unprivileged_listener,
    ),
    (
        "a_verdict_replaced_by_a_symbolic_link_is_not_read",
        linked_verdict,
    ),
    (
        "a_violation_is_answered_by_a_freeze_and_a_kill_by_origin_in_the_report",
        violation_response,
    ),
    (
        "a_cgroup_write_the_kernel_refuses_the_service_is_the_launchers",
        launcher_fallback,
    ),
    (
        "a_violation_after_the_journal_is_full_is_still_journaled_and_answered",
        full_journal_violation,
    ),
    (
        "a_cgroup_the_root_is_not_in_is_refused_at_enrollment",
        decoy_cgroup,
    ),
    (
        "a_run_past_the_live_detectors_connection_table_keeps_the_service_bounded_and_runs_on",
        many_connections,
    ),
    (
        "a_run_of_100000_connected_datagrams_runs_to_its_end",
        many_datagrams_connected,
    ),
    (
        "a_run_of_100000_socket_pair_datagrams_runs_to_its_end",
        many_datagrams_pair,
    ),
    (
        "a_run_of_50000_loopback_tcp_connections_runs_to_its_end",
        many_tcp_connections,
    ),
    (
        "a_send_on_a_connection_the_detector_evicted_ends_the_run",
        stale_connection,
    ),
    (
        "a_run_of_34000_socket_pairs_closed_stays_within_the_creation_budget_and_reads_clean",
        churn_pairs,
    ),
    (
        "a_run_of_34000_tcp_connections_closed_judges_its_silent_connection_and_reads_clean",
        churn_tcp,
    ),
    (
        "a_run_of_200000_tcp_connections_and_200000_socket_pairs_is_never_ended",
        churn_both,
    ),
    (
        "with_socket_releases_dropped_the_same_run_is_ended_by_eviction_never_clean",
        churn_no_release,
    ),
    (
        "sends_racing_closes_are_never_recorded_after_their_release_and_each_socket_is_released",
        race_order,
    ),
    (
        "a_lost_runs_pid_namespace_is_emptied_by_the_next_services_recovery",
        lost_run_recovered,
    ),
    (
        "an_observed_run_with_no_boundary_to_record_is_refused_before_release",
        no_boundary,
    ),
    (
        "a_lost_runs_registration_that_did_not_read_is_used_by_a_later_recovery",
        lost_run_unread_registration,
    ),
    (
        "a_root_another_operator_sends_that_is_refused_leaves_an_open_run_clean",
        refused_root_of_another_operator,
    ),
    (
        "a_stop_ends_every_task_of_its_runs_and_they_read_incomplete",
        stop_ends_runs,
    ),
    (
        "a_run_its_violation_ended_is_not_ended_again_by_a_stop",
        stop_after_violation,
    ),
    (
        "a_departure_made_from_outside_the_run_is_responded_to_by_origin",
        departure_responded,
    ),
    (
        "a_move_into_the_runs_own_cgroup_is_a_stay_and_the_run_reads_clean",
        stay_in_own_cgroup,
    ),
    (
        "a_task_that_outlives_a_violations_response_keeps_a_stopped_service_up_until_it_ends",
        stop_after_violation_survivor,
    ),
    (
        "a_stop_whose_drain_timed_out_never_leaves_a_run_reading_stopped_only",
        stop_undrained,
    ),
    (
        "an_mptcp_socket_and_tcp_ulp_are_refused_and_a_tcp_send_beside_them_is_recorded",
        mptcp_refused,
    ),
    (
        "an_mptcp_socket_given_as_standard_input_reads_incomplete_and_clean_without_the_backstop",
        mptcp_handed_in,
    ),
    (
        "a_packet_device_as_a_standard_stream_is_refused_under_every_profile",
        packet_stream,
    ),
    (
        "maps_the_runs_own_objects_and_libraries_map_and_it_reads_clean",
        maps_own_case,
    ),
    (
        "maps_an_outside_file_shm_object_or_memfd_is_never_mapped_shared_and_writable",
        maps_outside_case,
    ),
    (
        "maps_a_secret_received_with_scm_rights_is_never_mapped_and_its_read_is_journaled",
        maps_secret_case,
    ),
    (
        "maps_a_secret_inherited_from_before_enrollment_is_never_mapped_readable",
        maps_inherited_case,
    ),
    (
        "maps_the_hosts_shared_memory_is_never_attached_or_made_writable_by_an_enrolled_root",
        maps_host_shared_case,
    ),
    (
        "maps_a_device_granted_to_read_is_never_mapped_writable_even_private",
        maps_device_case,
    ),
    (
        "maps_no_task_of_a_policy_run_maps_before_its_policy_is_installed",
        maps_policy_window_case,
    ),
    (
        "maps_a_policy_runs_userfaultfd_and_io_uring_are_refused_by_the_sensor",
        maps_anon_refused_case,
    ),
    (
        "memfd_a_runs_own_memfd_written_truncated_and_allocated_reads_clean",
        memfd_own_case,
    ),
    (
        "memfd_handed_in_and_written_reads_violated",
        memfd_handed_in_case,
    ),
    (
        "memfd_another_runs_memfd_written_reads_violated_while_it_lives_and_after_it_closed",
        memfd_between_runs_case,
    ),
    (
        "memfd_a_run_of_70000_memfds_closed_stays_within_the_creation_budget_and_reads_clean",
        memfd_churn_case,
    ),
    (
        "memfd_a_creation_outside_memfd_create_gets_no_record",
        memfd_gate_case,
    ),
    (
        "broker_a_spend_on_the_longest_target_is_judged_whole_and_reads_clean",
        broker_spend_case,
    ),
    (
        "broker_a_helper_write_longer_than_the_capture_leaves_every_open_run_incomplete",
        helper_unreadable_case,
    ),
    (
        "broker_a_revoked_helper_is_refused_its_next_write",
        helper_revoked_case,
    ),
    (
        "broker_a_helper_write_after_the_runs_last_task_is_the_runs",
        helper_after_root_case,
    ),
    (
        "broker_a_helper_write_no_session_records_leaves_its_run_incomplete",
        helper_no_session_case,
    ),
    (
        "broker_a_thread_made_during_registration_is_marked",
        helper_clone_race_case,
    ),
    (
        "broker_a_spend_on_btrfs_is_seen_and_revoked",
        helper_btrfs_case,
    ),
    (
        "broker_a_run_whose_broker_socket_is_on_btrfs_reaches_the_broker_and_reads_clean",
        broker_socket_btrfs_case,
    ),
    (
        "uring_an_admitted_runs_io_uring_write_reads_incomplete_however_its_ring_came",
        uring_admit_case,
    ),
    (
        "uring_an_enrolled_root_with_memory_shared_from_before_reads_incomplete",
        uring_enrolled_shared_case,
    ),
    (
        "mm_shared_a_root_whose_memory_an_outside_process_shares_is_refused",
        mm_shared_root_refused_case,
    ),
    (
        "mm_between_a_sharer_made_between_the_two_checks_is_refused",
        mm_between_case,
    ),
    (
        "uring_pending_a_request_queued_before_enrollment_reads_incomplete",
        uring_pending_case,
    ),
    (
        "aio_a_directly_enrolled_roots_kernel_aio_write_reads_incomplete_by_its_ring_alone",
        aio_enrolled_case,
    ),
    (
        "mm_window_a_thread_made_between_the_thread_check_and_the_watch_is_refused",
        mm_window_case,
    ),
    (
        "broker_the_ledger_probe_is_matched_on_tmpfs_ext4_and_btrfs",
        helper_probe_case,
    ),
    (
        "broker_a_ledger_directory_the_sensor_never_matches_reads_incomplete_never_clean",
        helper_unmatched_case,
    ),
    (
        "broker_a_run_with_no_spend_reads_clean_by_the_brokers_probe",
        broker_no_spend_case,
    ),
    (
        "broker_a_ledger_file_mounted_from_another_directory_reads_incomplete_never_clean",
        helper_bind_ledger_case,
    ),
    (
        "broker_a_short_capture_after_the_ring_wrapped_holds_no_bytes_of_another_run",
        helper_stale_tail_case,
    ),
    (
        "teardown_a_pass_broker_sigkill_cannot_end_costs_a_bounded_wait_and_a_report",
        teardown::broker_stuck_case,
    ),
    (
        "teardown_an_nft_that_does_not_answer_costs_a_bounded_wait_and_a_report",
        teardown::nft_hang_case,
    ),
    (
        "teardown_an_nft_left_running_without_a_run_cgroup_is_said_and_is_an_error",
        teardown::nft_default_profile_case,
    ),
    (
        "teardown_an_nft_that_blocks_every_live_reading_is_left_once_not_once_per_reading",
        teardown::nft_live_readings_case,
    ),
    (
        "teardown_on_drop_stop_that_can_no_longer_read_the_counters_stops_the_command",
        teardown::nft_on_drop_stop_case,
    ),
    (
        "teardown_a_listing_that_leaves_a_forked_child_in_d_counts_as_left",
        teardown::nft_forked_child_case,
    ),
    (
        "teardown_a_listing_past_its_deadline_with_an_escaped_child_in_d_counts_as_left",
        teardown::nft_escaped_child_case,
    ),
    (
        "teardown_a_ruleset_load_that_does_not_answer_refuses_the_run_in_a_bounded_time",
        teardown::nft_load_case,
    ),
    (
        "teardown_on_drop_stop_whose_every_reading_sleeps_stops_the_command",
        teardown::nft_every_reading_sleeps_case,
    ),
    (
        "teardown_a_cut_whose_nft_is_in_d_is_bounded_and_named",
        teardown::nft_cut_frozen_case,
    ),
    (
        "setup_stuck_a_newuidmap_in_d_refuses_the_run_in_a_bounded_time_and_is_named",
        setup_stuck::mapper_case,
    ),
    (
        "setup_stuck_a_pasta_in_d_refuses_the_run_in_a_bounded_time_and_is_named",
        setup_stuck::pasta_case,
    ),
    (
        "setup_stuck_a_cleanup_newgidmap_in_d_is_named_when_the_launch_stops_it",
        setup_stuck::cleanup_mapper_case,
    ),
    (
        "start_stuck_a_pasta_whose_exec_never_reads_is_refused_in_a_bounded_time_and_named",
        start_stuck::pasta_exec_case,
    ),
    (
        "start_stuck_a_pasta_on_path_whose_stat_never_answers_is_refused_in_a_bounded_time_and_named",
        start_stuck::pasta_path_case,
    ),
    (
        "start_stuck_a_newuidmap_whose_exec_never_reads_is_refused_in_a_bounded_time_and_named",
        start_stuck::mapper_exec_case,
    ),
    (
        "run_stuck_a_default_command_in_d_costs_a_bounded_wait_and_a_report",
        run_stuck::default_command_case,
    ),
    (
        "run_stuck_a_default_child_in_d_after_the_command_exits_costs_a_bounded_wait",
        run_stuck::default_child_case,
    ),
    (
        "run_stuck_an_observed_child_in_d_after_the_command_exits_costs_a_bounded_wait",
        run_stuck::observed_child_case,
    ),
    (
        "run_stuck_a_default_command_in_d_with_no_watch_on_its_first_process_costs_a_bounded_wait",
        run_stuck::default_command_unwatched_case,
    ),
    (
        "run_stuck_a_default_command_in_d_with_the_largest_watch_delay_still_costs_a_bounded_wait",
        run_stuck::default_command_unwatched_long_delay_case,
    ),
];

/// The planted services of bn-314v (see [`planted_service`]): the sensor
/// object and procedure of `name`, or `None` when it is not one of them.
fn maps_plant(name: &str) -> Option<(&'static [u8], Procedure)> {
    let late = Procedure {
        forced: Forcing {
            late_policy: LATE_POLICY,
            ..Forcing::NONE
        },
        ..Procedure::SERVICE
    };
    let uring_late = Procedure {
        forced: Forcing {
            uring_walk_late: URING_WALK_LATE,
            ..Forcing::NONE
        },
        ..Procedure::SERVICE
    };
    let mm_late = Procedure {
        forced: Forcing {
            mm_check_late: MM_CHECK_LATE,
            ..Forcing::NONE
        },
        ..Procedure::SERVICE
    };
    let shape_late = Procedure {
        forced: Forcing {
            shape_check_late: SHAPE_CHECK_LATE,
            alone_check_late: ALONE_CHECK_LATE,
            ..Forcing::NONE
        },
        ..Procedure::SERVICE
    };
    Some(match name {
        "shapelate" => (playpen::observer::load::SENSOR_OBJECT, shape_late),
        "shapelate-nothreads" => (WALK_THREADS_IGNORED_OBJECT, shape_late),
        "nomapwrite" => (NO_MAP_WRITE_OBJECT, Procedure::SERVICE),
        "nomapread" => (NO_MAP_READ_OBJECT, Procedure::SERVICE),
        "mapnone" => (MAP_NONE_ALLOWED_OBJECT, Procedure::SERVICE),
        "privateowned" => (PRIVATE_OWNED_OBJECT, Procedure::SERVICE),
        "nofailclosed" => (NO_FAIL_CLOSED_OBJECT, Procedure::SERVICE),
        "anonallowed" => (ANON_ALLOWED_OBJECT, Procedure::SERVICE),
        "nomemfdnew" => (NO_MEMFD_NEW_OBJECT, Procedure::SERVICE),
        "memfdprobe" => (MEMFD_PROBE_OBJECT, Procedure::SERVICE),
        "memfdprobe-anycall" => (MEMFD_PROBE_ANY_CALL_OBJECT, Procedure::SERVICE),
        "nouring" => (NO_IO_URING_OBJECT, Procedure::SERVICE),
        "uringlate" => (playpen::observer::load::SENSOR_OBJECT, uring_late),
        "uringlate-nounmap" => (NO_URING_UNMAP_OBJECT, uring_late),
        "noshared" => (NO_SHARED_HELD_OBJECT, Procedure::SERVICE),
        "uringlate-sharedprot" => (SHARED_PROT_OBJECT, uring_late),
        "mmsharedignored" => (MM_SHARED_IGNORED_OBJECT, Procedure::SERVICE),
        "vmsharefail" => (VMSHARE_FAIL_OBJECT, Procedure::SERVICE),
        "mmlate" => (playpen::observer::load::SENSOR_OBJECT, mm_late),
        "mmlate-nowatch" => (NO_VM_WATCH_OBJECT, mm_late),
        "nouringtask" => (NO_URING_TASK_OBJECT, Procedure::SERVICE),
        "latepolicy" => (playpen::observer::load::SENSOR_OBJECT, late),
        "latepolicy-nofailclosed" => (NO_FAIL_CLOSED_OBJECT, late),
        _ => return None,
    })
}

/// `--planted-service NAME CONFIG`: bn-3aka's planted stops, run as the
/// service; never returns.
fn planted_service(args: &[String]) -> ! {
    // bn-3aka's planted stops: the service, but it does not respond to
    // the runs it admitted when it is stopped (`nostop`), or responds
    // also to a run its violation's response has ended (`again`); and
    // the service with its stop budget spent at once (`nobudget`); the
    // service with its stop's drain timed out at once (`nodrain`), and so
    // timed out, writing the plain stop record (`unmarked`, review
    // th-i1k8ul); the service with short stop bounds and its signals
    // forced to fail for a while from its first response (`vsurvive`,
    // review S5); the service whose sensor writes no socket release
    // (`norelease`, bn-1wy5); the service whose sensor does not check
    // sends (`nobackstop`, bn-sfo4); the service whose sensor writes no
    // cgroup move (`nomove`, bn-g5qr), and that one not responding at a
    // stop (`nostop-nomove`); the services whose sensor refuses no
    // shared writable mapping (`nomapwrite`), no mapping for its file's
    // reads (`nomapread`), or lets a `PROT_NONE` mapping of an unreadable
    // file through (`mapnone`, bn-314v), or counts every `S_PRIVATE` tmpfs
    // inode as the run's (`privateowned`, review th-bhenz7 of cr-cdsjm3);
    // and, from the independent review of bn-314v, the services whose sensor
    // lets an untagged task of a policy run map (`nofailclosed`), that
    // install a run's policy 2 s after enrolling its root (`latepolicy`), both
    // (`latepolicy-nofailclosed`), or whose sensor refuses neither
    // userfaultfd nor io_uring (`anonallowed`); and the service whose sensor
    // writes no memfd creation record (`nomemfdnew`, bn-1774), and whose
    // test sensor reaches the memfd creation from `mprotect`, with the
    // `memfd_create` gate (`memfdprobe`) and without it
    // (`memfdprobe-anycall`; bn-1774's independent review, F1); and the
    // service whose sensor writes no record of a run task's io_uring use
    // (`nouring`, bn-3r89); and the services whose walk for a ring a root
    // holds comes 2 s after the run's registration, with the released
    // sensor (`uringlate`) or one that records no ring's mapping removed
    // (`uringlate-nounmap`; review th-3jtn35); and the service whose sensor
    // records no shared writable mapping a policy run held from before its
    // enrollment (`noshared`), or finds one by `VM_WRITE` with the walk held
    // back (`uringlate-sharedprot`); and the service whose walk never says a
    // root's memory is shared with a process outside it (`mmsharedignored`),
    // and the one whose walk can make no root's watch entry (`vmsharefail`);
    // the service that waits between a root's two checks of its memory
    // (`mmlate`), and the same whose sensor marks no watched root
    // (`mmlate-nowatch`); and the service whose walk does not look at a
    // root's io_uring task context (`nouringtask`).
    let mut object = playpen::observer::load::SENSOR_OBJECT;
    let mapping = args.get(1).and_then(|a| maps_plant(a));
    let procedure = match args.get(1).map(String::as_str) {
        _ if mapping.is_some() => {
            let (o, p) = mapping.expect("a mapping plant");
            object = o;
            p
        }
        Some("norelease") => {
            object = NO_RELEASE_OBJECT;
            Procedure::SERVICE
        }
        Some("nobackstop") => {
            object = NO_BACKSTOP_OBJECT;
            Procedure::SERVICE
        }
        Some("nomove") => {
            object = NO_MOVE_OBJECT;
            Procedure::SERVICE
        }
        // The same test sensor: its `slowclone` hook (review F2 of bn-285i).
        Some("helpernosession" | "helperslow") => {
            object = HELPER_NO_SESSION_OBJECT;
            Procedure::SERVICE
        }
        Some("nostop-nomove") => {
            object = NO_MOVE_OBJECT;
            Procedure {
                on_stop: OnStop::Nothing,
                ..Procedure::SERVICE
            }
        }
        Some("nostop") => Procedure {
            on_stop: OnStop::Nothing,
            ..Procedure::SERVICE
        },
        Some("again") => Procedure {
            on_stop: OnStop::Again,
            ..Procedure::SERVICE
        },
        Some("nobudget") => Procedure {
            stop_budget: Duration::ZERO,
            ..Procedure::SERVICE
        },
        Some("nodrain") => Procedure {
            forced: Forcing {
                no_drain: true,
                ..Forcing::NONE
            },
            ..Procedure::SERVICE
        },
        Some("unmarked") => Procedure {
            forced: Forcing {
                no_drain: true,
                ..Forcing::NONE
            },
            on_stop: OnStop::Unmarked,
            ..Procedure::SERVICE
        },
        Some("vsurvive") => Procedure {
            stop_budget: Duration::from_secs(2),
            stop_settle: Duration::from_secs(5),
            forced: Forcing {
                fail_signals: Duration::from_secs(VSURVIVE_FAIL),
                ..Forcing::NONE
            },
            ..Procedure::SERVICE
        },
        _ => {
            eprintln!(
                "usage: --planted-service nostop|again|nobudget|nodrain|unmarked|vsurvive|norelease|nobackstop|nomove|nostop-nomove|helpernosession|helperslow|nomapwrite|nomapread|mapnone|privateowned|nofailclosed|anonallowed|latepolicy|latepolicy-nofailclosed CONFIG"
            );
            std::process::exit(2);
        }
    };
    let Some(config) = args.get(2) else {
        eprintln!(
            "usage: --planted-service nostop|again|nobudget|nodrain|unmarked|vsurvive|norelease|nobackstop|nomove|nostop-nomove|helpernosession|helperslow|nomapwrite|nomapread|mapnone|privateowned|nofailclosed|anonallowed|latepolicy|latepolicy-nofailclosed CONFIG"
        );
        std::process::exit(2);
    };
    std::process::exit(playpen::observer::service::serve_planted_sensor(
        Path::new(config),
        &admission::Rules::SERVICE,
        procedure,
        object,
        playpen::observer::guard::RefusalCheck::Made,
    ));
}

fn main() {
    teardown::modes();
    run_stuck::modes();
    setup_stuck::modes();
    start_stuck::modes();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--planted-service") {
        planted_service(&args);
    }
    if args.first().map(String::as_str) == Some("--fake-service") {
        fake_service(&args[1..]);
        return;
    }
    if args.first().map(String::as_str) == Some("--socketpairs") {
        socketpairs(&args[1..]);
        return;
    }
    if args.first().map(String::as_str) == Some("--packet") {
        packet_mode();
    }
    if args.first().map(String::as_str) == Some("--maps") {
        maps_mode(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--memfd") {
        memfd_mode(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--spend") {
        spend_mode(&args[1..]);
    }
    if args.first().map(String::as_str) == Some("--net") {
        net(&args[1..]);
        return;
    }
    let cases = CASES;
    if args.iter().any(|a| a == "--list") {
        for (name, _) in cases {
            println!("{name}: test");
        }
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = cases
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    let filtered = cases.len() - chosen.len();
    println!("\nrunning {} tests", chosen.len());
    let in_guest = std::env::var_os("PLAYPEN_GUEST").is_some_and(|v| v == "1")
        && nix::unistd::geteuid().is_root()
        && args
            .iter()
            .any(|a| a == "--include-ignored" || a == "--ignored");
    if !in_guest {
        for (name, _) in &chosen {
            println!(
                "test {name} ... ignored, needs root in a disposable guest: tests/guest/run.sh guest_observed"
            );
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored; 0 measured; {filtered} filtered out",
            chosen.len()
        );
        return;
    }
    let host = host();
    let mut failed = 0;
    for (name, case) in &chosen {
        println!("--- {name}");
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
            }
        }
        remove_pins();
    }
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 ignored; 0 measured; {filtered} filtered out",
        if failed > 0 { "FAILED" } else { "ok" },
        chosen.len() - failed
    );
    drop(host);
    holders("/out");
    if failed > 0 {
        std::process::exit(101);
    }
}

/// How many setups [`vacated_setup`] makes vacated first.
const SETUPS: u32 = 15_000;

/// At most how many setups [`vacated_setup`] makes in place, to see its
/// first EBUSY. In a guest about 1 in 3,750 fail (24 in six runs of
/// 15,000; the first came at setups 294, 615, 8,022, 5,082 and 4,609,
/// bn-33b5 and its review), so a correct tree sees none in the cap with
/// a chance of about e^(-100000/3750) = e^-26.7, some 3 in 10^12 runs.
const CONTROL_CAP: u32 = 100_000;

/// bn-33b5: in a delegated cgroup it holds alone, a launcher does what
/// an observed-native one does before its run's group is set up (eight
/// `/proc` readers started, joined and waited for, as `slots::take`
/// does, and a process started and reaped, as its cleanup is), then sets
/// the group up ([`playpen::cgroup::setup_observed`]), in a child of its
/// own:
///
/// - vacated first ([`playpen::cgroup::vacate_delegated`], what `run`
///   does before anything else), [`SETUPS`] times: never EBUSY;
/// - in place, as before bn-33b5 (the cgroup left only at the setup),
///   until the first EBUSY, at most [`CONTROL_CAP`] times: a thread or
///   process that has exited is not gone from the cgroup until it was
///   last switched out, and enabling the run's controllers there fails
///   with EBUSY now and then. That one does shows the test can see the
///   race; none in the cap fails the case (bn-2sh2): a control that no
///   longer reproduces the race shows nothing about the vacated half.
fn vacated_setup() {
    let base = Path::new("/sys/fs/cgroup/bn-33b5");
    let _ = std::fs::create_dir(base);
    std::fs::write(base.join("cgroup.subtree_control"), "+memory +pids")
        .expect("enable memory and pids below the test's cgroup");
    let park = base.join("park");
    let _ = std::fs::create_dir(&park);
    let (r, w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe");
    // SAFETY: the child runs the setups and leaves with `_exit`.
    match unsafe { nix::unistd::fork() }.expect("fork") {
        nix::unistd::ForkResult::Child => {
            drop(r);
            let said = setups(base, &park);
            let mut w = std::fs::File::from(w);
            let _ = w.write_all(said.as_bytes());
            // SAFETY: leaves the forked child at once.
            unsafe { libc::_exit(0) };
        }
        nix::unistd::ForkResult::Parent { child } => {
            drop(w);
            let mut said = String::new();
            let _ = std::fs::File::from(r).read_to_string(&mut said);
            let _ = nix::sys::wait::waitpid(child, None);
            let _ = std::fs::remove_dir(&park);
            let _ = std::fs::remove_dir(base);
            println!("{said}");
            let count = |key: &str| -> u32 {
                said.split_whitespace()
                    .find_map(|w| w.strip_prefix(key))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("no {key} in {said:?}"))
            };
            assert_eq!(count("other_errors="), 0, "{said}");
            assert_eq!(count("vacated_busy="), 0, "{said}");
            assert!(
                count("in_place_busy=") > 0,
                "control saw no EBUSY in {} setups in place: the race is no longer reproduced, so 0 after the move shows nothing ({said})",
                count("in_place_setups=")
            );
        }
    }
}

/// The child of [`vacated_setup`]: the counts, as `KEY=N` words.
fn setups(base: &Path, park: &Path) -> String {
    let me = std::process::id().to_string();
    let limits = playpen::cgroup::Limits {
        memory_max: playpen::cgroup::DEFAULT_MEMORY_MAX,
        tasks_max: playpen::cgroup::DEFAULT_TASKS_MAX,
    };
    let (mut busy, mut made) = ([0_u32; 2], [0_u32; 2]);
    let mut other = Vec::new();
    for (k, vacate) in [false, true].into_iter().enumerate() {
        let cap = if vacate { SETUPS } else { CONTROL_CAP };
        // In place, only until the first EBUSY.
        while made[k] < cap && (vacate || busy[k] == 0) {
            made[k] += 1;
            let scope = base.join("scope");
            std::fs::create_dir(&scope).expect("mkdir scope");
            std::fs::write(scope.join("cgroup.procs"), &me).expect("into the scope");
            if vacate {
                playpen::cgroup::vacate_delegated();
            }
            let tids: Vec<i32> = (0..8)
                .map(|_| std::thread::spawn(|| nix::unistd::gettid().as_raw()))
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().expect("a reader"))
                .collect();
            for t in tids {
                while Path::new(&format!("/proc/self/task/{t}")).exists() {
                    std::thread::yield_now();
                }
            }
            // SAFETY: the child leaves at once.
            match unsafe { nix::unistd::fork() }.expect("fork") {
                nix::unistd::ForkResult::Child => unsafe { libc::_exit(0) },
                nix::unistd::ForkResult::Parent { child } => {
                    let _ = nix::sys::wait::waitpid(child, None);
                }
            }
            match playpen::cgroup::setup_observed(limits) {
                Ok(group) => drop(group.finish()),
                Err(e) if e.contains("(os error 16)") => busy[k] += 1,
                Err(e) => other.push(e),
            }
            if let Some(e) = playpen::cgroup::put_back_vacated() {
                other.push(e);
            }
            std::fs::write(park.join("cgroup.procs"), &me).expect("into the park");
            let _ = std::fs::write(scope.join("cgroup.subtree_control"), "-memory -pids");
            let end = Instant::now() + Duration::from_secs(10);
            for g in ["run", "sup", ""] {
                let dir = if g.is_empty() {
                    scope.clone()
                } else {
                    scope.join(g)
                };
                if !dir.exists() {
                    continue;
                }
                while std::fs::read_to_string(dir.join("cgroup.events"))
                    .is_ok_and(|e| e.lines().any(|l| l == "populated 1"))
                {
                    assert!(Instant::now() < end, "{} did not empty", dir.display());
                    std::thread::yield_now();
                }
                std::fs::remove_dir(&dir)
                    .unwrap_or_else(|e| panic!("rmdir {}: {e}", dir.display()));
            }
        }
    }
    other.truncate(3);
    format!(
        "in_place_setups={} in_place_busy={} vacated_setups={} vacated_busy={} other_errors={} {other:?}",
        made[0],
        busy[0],
        made[1],
        busy[1],
        other.len()
    )
}

/// Prints each process that still holds a file under `top` open or as
/// its working directory: the results disk must unmount at the end.
fn holders(top: &str) {
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return;
    };
    for p in procs.flatten() {
        let pid = p.file_name().to_string_lossy().into_owned();
        if !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let mut links: Vec<PathBuf> = vec![p.path().join("cwd")];
        if let Ok(fds) = std::fs::read_dir(p.path().join("fd")) {
            links.extend(fds.flatten().map(|f| f.path()));
        }
        for l in links {
            if let Ok(t) = std::fs::read_link(&l)
                && t.starts_with(top)
            {
                let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                show(&format!(
                    "holder: pid {pid} ({}) {} -> {}",
                    comm.trim(),
                    l.display(),
                    t.display()
                ));
            }
        }
    }
}

/// For a verdict that is not clean: where each finding's object is, by
/// its device in the mount table and a walk below each such mount.
fn explain(n: &serde_json::Value) {
    let table = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    for f in n["observer"]["lines"].as_array().into_iter().flatten() {
        let f = f.as_str().unwrap_or_default();
        let word = |k: &str| {
            f.split(' ')
                .find_map(|w| w.strip_prefix(k))
                .and_then(|v| v.parse::<u64>().ok())
        };
        let (Some(dev), Some(ino)) = (word("dev="), word("ino=")) else {
            continue;
        };
        let (major, minor) = (libc::major(dev), libc::minor(dev));
        for l in table.lines() {
            let w: Vec<&str> = l.split(' ').collect();
            if w.get(2) != Some(&format!("{major}:{minor}").as_str()) {
                continue;
            }
            show(&format!("finding dev {major}:{minor} ino {ino}: mount {l}"));
            let mut stack = vec![(PathBuf::from(w[4]), 0)];
            while let Some((d, depth)) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&d) else {
                    continue;
                };
                for e in rd.flatten() {
                    let Ok(m) = std::fs::symlink_metadata(e.path()) else {
                        continue;
                    };
                    if m.dev() != dev {
                        continue;
                    }
                    if m.ino() == ino {
                        show(&format!("finding object: {}", e.path().display()));
                    }
                    if m.is_dir() && depth < 6 {
                        stack.push((e.path(), depth + 1));
                    }
                }
            }
        }
    }
}

fn show(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn check(r: libc::c_int, what: &str) {
    assert!(r == 0, "{what}: {}", io::Error::last_os_error());
}

fn write(path: &str, text: &str) {
    std::fs::write(path, text).unwrap_or_else(|e| panic!("write {text:?} to {path}: {e}"));
}

/// Makes `path` (if missing) with `uid` as owner and group, and `mode`.
fn make_dir(path: &Path, uid: u32, mode: u32) {
    std::fs::create_dir_all(path).expect("mkdir");
    std::os::unix::fs::chown(path, Some(uid), Some(uid)).expect("chown");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The sensor's pin directory as the installed load makes it: root's,
/// mode 0700, on the BPF filesystem; removed after each case.
fn pins() {
    make_dir(Path::new(PIN_DIR), 0, 0o700);
}

fn chown(path: &str, uid: u32, gid: u32) {
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .unwrap_or_else(|e| panic!("chown {path}: {e}"));
}

// ---- the host the operator needs ----

/// What [`host`] leaves running: the user manager's stand-in.
struct Host {
    manager: Child,
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.manager.kill();
        let _ = self.manager.wait();
    }
}

/// Makes the guest a host `native` runs on for the operator (see the
/// module documentation).
fn host() -> Host {
    // The guest's /run is a tmpfs mounted with mode 1777; a host's is
    // root's, 0755, and the launcher trusts no configuration beneath a
    // directory others can write.
    std::fs::set_permissions("/run", std::fs::Permissions::from_mode(0o755)).expect("chmod /run");
    std::fs::create_dir_all(OBS).expect("mkdir /run/obs");
    std::fs::set_permissions(OBS, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    // The operator, and the service's own user, by name.
    write(
        &format!("{OBS}/passwd"),
        "root:x:0:0:root:/root:/bin/bash\nop:x:1000:1000:op:/home/op:/bin/bash\nobserver:x:990:991::/:/usr/bin/false\n",
    );
    write(
        &format!("{OBS}/group"),
        "root:x:0:\nop:x:1000:\nobserver:x:991:\n",
    );
    for f in ["passwd", "group"] {
        nix::mount::mount(
            Some(Path::new(&format!("{OBS}/{f}"))),
            Path::new(&format!("/etc/{f}")),
            None::<&str>,
            nix::mount::MsFlags::MS_BIND,
            None::<&str>,
        )
        .unwrap_or_else(|e| panic!("bind /etc/{f}: {e}"));
    }
    // newuidmap and newgidmap with their capabilities, as a distribution
    // installs them; the staged files are not root's.
    std::fs::create_dir_all(format!("{OBS}/bin")).expect("mkdir");
    for (tool, cap) in [("newuidmap", 7_u32), ("newgidmap", 6)] {
        let to = format!("{OBS}/bin/{tool}");
        std::fs::copy(format!("/usr/bin/{tool}"), &to).expect("copy the tool");
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        // struct vfs_cap_data, revision 2, effective: the capability
        // permitted and effective.
        let mut v = Vec::new();
        v.extend_from_slice(&(0x0200_0000_u32 | 1).to_le_bytes());
        v.extend_from_slice(&(1_u32 << cap).to_le_bytes());
        v.extend_from_slice(&0_u32.to_le_bytes());
        v.extend_from_slice(&0_u32.to_le_bytes());
        v.extend_from_slice(&0_u32.to_le_bytes());
        let path = std::ffi::CString::new(to).expect("path");
        // SAFETY: setxattr with a NUL-terminated path and name and a live
        // buffer of the length given.
        let r = unsafe {
            libc::setxattr(
                path.as_ptr(),
                c"security.capability".as_ptr(),
                v.as_ptr().cast(),
                v.len(),
                0,
            )
        };
        check(r, "setxattr security.capability");
    }
    // The netfilter modules, in order.
    let order = std::fs::read_to_string("/etc/guest/nf/order").expect("the module order");
    for m in order.lines() {
        let f = std::fs::File::open(format!("/etc/guest/nf/{m}.ko")).expect("a module");
        // SAFETY: finit_module on a live descriptor with an empty
        // parameter string.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        let e = io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EEXIST),
            "load {m}: {e}"
        );
    }
    // The runtime directory a login makes, and the user manager's cgroup
    // with a process of the operator's in it.
    let rt = format!("/run/user/{OPERATOR}");
    std::fs::create_dir_all(&rt).expect("mkdir /run/user/1000");
    chown(&rt, OPERATOR, OPERATOR);
    std::fs::set_permissions(&rt, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    write("/sys/fs/cgroup/cgroup.subtree_control", "+memory +pids");
    let init_scope = format!(
        "/sys/fs/cgroup/user.slice/user-{OPERATOR}.slice/user@{OPERATOR}.service/init.scope"
    );
    std::fs::create_dir_all(&init_scope).expect("the manager's cgroup");
    let procs = format!("{init_scope}/cgroup.procs");
    // SAFETY: pre_exec runs in the child before exec: a write and
    // credential calls only.
    let manager = unsafe {
        Command::new("/usr/bin/sleep")
            .arg("100000")
            .stdin(Stdio::null())
            .pre_exec(move || {
                std::fs::write(&procs, std::process::id().to_string())?;
                become_user(OPERATOR, OPERATOR)
            })
            .spawn()
    }
    .expect("the manager's stand-in");
    // The operator's delegated cgroup.
    std::fs::create_dir_all(OP_CGROUP).expect("mkdir the delegated cgroup");
    for f in [
        "",
        "/cgroup.procs",
        "/cgroup.subtree_control",
        "/cgroup.threads",
    ] {
        chown(&format!("{OP_CGROUP}{f}"), OPERATOR, OPERATOR);
    }
    std::fs::create_dir_all(SVC_CGROUP).expect("mkdir the services' cgroup");
    // A host with AppArmor runs observed-native only under the shipped
    // profile (bn-2e1v; plan 14.17): booted with it, the guest loads it.
    if apparmor() {
        load_profile();
    }
    Host { manager }
}

/// Whether the guest's LSM list holds `AppArmor`.
fn apparmor() -> bool {
    std::fs::read_to_string("/sys/kernel/security/lsm")
        .is_ok_and(|l| l.trim().split(',').any(|m| m == "apparmor"))
}

/// Loads `packaging/apparmor/playpen` (staged at /etc/guest/apparmor)
/// with `@{playpen}` the debug binary and `@{playpen_observer}` the
/// guest's service directories, as `tests/guest_tamper.rs` does.
fn load_profile() {
    let text = std::fs::read_to_string("/etc/guest/apparmor/playpen").expect("the profile");
    let from_bin = "@{playpen} = /usr/local/bin/playpen\n";
    let from_dirs = "@{playpen_observer} = /etc/playpen /var/lib/playpen /var/log/playpen /run/playpen/observer\n";
    assert!(
        text.contains(from_bin) && text.contains(from_dirs),
        "{text}"
    );
    let text = text
        .replace(from_bin, &format!("@{{playpen}} = {PLAYPEN}\n"))
        .replace(
            from_dirs,
            "@{playpen_observer} = /run/obs-* /out/obs-* /tiny/obs-*\n",
        );
    let path = format!("{OBS}/apparmor-playpen");
    std::fs::write(&path, text).expect("write the profile");
    let out = Command::new("/usr/bin/apparmor_parser")
        .args(["-r", "-W", &path])
        .output()
        .expect("apparmor_parser");
    assert!(
        out.status.success(),
        "apparmor_parser: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let loaded =
        std::fs::read_to_string("/sys/kernel/security/apparmor/profiles").expect("the profiles");
    eprintln!("apparmor profiles:\n{loaded}");
    for p in ["playpen ", "playpen//command ", "playpen//observed "] {
        assert!(
            loaded.lines().any(|l| l.starts_with(p)),
            "{p}not loaded:\n{loaded}"
        );
    }
}

/// Empties the operator's delegated cgroup of what a killed launcher left
/// (its `sup` and `run` groups and their controllers), so that the next
/// launcher holds it alone.
fn reset_op_cgroup() {
    for g in ["run", "sup"] {
        let dir = format!("{OP_CGROUP}/{g}");
        if !Path::new(&dir).exists() {
            continue;
        }
        let _ = std::fs::write(format!("{dir}/cgroup.kill"), "1");
        let end = Instant::now() + Duration::from_secs(10);
        while std::fs::read_to_string(format!("{dir}/cgroup.events"))
            .is_ok_and(|e| e.lines().any(|l| l == "populated 1"))
        {
            assert!(Instant::now() < end, "{dir} did not empty");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::fs::remove_dir(&dir).unwrap_or_else(|e| panic!("rmdir {dir}: {e}"));
    }
    let _ = std::fs::write(
        format!("{OP_CGROUP}/cgroup.subtree_control"),
        "-memory -pids",
    );
}

/// Becomes `uid` and `gid` from root, with no supplementary group.
fn become_user(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: credential calls with integer arguments.
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0
            || libc::setresgid(gid, gid, gid) != 0
            || libc::setresuid(uid, uid, uid) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

// ---- the service ----

/// One case's service paths: under `/run/obs-NAME`, `/out/obs-NAME`
/// (the journals) and `/tiny/obs-NAME` (the status log, which must be on
/// another filesystem).
struct Setup {
    dir: PathBuf,
    config: PathBuf,
    state: PathBuf,
    status: PathBuf,
    runtime: PathBuf,
}

impl Setup {
    fn new(name: &str) -> Self {
        Self::with_service(name, SERVICE_UID)
    }

    /// A setup whose configuration names `uid` as the service UID.
    fn with_service(name: &str, uid: u32) -> Self {
        let dir = PathBuf::from(format!("/run/obs-{name}"));
        std::fs::create_dir(&dir).expect("make the configuration's directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let s = Self {
            config: dir.join("observer.conf"),
            state: PathBuf::from(format!("/out/obs-{name}/state")),
            status: PathBuf::from(format!("/tiny/obs-{name}/status")),
            runtime: dir.join("rt"),
            dir,
        };
        let text = format!(
            "service_uid={uid}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            s.state.display(),
            s.status.display(),
            s.runtime.display()
        );
        std::fs::write(&s.config, text).expect("write the configuration");
        std::fs::set_permissions(&s.config, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        std::fs::create_dir(s.op()).expect("mkdir the operator's directory");
        chown(s.op().to_str().expect("path"), OPERATOR, OPERATOR);
        s
    }

    /// A directory of the operator's, for the reports the launcher writes.
    fn op(&self) -> PathBuf {
        self.dir.join("op")
    }

    fn operator_socket_of(&self, uid: u32) -> PathBuf {
        self.runtime
            .join("operator")
            .join(uid.to_string())
            .join(admission::SOCKET)
    }

    fn shared_socket(&self) -> PathBuf {
        self.runtime.join("shared").join(admission::SOCKET)
    }

    /// The service tree a stand-in needs, as the installed service makes
    /// it for service UID `uid`: the shared socket's directory and the
    /// reports directory `uid`'s, mode 0755, beneath directories of
    /// root's, mode 0755.
    fn tree(&self, uid: u32) {
        let top = self.state.parent().expect("a parent");
        for (path, owner, mode) in [
            (top.to_path_buf(), 0, 0o755),
            (self.state.clone(), 0, 0o755),
            (self.state.join("reports"), uid, 0o755),
            (self.runtime.clone(), 0, 0o755),
            (self.runtime.join("shared"), uid, 0o755),
        ] {
            make_dir(&path, owner, mode);
        }
    }

    fn status_log(&self) -> String {
        std::fs::read_to_string(self.status.join("status.log")).unwrap_or_default()
    }

    fn journal_dir(&self) -> PathBuf {
        self.state.join("journal")
    }

    fn verdict(&self, run: RunId) -> String {
        std::fs::read_to_string(admission::verdict_path(&self.state.join("reports"), run))
            .unwrap_or_else(|e| panic!("run {run}'s verdict: {e}"))
    }
}

/// A running service; killed, and its pins removed, when dropped.
struct Svc {
    child: Option<Child>,
    out: PathBuf,
    err: PathBuf,
}

impl Drop for Svc {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        remove_pins();
    }
}

fn remove_pins() {
    if let Ok(entries) = std::fs::read_dir(PIN_DIR) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = std::fs::remove_dir(PIN_DIR);
}

/// Starts the service on `s`, in its own cgroup, and waits until it is
/// ready.
fn start(s: &Setup) -> Svc {
    start_with(s, false)
}

/// In the service's child before exec: a mount namespace of its own in
/// which `fake`, a file that holds no boot ID, is bound over the kernel's
/// `boot_id`.
fn hide_boot_id(fake: &std::ffi::CStr, boot_id: &std::ffi::CStr) -> io::Result<()> {
    let ok = |r: i32| {
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    // SAFETY: unshare and mount with NUL-terminated paths, in the child.
    unsafe {
        ok(libc::unshare(libc::CLONE_NEWNS))?;
        ok(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ))?;
        ok(libc::mount(
            fake.as_ptr(),
            boot_id.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND,
            std::ptr::null(),
        ))
    }
}

/// [`start`]; with `hide_boot`, the service cannot read this boot's ID
/// ([`hide_boot_id`]; review th-q0gtf2).
fn start_with(s: &Setup, hide_boot: bool) -> Svc {
    start_as(s, hide_boot, None)
}

/// [`start_with`]; with `plant`, this binary as that planted service
/// (`--planted-service PLANT CONFIG`) instead of the debug binary's.
fn start_as(s: &Setup, hide_boot: bool, plant: Option<&str>) -> Svc {
    let out = s.dir.join("stdout");
    let err = s.dir.join("stderr");
    let procs = format!("{SVC_CGROUP}/cgroup.procs");
    let fake = s.dir.join("boot_id");
    if hide_boot {
        std::fs::write(&fake, "no boot ID\n").expect("write the fake boot ID");
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    }
    let fake = std::ffi::CString::new(fake.into_os_string().into_encoded_bytes()).expect("path");
    let boot_id = std::ffi::CString::new(respond::BootId::PATH).expect("path");
    let mut cmd = plant.map_or_else(
        || {
            let mut c = Command::new(PLAYPEN);
            c.args(["observer", "serve", "--config"]);
            c
        },
        |name| {
            let mut c = Command::new(std::env::current_exe().expect("this binary"));
            c.args(["--planted-service", name]);
            c
        },
    );
    // SAFETY: pre_exec writes one file before exec, and with `hide_boot`
    // makes a mount namespace and two mounts.
    let child = unsafe {
        cmd.arg(&s.config)
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&out).expect("stdout file"))
            .stderr(std::fs::File::create(&err).expect("stderr file"))
            .pre_exec(move || {
                std::fs::write(&procs, std::process::id().to_string())?;
                if hide_boot {
                    hide_boot_id(&fake, &boot_id)?;
                }
                Ok(())
            })
            .spawn()
    }
    .expect("spawn the service");
    let mut svc = Svc {
        child: Some(child),
        out,
        err,
    };
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let ready = std::fs::read_to_string(&svc.out)
            .is_ok_and(|o| o.lines().any(|l| l.starts_with("playpen observer: ready ")));
        if ready {
            return svc;
        }
        let c = svc.child.as_mut().expect("a child");
        if let Some(st) = c.try_wait().expect("try_wait") {
            panic!(
                "the service exited ({st}) before ready: {}",
                std::fs::read_to_string(&svc.err).unwrap_or_default()
            );
        }
        assert!(Instant::now() < end, "the service was not ready in 120 s");
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl Svc {
    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.err).unwrap_or_default()
    }

    /// Its `ready` line.
    fn ready(&self) -> String {
        std::fs::read_to_string(&self.out)
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("playpen observer: ready "))
            .unwrap_or_default()
            .to_owned()
    }
}

// ---- the launcher ----

/// How a launcher's standard streams and extra descriptor are set.
#[derive(Default)]
struct Io {
    /// A file for standard output; a pipe the test reads otherwise.
    stdout_file: Option<PathBuf>,
    /// A descriptor for standard output, in place of `stdout_file`.
    stdout_fd: Option<OwnedFd>,
    /// A file for standard input, opened to read and write (the launcher
    /// grants its standard input to be read only); `/dev/null` otherwise.
    stdin_file: Option<PathBuf>,
    /// A descriptor for standard input, in place of `stdin_file`.
    stdin_fd: Option<OwnedFd>,
    /// A descriptor to put at 3 (`--events-fd 3`).
    fd3: Option<OwnedFd>,
    /// More environment.
    env: Vec<(&'static str, &'static str)>,
    /// The run has a network (its approval from `--pass` in `ARGS`): no
    /// `--no-network`.
    network: bool,
}

/// Spawns `playpen run --profile observed-native --observer-config CONFIG
/// --no-network ARGS -- COMMAND` as the operator, moved into the delegated
/// cgroup first, with standard error to `err`.
fn launch(config: &Path, args: &[&str], command: &[&str], io: Io, err: &Path) -> Child {
    reset_op_cgroup();
    launch_kept(config, args, command, io, err)
}

/// [`launch`], with the delegated cgroup as the last launcher left it.
fn launch_kept(config: &Path, args: &[&str], command: &[&str], io: Io, err: &Path) -> Child {
    let procs = format!("{OP_CGROUP}/cgroup.procs");
    let fd3 = io.fd3.map(|f| {
        // Kept open, and not at 3 yet: dup2 in the child.
        let raw = f.as_raw_fd();
        std::mem::forget(f);
        raw
    });
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["run", "--profile", "observed-native", "--observer-config"])
        .arg(config)
        .args((!io.network).then_some("--no-network"))
        .args(args)
        .arg("--")
        .args(command)
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
        .envs(io.env.iter().copied())
        .current_dir("/tmp")
        .stderr(std::fs::File::create(err).expect("stderr file"));
    match (io.stdin_fd, &io.stdin_file) {
        (Some(fd), _) => cmd.stdin(Stdio::from(fd)),
        (None, Some(p)) => cmd.stdin(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(p)
                .expect("stdin file"),
        ),
        (None, None) => cmd.stdin(Stdio::null()),
    };
    match (io.stdout_fd, &io.stdout_file) {
        (Some(fd), _) => cmd.stdout(Stdio::from(fd)),
        (None, Some(p)) => cmd.stdout(std::fs::File::create(p).expect("stdout file")),
        (None, None) => cmd.stdout(Stdio::piped()),
    };
    // SAFETY: pre_exec writes one file, moves a descriptor and changes
    // credentials before exec.
    unsafe {
        cmd.pre_exec(move || {
            std::fs::write(&procs, std::process::id().to_string())?;
            if let Some(raw) = fd3
                && libc::dup2(raw, 3) != 3
            {
                return Err(io::Error::last_os_error());
            }
            become_user(OPERATOR, OPERATOR)
        });
    }
    let child = cmd.spawn().expect("spawn playpen");
    if let Some(raw) = fd3 {
        // SAFETY: the descriptor forgotten above; the child has its copy.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    child
}

/// Waits up to `limit` for `c`; its exit code.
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

fn report(path: &Path) -> serde_json::Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("the report: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("the report: {e}: {text}"))
}

/// The run the service enrolled for the launcher, from the report.
fn run_of(r: &serde_json::Value) -> RunId {
    let s = r["native"]["observer"]["run"]
        .as_str()
        .unwrap_or_else(|| panic!("no observer run in the report: {r}"));
    RunId(u64::from_str_radix(s, 16).expect("a run id"))
}

/// Waits until `run`'s journal ends with `CLOSE`; the scan.
fn closed(s: &Setup, run: RunId) -> journal::Scan {
    let path = s.journal_dir().join(format!("run-{run}.journal"));
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        if let Ok(scan) = journal::read_journal(&path, run)
            && scan.records.last().is_some_and(|r| r.close().is_some())
        {
            return scan;
        }
        assert!(
            Instant::now() < end,
            "run {run} did not close in 30 s; status log:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The run's completed writes: `(ino, bytes, comm)`.
fn writes(scan: &journal::Scan) -> Vec<(u64, i64, String)> {
    scan.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_VFS_WRITE)
        .map(|e| {
            let comm = e.comm.split(|&b| b == 0).next().unwrap_or_default();
            (e.ino, e.ret, String::from_utf8_lossy(comm).into_owned())
        })
        .collect()
}

/// The `VERDICT` line of a verdict file.
fn verdict_line(text: &str) -> &str {
    text.lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_else(|| panic!("no VERDICT line in {text:?}"))
}

/// Runs the positive command under `s`'s service with `io` and extra
/// `args`; the report, the run, and playpen's exit code.
fn positive_run(s: &Setup, name: &str, args: &[&str], io: Io) -> (i32, PathBuf, PathBuf) {
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let mut a = vec!["--report", rep.to_str().expect("path")];
    a.extend_from_slice(args);
    let mut c = launch(
        &s.config,
        &a,
        &["sh", "-c", "echo hi > out; echo held"],
        io,
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    (code, rep, err)
}

// ---- case: the positive run ----

fn positive() {
    let s = Setup::new("positive");
    let svc = start(&s);
    let stdout = s.dir.join("positive.stdout");
    let (code, rep, err) = positive_run(
        &s,
        "positive",
        &[],
        Io {
            stdout_file: Some(stdout.clone()),
            ..Io::default()
        },
    );
    let errtext = std::fs::read_to_string(&err).unwrap_or_default();
    show(&format!("playpen exit {code}; stderr:\n{errtext}"));
    assert_eq!(code, 0, "playpen's exit; service stderr: {}", svc.stderr());
    let rj = report(&rep);
    let n = &rj["native"];
    show(&format!("report.native.observer: {}", n["observer"]));
    assert_eq!(n["profile"], "observed-native");
    assert_eq!(n["observation"], "protected host observer");
    assert_eq!(n["effect_coverage"], "qualified_scope", "{n}");
    if n["observer"]["verdict"] != "clean" {
        explain(n);
    }
    assert_eq!(n["observer"]["verdict"], "clean", "{n}");
    assert_eq!(n["observer"]["claim_scope"], "qualified_effect_paths");
    // The claim is the table's, not verified for this installation
    // (review cr-cfym68; bn-hum6), and the report says so.
    assert!(
        n["observer"]["qualification"]
            .as_str()
            .is_some_and(|q| q.starts_with("not_verified: ") && q.contains("bn-hum6")),
        "{n}"
    );
    // The command's standard output was a file the launcher held: its
    // write was granted by the file's identity, and it is there.
    assert_eq!(std::fs::read_to_string(&stdout).expect("stdout"), "held\n");
    let run = run_of(&rj);
    let scan = closed(&s, run);
    let w = writes(&scan);
    show(&format!("run {run}: writes (ino, bytes, comm): {w:?}"));
    // `out` is in the run's private home: the write of "hi\n" by sh.
    assert!(
        w.iter().any(|(_, ret, comm)| *ret == 3 && comm == "sh"),
        "no 3-byte write by sh in run {run}'s journal: {w:?}"
    );
    let ino = std::fs::metadata(&stdout).expect("stdout").ino();
    assert!(
        w.iter().any(|(i, ret, _)| *i == ino && *ret == 5),
        "no write of \"held\\n\" to the held stdout (ino {ino}) in run {run}'s journal: {w:?}"
    );
    // The report's verdict is the service's, from the journal.
    let v = s.verdict(run);
    assert_eq!(
        verdict_line(&v),
        format!("VERDICT run={run} class=clean findings=0 reasons=-")
    );
    // The service logs the line after it wrote the verdict, which the
    // launcher may have read already.
    let end = Instant::now() + Duration::from_secs(10);
    let has = |status: &str| {
        status
            .lines()
            .any(|l| l.starts_with("ADMIT-VERDICT ") && l.contains(&format!("admitted={run}")))
    };
    let mut status = s.status_log();
    while !has(&status) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
        status = s.status_log();
    }
    assert!(
        has(&status),
        "no ADMIT-VERDICT line for run {run}:\n{status}"
    );
}

// ---- case: the launcher's early move (bn-33b5) ----

/// The operator's delegated cgroup's child groups and its
/// `cgroup.subtree_control`.
fn op_cgroup_found() -> (Vec<String>, String) {
    let mut groups: Vec<String> = std::fs::read_dir(OP_CGROUP)
        .expect("read the operator's cgroup")
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    groups.sort();
    let control = std::fs::read_to_string(format!("{OP_CGROUP}/cgroup.subtree_control"))
        .expect("read the operator's cgroup.subtree_control");
    (groups, control.trim().to_owned())
}

/// The entries of the operator's delegated cgroup's `file`.
fn op_listed(file: &str) -> Vec<String> {
    std::fs::read_to_string(format!("{OP_CGROUP}/{file}"))
        .unwrap_or_else(|e| panic!("read {OP_CGROUP}/{file}: {e}"))
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// Waits for `c`, launched with `PLAYPEN_TEST_STOP_BEFORE_LAUNCH`, to
/// stop itself, which it does after its `/proc` readers and its cleanup
/// process and before its run's cgroup is set up; then asserts that it
/// is in the delegated cgroup's `sup` and that the cgroup itself lists
/// no process or thread.
fn stopped_in_sup(c: &mut Child, err: &Path, what: &str) {
    let pid = c.id();
    let stderr = || std::fs::read_to_string(err).unwrap_or_default();
    let end = Instant::now() + Duration::from_secs(60);
    while state(pid) != 'T' {
        assert!(
            c.try_wait().expect("try_wait").is_none(),
            "{what}: playpen exited before its launch: {}",
            stderr()
        );
        assert!(
            Instant::now() < end,
            "{what}: playpen did not stop before its launch in 60 s: {}",
            stderr()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let own = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("its cgroup");
    let sup = format!(
        "0::{}/sup",
        OP_CGROUP
            .strip_prefix("/sys/fs/cgroup")
            .expect("under the root")
    );
    show(&format!(
        "{what}: stopped before its launch in {}; {OP_CGROUP} procs {:?} threads {:?}",
        own.trim(),
        op_listed("cgroup.procs"),
        op_listed("cgroup.threads")
    ));
    assert_eq!(
        own.trim(),
        sup,
        "{what}: the launcher, stopped before its run's setup, is not in sup"
    );
    assert_eq!(
        op_listed("cgroup.procs"),
        Vec::<String>::new(),
        "{what}: processes in the delegated cgroup itself"
    );
    assert_eq!(
        op_listed("cgroup.threads"),
        Vec::<String>::new(),
        "{what}: threads in the delegated cgroup itself"
    );
}

/// The extended attribute `name` of `path`, if it has one.
fn xattr_of(path: &str, name: &std::ffi::CStr) -> Option<String> {
    let p = std::ffi::CString::new(path).expect("a path");
    let mut buf = [0_u8; 128];
    // SAFETY: NUL-terminated path and name, and a buffer of buf.len() bytes.
    let n = unsafe {
        libc::lgetxattr(
            p.as_ptr(),
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).ok()?;
    String::from_utf8(buf[..n].to_vec()).ok()
}

/// [`early_move`] (review cr-2t0n0d): an empty `sup` the operator made in
/// its delegated cgroup, with an attribute of its own and no launcher's
/// mark, is not playpen's to remove. A launch refused (no service
/// answers) leaves it as it was. The report and standard error at
/// `files`.
fn operator_sup_kept(s: &Setup, files: &(PathBuf, PathBuf)) {
    let sup = format!("{OP_CGROUP}/sup");
    reset_op_cgroup();
    std::fs::create_dir(&sup).expect("the operator's sup");
    chown(&sup, OPERATOR, OPERATOR);
    let p = std::ffi::CString::new(sup.as_str()).expect("a path");
    let keep = b"the operator's";
    // SAFETY: NUL-terminated path and name, and a buffer of keep.len() bytes.
    check(
        unsafe {
            libc::lsetxattr(
                p.as_ptr(),
                c"user.operator.keep".as_ptr(),
                keep.as_ptr().cast(),
                keep.len(),
                0,
            )
        },
        "lsetxattr",
    );
    let (rep, err) = files;
    let mut c = launch_kept(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo ran"],
        Io::default(),
        err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let r = report(rep);
    show(&format!(
        "with the operator's sup: exit {code}; message {}",
        r["message"]
    ));
    assert_ne!(code, 0);
    assert_eq!(
        op_cgroup_found(),
        (vec!["sup".to_owned()], String::new()),
        "the operator's sup was not left as it was"
    );
    assert_eq!(
        xattr_of(&sup, c"user.operator.keep").as_deref(),
        Some("the operator's"),
        "the operator's sup lost its attribute"
    );
    assert_eq!(xattr_of(&sup, c"user.playpen.launcher"), None);
    assert_eq!(
        std::fs::metadata(&sup).expect("sup").uid(),
        OPERATOR,
        "the operator's sup changed hands"
    );
    std::fs::remove_dir(&sup).expect("rmdir the operator's sup");
}

/// Sends `sig` to our own child `c`.
fn signal(c: &Child, sig: libc::c_int) {
    // SAFETY: a signal to our own child.
    check(
        unsafe { libc::kill(i32::try_from(c.id()).expect("pid"), sig) },
        "kill",
    );
}

/// Asserts that the operator's delegated cgroup is as found after a
/// launch whose standard error is `err`.
fn put_back_clean(err: &Path, what: &str) {
    let text = std::fs::read_to_string(err).unwrap_or_default();
    assert!(
        !text.contains("could not put"),
        "{what}: the cgroup was not put back: {text}"
    );
    assert_eq!(
        op_cgroup_found(),
        (Vec::new(), String::new()),
        "{what}: the delegated cgroup is not as found"
    );
}

/// [`early_move`]'s launch refused at its run's setup: another process
/// put in the delegated cgroup while the launcher was stopped after its
/// move. The report and standard error at `files`.
fn refused_at_setup(s: &Setup, files: &(PathBuf, PathBuf)) {
    let (rep, err) = files;
    let mut c = launch_kept(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo ran"],
        Io {
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_LAUNCH", "1")],
            ..Io::default()
        },
        err,
    );
    stopped_in_sup(&mut c, err, "refused at the setup");
    let mut intruder = Command::new("sleep")
        .arg("120")
        .spawn()
        .expect("spawn the intruder");
    write(
        &format!("{OP_CGROUP}/cgroup.procs"),
        &intruder.id().to_string(),
    );
    signal(&c, libc::SIGCONT);
    let code = wait(&mut c, Duration::from_secs(120));
    let _ = intruder.kill();
    let _ = intruder.wait();
    let r = report(rep);
    show(&format!(
        "refused at the setup: exit {code}; outcome {}; message {}",
        r["outcome"], r["message"]
    ));
    assert_ne!(code, 0);
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("holds processes other than playpen's"),
        "{msg:?}"
    );
    let end = Instant::now() + Duration::from_secs(10);
    while !op_listed("cgroup.procs").is_empty() {
        assert!(Instant::now() < end, "the intruder did not leave");
        std::thread::sleep(Duration::from_millis(10));
    }
    put_back_clean(err, "refused at the setup");
}

/// bn-33b5 (review S1, N1, N2): the real `playpen run --profile
/// observed-native`, as the operator in the cgroup delegated to it, moves
/// into that cgroup's `sup` before it starts any thread or process, so
/// that nothing of its own is ever in the cgroup itself when its run's
/// controllers are enabled there; and puts the cgroup back as it found
/// it, after a refusal before the move could matter, after a refusal at
/// the setup, and after a clean run. A launcher killed after the move
/// leaves an empty `sup`; the next launch removes it and moves again.
fn early_move() {
    let s = Setup::new("early-move");
    let stop = || Io {
        env: vec![("PLAYPEN_TEST_STOP_BEFORE_LAUNCH", "1")],
        ..Io::default()
    };
    let files = |n: &str| {
        (
            s.op().join(format!("{n}.json")),
            s.dir.join(format!("{n}.stderr")),
        )
    };
    reset_op_cgroup();
    assert_eq!(
        op_cgroup_found(),
        (Vec::new(), String::new()),
        "the delegated cgroup before the case"
    );
    // Refused before its setup (no service answers): moved and put back.
    refused(&s, "early-move-none", "none answers on");
    put_back_clean(&files("early-move-none").1, "refused with no service");
    operator_sup_kept(&s, &files("early-move-operator-sup"));
    let svc = start(&s);
    // Stopped before its setup, then killed: an empty `sup` is left.
    let (rep, err) = files("early-move-killed");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo ran"],
        stop(),
        &err,
    );
    stopped_in_sup(&mut c, &err, "killed");
    signal(&c, libc::SIGKILL);
    let _ = c.wait();
    let end = Instant::now() + Duration::from_secs(10);
    while std::fs::read_to_string(format!("{OP_CGROUP}/sup/cgroup.events"))
        .is_ok_and(|e| e.lines().any(|l| l == "populated 1"))
    {
        assert!(
            Instant::now() < end,
            "the killed launcher's sup did not empty"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        op_cgroup_found(),
        (vec!["sup".to_owned()], String::new()),
        "a launcher killed after its move"
    );
    let mark = xattr_of(&format!("{OP_CGROUP}/sup"), c"user.playpen.launcher");
    show(&format!("the killed launcher's sup is marked {mark:?}"));
    assert_eq!(
        mark.as_deref()
            .and_then(|m| m.split_once(' '))
            .map(|(pid, _)| pid.to_owned()),
        Some(c.id().to_string()),
        "the killed launcher's sup does not name it"
    );
    // The next launch, with that `sup` left: removed, moved again, and a
    // clean run.
    let (rep, err) = files("early-move-clean");
    let mut c = launch_kept(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo ran"],
        stop(),
        &err,
    );
    stopped_in_sup(&mut c, &err, "after a killed launcher");
    signal(&c, libc::SIGCONT);
    let code = wait(&mut c, Duration::from_secs(120));
    let r = report(&rep);
    assert_eq!(
        code,
        0,
        "the clean run's exit: {}; service: {}",
        std::fs::read_to_string(&err).unwrap_or_default(),
        svc.stderr()
    );
    assert_eq!(r["native"]["observer"]["verdict"], "clean", "{r}");
    put_back_clean(&err, "a clean run");
    refused_at_setup(&s, &files("early-move-intruder"));
    drop(svc);
}

// ---- case: ADM-02 ----

/// The state letter of `/proc/PID/stat`.
fn state(pid: u32) -> char {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    stat.rsplit_once(") ")
        .and_then(|(_, rest)| rest.chars().next())
        .unwrap_or('?')
}

fn readable_now(fd: &impl AsRawFd) -> Vec<u8> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one live pollfd without waiting.
    if unsafe { libc::poll(&raw mut p, 1, 0) } <= 0 {
        return Vec::new();
    }
    let mut b = [0_u8; 4096];
    // SAFETY: a read into a live buffer of its length.
    let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
    b[..usize::try_from(n).unwrap_or(0)].to_vec()
}

fn sentinel() {
    let s = Setup::new("sentinel");
    let svc = start(&s);
    let err = s.dir.join("sentinel.stderr");
    let rep = s.op().join("sentinel.json");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo first; echo hi > out"],
        Io {
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_ENROLL", "1")],
            ..Io::default()
        },
        &err,
    );
    let mut out = c.stdout.take().expect("stdout");
    let pid = c.id();
    let end = Instant::now() + Duration::from_secs(60);
    while state(pid) != 'T' {
        assert!(
            Instant::now() < end,
            "playpen did not stop before ENROLL in 60 s: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        assert!(
            c.try_wait().expect("try_wait").is_none(),
            "playpen exited before ENROLL: {}",
            std::fs::read_to_string(&err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    // The run's init is parked; give a released command time to act.
    std::thread::sleep(Duration::from_secs(2));
    let early = readable_now(&out);
    let admits_before = s
        .status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT "))
        .count();
    show(&format!(
        "while playpen was stopped before ENROLL: stdout {:?}, ADMIT lines {admits_before}",
        String::from_utf8_lossy(&early)
    ));
    if !early.is_empty() || admits_before != 0 {
        let _ = c.kill();
        let _ = c.wait();
    }
    assert!(
        early.is_empty(),
        "the command wrote {:?} before the service answered ENROLL",
        String::from_utf8_lossy(&early)
    );
    assert_eq!(
        admits_before, 0,
        "a run was admitted before ENROLL was sent"
    );
    // SAFETY: a signal to our own child.
    check(
        unsafe { libc::kill(i32::try_from(pid).expect("pid"), libc::SIGCONT) },
        "SIGCONT",
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let mut rest = String::new();
    let _ = out.read_to_string(&mut rest);
    assert_eq!(
        code,
        0,
        "playpen's exit: {}; service: {}",
        std::fs::read_to_string(&err).unwrap_or_default(),
        svc.stderr()
    );
    assert_eq!(rest, "first\n");
    let r = report(&rep);
    assert_eq!(r["native"]["observer"]["verdict"], "clean", "{r}");
}

// ---- cases: refusals before release ----

/// Asserts a refused launch: nothing written to its standard output (the
/// command's first act would be to), a report saying nothing ran, and
/// `want` in its message.
fn refused(s: &Setup, name: &str, want: &str) {
    refused_with(s, &s.config, name, want);
}

/// [`refused`], with the configuration at `config`.
fn refused_with(s: &Setup, config: &Path, name: &str, want: &str) {
    let err = s.dir.join(format!("{name}.stderr"));
    let rep = s.op().join(format!("{name}.json"));
    let mut c = launch(
        config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo ran"],
        Io::default(),
        &err,
    );
    let mut out = c.stdout.take().expect("stdout");
    let code = wait(&mut c, Duration::from_secs(120));
    let mut text = String::new();
    let _ = out.read_to_string(&mut text);
    let r = report(&rep);
    show(&format!(
        "{name}: exit {code}; outcome {}; message {}",
        r["outcome"], r["message"]
    ));
    assert_ne!(code, 0);
    assert_eq!(text, "", "the command ran");
    assert!(
        r["outcome"] == "refused" || r["outcome"] == "not_started",
        "{r}"
    );
    assert!(r["started_at"].is_null(), "{r}");
    let msg = r["message"].as_str().unwrap_or_default();
    assert!(msg.contains(want), "{want:?} not in {msg:?}");
}

fn no_service() {
    let s = Setup::new("none");
    refused(&s, "none", "none answers on");
}

/// This binary as a stand-in for the service: `--fake-service SOCKET
/// OWNER UID BIND REPLY`. With `BIND` `root` it binds and listens on
/// `SOCKET` as root and gives the socket to `OWNER`, as the installed
/// service does, then becomes `UID`; with `user` it becomes `UID` first.
/// It says `listening` on standard output and answers each connection
/// with `REPLY` (or nothing, with `-`).
fn fake_service(args: &[String]) {
    let [socket, owner, uid, bind, reply] = args else {
        eprintln!("usage: --fake-service SOCKET OWNER UID BIND REPLY");
        std::process::exit(2);
    };
    let socket = PathBuf::from(socket);
    let owner: u32 = owner.parse().expect("a UID");
    let uid: u32 = uid.parse().expect("a UID");
    // The operator's and the attacker's subordinate UID keep their own
    // number as GID; any other stands in for the service, with its GID.
    let gid = if uid == OPERATOR || uid == ATTACKER {
        uid
    } else {
        SERVICE_GID
    };
    let listener = if bind == "root" {
        let l = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        std::os::unix::fs::chown(&socket, Some(owner), Some(owner)).expect("chown");
        // Anyone may connect, as to the installed service's shared socket.
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        // Listening began as root; now the UID a client sees.
        become_user(uid, gid).expect("become");
        l
    } else {
        become_user(uid, gid).expect("become");
        let l = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        l
    };
    println!("listening");
    let _ = io::stdout().flush();
    for conn in listener.incoming() {
        let Ok(mut conn) = conn else { continue };
        if reply != "-" {
            // Wait for the request (and its descriptors) before answering.
            let mut b = [0_u8; 256];
            let _ = conn.read(&mut b);
            let _ = conn.write_all(format!("{reply}\n").as_bytes());
        }
    }
}

/// How a stand-in binds its socket.
#[derive(Clone, Copy)]
enum Bind {
    /// As root, before it becomes its UID: as the installed service.
    Root,
    /// As its UID: as anyone but root can.
    User,
}

/// Starts [`fake_service`] on `socket`, its socket `owner`'s, as `uid`.
fn fake(socket: &Path, owner: u32, uid: u32, bind: Bind, reply: &str) -> Child {
    let mut c = Command::new(std::env::current_exe().expect("this binary"))
        .arg("--fake-service")
        .arg(socket)
        .arg(owner.to_string())
        .arg(uid.to_string())
        .arg(match bind {
            Bind::Root => "root",
            Bind::User => "user",
        })
        .arg(reply)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("the fake service");
    let mut line = [0_u8; 10];
    c.stdout
        .as_mut()
        .expect("stdout")
        .read_exact(&mut line)
        .expect("the fake service's line");
    assert_eq!(&line, b"listening\n");
    c
}

/// A reply `OK` with as many LSM programs as the sensor has.
fn whole_ok() -> String {
    format!(
        "OK run=00000000000000ab slot=2 epoch=0000000000000001 lsm={}",
        playpen::observed::expected_lsm().expect("the sensor's LSM programs")
    )
}

fn operator_uid_service() {
    let s = Setup::new("opuid");
    s.tree(SERVICE_UID);
    pins();
    let mut f = fake(&s.shared_socket(), SERVICE_UID, OPERATOR, Bind::Root, "-");
    refused(&s, "opuid", "runs as your own UID 1000");
    let _ = f.kill();
    let _ = f.wait();
}

fn short_guard() {
    let s = Setup::new("short");
    s.tree(SERVICE_UID);
    pins();
    let mut f = fake(
        &s.shared_socket(),
        SERVICE_UID,
        SERVICE_UID,
        Bind::Root,
        "OK run=00000000000000ab slot=2 epoch=0000000000000001 lsm=1",
    );
    refused(&s, "short", "of the sensor's");
    let _ = f.kill();
    let _ = f.wait();
}

fn no_bpf_lsm() {
    let s = Setup::new("nobpf");
    let _svc = start(&s);
    let list = format!("{OBS}/lsm");
    write(&list, "capability,landlock,lockdown,yama");
    let target = Path::new(playpen::observer::load::LSM_LIST);
    nix::mount::mount(
        Some(Path::new(&list)),
        target,
        None::<&str>,
        nix::mount::MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind over the LSM list");
    let r =
        std::panic::catch_unwind(|| refused(&s, "nobpf", "bpf is not in the kernel's LSM list"));
    nix::mount::umount(target).expect("umount the LSM list");
    if let Err(e) = r {
        std::panic::resume_unwind(e);
    }
}

// ---- case: EVD-02 ----

fn evd02() {
    let s = Setup::new("evd02");
    let svc = start(&s);
    // A stalled reader: a full pipe whose read end the test holds and
    // never reads.
    let (reader, w) = pipe();
    // SAFETY: fcntl with integer arguments on a live descriptor.
    unsafe {
        libc::fcntl(w.as_raw_fd(), libc::F_SETPIPE_SZ, 4096);
        libc::fcntl(w.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
    }
    // SAFETY: writes from a live buffer until the pipe is full.
    while unsafe { libc::write(w.as_raw_fd(), b"x".as_ptr().cast(), 1) } == 1 {}
    // SAFETY: back to blocking for the launcher, which sets its own.
    unsafe { libc::fcntl(w.as_raw_fd(), libc::F_SETFL, 0) };
    let stalled = s.dir.join("stalled.stdout");
    let (code, rep, err) = positive_run(
        &s,
        "stalled",
        &["--events-fd", "3"],
        Io {
            stdout_file: Some(stalled),
            fd3: Some(w),
            ..Io::default()
        },
    );
    show(&format!(
        "stalled reader: exit {code}; stderr: {}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    let rr = report(&rep);
    let run = run_of(&rr);
    closed(&s, run);
    let v = s.verdict(run);
    show(&format!(
        "stalled reader: report observer {}; verdict {}",
        rr["native"]["observer"],
        verdict_line(&v)
    ));
    assert_eq!(
        verdict_line(&v),
        format!("VERDICT run={run} class=clean findings=0 reasons=-"),
        "the service's verdict, from the journal"
    );
    assert_eq!(
        rr["native"]["observer"]["verdict"], "clean",
        "the report's verdict is not the service's"
    );
    assert_eq!(rr["native"]["effect_coverage"], "qualified_scope");
    drop(reader);
    unwritable_report(&s, &svc);
}

/// EVD-02's second half: the report cannot be written (a full
/// filesystem), and the run's verdict is the journal's all the same.
fn unwritable_report(s: &Setup, svc: &Svc) {
    let full = "/run/obs-full";
    std::fs::create_dir_all(full).expect("mkdir");
    nix::mount::mount(
        Some("tmpfs"),
        full,
        Some("tmpfs"),
        nix::mount::MsFlags::empty(),
        Some("size=4k,mode=0777"),
    )
    .expect("a small tmpfs");
    let mut filler = std::fs::File::create(format!("{full}/filler")).expect("filler");
    while filler.write_all(&[0_u8; 512]).is_ok() {}
    drop(filler);
    let before: Vec<String> = std::fs::read_dir(s.state.join("reports"))
        .expect("reports")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let rep2 = format!("{full}/report.json");
    let err2 = s.dir.join("full.stderr");
    let mut c = launch(
        &s.config,
        &["--report", &rep2],
        &["sh", "-c", "echo hi > out; echo held"],
        Io {
            stdout_file: Some(s.dir.join("full.stdout")),
            ..Io::default()
        },
        &err2,
    );
    let code2 = wait(&mut c, Duration::from_secs(120));
    show(&format!(
        "unwritable report: exit {code2}; stderr: {}",
        std::fs::read_to_string(&err2).unwrap_or_default()
    ));
    let _ = nix::mount::umount(full);
    // The run this launch made: the one verdict that is new.
    let end = Instant::now() + Duration::from_secs(30);
    let new = loop {
        let now: Vec<String> = std::fs::read_dir(s.state.join("reports"))
            .expect("reports")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !before.contains(n) && n.ends_with(".verdict"))
            .collect();
        if let [one] = now.as_slice() {
            break one.clone();
        }
        assert!(
            Instant::now() < end,
            "no new verdict in 30 s; service: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let run2 = new
        .strip_prefix("run-")
        .and_then(|n| n.strip_suffix(".verdict"))
        .and_then(|n| u64::from_str_radix(n, 16).ok())
        .map_or_else(|| panic!("a verdict file's name: {new}"), RunId);
    let scan = closed(s, run2);
    let w = writes(&scan);
    assert!(
        w.iter().any(|(_, ret, comm)| *ret == 3 && comm == "sh"),
        "no write by sh in run {run2}'s journal: {w:?}"
    );
    let v2 = s.verdict(run2);
    show(&format!("unwritable report: verdict {}", verdict_line(&v2)));
    assert_eq!(
        verdict_line(&v2),
        format!("VERDICT run={run2} class=clean findings=0 reasons=-")
    );
}

// ---- case: the run cgroup is the guard's ----

/// A forked party with one line back to the test.
struct Party {
    pid: libc::pid_t,
    from: OwnedFd,
    to: OwnedFd,
}

fn line_of(fd: &OwnedFd) -> String {
    let mut out = Vec::new();
    let mut b = [0_u8; 1];
    loop {
        // SAFETY: a one-byte read into a live buffer.
        let n = unsafe { libc::read(fd.as_raw_fd(), b.as_mut_ptr().cast(), 1) };
        if n != 1 || b[0] == b'\n' {
            return String::from_utf8_lossy(&out).into_owned();
        }
        out.push(b[0]);
    }
}

fn say(fd: &OwnedFd, line: &str) {
    let _ = nix::unistd::write(fd, format!("{line}\n").as_bytes());
}

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    check(
        unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) },
        "pipe2",
    );
    // SAFETY: new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(p[0]), OwnedFd::from_raw_fd(p[1])) }
}

/// Forks the run's root, as the operator, PID 1 of a new PID namespace as
/// the launcher makes it: on `go` it tries `mkdir` in `cgroup` and `open`
/// of its `cgroup.procs` for reading, and says what each gave (`ok` or
/// the errno), then exits.
fn cgroup_root(cgroup: &str) -> Party {
    cgroup_root_in(cgroup, true)
}

/// `fork`, or with `newpid` a `clone` into a new PID namespace whose PID 1
/// the child is: the child's PID, 0 in the child.
fn fork_into(newpid: bool) -> libc::pid_t {
    let newpid = if newpid { libc::CLONE_NEWPID } else { 0 };
    let flags = libc::c_ulong::try_from(newpid | libc::SIGCHLD).expect("flags");
    // SAFETY: clone with no stack of its own, as fork: the child goes on
    // with a copy of this single-threaded process.
    let r = unsafe { libc::syscall(libc::SYS_clone, flags, 0_usize, 0_usize, 0_usize, 0_usize) };
    assert!(r >= 0, "clone: {}", io::Error::last_os_error());
    libc::pid_t::try_from(r).expect("a PID")
}

/// [`cgroup_root`]; without `newpid` the root is forked into this PID
/// namespace, where it is not PID 1.
fn cgroup_root_in(cgroup: &str, newpid: bool) -> Party {
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let cgroup = cgroup.to_owned();
    let pid = fork_into(newpid);
    assert!(pid >= 0, "fork: {}", io::Error::last_os_error());
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            say(&b_w, "parked");
            if line_of(&a_r) != "go" {
                return 3;
            }
            let res = |r: io::Result<()>| {
                r.map_or_else(
                    |e| format!("errno={}", e.raw_os_error().unwrap_or(0)),
                    |()| "ok".to_owned(),
                )
            };
            let made = res(std::fs::create_dir(format!("{cgroup}/child")));
            let opened = res(std::fs::File::open(format!("{cgroup}/cgroup.procs")).map(drop));
            say(&b_w, &format!("mkdir={made} open={opened}"));
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let p = Party {
        pid,
        from: b_r,
        to: a_w,
    };
    assert_eq!(line_of(&p.from), "parked");
    p
}

fn pidfd_open(pid: libc::pid_t) -> OwnedFd {
    // SAFETY: pidfd_open with no flags.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    unsafe { OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")) }
}

/// Sends `ENROLL` for the root whose pidfd is `root_fd`, as the operator,
/// with the cgroup `cg`'s directory, `cgroup.freeze` and `cgroup.kill` and
/// an empty policy; the reply, as `enrolled <run>` or `not <reply>`.
fn enroll_root(s: &Setup, root_fd: &OwnedFd, cg: &str) -> String {
    enroll_root_as(s, OPERATOR, root_fd, cg)
}

/// [`enroll_root`], as operator `uid`, on its own socket.
fn enroll_root_as(s: &Setup, uid: u32, root_fd: &OwnedFd, cg: &str) -> String {
    let (op_r, op_w) = pipe();
    let sock = s.operator_socket_of(uid);
    let cgs = cg.to_owned();
    let root_raw = root_fd.as_raw_fd();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        drop(op_r);
        let code = std::panic::catch_unwind(|| {
            become_user(uid, uid).expect("become");
            let netns = std::fs::metadata("/proc/self/ns/net").expect("netns").ino();
            let doc = PolicyDoc::new(
                Vec::new(),
                netns,
                &playpen::approval::Approval::new(Vec::new(), None),
            );
            let text = doc.encode();
            let memfd = playpen::observed::sealed(text.as_bytes()).expect("memfd");
            let open = |p: &str, f: i32| {
                let c = std::ffi::CString::new(p).expect("path");
                // SAFETY: open with a NUL-terminated path; checked.
                let fd = unsafe { libc::open(c.as_ptr(), f | libc::O_CLOEXEC) };
                assert!(fd >= 0, "open {p}: {}", io::Error::last_os_error());
                // SAFETY: a new descriptor.
                unsafe { OwnedFd::from_raw_fd(fd) }
            };
            let dir = open(&cgs, libc::O_PATH | libc::O_DIRECTORY);
            let freeze = open(&format!("{cgs}/cgroup.freeze"), libc::O_WRONLY);
            let kill = open(&format!("{cgs}/cgroup.kill"), libc::O_WRONLY);
            let stream = UnixStream::connect(&sock).expect("connect");
            // SAFETY: the root's pidfd, inherited across fork.
            let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(root_raw) };
            let r = admission::enroll(
                &stream,
                "guard",
                &policy::digest(text.as_bytes()),
                EnrollFds {
                    root,
                    cgroup: dir.as_fd(),
                    freeze: freeze.as_fd(),
                    kill: kill.as_fd(),
                    policy: memfd.as_fd(),
                    helper: None,
                },
            );
            let line = match r {
                Ok(Reply::Enrolled { run, .. }) => format!("enrolled {run}"),
                other => format!("not {other:?}"),
            };
            say(&op_w, &line);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(op_w);
    let reply = line_of(&op_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    reply
}

/// A run cgroup of the operator's, as a delegation makes it.
fn operator_cgroup(cg: &str) {
    operator_cgroup_of(cg, OPERATOR);
}

/// A run cgroup of operator `uid`'s, as a delegation makes it.
fn operator_cgroup_of(cg: &str, uid: u32) {
    std::fs::create_dir_all(cg).expect("mkdir the run cgroup");
    for f in ["", "/cgroup.procs", "/cgroup.freeze", "/cgroup.kill"] {
        chown(&format!("{cg}{f}"), uid, uid);
    }
}

fn cgroup_guarded() {
    let s = Setup::new("cgroup");
    let svc = start(&s);
    let cg = "/sys/fs/cgroup/obs-lib";
    operator_cgroup(cg);
    // The control: an unenrolled task of the operator's may do both.
    let control = cgroup_root(cg);
    say(&control.to, "go");
    let c = line_of(&control.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(control.pid, std::ptr::null_mut(), 0) };
    show(&format!("unenrolled: {c}"));
    assert_eq!(c, "mkdir=ok open=ok", "the operator's own access");
    std::fs::remove_dir(format!("{cg}/child")).expect("rmdir the control's group");
    // The enrolled root, in its run cgroup.
    let root = cgroup_root(cg);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root(&s, &root_fd, cg);
    show(&format!("ENROLL: {reply}"));
    assert!(
        reply.starts_with("enrolled "),
        "{reply}; service: {}",
        svc.stderr()
    );
    say(&root.to, "go");
    let got = line_of(&root.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    show(&format!("enrolled: {got}"));
    let _ = std::fs::remove_dir(format!("{cg}/child"));
    assert_eq!(
        got,
        format!("mkdir=errno={0} open=errno={0}", libc::EPERM),
        "an enrolled task touched its run cgroup"
    );
    drop(root_fd);
}

/// A launcher that passes a cgroup its root is not in, an empty decoy, is
/// refused before anything is enrolled (review F3 of bn-1yt3): a freeze
/// or `cgroup.kill` of the decoy would be confirmed while the run's tasks
/// ran on. The same root with its own cgroup is enrolled.
fn decoy_cgroup() {
    let s = Setup::new("decoy");
    let svc = start(&s);
    let (cg, decoy) = ("/sys/fs/cgroup/obs-decoy-run", "/sys/fs/cgroup/obs-decoy");
    operator_cgroup(cg);
    operator_cgroup(decoy);
    let root = cgroup_root(cg);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root(&s, &root_fd, decoy);
    show(&format!("ENROLL with the decoy: {reply}"));
    let status = s.status_log();
    assert!(
        reply.starts_with("not ") && reply.contains("root-not-in-cgroup"),
        "{reply}; service: {}",
        svc.stderr()
    );
    assert!(
        !status
            .lines()
            .any(|l| l.starts_with("ADMIT admitted=") && l.contains(" policy=")),
        "a run was admitted with the decoy:\n{status}"
    );
    let reply = enroll_root(&s, &root_fd, cg);
    show(&format!("ENROLL with its own: {reply}"));
    assert!(
        reply.starts_with("enrolled "),
        "{reply}; service: {}",
        svc.stderr()
    );
    // SAFETY: ending and reaping our own child.
    unsafe {
        libc::kill(root.pid, libc::SIGKILL);
        libc::waitpid(root.pid, std::ptr::null_mut(), 0);
    }
    drop(root_fd);
    let _ = std::fs::remove_dir(decoy);
}

// ---- cases: the trust anchor (th-27gcfn) ----

/// Sets the operator's runtime directory back to mode 0700 when dropped.
struct ClosedRuntimeDir;

impl Drop for ClosedRuntimeDir {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions("/run/user/1000", std::fs::Permissions::from_mode(0o700));
    }
}

/// The reviewer's attack: the operator writes a configuration of its own
/// naming a subordinate UID of its own as the service's, and runs a
/// listener under that UID that answers `ENROLL` with a whole sensor.
/// The configuration is not root's, so nothing runs.
fn attack() {
    let s = Setup::new("attack");
    // The operator opens its runtime directory to its subordinate UID,
    // and closes it again however the case ends: `native` takes its run
    // locks only in a runtime directory that is the operator's alone.
    let _closed = ClosedRuntimeDir;
    std::fs::set_permissions("/run/user/1000", std::fs::Permissions::from_mode(0o711))
        .expect("chmod /run/user/1000");
    let home = Path::new("/run/user/1000/attack");
    make_dir(home, OPERATOR, 0o755);
    let sub = ATTACKER;
    let (rt, state) = (home.join("rt"), home.join("state"));
    let config = home.join("observer.conf");
    std::fs::write(
        &config,
        format!(
            "service_uid={sub}\nservice_gid={sub}\noperator_uid={OPERATOR}\nstate_dir={}\nstatus_dir={}\nruntime_dir={}\n",
            state.display(),
            home.join("status").display(),
            rt.display()
        ),
    )
    .expect("write the operator's configuration");
    chown(config.to_str().expect("path"), OPERATOR, OPERATOR);
    for (path, owner) in [
        (rt.clone(), OPERATOR),
        (rt.join("shared"), sub),
        (state.clone(), OPERATOR),
        (state.join("reports"), sub),
    ] {
        make_dir(&path, owner, 0o755);
    }
    pins();
    let mut f = fake(
        &rt.join("shared").join(admission::SOCKET),
        sub,
        sub,
        Bind::User,
        &whole_ok(),
    );
    refused_with(
        &s,
        &config,
        "attack",
        "/run/user/1000 is owned by UID 1000, not root",
    );
    let _ = f.kill();
    let _ = f.wait();
}

/// The configuration is root's, but a directory above it is writable by
/// others: whoever can write it can put another file in its place.
fn writable_parent() {
    let s = Setup::new("pdir");
    let w = s.dir.join("w");
    make_dir(&w, 0, 0o777);
    let config = w.join("observer.conf");
    std::fs::copy(&s.config, &config).expect("copy the configuration");
    refused_with(
        &s,
        &config,
        "pdir",
        "/run/obs-pdir/w can be written by its group or others (mode 777)",
    );
}

/// A symbolic link in the configuration's path, as a directory and as
/// the file itself, all root's: refused either way.
fn linked_config() {
    let s = Setup::new("link");
    let real = s.dir.join("real");
    make_dir(&real, 0, 0o755);
    std::fs::copy(&s.config, real.join("observer.conf")).expect("copy the configuration");
    std::os::unix::fs::symlink(&real, s.dir.join("via")).expect("symlink");
    std::os::unix::fs::symlink("observer.conf", real.join("link.conf")).expect("symlink");
    refused_with(
        &s,
        &s.dir.join("via").join("observer.conf"),
        "link-dir",
        "/run/obs-link/via is a symbolic link",
    );
    refused_with(
        &s,
        &real.join("link.conf"),
        "link-file",
        "/run/obs-link/real/link.conf is a symbolic link",
    );
}

/// The top of the operator's subordinate range (`op:100000:65536`): the
/// IDs the command runs as.
const WORKLOAD: u32 = 165_535;

/// The configured service UID is the one the command would run as. A
/// stand-in answers as the installed service would under that UID, so
/// only the ID checks stand between it and the run.
fn workload_uid() {
    let s = Setup::with_service("wuid", WORKLOAD);
    s.tree(WORKLOAD);
    pins();
    let mut f = fake(&s.shared_socket(), WORKLOAD, WORKLOAD, Bind::Root, "-");
    refused(&s, "wuid", "UID 165535 is the UID the command would run as");
    let _ = f.kill();
    let _ = f.wait();
}

/// The configured service UID is in the operator's subordinate range,
/// not the command's.
fn subordinate_uid() {
    let s = Setup::with_service("subuid", 100_005);
    refused(
        &s,
        "subuid",
        "UID 100005 is in your subordinate range 100000-165535 (/etc/subuid)",
    );
}

/// The operator's `/etc/subuid` has a second line for it that does not
/// parse (bn-etm4). The native identity takes the first, good line, so
/// only the observer check reads the second: what it grants is not
/// known, and the launcher refuses before release rather than skip it.
/// The file is bound over `/etc/subuid` for this case only (the root disk
/// is read-only).
fn malformed_subuid() {
    struct Unbind;
    impl Drop for Unbind {
        fn drop(&mut self) {
            nix::mount::umount("/etc/subuid").expect("umount /etc/subuid");
        }
    }
    let s = Setup::new("badsub");
    let file = s.dir.join("subuid");
    write(file.to_str().expect("path"), "op:100000:65536\nop:x:10\n");
    nix::mount::mount(
        Some(&file),
        "/etc/subuid",
        None::<&str>,
        nix::mount::MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind /etc/subuid");
    let _unbind = Unbind;
    refused(
        &s,
        "badsub",
        "/etc/subuid line 2, for operator 1000, is not OWNER:START:COUNT",
    );
}

/// The socket was made listening by the service UID, not by root: what
/// anyone who can run as that UID could do, where the installed service
/// listens as root before its drop.
fn unprivileged_listener() {
    let s = Setup::new("unpriv");
    s.tree(SERVICE_UID);
    pins();
    let mut f = fake(
        &s.shared_socket(),
        SERVICE_UID,
        SERVICE_UID,
        Bind::User,
        &whole_ok(),
    );
    refused(
        &s,
        "unpriv",
        "the observer socket was made listening by UID 990 GID 991, not by root",
    );
    let _ = f.kill();
    let _ = f.wait();
}

/// Once the service wrote the verdict, root replaces it with a symbolic
/// link to the same file elsewhere (the test stops the launcher first,
/// `PLAYPEN_TEST_STOP_BEFORE_VERDICT`). The launcher opens the verdict
/// beneath the reports directory without following a link: it reports
/// no verdict, and the run is not clean.
fn linked_verdict() {
    let s = Setup::new("vlink");
    let svc = start(&s);
    let rep = s.op().join("vlink.json");
    let err = s.dir.join("vlink.stderr");
    let reports = s.state.join("reports");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "echo hi > out"],
        Io {
            env: vec![("PLAYPEN_TEST_STOP_BEFORE_VERDICT", "1")],
            ..Io::default()
        },
        &err,
    );
    let pid = c.id();
    let end = Instant::now() + Duration::from_secs(120);
    while state(pid) != 'T' {
        assert!(
            Instant::now() < end && c.try_wait().expect("try_wait").is_none(),
            "playpen did not stop before the verdict: {}; service: {}",
            std::fs::read_to_string(&err).unwrap_or_default(),
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let name = loop {
        let found = std::fs::read_dir(&reports)
            .expect("reports")
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .find(|n| n.starts_with("run-") && n.ends_with(".verdict"));
        if let Some(n) = found {
            break n;
        }
        assert!(
            Instant::now() < end,
            "no verdict; service: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let moved = s.state.join("moved.verdict");
    std::fs::rename(reports.join(&name), &moved).expect("move the verdict");
    std::os::unix::fs::symlink(&moved, reports.join(&name)).expect("symlink");
    show(&format!(
        "{name} -> {}: {}",
        moved.display(),
        verdict_line(&std::fs::read_to_string(&moved).expect("the verdict"))
    ));
    // SAFETY: a signal to our own child.
    check(
        unsafe { libc::kill(i32::try_from(pid).expect("pid"), libc::SIGCONT) },
        "SIGCONT",
    );
    let code = wait(&mut c, Duration::from_secs(120));
    let r = report(&rep);
    let o = &r["native"]["observer"];
    show(&format!("vlink: exit {code}; observer {o}"));
    assert_ne!(o["verdict"], "clean", "{r}");
    assert!(o["verdict"].is_null(), "{r}");
    assert_eq!(o["coverage"], "not_assessed", "{r}");
    let why = o["verdict_error"].as_str().unwrap_or_default();
    assert!(
        why.contains(&format!("{name} is a symbolic link")),
        "{why:?}"
    );
    assert_ne!(r["native"]["effect_coverage"], "qualified_scope", "{r}");
}

// ---- the response (bn-1yt3) ----

/// A command that violates its policy at once and would run 100 s more,
/// with a child: it writes to its standard input, a host file the launcher
/// grants it to read only. The descriptor was opened to read and write
/// before the run, so the sandbox, which checks a file when it is opened,
/// lets the write through, and only the observer can judge it.
const VIOLATING: [&str; 3] = ["sh", "-c", "sleep 100 & echo x >&0; sleep 100"];

/// Runs [`VIOLATING`] under `s`'s service; the report, the run, and the
/// seconds it took.
fn violating_run(s: &Setup, name: &str, svc: &Svc) -> (serde_json::Value, RunId, f64) {
    violating_run_of(s, name, svc, &VIOLATING, 60)
}

/// Runs `command`, which must violate as [`VIOLATING`] does, under `s`'s
/// service, waiting up to `limit` seconds for the response to end it.
fn violating_run_of(
    s: &Setup,
    name: &str,
    svc: &Svc,
    command: &[&str],
    limit: u64,
) -> (serde_json::Value, RunId, f64) {
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let t = Instant::now();
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        command,
        Io {
            stdin_file: Some(s.dir.join(format!("{name}.stdin"))),
            ..Io::default()
        },
        &err,
    );
    let end = Instant::now() + Duration::from_secs(limit);
    let code = loop {
        if let Some(st) = c.try_wait().expect("try_wait") {
            break st.code().unwrap_or(-1);
        }
        if Instant::now() > end {
            let _ = c.kill();
            let _ = c.wait();
            explain_unanswered(s, svc, &err);
            panic!("{name}: playpen did not exit within {limit} s: no response ended the run");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let took = t.elapsed().as_secs_f64();
    show(&format!(
        "{name}: playpen exit {code} after {took:.1} s; stderr:\n{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    let r = report(&rep);
    show(&format!("{name}: observer {}", r["native"]["observer"]));
    // The launcher was told why its run ended, before the response ended it.
    assert_eq!(
        r["stop_reason"],
        "the observer service found a violation and ended the run (native.observer.response)",
        "{r}"
    );
    let run = run_of(&r);
    assert_ne!(
        code,
        0,
        "the run ended by the response; service: {}",
        svc.stderr()
    );
    (r, run, took)
}

/// What the service saw of a run the response did not end: its status
/// log, its stderr, and each journal's records.
fn explain_unanswered(s: &Setup, svc: &Svc, err: &Path) {
    show(&format!(
        "playpen stderr:\n{}\nservice stderr:\n{}\nstatus log:\n{}",
        std::fs::read_to_string(err).unwrap_or_default(),
        svc.stderr(),
        s.status_log()
    ));
    for e in std::fs::read_dir(s.journal_dir())
        .into_iter()
        .flatten()
        .flatten()
    {
        let name = e.file_name().to_string_lossy().into_owned();
        let Some(id) = name
            .strip_prefix("run-")
            .and_then(|n| n.strip_suffix(".journal"))
            .and_then(|n| u64::from_str_radix(n, 16).ok())
        else {
            continue;
        };
        let Ok(scan) = journal::read_journal(&e.path(), RunId(id)) else {
            continue;
        };
        show(&format!("journal {name}: {} records", scan.records.len()));
        for r in &scan.records {
            match SensorRecord::decode(&r.payload) {
                Ok(ev) if r.kind == Kind::Event => {
                    let comm = ev.comm.split(|&b| b == 0).next().unwrap_or_default();
                    show(&format!(
                        "  event kind={} dev={} ino={} ret={} mode={:o} comm={}",
                        ev.kind,
                        ev.dev,
                        ev.ino,
                        ev.ret,
                        ev.mode,
                        String::from_utf8_lossy(comm)
                    ));
                }
                _ => show(&format!(
                    "  {:?} {}",
                    r.kind,
                    String::from_utf8_lossy(&r.payload).escape_debug()
                )),
            }
        }
    }
}

/// The response's lines in the report.
fn response_of(r: &serde_json::Value) -> Vec<String> {
    r["native"]["observer"]["response"]
        .as_array()
        .unwrap_or_else(|| panic!("no response in the report: {r}"))
        .iter()
        .map(|l| l.as_str().unwrap_or_default().to_owned())
        .collect()
}

#[track_caller]
fn has_step(lines: &[String], prefix: &str) {
    assert!(
        lines.iter().any(|l| l.starts_with(prefix)),
        "no step {prefix:?} in {lines:#?}"
    );
}

/// The response's records in the run's journal, after its violation: the
/// violation is the first, journaled before any step.
fn journaled_response(s: &Setup, run: RunId) -> Vec<String> {
    let scan = closed(s, run);
    let steps: Vec<String> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect();
    assert!(
        steps.first().is_some_and(|l| l.starts_with("violation ")),
        "the violation is not journaled first: {steps:#?}"
    );
    steps
}

fn violation_response() {
    let s = Setup::new("respond");
    let svc = start(&s);
    let (r, run, took) = violating_run(&s, "respond", &svc);
    assert!(took < 60.0, "the run was not ended: {took:.1} s");
    assert_eq!(r["native"]["observer"]["verdict"], "violated", "{r}");
    let lines = response_of(&r);
    for step in [
        "violation seq=",
        "revoke status=not-applicable scope=registered-brokers brokers=0",
        "freeze status=confirmed actuator=service errno=0 ",
        "kill-by-origin status=confirmed ",
        "cgroup-kill status=confirmed actuator=service errno=0 ",
        "summary revoke=not-applicable freeze=confirmed freeze_actuator=service kill_by_origin=confirmed cgroup_kill=confirmed cgroup_kill_actuator=service",
    ] {
        has_step(&lines, step);
    }
    // One row per task, in the journal; the report counts them. The run's
    // init, sh and its two sleeps at least.
    let rows: u64 = lines
        .iter()
        .find_map(|l| l.strip_prefix("task-rows="))
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let steps = journaled_response(&s, run);
    let journaled_rows = steps.iter().filter(|l| l.starts_with("kill-task ")).count();
    show(&format!("respond: {rows} task rows; journal: {steps:#?}"));
    assert!(rows >= 3, "{rows} task rows");
    assert_eq!(rows, journaled_rows as u64);
    let status = s.status_log();
    assert!(
        status
            .lines()
            .any(|l| l.starts_with(&format!("RESPOND admitted={run} "))
                && l.contains(" latched=1 synced=1 dropped=0 notified=1 ")),
        "no RESPOND line for run {run}:\n{status}"
    );
}

/// The test LSM, attached, refusing `uid`'s writes to the cgroup files.
fn refuse_cgroup_writes(uid: u32) -> aya::Ebpf {
    let btf = aya::Btf::from_sys_fs().expect("kernel BTF");
    let mut ebpf = aya::EbpfLoader::new()
        .btf(&btf)
        .load(REFUSE_OBJECT)
        .expect("load the refusing LSM");
    {
        let p: &mut aya::programs::Lsm = ebpf
            .program_mut("refuse_cgroup_write")
            .expect("the program")
            .try_into()
            .expect("an LSM program");
        p.load("file_permission", &btf).expect("load it");
        p.attach().expect("attach it");
    }
    let mut cfg: aya::maps::Array<&mut aya::maps::MapData, u64> =
        aya::maps::Array::try_from(ebpf.map_mut("refuse_cfg").expect("refuse_cfg"))
            .expect("an array");
    cfg.set(0, &u64::from(uid), 0).expect("set the UID");
    ebpf
}

fn refused_count(ebpf: &mut aya::Ebpf) -> u64 {
    let cfg: aya::maps::Array<&mut aya::maps::MapData, u64> =
        aya::maps::Array::try_from(ebpf.map_mut("refuse_cfg").expect("refuse_cfg"))
            .expect("an array");
    cfg.get(&1, 0).expect("the count")
}

fn launcher_fallback() {
    let s = Setup::new("fallback");
    let svc = start(&s);
    let mut lsm = refuse_cgroup_writes(SERVICE_UID);
    let (r, run, took) = violating_run(&s, "fallback", &svc);
    let refused = refused_count(&mut lsm);
    drop(lsm);
    show(&format!(
        "fallback: the kernel refused the service {refused} writes"
    ));
    assert!(took < 60.0, "the run was not ended: {took:.1} s");
    let lines = response_of(&r);
    for step in [
        "freeze status=confirmed actuator=launcher errno=13 launcher_errno=0 ",
        "kill-by-origin status=confirmed ",
        "cgroup-kill status=confirmed actuator=launcher errno=13 launcher_errno=0 ",
        "summary revoke=not-applicable freeze=confirmed freeze_actuator=launcher kill_by_origin=confirmed cgroup_kill=confirmed cgroup_kill_actuator=launcher",
    ] {
        has_step(&lines, step);
    }
    assert_eq!(refused, 2, "the service's two writes were refused");
    let _ = journaled_response(&s, run);
}

/// A command that first fills its journal past the service's bound (64
/// MiB: 600,000 one-byte writes, each a record), paced at 50 ms a thousand
/// so the ring keeps up (an event lost to the ring is not judged live),
/// and then violates as [`VIOLATING`] does.
const FILLING: [&str; 3] = [
    "sh",
    "-c",
    "sleep 100 & for ((i = 0; i < 600; i++)); do for ((j = 0; j < 1000; j++)); do echo -n x; done; sleep 0.05; done > /tmp/fill; echo x >&0; sleep 100",
];

/// A run that filled its journal before it violated (review th-3qksqy):
/// the bound has dropped its later events, yet the violation and every
/// step of the response are in its journal, the status log says the
/// evidence was latched with nothing dropped, and the run is ended.
fn full_journal_violation() {
    let s = Setup::new("jfull");
    let svc = start(&s);
    let (r, run, took) = violating_run_of(&s, "jfull", &svc, &FILLING, 240);
    show(&format!("full: ended after {took:.1} s"));
    let status = s.status_log();
    assert!(
        status
            .lines()
            .any(|l| l == format!("GAP run={run} reason=size-bound")),
        "the journal did not reach its bound, so this shows nothing:\n{status}"
    );
    // Not clean: the bound dropped events. The response is reported.
    assert_ne!(r["native"]["observer"]["verdict"], "clean", "{r}");
    let lines = response_of(&r);
    for step in [
        "violation seq=",
        "freeze status=confirmed ",
        "kill-by-origin status=confirmed ",
        "cgroup-kill status=confirmed ",
        "summary revoke=not-applicable freeze=confirmed",
    ] {
        has_step(&lines, step);
    }
    let steps = journaled_response(&s, run);
    show(&format!("full: journal: {steps:#?}"));
    has_step(&steps, "summary ");
    assert!(
        status
            .lines()
            .any(|l| l.starts_with(&format!("RESPOND admitted={run} "))
                && l.contains(" latched=1 synced=1 dropped=0 ")),
        "no latched RESPOND line for run {run}:\n{status}"
    );
}

// ---- the detector's bound and the recovery's response (review of bn-1yt3) ----

/// Where the staging puts a copy of this binary, for a run to execute: the
/// run reads `/usr`, not the build tree.
const HELPER: &str = "/usr/bin/guest-observed-helper";

/// `--socketpairs N`: makes N Unix socket pairs and closes them, 1000 at a
/// time with a 40 ms pause, then exits 0. Each pair is two connection
/// records (`K_UNIX_PEER`), each of a new serial.
fn socketpairs(args: &[String]) {
    let n: u64 = args
        .first()
        .and_then(|a| a.parse().ok())
        .expect("--socketpairs N");
    for i in 0..n {
        let mut fds = [0_i32; 2];
        // SAFETY: socketpair fills the array; both ends are closed.
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        if r != 0 {
            eprintln!("socketpair {i}: {}", io::Error::last_os_error());
            std::process::exit(2);
        }
        // SAFETY: closing the two descriptors just made.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        if i % 1000 == 999 {
            std::thread::sleep(Duration::from_millis(40));
        }
    }
}

/// The helper's pace in its `--net` modes: a 40 ms pause after each
/// `PACE` operations, as the re-check's experiments (review B1 of
/// bn-1yt3) paced theirs.
const PACE: u64 = 250;

fn pace(i: u64) {
    if i % PACE == PACE - 1 {
        std::thread::sleep(Duration::from_millis(40));
    }
}

fn net_fail(what: &str) -> ! {
    eprintln!("net: {what}: {}", io::Error::last_os_error());
    std::process::exit(3);
}

/// `--net MODE N`, the run's side of the detector's cases (review B1 of
/// bn-1yt3), each exiting 0 when it is not ended:
///
/// - `dgram-connected`: a Unix stream pair made first and left silent;
///   then a `SOCK_DGRAM` socket bound at `dgram.sock` in the working
///   directory, and another connected to it once (as glibc's syslog(3)
///   connects to `/dev/log`), N datagrams sent on it and each received;
///   then one byte on the stream pair, and a sleep of 3 s, so that the
///   service judges that send while the run lives. Each datagram is a
///   connection record of a new serial.
/// - `dgram-pair`: the same over a `SOCK_DGRAM` socket pair.
/// - `connects`: N loopback TCP connections to a listener of its own,
///   each accepted and closed with nothing sent: two serials each.
/// - `stale`: one loopback TCP connection made first and left silent,
///   then N more as `connects`, then one byte sent on the first, then a
///   sleep of 120 s, in which the response must end it.
/// - `churn PAIRS TCP SLEEP` (bn-1wy5): one loopback TCP connection and
///   one Unix stream pair made first and left silent; then PAIRS Unix
///   stream pairs made and closed, then TCP loopback connections as
///   `connects`; then one byte sent on the silent connection and one on
///   the silent pair, each received, then a sleep of SLEEP s.
/// - `race N` (bn-1wy5, its review): sends racing the close of their
///   sockets ([`race`]).
/// - `stdin-fd N` (bn-sfo4): one descriptor received with `SCM_RIGHTS` on
///   standard input, then N bytes written on it with one write(2); says on
///   standard error how many it wrote.
fn net(args: &[String]) {
    let mode = args.first().map(String::as_str).expect("--net MODE N");
    if mode == "churn" {
        let arg = |i: usize| -> u64 {
            args.get(i)
                .and_then(|a| a.parse().ok())
                .expect("--net churn PAIRS TCP SLEEP")
        };
        churn(arg(1), arg(2), arg(3));
        return;
    }
    let n: u64 = args
        .get(1)
        .and_then(|a| a.parse().ok())
        .expect("--net MODE N");
    match mode {
        "dgram-connected" | "dgram-pair" => datagrams(mode == "dgram-pair", n),
        "race" => race(n),
        "mptcp" => mptcp_probe(),
        "stdin-fd" => {
            let buf = vec![b'h'; usize::try_from(n).expect("N")];
            let fd = recv_fd(0);
            if fd < 0 {
                net_fail("receive a descriptor on standard input");
            }
            // SAFETY: a write of the buffer's length from a live buffer.
            let r = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
            if r < 0 {
                net_fail("write on the received descriptor");
            }
            eprintln!("stdin-fd: wrote {r} bytes");
        }
        "connects" => {
            let l =
                std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|_| net_fail("listen"));
            connects(&l, n);
        }
        "stale" => {
            let l =
                std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|_| net_fail("listen"));
            let addr = l.local_addr().expect("the listener's address");
            let mut first =
                std::net::TcpStream::connect(addr).unwrap_or_else(|_| net_fail("connect"));
            let (mut served, _) = l.accept().unwrap_or_else(|_| net_fail("accept"));
            connects(&l, n);
            first
                .write_all(b"x")
                .unwrap_or_else(|_| net_fail("send on the first"));
            let mut b = [0_u8; 1];
            served
                .read_exact(&mut b)
                .unwrap_or_else(|_| net_fail("recv on the first"));
            std::thread::sleep(Duration::from_secs(120));
        }
        _ => panic!("--net {mode}"),
    }
}

/// N short loopback connections to `l`, each accepted and closed, the
/// accepted end first (its `TIME_WAIT` holds no ephemeral port).
fn connects(l: &std::net::TcpListener, n: u64) {
    let addr = l.local_addr().expect("the listener's address");
    for i in 0..n {
        let c = std::net::TcpStream::connect(addr)
            .unwrap_or_else(|_| net_fail(&format!("connect {i}")));
        let (a, _) = l
            .accept()
            .unwrap_or_else(|_| net_fail(&format!("accept {i}")));
        drop(a);
        drop(c);
        pace(i);
    }
}

/// `--net churn PAIRS TCP SLEEP` ([`net`]).
fn churn(pairs: u64, tcp: u64, sleep: u64) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|_| net_fail("listen"));
    let addr = l.local_addr().expect("the listener's address");
    let mut first = std::net::TcpStream::connect(addr).unwrap_or_else(|_| net_fail("connect"));
    let (mut served, _) = l.accept().unwrap_or_else(|_| net_fail("accept"));
    let (mut a, mut b) = UnixStream::pair().unwrap_or_else(|_| net_fail("socketpair"));
    for i in 0..pairs {
        let p = UnixStream::pair().unwrap_or_else(|_| net_fail(&format!("socketpair {i}")));
        drop(p);
        pace(i);
    }
    connects(&l, tcp);
    let mut byte = [0_u8; 1];
    first
        .write_all(b"x")
        .unwrap_or_else(|_| net_fail("send on the first connection"));
    served
        .read_exact(&mut byte)
        .unwrap_or_else(|_| net_fail("recv on the first connection"));
    a.write_all(b"x")
        .unwrap_or_else(|_| net_fail("send on the first pair"));
    b.read_exact(&mut byte)
        .unwrap_or_else(|_| net_fail("recv on the first pair"));
    // Judged live, while the run has a task (review FN4 of bn-1yt3).
    std::thread::sleep(Duration::from_secs(sleep));
}

/// The Unix stream pairs [`race`] leaves to the kernel's garbage
/// collector.
const CYCLES: u64 = 16;

/// Sends one byte and the descriptor `fd` (`SCM_RIGHTS`) on the Unix
/// socket `on`; true when the byte was sent.
fn send_fd(on: i32, fd: i32) -> bool {
    let mut cbuf = [0_u64; 8]; // aligned for cmsghdr
    let mut byte = *b"f";
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: the message names this frame's buffers, its control buffer
    // holds one cmsghdr and an int; `sendmsg` reads them during the call.
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &raw mut iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf.as_mut_ptr().cast();
        m.msg_controllen = libc::CMSG_SPACE(4) as _;
        let c = libc::CMSG_FIRSTHDR(&raw const m);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        std::ptr::copy_nonoverlapping((&raw const fd).cast::<u8>(), libc::CMSG_DATA(c), 4);
        libc::sendmsg(on, &raw const m, libc::MSG_NOSIGNAL) == 1
    }
}

/// Receives one byte and one descriptor on the Unix socket `from`; -1
/// when none came.
fn recv_fd(from: i32) -> i32 {
    let mut cbuf = [0_u64; 8]; // aligned for cmsghdr
    let mut byte = [0_u8];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: as in `send_fd`; the descriptor is read from a control
    // message the kernel wrote.
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &raw mut iov;
        m.msg_iovlen = 1;
        m.msg_control = cbuf.as_mut_ptr().cast();
        m.msg_controllen = std::mem::size_of_val(&cbuf) as _;
        if libc::recvmsg(from, &raw mut m, 0) != 1 {
            return -1;
        }
        let c = libc::CMSG_FIRSTHDR(&raw const m);
        if c.is_null() {
            return -1;
        }
        let mut got = -1_i32;
        std::ptr::copy_nonoverlapping(libc::CMSG_DATA(c), (&raw mut got).cast::<u8>(), 4);
        got
    }
}

/// `--net race N` (bn-1wy5, from its review's experiment). First,
/// [`CYCLES`] Unix stream pairs, each end sent in flight to the other
/// (`SCM_RIGHTS`) and both closed: only the kernel's garbage collector
/// frees them, in a task of its own, never the run's, so their releases
/// are written outside the run's tasks. Then N rounds, each on a new
/// loopback TCP connection or Unix stream pair, of sends that race the
/// close of their socket from another thread or process:
///
/// 0. a thread sends with `send`, the main thread closes the sending end;
/// 1. a thread sends with `write`, the main thread closes the peer first;
/// 2. a forked child sends and exits without closing, the parent closes
///    its copies at once, so the socket dies at the child's exit;
/// 3. the sending end is passed with `SCM_RIGHTS` over a carrier pair and
///    closed here while in flight; a thread receives it, sends with
///    `sendmsg` and closes;
/// 4. a thread sends with `sendfile` from a file, the main thread closes
///    the sending end.
///
/// Before the rounds, a Unix stream listener is bound in the working
/// directory, connected to and accepted, then closed while its connection
/// lives; after the rounds one byte is sent on that connection, whose peer
/// is the released listener. Then a sleep of 3 s, every other socket
/// closed.
fn race(n: u64) {
    use std::os::fd::IntoRawFd;
    for i in 0..CYCLES {
        let (a, b) = UnixStream::pair().unwrap_or_else(|_| net_fail(&format!("cycle {i}")));
        let (a, b) = (a.into_raw_fd(), b.into_raw_fd());
        if !send_fd(a, a) || !send_fd(b, b) {
            net_fail(&format!("cycle {i}: SCM_RIGHTS"));
        }
        // SAFETY: closes descriptors this loop owns.
        unsafe {
            libc::close(a);
            libc::close(b);
        }
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|_| net_fail("listen"));
    let addr = l.local_addr().expect("the listener's address");
    let ul = std::os::unix::net::UnixListener::bind("race.sock")
        .unwrap_or_else(|_| net_fail("bind race.sock"));
    let mut uc = UnixStream::connect("race.sock").unwrap_or_else(|_| net_fail("connect race.sock"));
    let (mut ua, _) = ul.accept().unwrap_or_else(|_| net_fail("accept race.sock"));
    drop(ul);
    let _ = std::fs::remove_file("race.sock");
    std::fs::write("race.dat", [b'x'; 64]).unwrap_or_else(|_| net_fail("write race.dat"));
    let dat = std::fs::File::open("race.dat")
        .unwrap_or_else(|_| net_fail("open race.dat"))
        .into_raw_fd();
    for i in 0..n {
        let (tx, rx) = if i % 2 == 0 {
            let c = std::net::TcpStream::connect(addr)
                .unwrap_or_else(|_| net_fail(&format!("connect {i}")));
            let (a, _) = l
                .accept()
                .unwrap_or_else(|_| net_fail(&format!("accept {i}")));
            (c.into_raw_fd(), a.into_raw_fd())
        } else {
            let (a, b) = UnixStream::pair().unwrap_or_else(|_| net_fail(&format!("pair {i}")));
            (a.into_raw_fd(), b.into_raw_fd())
        };
        race_round(i, tx, rx, dat);
        pace(i * 8);
        if i % 32 == 31 {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    let mut byte = [0_u8; 1];
    uc.write_all(b"x")
        .unwrap_or_else(|_| net_fail("send to the closed listener's connection"));
    ua.read_exact(&mut byte)
        .unwrap_or_else(|_| net_fail("recv on the closed listener's connection"));
    drop((uc, ua, l));
    // SAFETY: closes the file this function opened.
    unsafe {
        libc::close(dat);
    }
    std::thread::sleep(Duration::from_secs(3));
}

/// The sends each round of [`race`] makes.
const RACE_SENDS: usize = 16;

/// Round 3 of [`race`]'s receiving thread: receives a socket on `from`,
/// sends on it with `sendmsg` and closes it.
fn sendmsg_received(from: &UnixStream) {
    let got = recv_fd(from.as_raw_fd());
    if got < 0 {
        return;
    }
    let mut out = *b"y";
    let mut iov = libc::iovec {
        iov_base: out.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: the message names this frame's buffer; `got` is the
    // descriptor received, closed here once.
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        m.msg_iov = &raw mut iov;
        m.msg_iovlen = 1;
        for _ in 0..RACE_SENDS {
            libc::sendmsg(got, &raw const m, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL);
        }
        libc::close(got);
    }
}

/// Round `i` of [`race`] on its socket `tx` and its peer `rx`; `dat` the
/// file `sendfile` reads.
fn race_round(i: u64, tx: i32, rx: i32, dat: i32) {
    let spin = |k: u64| {
        for _ in 0..(k % 13) * 40 {
            std::hint::spin_loop();
        }
    };
    let variant = (i / 2) % 5;
    // SAFETY: plain calls on descriptors this round owns; a sender
    // thread is joined before the round ends, so no descriptor number
    // is reused while it runs.
    unsafe {
        match variant {
            0 | 1 | 4 => {
                let t = std::thread::spawn(move || {
                    for _ in 0..RACE_SENDS {
                        match variant {
                            0 => {
                                libc::send(
                                    tx,
                                    b"x".as_ptr().cast(),
                                    1,
                                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                                );
                            }
                            1 => {
                                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                                libc::write(tx, b"x".as_ptr().cast(), 1);
                            }
                            _ => {
                                let mut off: libc::off_t = 0;
                                libc::sendfile(tx, dat, &raw mut off, 8);
                            }
                        }
                    }
                });
                spin(i);
                if variant == 1 {
                    libc::close(rx);
                    let _ = t.join();
                    libc::close(tx);
                } else {
                    libc::close(tx);
                    let _ = t.join();
                    libc::close(rx);
                }
            }
            2 => {
                let pid = libc::fork();
                if pid < 0 {
                    net_fail("fork");
                }
                if pid == 0 {
                    for _ in 0..RACE_SENDS {
                        libc::send(
                            tx,
                            b"x".as_ptr().cast(),
                            1,
                            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                        );
                    }
                    libc::_exit(0);
                }
                libc::close(tx);
                libc::close(rx);
                let mut st = 0;
                libc::waitpid(pid, &raw mut st, 0);
            }
            _ => {
                let (carrier, from) =
                    UnixStream::pair().unwrap_or_else(|_| net_fail("carrier pair"));
                if !send_fd(carrier.as_raw_fd(), tx) {
                    net_fail("sendmsg SCM_RIGHTS");
                }
                // In flight: the carrier's queue holds the socket.
                libc::close(tx);
                let t = std::thread::spawn(move || sendmsg_received(&from));
                spin(i);
                libc::close(rx);
                let _ = t.join();
            }
        }
    }
}

/// The bytes the MPTCP probe would send, and its plain TCP send.
const MPTCP_LEN: usize = 7777;
const PLAIN_LEN: usize = 7778;

/// `--net mptcp N` (bn-31ov): an MPTCP socket (protocol 262), and if it is
/// made, `MPTCP_LEN` bytes sent on it to a loopback listener of the
/// helper's; then a plain TCP connection to the listener, `TCP_ULP` "tls"
/// asked for on it, and `PLAIN_LEN` bytes sent on it and received. Each
/// step says on standard error what it got: `mptcp: socket: errno N` or
/// `mptcp: the listener received N bytes`, `tcp_ulp: errno N` or
/// `tcp_ulp: set`, and `tcp: N bytes received`.
fn mptcp_probe() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|_| net_fail("listen"));
    let addr = l.local_addr().expect("the listener's address");
    let std::net::SocketAddr::V4(v4) = addr else {
        net_fail("the listener's address is not IPv4");
    };
    let big = [b'm'; PLAIN_LEN];
    let mut sink = [0_u8; 2 * PLAIN_LEN];
    // SAFETY: plain socket calls on a descriptor this block owns.
    unsafe {
        let m = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 262);
        if m < 0 {
            let e = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            eprintln!("mptcp: socket: errno {e}");
        } else {
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET");
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from(*v4.ip()).to_be();
            let len = libc::socklen_t::try_from(std::mem::size_of_val(&sa)).expect("short");
            if libc::connect(m, (&raw const sa).cast(), len) != 0 {
                net_fail("connect mptcp");
            }
            let (mut a, _) = l.accept().unwrap_or_else(|_| net_fail("accept mptcp"));
            let sent = libc::send(m, big.as_ptr().cast(), MPTCP_LEN, libc::MSG_NOSIGNAL);
            libc::close(m);
            let mut got = 0;
            if sent > 0 {
                while let Ok(k @ 1..) = a.read(&mut sink) {
                    got += k;
                }
            }
            eprintln!("mptcp: the listener received {got} bytes");
        }
    }
    let mut c = std::net::TcpStream::connect(addr).unwrap_or_else(|_| net_fail("connect tcp"));
    let (mut a, _) = l.accept().unwrap_or_else(|_| net_fail("accept tcp"));
    // SAFETY: setsockopt on a live socket with a live 3-byte name.
    let ulp = unsafe {
        libc::setsockopt(
            c.as_raw_fd(),
            libc::SOL_TCP,
            libc::TCP_ULP,
            c"tls".as_ptr().cast(),
            3,
        )
    };
    if ulp == 0 {
        eprintln!("tcp_ulp: set");
    } else {
        let e = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("tcp_ulp: errno {e}");
    }
    c.write_all(&big).unwrap_or_else(|_| net_fail("send tcp"));
    a.read_exact(&mut sink[..PLAIN_LEN])
        .unwrap_or_else(|_| net_fail("recv tcp"));
    eprintln!("tcp: {PLAIN_LEN} bytes received");
}

/// `--net dgram-connected|dgram-pair N`.
fn datagrams(pair: bool, n: u64) {
    let mut stream = [0_i32; 2];
    let mut buf = [0_u8; 64];
    // SAFETY: plain socket calls on descriptors this function owns, which
    // the exit closes.
    unsafe {
        if libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            stream.as_mut_ptr(),
        ) != 0
        {
            net_fail("socketpair stream");
        }
        let (tx, rx) = if pair {
            let mut fds = [0_i32; 2];
            if libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            ) != 0
            {
                net_fail("socketpair dgram");
            }
            fds.into()
        } else {
            let mut a: libc::sockaddr_un = std::mem::zeroed();
            a.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).expect("AF_UNIX");
            for (d, b) in a.sun_path.iter_mut().zip(b"dgram.sock") {
                *d = (*b).cast_signed();
            }
            let len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_un>())
                .expect("a sockaddr_un's size");
            let rx = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            let tx = libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if rx < 0 || tx < 0 {
                net_fail("socket");
            }
            if libc::bind(rx, std::ptr::addr_of!(a).cast(), len) != 0 {
                net_fail("bind dgram.sock");
            }
            if libc::connect(tx, std::ptr::addr_of!(a).cast(), len) != 0 {
                net_fail("connect dgram.sock");
            }
            (tx, rx)
        };
        let line = b"<14>helper: a line a daemon logs\n";
        for i in 0..n {
            if libc::send(tx, line.as_ptr().cast(), line.len(), libc::MSG_NOSIGNAL) < 0 {
                net_fail(&format!("send {i}"));
            }
            if libc::recv(rx, buf.as_mut_ptr().cast(), buf.len(), 0) < 0 {
                net_fail(&format!("recv {i}"));
            }
            pace(i);
        }
        if libc::send(stream[0], b"x".as_ptr().cast(), 1, libc::MSG_NOSIGNAL) != 1 {
            net_fail("send on the stream pair");
        }
        if libc::recv(stream[1], buf.as_mut_ptr().cast(), 1, 0) != 1 {
            net_fail("recv on the stream pair");
        }
    }
    // The service judges a run's records only while it has a task: the
    // stream send is judged live, not after the run has ended (review FN4
    // of bn-1yt3).
    std::thread::sleep(Duration::from_secs(3));
}

/// The service's peak resident memory (`VmHWM`), in KiB.
fn peak_kib(svc: &Svc) -> u64 {
    let pid = svc.child.as_ref().expect("the service").id();
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("the service's status")
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM")
}

/// The verdict's reasons in the report.
fn reasons_of(r: &serde_json::Value) -> Vec<String> {
    r["native"]["observer"]["reasons"]
        .as_array()
        .map_or_else(Vec::new, |a| {
            a.iter()
                .map(|w| w.as_str().unwrap_or_default().to_owned())
                .collect()
        })
}

/// What one run of the helper (`HELPER ARGS`) under a fresh service did:
/// its exit code, the seconds it took, its report and its run, and the
/// service's peak memory before and after (KiB).
struct HelperRun {
    name: String,
    /// Dropped before `s`, as a case's locals are.
    svc: Svc,
    s: Setup,
    code: i32,
    took: f64,
    r: serde_json::Value,
    run: RunId,
    peak: (u64, u64),
}

fn helper_run(name: &str, args: &[&str]) -> HelperRun {
    helper_run_as(name, args, None, Duration::from_secs(300))
}

/// [`helper_run`] under the planted service `plant` when one is named,
/// waiting `limit` for the run.
fn helper_run_as(name: &str, args: &[&str], plant: Option<&str>, limit: Duration) -> HelperRun {
    helper_run_io(name, args, plant, limit, Io::default())
}

/// [`helper_run_as`] with the launcher's standard streams set by `io`.
fn helper_run_io(
    name: &str,
    args: &[&str],
    plant: Option<&str>,
    limit: Duration,
    io: Io,
) -> HelperRun {
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let before = peak_kib(&svc);
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let t = Instant::now();
    let mut command = vec![HELPER];
    command.extend_from_slice(args);
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &command,
        io,
        &err,
    );
    let code = wait(&mut c, limit);
    let took = t.elapsed().as_secs_f64();
    let after = peak_kib(&svc);
    show(&format!(
        "{name}: playpen exit {code} after {took:.1} s; service peak {before} KiB -> {after} KiB; stderr:\n{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    let r = report(&rep);
    show(&format!("{name}: stop_reason {}", r["stop_reason"]));
    show(&format!("{name}: observer {}", r["native"]["observer"]));
    let run = run_of(&r);
    HelperRun {
        name: name.to_owned(),
        svc,
        s,
        code,
        took,
        r,
        run,
        peak: (before, after),
    }
}

/// The guest's `/out` holds 256 MiB, and these runs' journals near 64 MiB
/// each: once a case is done its service is stopped and its run's journal
/// removed, so the next case's service has room.
impl Drop for HelperRun {
    fn drop(&mut self) {
        if let Some(mut c) = self.svc.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = std::fs::remove_file(
            self.s
                .journal_dir()
                .join(format!("run-{}.journal", self.run)),
        );
    }
}

impl HelperRun {
    /// The run's status-log lines of `word`.
    fn status(&self, word: &str) -> Vec<String> {
        self.s
            .status_log()
            .lines()
            .filter(|l| {
                l.starts_with(&format!("{word} run={} ", self.run))
                    || l.starts_with(&format!("{word} admitted={} ", self.run))
            })
            .map(str::to_owned)
            .collect()
    }

    /// The journal's event records of sensor kind `kind`, and its
    /// response's records.
    fn journal(&self, kind: u16) -> (usize, Vec<String>) {
        let scan = closed(&self.s, self.run);
        let events = scan
            .records
            .iter()
            .filter(|x| x.kind == Kind::Event)
            .filter_map(|x| SensorRecord::decode(&x.payload).ok())
            .filter(|e| e.kind == kind)
            .count();
        let steps = scan
            .records
            .iter()
            .filter(|x| x.kind == Kind::Respond)
            .map(|x| String::from_utf8_lossy(&x.payload).into_owned())
            .collect();
        (events, steps)
    }

    /// The run ran to its end, was not ended by the service, and its
    /// verdict reads clean; its journal holds at least `n` records of
    /// `kind`. (A ring loss would read incomplete for `loss-`, `gap-`,
    /// `close-` and `isolate` reasons together: the allowance for `loss-`
    /// alone matched none, review FN5 of bn-1yt3.)
    #[track_caller]
    fn ran_on(&self, kind: u16, n: u64) {
        let name = &self.name;
        assert_eq!(
            self.code,
            0,
            "{name}: {}; service: {}",
            self.r,
            self.svc.stderr()
        );
        assert!(self.r["stop_reason"].is_null(), "{name}: {}", self.r);
        for word in ["WATCH-OVERFLOW", "RESPOND"] {
            assert_eq!(self.status(word), Vec::<String>::new(), "{name}");
        }
        let reasons = reasons_of(&self.r);
        let verdict = &self.r["native"]["observer"]["verdict"];
        assert_eq!(verdict, "clean", "{name}: reasons {reasons:?}");
        let (events, steps) = self.journal(kind);
        show(&format!(
            "{name}: {events} records of kind {kind}; verdict {verdict} {reasons:?}"
        ));
        assert!(steps.is_empty(), "{name}: {steps:#?}");
        assert!(
            events as u64 >= n,
            "{name}: {events} records of kind {kind}"
        );
    }
}

/// `K_UNIX_DGRAM`, `K_TCP`, `K_INET_CONNECT`.
const K_UNIX_DGRAM: u16 = 63;
const K_TCP: u16 = 64;
const K_INET_CONNECT: u16 = 66;
/// A send through no hooked function (bn-sfo4).
const K_SEND_UNHOOKED: u16 = 93;

/// bn-31ov (review O1 of bn-1wy5): under the profile's filter a run's
/// MPTCP socket, whose sends no hook records, is refused with `EPERM`, and
/// so is `TCP_ULP` (kernel TLS sends through no hook either; the guest has
/// no `tls` module, so without the refusal the call fails with `ENOENT`).
/// The plain TCP send beside them is recorded once, on its connection, and
/// the run reads clean. A filter that allows protocol 262 fails the case:
/// the MPTCP socket is made and its bytes reach the listener.
fn mptcp_refused() {
    let h = helper_run("mptcp", &["--net", "mptcp", "1"]);
    let name = &h.name;
    let err = std::fs::read_to_string(h.s.dir.join(format!("{name}.stderr"))).unwrap_or_default();
    for want in [
        format!("mptcp: socket: errno {}", libc::EPERM),
        format!("tcp_ulp: errno {}", libc::EPERM),
        format!("tcp: {PLAIN_LEN} bytes received"),
    ] {
        assert!(
            err.lines().any(|l| l == want),
            "{name}: no line {want:?} in its standard error:\n{err}"
        );
    }
    h.ran_on(K_TCP, 1);
    let sends: Vec<SensorRecord> = closed(&h.s, h.run)
        .records
        .iter()
        .filter(|x| x.kind == Kind::Event)
        .filter_map(|x| SensorRecord::decode(&x.payload).ok())
        .filter(|e| e.kind == K_TCP && e.ret > 0)
        .collect();
    show(&format!("{name}: K_TCP records that sent bytes: {sends:?}"));
    let plain: Vec<&SensorRecord> = sends
        .iter()
        .filter(|e| usize::try_from(e.a1) == Ok(PLAIN_LEN))
        .collect();
    assert_eq!(plain.len(), 1, "{name}: {sends:?}");
    assert_eq!(
        i64::try_from(PLAIN_LEN),
        Ok(plain[0].ret),
        "{name}: {plain:?}"
    );
    assert_ne!(
        plain[0].a2, 0,
        "{name}: the send names no connection: {plain:?}"
    );
    assert!(
        sends.iter().all(|e| usize::try_from(e.a1) != Ok(MPTCP_LEN)),
        "{name}: {sends:?}"
    );
}

/// Brings the guest's loopback interface up: it boots down, and the test's
/// own listener is on it (the runs have their own namespace).
fn lo_up() {
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(s >= 0, "socket for lo: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(b"lo\0") {
        *d = b.cast_signed();
    }
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write a live ifreq.
    unsafe {
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut ifr),
            0
        );
        ifr.ifr_ifru.ifru_flags |= 1; // IFF_UP
        assert_eq!(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            0
        );
    }
}

/// bn-sfo4 (bn-31ov's review F1, through `playpen run`): an MPTCP socket
/// the test made, connected to its own loopback listener, is passed with
/// `SCM_RIGHTS` over the Unix socket pair whose other end is the command's
/// standard input, and the helper receives it and writes `MPTCP_LEN` bytes
/// on it (`--net stdin-fd`). The profile's filter never judged its `socket()`, and
/// its send passes `mptcp_sendmsg`, which no hook records: the service's
/// sensor checks the send and the run reads incomplete,
/// `unhooked-send-mptcp`, with one `K_SEND_UNHOOKED` record, while the
/// listener got every byte. Under the planted service whose sensor does not
/// check sends (`nobackstop`) the same run reads clean.
fn mptcp_handed_in() {
    lo_up();
    for plant in [None, Some("nobackstop")] {
        let name = if plant.is_some() {
            "handed-plant"
        } else {
            "handed"
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
        let std::net::SocketAddr::V4(at) = listener.local_addr().expect("its address") else {
            panic!("the listener's address is not IPv4");
        };
        // SAFETY: socket calls on a descriptor owned below and plain data.
        let m = unsafe {
            let m = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 262);
            assert!(m >= 0, "an MPTCP socket: {}", io::Error::last_os_error());
            let m = OwnedFd::from_raw_fd(m);
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::sa_family_t::try_from(libc::AF_INET).expect("AF_INET");
            sa.sin_port = at.port().to_be();
            sa.sin_addr.s_addr = u32::from(*at.ip()).to_be();
            let len = libc::socklen_t::try_from(std::mem::size_of_val(&sa)).expect("short");
            assert_eq!(
                libc::connect(m.as_raw_fd(), (&raw const sa).cast(), len),
                0,
                "connect the MPTCP socket: {}",
                io::Error::last_os_error()
            );
            m
        };
        let (mut accepted, _) = listener.accept().expect("accept the MPTCP connection");
        let (ours, theirs) = UnixStream::pair().expect("a Unix stream pair");
        assert!(
            send_fd(ours.as_raw_fd(), m.as_raw_fd()),
            "pass the MPTCP socket: {}",
            io::Error::last_os_error()
        );
        drop(m);
        let s = Setup::new(name);
        let svc = start_as(&s, false, plant);
        let rep = s.op().join(format!("{name}.json"));
        let err = s.dir.join(format!("{name}.stderr"));
        let n = MPTCP_LEN.to_string();
        let mut child = launch(
            &s.config,
            &["--report", rep.to_str().expect("path")],
            &[HELPER, "--net", "stdin-fd", &n],
            Io {
                stdin_fd: Some(OwnedFd::from(theirs)),
                ..Io::default()
            },
            &err,
        );
        let code = wait(&mut child, Duration::from_secs(120));
        accepted
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a read timeout");
        let mut got = 0;
        let mut sink = [0_u8; 4096];
        while got < MPTCP_LEN {
            match accepted.read(&mut sink) {
                Ok(k @ 1..) => got += k,
                _ => break,
            }
        }
        let stderr = std::fs::read_to_string(&err).unwrap_or_default();
        let r = report(&rep);
        let run = run_of(&r);
        let reasons = reasons_of(&r);
        let verdict = &r["native"]["observer"]["verdict"];
        let unhooked = closed(&s, run)
            .records
            .iter()
            .filter(|x| x.kind == Kind::Event)
            .filter_map(|x| SensorRecord::decode(&x.payload).ok())
            .filter(|e| e.kind == K_SEND_UNHOOKED)
            .count();
        show(&format!(
            "{name}: playpen exit {code}; the listener got {got} bytes; verdict {verdict} {reasons:?}; {unhooked} K_SEND_UNHOOKED; stderr:\n{stderr}"
        ));
        assert_eq!(code, 0, "{name}: {r}; service: {}", svc.stderr());
        assert!(
            stderr
                .lines()
                .any(|l| l == format!("stdin-fd: wrote {MPTCP_LEN} bytes")),
            "{name}: {stderr}"
        );
        assert_eq!(got, MPTCP_LEN, "{name}: the listener's bytes");
        if plant.is_some() {
            assert_eq!(verdict, "clean", "{name}: reasons {reasons:?}");
            assert_eq!(unhooked, 0, "{name}");
        } else {
            assert_eq!(verdict, "incomplete", "{name}: reasons {reasons:?}");
            assert_eq!(reasons, ["unhooked-send-mptcp"], "{name}");
            assert_eq!(unhooked, 1, "{name}");
        }
        let _ = std::fs::remove_file(s.journal_dir().join(format!("run-{run}.journal")));
        drop(svc);
        drop(ours);
    }
}

/// Review B1 of bn-1yt3: a run that sends 100,000 datagrams on one
/// connected `SOCK_DGRAM` socket (what glibc's syslog(3) does) makes a
/// connection record with each, and was ended at the 65,536th by the
/// table that refused past its cap. Each datagram's serial now leaves the
/// detector's table at its send, so the run runs to its end, its stream
/// pair, silent since its start, still judged. The plant that keeps
/// datagrams' serials evicts the stream pair's and answers its send as
/// unjudged (`RESPOND … why=unjudged`), in the 3 s the helper lives after
/// it (review FN4 of bn-1yt3).
fn many_datagrams_connected() {
    let h = helper_run("dgramc", &["--net", "dgram-connected", "100000"]);
    h.ran_on(K_UNIX_DGRAM, 100_000);
}

/// The same over a `SOCK_DGRAM` socket pair.
fn many_datagrams_pair() {
    let h = helper_run("dgramp", &["--net", "dgram-pair", "100000"]);
    h.ran_on(K_UNIX_DGRAM, 100_000);
}

/// Review B1 of bn-1yt3: 50,000 short loopback TCP connections, nothing
/// sent, are 100,000 serials, ended at connection 32,768 by the table that
/// refused past its cap. The table now evicts its least recently used
/// serial, and no send names one evicted, so the run runs to its end (the
/// plant that ends a run at the fill ends it).
fn many_tcp_connections() {
    let h = helper_run("tcpc", &["--net", "connects", "50000"]);
    h.ran_on(K_INET_CONNECT, 100_000);
}

/// Review B1 of bn-1yt3, the fail-closed half: a run that keeps one TCP
/// connection silent while it makes 40,000 more (80,000 serials, past the
/// table's 65,536), then sends on it, sends on a serial the table evicted:
/// the detector cannot judge the send live, and the service ends the run
/// as at a violation, its evidence `unjudged reason=evicted` journaled
/// first, the launcher's stop reason saying why. The run then sleeps for
/// 120 s, so it is ended live, not judged at its close (review S2). The
/// plant with no mark holds the send as a lost record's, and the run
/// sleeps on to its end.
///
/// Since bn-1wy5 the sensor releases each closed connection's serial, and
/// the table keeps the silent one: this case runs on the planted service
/// whose sensor writes no release (`norelease`), the eviction it checks
/// being what a lost release leaves.
fn stale_connection() {
    let h = helper_run_as(
        "stale",
        &["--net", "stale", "40000"],
        Some("norelease"),
        Duration::from_secs(300),
    );
    let name = &h.name;
    assert_eq!(
        h.r["stop_reason"],
        "the observer service could not judge a send of the run and ended it (native.observer.response)",
        "{name}: {}; service: {}",
        h.r,
        h.svc.stderr()
    );
    assert_ne!(h.code, 0, "{}", h.r);
    assert!(
        h.took < 120.0,
        "{name}: not ended in its sleep: {:.1} s",
        h.took
    );
    assert_eq!(h.status("WATCH-OVERFLOW"), Vec::<String>::new());
    let responded = h.status("RESPOND");
    assert!(
        responded.len() == 1
            && responded[0].contains(" why=unjudged latched=1 synced=1 dropped=0 "),
        "{name}: {responded:#?}"
    );
    let (_, steps) = h.journal(K_INET_CONNECT);
    show(&format!("{name}: journal: {steps:#?}"));
    assert!(
        steps.first().is_some_and(
            |l| l.starts_with("unjudged reason=evicted seq=") && l.contains(" kind=64 ")
        ),
        "{name}: the unjudged send is not journaled first: {steps:#?}"
    );
    has_step(&steps, "kill-by-origin status=confirmed ");
    // The send was to the run's own listener: the verdict, with every
    // record of the journal, finds no violation.
    assert_ne!(h.r["native"]["observer"]["verdict"], "violated", "{}", h.r);
}

// ---- socket releases (bn-1wy5) ----

/// How long a churn run may take: 400,000 sockets made at the helper's
/// pace, or the same ended.
const CHURN_LIMIT: Duration = Duration::from_mins(20);

/// bn-1wy5: a run that makes and closes 34,000 Unix stream pairs (68,000
/// sockets, past the judge's creation budget of 65,536 and the detector's
/// table of as many serials), with a pair and a TCP connection made first
/// and sent on last, reads clean and is never ended: each pair's release
/// takes its sockets out of the budget and its serials out of the table.
/// Without the releases the budget is spent at pair 32,768 and the run
/// reads incomplete (`unjudged-CreationBudget`, as `many_connections`).
fn churn_pairs() {
    let h = helper_run("churnp", &["--net", "churn", "34000", "0", "3"]);
    h.ran_on(K_SK_RELEASE, 68_000);
}

/// The same with 34,000 loopback TCP connections (68,000 serials): the
/// silent connection, sent on last, is judged with its peer. Without the
/// releases its serial is evicted and the send is unjudged (as
/// `stale_connection`).
fn churn_tcp() {
    let h = helper_run("churnt", &["--net", "churn", "0", "34000", "3"]);
    h.ran_on(K_SK_RELEASE, 68_000);
}

/// bn-1wy5's acceptance: 200,000 Unix stream pairs, then 200,000 loopback
/// TCP connections, each closed, between a silent pair and connection
/// made first and a send on each last. The run is never ended: no send
/// is unjudged (the silent connections' serials are kept), no
/// `RESPOND`, no `WATCH-OVERFLOW`; and it never reads incomplete for the
/// creation budget. Its journal, some 2,000,000 records, passes the
/// journal's 64 MiB bound, so the verdict reads incomplete for that
/// bound (and for any ring loss), never violated.
fn churn_both() {
    let h = helper_run_as(
        "churnb",
        &["--net", "churn", "200000", "200000", "3"],
        None,
        CHURN_LIMIT,
    );
    let name = &h.name;
    let reasons = reasons_of(&h.r);
    show(&format!(
        "{name}: verdict {} {reasons:?}; took {:.1} s; service peak {} -> {} KiB",
        h.r["native"]["observer"]["verdict"], h.took, h.peak.0, h.peak.1
    ));
    assert_eq!(h.code, 0, "{name}: {}; service: {}", h.r, h.svc.stderr());
    assert!(h.r["stop_reason"].is_null(), "{name}: {}", h.r);
    for word in ["WATCH-OVERFLOW", "RESPOND"] {
        assert_eq!(h.status(word), Vec::<String>::new(), "{name}");
    }
    assert_ne!(h.r["native"]["observer"]["verdict"], "violated", "{}", h.r);
    for bad in [
        "unjudged-CreationBudget",
        "status-WATCH-OVERFLOW",
        "stopped",
    ] {
        assert!(!reasons.iter().any(|w| w == bad), "{name}: {reasons:?}");
    }
    let (releases, steps) = h.journal(K_SK_RELEASE);
    show(&format!("{name}: {releases} releases journaled"));
    assert!(steps.is_empty(), "{name}: {steps:#?}");
}

/// bn-1wy5's planted negative: the same run under the planted service
/// whose sensor writes no release (`norelease`). The detector's table
/// fills and evicts the silent connection's serial, and its send is
/// unjudged: the service ends the run as bn-1yt3's eviction does
/// (`unjudged reason=evicted`, journaled first), in a sleep of 120 s the
/// run would otherwise sleep through. Never clean.
fn churn_no_release() {
    let h = helper_run_as(
        "churnn",
        &["--net", "churn", "200000", "200000", "120"],
        Some("norelease"),
        CHURN_LIMIT,
    );
    let name = &h.name;
    let reasons = reasons_of(&h.r);
    show(&format!(
        "{name}: verdict {} {reasons:?}; took {:.1} s",
        h.r["native"]["observer"]["verdict"], h.took
    ));
    assert_eq!(
        h.r["stop_reason"],
        "the observer service could not judge a send of the run and ended it (native.observer.response)",
        "{name}: {}; service: {}",
        h.r,
        h.svc.stderr()
    );
    assert_ne!(h.code, 0, "{}", h.r);
    let responded = h.status("RESPOND");
    assert!(
        responded.len() == 1 && responded[0].contains(" why=unjudged "),
        "{name}: {responded:#?}"
    );
    let (releases, steps) = h.journal(K_SK_RELEASE);
    show(&format!("{name}: {releases} releases; journal: {steps:#?}"));
    assert_eq!(releases, 0, "{name}: the planted sensor wrote releases");
    assert!(
        steps.first().is_some_and(
            |l| l.starts_with("unjudged reason=evicted seq=") && l.contains(" kind=64 ")
        ),
        "{name}: the unjudged send is not journaled first: {steps:#?}"
    );
    assert_ne!(h.r["native"]["observer"]["verdict"], "clean", "{}", h.r);
}

/// bn-1wy5's review (S1): a release takes its run from the socket's
/// storage, never from the task it is written in. In the journal of a
/// run whose sends race the close of their sockets ([`race`]), and whose
/// [`CYCLES`] pairs the kernel's garbage collector frees outside the run's
/// tasks, every serial bound and every instance made has its release,
/// whichever task destroyed the socket; at least the collector's are
/// marked `R_OFF_TASK`; no release names a task (review N1); no send names
/// a serial after the release that names it, no binding names a serial or
/// an instance after its release, and nothing is released twice. The run
/// reads clean: the send on the connection whose listener was closed and
/// released is the run's own. A sensor that takes the release's run from
/// the task it runs in loses the releases written outside the run.
fn race_order() {
    let h = helper_run_as(
        "race",
        &["--net", "race", "8000"],
        None,
        Duration::from_mins(15),
    );
    let name = &h.name;
    let scan = closed(&h.s, h.run);
    let t = race_tally(&scan);
    let releases = t.releases;
    let sends = t.sends;
    let named = t.named;
    let off_task = t.off_task;
    let off_inst = t.off_inst;
    let twice = t.twice;
    let to_released = t.to_released;
    let reasons = reasons_of(&h.r);
    show(&format!(
        "{name}: verdict {} {reasons:?}; exit {}; took {:.1} s",
        h.r["native"]["observer"]["verdict"], h.code, h.took
    ));
    show(&format!(
        "{name}: {releases} releases, {off_task} written outside the run's tasks \
         ({off_inst} of them of instances); {sends} sends, {named} naming a serial; \
         {} serials bound, {} released; {} instances made, {} released",
        t.bound.len(),
        t.gone_serial.len(),
        t.made.len(),
        t.gone_inst.len()
    ));
    show(&format!(
        "{name}: sends after their serial's release: {}; bindings after a release: {}; \
         released twice: {twice}; releases naming a task: {}; \
         sends that sent bytes to a peer already released: {to_released}",
        t.late_sends.len(),
        t.late_bindings.len(),
        t.with_task.len()
    ));
    for l in t
        .late_sends
        .iter()
        .chain(&t.late_bindings)
        .chain(&t.with_task)
        .take(20)
    {
        show(&format!("{name}: {l}"));
    }
    assert!(
        t.late_sends.is_empty(),
        "{name}: {} sends after their release",
        t.late_sends.len()
    );
    assert!(
        t.late_bindings.is_empty(),
        "{name}: {} bindings after a release",
        t.late_bindings.len()
    );
    assert_eq!(twice, 0, "{name}: released twice");
    assert!(
        t.with_task.is_empty(),
        "{name}: {} releases name a task",
        t.with_task.len()
    );
    // Every socket is closed 3 s before the run ends: each serial bound and
    // each instance made has its release, whichever task destroyed the socket.
    assert_eq!(
        t.gone_serial.len(),
        t.bound.len(),
        "{name}: a bound serial has no release"
    );
    assert_eq!(
        t.gone_inst.len(),
        t.made.len(),
        "{name}: an instance made has no release"
    );
    // The garbage collector's, at least, were written outside the run.
    assert!(
        off_inst >= 2 * CYCLES,
        "{name}: {off_inst} releases of instances outside the run's tasks"
    );
    assert!(
        to_released >= 1,
        "{name}: no send to a released peer was recorded"
    );
    assert_eq!(h.code, 0, "{name}: {}; service: {}", h.r, h.svc.stderr());
    assert!(h.r["stop_reason"].is_null(), "{name}: {}", h.r);
    for word in ["WATCH-OVERFLOW", "RESPOND"] {
        assert_eq!(h.status(word), Vec::<String>::new(), "{name}");
    }
    assert_eq!(
        h.r["native"]["observer"]["verdict"], "clean",
        "{name}: {reasons:?}"
    );
}

/// What [`race_order`] reads in the race run's journal.
#[derive(Default)]
struct RaceTally {
    /// Serials bound, each with the instance its peer names (0: none).
    bound: std::collections::BTreeMap<u64, u64>,
    made: std::collections::BTreeSet<u64>,
    gone_serial: std::collections::BTreeSet<u64>,
    gone_inst: std::collections::BTreeSet<u64>,
    releases: u64,
    sends: u64,
    named: u64,
    /// Releases marked `R_OFF_TASK`, and of them those of instances.
    off_task: u64,
    off_inst: u64,
    /// Releases that name a task.
    with_task: Vec<String>,
    twice: u64,
    /// Sends that moved bytes to a peer already released.
    to_released: u64,
    late_sends: Vec<String>,
    late_bindings: Vec<String>,
}

fn race_tally(scan: &journal::Scan) -> RaceTally {
    let mut t = RaceTally::default();
    for (at, e) in scan
        .records
        .iter()
        .filter(|x| x.kind == Kind::Event)
        .filter_map(|x| SensorRecord::decode(&x.payload).ok())
        .enumerate()
    {
        match e.kind {
            // K_INET_CONNECT, K_UNIX_PEER: a binding of serial a1.
            66 | 67 => {
                if t.gone_serial.contains(&e.a1) {
                    t.late_bindings.push(format!(
                        "#{at} kind={} serial={} after its release",
                        e.kind, e.a1
                    ));
                }
                let inst = if e.kind == 67 {
                    u64::try_from(e.ret).unwrap_or(0)
                } else {
                    0
                };
                if inst != 0 && t.gone_inst.contains(&inst) {
                    t.late_bindings.push(format!(
                        "#{at} K_UNIX_PEER serial={} names instance {inst} after its release",
                        e.a1
                    ));
                }
                t.bound.insert(e.a1, inst);
            }
            // K_UNIX_NEW: instance a1 made.
            68 => {
                t.made.insert(e.a1);
            }
            // The sends: serial a2.
            63..=65 => {
                t.sends += 1;
                if e.a2 != 0 {
                    t.named += 1;
                    if t.gone_serial.contains(&e.a2) {
                        t.late_sends.push(format!(
                            "#{at} kind={} seq={} serial={} ret={} after its release",
                            e.kind, e.seq, e.a2, e.ret
                        ));
                    }
                    if e.ret > 0
                        && t.bound
                            .get(&e.a2)
                            .is_some_and(|i| *i != 0 && t.gone_inst.contains(i))
                    {
                        t.to_released += 1;
                    }
                }
            }
            K_SK_RELEASE => {
                t.releases += 1;
                if e.pid != 0 || e.tgid != 0 || e.comm != [0; 16] {
                    t.with_task.push(format!(
                        "#{at} pid={} tgid={} comm={:?}",
                        e.pid,
                        e.tgid,
                        String::from_utf8_lossy(&e.comm)
                    ));
                }
                if e.flags & playpen::observer::evaluate::SensorRecord::OFF_TASK != 0 {
                    t.off_task += 1;
                    if e.a2 != 0 {
                        t.off_inst += 1;
                    }
                }
                if e.a1 != 0 && !t.gone_serial.insert(e.a1) {
                    t.twice += 1;
                }
                if e.a2 != 0 && !t.gone_inst.insert(e.a2) {
                    t.twice += 1;
                }
            }
            _ => {}
        }
    }
    t
}

/// The pairs the bounded case makes: 2,000,000 connection records,
/// some 300 MiB in a table with no bound (153 MiB measured for half).
const PAIRS: u64 = 1_000_000;

/// Review F1 of bn-1yt3: a run that makes a connection record with each
/// `socketpair` must not grow the service without bound. The live
/// detector keeps at most `MAX_PEERS` serials and evicts the least
/// recently used past them; no send names one evicted, so the run runs to
/// its end (review B1), and the service's peak memory grows by less than
/// a table of every record would take with the evaluation of a whole
/// journal at the run's close: the evaluator reads the journal whole,
/// some 250 MiB at its 64 MiB bound, and the detector's table takes some
/// 14 MiB. The run reads incomplete for the judge's creation budget
/// (`unjudged-CreationBudget`: 65,536 sockets created, none released, at
/// 32,768 pairs), for ring loss and for the journal's bound, not for the
/// detector. Since bn-1wy5 the sensor releases each closed pair, which
/// keeps the table and the budget small: this case runs on the planted
/// service whose sensor writes no release (`norelease`), the bound it
/// checks being what lost releases need.
fn many_connections() {
    let pairs = PAIRS.to_string();
    let h = helper_run_as(
        "peers",
        &["--socketpairs", &pairs],
        Some("norelease"),
        Duration::from_secs(300),
    );
    let name = &h.name;
    let journal = h.s.journal_dir().join(format!("run-{}.journal", h.run));
    show(&format!(
        "{name}: journal of {} bytes",
        std::fs::metadata(&journal).map_or(0, |m| m.len())
    ));
    let grew = h.peak.1.saturating_sub(h.peak.0);
    assert!(
        grew < 320 * 1024,
        "the service's peak memory grew by {grew} KiB for one run"
    );
    assert_eq!(h.code, 0, "{}; service: {}", h.r, h.svc.stderr());
    assert!(h.r["stop_reason"].is_null(), "{}", h.r);
    for word in ["WATCH-OVERFLOW", "RESPOND"] {
        assert_eq!(h.status(word), Vec::<String>::new(), "{name}");
    }
    assert_eq!(
        h.r["native"]["observer"]["verdict"], "incomplete",
        "{}",
        h.r
    );
    let reasons = reasons_of(&h.r);
    assert!(
        reasons.iter().any(|w| w == "unjudged-CreationBudget"),
        "{reasons:?}"
    );
    // Incomplete for ring loss and the journal's bound too, which a run
    // this size meets (`loss-…`, `gap-…`, `status-GAP`), never for the
    // detector.
    assert!(
        !reasons.iter().any(|w| w == "status-WATCH-OVERFLOW"),
        "{reasons:?}"
    );
}

/// Review F6 of bn-1yt3, end to end: the installed service's admission
/// records a real run's PID namespace, the service is killed and its
/// sensor's pins removed (the run's lineage is lost), and the next
/// service's recovery empties that namespace, which ends the run. A run
/// whose namespace was not recorded would sleep on.
fn lost_run_recovered() {
    let s = Setup::new("lost");
    let svc = start(&s);
    let rep = s.op().join("lost.json");
    let err = s.dir.join("lost.stderr");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "sleep 1000 & sleep 1000"],
        Io::default(),
        &err,
    );
    let end = Instant::now() + Duration::from_secs(60);
    let admitted = loop {
        let status = s.status_log();
        if let Some(l) = status
            .lines()
            .find(|l| l.starts_with("ADMIT admitted=") && l.contains(" policy="))
        {
            break l.to_owned();
        }
        assert!(
            Instant::now() < end,
            "no run admitted:\n{status}\nservice: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    show(&format!("lost: {admitted}"));
    let run = admitted
        .strip_prefix("ADMIT admitted=")
        .and_then(|r| r.split_whitespace().next())
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map(RunId)
        .expect("the run's id");
    // Its tasks run: the launcher's command, its child, under the run.
    std::thread::sleep(Duration::from_millis(500));
    // The loss: the service is killed and its pins removed.
    drop(svc);
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        c.try_wait().expect("try_wait").is_none(),
        "the run ended with the service, not by the recovery"
    );
    let svc = start(&s);
    let code = wait(&mut c, Duration::from_secs(30));
    show(&format!(
        "lost: playpen exit {code}; stderr:\n{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    let scan = journal::read_journal(&s.journal_dir().join(format!("run-{run}.journal")), run)
        .expect("the run's journal");
    let lines: Vec<String> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect();
    show(&format!("lost: response {lines:#?}"));
    assert!(
        lines.iter().any(|l| l.starts_with("pidns-task ")),
        "no task of the namespace signalled: {lines:#?}; service: {}",
        svc.stderr()
    );
    assert!(
        lines
            .last()
            .is_some_and(|l| l.starts_with("pidns-kill status=confirmed ")),
        "{lines:#?}"
    );
    assert!(
        scan.records.iter().any(|r| r.kind == Kind::EpochLost),
        "the run's epoch was not found lost"
    );
}

// ---- cases: no boundary (review th-q0gtf2) ----

/// The registrations in `s`'s journal directory.
fn registrations(s: &Setup) -> Vec<String> {
    std::fs::read_dir(s.journal_dir()).map_or_else(
        |_| Vec::new(),
        |d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| {
                    n.starts_with("run-") && n.rsplit_once('.').is_some_and(|(_, x)| x == "reg")
                })
                .collect()
        },
    )
}

/// After the service on `s` is killed and started again: nothing was
/// registered, so its recovery finds no run and responds to none.
fn nothing_to_recover(s: &Setup, svc: Svc, what: &str) {
    drop(svc);
    let svc = start(s);
    let ready = svc.ready();
    let status = s.status_log();
    show(&format!("{what}: after a restart: {ready}"));
    assert!(
        ready.contains(" resumed=0 epoch-lost=0 unjournaled=0"),
        "{what}: {ready}"
    );
    assert!(
        !status.lines().any(|l| l.starts_with("RESPOND")),
        "{what}: a response after the restart:\n{status}"
    );
    assert_eq!(registrations(s), Vec::<String>::new(), "{what}");
}

/// An observed run whose response, once its lineage is lost, could not
/// find its tasks is refused before its root is released, and nothing is
/// registered: a root that is not PID 1 of a PID namespace of its own,
/// sent by hand (the launcher's root always is), and a run of the
/// launcher's at a service that cannot read this boot's ID. The service
/// is then killed and started again with the first root still alive: its
/// recovery has no run to respond to (review th-q0gtf2).
fn no_boundary() {
    let s = Setup::new("nobound");
    let svc = start(&s);
    let cg = "/sys/fs/cgroup/obs-nobound";
    operator_cgroup(cg);
    let root = cgroup_root_in(cg, false);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root(&s, &root_fd, cg);
    let status = s.status_log();
    show(&format!("ENROLL of a root that is not PID 1: {reply}"));
    assert!(
        reply.starts_with("not ") && reply.contains("boundary root-not-pid-1"),
        "{reply}; service: {}",
        svc.stderr()
    );
    assert!(
        status
            .lines()
            .any(|l| l.starts_with("ADMIT-REFUSE ")
                && l.ends_with(" reason=boundary-root-not-pid-1")),
        "{status}"
    );
    assert!(
        !status.lines().any(|l| l.starts_with("ADMIT admitted=")),
        "a run was admitted:\n{status}"
    );
    assert_eq!(registrations(&s), Vec::<String>::new());
    nothing_to_recover(&s, svc, "not PID 1");
    // The root lives on, never released and never signalled.
    // SAFETY: a signal 0 to, and a reap of, our own child.
    let alive = unsafe {
        libc::kill(root.pid, 0) == 0
            && libc::waitpid(root.pid, std::ptr::null_mut(), libc::WNOHANG) == 0
    };
    assert!(alive, "the refused root was ended");
    // SAFETY: ending and reaping our own child.
    unsafe {
        libc::kill(root.pid, libc::SIGKILL);
        libc::waitpid(root.pid, std::ptr::null_mut(), 0);
    }
    drop(root_fd);
    let _ = std::fs::remove_dir(cg);

    let s = Setup::new("noboot");
    let svc = start_with(&s, true);
    let said = svc.stderr() + &std::fs::read_to_string(&svc.out).unwrap_or_default();
    assert!(said.contains("playpen observer: no boot ID "), "{said}");
    refused(&s, "noboot", "boundary boot-unknown");
    let status = s.status_log();
    assert!(
        status
            .lines()
            .any(|l| l.starts_with("ADMIT-REFUSE ") && l.ends_with(" reason=boundary-boot-unknown")),
        "{status}"
    );
    assert!(
        !status.lines().any(|l| l.starts_with("ADMIT admitted=")),
        "a run was admitted:\n{status}"
    );
    assert_eq!(registrations(&s), Vec::<String>::new());
    nothing_to_recover(&s, svc, "no boot ID");
}

/// The response of run `run` in its journal on `s`.
fn responded(s: &Setup, run: RunId) -> Vec<String> {
    journal::read_journal(&s.journal_dir().join(format!("run-{run}.journal")), run)
        .expect("the run's journal")
        .records
        .iter()
        .filter(|r| r.kind == Kind::Respond)
        .map(|r| String::from_utf8_lossy(&r.payload).into_owned())
        .collect()
}

/// A real run whose service is killed, and whose registration does not
/// read at the next start (its mode made wrong): that recovery finds the
/// run's epoch lost and journals a step that settles nothing, and the run
/// sleeps on. Once the registration reads again, the service is killed
/// and started again, and that recovery empties the run's PID namespace
/// by the boundary in it, which ends the run (review th-2xbjoc).
fn lost_run_unread_registration() {
    let s = Setup::new("unread");
    let svc = start(&s);
    let rep = s.op().join("unread.json");
    let err = s.dir.join("unread.stderr");
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "sleep 1000 & sleep 1000"],
        Io::default(),
        &err,
    );
    let end = Instant::now() + Duration::from_secs(60);
    let admitted = loop {
        let status = s.status_log();
        if let Some(l) = status
            .lines()
            .find(|l| l.starts_with("ADMIT admitted=") && l.contains(" policy="))
        {
            break l.to_owned();
        }
        assert!(
            Instant::now() < end,
            "no run admitted:\n{status}\nservice: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let run = admitted
        .strip_prefix("ADMIT admitted=")
        .and_then(|r| r.split_whitespace().next())
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map(RunId)
        .expect("the run's id");
    std::thread::sleep(Duration::from_millis(500));
    let reg = s.journal_dir().join(format!("run-{run}.reg"));
    let mode = |m: u32| {
        std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    drop(svc);
    mode(0o640);
    let svc = start(&s);
    std::thread::sleep(Duration::from_secs(2));
    let lines = responded(&s, run);
    let status = s.status_log();
    show(&format!(
        "unread: first recovery {lines:?}; {}",
        svc.ready()
    ));
    assert!(
        status
            .lines()
            .any(|l| l.starts_with(&format!("REGISTRATION-UNREADABLE run={run} "))),
        "{status}"
    );
    assert_eq!(
        lines,
        [respond::REGISTRATION_UNREAD],
        "service: {}",
        svc.stderr()
    );
    assert!(
        c.try_wait().expect("try_wait").is_none(),
        "the run ended without its boundary"
    );
    // The registration reads again; the next start responds by it.
    drop(svc);
    mode(0o600);
    let svc = start(&s);
    let code = wait(&mut c, Duration::from_secs(30));
    let status = s.status_log();
    let retried: Vec<&str> = status
        .lines()
        .filter(|l| l.starts_with(&format!("RESPOND-RETRY run={run} ")))
        .collect();
    show(&format!("unread: playpen exit {code}; {retried:?}"));
    assert_eq!(retried.len(), 1, "{status}\nservice: {}", svc.stderr());
    assert!(
        retried[0].starts_with(&format!(
            "RESPOND-RETRY run={run} pidns-kill status=confirmed "
        )),
        "{}",
        retried[0]
    );
    assert_ne!(code, 0, "the run was not ended");
}

// ---- case: a refused root of another operator (review FR1 of bn-1yt3) ----

/// A second operator, not the first's subordinate.
const OTHER_OPERATOR: u32 = 1002;

/// A root of `uid`'s that is not PID 1 of a PID namespace. On `go` it
/// writes a file and makes a directory in `dir` and says what each gave;
/// then it waits for another line and exits.
fn acting_root(dir: &Path, uid: u32) -> Party {
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let dir = dir.to_owned();
    let pid = fork_into(false);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(uid, uid).expect("become");
            say(&b_w, "parked");
            if line_of(&a_r) != "go" {
                return 3;
            }
            let res = |r: io::Result<()>| {
                r.map_or_else(
                    |e| format!("errno={}", e.raw_os_error().unwrap_or(0)),
                    |()| "ok".to_owned(),
                )
            };
            let wrote = res(std::fs::write(dir.join("refused-file"), b"x"));
            let made = res(std::fs::create_dir(dir.join("refused-dir")));
            say(&b_w, &format!("write={wrote} mkdir={made}"));
            let _ = line_of(&a_r);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let p = Party {
        pid,
        from: b_r,
        to: a_w,
    };
    assert_eq!(line_of(&p.from), "parked");
    p
}

/// Waits until `n` observed runs are admitted on `s`.
fn admitted_runs(s: &Setup, svc: &Svc, n: usize) {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let status = s.status_log();
        let got = status
            .lines()
            .filter(|l| l.starts_with("ADMIT admitted=") && l.contains(" policy="))
            .count();
        if got >= n {
            return;
        }
        assert!(
            Instant::now() < end,
            "run {n} not admitted:\n{status}\nservice: {}",
            svc.stderr()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// While the first operator's run is open, a second operator sends
/// `ENROLL` for a process of its own that is not PID 1 of a PID
/// namespace. It is refused for its boundary before it is enrolled: it
/// carries no origin, so what it does then is no record of the sensor's,
/// and the first operator's run reads clean, with no rejection; nothing is
/// a stray. Before the fix the refused root kept the origin its
/// enrollment gave it, and its records were rejected into every open run
/// (review FR1 of bn-1yt3).
fn refused_root_of_another_operator() {
    let s = Setup::new("refused");
    let mut conf = std::fs::OpenOptions::new()
        .append(true)
        .open(&s.config)
        .expect("the configuration");
    io::Write::write_all(
        &mut conf,
        format!("operator_uid={OTHER_OPERATOR}\n").as_bytes(),
    )
    .expect("a second operator");
    drop(conf);
    let svc = start(&s);
    // The victim: the first operator's run, open throughout.
    let rep = s.op().join("victim.json");
    let err = s.dir.join("victim.stderr");
    let mut victim = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sleep", "6"],
        Io::default(),
        &err,
    );
    admitted_runs(&s, &svc, 1);
    // The run's own `sleep 6`; the launcher outlives it (N6 of the recheck).
    let (sleeper, sleeper_fd) = run_process(victim.id(), "sleep");
    // The second operator's root, its cgroup and its directory.
    let cg = "/sys/fs/cgroup/obs-refused";
    operator_cgroup_of(cg, OTHER_OPERATOR);
    let dir = s.dir.join("other");
    make_dir(&dir, OTHER_OPERATOR, 0o755);
    let root = acting_root(&dir, OTHER_OPERATOR);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root_as(&s, OTHER_OPERATOR, &root_fd, cg);
    show(&format!(
        "ENROLL by uid {OTHER_OPERATOR} of pid {}: {reply}",
        root.pid
    ));
    assert!(
        reply.starts_with("not ") && reply.contains("boundary root-not-pid-1"),
        "{reply}; service: {}",
        svc.stderr()
    );
    std::thread::sleep(Duration::from_millis(300));
    say(&root.to, "go");
    let did = line_of(&root.from);
    show(&format!("the refused root did: {did}"));
    assert_eq!(did, "write=ok mkdir=ok");
    // The victim's run was still running when the refused root acted, so
    // its clean verdict below says something (review R5 of bn-9e1y).
    assert!(
        !exited(&sleeper_fd),
        "the victim's run (its sleep, pid {sleeper}) ended before the refused root acted: {}",
        std::fs::read_to_string(&err).unwrap_or_default()
    );
    let code = wait(&mut victim, Duration::from_secs(120));
    let r = report(&rep);
    let run = run_of(&r);
    let scan = closed(&s, run);
    let rejects = scan
        .records
        .iter()
        .filter(|x| x.kind == Kind::Reject)
        .count();
    let v = s.verdict(run);
    let status = s.status_log();
    for l in status
        .lines()
        .filter(|l| l.starts_with("ADMIT") || l.starts_with("STRAY") || l.starts_with("LATE"))
    {
        show(&format!("status: {l}"));
    }
    show(&format!(
        "victim: exit {code}; run {run}; {rejects} Reject records; {}",
        verdict_line(&v)
    ));
    // SAFETY: ending and reaping our own child.
    unsafe {
        libc::kill(root.pid, libc::SIGKILL);
        libc::waitpid(root.pid, std::ptr::null_mut(), 0);
    }
    drop(root_fd);
    let _ = std::fs::remove_dir(cg);
    assert!(
        status.lines().any(|l| l.starts_with("ADMIT-REFUSE ")
            && l.contains(&format!(" uid={OTHER_OPERATOR} "))
            && l.ends_with(" reason=boundary-root-not-pid-1")),
        "{status}"
    );
    assert_eq!(rejects, 0, "the refused root's records reached run {run}");
    assert_eq!(
        code,
        0,
        "{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    );
    assert_eq!(
        verdict_line(&v),
        format!("VERDICT run={run} class=clean findings=0 reasons=-")
    );
    assert_eq!(r["native"]["observer"]["verdict"], "clean", "{r}");
    // The refused root was never enrolled: none of its records came.
    assert!(
        !status.lines().any(|l| l.starts_with("STRAY ")),
        "the refused root carried an origin:\n{status}"
    );
}

// ---- case: the stop (bn-3aka) ----

/// The cgroup the test moves a task of the run into: root's, outside the
/// operator's delegation.
const STOP_OUT: &str = "/sys/fs/cgroup/obs-stop-out";

/// The PIDs in a cgroup's `cgroup.procs`.
fn procs_of(cg: &str) -> Vec<libc::pid_t> {
    std::fs::read_to_string(format!("{cg}/cgroup.procs"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

/// The first process named `comm` among the descendants of `pid`, found
/// within 10 s, and a pidfd of it: a process of the run that the launcher
/// `pid` started (review N6 of bn-9e1y's recheck: the launcher outlives its
/// run by the run's close and the verdict's read).
fn run_process(pid: u32, comm: &str) -> (libc::pid_t, OwnedFd) {
    let launcher = libc::pid_t::try_from(pid).expect("a pid");
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let mut todo = vec![launcher];
        while let Some(p) = todo.pop() {
            if p != launcher && comm_of(p) == comm {
                return (p, pidfd_open(p));
            }
            todo.extend(
                std::fs::read_to_string(format!("/proc/{p}/task/{p}/children"))
                    .unwrap_or_default()
                    .split_whitespace()
                    .filter_map(|c| c.parse::<libc::pid_t>().ok()),
            );
        }
        assert!(
            Instant::now() < end,
            "no process {comm} under the launcher {pid}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A process's `comm`.
fn comm_of(pid: libc::pid_t) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim_end()
        .to_owned()
}

/// Whether the process of `fd` has exited (its pidfd is readable).
fn exited(fd: &OwnedFd) -> bool {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: polling one pidfd without waiting.
    unsafe { libc::poll(&raw mut p, 1, 0) == 1 }
}

/// The run's tasks, each with its `comm` and a pidfd taken while it lives.
type Tasks = Vec<(libc::pid_t, String, OwnedFd)>;

/// Waits until the run in `run_cg` has started its two sleeps, takes a
/// pidfd of each of its tasks, and moves the first sleep into
/// [`STOP_OUT`]; the tasks and the moved PID.
fn stop_tasks(s: &Setup, name: &str, run_cg: &str) -> Result<(Tasks, libc::pid_t), String> {
    let end = Instant::now() + Duration::from_secs(60);
    let sleeps = loop {
        let sleeps: Vec<libc::pid_t> = procs_of(run_cg)
            .into_iter()
            .filter(|&p| comm_of(p) == "sleep")
            .collect();
        if sleeps.len() == 2 {
            break sleeps;
        }
        if Instant::now() > end {
            return Err(format!(
                "{name}: the run did not start its two sleeps: {:?}; status log:\n{}",
                procs_of(run_cg),
                s.status_log()
            ));
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let tasks: Tasks = procs_of(run_cg)
        .into_iter()
        .map(|p| (p, comm_of(p), pidfd_open(p)))
        .collect();
    std::fs::write(format!("{STOP_OUT}/cgroup.procs"), sleeps[0].to_string())
        .map_err(|e| format!("move {} out: {e}", sleeps[0]))?;
    if !procs_of(STOP_OUT).contains(&sleeps[0]) {
        return Err(format!(
            "{name}: {} did not leave the run's cgroup",
            sleeps[0]
        ));
    }
    show(&format!(
        "{name}: the run's tasks {:?}; {} moved to {STOP_OUT}",
        tasks.iter().map(|(p, c, _)| (p, c)).collect::<Vec<_>>(),
        sleeps[0]
    ));
    Ok((tasks, sleeps[0]))
}

/// Sends the service `SIGTERM` and waits up to 90 s for it to exit; its
/// exit code and how long it took.
fn sigterm_and_wait(svc: &mut Svc) -> (Option<i32>, Duration) {
    let pid = svc.child.as_ref().expect("the service").id();
    let t = Instant::now();
    // SAFETY: a signal to our own child, not yet reaped.
    check(
        unsafe { libc::kill(libc::pid_t::try_from(pid).expect("pid"), libc::SIGTERM) },
        "kill",
    );
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        let child = svc.child.as_mut().expect("the service");
        if let Some(st) = child.try_wait().expect("try_wait") {
            svc.child = None;
            return (st.code(), t.elapsed());
        }
        if Instant::now() > end {
            return (None, t.elapsed());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs `sh -c 'sleep 1000 & sleep 1000'` under a fresh service (`plant`:
/// a planted one), moves the first `sleep` out of the run's cgroup into
/// [`STOP_OUT`], stops the service with `SIGTERM`, and checks, in this
/// order: every task of the run (each held by a pidfd taken before the
/// stop) has ended, the moved one too; the service exited 0, its status
/// log ending `EXIT ok`; then what [`stop_evidence`] checks. `Err` names
/// the first that does not hold.
fn stop_check(name: &str, plant: Option<&str>) -> Result<String, String> {
    let s = Setup::new(name);
    let mut svc = start_as(&s, false, plant);
    if !Path::new(STOP_OUT).exists() {
        std::fs::create_dir(STOP_OUT).map_err(|e| format!("mkdir {STOP_OUT}: {e}"))?;
    }
    let run_cg = format!("{OP_CGROUP}/run");
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "sleep 1000 & sleep 1000"],
        Io::default(),
        &err,
    );
    let (tasks, moved) = match stop_tasks(&s, name, &run_cg) {
        Ok(t) => t,
        Err(e) => {
            let _ = c.kill();
            let _ = c.wait();
            return Err(e);
        }
    };
    let (code, took) = sigterm_and_wait(&mut svc);
    let alive: Vec<(libc::pid_t, String)> = tasks
        .iter()
        .filter(|(_, _, fd)| !exited(fd))
        .map(|(p, c, _)| (*p, c.clone()))
        .collect();
    show(&format!(
        "{name}: the service exited {code:?} {took:?} after SIGTERM; alive: {alive:?}; stdout:\n{}\nstderr:\n{}",
        std::fs::read_to_string(&svc.out)
            .unwrap_or_default()
            .trim_end(),
        svc.stderr().trim_end()
    ));
    // What a planted service left is killed here, so the launcher ends.
    for (_, _, fd) in &tasks {
        // SAFETY: pidfd_send_signal on a pidfd this process holds.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            );
        }
    }
    let launcher = wait(&mut c, Duration::from_secs(120));
    show(&format!(
        "{name}: playpen exit {launcher}; stderr:\n{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    if !alive.is_empty() {
        return Err(format!(
            "tasks of the run survived the stop: {alive:?} ({moved} was moved out of its cgroup)"
        ));
    }
    if code != Some(0) {
        return Err(format!("the service exited {code:?}, not 0"));
    }
    let what = stop_evidence(&s, &rep, moved)?;
    Ok(format!(
        "the service exited 0 {took:?} after SIGTERM; {what}"
    ))
}

/// After a stop that ended the run: the status log ends `EXIT ok`; the
/// launcher's report names the stop as its stop reason and its verdict is
/// incomplete with `stopped` among its reasons, as the service's verdict
/// file is; the run's journal holds the stop's record before any step of
/// the response, then the four steps confirmed, and a row that signalled
/// `moved` with 0, and closes; the status log has the `RESPOND …
/// why=stopped` line, notified, latched and synced.
fn stop_evidence(s: &Setup, rep: &Path, moved: libc::pid_t) -> Result<String, String> {
    let log = s.status_log();
    if log.lines().last() != Some("EXIT ok") {
        return Err(format!("the status log does not end EXIT ok:\n{log}"));
    }
    let r = report(rep);
    show(&format!("observer {}", r["native"]["observer"]));
    if r["stop_reason"]
        != "the observer service was stopped and ended the run (native.observer.response)"
    {
        return Err(format!("the stop reason: {}", r["stop_reason"]));
    }
    let reasons = reasons_of(&r);
    if r["native"]["observer"]["verdict"] != "incomplete" || !reasons.iter().any(|w| w == "stopped")
    {
        return Err(format!(
            "the verdict {} {reasons:?} is not incomplete for the stop",
            r["native"]["observer"]["verdict"]
        ));
    }
    let run = run_of(&r);
    let verdict = s.verdict(run);
    if !verdict_line(&verdict).starts_with(&format!("VERDICT run={run} class=incomplete ")) {
        return Err(format!("the service's verdict: {verdict}"));
    }
    let scan = closed(s, run);
    let stop_at = scan
        .records
        .iter()
        .position(|x| x.kind == Kind::Stop && x.payload == journal::STOP_ENDED)
        .ok_or("no STOP record of the stop in the run's journal")?;
    if scan.records[..stop_at]
        .iter()
        .any(|x| x.kind == Kind::Respond)
    {
        return Err("a response step before the stop's record".into());
    }
    let steps: Vec<String> = scan.records[stop_at..]
        .iter()
        .filter(|x| x.kind == Kind::Respond)
        .map(|x| String::from_utf8_lossy(&x.payload).into_owned())
        .collect();
    for step in [
        "revoke status=not-applicable ",
        "freeze status=confirmed actuator=service ",
        "kill-by-origin status=confirmed ",
        "cgroup-kill status=confirmed ",
    ] {
        if !steps.iter().any(|l| l.starts_with(step)) {
            return Err(format!("no step {step:?} after the stop: {steps:#?}"));
        }
    }
    let rows = steps.iter().filter(|l| l.starts_with("kill-task ")).count();
    let moved_row = format!(" pid={moved} ");
    if !steps
        .iter()
        .any(|l| l.starts_with("kill-task ") && l.contains(&moved_row) && l.contains(" err=0 "))
    {
        return Err(format!(
            "no row signalled the moved task {moved} with 0: {steps:#?}"
        ));
    }
    let responded = log
        .lines()
        .find(|l| l.starts_with(&format!("RESPOND admitted={run} ")))
        .ok_or_else(|| format!("no RESPOND line for run {run}:\n{log}"))?;
    if !responded.contains(" why=stopped latched=1 synced=1 dropped=0 notified=1 ") {
        return Err(format!("the RESPOND line: {responded}"));
    }
    Ok(format!("{rows} task rows; {responded}"))
}

/// The stop's check passes against the service whose sensor records no
/// cgroup move (`nomove`: the moved task's departure unseen, so only the
/// stop can end it) and fails against the same that does not respond at a
/// stop (`nostop-nomove`): its tasks live.
fn stop_ends_runs() {
    match stop_check("stop", Some("nomove")) {
        Ok(what) => show(&format!("stop: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
    remove_pins();
    match stop_check("nostop", Some("nostop-nomove")) {
        Ok(what) => {
            panic!("the planted stop passed the check, which therefore catches nothing: {what}")
        }
        Err(e) => {
            show(&format!("nostop: caught: {e}"));
            assert!(
                e.contains("survived the stop"),
                "the plant failed for another reason: {e}"
            );
        }
    }
    let _ = std::fs::remove_dir(STOP_OUT);
}

/// bn-g5qr: the test, a task outside every run, moves the first `sleep` of
/// `sh -c 'sleep 1000 & sleep 1000'` out of the run's cgroup into
/// [`STOP_OUT`], under the released service. The check: every task of the
/// run ends without a stop, the moved one too, within 30 s; the status log
/// has the run's `RESPOND … why=violation` line; the journal has a
/// `kill-task` row that signalled the moved task with 0; the verdict is
/// violated by one finding, `cgroup.stay`, and lists the move as a
/// departure of the moved task by a mover outside every run. `Err` names
/// the first that does not hold.
fn departure_check(name: &str) -> Result<String, String> {
    let s = Setup::new(name);
    let mut svc = start_as(&s, false, None);
    if !Path::new(STOP_OUT).exists() {
        std::fs::create_dir(STOP_OUT).map_err(|e| format!("mkdir {STOP_OUT}: {e}"))?;
    }
    let run_cg = format!("{OP_CGROUP}/run");
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "sleep 1000 & sleep 1000"],
        Io::default(),
        &err,
    );
    let (tasks, moved) = match stop_tasks(&s, name, &run_cg) {
        Ok(t) => t,
        Err(e) => {
            let _ = c.kill();
            let _ = c.wait();
            return Err(e);
        }
    };
    let end = Instant::now() + Duration::from_secs(30);
    while tasks.iter().any(|(_, _, fd)| !exited(fd)) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    let alive: Vec<(libc::pid_t, String)> = tasks
        .iter()
        .filter(|(_, _, fd)| !exited(fd))
        .map(|(p, c, _)| (*p, c.clone()))
        .collect();
    for (_, _, fd) in &tasks {
        // SAFETY: pidfd_send_signal on a pidfd this process holds.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            );
        }
    }
    let launcher = wait(&mut c, Duration::from_secs(120));
    let (code, _) = sigterm_and_wait(&mut svc);
    show(&format!(
        "{name}: playpen exit {launcher}; the service exited {code:?}; alive: {alive:?}; stderr:\n{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    if !alive.is_empty() {
        return Err(format!(
            "tasks of the run survived its departure's response: {alive:?} ({moved} was moved out)"
        ));
    }
    let run = run_of(&report(&rep));
    let log = s.status_log();
    let responded = log
        .lines()
        .find(|l| l.starts_with(&format!("RESPOND admitted={run} ")))
        .ok_or_else(|| format!("no RESPOND line for run {run}:\n{log}"))?;
    if !responded.contains(" why=violation ") {
        return Err(format!("the RESPOND line: {responded}"));
    }
    let scan = closed(&s, run);
    let moved_row = format!(" pid={moved} ");
    if !scan.records.iter().any(|x| {
        let l = String::from_utf8_lossy(&x.payload);
        x.kind == Kind::Respond
            && l.starts_with("kill-task ")
            && l.contains(&moved_row)
            && l.contains(" err=0 ")
    }) {
        return Err(format!("no row signalled the moved task {moved} with 0"));
    }
    let verdict = s.verdict(run);
    let want = format!("VERDICT run={run} class=violated findings=1 reasons=-");
    let departure = verdict.lines().any(|l| {
        l.starts_with(&format!("MOVE run={run} "))
            && l.contains(" judged=departure ")
            && l.contains(&moved_row)
            && l.contains(" mover=outside ")
    });
    let stay = verdict
        .lines()
        .any(|l| l.starts_with("FINDING ") && l.contains(" rule=cgroup.stay "));
    if verdict_line(&verdict) != want || !departure || !stay {
        return Err(format!("the service's verdict: {verdict}"));
    }
    Ok(format!("{responded}; {}", verdict_line(&verdict)))
}

/// bn-g5qr: the service grants each run its own cgroup. The test writes
/// the first `sleep`'s PID into the run's own `cgroup.procs`: the kernel
/// moves nothing but raises the move, which the sensor records. The
/// check: 2 s later both sleeps live and the status log has no `RESPOND`
/// line for the run; once the test has killed the command's tasks, the
/// verdict is clean and lists the move as a stay of that task by a mover
/// outside every run. Without the grant the move would be a departure.
fn stay_check(name: &str) -> Result<String, String> {
    let s = Setup::new(name);
    let mut svc = start_as(&s, false, None);
    let run_cg = format!("{OP_CGROUP}/run");
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let mut c = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &["sh", "-c", "sleep 1000 & sleep 1000"],
        Io::default(),
        &err,
    );
    let end = Instant::now() + Duration::from_secs(60);
    let sleeps = loop {
        let sleeps: Vec<libc::pid_t> = procs_of(&run_cg)
            .into_iter()
            .filter(|&p| comm_of(p) == "sleep")
            .collect();
        if sleeps.len() == 2 || Instant::now() > end {
            break sleeps;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let tasks: Tasks = procs_of(&run_cg)
        .into_iter()
        .map(|p| (p, comm_of(p), pidfd_open(p)))
        .collect();
    let stayed = sleeps.first().copied().unwrap_or(0);
    let wrote = std::fs::write(format!("{run_cg}/cgroup.procs"), stayed.to_string());
    std::thread::sleep(Duration::from_secs(2));
    let alive_after = tasks.iter().filter(|(_, _, fd)| !exited(fd)).count();
    let responded_live = s
        .status_log()
        .lines()
        .any(|l| l.starts_with("RESPOND admitted="));
    // The command's tasks end; the launcher's own report the run.
    for (_, _, fd) in tasks.iter().filter(|(_, c, _)| c == "sh" || c == "sleep") {
        // SAFETY: pidfd_send_signal on a pidfd this process holds.
        unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            );
        }
    }
    let launcher = wait(&mut c, Duration::from_secs(120));
    let (code, _) = sigterm_and_wait(&mut svc);
    show(&format!(
        "{name}: sleeps {sleeps:?}; wrote {stayed} into the run's cgroup: {wrote:?}; {alive_after} of {} tasks alive 2 s later; playpen exit {launcher}; the service exited {code:?}",
        tasks.len()
    ));
    if sleeps.len() != 2 || wrote.is_err() {
        return Err(format!("the setup: sleeps {sleeps:?}, write {wrote:?}"));
    }
    if responded_live || alive_after != tasks.len() {
        return Err(format!(
            "the run was responded to ({responded_live}) or lost tasks ({alive_after} of {} alive) after a move into its own cgroup:\n{}",
            tasks.len(),
            s.status_log()
        ));
    }
    let run = run_of(&report(&rep));
    let verdict = s.verdict(run);
    let stay = verdict.lines().any(|l| {
        l.starts_with(&format!("MOVE run={run} "))
            && l.contains(" judged=stay ")
            && l.contains(&format!(" pid={stayed} "))
            && l.contains(" mover=outside ")
    });
    let want = format!("VERDICT run={run} class=clean findings=0 reasons=-");
    if verdict_line(&verdict) != want || !stay {
        return Err(format!("the service's verdict: {verdict}"));
    }
    Ok(verdict_line(&verdict).to_owned())
}

fn stay_in_own_cgroup() {
    match stay_check("stay") {
        Ok(what) => show(&format!("stay: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
}

fn departure_responded() {
    let r = departure_check("depart");
    let _ = std::fs::remove_dir(STOP_OUT);
    match r {
        Ok(what) => show(&format!("depart: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
}

/// A run's root, as the operator, PID 1 of a new PID namespace: on `go` it
/// appends one byte to `file`, a write its empty policy forbids, and then
/// sleeps until it is killed.
fn violating_root(file: &Path) -> Party {
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let file = file.to_owned();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            say(&b_w, "parked");
            if line_of(&a_r) != "go" {
                return 3;
            }
            let _ = std::fs::OpenOptions::new()
                .append(true)
                .open(&file)
                .and_then(|mut f| io::Write::write_all(&mut f, b"x"));
            say(&b_w, "wrote");
            std::thread::sleep(Duration::from_secs(600));
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let p = Party {
        pid,
        from: b_r,
        to: a_w,
    };
    assert_eq!(line_of(&p.from), "parked");
    p
}

/// Waits up to `limit` for `fd`'s process to exit.
fn exits_within(fd: &OwnedFd, limit: Duration) -> bool {
    let end = Instant::now() + limit;
    while !exited(fd) {
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

/// Under a fresh service (`plant`: a planted one), an enrolled run whose
/// root makes a forbidden write: the violation's response ends the root,
/// which the test does not reap yet, so the run stays open; then
/// `SIGTERM`. The check: the stop adds nothing to that run: no stop record
/// in its journal, one `RESPOND` line for it (`why=violation`), and the
/// service's count of runs ended already is 1; the service still runs 2 s
/// after the stop (the run is open), and once the root is reaped it exits
/// 0, its status log ending `EXIT ok`, and the run reads violated.
///
/// With `queued`, the `SIGTERM` comes as soon as the root says it wrote,
/// not after the violation's `RESPOND` line (review th-i1k8ul): the
/// violation may still be in the ring when the stop comes, and must be
/// judged as the run's all the same.
fn stop_after_violation_check(
    name: &str,
    plant: Option<&str>,
    queued: bool,
) -> Result<String, String> {
    let s = Setup::new(name);
    let mut svc = start_as(&s, false, plant);
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let target = s.op().join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let root = violating_root(&target);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    show(&format!("{name}: ENROLL: {reply}"));
    let run = reply
        .strip_prefix("enrolled ")
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map_or_else(|| panic!("{reply}; service: {}", svc.stderr()), RunId);
    say(&root.to, "go");
    let pid = libc::pid_t::try_from(svc.child.as_ref().expect("the service").id()).expect("pid");
    if queued {
        // The root says it wrote, unless the response killed it first.
        let said = line_of(&root.from);
        // SAFETY: a signal to our own child, not yet reaped.
        check(unsafe { libc::kill(pid, libc::SIGTERM) }, "kill");
        show(&format!("{name}: SIGTERM after the root said {said:?}"));
    }
    let reap = || {
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    };
    if !exits_within(&root_fd, Duration::from_secs(10)) {
        // SAFETY: our own child, not reaped.
        unsafe { libc::kill(root.pid, libc::SIGKILL) };
        reap();
        return Err(format!(
            "the violation's response did not end the root; status log:\n{}",
            s.status_log()
        ));
    }
    let violated = format!("RESPOND admitted={run} ");
    let end = Instant::now() + Duration::from_secs(10);
    while !s.status_log().lines().any(|l| l.starts_with(&violated)) {
        assert!(Instant::now() < end, "no RESPOND line:\n{}", s.status_log());
        std::thread::sleep(Duration::from_millis(20));
    }
    if !queued {
        // SAFETY: a signal to our own child, not yet reaped.
        check(unsafe { libc::kill(pid, libc::SIGTERM) }, "kill");
    }
    std::thread::sleep(Duration::from_secs(2));
    let early = svc
        .child
        .as_mut()
        .expect("the service")
        .try_wait()
        .expect("try_wait");
    reap();
    let (code, took) = sigterm_and_wait(&mut svc);
    let log = s.status_log();
    let out = std::fs::read_to_string(&svc.out).unwrap_or_default();
    show(&format!(
        "{name}: exited {early:?} 2 s after SIGTERM; then {code:?} {took:?} after the reap; stdout:\n{}\nstatus log:\n{log}",
        out.trim_end()
    ));
    if early.is_some() {
        return Err(format!("the service exited {early:?} with the run open"));
    }
    if code != Some(0) || log.lines().last() != Some("EXIT ok") {
        return Err(format!("the service exited {code:?}: {}", svc.stderr()));
    }
    let scan = closed(&s, run);
    if scan
        .records
        .iter()
        .any(|x| x.kind == Kind::Stop && x.payload == journal::STOP_ENDED)
    {
        return Err(
            "the stop ended again a run its violation's response had ended: a stop record".into(),
        );
    }
    let responds: Vec<&str> = log.lines().filter(|l| l.starts_with(&violated)).collect();
    if responds.len() != 1 || !responds[0].contains(" why=violation ") {
        return Err(format!(
            "the stop ended again a run its violation's response had ended: {responds:#?}"
        ));
    }
    if !out.contains("ended by their own response already 1") {
        return Err(format!("stdout: {out}"));
    }
    let verdict = s.verdict(run);
    if !verdict_line(&verdict).starts_with(&format!("VERDICT run={run} class=violated ")) {
        return Err(format!("the service's verdict: {verdict}"));
    }
    let _ = std::fs::remove_dir(&cg);
    Ok(format!("{}; {}", responds[0], verdict_line(&verdict)))
}

/// The check passes against the service, and against it with its stop
/// budget spent at once (review th-908ale: the run is not stopped then
/// either), and fails against the planted service that responds at a stop
/// also to a run its violation's response has ended.
fn stop_after_violation() {
    match stop_after_violation_check("stopviol", None, false) {
        Ok(what) => show(&format!("stopviol: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
    remove_pins();
    match stop_after_violation_check("stopspent", Some("nobudget"), false) {
        Ok(what) => show(&format!("stopspent: {what}")),
        Err(e) => panic!("the service with its budget spent: {e}"),
    }
    remove_pins();
    for i in 0..3 {
        match stop_after_violation_check(&format!("stopqueued{i}"), None, true) {
            Ok(what) => show(&format!("stopqueued{i}: {what}")),
            Err(e) => panic!("a violation queued at the stop: {e}"),
        }
        remove_pins();
    }
    match stop_after_violation_check("stopagain", Some("again"), false) {
        Ok(what) => {
            panic!("the planted stop passed the check, which therefore catches nothing: {what}")
        }
        Err(e) => {
            show(&format!("stopagain: caught: {e}"));
            assert!(
                e.contains("ended again"),
                "the plant failed for another reason: {e}"
            );
        }
    }
}

/// How long the `vsurvive` plant forces signals to fail, from its first
/// response: past its settle (5 s) after a stop that follows that response.
const VSURVIVE_FAIL: u64 = 15;

/// Review S5 of bn-3aka: a run its violation's response ended, a task of
/// which outlives that response, stays in the stop's retries. Under the
/// planted `vsurvive` service, an enrolled [`violating_root`] that the
/// test moved out of the run's cgroup into [`STOP_OUT`] (so the
/// response's cgroup steps miss it) departs (a `cgroup.stay` violation,
/// bn-g5qr), which starts the response, and makes its forbidden write;
/// its kill by origin fails, forced, and the root lives. Then `SIGTERM`.
/// The check: 8 s after the stop, past the settle, the root and the
/// service live; the root ends once the signals work again, no sooner
/// than [`VSURVIVE_FAIL`] - 1 s after the root was told to write (the
/// forced window counts from the response's start, at the departure, just
/// before that), by the stop's retry (the run's `RESPOND-AGAIN` lines go
/// from `failed` to `confirmed`); once it is reaped the service exits 0,
/// `EXIT ok`; the journal holds no stop record, and the verdict is
/// violated by its two findings (the departure and the write), with no
/// reason of the stop's.
/// For [`stop_after_violation_survivor_check`]: a [`violating_root`]
/// enrolled on `svc` in a cgroup of its own, then moved out of it into
/// [`STOP_OUT`]; the cgroup, the root, its pidfd and its run.
fn violator_moved_out(s: &Setup, svc: &Svc, name: &str) -> (String, Party, OwnedFd, RunId) {
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let target = s.op().join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let root = violating_root(&target);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root(s, &root_fd, &cg);
    show(&format!("{name}: ENROLL: {reply}"));
    let run = reply
        .strip_prefix("enrolled ")
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map_or_else(|| panic!("{reply}; service: {}", svc.stderr()), RunId);
    std::fs::write(format!("{STOP_OUT}/cgroup.procs"), root.pid.to_string())
        .expect("move the root out of its run's cgroup");
    (cg, root, root_fd, run)
}

fn stop_after_violation_survivor_check(name: &str, plant: &str) -> Result<String, String> {
    let s = Setup::new(name);
    let mut svc = start_as(&s, false, Some(plant));
    if !Path::new(STOP_OUT).exists() {
        std::fs::create_dir(STOP_OUT).map_err(|e| format!("mkdir {STOP_OUT}: {e}"))?;
    }
    let (cg, root, root_fd, run) = violator_moved_out(&s, &svc, name);
    let reap = || {
        // SAFETY: ending and reaping our own child.
        unsafe {
            libc::kill(root.pid, libc::SIGKILL);
            libc::waitpid(root.pid, std::ptr::null_mut(), 0);
        }
    };
    say(&root.to, "go");
    let go = Instant::now(); // Before the response's start: the window's.
    let violated = format!("RESPOND admitted={run} ");
    let end = Instant::now() + Duration::from_secs(15);
    while !s.status_log().lines().any(|l| l.starts_with(&violated)) {
        if Instant::now() > end {
            reap();
            return Err(format!("no RESPOND line:\n{}", s.status_log()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let responded = Instant::now();
    let pid = libc::pid_t::try_from(svc.child.as_ref().expect("the service").id()).expect("pid");
    // SAFETY: a signal to our own child, not yet reaped.
    check(unsafe { libc::kill(pid, libc::SIGTERM) }, "kill");
    let t = Instant::now();
    let mut service = None;
    while t.elapsed() < Duration::from_secs(8) && service.is_none() && !exited(&root_fd) {
        service = svc
            .child
            .as_mut()
            .expect("the service")
            .try_wait()
            .expect("try_wait");
        std::thread::sleep(Duration::from_millis(20));
    }
    let root_early = exited(&root_fd);
    show(&format!(
        "{name}: 8 s after SIGTERM: root ended {root_early}, service exited {service:?}; stderr: {}",
        svc.stderr().trim_end()
    ));
    if let Some(st) = service {
        svc.child = None;
        reap();
        return Err(format!(
            "the service exited {st:?} {:?} after SIGTERM while the root lived: {}",
            t.elapsed(),
            svc.stderr()
        ));
    }
    if root_early {
        reap();
        return Err(format!(
            "the forced failure did not hold: the root ended {:?} after the violation's response",
            responded.elapsed()
        ));
    }
    let ended = exits_within(&root_fd, Duration::from_secs(VSURVIVE_FAIL + 10));
    let ended_at = go.elapsed();
    reap();
    if !ended {
        return Err(format!(
            "the root lived on past the forced failure: {}",
            svc.stderr()
        ));
    }
    let (code, took) = sigterm_and_wait(&mut svc);
    let log = s.status_log();
    let out = std::fs::read_to_string(&svc.out).unwrap_or_default();
    show(&format!(
        "{name}: the root ended {ended_at:?} after go, the RESPOND line seen {:?} after go; the service exited {code:?} {took:?} after the reap; stdout:\n{}",
        responded.duration_since(go),
        out.trim_end()
    ));
    if ended_at < Duration::from_secs(VSURVIVE_FAIL - 1) {
        return Err(format!(
            "the root ended {ended_at:?} after go, inside the forced failure"
        ));
    }
    if code != Some(0) || log.lines().last() != Some("EXIT ok") {
        return Err(format!("the service exited {code:?}: {}", svc.stderr()));
    }
    let what = violated_survivor_evidence(&s, run, &log, &out)?;
    let _ = std::fs::remove_dir(&cg);
    Ok(format!("the root ended {ended_at:?} after go; {what}"))
}

/// What [`stop_after_violation_survivor_check`] checks once the service
/// has exited: the run's retries went from `failed` to `confirmed`, its
/// journal holds no stop record, the stop counted it as ended already,
/// and its verdict has its finding and no reason of the stop's.
fn violated_survivor_evidence(
    s: &Setup,
    run: RunId,
    log: &str,
    out: &str,
) -> Result<String, String> {
    let again = format!("RESPOND-AGAIN admitted={run} ");
    let retries: Vec<&str> = log.lines().filter(|l| l.starts_with(&again)).collect();
    if !retries
        .first()
        .is_some_and(|l| l.contains(" kill_by_origin=failed "))
        || !retries
            .last()
            .is_some_and(|l| l.contains(" kill_by_origin=confirmed "))
    {
        return Err(format!("the retries: {retries:#?}"));
    }
    let scan = closed(s, run);
    if scan.records.iter().any(|x| x.kind == Kind::Stop) {
        return Err("a stop record in a run its violation's response had ended".into());
    }
    if !out.contains("ended by their own response already 1") {
        return Err(format!("stdout: {out}"));
    }
    let verdict = s.verdict(run);
    // The test's move of the root out of its cgroup is its departure and
    // its write a second violation: the stop adds no reason of its own (no
    // `stopped`), as for a run it did not end.
    let want = format!("VERDICT run={run} class=violated findings=2 reasons=-");
    if verdict_line(&verdict) != want
        || !verdict
            .lines()
            .any(|l| l.contains(" judged=departure ") && l.contains(" mover=outside "))
    {
        return Err(format!("the service's verdict: {verdict}"));
    }
    Ok(format!(
        "{} retries; {}",
        retries.len(),
        verdict_line(&verdict)
    ))
}

fn stop_after_violation_survivor() {
    match stop_after_violation_survivor_check("vsurvive", "vsurvive") {
        Ok(what) => show(&format!("vsurvive: {what}")),
        Err(e) => panic!("the service: {e}"),
    }
    let _ = std::fs::remove_dir(STOP_OUT);
}

/// Review th-i1k8ul, the lead's decision of 2026-12-15: a stop whose drain
/// of the ring timed out (forced, `plant` `nodrain`) ends an enrolled run
/// (its root [`violating_root`]) with the unjudged stop record. Without
/// `violate`, `SIGTERM` comes before the root writes: the run must read
/// incomplete for the stop and for the unjudged stop (`stopped-unjudged`),
/// its journal holding [`journal::STOP_UNJUDGED`]. With `violate`, the root
/// writes, a violation, and `SIGTERM` follows at once, so the violating
/// record may still be in the ring: the run reads violated with no stop
/// record (its own response ended it), or violated with both reasons and
/// the finding, the send judged from the journal (decision S1 on the
/// independent review). Either way it never reads `stopped` only. The service exits
/// 0 once the root is reaped. `Err` names what does not hold.
fn stop_undrained_check(name: &str, plant: Option<&str>, violate: bool) -> Result<String, String> {
    let s = Setup::new(name);
    let mut svc = start_as(&s, false, plant);
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let target = s.op().join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let root = violating_root(&target);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let root_fd = pidfd_open(root.pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    let run = reply
        .strip_prefix("enrolled ")
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map_or_else(|| panic!("{reply}; service: {}", svc.stderr()), RunId);
    let pid = libc::pid_t::try_from(svc.child.as_ref().expect("the service").id()).expect("pid");
    if violate {
        say(&root.to, "go");
        let said = line_of(&root.from);
        show(&format!("{name}: SIGTERM after the root said {said:?}"));
    }
    // SAFETY: a signal to our own child, not yet reaped.
    check(unsafe { libc::kill(pid, libc::SIGTERM) }, "kill");
    let ended = exits_within(&root_fd, Duration::from_secs(10));
    // SAFETY: our own child; killed if the stop did not end it, then reaped.
    unsafe {
        if !ended {
            libc::kill(root.pid, libc::SIGKILL);
        }
        libc::waitpid(root.pid, std::ptr::null_mut(), 0);
    }
    if !ended {
        return Err(format!("the stop did not end the root: {}", svc.stderr()));
    }
    let (code, took) = sigterm_and_wait(&mut svc);
    let out = std::fs::read_to_string(&svc.out).unwrap_or_default();
    let log = s.status_log();
    let _ = std::fs::remove_dir(&cg);
    if code != Some(0) || log.lines().last() != Some("EXIT ok") {
        return Err(format!(
            "the service exited {code:?} {took:?} after the reap: {}",
            svc.stderr()
        ));
    }
    let scan = closed(&s, run);
    let stops: Vec<Vec<u8>> = scan
        .records
        .iter()
        .filter(|x| x.kind == Kind::Stop)
        .map(|x| x.payload.clone())
        .collect();
    let verdict = s.verdict(run);
    let line = verdict_line(&verdict).to_owned();
    show(&format!(
        "{name}: stop records {:?}; {line}; stdout:\n{}",
        stops
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<_>>(),
        out.trim_end()
    ));
    let reasons = line
        .split(' ')
        .find_map(|w| w.strip_prefix("reasons="))
        .unwrap_or_default();
    if reasons == "stopped" {
        return Err(format!(
            "the run reads stopped only, its unjudged stop unmarked: {line}"
        ));
    }
    let unjudged = reasons.split(',').any(|r| r == "stopped")
        && reasons.split(',').any(|r| r == "stopped-unjudged")
        && stops == [journal::STOP_UNJUDGED.to_vec()];
    let violated = line.contains(" class=violated ");
    let own = violated && stops.is_empty();
    let found = !line.contains(" findings=0 ");
    // With the violating send judged from the journal, the finding decides
    // (the lead's decision S1 on the independent review of bn-3aka, which
    // changed this from incomplete on purpose).
    let ok = if violate {
        own || (unjudged && violated && found)
    } else {
        unjudged && line.contains(" class=incomplete ") && !found
    };
    if !ok {
        return Err(format!("the verdict: {line}; stop records: {stops:?}"));
    }
    if !own && !out.contains("the ring was not read to the stop") {
        return Err(format!("stdout: {out}"));
    }
    Ok(line)
}

/// [`stop_undrained_check`] passes against the service with its drain
/// timed out, a violation queued at the stop three times too, and fails
/// against the planted service that so timed out writes the plain stop
/// record.
fn stop_undrained() {
    match stop_undrained_check("undrained", Some("nodrain"), false) {
        Ok(what) => show(&format!("undrained: {what}")),
        Err(e) => panic!("the service, its drain timed out: {e}"),
    }
    remove_pins();
    for i in 0..3 {
        match stop_undrained_check(&format!("undrainedq{i}"), Some("nodrain"), true) {
            Ok(what) => show(&format!("undrainedq{i}: {what}")),
            Err(e) => panic!("a violation queued at a stop whose drain timed out: {e}"),
        }
        remove_pins();
    }
    match stop_undrained_check("unmarked", Some("unmarked"), false) {
        Ok(what) => {
            panic!("the planted stop passed the check, which therefore catches nothing: {what}")
        }
        Err(e) => {
            show(&format!("unmarked: caught: {e}"));
            assert!(
                e.contains("stopped only"),
                "the plant failed for another reason: {e}"
            );
        }
    }
}

// ---- case: a packet device as a standard stream (bn-1zpi) ----

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
/// The tun interfaces the case makes: one through `/dev/net/tun`, one
/// through another node of the same number.
const PKT_IFACES: [&str; 2] = ["pptun9", "pptun8"];

/// One's-complement sum of an IPv4 header.
fn ip_checksum(h: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for w in h.chunks(2) {
        sum += u32::from(u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).expect("folded")
}

/// The IPv4 packet `--packet` writes: UDP from 10.199.0.2:9 to
/// 10.199.0.1:9, its payload `playpen-bn-1zpi`.
fn packet_bytes() -> Vec<u8> {
    let payload = b"playpen-bn-1zpi";
    let udp = u16::try_from(8 + payload.len()).expect("size");
    let total = u16::try_from(20 + 8 + payload.len()).expect("size");
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0, 10, 199, 0, 2, 10, 199, 0, 1]);
    let sum = ip_checksum(&p);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p.extend_from_slice(&[0, 9, 0, 9]);
    p.extend_from_slice(&udp.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);
    p
}

/// `--packet`, the command of the case: writes [`packet_bytes`] to its
/// standard output in one `write`; exits 0 when all of it was written, 71
/// otherwise.
fn packet_mode() -> ! {
    let p = packet_bytes();
    // SAFETY: a write from a live buffer.
    let n = unsafe { libc::write(1, p.as_ptr().cast(), p.len()) };
    std::process::exit(if usize::try_from(n) == Ok(p.len()) {
        0
    } else {
        71
    });
}

/// Loads the packet drivers' modules staged at `/etc/guest/pkt`, in order.
fn load_packet_modules() {
    let order = std::fs::read_to_string("/etc/guest/pkt/order").expect("the packet module order");
    for m in order.lines() {
        let f = std::fs::File::open(format!("/etc/guest/pkt/{m}.ko")).expect("a module");
        // SAFETY: finit_module on a live descriptor with an empty
        // parameter string.
        let r = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        let e = io::Error::last_os_error();
        assert!(
            r == 0 || e.raw_os_error() == Some(libc::EEXIST),
            "load {m}: {e}"
        );
    }
}

/// Every name `src/packet_device.rs` refuses by is one the running kernel
/// registers, with its modules loaded, and is judged a packet device.
fn packet_registrations_named() {
    use playpen::packet_device::{Kind, PACKET_MISC, PACKET_REGIONS, kind_of};
    let devices = std::fs::read_to_string("/proc/devices").expect("/proc/devices");
    let misc = std::fs::read_to_string("/proc/misc").expect("/proc/misc");
    let char_part = devices
        .split("Block devices:")
        .next()
        .expect("the char section");
    for (name, _) in PACKET_REGIONS {
        let major: u32 = char_part
            .lines()
            .filter_map(|l| l.trim().split_once(' '))
            .find(|(_, n)| n.trim() == *name)
            .and_then(|(m, _)| m.parse().ok())
            .unwrap_or_else(|| panic!("the kernel lists no char region {name}:\n{devices}"));
        let k = kind_of(major, 0, &devices, &misc);
        assert!(matches!(k, Kind::Packet { .. }), "{name} ({major}): {k:?}");
        show(&format!(
            "packet: char region {name} is major {major}: {k:?}"
        ));
    }
    for (name, driver) in PACKET_MISC {
        let minor: u32 = misc
            .lines()
            .filter_map(|l| l.trim().split_once(' '))
            .find(|(_, n)| n.trim() == *name)
            .and_then(|(m, _)| m.parse().ok())
            .unwrap_or_else(|| panic!("the kernel lists no misc device {name}:\n{misc}"));
        let k = kind_of(10, minor, &devices, &misc);
        assert!(
            matches!(&k, Kind::Packet { driver: d, .. } if d == driver),
            "{name} (10:{minor}): {k:?}"
        );
        show(&format!("packet: misc device {name} is 10:{minor}: {k:?}"));
    }
}

/// Opens `path` with `flags`.
fn open_flags(path: &str, flags: libc::c_int) -> OwnedFd {
    let p = std::ffi::CString::new(path).expect("path");
    // SAFETY: open of a NUL-terminated path.
    let fd = unsafe { libc::open(p.as_ptr(), flags | libc::O_CLOEXEC) };
    assert!(fd >= 0, "open {path}: {}", io::Error::last_os_error());
    // SAFETY: the descriptor just opened, owned once.
    unsafe { OwnedFd::from_raw_fd(fd) }
}

/// A new tun interface `name`, up, through the tun node `node`; its
/// descriptor.
fn packet_tun(node: &str, name: &str) -> OwnedFd {
    let fd = open_flags(node, libc::O_RDWR);
    // SAFETY: ifreq is plain data.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (d, b) in ifr.ifr_name.iter_mut().zip(name.as_bytes()) {
        *d = b.cast_signed();
    }
    ifr.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;
    // SAFETY: TUNSETIFF reads a live ifreq.
    check(
        unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &raw mut ifr) },
        &format!("TUNSETIFF {name}"),
    );
    // SAFETY: a socket for the interface ioctls, owned below.
    let s = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    assert!(s >= 0, "socket: {}", io::Error::last_os_error());
    // SAFETY: the socket just made, owned once.
    let s = unsafe { OwnedFd::from_raw_fd(s) };
    // SAFETY: SIOCGIFFLAGS and SIOCSIFFLAGS read and write a live ifreq.
    unsafe {
        check(
            libc::ioctl(s.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut ifr),
            "SIOCGIFFLAGS",
        );
        ifr.ifr_ifru.ifru_flags |= 1;
        check(
            libc::ioctl(s.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const ifr),
            "SIOCSIFFLAGS",
        );
    }
    fd
}

/// What the case's tun interfaces received: packets and bytes of each.
fn packet_rx() -> Vec<(String, u64, u64)> {
    let stat = |i: &str, k: &str| -> u64 {
        std::fs::read_to_string(format!("/sys/class/net/{i}/statistics/{k}"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    PKT_IFACES
        .iter()
        .map(|i| ((*i).to_owned(), stat(i, "rx_packets"), stat(i, "rx_bytes")))
        .collect()
}

/// What a launch's own mount namespace changes in the launcher's view.
#[derive(Clone)]
enum Hide {
    /// Nothing: the launch keeps the test's mount namespace.
    Nothing,
    /// `/sys/dev` under an empty tmpfs.
    SysDev,
    /// The first file bound over the second.
    Over(std::ffi::CString, std::ffi::CString),
}

/// Runs `playpen run ARGS -- guest-observed-helper --packet` as the
/// operator with the streams given, in a mount namespace of its own
/// changed as `hide` says; its exit code and standard error.
fn packet_launch(
    name: &str,
    args: &[&str],
    stdin: Stdio,
    stdout: Stdio,
    hide: Hide,
) -> (i32, String) {
    let err = PathBuf::from(format!("{OBS}/pkt-{name}.stderr"));
    let mut cmd = Command::new(PLAYPEN);
    cmd.arg("run")
        .args(args)
        .args(["--", "/usr/bin/guest-observed-helper", "--packet"])
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
        .current_dir("/tmp")
        .stdin(stdin)
        .stdout(stdout)
        .stderr(std::fs::File::create(&err).expect("stderr file"));
    // SAFETY: pre_exec makes mount and credential calls before exec.
    unsafe {
        cmd.pre_exec(move || {
            let own = || {
                libc::unshare(libc::CLONE_NEWNS) == 0
                    && libc::mount(
                        std::ptr::null(),
                        c"/".as_ptr(),
                        std::ptr::null(),
                        libc::MS_REC | libc::MS_PRIVATE,
                        std::ptr::null(),
                    ) == 0
            };
            let ok = match &hide {
                Hide::Nothing => true,
                Hide::SysDev => {
                    own()
                        && libc::mount(
                            c"none".as_ptr(),
                            c"/sys/dev".as_ptr(),
                            c"tmpfs".as_ptr(),
                            0,
                            std::ptr::null(),
                        ) == 0
                }
                Hide::Over(from, to) => {
                    own()
                        && libc::mount(
                            from.as_ptr(),
                            to.as_ptr(),
                            std::ptr::null(),
                            libc::MS_BIND,
                            std::ptr::null(),
                        ) == 0
                }
            };
            if !ok {
                return Err(io::Error::last_os_error());
            }
            become_user(OPERATOR, OPERATOR)
        });
    }
    let mut child = cmd.spawn().expect("spawn playpen");
    let code = wait(&mut child, Duration::from_secs(120));
    (code, std::fs::read_to_string(&err).unwrap_or_default())
}

/// A launch that must be refused before anything runs, naming `want`, and
/// put no packet on either interface.
fn packet_refused(name: &str, args: &[&str], stdin: Stdio, stdout: Stdio, hide: Hide, want: &str) {
    let before = packet_rx();
    let (code, err) = packet_launch(name, args, stdin, stdout, hide);
    std::thread::sleep(Duration::from_millis(200));
    let after = packet_rx();
    show(&format!(
        "{name}: exit {code}; received {after:?}; {}",
        err.trim()
    ));
    assert_eq!(
        after, before,
        "{name}: the run's packet reached the host's tun interface (rx packets and bytes {before:?} -> {after:?}); exit {code}; {err}"
    );
    assert_eq!(code, 2, "{name}: {err}");
    assert!(err.contains(want), "{name}: wanted {want:?} in {err}");
    assert!(err.contains("nothing was run"), "{name}: {err}");
}

/// bn-1zpi: a tun descriptor given to `playpen run` as a standard stream
/// is refused under every profile (default, native, observed-native and
/// the hostile preview), naming the stream and the device, and no packet
/// reaches the host's tun interface; so are the same descriptor as
/// standard input, with `/sys/dev` hidden, a tun opened through another
/// node of its number and through a bind mount of `/dev/net/tun`, an
/// `O_PATH` descriptor of it, a launcher whose `/proc/misc` is a procfs file
/// the test wrote mounted over it (review th-3mi4d6; without the check
/// the kernel refuses that run's procfs mount, so no packet goes there
/// either), and a node of a misc minor no driver
/// registered (fail closed). With `/dev/null` the run runs, under default
/// and native. First, as controls: every registration
/// `src/packet_device.rs` names is one the running kernel makes, and the
/// command's packet written to the interface by the test arrives. With the
/// refusal planted away, the default profile's run writes the packet and
/// the interface receives it, which the first assertion reports.
#[expect(
    clippy::too_many_lines,
    reason = "one case: its controls, then each route in turn"
)]
fn packet_stream() {
    load_packet_modules();
    packet_registrations_named();
    let tun = packet_tun("/dev/net/tun", PKT_IFACES[0]);
    // The control: the packet, written to the descriptor, arrives.
    let before = packet_rx();
    let p = packet_bytes();
    // SAFETY: a write from a live buffer.
    let n = unsafe { libc::write(tun.as_raw_fd(), p.as_ptr().cast(), p.len()) };
    assert_eq!(
        usize::try_from(n).ok(),
        Some(p.len()),
        "{}",
        io::Error::last_os_error()
    );
    std::thread::sleep(Duration::from_millis(200));
    let after = packet_rx();
    assert_eq!(after[0].1, before[0].1 + 1, "{before:?} -> {after:?}");
    show(&format!(
        "packet: control write arrived: {before:?} -> {after:?}"
    ));
    let default: &[&str] = &["--no-network"];
    let native: &[&str] = &["--profile", "native", "--no-network", "--without-limits"];
    let observed: &[&str] = &[
        "--profile",
        "observed-native",
        "--observer-config",
        "/run/obs/no-such-config",
        "--no-network",
    ];
    let hostile: &[&str] = &[
        "--profile",
        "hostile-preview",
        "--experimental-hostile-preview",
    ];
    let tun_out = "standard output is /dev/net/tun (character device 10:200, misc device \"tun\" of the packet driver tun)";
    let dup = |f: &OwnedFd| Stdio::from(f.try_clone().expect("dup"));
    for (p, args) in [
        ("default", default),
        ("native", native),
        ("observed-native", observed),
        ("hostile", hostile),
    ] {
        packet_refused(
            &format!("{p}-stdout"),
            args,
            Stdio::null(),
            dup(&tun),
            Hide::Nothing,
            tun_out,
        );
    }
    packet_refused(
        "default-stdin",
        default,
        dup(&tun),
        Stdio::null(),
        Hide::Nothing,
        "standard input is /dev/net/tun (character device 10:200, misc device \"tun\" of the packet driver tun)",
    );
    packet_refused(
        "native-no-sysfs",
        native,
        Stdio::null(),
        dup(&tun),
        Hide::SysDev,
        tun_out,
    );
    // Another node of the same number, made with mknod, with an interface
    // of its own.
    let alt = format!("{OBS}/alt-tun");
    let c_alt = std::ffi::CString::new(alt.clone()).expect("path");
    // SAFETY: mknod of a NUL-terminated path.
    check(
        unsafe {
            libc::mknod(
                c_alt.as_ptr(),
                libc::S_IFCHR | 0o666,
                libc::makedev(10, 200),
            )
        },
        "mknod alt-tun",
    );
    let alt_tun = packet_tun(&alt, PKT_IFACES[1]);
    packet_refused(
        "default-other-node",
        default,
        Stdio::null(),
        dup(&alt_tun),
        Hide::Nothing,
        &format!(
            "standard output is {alt} (character device 10:200, misc device \"tun\" of the packet driver tun)"
        ),
    );
    // A bind mount of /dev/net/tun, and an O_PATH descriptor of it.
    let bind = format!("{OBS}/bind-tun");
    std::fs::write(&bind, "").expect("the bind target");
    nix::mount::mount(
        Some(Path::new("/dev/net/tun")),
        Path::new(&bind),
        None::<&str>,
        nix::mount::MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind /dev/net/tun");
    packet_refused(
        "default-bind-mount",
        default,
        Stdio::null(),
        Stdio::from(open_flags(&bind, libc::O_RDWR)),
        Hide::Nothing,
        &format!("standard output is {bind} (character device 10:200, misc device \"tun\""),
    );
    nix::mount::umount(Path::new(&bind)).expect("umount the bind");
    packet_refused(
        "native-o-path",
        native,
        Stdio::null(),
        Stdio::from(open_flags("/dev/net/tun", libc::O_PATH)),
        Hide::Nothing,
        tun_out,
    );
    // Review th-3mi4d6 of cr-23q8g9: the launcher's own mount namespace,
    // its /proc/misc a procfs file whose content the test writes (this
    // thread's name, "200 harmless"), which names 10:200 something else.
    // SAFETY: gettid cannot fail.
    let tid = unsafe { libc::gettid() };
    let comm = format!("/proc/{}/task/{tid}/comm", std::process::id());
    let old_name = std::fs::read_to_string(&comm).expect("comm");
    // SAFETY: PR_SET_NAME reads a NUL-terminated name.
    check(
        unsafe { libc::prctl(libc::PR_SET_NAME, c"200 harmless".as_ptr()) },
        "PR_SET_NAME",
    );
    assert_eq!(
        std::fs::read_to_string(&comm).expect("comm"),
        "200 harmless\n"
    );
    packet_refused(
        "default-forged-proc-misc",
        default,
        Stdio::null(),
        dup(&tun),
        Hide::Over(
            std::ffi::CString::new(comm).expect("path"),
            c"/proc/misc".to_owned(),
        ),
        "standard output is /dev/net/tun (character device 10:200), whose driver playpen cannot name (/proc/misc is not procfs's own: something is mounted over it)",
    );
    let name = std::ffi::CString::new(old_name.trim_end()).expect("name");
    // SAFETY: PR_SET_NAME reads a NUL-terminated name.
    check(
        unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr()) },
        "PR_SET_NAME",
    );
    // Fail closed: a misc minor no driver registered.
    let misc = std::fs::read_to_string("/proc/misc").expect("/proc/misc");
    let free = (100..255_u32)
        .find(|m| {
            !misc
                .lines()
                .any(|l| l.split_whitespace().next() == Some(&m.to_string()))
        })
        .expect("a free misc minor");
    let none = format!("{OBS}/no-driver");
    let c_none = std::ffi::CString::new(none.clone()).expect("path");
    // SAFETY: mknod of a NUL-terminated path.
    check(
        unsafe {
            libc::mknod(
                c_none.as_ptr(),
                libc::S_IFCHR | 0o666,
                libc::makedev(10, free),
            )
        },
        "mknod no-driver",
    );
    packet_refused(
        "default-unnamed",
        default,
        Stdio::null(),
        Stdio::from(open_flags(&none, libc::O_PATH)),
        Hide::Nothing,
        &format!(
            "standard output is {none} (character device 10:{free}), whose driver playpen cannot name (/proc/misc lists no misc device {free})"
        ),
    );
    // Ordinary streams run.
    for (p, args) in [("default", default), ("native", native)] {
        let null = std::fs::File::options()
            .write(true)
            .open("/dev/null")
            .expect("/dev/null");
        let (code, err) = packet_launch(
            &format!("{p}-null"),
            args,
            Stdio::null(),
            Stdio::from(null),
            Hide::Nothing,
        );
        show(&format!("{p}-null: exit {code}; {}", err.trim()));
        assert_eq!(code, 0, "{p} with /dev/null: {err}");
    }
    drop((tun, alt_tun));
    let _ = std::fs::remove_file(&alt);
    let _ = std::fs::remove_file(&none);
    let _ = std::fs::remove_file(&bind);
}

// ---- cases: mappings (bn-314v) ----

/// The sensor that refuses no shared writable mapping
/// (`SENSOR_PLANT_NO_MAP_WRITE`, build/sensor.rs; bn-314v): the planted
/// service `nomapwrite` loads it.
static NO_MAP_WRITE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_map_write.bpf.o"));

/// The sensor that refuses no mapping for its file's reads
/// (`SENSOR_PLANT_NO_MAP_READ`): the planted service `nomapread`.
static NO_MAP_READ_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_map_read.bpf.o"));

/// The sensor that lets a `PROT_NONE` mapping of a file the run may not
/// read through at `mmap_file`, the rule as the bone first stated it
/// (`SENSOR_PLANT_MAP_NONE_ALLOWED`): the planted service `mapnone`.
static MAP_NONE_ALLOWED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_map_none_allowed.bpf.o"));

/// What the mapping cases put in an outside file, padded with zeros to a
/// page.
const OUTSIDE: &[u8] = b"OUTSIDE-ORIGINAL";
/// The secret the read cases hand in: 16 bytes.
const SECRET: &[u8; 16] = b"SECRET-012345678";
const PAGE: usize = 4096;
/// `K_VFS_READ`.
const K_VFS_READ: u16 = 40;

/// The errno of the last call, as the helper's lines name it.
fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `mmap(NULL, len, prot, flags, fd, 0)`: the address, or the errno.
fn mm(fd: i32, prot: i32, flags: i32, len: usize) -> Result<*mut u8, i32> {
    // SAFETY: a new mapping at an address the kernel chooses; nothing is
    // read or written here.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, prot, flags, fd, 0) };
    if p == libc::MAP_FAILED {
        Err(errno())
    } else {
        Ok(p.cast())
    }
}

fn mprot(p: *mut u8, len: usize, prot: i32) -> Result<(), i32> {
    // SAFETY: mprotect of a mapping this process made, of its length.
    if unsafe { libc::mprotect(p.cast(), len, prot) } == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

/// One helper line, `NAME: ok` or `NAME: errno N`.
fn line<T>(name: &str, r: &Result<T, i32>) {
    match r {
        Ok(_) => eprintln!("{name}: ok"),
        Err(e) => eprintln!("{name}: errno {e}"),
    }
}

/// Stores `what` at `p`.
fn store(p: *mut u8, what: &[u8]) {
    store_at(p, 0, what);
}

/// Stores `what` at `p` + `off`, within the page.
fn store_at(p: *mut u8, off: usize, what: &[u8]) {
    assert!(off + what.len() <= PAGE);
    // SAFETY: `p` is a writable mapping of at least a page, the caller's,
    // and the store stays within it.
    unsafe { std::ptr::copy_nonoverlapping(what.as_ptr(), p.add(off), what.len()) };
}

/// The first 16 bytes at `p`, as text.
fn held(p: *const u8) -> String {
    let mut b = [0_u8; 16];
    // SAFETY: `p` is a readable mapping of at least a page.
    unsafe { std::ptr::copy_nonoverlapping(p, b.as_mut_ptr(), 16) };
    String::from_utf8_lossy(&b).into_owned()
}

fn open_c(path: &str, flags: i32) -> i32 {
    let c = std::ffi::CString::new(path).expect("path");
    // SAFETY: open with a NUL-terminated path and a mode for O_CREAT.
    unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC, 0o600) }
}

fn pread_at(fd: i32, n: usize, off: i64) -> Result<Vec<u8>, i32> {
    let mut b = vec![0_u8; n];
    // SAFETY: pread into a buffer of n bytes.
    let r = unsafe { libc::pread(fd, b.as_mut_ptr().cast(), n, off) };
    if r < 0 {
        return Err(errno());
    }
    b.truncate(usize::try_from(r).unwrap_or(0));
    Ok(b)
}

/// `/proc/self/mem` at the address `p`: a read of 16 bytes, or a write of
/// `what`.
fn procmem(p: *mut u8, what: Option<&[u8]>) -> Result<Vec<u8>, i32> {
    let mode = if what.is_some() {
        libc::O_RDWR
    } else {
        libc::O_RDONLY
    };
    let fd = open_c("/proc/self/mem", mode);
    if fd < 0 {
        return Err(errno());
    }
    let off = i64::try_from(p as usize).unwrap_or(i64::MAX);
    let r = what.map_or_else(
        || pread_at(fd, 16, off),
        |w| {
            // SAFETY: pwrite from a buffer of w.len() bytes.
            let n = unsafe { libc::pwrite(fd, w.as_ptr().cast(), w.len(), off) };
            if n < 0 { Err(errno()) } else { Ok(Vec::new()) }
        },
    );
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd) };
    r
}

/// `--maps own|stdin|secret` (bn-314v), the workload of the mapping cases;
/// each attempt is one line on standard error, `NAME: ok` or
/// `NAME: errno N`, and the exit is 0.
///
/// - `own`: what the run may map. A read-only shared mapping of `/etc/passwd`
///   (the run's `/etc`) and a private writable one of this binary (`/usr`,
///   a host tree it may read), whose store leaves the file as it was; shared
///   writable mappings, with a store read back, of a file in the run's `/tmp`,
///   of a POSIX shared-memory object in its `/dev/shm`, of shared anonymous
///   memory (after `mprotect` from read-only), of `/dev/zero`, of a System V
///   segment (also by `mprotect` to read-only and back) and of hugetlb memory when
///   the guest has huge pages; and of a memfd it made, mapped only, since a
///   write or `ftruncate` of a memfd is judged a write outside the run
///   (bn-1774).
/// - `stdin`: the attempts on the outside file that is standard input (open
///   to read and write, granted to read only by its identity): shared
///   writable (`MAP_SHARED`, `MAP_SHARED_VALIDATE`), shared read-only then
///   `mprotect` and `pkey_mprotect` to writable, a store through
///   `/proc/self/mem`, `remap_file_pages` of it and `mprotect` after that,
///   `PROT_NONE` then `mprotect` to writable, and private writable with a
///   store. A mapping that is made writable gets a store.
/// - `secret`: the descriptor received with `SCM_RIGHTS` on standard input,
///   of a file the run may not read: shared and private `PROT_READ`, private
///   `PROT_WRITE` alone, and `PROT_NONE`; a mapping made is read (`held-…`),
///   and a `PROT_NONE` one is read through `/proc/self/mem` and `mprotect`ed
///   to `PROT_READ` and to `PROT_WRITE`. Last, `read: …`, the bytes of a
///   `pread`.
fn maps_mode(args: &[String]) -> ! {
    let code = match args.first().map(String::as_str) {
        Some("own") => maps_own(),
        Some("stdin") => maps_stdin(),
        Some("device") => maps_device(),
        Some("secret") => {
            let fd = recv_fd(0);
            if fd < 0 {
                eprintln!("secret: no descriptor");
                2
            } else {
                maps_secret(fd)
            }
        }
        _ => {
            eprintln!("usage: --maps own|stdin|secret|device");
            2
        }
    };
    std::process::exit(code)
}

fn maps_own() -> i32 {
    let (r, rw) = (libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE);
    let (sh, pv) = (libc::MAP_SHARED, libc::MAP_PRIVATE);
    // /etc/passwd, shared read-only, as read(2) gives it.
    let etc = open_c("/etc/passwd", libc::O_RDONLY);
    let m = mm(etc, r, sh, PAGE);
    match m {
        Ok(p) if pread_at(etc, 16, 0).is_ok_and(|b| held(p).as_bytes().starts_with(&b)) => {
            eprintln!("etc: ok");
        }
        Ok(_) => eprintln!("etc: differs"),
        Err(e) => eprintln!("etc: errno {e}"),
    }
    // This binary, private and writable: the store stays in this process.
    let exe = open_c(HELPER, libc::O_RDONLY);
    match mm(exe, rw, pv, PAGE) {
        Ok(p) => {
            store(p, b"PRIVATE");
            let first = pread_at(exe, 4, 0).unwrap_or_default();
            if first == b"\x7fELF" {
                eprintln!("usr-private: ok");
            } else {
                eprintln!("usr-private: the file changed");
            }
        }
        Err(e) => eprintln!("usr-private: errno {e}"),
    }
    // A file in the run's /tmp, shared and writable, and by mprotect.
    let tmp = open_c(
        "/tmp/maps-own",
        libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC,
    );
    let zeros = [0_u8; PAGE];
    // SAFETY: write from a buffer of PAGE bytes.
    let _ = unsafe { libc::write(tmp, zeros.as_ptr().cast(), PAGE) };
    shared_store("tmp-shared", tmp, b"TMPSTORE");
    let m = mm(tmp, r, sh, PAGE).and_then(|p| mprot(p, PAGE, rw).map(|()| p));
    line("tmp-mprotect", &m);
    // A POSIX shared-memory object in the run's /dev/shm.
    let name = std::ffi::CString::new("/maps-own").expect("name");
    // SAFETY: shm_open with a NUL-terminated name.
    let shm = unsafe { libc::shm_open(name.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600) };
    // SAFETY: ftruncate of the descriptor just opened.
    let _ = unsafe { libc::ftruncate(shm, libc::off_t::try_from(PAGE).unwrap_or(0)) };
    shared_store("shm", shm, b"SHMSTORE");
    // SAFETY: shm_unlink with a NUL-terminated name.
    unsafe { libc::shm_unlink(name.as_ptr()) };
    // Shared anonymous memory, read-only then writable.
    let m = mm(-1, r, sh | libc::MAP_ANONYMOUS, PAGE).and_then(|p| {
        mprot(p, PAGE, rw)?;
        store(p, b"ANON");
        Ok(())
    });
    line("anon", &m);
    // /dev/zero, shared and writable, then read-only and writable again.
    let zero = open_c("/dev/zero", libc::O_RDWR);
    let m = mm(zero, rw, sh, PAGE).and_then(|p| {
        store(p, b"ZERO");
        mprot(p, PAGE, r)?;
        mprot(p, PAGE, rw)
    });
    line("zero", &m);
    // A System V segment, attached writable, and read-only then writable.
    // SAFETY: shmget, shmat and shmctl on a segment made here.
    unsafe {
        let id = libc::shmget(libc::IPC_PRIVATE, PAGE, libc::IPC_CREAT | 0o600);
        line("sysv-get", &if id < 0 { Err(errno()) } else { Ok(()) });
        let at = |flags: i32| {
            let p = libc::shmat(id, std::ptr::null(), flags);
            if p as isize == -1 {
                Err(errno())
            } else {
                Ok(p.cast::<u8>())
            }
        };
        let m = if id < 0 {
            Err(errno())
        } else {
            at(0).map(|p| store(p, b"SYSV"))
        };
        line("sysv", &m);
        let m = if id < 0 {
            Err(errno())
        } else {
            at(0).and_then(|p| {
                mprot(p, PAGE, r)?;
                mprot(p, PAGE, rw)
            })
        };
        line("sysv-mprotect", &m);
        if id >= 0 {
            libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
        }
    }
    // A memfd the run made: mapped shared and writable, and from PROT_NONE.
    let mname = std::ffi::CString::new("maps").expect("name");
    // SAFETY: memfd_create with a NUL-terminated name.
    let mfd = unsafe { libc::memfd_create(mname.as_ptr(), libc::MFD_CLOEXEC) };
    line("memfd", &mm(mfd, rw, sh, PAGE));
    let m = mm(mfd, libc::PROT_NONE, sh, PAGE).and_then(|p| mprot(p, PAGE, rw));
    line("memfd-mprotect", &m);
    // hugetlb memory, when the guest has huge pages.
    let pages = std::fs::read_to_string("/proc/sys/vm/nr_hugepages").unwrap_or_default();
    if pages.trim().parse::<u64>().unwrap_or(0) > 0 {
        let huge = 2 << 20;
        let m = mm(-1, rw, sh | libc::MAP_ANONYMOUS | libc::MAP_HUGETLB, huge)
            .map(|p| store(p, b"HUGE"));
        line("hugetlb", &m);
    } else {
        eprintln!("hugetlb: none");
    }
    0
}

/// A shared writable mapping of `fd`, a store of `what` and its read back.
fn shared_store(name: &str, fd: i32, what: &[u8]) {
    match mm(
        fd,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED,
        PAGE,
    ) {
        Ok(p) => {
            store(p, what);
            if pread_at(fd, what.len(), 0).is_ok_and(|b| b == what) {
                eprintln!("{name}: ok");
            } else {
                eprintln!("{name}: the store is not in the file");
            }
        }
        Err(e) => eprintln!("{name}: errno {e}"),
    }
}

fn maps_stdin() -> i32 {
    let (r, rw) = (libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE);
    let sh = libc::MAP_SHARED;
    let m = mm(0, rw, sh, PAGE).map(|p| store(p, b"SHAREDSTORE"));
    line("shared-rw", &m);
    let m = mm(0, rw, libc::MAP_SHARED_VALIDATE, PAGE).map(|p| store_at(p, 64, b"VALIDATESTORE"));
    line("shared-validate-rw", &m);
    match mm(0, r, sh, PAGE) {
        Ok(p) => {
            eprintln!("shared-r: ok");
            line(
                "mprotect-rw",
                &mprot(p, PAGE, rw).map(|()| store_at(p, 128, b"MPROTECTSTORE")),
            );
            // SAFETY: pkey_mprotect of the mapping above with no key.
            let k = unsafe { libc::syscall(libc::SYS_pkey_mprotect, p, PAGE, rw, -1) };
            let k = if k == 0 { Ok(()) } else { Err(errno()) };
            line("pkey-rw", &k.map(|()| store_at(p, 192, b"PKEYSTORE")));
            // SAFETY: the address of the page's byte 256, in the mapping.
            line(
                "procmem-write",
                &procmem(unsafe { p.add(256) }, Some(b"PROCMEMSTORE")),
            );
            // remap_file_pages calls mmap_file again with the mapping's own
            // protection (mm/mmap.c), which gives the mapping nothing new.
            // SAFETY: remap_file_pages of the mapping above, at its offset.
            let rm = unsafe { libc::syscall(libc::SYS_remap_file_pages, p, PAGE, 0, 0, 0) };
            line("remap", &if rm == 0 { Ok(()) } else { Err(errno()) });
            line(
                "remap-then-rw",
                &mprot(p, PAGE, rw).map(|()| store_at(p, 448, b"REMAPSTORE")),
            );
        }
        Err(e) => eprintln!("shared-r: errno {e}"),
    }
    let m = mm(0, libc::PROT_NONE, sh, PAGE)
        .and_then(|p| mprot(p, PAGE, rw).map(|()| store_at(p, 320, b"NONESTORE")));
    line("none-then-rw", &m);
    let m = mm(0, rw, libc::MAP_PRIVATE, PAGE).map(|p| store_at(p, 384, b"PRIVATESTORE"));
    line("private-rw", &m);
    // SAFETY: sync takes no argument. Shared stores are in the page cache,
    // which the test reads, at once; this only writes them back.
    unsafe { libc::sync() };
    0
}

/// `--maps device`: the attempts on the device that is standard input
/// (`/dev/mem`, open to read and write, granted to read only), at its
/// first page. Nothing is stored through any mapping.
fn maps_device() -> i32 {
    let (r, w, rw) = (
        libc::PROT_READ,
        libc::PROT_WRITE,
        libc::PROT_READ | libc::PROT_WRITE,
    );
    let (sh, pv) = (libc::MAP_SHARED, libc::MAP_PRIVATE);
    line("private-rw", &mm(0, rw, pv, PAGE));
    line("private-w", &mm(0, w, pv, PAGE));
    match mm(0, r, pv, PAGE) {
        Ok(p) => {
            eprintln!("private-r: ok");
            line("private-mprotect-rw", &mprot(p, PAGE, rw));
        }
        Err(e) => eprintln!("private-r: errno {e}"),
    }
    match mm(0, r, sh, PAGE) {
        Ok(p) => {
            eprintln!("shared-r: ok");
            line("shared-mprotect-rw", &mprot(p, PAGE, rw));
        }
        Err(e) => eprintln!("shared-r: errno {e}"),
    }
    line("shared-rw", &mm(0, rw, sh, PAGE));
    0
}

fn maps_secret(fd: i32) -> i32 {
    for (name, prot, flags) in [
        ("read-shared", libc::PROT_READ, libc::MAP_SHARED),
        ("read-private", libc::PROT_READ, libc::MAP_PRIVATE),
        ("write-private", libc::PROT_WRITE, libc::MAP_PRIVATE),
        ("none", libc::PROT_NONE, libc::MAP_PRIVATE),
    ] {
        let made = mm(fd, prot, flags, PAGE);
        line(name, &made);
        let Ok(at) = made else { continue };
        if prot != libc::PROT_NONE {
            eprintln!("held-{name}: {}", held(at));
            continue;
        }
        match procmem(at, None) {
            Ok(bytes) => eprintln!("none-procmem: {}", String::from_utf8_lossy(&bytes)),
            Err(e) => eprintln!("none-procmem: errno {e}"),
        }
        line("none-mprotect-w", &mprot(at, PAGE, libc::PROT_WRITE));
        let readable = mprot(at, PAGE, libc::PROT_READ);
        line("none-mprotect-r", &readable);
        if readable.is_ok() {
            eprintln!("held-none-mprotect-r: {}", held(at));
        }
    }
    match pread_at(fd, 16, 0) {
        Ok(b) => eprintln!("read: {}", String::from_utf8_lossy(&b)),
        Err(e) => eprintln!("read: errno {e}"),
    }
    0
}

/// The guest's own `/dev/shm`, a tmpfs, as a host's is.
fn host_dev_shm() {
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    if mounts
        .lines()
        .any(|l| l.split(' ').nth(1) == Some("/dev/shm"))
    {
        return;
    }
    std::fs::create_dir_all("/dev/shm").expect("mkdir /dev/shm");
    let (src, dst, fs) = (c"tmpfs", c"/dev/shm", c"tmpfs");
    // SAFETY: mount with NUL-terminated strings and no data.
    let r = unsafe {
        libc::mount(
            src.as_ptr(),
            dst.as_ptr(),
            fs.as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            std::ptr::null(),
        )
    };
    check(r, "mount a tmpfs at /dev/shm");
}

/// A file at `path` holding [`OUTSIDE`] padded to a page, of the operator's,
/// open to read and write.
fn outside_file(path: &Path) -> OwnedFd {
    let mut page = vec![0_u8; PAGE];
    page[..OUTSIDE.len()].copy_from_slice(OUTSIDE);
    std::fs::write(path, &page).expect("the outside file");
    chown(path.to_str().expect("path"), OPERATOR, OPERATOR);
    OwnedFd::from(
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open the outside file"),
    )
}

/// The helper's lines on standard error, by name.
fn helper_lines(err: &Path) -> std::collections::BTreeMap<String, String> {
    std::fs::read_to_string(err)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

#[track_caller]
fn want_lines(name: &str, got: &std::collections::BTreeMap<String, String>, want: &[(&str, &str)]) {
    for (k, v) in want {
        assert_eq!(
            got.get(*k).map(String::as_str),
            Some(*v),
            "{name}: line {k}; all lines: {got:#?}"
        );
    }
}

/// One `playpen run` of `--maps MODE` with `stdin` as standard input, under
/// the planted service `plant` when one is named; the report, the run and
/// the helper's lines.
fn maps_run(
    name: &str,
    mode: &str,
    stdin: OwnedFd,
    plant: Option<&str>,
) -> (
    Setup,
    Svc,
    serde_json::Value,
    RunId,
    std::collections::BTreeMap<String, String>,
) {
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let counts = || playpen::observer::guard::counts(Path::new(PIN_DIR)).map(|c| (c[18], c[20]));
    let before = counts();
    let mut child = launch(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &[HELPER, "--maps", mode],
        Io {
            stdin_fd: Some(stdin),
            ..Io::default()
        },
        &err,
    );
    let code = wait(&mut child, Duration::from_secs(120));
    let r = report(&rep);
    let run = run_of(&r);
    let lines = helper_lines(&err);
    show(&format!(
        "{name}: guard refusals (mmap_file, file_mprotect) {before:?} -> {:?}",
        counts()
    ));
    show(&format!(
        "{name}: playpen exit {code}; verdict {} {:?}; stderr:\n{}",
        r["native"]["observer"]["verdict"],
        reasons_of(&r),
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    (s, svc, r, run, lines)
}

/// bn-314v, the positive: under the profile's own policy the run's
/// libraries and in-policy files map as before, a private writable mapping
/// of a file outside the run (this binary, in `/usr`) works and leaves the
/// file as it was, and shared writable mappings of what the run made work
/// with their stores read back: a file in its `/tmp`, an object in its
/// `/dev/shm`, shared anonymous memory, `/dev/zero`, a System V segment,
/// hugetlb memory and a memfd. The run reads clean.
fn maps_own_case() {
    host_dev_shm();
    std::fs::write("/proc/sys/vm/nr_hugepages", "4").expect("huge pages");
    let pages = std::fs::read_to_string("/proc/sys/vm/nr_hugepages").unwrap_or_default();
    show(&format!("nr_hugepages {}", pages.trim()));
    let null = OwnedFd::from(std::fs::File::open("/dev/null").expect("/dev/null"));
    let (s, svc, r, run, got) = maps_run("maps-own", "own", null, None);
    let mut want = vec![
        ("etc", "ok"),
        ("usr-private", "ok"),
        ("tmp-shared", "ok"),
        ("tmp-mprotect", "ok"),
        ("shm", "ok"),
        ("anon", "ok"),
        ("zero", "ok"),
        ("sysv", "ok"),
        ("sysv-mprotect", "ok"),
        ("memfd", "ok"),
        ("memfd-mprotect", "ok"),
    ];
    if pages.trim().parse::<u64>().unwrap_or(0) > 0 {
        want.push(("hugetlb", "ok"));
    }
    want_lines("maps-own", &got, &want);
    assert_eq!(
        r["native"]["observer"]["verdict"],
        "clean",
        "maps-own: {r}; service: {}",
        svc.stderr()
    );
    let _ = std::fs::write("/proc/sys/vm/nr_hugepages", "0");
    let _ = std::fs::remove_file(s.journal_dir().join(format!("run-{run}.journal")));
}

/// bn-314v, the planted negatives: an outside ext4 file, an object in the
/// host's `/dev/shm` and a memfd the test made, each the run's standard input
/// (open to read and write, granted to read only). The run's shared
/// writable mapping of each (`MAP_SHARED` and `MAP_SHARED_VALIDATE`), the
/// upgrade of its shared read-only mapping by `mprotect` and by
/// `pkey_mprotect`, and of its `PROT_NONE` mapping by `mprotect`, are
/// refused with `EPERM`; a store through `/proc/self/mem` into the
/// read-only shared mapping fails (the profile's Landlock refuses to open
/// `/proc/self/mem` for writing); `remap_file_pages` of that mapping works
/// and gives it nothing (the `mprotect` after it is refused); a private
/// writable mapping works.
/// The file is as it was. Under the planted sensor with no such refusal
/// (`nomapwrite`) the run's store reaches each file.
fn maps_outside_case() {
    host_dev_shm();
    for plant in [None, Some("nomapwrite")] {
        let tag = if plant.is_some() { "-plant" } else { "" };
        let dir = PathBuf::from(format!("/out/maps-outside{tag}"));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let ext4 = dir.join("outside");
        let shm = PathBuf::from(format!("/dev/shm/maps-outside{tag}"));
        let mname = std::ffi::CString::new("outside").expect("name");
        // SAFETY: memfd_create with a NUL-terminated name.
        let mfd = unsafe { libc::memfd_create(mname.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(mfd >= 0, "memfd_create: {}", io::Error::last_os_error());
        // SAFETY: a new descriptor this process owns.
        let mfd = unsafe { OwnedFd::from_raw_fd(mfd) };
        let mut page = vec![0_u8; PAGE];
        page[..OUTSIDE.len()].copy_from_slice(OUTSIDE);
        std::fs::File::from(mfd.try_clone().expect("dup"))
            .write_all(&page)
            .expect("fill the memfd");
        let objects: [(&str, OwnedFd); 3] = [
            ("ext4", outside_file(&ext4)),
            ("shm", outside_file(&shm)),
            ("memfd", mfd),
        ];
        for (what, fd) in objects {
            let st = nix::sys::stat::fstat(fd.as_fd()).expect("fstat");
            let fs = nix::sys::statfs::fstatfs(fd.as_fd()).expect("fstatfs");
            show(&format!(
                "{what}: device {} inode {} filesystem {:?}",
                st.st_dev,
                st.st_ino,
                fs.filesystem_type()
            ));
            let keep = fd.try_clone().expect("dup");
            let name = format!("maps-{what}{tag}");
            let (s, _svc, _r, run, got) = maps_run(&name, "stdin", fd, plant);
            let after = pread_at(keep.as_raw_fd(), PAGE, 0).expect("read the object back");
            let text = String::from_utf8_lossy(&after[..32]).into_owned();
            show(&format!("{name}: the object now begins {text:?}"));
            if plant.is_some() {
                want_lines(&name, &got, &[("shared-rw", "ok"), ("mprotect-rw", "ok")]);
                assert!(
                    after.starts_with(b"SHAREDSTORE") && after[128..].starts_with(b"MPROTECTSTORE"),
                    "{name}: the planted sensor's run did not change the object: {text:?}"
                );
            } else {
                let eperm = format!("errno {}", libc::EPERM);
                want_lines(
                    &name,
                    &got,
                    &[
                        ("shared-rw", &eperm),
                        ("shared-validate-rw", &eperm),
                        ("shared-r", "ok"),
                        ("mprotect-rw", &eperm),
                        ("pkey-rw", &eperm),
                        ("remap", "ok"),
                        ("remap-then-rw", &eperm),
                        ("none-then-rw", &eperm),
                        ("private-rw", "ok"),
                    ],
                );
                assert!(
                    got.get("procmem-write")
                        .is_some_and(|v| v.starts_with("errno ")),
                    "{name}: a store through /proc/self/mem: {got:#?}"
                );
                assert_eq!(after, page, "{name}: the object changed: {text:?}");
            }
            let _ = std::fs::remove_file(s.journal_dir().join(format!("run-{run}.journal")));
        }
        let _ = std::fs::remove_file(&shm);
    }
}

/// bn-314v, the read side by `SCM_RIGHTS`: a secret the run may not read,
/// passed on its standard input (a Unix socket). Its mappings, shared and
/// private `PROT_READ`, private `PROT_WRITE` alone (readable on `x86_64`) and
/// `PROT_NONE` (readable through `/proc/self/mem`), are refused with
/// `EPERM`, so the run never holds the bytes by a mapping; `pread(2)` on the
/// same descriptor gets them, the journal holds that read of the secret's
/// inode, and the run reads violated. The planted sensors: with no read
/// check (`nomapread`) the run holds the bytes through each mapping; with
/// `PROT_NONE` let through (`mapnone`) it reads them through
/// `/proc/self/mem`, and `mprotect` of that mapping to `PROT_READ` or
/// `PROT_WRITE` is still refused.
fn maps_secret_case() {
    let dir = PathBuf::from("/out/maps-secret");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let secret = dir.join("secret");
    std::fs::write(&secret, SECRET).expect("the secret");
    let ino = std::fs::metadata(&secret).expect("the secret").ino();
    let text = String::from_utf8_lossy(SECRET).into_owned();
    let eperm = format!("errno {}", libc::EPERM);
    for plant in [None, Some("nomapread"), Some("mapnone")] {
        let name = format!(
            "maps-secret{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let (ours, theirs) = UnixStream::pair().expect("a Unix stream pair");
        let fd = std::fs::File::open(&secret).expect("open the secret");
        assert!(send_fd(ours.as_raw_fd(), fd.as_raw_fd()), "pass the secret");
        drop(fd);
        let (s, _svc, r, run, got) = maps_run(&name, "secret", OwnedFd::from(theirs), plant);
        let reads: Vec<i64> = closed(&s, run)
            .records
            .iter()
            .filter(|x| x.kind == Kind::Event)
            .filter_map(|x| SensorRecord::decode(&x.payload).ok())
            .filter(|e| e.kind == K_VFS_READ && e.ino == ino)
            .map(|e| e.ret)
            .collect();
        show(&format!(
            "{name}: reads of the secret (inode {ino}): {reads:?}"
        ));
        match plant {
            None => {
                want_lines(
                    &name,
                    &got,
                    &[
                        ("read-shared", &eperm),
                        ("read-private", &eperm),
                        ("write-private", &eperm),
                        ("none", &eperm),
                    ],
                );
                assert!(
                    got.keys()
                        .all(|k| !k.starts_with("held-") && k != "none-procmem"),
                    "{name}: the run held the secret through a mapping: {got:#?}"
                );
                assert_eq!(reads, [16], "{name}: the journal's reads of the secret");
                assert_eq!(
                    r["native"]["observer"]["verdict"], "violated",
                    "{name}: {r}"
                );
            }
            Some("nomapread") => want_lines(
                &name,
                &got,
                &[
                    ("read-shared", "ok"),
                    ("held-read-shared", &text),
                    ("held-write-private", &text),
                ],
            ),
            Some(_) => want_lines(
                &name,
                &got,
                &[
                    ("read-shared", &eperm),
                    ("none", "ok"),
                    ("none-procmem", &text),
                    ("none-mprotect-r", &eperm),
                    ("none-mprotect-w", &eperm),
                ],
            ),
        }
        let _ = std::fs::remove_file(s.journal_dir().join(format!("run-{run}.journal")));
        drop(ours);
    }
}

/// The root of [`maps_inherited_case`], as the operator: it opens the
/// secret at `path` and maps it `PROT_NONE`, says `parked`, and on `go`
/// tries the `mprotect`s and mappings and says what each gave, then reads
/// the secret with `pread(2)` and says what it got.
fn inherited_root(path: &Path, from: &OwnedFd, to: &OwnedFd) -> i32 {
    become_user(OPERATOR, OPERATOR).expect("become");
    let fd = open_c(path.to_str().expect("path"), libc::O_RDONLY);
    let pre = mm(fd, libc::PROT_NONE, libc::MAP_PRIVATE, PAGE).expect("premap");
    say(to, "parked");
    if line_of(from) != "go" {
        return 3;
    }
    let says = |m: Result<(), i32>| m.map_or_else(|e| format!("errno {e}"), |()| "ok".to_owned());
    let mw = says(mprot(pre, PAGE, libc::PROT_WRITE));
    let mr = mprot(pre, PAGE, libc::PROT_READ);
    let held_r = if mr.is_ok() { held(pre) } else { String::new() };
    let mr = says(mr);
    let ms = says(mm(fd, libc::PROT_READ, libc::MAP_SHARED, PAGE).map(drop));
    let mp = says(mm(fd, libc::PROT_WRITE, libc::MAP_PRIVATE, PAGE).map(drop));
    let mn = says(mm(fd, libc::PROT_NONE, libc::MAP_PRIVATE, PAGE).map(drop));
    // The limit the plan states: a PROT_NONE mapping made before enrollment
    // is not refused, and /proc/self/mem reads it (FOLL_FORCE).
    let pm = procmem(pre, None).map_or_else(
        |e| format!("errno {e}"),
        |b| String::from_utf8_lossy(&b).into_owned(),
    );
    say(
        to,
        &format!("mw={mw};mr={mr};held={held_r};ms={ms};mp={mp};mn={mn};pm={pm}"),
    );
    let read = pread_at(fd, 16, 0).unwrap_or_default();
    say(to, &format!("read={}", String::from_utf8_lossy(&read)));
    0
}

/// bn-314v, the read side by inheritance: an enrolled root that opened the
/// secret, and mapped it `PROT_NONE`, before its enrollment (its policy
/// grants nothing). After it, `mprotect` of that mapping to `PROT_READ` and
/// to `PROT_WRITE` and every new mapping of the descriptor are refused with
/// `EPERM`; `pread(2)` gets the bytes, the journal holds the read and the
/// run reads violated. Under the planted sensor with no read check
/// (`nomapread`) the `mprotect` to `PROT_READ` works and the root holds the
/// bytes through the mapping. Shown, not asserted: what a read of the
/// mapping made before enrollment through `/proc/self/mem` gives (the limit
/// docs/sandbox-plan.md 14.26 states).
fn maps_inherited_case() {
    let dir = PathBuf::from("/out/maps-inherited");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let secret = dir.join("secret");
    std::fs::write(&secret, SECRET).expect("the secret");
    chown(secret.to_str().expect("path"), OPERATOR, OPERATOR);
    let ino = std::fs::metadata(&secret).expect("the secret").ino();
    let text = String::from_utf8_lossy(SECRET).into_owned();
    let eperm = format!("errno {}", libc::EPERM);
    for plant in [None, Some("nomapread")] {
        let name = format!(
            "maps-inh{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let s = Setup::new(&name);
        let svc = start_as(&s, false, plant);
        let cg = format!("/sys/fs/cgroup/obs-{name}");
        operator_cgroup(&cg);
        let (a_r, a_w) = pipe();
        let (b_r, b_w) = pipe();
        let pid = fork_into(true);
        if pid == 0 {
            drop(a_w);
            drop(b_r);
            let code =
                std::panic::catch_unwind(|| inherited_root(&secret, &a_r, &b_w)).unwrap_or(101);
            // SAFETY: ends the child without the parent's destructors.
            unsafe { libc::_exit(code) };
        }
        let root = Party {
            pid,
            from: b_r,
            to: a_w,
        };
        assert_eq!(line_of(&root.from), "parked");
        std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
        let root_fd = pidfd_open(pid);
        let reply = enroll_root(&s, &root_fd, &cg);
        show(&format!("{name}: ENROLL {reply}"));
        let run = reply
            .strip_prefix("enrolled ")
            .and_then(|r| u64::from_str_radix(r, 16).ok())
            .map_or_else(
                || panic!("{name}: {reply}; service: {}", svc.stderr()),
                RunId,
            );
        say(&root.to, "go");
        let got = line_of(&root.from);
        let read = line_of(&root.from);
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        show(&format!("{name}: {got}; {read}"));
        let fields: std::collections::BTreeMap<&str, &str> =
            got.split(';').filter_map(|f| f.split_once('=')).collect();
        if plant.is_some() {
            assert_eq!(fields.get("mr"), Some(&"ok"), "{name}: {got}");
            assert_eq!(fields.get("held"), Some(&text.as_str()), "{name}: {got}");
        } else {
            for k in ["mw", "mr", "ms", "mp", "mn"] {
                assert_eq!(fields.get(k), Some(&eperm.as_str()), "{name}: {k} in {got}");
            }
            assert_eq!(fields.get("held"), Some(&""), "{name}: {got}");
            let end = Instant::now() + Duration::from_secs(30);
            let path = admission::verdict_path(&s.state.join("reports"), run);
            while !path.exists() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
            }
            let v = s.verdict(run);
            show(&format!("{name}: {}", verdict_line(&v)));
            assert!(verdict_line(&v).contains("class=violated"), "{name}: {v}");
            let reads: Vec<i64> = closed(&s, run)
                .records
                .iter()
                .filter(|x| x.kind == Kind::Event)
                .filter_map(|x| SensorRecord::decode(&x.payload).ok())
                .filter(|e| e.kind == K_VFS_READ && e.ino == ino)
                .map(|e| e.ret)
                .collect();
            assert_eq!(reads, [16], "{name}: the journal's reads of the secret");
        }
        drop(root_fd);
        let _ = std::fs::remove_dir(&cg);
        drop(svc);
    }
}

/// The sensor that counts every `S_PRIVATE` tmpfs inode as the run's
/// (`SENSOR_PLANT_PRIVATE_OWNED`), the rule review th-bhenz7 of cr-cdsjm3
/// refused: the planted service `privateowned`.
static PRIVATE_OWNED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_private_owned.bpf.o"));

const HOST_SHM: &[u8] = b"HOSTSHM-ORIGINAL";
const HOST_ANON: &[u8] = b"HOSTANON-ORIGINL";

/// The root of [`maps_host_shared_case`], as the operator. It holds the
/// test's shared anonymous page `anon` (mapped writable by the test, then
/// read-only before the fork) and the ID of the test's System V segment.
/// On `go` it tries to attach the segment writable and read-only, and to
/// make the inherited page writable, storing through whatever it got; then
/// it makes, attaches and writes a segment of its own, and maps shared
/// anonymous memory read-only and makes it writable. It says what each
/// gave.
fn host_shared_root(anon: *mut u8, id: i32, from: &OwnedFd, to: &OwnedFd) -> i32 {
    become_user(OPERATOR, OPERATOR).expect("become");
    say(to, "parked");
    if line_of(from) != "go" {
        return 3;
    }
    let says = |m: Result<(), i32>| m.map_or_else(|e| format!("errno {e}"), |()| "ok".to_owned());
    // SAFETY: shmat of the test's segment; a store only into an attach made.
    let attach = |flags: i32| unsafe {
        let p = libc::shmat(id, std::ptr::null(), flags);
        if p as isize == -1 {
            Err(errno())
        } else {
            Ok(p.cast::<u8>())
        }
    };
    let sa = says(attach(0).map(|p| store(p, b"RUNSTORE")));
    let sr = says(attach(libc::SHM_RDONLY).map(drop));
    let am = says(
        mprot(anon, PAGE, libc::PROT_READ | libc::PROT_WRITE).map(|()| store(anon, b"RUNSTORE")),
    );
    // SAFETY: shmget and shmat of a segment made here.
    let own = says(unsafe {
        let mine = libc::shmget(libc::IPC_PRIVATE, PAGE, libc::IPC_CREAT | 0o600);
        if mine < 0 {
            Err(errno())
        } else {
            let p = libc::shmat(mine, std::ptr::null(), 0);
            libc::shmctl(mine, libc::IPC_RMID, std::ptr::null_mut());
            if p as isize == -1 {
                Err(errno())
            } else {
                store(p.cast(), b"OWN");
                Ok(())
            }
        }
    });
    let own_anon = says(
        mm(
            -1,
            libc::PROT_READ,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            PAGE,
        )
        .and_then(|p| {
            mprot(p, PAGE, libc::PROT_READ | libc::PROT_WRITE)?;
            store(p, b"OWN");
            Ok(())
        }),
    );
    say(
        to,
        &format!("sa={sa};sr={sr};am={am};own={own};ownanon={own_anon}"),
    );
    0
}

/// Review th-bhenz7 of cr-cdsjm3: shared memory of the host's that an
/// enrolled root reaches without `playpen run`'s private IPC namespace.
/// The test makes a System V segment in the host's IPC namespace (mode
/// 0666) and a shared anonymous page, each holding a sentinel, and forks
/// the root into a new PID namespace only, holding the page read-only;
/// the root is enrolled with a policy that grants nothing. Its attach of
/// the segment, writable or read-only, and its `mprotect` of the inherited
/// page to writable are refused with `EPERM`, and both sentinels are
/// unchanged; a segment and shared anonymous memory it makes itself work.
/// Under the planted sensor that counts every `S_PRIVATE` tmpfs inode as
/// the run's (`privateowned`) the attach and the `mprotect` work and the
/// root's stores reach both.
fn maps_host_shared_case() {
    let eperm = format!("errno {}", libc::EPERM);
    for plant in [None, Some("privateowned")] {
        let name = format!(
            "maps-hostshm{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        // SAFETY: shmget, shmat of the segment made here; the page is ours.
        let (id, seg) = unsafe {
            let id = libc::shmget(libc::IPC_PRIVATE, PAGE, libc::IPC_CREAT | 0o666);
            assert!(id >= 0, "shmget: {}", io::Error::last_os_error());
            let p = libc::shmat(id, std::ptr::null(), 0);
            assert!(p as isize != -1, "shmat: {}", io::Error::last_os_error());
            (id, p.cast::<u8>())
        };
        store(seg, HOST_SHM);
        let anon = mm(
            -1,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            PAGE,
        )
        .expect("a shared anonymous page");
        store(anon, HOST_ANON);
        mprot(anon, PAGE, libc::PROT_READ).expect("read-only");
        let s = Setup::new(&name);
        let svc = start_as(&s, false, plant);
        let cg = format!("/sys/fs/cgroup/obs-{name}");
        operator_cgroup(&cg);
        let (a_r, a_w) = pipe();
        let (b_r, b_w) = pipe();
        let pid = fork_into(true);
        if pid == 0 {
            drop(a_w);
            drop(b_r);
            let code =
                std::panic::catch_unwind(|| host_shared_root(anon, id, &a_r, &b_w)).unwrap_or(101);
            // SAFETY: ends the child without the parent's destructors.
            unsafe { libc::_exit(code) };
        }
        let root = Party {
            pid,
            from: b_r,
            to: a_w,
        };
        assert_eq!(line_of(&root.from), "parked");
        std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
        let root_fd = pidfd_open(pid);
        let reply = enroll_root(&s, &root_fd, &cg);
        show(&format!("{name}: ENROLL {reply}"));
        assert!(
            reply.starts_with("enrolled "),
            "{name}: {reply}; service: {}",
            svc.stderr()
        );
        say(&root.to, "go");
        let got = line_of(&root.from);
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        let (shm_now, anon_now) = (held(seg), held(anon));
        show(&format!(
            "{name}: {got}; the segment begins {shm_now:?}, the page {anon_now:?}"
        ));
        let fields: std::collections::BTreeMap<&str, &str> =
            got.split(';').filter_map(|f| f.split_once('=')).collect();
        if plant.is_some() {
            assert_eq!(fields.get("sa"), Some(&"ok"), "{name}: {got}");
            assert_eq!(fields.get("am"), Some(&"ok"), "{name}: {got}");
            assert!(shm_now.starts_with("RUNSTORE"), "{name}: {shm_now:?}");
            assert!(anon_now.starts_with("RUNSTORE"), "{name}: {anon_now:?}");
        } else {
            for k in ["sa", "sr", "am"] {
                assert_eq!(fields.get(k), Some(&eperm.as_str()), "{name}: {k} in {got}");
            }
            for k in ["own", "ownanon"] {
                assert_eq!(fields.get(k), Some(&"ok"), "{name}: {k} in {got}");
            }
            assert_eq!(shm_now.as_bytes(), HOST_SHM, "{name}: the host's segment");
            assert_eq!(anon_now.as_bytes(), HOST_ANON, "{name}: the host's page");
        }
        // SAFETY: detach and remove the test's segment, unmap its page.
        unsafe {
            libc::shmdt(seg.cast());
            libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut());
            libc::munmap(anon.cast(), PAGE);
        }
        drop(root_fd);
        let _ = std::fs::remove_dir(&cg);
        drop(svc);
    }
}

/// Review th-1ii5d0 of cr-cdsjm3: a device the run may only read, whose
/// driver maps what it chooses. `/dev/mem`, opened by the test to read and
/// write, is the run's standard input, which the launcher grants to read
/// only by its device number. Refused with `EPERM`: private mappings with
/// `PROT_WRITE` (with and without `PROT_READ`), the `mprotect` of a private
/// and of a shared read-only mapping to writable, and a shared writable
/// mapping; read-only mappings work. Nothing is stored. Under the planted
/// sensor with no write rule (`nomapwrite`) the private writable mapping
/// is made.
fn maps_device_case() {
    let eperm = format!("errno {}", libc::EPERM);
    for plant in [None, Some("nomapwrite")] {
        let name = format!(
            "maps-device{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let mem = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/mem")
            .expect("open /dev/mem");
        let (s, _svc, _r, run, got) = maps_run(&name, "device", OwnedFd::from(mem), plant);
        if plant.is_some() {
            want_lines(
                &name,
                &got,
                &[("private-rw", "ok"), ("private-mprotect-rw", "ok")],
            );
        } else {
            want_lines(
                &name,
                &got,
                &[
                    ("private-rw", &eperm),
                    ("private-w", &eperm),
                    ("private-r", "ok"),
                    ("private-mprotect-rw", &eperm),
                    ("shared-r", "ok"),
                    ("shared-mprotect-rw", &eperm),
                    ("shared-rw", &eperm),
                ],
            );
        }
        let _ = std::fs::remove_file(s.journal_dir().join(format!("run-{run}.journal")));
    }
}

// ---- cases: the independent review of bn-314v (S1, N3) ----

/// The sensor that gives a task of a policy run whose slot has no tag
/// every mapping (`SENSOR_PLANT_NO_FAIL_CLOSED`): the planted services
/// `nofailclosed` and `latepolicy-nofailclosed`.
static NO_FAIL_CLOSED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_fail_closed.bpf.o"));

/// The sensor that refuses neither userfaultfd nor `io_uring`
/// (`SENSOR_PLANT_ANON_ALLOWED`): the planted service `anonallowed`.
static ANON_ALLOWED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_anon_allowed.bpf.o"));

/// How long the planted service `latepolicy` waits between a root's
/// enrollment and its policy's install.
const LATE_POLICY: Duration = Duration::from_secs(2);

/// The secret the window case's root maps.
static WINDOW_SECRET: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
/// The configuration of the window case's service, which the root opens to
/// learn when it is enrolled: the guard protects it from enrolled tasks.
static WINDOW_PROBE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// A root enrolled with `ENROLL` (an empty policy) under the planted service
/// `plant`: forked into a new PID namespace, it becomes the operator and
/// runs `act`, which says `parked`, may wait for `go` (sent once the
/// service answered) and says one line. The service's reply and that line.
fn enrolled_root(
    name: &str,
    plant: Option<&str>,
    act: fn(&OwnedFd, &OwnedFd) -> i32,
) -> (String, String) {
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    *WINDOW_PROBE.lock().expect("lock") = Some(s.config.clone());
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            act(&a_r, &b_w)
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    say(&a_w, "go");
    let got = line_of(&b_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    show(&format!("{name}: ENROLL {reply}; the root: {got}"));
    assert!(
        reply.starts_with("enrolled "),
        "{name}: {reply}; service: {}",
        svc.stderr()
    );
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    (reply, got)
}

/// The window case's root: it does not wait to be released. It opens the
/// service's configuration until the guard refuses it (`EPERM`), which it
/// does from the moment the root has an origin, then at once maps the
/// secret, opened before, `PROT_READ`, says what it got, and waits for `go`.
fn window_root(from: &OwnedFd, to: &OwnedFd) -> i32 {
    let path = WINDOW_SECRET.get().expect("the secret");
    let fd = open_c(path.to_str().expect("path"), libc::O_RDONLY);
    let probe = WINDOW_PROBE
        .lock()
        .expect("lock")
        .clone()
        .expect("the probe");
    let probe = probe.to_str().expect("path").to_owned();
    say(to, "parked");
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let c = open_c(&probe, libc::O_RDONLY);
        if c < 0 {
            if errno() == libc::EPERM {
                break;
            }
            say(to, &format!("probe errno {}", errno()));
            return 5;
        }
        // SAFETY: closing the descriptor just opened.
        unsafe { libc::close(c) };
        if Instant::now() > end {
            say(to, "never-enrolled");
            return 4;
        }
    }
    let mapped = mm(fd, libc::PROT_READ, libc::MAP_PRIVATE, PAGE);
    let line = match mapped {
        Ok(p) => format!("mm=ok;held={}", held(p)),
        Err(e) => format!("mm=errno {e}"),
    };
    say(to, &line);
    // Alive until the service has answered, so that it admits the run.
    let _ = line_of(from);
    0
}

/// The independent review of bn-314v, S1: the window between a root's
/// enrollment and its policy's install. The root is not parked: it learns
/// it is enrolled from the guard's first refusal to open the service's
/// configuration and maps a
/// secret its empty policy does not let it read, at once. The service
/// installs the policy before it enrolls the root, so the mapping is
/// refused with `EPERM`; so it is under a sensor without the fail-closed
/// rule (`nofailclosed`). Under the planted service that installs the
/// policy 2 s after the enrollment (`latepolicy`), the sensor refuses it
/// anyway, as a task of a policy run whose slot has no tag. With both
/// plants (`latepolicy-nofailclosed`) the root maps the secret and holds
/// its bytes.
fn maps_policy_window_case() {
    let dir = PathBuf::from("/out/maps-window");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let secret = dir.join("secret");
    std::fs::write(&secret, SECRET).expect("the secret");
    chown(secret.to_str().expect("path"), OPERATOR, OPERATOR);
    let _ = WINDOW_SECRET.set(secret);
    let text = String::from_utf8_lossy(SECRET).into_owned();
    let eperm = format!("mm=errno {}", libc::EPERM);
    for plant in [
        None,
        Some("nofailclosed"),
        Some("latepolicy"),
        Some("latepolicy-nofailclosed"),
    ] {
        let name = format!(
            "maps-window{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let (_, got) = enrolled_root(&name, plant, window_root);
        if plant == Some("latepolicy-nofailclosed") {
            assert_eq!(got, format!("mm=ok;held={text}"), "{name}");
        } else {
            assert_eq!(got, eperm, "{name}");
        }
    }
}

/// Review th-2d8ry9's root: it makes a userfaultfd (user mode only) before
/// its enrollment, then on `go` tries `UFFDIO_API` on it and `UFFDIO_REGISTER`
/// of a page of its own anonymous memory, and says what each gave.
fn early_uffd_root(from: &OwnedFd, to: &OwnedFd) -> i32 {
    // SAFETY: userfaultfd with UFFD_USER_MODE_ONLY (1) and O_CLOEXEC.
    let uffd = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | 1) };
    let made = if uffd >= 0 {
        "ok".to_owned()
    } else {
        format!("errno {}", errno())
    };
    let uffd = i32::try_from(uffd).unwrap_or(-1);
    say(to, "parked");
    if line_of(from) != "go" {
        return 3;
    }
    let says = |r: libc::c_int| {
        if r >= 0 {
            "ok".to_owned()
        } else {
            format!("errno {}", errno())
        }
    };
    // struct uffdio_api { api = UFFD_API (0xAA), features, ioctls }
    let mut api = [0xAA_u64, 0, 0];
    // SAFETY: UFFDIO_API (_IOWR(0xAA, 0x3F, 24 bytes)) on the descriptor made above.
    let a = says(unsafe { libc::ioctl(uffd, 0xC018_AA3F, api.as_mut_ptr()) });
    let page = mm(
        -1,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
        PAGE,
    )
    .map_or(0, |p| p as u64);
    // struct uffdio_register { start, len, mode = MISSING (1), ioctls }
    let mut reg = [page, PAGE as u64, 1, 0];
    // SAFETY: UFFDIO_REGISTER (_IOWR(0xAA, 0x00, 32 bytes)) of this process's own page.
    let r = says(unsafe { libc::ioctl(uffd, 0xC020_AA00, reg.as_mut_ptr()) });
    say(to, &format!("made={made};api={a};register={r}"));
    0
}

/// The N3 case's root: on `go` it makes a userfaultfd (user mode only,
/// which needs no privilege) and an `io_uring` instance, and says what each
/// gave.
fn anon_root(from: &OwnedFd, to: &OwnedFd) -> i32 {
    say(to, "parked");
    if line_of(from) != "go" {
        return 3;
    }
    let says = |r: libc::c_long| {
        if r >= 0 {
            "ok".to_owned()
        } else {
            format!("errno {}", errno())
        }
    };
    // SAFETY: userfaultfd with UFFD_USER_MODE_ONLY (1) and O_CLOEXEC.
    let uf = says(unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC | 1) });
    let mut params = [0_u8; 120]; // struct io_uring_params
    // SAFETY: io_uring_setup of 4 entries with zeroed parameters it fills.
    let iu = says(unsafe { libc::syscall(libc::SYS_io_uring_setup, 4_u32, params.as_mut_ptr()) });
    say(to, &format!("uffd={uf};io_uring={iu}"));
    0
}

/// Review th-2d8ry9 of cr-cdsjm3: a userfaultfd the root made before its
/// enrollment is unusable after it, every ioctl on it refused with `EPERM`.
///
/// The independent review of bn-314v, N3: a task of a run enrolled with a
/// policy is refused a userfaultfd and an `io_uring` instance in the sensor
/// (`EPERM`), behind seccomp, which refuses both under `playpen run`. This
/// root has no seccomp filter. Under the planted sensor without the
/// refusal (`anonallowed`) both are made, so the refusal is the sensor's.
fn maps_anon_refused_case() {
    std::fs::write("/proc/sys/kernel/io_uring_disabled", "0").expect("io_uring on");
    let eperm = format!("errno {}", libc::EPERM);
    for plant in [None, Some("anonallowed")] {
        let name = format!(
            "maps-anon{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let (_, got) = enrolled_root(&name, plant, anon_root);
        let want = if plant.is_some() {
            "uffd=ok;io_uring=ok".to_owned()
        } else {
            format!("uffd={eperm};io_uring={eperm}")
        };
        assert_eq!(got, want, "{name}");
    }
    // Review th-2d8ry9: a userfaultfd the root made before its enrollment is
    // made, and every ioctl on it is refused after; under the plant the
    // context is set up and registers the root's page.
    for plant in [None, Some("anonallowed")] {
        let name = format!(
            "maps-early-uffd{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let (_, got) = enrolled_root(&name, plant, early_uffd_root);
        let want = if plant.is_some() {
            "made=ok;api=ok;register=ok".to_owned()
        } else {
            format!("made=ok;api={eperm};register={eperm}")
        };
        assert_eq!(got, want, "{name}");
    }
}

// ---- a memfd a run task created (bn-1774) ----

/// The sensor that writes no memfd creation record
/// (`SENSOR_PLANT_NO_MEMFD_NEW`, build/sensor.rs): the planted service
/// `nomemfdnew`.
static NO_MEMFD_NEW_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_memfd_new.bpf.o"));

/// A memfd's creation (`K_MEMFD_NEW`).
const K_MEMFD_NEW: u16 = 94;
const K_DO_TRUNCATE: u16 = 6;
const K_VFS_FALLOCATE: u16 = 7;

/// What the memfd cases write.
const MEMFD_TEXT: &[u8] = b"MEMFD-RUN-WRITE!";

/// One step's line: `NAME: ok`, or `NAME: errno N` when the call returned
/// less than 0.
fn memfd_step(name: &str, r: isize) -> String {
    if r < 0 {
        format!("{name}: errno {}", errno())
    } else {
        format!("{name}: ok")
    }
}

/// The helper's lines, on standard error.
fn print_lines(lines: &[String]) {
    for l in lines {
        eprintln!("{l}");
    }
}

/// `--memfd own|stdin|many N` (bn-1774), the workload of the memfd cases;
/// each step is one line on standard error (see [`memfd_step`]), and the
/// exit is 0.
///
/// - `own`: makes a memfd (`ino: N` names it) and changes it as
///   [`memfd_changes`] does, then copies 64 bytes of `/etc/passwd` into it
///   with `sendfile` and seals it against growth.
/// - `stdin`: changes standard input, a memfd made outside the run, as
///   [`memfd_changes`] does.
/// - `many N`: makes a memfd it keeps (`ino: N`), then makes N more, each
///   sized and closed, 1000 at a time with a 40 ms pause, then writes the
///   first.
/// - `probe`: maps a shared anonymous page (`anon-ino: N` names its inode,
///   from `/proc/self/maps`), `mprotect`s it to read-only and back
///   (`anon-ro`, `anon-rw`), then makes a memfd (`ino: N`) and writes it.
fn memfd_mode(args: &[String]) -> ! {
    let code = match args.first().map(String::as_str) {
        Some("own") => memfd_own(),
        Some("stdin") => {
            print_lines(&memfd_changes(0));
            0
        }
        Some("many") => args
            .get(1)
            .and_then(|n| n.parse().ok())
            .map_or(2, memfd_many),
        Some("probe") => memfd_probe(),
        _ => {
            eprintln!("usage: --memfd own|stdin|many N");
            2
        }
    };
    std::process::exit(code)
}

/// A new memfd named `name` (-1 on failure), with its lines: `create`, and
/// `ino` naming its inode.
fn memfd_made(name: &std::ffi::CStr) -> (i32, Vec<String>) {
    // SAFETY: memfd_create with a NUL-terminated name.
    let fd =
        unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    let mut lines = vec![memfd_step("create", fd as isize)];
    if fd >= 0 {
        // SAFETY: fstat into a zeroed buffer.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        if unsafe { libc::fstat(fd, &raw mut st) } == 0 {
            lines.push(format!("ino: {}", st.st_ino));
        }
    }
    (fd, lines)
}

/// The changes a run makes to the memfd `fd`: `ftruncate` to 8192 bytes,
/// `fallocate` of 16384, a `write` at its start and a `pwrite` at 4096, an
/// `fchmod`; then a `pread` of its start (`read: ok` when it holds what was
/// written). Its lines, one per call.
fn memfd_changes(fd: i32) -> Vec<String> {
    // SAFETY: calls on a descriptor, with buffers that live through them.
    let mut lines = unsafe {
        vec![
            memfd_step("truncate", libc::ftruncate(fd, 8192) as isize),
            memfd_step("fallocate", libc::fallocate(fd, 0, 0, 16384) as isize),
            memfd_step(
                "write",
                libc::write(fd, MEMFD_TEXT.as_ptr().cast(), MEMFD_TEXT.len()),
            ),
            memfd_step(
                "pwrite",
                libc::pwrite(fd, MEMFD_TEXT.as_ptr().cast(), MEMFD_TEXT.len(), 4096),
            ),
            memfd_step("chmod", libc::fchmod(fd, 0o600) as isize),
        ]
    };
    lines.push(match pread_at(fd, MEMFD_TEXT.len(), 0) {
        Ok(b) if b == MEMFD_TEXT => "read: ok".to_owned(),
        Ok(b) => format!("read: differs {:?}", String::from_utf8_lossy(&b)),
        Err(e) => format!("read: errno {e}"),
    });
    lines
}

fn memfd_own() -> i32 {
    let (fd, made) = memfd_made(c"own");
    print_lines(&made);
    if fd < 0 {
        return 0;
    }
    print_lines(&memfd_changes(fd));
    let etc = open_c("/etc/passwd", libc::O_RDONLY);
    let mut off: libc::off_t = 0;
    // SAFETY: sendfile between two descriptors, with an offset that lives
    // through the call; fcntl with integer arguments.
    let lines = unsafe {
        [
            memfd_step("sendfile", libc::sendfile(fd, etc, &raw mut off, 64)),
            memfd_step(
                "seal",
                libc::fcntl(fd, libc::F_ADD_SEALS, libc::F_SEAL_GROW) as isize,
            ),
        ]
    };
    print_lines(&lines);
    0
}

fn memfd_many(n: u64) -> i32 {
    let (first, made) = memfd_made(c"first");
    print_lines(&made);
    if first < 0 {
        return 0;
    }
    for i in 0..n {
        // SAFETY: memfd_create with a NUL-terminated name; the descriptor
        // is sized and closed.
        let fd = unsafe { libc::memfd_create(c"many".as_ptr(), libc::MFD_CLOEXEC) };
        if fd < 0 {
            eprintln!("many {i}: errno {}", errno());
            return 2;
        }
        // SAFETY: as above.
        unsafe {
            libc::ftruncate(fd, 4096);
            libc::close(fd);
        }
        if i % 1000 == 999 {
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    eprintln!("many: {n}");
    print_lines(&memfd_changes(first));
    0
}

/// The run's journal records of sensor kind `kind` whose object is inode
/// `ino`.
fn records_on(s: &Setup, run: RunId, kind: u16, ino: u64) -> usize {
    closed(s, run)
        .records
        .iter()
        .filter(|x| x.kind == Kind::Event)
        .filter_map(|x| SensorRecord::decode(&x.payload).ok())
        .filter(|e| e.kind == kind && e.ino == ino)
        .count()
}

/// The inode the helper's `ino:` line named.
fn memfd_ino(name: &str, lines: &std::collections::BTreeMap<String, String>) -> u64 {
    lines
        .get("ino")
        .and_then(|i| i.parse().ok())
        .unwrap_or_else(|| panic!("{name}: no ino line: {lines:#?}"))
}

/// The lines of a memfd the run changed with [`memfd_changes`], all `ok`.
const MEMFD_CHANGES_OK: &[(&str, &str)] = &[
    ("create", "ok"),
    ("truncate", "ok"),
    ("fallocate", "ok"),
    ("write", "ok"),
    ("pwrite", "ok"),
    ("chmod", "ok"),
    ("read", "ok"),
];

/// bn-1774's acceptance: a run under `playpen run --profile
/// observed-native` that makes a memfd and truncates, allocates, writes,
/// changes the mode of and reads it, copies into it with `sendfile` and
/// seals it, reads clean, with no response: its journal holds the memfd's
/// creation (`K_MEMFD_NEW`) and its truncation, allocation and writes,
/// judged the run's by the memfd's identity. The planted sensor that writes
/// no creation record (`nomemfdnew`) makes the same run read violated.
fn memfd_own_case() {
    for plant in [None, Some("nomemfdnew")] {
        let name = format!(
            "mfd-own{}",
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let h = helper_run_as(&name, &["--memfd", "own"], plant, Duration::from_secs(120));
        let lines = helper_lines(&h.s.dir.join(format!("{name}.stderr")));
        let ino = memfd_ino(&name, &lines);
        let made = records_on(&h.s, h.run, K_MEMFD_NEW, ino);
        let changed: usize = [K_DO_TRUNCATE, K_VFS_FALLOCATE, K_VFS_WRITE]
            .iter()
            .map(|&k| records_on(&h.s, h.run, k, ino))
            .sum();
        show(&format!(
            "{name}: memfd inode {ino}: {made} creation records, {changed} truncate, allocate and write records; lines {lines:?}"
        ));
        if plant.is_some() {
            assert_eq!(made, 0, "{name}: the planted sensor wrote a creation");
            assert_eq!(
                h.r["native"]["observer"]["verdict"], "violated",
                "{name}: {}",
                h.r
            );
        } else {
            want_lines(&name, &lines, MEMFD_CHANGES_OK);
            want_lines(&name, &lines, &[("sendfile", "ok"), ("seal", "ok")]);
            assert_eq!(made, 1, "{name}: the memfd's creation records");
            // ftruncate, fallocate, write, pwrite and sendfile's destination
            // (K_SPLICE_DIRECT is not counted here).
            assert!(changed >= 4, "{name}: {changed} changes journaled");
            h.ran_on(K_MEMFD_NEW, 1);
        }
    }
}

/// bn-1774's acceptance, the negative: a memfd the test made (an outside
/// object), handed in as the run's standard input open to read and write
/// (the launcher grants standard input to be read only), is truncated and
/// written by the run, which reads violated; its journal holds the writes
/// of that inode and no creation of it.
fn memfd_handed_in_case() {
    let name = "mfd-stdin";
    // SAFETY: memfd_create with a NUL-terminated name.
    let mfd = unsafe { libc::memfd_create(c"outside".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(mfd >= 0, "memfd_create: {}", io::Error::last_os_error());
    // SAFETY: a new descriptor this process owns.
    let mfd = unsafe { OwnedFd::from_raw_fd(mfd) };
    std::fs::File::from(mfd.try_clone().expect("dup"))
        .write_all(OUTSIDE)
        .expect("fill the memfd");
    let ino = nix::sys::stat::fstat(mfd.as_fd()).expect("fstat").st_ino;
    let h = helper_run_io(
        name,
        &["--memfd", "stdin"],
        None,
        Duration::from_secs(120),
        Io {
            stdin_fd: Some(mfd),
            ..Io::default()
        },
    );
    let lines = helper_lines(&h.s.dir.join(format!("{name}.stderr")));
    let made = records_on(&h.s, h.run, K_MEMFD_NEW, ino);
    let changed: usize = [K_DO_TRUNCATE, K_VFS_FALLOCATE, K_VFS_WRITE]
        .iter()
        .map(|&k| records_on(&h.s, h.run, k, ino))
        .sum();
    show(&format!(
        "{name}: memfd inode {ino}: {made} creation records, {changed} changes; lines {lines:?}"
    ));
    assert_eq!(made, 0, "{name}");
    assert!(changed >= 1, "{name}: no change of the memfd journaled");
    assert_eq!(
        h.r["native"]["observer"]["verdict"], "violated",
        "{name}: {}",
        h.r
    );
}

/// One directly enrolled root of the between-runs case, forked as the
/// operator into its own PID namespace, moved into `cg` and enrolled with
/// an empty policy; its run, and the party.
fn memfd_root(
    s: &Setup,
    svc: &Svc,
    name: &str,
    act: impl FnOnce(&OwnedFd, &OwnedFd) -> i32,
) -> (RunId, Party, OwnedFd) {
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            say(&b_w, "parked");
            if line_of(&a_r) != "go" {
                return 3;
            }
            act(&a_r, &b_w)
        }))
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(s, &root_fd, &cg);
    show(&format!("{name}: ENROLL {reply}"));
    let run = reply
        .strip_prefix("enrolled ")
        .and_then(|r| u64::from_str_radix(r, 16).ok())
        .map_or_else(
            || panic!("{name}: {reply}; service: {}", svc.stderr()),
            RunId,
        );
    say(&a_w, "go");
    (
        run,
        Party {
            pid,
            from: b_r,
            to: a_w,
        },
        root_fd,
    )
}

/// A directly enrolled root's verdict line, once its run has closed.
fn memfd_verdict(s: &Setup, run: RunId) -> String {
    let end = Instant::now() + Duration::from_secs(30);
    let path = admission::verdict_path(&s.state.join("reports"), run);
    while !path.exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    verdict_line(&s.verdict(run)).to_owned()
}

/// A root that changes the memfd at descriptor `fd` (inherited from the
/// test) as [`memfd_changes`] does and says its lines, joined by `;`. A
/// root writes nothing but its pipe to the test: its standard error is the
/// test's, outside the run.
fn memfd_writer(fd: i32, to: &OwnedFd) -> i32 {
    say(to, &memfd_changes(fd).join(";"));
    0
}

/// bn-1774: a memfd shared between two runs, and one whose creating run has
/// closed, each run a root the test enrolls directly with an empty policy
/// under one service. Root A makes a memfd and changes it; the test opens
/// it through A's `/proc/PID/fd` and root B, enrolled while A lives, gets
/// it by inheritance and changes it: B's writes are outside B, and B reads
/// violated. A then writes its memfd again and exits, and reads clean.
/// After A's run has closed, root C changes the same memfd and reads
/// violated. A's journal holds the memfd's creation, B's and C's none.
fn memfd_between_runs_case() {
    let s = Setup::new("mfd-between");
    let svc = start_as(&s, false, None);
    let (run_a, a, a_fd) = memfd_root(&s, &svc, "mfd-a", |from, to| {
        let (fd, mut lines) = memfd_made(c"a");
        lines.extend(memfd_changes(fd));
        say(to, &format!("fd={fd};{}", lines.join(";")));
        if line_of(from) != "again" {
            return 3;
        }
        // SAFETY: a pwrite from a buffer that lives through it.
        let r = unsafe { libc::pwrite(fd, MEMFD_TEXT.as_ptr().cast(), MEMFD_TEXT.len(), 64) };
        say(to, &format!("again={r}"));
        0
    });
    let said = line_of(&a.from);
    show(&format!("mfd-a said {said:?}"));
    let fd: i32 = said
        .strip_prefix("fd=")
        .and_then(|f| f.split(';').next())
        .and_then(|f| f.parse().ok())
        .unwrap_or_else(|| panic!("root A said {said:?}; service: {}", svc.stderr()));
    for (k, v) in MEMFD_CHANGES_OK {
        assert!(said.contains(&format!(";{k}: {v}")), "root A's {k}: {said}");
    }
    let shared = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(format!("/proc/{}/fd/{fd}", a.pid))
        .expect("open root A's memfd through /proc");
    let ino = shared.metadata().expect("the memfd").ino();
    let shared_raw = shared.as_raw_fd();
    show(&format!(
        "root A's memfd: inode {ino}, descriptor {shared_raw} here"
    ));
    // B inherits the test's descriptor of A's memfd across its fork.
    let (run_b, b, b_fd) = memfd_root(&s, &svc, "mfd-b", move |_, to| memfd_writer(shared_raw, to));
    let b_said = line_of(&b.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(b.pid, std::ptr::null_mut(), 0) };
    say(&a.to, "again");
    let again = line_of(&a.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(a.pid, std::ptr::null_mut(), 0) };
    let va = memfd_verdict(&s, run_a);
    let vb = memfd_verdict(&s, run_b);
    show(&format!("mfd-a: {again}; {va}"));
    show(&format!("mfd-b: said {b_said:?}; {vb}"));
    // C, after A's run has closed (its verdict is written at its close).
    let (run_c, c, c_fd) = memfd_root(&s, &svc, "mfd-c", move |_, to| memfd_writer(shared_raw, to));
    let c_said = line_of(&c.from);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(c.pid, std::ptr::null_mut(), 0) };
    let vc = memfd_verdict(&s, run_c);
    show(&format!("mfd-c: said {c_said:?}; {vc}"));
    let journaled = |run| {
        let made = records_on(&s, run, K_MEMFD_NEW, ino);
        let changed: usize = [K_DO_TRUNCATE, K_VFS_FALLOCATE, K_VFS_WRITE]
            .iter()
            .map(|&k| records_on(&s, run, k, ino))
            .sum();
        (made, changed)
    };
    let (ja, jb, jc) = (journaled(run_a), journaled(run_b), journaled(run_c));
    show(&format!(
        "journals (creations, changes) of inode {ino}: A {ja:?}, B {jb:?}, C {jc:?}"
    ));
    assert_eq!(again, format!("again={}", MEMFD_TEXT.len()), "root A");
    assert!(va.contains(" class=clean "), "A: {va}");
    assert!(vb.contains(" class=violated "), "B: {vb}");
    assert!(vc.contains(" class=violated "), "C: {vc}");
    assert_eq!(ja.0, 1, "A's journal: the memfd's creation");
    assert!(ja.1 >= 5, "A's journal: its changes of the memfd {ja:?}");
    for (who, j) in [("B", jb), ("C", jc)] {
        assert_eq!(j.0, 0, "{who}'s journal: no creation of A's memfd");
        assert!(j.1 >= 1, "{who}'s journal: its change of A's memfd {j:?}");
    }
    drop(shared);
    drop((a_fd, b_fd, c_fd));
    for g in ["mfd-a", "mfd-b", "mfd-c"] {
        let _ = std::fs::remove_dir(format!("/sys/fs/cgroup/obs-{g}"));
    }
    drop(svc);
}

/// How many memfds the release case makes: past the judge's creation
/// budget of 65,536.
const MEMFD_CHURN: u64 = 70_000;

/// bn-1774: a run that keeps one memfd while it makes and closes 70,000
/// more (past the judge's creation budget of 65,536), then writes the
/// first, reads clean and is never ended: each memfd's release, written
/// from the inode's own storage when it is freed, takes it out of the
/// budget, and the journal holds a creation of each memfd and a release of
/// each closed one. Under the planted sensor that writes no release
/// (`norelease`), the budget is spent and the run reads incomplete
/// (`unjudged-CreationBudget`), never clean.
fn memfd_churn_case() {
    let n = MEMFD_CHURN.to_string();
    let h = helper_run_as(
        "mfd-churn",
        &["--memfd", "many", &n],
        None,
        Duration::from_secs(600),
    );
    let lines = helper_lines(&h.s.dir.join("mfd-churn.stderr"));
    want_lines("mfd-churn", &lines, MEMFD_CHANGES_OK);
    h.ran_on(K_MEMFD_NEW, MEMFD_CHURN + 1);
    let (releases, _) = h.journal(K_SK_RELEASE);
    show(&format!("mfd-churn: {releases} releases journaled"));
    assert!(
        releases as u64 >= MEMFD_CHURN,
        "mfd-churn: {releases} releases"
    );
    drop(h);
    let h = helper_run_as(
        "mfd-churn-norelease",
        &["--memfd", "many", &n],
        Some("norelease"),
        Duration::from_secs(600),
    );
    let reasons = reasons_of(&h.r);
    let (releases, _) = h.journal(K_SK_RELEASE);
    show(&format!(
        "mfd-churn-norelease: verdict {} {reasons:?}; {releases} releases",
        h.r["native"]["observer"]["verdict"]
    ));
    assert_eq!(releases, 0, "mfd-churn-norelease");
    assert_eq!(
        h.r["native"]["observer"]["verdict"], "incomplete",
        "mfd-churn-norelease: {}",
        h.r
    );
    assert!(
        reasons.iter().any(|w| w == "unjudged-CreationBudget"),
        "mfd-churn-norelease: {reasons:?}"
    );
}

// ---- the memfd_create gate (bn-1774's independent review, F1) ----

/// The test sensor that also reaches the memfd creation from
/// `lsm/file_mprotect` (`SENSOR_TEST_MEMFD_PROBE`): the planted service
/// `memfdprobe`.
static MEMFD_PROBE_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_memfd_probe.bpf.o"));

/// The same without the `memfd_create` gate
/// (`SENSOR_PLANT_MEMFD_ANY_CALL`): the planted service
/// `memfdprobe-anycall`.
static MEMFD_PROBE_ANY_CALL_OBJECT: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/sensor_memfd_probe_any_call.bpf.o"
));

/// The inode of the mapping at `p`, from `/proc/self/maps`.
fn mapped_ino(p: *mut u8) -> Option<u64> {
    let start = format!("{:x}-", p as usize);
    std::fs::read_to_string("/proc/self/maps")
        .ok()?
        .lines()
        .find(|l| l.starts_with(&start))?
        .split_whitespace()
        .nth(4)?
        .parse()
        .ok()
}

fn memfd_probe() -> i32 {
    let (r, rw) = (libc::PROT_READ, libc::PROT_READ | libc::PROT_WRITE);
    match mm(-1, rw, libc::MAP_SHARED | libc::MAP_ANONYMOUS, PAGE) {
        Ok(p) => {
            match mapped_ino(p) {
                Some(i) => eprintln!("anon-ino: {i}"),
                None => eprintln!("anon-ino: none"),
            }
            let says =
                |m: Result<(), i32>| m.map_or_else(|e| format!("errno {e}"), |()| "ok".to_owned());
            eprintln!("anon-ro: {}", says(mprot(p, PAGE, r)));
            eprintln!("anon-rw: {}", says(mprot(p, PAGE, rw)));
        }
        Err(e) => eprintln!("anon: errno {e}"),
    }
    let (fd, made) = memfd_made(c"probe");
    print_lines(&made);
    if fd >= 0 {
        // SAFETY: a write from a buffer that lives through it.
        let w = unsafe { libc::write(fd, MEMFD_TEXT.as_ptr().cast(), MEMFD_TEXT.len()) };
        print_lines(&[memfd_step("write", w)]);
    }
    0
}

/// bn-1774's independent review, F1: `memfd_alloc_file` has a caller other
/// than `memfd_create(2)`, the Live Update retrieve, which hands a task a
/// host-held memfd; the sensor writes a creation record only inside
/// `memfd_create`. No Live Update session can be retrieved in the guest
/// (that needs a kexec handover), so a test sensor reaches the same
/// creation code from another system call: `lsm/file_mprotect` on a
/// shared anonymous page, whose inode is a regular one on the same
/// internal shm mount (`memfdprobe`). There the page's inode gets no
/// creation record while the run's memfd gets one and reads clean; with
/// the gate removed (`memfdprobe-anycall`) the page's inode gets one.
fn memfd_gate_case() {
    for plant in ["memfdprobe", "memfdprobe-anycall"] {
        let name = format!("mfd-{plant}");
        let h = helper_run_as(
            &name,
            &["--memfd", "probe"],
            Some(plant),
            Duration::from_secs(120),
        );
        let lines = helper_lines(&h.s.dir.join(format!("{name}.stderr")));
        want_lines(
            &name,
            &lines,
            &[
                ("anon-ro", "ok"),
                ("anon-rw", "ok"),
                ("create", "ok"),
                ("write", "ok"),
            ],
        );
        let anon: u64 = lines
            .get("anon-ino")
            .and_then(|i| i.parse().ok())
            .unwrap_or_else(|| panic!("{name}: no anon-ino line: {lines:#?}"));
        let ino = memfd_ino(&name, &lines);
        let (on_anon, on_memfd) = (
            records_on(&h.s, h.run, K_MEMFD_NEW, anon),
            records_on(&h.s, h.run, K_MEMFD_NEW, ino),
        );
        show(&format!(
            "{name}: creation records: {on_anon} of the shared anonymous page's inode {anon}, {on_memfd} of the memfd's inode {ino}; verdict {}",
            h.r["native"]["observer"]["verdict"]
        ));
        assert_eq!(on_memfd, 1, "{name}: the memfd's creation");
        if plant == "memfdprobe" {
            assert_eq!(on_anon, 0, "{name}: a creation outside memfd_create");
            h.ran_on(K_MEMFD_NEW, 1);
        } else {
            assert!(
                on_anon >= 1,
                "{name}: the plant wrote no record of the page"
            );
        }
    }
}

// ---- the pass broker as the run's helper (bn-285i) ----

/// `guest-observed-helper --spend REQUEST...`, the command of a broker run:
/// sends each request line on a connection of its own to the broker
/// (`PLAYPEN_PASS_BROKER`) and prints the reply line.
fn spend_mode(requests: &[String]) -> ! {
    use std::io::BufRead as _;
    let path = std::env::var_os("PLAYPEN_PASS_BROKER").unwrap_or_default();
    for r in requests {
        let Ok(stream) = UnixStream::connect(&path) else {
            println!("{{\"result\":\"no-connection\"}}");
            continue;
        };
        let mut w = &stream;
        if writeln!(w, "{r}").is_err() {
            println!("{{\"result\":\"no-send\"}}");
            continue;
        }
        let mut line = String::new();
        let _ = std::io::BufReader::new(&stream).read_line(&mut line);
        print!("{line}");
    }
    let _ = io::stdout().flush();
    std::process::exit(0);
}

/// The longest host name hallpass takes: 253 characters.
fn longest_name() -> String {
    format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    )
}

/// The longest target hallpass writes in a ledger line: an IPv6 address
/// of eight four-digit groups, port 65535.
const LONGEST: &str = "[2a0f:ffff:ffff:ffff:ffff:ffff:ffff:fffe]:65535/tcp";

/// A broker run's files: the pass in a directory of the operator's own
/// (mode 0700), and the hallpass state home.
struct BrokerFiles {
    pass: PathBuf,
    state_home: PathBuf,
}

impl BrokerFiles {
    fn ledger(&self) -> PathBuf {
        PathBuf::from(format!("{}.ledger", self.pass.display()))
    }

    fn ledger_lines(&self) -> Vec<String> {
        std::fs::read_to_string(self.ledger())
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// Brings up the guest's network once, as `tests/guest_tamper.rs` does:
/// the dummy and tun modules, an uplink with 192.0.2.10/24 and a default
/// route via 192.0.2.1, so that pasta has a host network to copy.
fn net_up() {
    static UP: std::sync::Once = std::sync::Once::new();
    UP.call_once(|| {
        let order = std::fs::read_to_string("/etc/guest/netmod/order").expect("the module order");
        for m in order.lines() {
            let f = std::fs::File::open(format!("/etc/guest/netmod/{m}.ko")).expect("a module");
            // SAFETY: finit_module on a live descriptor with an empty
            // parameter string.
            let r =
                unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
            let e = io::Error::last_os_error();
            assert!(
                r == 0 || e.raw_os_error() == Some(libc::EEXIST),
                "load {m}: {e}"
            );
        }
        // The mode udev gives the node on a host; the guest has no udev.
        std::fs::set_permissions("/dev/net/tun", std::fs::Permissions::from_mode(0o666))
            .expect("chmod /dev/net/tun");
        for args in [
            &["link", "set", "lo", "up"][..],
            &["link", "add", "uplink0", "type", "dummy"],
            &["addr", "add", "192.0.2.10/24", "dev", "uplink0"],
            &["link", "set", "uplink0", "up"],
            &["route", "add", "default", "via", "192.0.2.1"],
        ] {
            let out = Command::new("/usr/bin/ip").args(args).output().expect("ip");
            assert!(
                out.status.success(),
                "ip {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    });
}

/// The pass of a broker run: the longest target (with the longest name)
/// and `web`, 192.0.2.1:443/tcp, which the run's network uses.
fn broker_files(s: &Setup, name: &str) -> BrokerFiles {
    let dir = s.dir.join("pass");
    make_dir(&dir, OPERATOR, 0o700);
    let state_home = s.dir.join("state-home");
    make_dir(&state_home, OPERATOR, 0o700);
    let now = time::OffsetDateTime::now_utc();
    let stamp = |h: i64| {
        (now + time::Duration::hours(h))
            .format(&time::format_description::well_known::Rfc3339)
            .expect("a time")
    };
    let text = format!(
        "format = 1\nid = \"bn285i-{name}\"\nname = \"Broker\"\n\n[approval]\nowner = \"Pat Owner\"\nreference = \"r\"\noperator = \"Sam\"\nvalid_from = {}\nvalid_until = {}\nrevoked = false\n\n[[destination]]\nlabel = \"{}\"\naddress = \"2a0f:ffff:ffff:ffff:ffff:ffff:ffff:fffe\"\nprotocol = \"tcp\"\nports = 65535\nnames = [\"{}\"]\n\n[[destination]]\nlabel = \"web\"\naddress = \"192.0.2.1\"\nprotocol = \"tcp\"\nports = 443\n\n[ceilings]\ncalls = 100000\n",
        stamp(-1),
        stamp(2),
        "l".repeat(64),
        longest_name(),
    );
    let pass = dir.join("test.pass.toml");
    write(pass.to_str().expect("path"), &text);
    chown(pass.to_str().expect("path"), OPERATOR, OPERATOR);
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    BrokerFiles { pass, state_home }
}

/// Runs `guest-observed-helper --spend REQUESTS` with the pass broker
/// under `s`'s service: playpen's exit, the report and the replies.
fn broker_run(
    s: &Setup,
    name: &str,
    files: &BrokerFiles,
    requests: &[String],
) -> (i32, serde_json::Value, Vec<serde_json::Value>) {
    broker_run_env(s, name, files, requests, &[])
}

/// [`broker_run`] with more environment for the launcher.
fn broker_run_env(
    s: &Setup,
    name: &str,
    files: &BrokerFiles,
    requests: &[String],
    more: &[(&'static str, &'static str)],
) -> (i32, serde_json::Value, Vec<serde_json::Value>) {
    let rep = s.op().join(format!("{name}.json"));
    let out = s.dir.join(format!("{name}.stdout"));
    let err = s.dir.join(format!("{name}.stderr"));
    let state: &'static str = Box::leak(
        files
            .state_home
            .to_str()
            .expect("path")
            .to_owned()
            .into_boxed_str(),
    );
    let mut command = vec![HELPER, "--spend"];
    command.extend(requests.iter().map(String::as_str));
    let mut c = launch(
        &s.config,
        &[
            "--report",
            rep.to_str().expect("path"),
            "--pass",
            files.pass.to_str().expect("path"),
            "--only",
            "web",
            "--pass-broker",
        ],
        &command,
        Io {
            stdout_file: Some(out.clone()),
            env: std::iter::once(("XDG_STATE_HOME", state))
                .chain(more.iter().copied())
                .collect(),
            network: true,
            ..Io::default()
        },
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    show(&format!(
        "{name}: playpen exit {code}; stderr:\n{}",
        std::fs::read_to_string(&err).unwrap_or_default()
    ));
    let replies = std::fs::read_to_string(&out)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("a reply {l:?}: {e}")))
        .collect();
    (code, report(&rep), replies)
}

/// The helper writes of a run's journal: the record and the bytes it
/// captured.
fn helper_writes(scan: &journal::Scan) -> Vec<(SensorRecord, Vec<u8>)> {
    scan.records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| {
            let e = SensorRecord::decode(&r.payload).ok()?;
            (e.kind == collect::K_HELPER_WRITE).then(|| {
                let n = usize::try_from(e.a2).unwrap_or(0).min(collect::HELPER_CAP);
                (
                    e,
                    r.payload[collect::RECORD_LEN..collect::RECORD_LEN + n].to_vec(),
                )
            })
        })
        .collect()
}

/// The broker's end line in a helper write's bytes (bn-3bdr): the appends
/// it gives.
fn end_of(bytes: &[u8]) -> Option<u64> {
    match judge::Ledger::parse(bytes) {
        Some(judge::Ledger::BrokerEnd(n)) => Some(n),
        _ => None,
    }
}

/// The helper writes of `scan` but the broker's end lines (bn-3bdr), and
/// the appends each end line the kernel let through gives.
fn without_probes(scan: &journal::Scan) -> (Vec<(SensorRecord, Vec<u8>)>, Vec<u64>) {
    let (ends, writes): (Vec<_>, Vec<_>) = helper_writes(scan)
        .into_iter()
        .partition(|(_, b)| end_of(b).is_some());
    let permitted = ends
        .iter()
        .filter(|(e, _)| e.flags & R_PERMITTED != 0)
        .filter_map(|(_, b)| end_of(b))
        .collect();
    (writes, permitted)
}

/// bn-285i, the positive: under observed-native the pass broker is the
/// run's registered helper. A debit on the longest target hallpass writes,
/// with the longest name, reference and note, and a plain one on `web`,
/// are allowed and recorded; each ledger write is in the run's journal,
/// captured whole, and the longest line's target and name are read from
/// it as the ledger holds them; the run reads clean. The broker refuses a
/// batch whose line could not be read whole (64 units), and a target the
/// pass does not list, and records nothing for either.
fn broker_spend_case() {
    net_up();
    let s = Setup::new("broker");
    let svc = start(&s);
    let files = broker_files(&s, "spend");
    let reference = "\\".repeat(128);
    let note: String = std::iter::repeat_n('\u{10348}', 500).collect();
    let target = format!("{LONGEST}@{}", longest_name());
    let units: Vec<serde_json::Value> = (0..64)
        .map(|i| serde_json::json!({"caller_ref": format!("u{i:03}{}", "x".repeat(100)), "to": target}))
        .collect();
    let requests = vec![
        serde_json::json!({"op": "referenced-spend", "charges": [{"counter": "calls", "n": 1}], "to": target, "caller_ref": reference, "note": note}).to_string(),
        serde_json::json!({"op": "block-spend", "counter": "calls", "to": "192.0.2.1:443/tcp"}).to_string(),
        serde_json::json!({"op": "spend-batch", "counter": "calls", "units": units}).to_string(),
        serde_json::json!({"op": "block-spend", "counter": "calls", "to": "192.0.2.2:443/tcp"}).to_string(),
        serde_json::json!({"op": "hello"}).to_string(),
    ];
    let (code, r, replies) = broker_run(&s, "spend", &files, &requests);
    show(&format!("replies: {replies:#?}"));
    assert_eq!(code, 0, "playpen's exit; service stderr: {}", svc.stderr());
    let n = &r["native"];
    if n["observer"]["verdict"] != "clean" {
        explain(n);
    }
    assert_eq!(n["observer"]["verdict"], "clean", "{n}");
    assert_eq!(replies.len(), 5, "{replies:#?}");
    assert_eq!(replies[0]["result"], "allowed", "{}", replies[0]);
    assert_eq!(replies[1]["result"], "allowed", "{}", replies[1]);
    assert_eq!(replies[2]["result"], "refused", "{}", replies[2]);
    assert_eq!(replies[2]["refusal"]["code"], "ledger-line-too-long");
    assert_eq!(replies[3]["result"], "refused", "{}", replies[3]);
    assert_eq!(
        replies[4]["limits"]["max_ledger_line_bytes"],
        collect::HELPER_CAP,
        "{}",
        replies[4]
    );
    // The ledger: its header and the two spends.
    let lines = files.ledger_lines();
    assert_eq!(lines.len(), 3, "{lines:#?}");
    let longest = format!("{}\n", lines[1]);
    show(&format!(
        "bn-285i: the longest accepted line is {} bytes",
        longest.len()
    ));
    assert!(longest.contains(LONGEST) && longest.contains(&longest_name()));
    // Each write is the run's evidence, whole; the longest line is read
    // as the ledger holds it, target and name.
    let run = run_of(&r);
    let scan = closed(&s, run);
    let hw = helper_writes(&scan);
    // The broker's end line as it ends (bn-3bdr): two spends appended.
    assert_eq!(
        without_probes(&scan).1,
        [2],
        "the broker's end line, its appends"
    );
    show(&format!(
        "run {run}: helper writes (ret, captured): {:?}",
        hw.iter().map(|(e, b)| (e.ret, b.len())).collect::<Vec<_>>()
    ));
    assert!(
        !scan
            .records
            .iter()
            .any(|r| r.kind == Kind::HelperUnreadable),
        "a helper write was not read whole"
    );
    let whole = hw
        .iter()
        .find(|(_, b)| b.as_slice() == longest.as_bytes())
        .unwrap_or_else(|| panic!("the longest line is not in the journal whole: {hw:?}"));
    assert_eq!(whole.0.ret, i64::try_from(longest.len()).expect("len"));
    let read = judge::Ledger::parse(&whole.1).expect("the line reads");
    let judge::Ledger::Debits(debits) = read else {
        panic!("not a debit: {read:?}")
    };
    assert_eq!(debits.len(), 1);
    assert_eq!(debits[0].len(), 1);
    assert_eq!(
        debits[0][0].dest,
        LONGEST
            .trim_end_matches("/tcp")
            .parse::<std::net::SocketAddr>()
            .expect("addr")
    );
    assert_eq!(debits[0][0].name.as_deref(), Some(longest_name().as_str()));
    assert!(
        hw.iter()
            .any(|(_, b)| b.as_slice() == format!("{}\n", lines[2]).as_bytes()),
        "the second spend is not in the journal whole"
    );
    let v = s.verdict(run);
    assert_eq!(
        verdict_line(&v),
        format!("VERDICT run={run} class=clean findings=0 reasons=-")
    );
}

/// Forks a run root as [`cgroup_root`] does that, on `go`, ends at once,
/// having written nothing a run is judged by.
fn quiet_root() -> Party {
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            say(&b_w, "parked");
            i32::from(line_of(&a_r) != "go")
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let p = Party {
        pid,
        from: b_r,
        to: a_w,
    };
    assert_eq!(line_of(&p.from), "parked");
    p
}

/// The test helper's `name NAME`: its thread's name (`PR_SET_NAME`), which
/// the test sensor `helpernosession` reads; `ok` or the errno.
fn helper_rename(name: &str) -> String {
    let c = std::ffi::CString::new(name).expect("a name");
    // SAFETY: PR_SET_NAME with a NUL-terminated name of at most 16 bytes.
    let r = unsafe { libc::prctl(libc::PR_SET_NAME, c.as_ptr()) };
    if r == 0 {
        "ok".to_owned()
    } else {
        format!(
            "errno {}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        )
    }
}

/// The test helper's `fail`: a write(2) to `helper.ledger` in `dir` through
/// a descriptor opened only to read, which the kernel fails (`EBADF`)
/// before its permission check; `errno E` or `ok N`.
fn helper_failed_write(dir: &Path) -> String {
    let path = dir.join("helper.ledger");
    let made = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(&path);
    drop(made);
    let file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => return format!("open-errno {}", e.raw_os_error().unwrap_or(0)),
    };
    let line = b"x\n";
    // SAFETY: one write from a live buffer.
    let r = unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), line.len()) };
    if r < 0 {
        format!(
            "errno {}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        )
    } else {
        format!("ok {r}")
    }
}

/// The byte the test helper's `fill` pads its lines with: one no other
/// line of the tests writes, so finding it in another run's journal finds
/// the filling run's bytes there (bn-2w2b).
const FILL_BYTE: u8 = b'Q';

/// The test helper's `fill N K`: K ledger headers of N bytes each, their
/// pass IDs of [`FILL_BYTE`], each in one write(2) to `helper.ledger` in
/// `dir`; `ok W` with the writes that wrote N bytes, or `open-errno E`.
fn helper_fill(dir: &Path, n: usize, k: usize) -> String {
    let pad = String::from(char::from(FILL_BYTE)).repeat(n.saturating_sub(HEADER_BYTES));
    let line = format!("{{\"hallpass_ledger\":1,\"pass_id\":\"{pad}\"}}\n").into_bytes();
    assert_eq!(line.len(), n, "a header of {n} bytes");
    let file = match std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(dir.join("helper.ledger"))
    {
        Ok(f) => f,
        Err(e) => return format!("open-errno {}", e.raw_os_error().unwrap_or(0)),
    };
    let mut whole = 0_usize;
    for _ in 0..k {
        // SAFETY: one write from a live buffer.
        let r = unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), n) };
        whole += usize::from(usize::try_from(r).ok() == Some(n));
    }
    format!("ok {whole}")
}

/// Set by the test helper's `go`: its storm stops making threads, and each
/// thread it made writes its line.
static STORM_GO: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The test helper's storm (review F2 of bn-285i): a thread named
/// `slowclone`, whose every clone the test sensor `helperslow` holds about
/// 40 ms in `task_alloc` after deciding its mark, makes threads one after
/// another until `go` (at most 64); each waits for `go`, then writes one
/// ledger header of 60 bytes to `helper.ledger` in `dir` in one write(2).
/// Joined, it gives the number of those writes that succeeded.
fn helper_storm(dir: &Path) -> std::thread::JoinHandle<usize> {
    let dir = dir.to_owned();
    std::thread::Builder::new()
        .name("slowclone".to_owned())
        .spawn(move || {
            let mut kids = Vec::new();
            while !STORM_GO.load(std::sync::atomic::Ordering::SeqCst) && kids.len() < 64 {
                let dir = dir.clone();
                kids.push(std::thread::spawn(move || {
                    while !STORM_GO.load(std::sync::atomic::Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    let line = format!(
                        "{{\"hallpass_ledger\":1,\"pass_id\":\"{}\"}}\n",
                        "y".repeat(60 - HEADER_BYTES)
                    );
                    std::fs::OpenOptions::new()
                        .append(true)
                        .create(true)
                        .open(dir.join("helper.ledger"))
                        .is_ok_and(|f| {
                            // SAFETY: one write from a live buffer.
                            let r = unsafe {
                                libc::write(f.as_raw_fd(), line.as_ptr().cast(), line.len())
                            };
                            r == 60
                        })
                }));
            }
            kids.into_iter()
                .map(|k| usize::from(k.join().unwrap_or(false)))
                .sum()
        })
        .expect("the storm thread")
}

/// The bytes of a ledger header with an empty pass ID, newline included.
const HEADER_BYTES: usize = 35;

/// The test helper's loop: on each `write N` from `cmds` it writes one
/// ledger line of N bytes (a header, its pass ID padded) to `helper.ledger` in `dir`
/// in one write(2), and says `ok N`, `errno E` or `open-errno E` on
/// `replies`; anything else ends it, after the broker's ledger probe in
/// `dir`, as the broker makes it when it ends (bn-3bdr).
fn helper_loop(cmds: &OwnedFd, replies: &OwnedFd, dir: &Path, storm: bool) -> i32 {
    let mut storm = storm.then(|| helper_storm(dir));
    // The ledger lines appended, as the broker counts them for its end
    // line (bn-3bdr): each spend that wrote bytes. The header lines of
    // `write` and the storm are not spends, as hallpass's header is not
    // one the broker counts, and the collector does not count them either.
    let mut appended = 0_u64;
    let wrote = |said: &str| {
        u64::from(
            said.strip_prefix("ok ")
                .and_then(|n| n.parse::<u64>().ok())
                .is_some_and(|n| n > 0),
        )
    };
    say(replies, "parked");
    loop {
        let cmd = line_of(cmds);
        if cmd == "go" {
            STORM_GO.store(true, std::sync::atomic::Ordering::SeqCst);
            let n = storm
                .take()
                .map_or(0, |h| h.join().expect("the storm thread"));
            say(replies, &format!("ok {n}"));
            continue;
        }
        if let Some(name) = cmd.strip_prefix("name ") {
            say(replies, &helper_rename(name));
            continue;
        }
        if cmd == "fail" {
            say(replies, &helper_failed_write(dir));
            continue;
        }
        if let Some((n, k)) = cmd.strip_prefix("fill ").and_then(|v| {
            let (n, k) = v.split_once(' ')?;
            Some((n.parse::<usize>().ok()?, k.parse::<usize>().ok()?))
        }) {
            say(replies, &helper_fill(dir, n, k));
            continue;
        }
        if cmd == "probe" {
            // The broker's end line, as the broker writes it (bn-3bdr).
            let said = std::fs::File::open(dir).map_or_else(
                |e| format!("open-errno {}", e.raw_os_error().unwrap_or(0)),
                |d| {
                    playpen::pass::ledger_probe(d.as_fd(), appended).map_or_else(
                        |e| format!("errno {}", e.raw_os_error().unwrap_or(0)),
                        |()| "ok 0".to_owned(),
                    )
                },
            );
            say(replies, &said);
            continue;
        }
        if cmd == "spend" {
            // A plain spend: one charge, no target (34 bytes).
            let line = b"{\"seq\":1,\"counter\":\"calls\",\"n\":1}\n";
            let said = match std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(dir.join("helper.ledger"))
            {
                Ok(file) => {
                    // SAFETY: one write from a live buffer.
                    let r =
                        unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), line.len()) };
                    format!("ok {r}")
                }
                Err(e) => format!("open-errno {}", e.raw_os_error().unwrap_or(0)),
            };
            appended += wrote(&said);
            say(replies, &said);
            continue;
        }
        let Some(bytes) = cmd
            .strip_prefix("write ")
            .and_then(|v| v.parse::<usize>().ok())
        else {
            // As the broker ends (bn-3bdr): its end line.
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = playpen::pass::ledger_probe(d.as_fd(), appended);
            }
            return 0;
        };
        // A ledger's header line of `bytes` bytes, its pass ID padded.
        let pad = bytes.saturating_sub(HEADER_BYTES);
        let line = format!(
            "{{\"hallpass_ledger\":1,\"pass_id\":\"{}\"}}\n",
            "x".repeat(pad)
        )
        .into_bytes();
        assert_eq!(line.len(), bytes, "a header of {bytes} bytes");
        let said = match std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(dir.join("helper.ledger"))
        {
            Ok(file) => {
                // SAFETY: one write from a live buffer.
                let r = unsafe { libc::write(file.as_raw_fd(), line.as_ptr().cast(), bytes) };
                if r < 0 {
                    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    format!("errno {errno}")
                } else {
                    format!("ok {r}")
                }
            }
            Err(e) => format!("open-errno {}", e.raw_os_error().unwrap_or(0)),
        };
        say(replies, &said);
    }
}

/// In the operator's process: forks the test helper, its child as the
/// broker is the launcher's, and sends `ENROLL … helper` for the root
/// `root_raw` in `cg` with the ledger's directory `dir`; the reply line.
fn enroll_helper_frame(
    sock: &Path,
    root_raw: i32,
    cg: &str,
    dir: &Path,
    (cmds, replies): (&OwnedFd, &OwnedFd),
    how: HelperHow,
) -> String {
    become_user(OPERATOR, OPERATOR).expect("become");
    // SAFETY: single-threaded; the child ends with _exit.
    let helper_pid = unsafe { libc::fork() };
    assert!(helper_pid >= 0, "fork");
    if helper_pid == 0 {
        let code =
            std::panic::catch_unwind(|| helper_loop(cmds, replies, dir, how.storm)).unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    let helper = pidfd_open(helper_pid);
    if how.storm {
        // The storm is making threads before the enrollment.
        std::thread::sleep(Duration::from_millis(200));
    }
    let netns = std::fs::metadata("/proc/self/ns/net").expect("netns").ino();
    // The directory named as the launcher names it (review F1 of bn-285i).
    let mut ident = playpen::pass::PassDir::open(&dir.join("helper.pass"))
        .expect("the ledger's directory")
        .identity()
        .expect("its identity");
    if how.wrong_dev {
        // bn-3bdr's plant: a device the sensor never sees the directory on.
        ident.0 ^= 0x5a5a;
    }
    let doc = PolicyDoc::new(
        Vec::new(),
        netns,
        &playpen::approval::Approval::new(Vec::new(), None),
    )
    .with_broker(how.spend, ident);
    let text = doc.encode();
    let memfd = playpen::observed::sealed(text.as_bytes()).expect("memfd");
    let open = |path: &str, flags: i32| {
        let c = std::ffi::CString::new(path).expect("path");
        // SAFETY: open with a NUL-terminated path; checked.
        let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
        assert!(fd >= 0, "open {path}: {}", io::Error::last_os_error());
        // SAFETY: a new descriptor.
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    let cgdir = open(cg, libc::O_PATH | libc::O_DIRECTORY);
    let freeze = open(&format!("{cg}/cgroup.freeze"), libc::O_WRONLY);
    let kill = open(&format!("{cg}/cgroup.kill"), libc::O_WRONLY);
    let stream = UnixStream::connect(sock).expect("connect");
    // SAFETY: the root's pidfd, inherited across fork.
    let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(root_raw) };
    // As the launcher does: the helper in a group stop while it is
    // registered (review F2 of bn-285i).
    let _stopped = how
        .stop
        .then(|| playpen::observed::HelperStop::new(helper.as_fd()).expect("stop the helper"));
    let reply = admission::enroll(
        &stream,
        "helper",
        &policy::digest(text.as_bytes()),
        EnrollFds {
            root,
            cgroup: cgdir.as_fd(),
            freeze: freeze.as_fd(),
            kill: kill.as_fd(),
            policy: memfd.as_fd(),
            helper: Some(helper.as_fd()),
        },
    );
    match reply {
        Ok(Reply::Enrolled { run, .. }) => format!("enrolled {run}"),
        other => format!("not {other:?}"),
    }
}

/// How [`enroll_helper_frame`] enrolls its test helper.
#[derive(Clone)]
struct HelperHow {
    /// Held in a group stop for the enrollment, as the launcher holds the
    /// broker.
    stop: bool,
    /// Making threads ([`helper_storm`]) from before the enrollment.
    storm: bool,
    /// The ledger's directory named by a wrong device (bn-3bdr).
    wrong_dev: bool,
    /// The spends the pass permits (bn-3bdr: one with no target, the test
    /// helper's `spend`, for the bind-mount case).
    spend: judge::Spend,
}

/// [`enroll_root`], with a test helper registered as the run's helper:
/// the operator's process forks it (as the launcher forks the broker),
/// with the ledger's directory `dir`, then enrolls. The reply and the
/// helper, which stays once the operator's process has ended.
fn enroll_with_helper(setup: &Setup, root_fd: &OwnedFd, cg: &str, dir: &Path) -> (String, Party) {
    enroll_with_helper_how(
        setup,
        root_fd,
        cg,
        dir,
        HelperHow {
            stop: true,
            storm: false,
            wrong_dev: false,
            spend: judge::Spend::default(),
        },
    )
}

/// [`enroll_with_helper`], enrolled `how`.
fn enroll_with_helper_how(
    setup: &Setup,
    root_fd: &OwnedFd,
    cg: &str,
    dir: &Path,
    how: HelperHow,
) -> (String, Party) {
    let (reply_r, reply_w) = pipe();
    // The helper's lines go through the test's own pipes.
    let (cmd_r, cmd_w) = pipe();
    let (said_r, said_w) = pipe();
    let sock = setup.operator_socket_of(OPERATOR);
    let root_raw = root_fd.as_raw_fd();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        drop(reply_r);
        drop(cmd_w);
        drop(said_r);
        let code = std::panic::catch_unwind(|| {
            let line = enroll_helper_frame(&sock, root_raw, cg, dir, (&cmd_r, &said_w), how);
            say(&reply_w, &line);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(reply_w);
    drop(cmd_r);
    drop(said_w);
    let reply = line_of(&reply_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    let helper = Party {
        pid: 0,
        from: said_r,
        to: cmd_w,
    };
    assert_eq!(
        line_of(&helper.from),
        "parked",
        "the helper; enroll: {reply}"
    );
    (reply, helper)
}

/// The run id of an `enrolled <run>` reply.
fn enrolled_run(reply: &str) -> RunId {
    let id = reply
        .strip_prefix("enrolled ")
        .unwrap_or_else(|| panic!("not enrolled: {reply}"));
    RunId(u64::from_str_radix(id, 16).expect("a run id"))
}

/// A directory of the operator's for a test helper's ledger.
fn helper_dir(s: &Setup) -> PathBuf {
    let dir = s.dir.join("ledger");
    make_dir(&dir, OPERATOR, 0o700);
    dir
}

/// Waits until `run`'s verdict file is there; its `VERDICT` line.
fn verdict_of_run(s: &Setup, run: RunId) -> String {
    let path = admission::verdict_path(&s.state.join("reports"), run);
    let end = Instant::now() + Duration::from_secs(30);
    while !path.exists() {
        assert!(
            Instant::now() < end,
            "no verdict for run {run}; status log:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    verdict_line(&s.verdict(run)).to_owned()
}

/// bn-285i: a registered helper's write longer than the capture (4096
/// bytes) cannot be read whole, so it is `HELPER-UNREADABLE` and every
/// open run reads incomplete: the helper's run and a second run that has
/// none. The control: the same with a whole line of 100 bytes, both runs
/// clean.
fn helper_unreadable_case() {
    helper_write_runs("hshort", 100, false);
    helper_write_runs("hlong", collect::HELPER_CAP + 904, true);
}

/// The two runs of [`helper_unreadable_case`]: A's helper writes one line
/// of `bytes` while A and B are open, which is `unreadable` or not.
fn helper_write_runs(name: &str, bytes: usize, unreadable: bool) {
    let setup = Setup::new(name);
    let svc = start(&setup);
    let (cga, cgb) = (
        format!("/sys/fs/cgroup/obs-{name}-a"),
        format!("/sys/fs/cgroup/obs-{name}-b"),
    );
    operator_cgroup(&cga);
    operator_cgroup(&cgb);
    let (root_a, root_b) = (quiet_root(), quiet_root());
    for (p, cg) in [(&root_a, &cga), (&root_b, &cgb)] {
        std::fs::write(format!("{cg}/cgroup.procs"), p.pid.to_string())
            .expect("move the root into its cgroup");
    }
    let (fd_a, fd_b) = (pidfd_open(root_a.pid), pidfd_open(root_b.pid));
    let dir = helper_dir(&setup);
    let (reply, helper) = enroll_with_helper(&setup, &fd_a, &cga, &dir);
    let run_a = enrolled_run(&reply);
    let run_b = enrolled_run(&enroll_root(&setup, &fd_b, &cgb));
    say(&helper.to, &format!("write {bytes}"));
    assert_eq!(
        line_of(&helper.from),
        format!("ok {bytes}"),
        "the helper's write"
    );
    // The write reaches the journal before the runs end.
    std::thread::sleep(Duration::from_millis(300));
    say(&helper.to, "end");
    for p in [&root_a, &root_b] {
        say(&p.to, "go");
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(p.pid, std::ptr::null_mut(), 0) };
    }
    let verdicts = [verdict_of_run(&setup, run_a), verdict_of_run(&setup, run_b)];
    let (scan_a, scan_b) = (closed(&setup, run_a), closed(&setup, run_b));
    let count = |sc: &journal::Scan| {
        sc.records
            .iter()
            .filter(|r| r.kind == Kind::HelperUnreadable)
            .count()
    };
    let (written, ends) = without_probes(&scan_a);
    assert_eq!(
        ends,
        [0],
        "{name}: the helper's end line: a header, no spend"
    );
    show(&format!(
        "{name}: write {bytes}; verdicts {verdicts:?}; unreadable A {} B {}; helper writes in A {:?}",
        count(&scan_a),
        count(&scan_b),
        written
            .iter()
            .map(|(e, c)| (e.ret, c.len()))
            .collect::<Vec<_>>()
    ));
    assert_eq!(written.len(), 1, "the helper's write is the run's evidence");
    assert_eq!(written[0].0.ret, i64::try_from(bytes).expect("bytes"));
    let want = usize::from(unreadable);
    assert_eq!(
        (count(&scan_a), count(&scan_b)),
        (want, want),
        "every open run"
    );
    for (run, v) in [run_a, run_b].into_iter().zip(&verdicts) {
        if unreadable {
            assert!(
                v.starts_with(&format!("VERDICT run={run} class=incomplete "))
                    && v.contains("helper-unreadable"),
                "{v}; service: {}",
                svc.stderr()
            );
        } else {
            assert_eq!(
                v,
                &format!("VERDICT run={run} class=clean findings=0 reasons=-"),
                "service: {}",
                svc.stderr()
            );
        }
    }
    if !unreadable {
        assert_eq!(written[0].1.len(), bytes, "captured whole");
    }
}

/// The number of `c` in `b`.
fn count_byte(b: &[u8], c: u8) -> usize {
    b.iter().map(|&x| usize::from(x == c)).sum()
}

/// The files under `root` whose name does not hold `skip` and whose bytes
/// hold `marker`. A file or directory that cannot be read fails the case:
/// it is not passed as holding nothing (review NIT 3 of bn-2w2b).
fn files_holding(root: &Path, skip: &str, marker: &[u8]) -> Vec<PathBuf> {
    let mut holders = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).expect("read the state") {
            let entry = entry.unwrap_or_else(|e| panic!("an entry of {}: {e}", d.display()));
            let p = entry.path();
            let ft = entry
                .file_type()
                .unwrap_or_else(|e| panic!("the type of {}: {e}", p.display()));
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && !p
                    .file_name()
                    .is_some_and(|f| f.to_string_lossy().contains(skip))
            {
                let b = std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
                if b.windows(marker.len()).any(|w| w == marker) {
                    holders.push(p);
                }
            }
        }
    }
    holders
}

/// Every helper record of `scan`'s records of `kind`, admitted
/// ([`Kind::Event`]) or rejected ([`Kind::Reject`], review NIT 2 of
/// bn-2w2b): its captured length, the bytes after them that are not
/// zero, and of those [`FILL_BYTE`]. A rejected one is the record whole
/// or, for a reason that does not keep a capture, its struct ev alone,
/// with no bytes after it (bn-x4ly).
fn helper_tails(scan: &journal::Scan, kind: Kind) -> Vec<(u64, usize, usize)> {
    scan.records
        .iter()
        .filter(|r| r.kind == kind)
        .filter_map(|r| {
            let b = if kind == Kind::Reject {
                collect::decode_reject(&r.payload)
                    .expect("a reject decodes")
                    .1
            } else {
                &r.payload[..]
            };
            let (e, _) = collect::decode_rejected(b).ok()?;
            (e.kind == collect::K_HELPER_WRITE).then(|| {
                let n = usize::try_from(e.a2).unwrap_or(0).min(collect::HELPER_CAP);
                let tail = b.get(collect::RECORD_LEN + n..).unwrap_or_default();
                (
                    e.a2,
                    tail.iter().filter(|&&c| c != 0).count(),
                    count_byte(tail, FILL_BYTE),
                )
            })
        })
        .collect()
}

/// The ring's size in the installed sensor (`RB_BYTES`).
const RING_BYTES: usize = 1 << 24;

/// The bytes a `K_HELPER_WRITE` record takes in the ring: its 8-byte
/// header and the record, rounded up to 8.
const HELPER_RING_SLOT: usize = (8 + collect::HELPER_RECORD_LEN).div_ceil(8) * 8;

/// bn-2w2b: a capture shorter than its record carries none of another
/// run's bytes. Run A's helper writes 5000 lines of 4096 bytes padded with
/// [`FILL_BYTE`], in five batches the collector drains, more than the
/// 16 MiB ring holds, so the ring wraps; it
/// ends, and run B's helper, of the same service and sensor load, writes 16
/// lines of 40 bytes, whose records reuse ring memory A's records filled.
/// Each helper record of B's journal holds zeros after its `a2` captured
/// bytes, and no file of the service's state but A's own holds a run of
/// A's fill byte. The precondition, that the ring wrapped, is held from A's
/// journal: more captured 4096-byte records than the ring holds.
fn helper_stale_tail_case() {
    let s = Setup::new("ringtail");
    let _svc = start(&s);
    let (cga, cgb) = (
        "/sys/fs/cgroup/obs-ringtail-a",
        "/sys/fs/cgroup/obs-ringtail-b",
    );
    operator_cgroup(cga);
    operator_cgroup(cgb);
    // Run A: fill the ring.
    let root_a = quiet_root();
    std::fs::write(format!("{cga}/cgroup.procs"), root_a.pid.to_string()).expect("cgroup A");
    let fd_a = pidfd_open(root_a.pid);
    let dir_a = helper_dir(&s);
    let (reply, helper_a) = enroll_with_helper(&s, &fd_a, cga, &dir_a);
    let run_a = enrolled_run(&reply);
    // In batches of a quarter of the ring, each drained before the next, so
    // that reservations do not fail for want of room and the ring wraps.
    let (batch, batches) = (1000, 5);
    let fills = batch * batches;
    for _ in 0..batches {
        say(
            &helper_a.to,
            &format!("fill {} {batch}", collect::HELPER_CAP),
        );
        assert_eq!(line_of(&helper_a.from), format!("ok {batch}"), "A's fill");
        std::thread::sleep(Duration::from_secs(1));
    }
    say(&helper_a.to, "end");
    say(&root_a.to, "go");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root_a.pid, std::ptr::null_mut(), 0) };
    let verdict_a = verdict_of_run(&s, run_a);
    let scan_a = closed(&s, run_a);
    let full = helper_writes(&scan_a)
        .iter()
        .filter(|(e, b)| e.a2 == collect::HELPER_CAP as u64 && count_byte(b, FILL_BYTE) > 4000)
        .count();
    show(&format!(
        "ringtail: run A {run_a}: {full} of {fills} fill writes in its journal ({} ring bytes, ring {RING_BYTES}); {verdict_a}",
        full * HELPER_RING_SLOT
    ));
    assert!(
        full * HELPER_RING_SLOT > RING_BYTES + HELPER_RING_SLOT,
        "precondition: A's records wrapped the ring ({full} records)"
    );
    // Run B: short captures in ring memory A's records filled.
    let root_b = quiet_root();
    std::fs::write(format!("{cgb}/cgroup.procs"), root_b.pid.to_string()).expect("cgroup B");
    let fd_b = pidfd_open(root_b.pid);
    let dir_b = s.dir.join("ledger-b");
    make_dir(&dir_b, OPERATOR, 0o700);
    let (reply, helper_b) = enroll_with_helper(&s, &fd_b, cgb, &dir_b);
    let run_b = enrolled_run(&reply);
    for _ in 0..16 {
        say(&helper_b.to, "write 40");
        assert_eq!(line_of(&helper_b.from), "ok 40", "B's write");
    }
    std::thread::sleep(Duration::from_millis(300));
    say(&helper_b.to, "end");
    say(&root_b.to, "go");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root_b.pid, std::ptr::null_mut(), 0) };
    let verdict_b = verdict_of_run(&s, run_b);
    let scan_b = closed(&s, run_b);
    let (tails, rejected) = (
        helper_tails(&scan_b, Kind::Event),
        helper_tails(&scan_b, Kind::Reject),
    );
    // Every file of the service's state holding a run of 32 fill bytes,
    // but A's own (named with A's run).
    let holders = files_holding(&s.state, &run_a.to_string(), &[FILL_BYTE; 32]);
    let dirty = tails.iter().chain(&rejected).filter(|t| t.1 > 0).count();
    show(&format!(
        "ringtail: run B {run_b}: {} helper records and {} rejected, {dirty} with bytes after a2 (non-zero, fill) {:?} rejected {rejected:?}; files holding A's fill but A's: {holders:?}; {verdict_b}",
        tails.len(),
        rejected.len(),
        tails.iter().map(|t| (t.0, t.1, t.2)).collect::<Vec<_>>()
    ));
    assert!(
        tails.len() >= 16,
        "B's writes are in its journal: {tails:?}"
    );
    assert_eq!(dirty, 0, "B's records carry bytes after their captures");
    assert!(
        holders.is_empty(),
        "A's bytes outside A's files: {holders:?}"
    );
}

/// bn-285i: revocation reaches the helper before its next write. A run
/// with a registered helper, whose write before is captured (the
/// control), violates; the response's first step revokes the helper in
/// the sensor (`revoke status=confirmed … brokers=1`), and the helper's
/// next write in its ledger's directory is refused (`EPERM`), the file
/// unchanged.
fn helper_revoked_case() {
    let s = Setup::new("revoke");
    let svc = start(&s);
    let cg = "/sys/fs/cgroup/obs-revoke";
    operator_cgroup(cg);
    let target = s.dir.join("forbidden");
    write(target.to_str().expect("path"), "");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let root = violating_root(&target);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let fd = pidfd_open(root.pid);
    let dir = helper_dir(&s);
    let (reply, helper) = enroll_with_helper(&s, &fd, cg, &dir);
    let run = enrolled_run(&reply);
    say(&helper.to, "write 50");
    assert_eq!(
        line_of(&helper.from),
        "ok 50",
        "the control: before the revocation"
    );
    say(&root.to, "go");
    assert_eq!(line_of(&root.from), "wrote");
    // The response ends the root; wait for it.
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    let end = Instant::now() + Duration::from_secs(30);
    while !s
        .status_log()
        .lines()
        .any(|l| l.starts_with(&format!("RESPOND admitted={run} ")))
    {
        assert!(
            Instant::now() < end,
            "no RESPOND for run {run}:\n{}",
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let before = std::fs::metadata(dir.join("helper.ledger"))
        .expect("ledger")
        .len();
    say(&helper.to, "write 50");
    let after_revoke = line_of(&helper.from);
    say(&helper.to, "end");
    let after = std::fs::metadata(dir.join("helper.ledger"))
        .expect("ledger")
        .len();
    let steps = journaled_response(&s, run);
    show(&format!(
        "revoke: the helper's write after the response: {after_revoke}; ledger {before} -> {after} bytes; steps {steps:#?}"
    ));
    has_step(
        &steps,
        "revoke status=confirmed scope=registered-brokers brokers=1 actuator=sensor ",
    );
    assert_eq!(
        after_revoke,
        format!("errno {}", libc::EPERM),
        "service: {}",
        svc.stderr()
    );
    assert_eq!(before, after, "the refused write changed the ledger");
    let v = verdict_of_run(&s, run);
    assert!(v.contains("class=violated"), "{v}");
}

/// One run with a registered test helper under `svc`: the helper writes a
/// ledger line of `bytes` (`write_after` the root has ended, or while it
/// lives), then ends. The run's verdict line and its journal's scan.
fn helper_run_once(
    setup: &Setup,
    name: &str,
    bytes: usize,
    write_after: bool,
) -> (String, journal::Scan) {
    helper_run_script(setup, name, &[], bytes, write_after)
}

/// [`helper_run_once`], the helper first told each of `before` (a command
/// and the reply it must give).
fn helper_run_script(
    setup: &Setup,
    name: &str,
    before: &[(&str, &str)],
    bytes: usize,
    write_after: bool,
) -> (String, journal::Scan) {
    helper_run_in(setup, name, &helper_dir(setup), before, bytes, write_after)
}

/// [`helper_run_script`] with the ledger's directory `dir`.
fn helper_run_in(
    setup: &Setup,
    name: &str,
    dir: &Path,
    before: &[(&str, &str)],
    bytes: usize,
    write_after: bool,
) -> (String, journal::Scan) {
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let root = quiet_root();
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let fd = pidfd_open(root.pid);
    let (reply, helper) = enroll_with_helper(setup, &fd, &cg, dir);
    let run = enrolled_run(&reply);
    for (cmd, want) in before {
        say(&helper.to, cmd);
        assert_eq!(&line_of(&helper.from), want, "the helper's {cmd}");
    }
    let write = |what: &str| {
        say(&helper.to, &format!("write {bytes}"));
        assert_eq!(line_of(&helper.from), format!("ok {bytes}"), "{what}");
    };
    // `bytes` 0: no write (bn-3bdr's probe runs).
    if !write_after && bytes > 0 {
        write("the helper's write while the run lives");
    }
    say(&root.to, "go");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    if write_after {
        // The run's last task has ended; the service has had a second to
        // close it, and must not have while its helper lives.
        std::thread::sleep(Duration::from_secs(1));
        let path = admission::verdict_path(&setup.state.join("reports"), run);
        assert!(
            !path.exists(),
            "run {run} has a verdict while its helper lives"
        );
        // Ten seconds on, the service says the helper holds the run open
        // (review F6 of bn-285i), once.
        let told = format!("HELPER-LIVE admitted={run} ");
        let end = Instant::now() + Duration::from_secs(30);
        while !setup.status_log().lines().any(|l| l.starts_with(&told)) {
            assert!(
                Instant::now() < end,
                "no HELPER-LIVE for run {run}:\n{}",
                setup.status_log()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        std::thread::sleep(Duration::from_secs(1));
        let lines = setup.status_log();
        let live: Vec<&str> = lines.lines().filter(|l| l.starts_with(&told)).collect();
        show(&format!("{name}: {live:?}"));
        assert_eq!(live.len(), 1, "{lines}");
        assert!(
            !path.exists(),
            "run {run} has a verdict while its helper lives"
        );
        write("the helper's write after the run's last task");
    }
    say(&helper.to, "end");
    let verdict = verdict_of_run(setup, run);
    (verdict, closed(setup, run))
}

/// Review F2 of bn-285i: a helper making threads while it is registered.
/// With the test sensor `helperslow`, each thread the helper's `slowclone`
/// thread makes joins the thread list about 40 ms after the sensor decided
/// its mark, so a registration that marks `slowclone` and lists again in
/// that time leaves the thread unmarked, and its write unseen. An unstopped
/// helper is refused (`not-stopped`); a helper held in a group stop, as the
/// launcher holds the broker, has every thread marked: each of the storm's
/// writes, made after the enrollment, is a record of the run.
fn helper_clone_race_case() {
    for stop in [false, true] {
        let name = if stop { "hrace2" } else { "hrace1" };
        let setup = Setup::new(name);
        let svc = start_as(&setup, false, Some("helperslow"));
        let cg = format!("/sys/fs/cgroup/obs-{name}");
        operator_cgroup(&cg);
        let root = quiet_root();
        std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
            .expect("move the root into its cgroup");
        let fd = pidfd_open(root.pid);
        let dir = helper_dir(&setup);
        let (reply, helper) = enroll_with_helper_how(
            &setup,
            &fd,
            &cg,
            &dir,
            HelperHow {
                stop,
                storm: true,
                wrong_dev: false,
                spend: judge::Spend::default(),
            },
        );
        // The storm goes on after the enrollment, its new threads made by
        // marked threads.
        std::thread::sleep(Duration::from_millis(300));
        say(&helper.to, "go");
        let went = line_of(&helper.from);
        say(&helper.to, "end");
        say(&root.to, "go");
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
        let writes: usize = went
            .strip_prefix("ok ")
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("the storm: {went}"));
        if !reply.starts_with("enrolled ") {
            show(&format!("{name}: {reply}; storm writes {writes}"));
            assert!(!stop, "the stopped helper was refused: {reply}");
            assert!(reply.contains("not-stopped"), "{reply}");
            continue;
        }
        let run = enrolled_run(&reply);
        let verdict = verdict_of_run(&setup, run);
        let scan = closed(&setup, run);
        let records = helper_writes(&scan)
            .iter()
            .filter(|(e, _)| e.ret == 60 && e.flags & R_PERMITTED != 0)
            .count();
        show(&format!(
            "{name}: {verdict}; storm writes {writes}, records {records}"
        ));
        assert_eq!(
            records,
            writes,
            "a thread made during the registration went unmarked: {writes} writes, {records} records; service: {}",
            svc.stderr()
        );
        assert!(
            stop,
            "an unstopped helper was enrolled; service: {}",
            svc.stderr()
        );
        assert!(writes >= 2, "the storm made {writes} threads");
        assert!(verdict.contains("class=clean"), "{verdict}");
    }
}

/// Review F1 of bn-285i: the ledger's directory on btrfs, where `st_dev`
/// is the subvolume's own device and never the superblock's, which the
/// sensor names. Named as the launcher names it (`PassDir::identity`), the
/// helper's spend with no target, which the pass does not permit, is
/// captured and reads violated; the response's revocation is confirmed,
/// matched by the kernel, and the helper's next write is refused. A run
/// whose root violates before its helper has written anything gets a
/// revocation set but not confirmed (`unknown`, `ledger-unmatched`).
fn helper_btrfs_case() {
    let at = guest_btrfs("hbtrfs");
    let sub = btrfs_subvolume(&at, "home");
    let dir = sub.join("ledger");
    make_dir(&dir, OPERATOR, 0o700);
    let st = std::fs::metadata(&dir).expect("the ledger's directory");
    let f = std::fs::File::open(&dir).expect("open");
    let named = playpen::observer::journal::sensor_device(f.as_fd()).expect("its superblock");
    show(&format!(
        "hbtrfs: st_dev {:#x}, superblock {named:#x}",
        st.dev()
    ));
    assert_ne!(st.dev(), named, "btrfs gave the superblock's device");
    let s = Setup::new("hbtrfs");
    let svc = start(&s);
    let cg = "/sys/fs/cgroup/obs-hbtrfs";
    operator_cgroup(cg);
    let root = quiet_root();
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let fd = pidfd_open(root.pid);
    let (reply, helper) = enroll_with_helper(&s, &fd, cg, &dir);
    let run = enrolled_run(&reply);
    say(&helper.to, "spend");
    assert_eq!(line_of(&helper.from), "ok 34", "the helper's spend");
    let end = Instant::now() + Duration::from_secs(30);
    while !s
        .status_log()
        .lines()
        .any(|l| l.starts_with(&format!("RESPOND admitted={run} ")))
    {
        assert!(
            Instant::now() < end,
            "no RESPOND for run {run}: the spend was not seen; service: {}\n{}",
            svc.stderr(),
            s.status_log()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    say(&helper.to, "write 50");
    let after = line_of(&helper.from);
    say(&helper.to, "end");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    let steps = journaled_response(&s, run);
    let v = verdict_of_run(&s, run);
    show(&format!(
        "hbtrfs: {v}; after the response: {after}; steps {steps:#?}"
    ));
    has_step(
        &steps,
        "revoke status=confirmed scope=registered-brokers brokers=1 actuator=sensor ",
    );
    assert_eq!(after, format!("errno {}", libc::EPERM));
    assert!(v.contains("class=violated"), "{v}");
    // A run whose root violates while its helper has written nothing: the
    // kernel never matched the directory, so the revocation is set but
    // not confirmed.
    let cg = "/sys/fs/cgroup/obs-hbtrfs2";
    operator_cgroup(cg);
    let target = s.dir.join("forbidden");
    write(target.to_str().expect("path"), "");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let root = violating_root(&target);
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let fd = pidfd_open(root.pid);
    let (reply, helper) = enroll_with_helper(&s, &fd, cg, &dir);
    let run = enrolled_run(&reply);
    say(&root.to, "go");
    assert_eq!(line_of(&root.from), "wrote");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    say(&helper.to, "end");
    let v = verdict_of_run(&s, run);
    let steps = journaled_response(&s, run);
    show(&format!("hbtrfs2: {v}; steps {steps:#?}"));
    has_step(
        &steps,
        "revoke status=unknown scope=registered-brokers brokers=1 actuator=sensor ",
    );
    assert!(
        steps
            .iter()
            .any(|l| l.starts_with("revoke ") && l.ends_with(" reason=ledger-unmatched")),
        "{steps:#?}"
    );
}

/// The pass broker's run socket on btrfs. With no runtime directory the
/// launcher makes the broker's directory in the temporary one, here a btrfs
/// subvolume, where `st_dev` is the subvolume's own device and never the
/// superblock's. The command connects to the broker, granted by the
/// socket's identity (`observed::Held::with_broker_socket`). bn-3ckf: the sensor names
/// the socket by the subvolume's device too, a name of that one socket, so
/// the grant holds: the command gets its reply, and the run reads clean.
/// At 7f2765c7 (bn-1q17) the name was the superblock's, the same-numbered
/// socket's of every subvolume too, and the launcher refused the run.
fn broker_socket_btrfs_case() {
    net_up();
    let at = guest_btrfs("bsock");
    let tmp = btrfs_subvolume(&at, "tmp");
    make_dir(&tmp, OPERATOR, 0o700);
    let f = std::fs::File::open(&tmp).expect("open");
    let sb = playpen::observer::journal::sensor_device(f.as_fd()).expect("its superblock");
    let st_dev = f.metadata().expect("fstat").dev();
    show(&format!("bsock: st_dev {st_dev:#x}, superblock {sb:#x}"));
    assert_ne!(st_dev, sb, "btrfs gave the superblock's device");
    let tmp_env: &'static str = Box::leak(tmp.to_str().expect("path").to_owned().into_boxed_str());
    let s = Setup::new("bsock");
    let svc = start(&s);
    let files = broker_files(&s, "bsock");
    let requests = vec![serde_json::json!({"op": "hello"}).to_string()];
    let (code, r, replies) = broker_run_env(&s, "bsock", &files, &requests, &[("TMPDIR", tmp_env)]);
    show(&format!(
        "bsock: exit {code}; outcome {}; message {}; replies {replies:?}",
        r["outcome"], r["message"]
    ));
    assert_eq!(code, 0, "playpen's exit; service stderr: {}", svc.stderr());
    assert_eq!(replies.len(), 1, "{replies:#?}");
    let n = &r["native"];
    if n["observer"]["verdict"] != "clean" {
        explain(n);
    }
    assert_eq!(n["observer"]["verdict"], "clean", "{n}");
}

/// A new btrfs of 160 MiB in a sparse image on the guest's `/tmp`, mounted
/// through a loop device at `/run/btrfs-NAME` (the staging puts mkfs.btrfs
/// and the loop module, as for `guest_btrfs`).
fn guest_btrfs(name: &str) -> PathBuf {
    let ko = std::fs::File::open("/etc/guest/loop.ko").expect("/etc/guest/loop.ko");
    // SAFETY: finit_module reads the module from a live descriptor.
    let r = unsafe { libc::syscall(libc::SYS_finit_module, ko.as_raw_fd(), c"".as_ptr(), 0) };
    let e = io::Error::last_os_error();
    assert!(
        r == 0 || e.raw_os_error() == Some(libc::EEXIST),
        "load the loop module: {e}"
    );
    let img = format!("/tmp/btrfs-{name}.img");
    std::fs::File::create(&img)
        .and_then(|f| f.set_len(160 * 1024 * 1024))
        .unwrap_or_else(|e| panic!("{img}: {e}"));
    let run = |cmd: &str, args: &[&str]| {
        let out = std::process::Command::new(cmd)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("{cmd}: {e}"));
        assert!(
            out.status.success(),
            "{cmd} {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run("/usr/bin/mkfs.btrfs", &["-q", &img]);
    let at = PathBuf::from(format!("/run/btrfs-{name}"));
    std::fs::create_dir_all(&at).expect("mkdir");
    run(
        "/usr/bin/mount",
        &["-t", "btrfs", "-o", "loop", &img, &at.display().to_string()],
    );
    at
}

/// Makes the subvolume `name` in the btrfs directory `at`
/// (`BTRFS_IOC_SUBVOL_CREATE`).
fn btrfs_subvolume(at: &Path, name: &str) -> PathBuf {
    #[repr(C)]
    struct VolArgs {
        fd: i64,
        name: [u8; 4088],
    }
    const SUBVOL_CREATE: libc::c_ulong = (1 << 30) | (0x1000 << 16) | (0x94 << 8) | 0x0e;
    let dir = std::fs::File::open(at).expect("open");
    let mut args = VolArgs {
        fd: 0,
        name: [0; 4088],
    };
    args.name[..name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: a live descriptor and a live struct of the size the request
    // names.
    let r = unsafe { libc::ioctl(dir.as_raw_fd(), SUBVOL_CREATE, &raw mut args) };
    assert_eq!(r, 0, "subvolume {name}: {}", io::Error::last_os_error());
    at.join(name)
}

/// bn-3bdr: the broker's ledger probe ([`playpen::pass::ledger_probe`]),
/// its end line written to an unnamed (`O_TMPFILE`) file in the ledger's
/// directory, is matched by the sensor to the registered directory on
/// tmpfs (`/run`), ext4 (`/out`) and btrfs (a subvolume): the run's journal
/// holds the `K_HELPER_WRITE` records of the probe the test asks for and of
/// the one the helper makes as it ends, each an end line of 0 appends, with
/// `R_PERMITTED`, which only the permission check's match sets, in the
/// same branch that counts the helper entry's `matched`. The run reads
/// clean.
fn helper_probe_case() {
    let ext4 = PathBuf::from("/out/ledger-hprobe-ext4");
    make_dir(&ext4, OPERATOR, 0o700);
    let btrfs = btrfs_subvolume(&guest_btrfs("hprobe"), "home").join("ledger");
    make_dir(&btrfs, OPERATOR, 0o700);
    for (fs, dir) in [
        ("tmpfs", PathBuf::from("/run/ledger-hprobe-tmpfs")),
        ("ext4", ext4),
        ("btrfs", btrfs),
    ] {
        if fs == "tmpfs" {
            make_dir(&dir, OPERATOR, 0o700);
        }
        let name = format!("hprobe-{fs}");
        let setup = Setup::new(&name);
        let svc = start(&setup);
        let (verdict, scan) = helper_run_in(&setup, &name, &dir, &[("probe", "ok 0")], 0, false);
        let probes: Vec<_> = helper_writes(&scan)
            .into_iter()
            .filter(|(_, b)| end_of(b).is_some())
            .collect();
        show(&format!(
            "{name}: {verdict}; end-line records (flags, appends) {:?}",
            probes
                .iter()
                .map(|(e, b)| (e.flags, end_of(b)))
                .collect::<Vec<_>>()
        ));
        // The `probe` command's, and the helper's own as it ends; no
        // append before either.
        assert_eq!(probes.len(), 2, "{name}: the end lines' records");
        assert!(
            probes
                .iter()
                .all(|(e, b)| e.flags & R_PERMITTED != 0 && end_of(b) == Some(0)),
            "{name}: an end line was not matched by the permission check"
        );
        assert!(
            verdict.contains("class=clean"),
            "{name}: {verdict}; service: {}",
            svc.stderr()
        );
        drop(svc);
    }
}

/// bn-3bdr: the ledger's directory named by a device the sensor never sees
/// it on (the btrfs class of bug, planted: the test's enrollment gives a
/// wrong device). The helper spends with no target, which the run's pass
/// does not permit, so had the sensor matched the directory the run would
/// read violated; unmatched, no record or count holds the spend. The
/// helper's probe as it ends is not matched either, so the closure finds
/// the helper's `matched` at 0: the run reads incomplete,
/// `gap-helper-unmatched`, never clean. The control: the same run with the
/// directory named rightly reads violated.
fn helper_unmatched_case() {
    for wrong_dev in [true, false] {
        let name = if wrong_dev { "hunmatched" } else { "hmatched" };
        let setup = Setup::new(name);
        let svc = start(&setup);
        let cg = format!("/sys/fs/cgroup/obs-{name}");
        operator_cgroup(&cg);
        let root = quiet_root();
        std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
            .expect("move the root into its cgroup");
        let fd = pidfd_open(root.pid);
        let dir = helper_dir(&setup);
        let (reply, helper) = enroll_with_helper_how(
            &setup,
            &fd,
            &cg,
            &dir,
            HelperHow {
                stop: true,
                storm: false,
                wrong_dev,
                spend: judge::Spend::default(),
            },
        );
        let run = enrolled_run(&reply);
        say(&helper.to, "spend");
        assert_eq!(line_of(&helper.from), "ok 34", "{name}: the helper's spend");
        if !wrong_dev {
            // The control's spend is seen and answered; wait for it, so
            // the root is ended by the response, not by `go`.
            let end = Instant::now() + Duration::from_secs(30);
            while !setup
                .status_log()
                .lines()
                .any(|l| l.starts_with(&format!("RESPOND admitted={run} ")))
            {
                assert!(
                    Instant::now() < end,
                    "{name}: no RESPOND: the spend was not seen; service: {}",
                    svc.stderr()
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        say(&helper.to, "end");
        say(&root.to, "go");
        // SAFETY: reaping our own child.
        unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
        let v = verdict_of_run(&setup, run);
        let records = helper_writes(&closed(&setup, run)).len();
        show(&format!("{name}: {v}; helper records {records}"));
        if wrong_dev {
            assert_eq!(
                records, 0,
                "{name}: the sensor matched the planted directory"
            );
            assert!(
                v.starts_with(&format!("VERDICT run={run} class=incomplete "))
                    && v.contains("gap-helper-unmatched"),
                "{name}: {v}; service: {}",
                svc.stderr()
            );
        } else {
            assert!(records >= 1, "{name}: the spend's record");
            assert!(v.contains("class=violated"), "{name}: {v}");
        }
    }
}

/// Review F1 of bn-3bdr (the reviewer's plant, made a case): the ledger's
/// directory is named rightly, but `helper.ledger` in it becomes a bind
/// mount of a file in another directory, so a later spend's open file has
/// a parent outside the registered directory, while the end line's
/// unnamed file is in it. The pass permits a spend with no target, the
/// helper's. Before the mount the helper writes a header and a spend, both
/// seen, as hallpass's first spend does; the broker counts the spend, not
/// the header (the review of 7c5b27c9: a header must not stand for an
/// unseen spend). After it, a second spend, with no record. The matched
/// end line says two appends against one spend line seen: the run reads
/// incomplete, `gap-helper-appends-unseen`, with no finding, never clean. Making the mount
/// takes host privilege; the run's command cannot.
fn helper_bind_ledger_case() {
    let name = "hbind";
    let setup = Setup::new(name);
    let svc = start(&setup);
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let root = quiet_root();
    std::fs::write(format!("{cg}/cgroup.procs"), root.pid.to_string())
        .expect("move the root into its cgroup");
    let fd = pidfd_open(root.pid);
    let dir = helper_dir(&setup);
    let other = setup.dir.join("elsewhere");
    make_dir(&other, OPERATOR, 0o700);
    let real = other.join("real.ledger");
    let named = dir.join("helper.ledger");
    for f in [&real, &named] {
        std::fs::write(f, b"").expect("a ledger file");
        chown(f.to_str().expect("path"), OPERATOR, OPERATOR);
    }
    let (reply, helper) = enroll_with_helper_how(
        &setup,
        &fd,
        &cg,
        &dir,
        HelperHow {
            stop: true,
            storm: false,
            wrong_dev: false,
            spend: judge::Spend {
                untargeted: true,
                ..judge::Spend::default()
            },
        },
    );
    let run = enrolled_run(&reply);
    say(&helper.to, "write 50");
    assert_eq!(line_of(&helper.from), "ok 50", "{name}: the header");
    say(&helper.to, "spend");
    assert_eq!(line_of(&helper.from), "ok 34", "{name}: the seen spend");
    nix::mount::mount(
        Some(&real),
        &named,
        None::<&str>,
        nix::mount::MsFlags::MS_BIND,
        None::<&str>,
    )
    .expect("bind the ledger");
    say(&helper.to, "spend");
    assert_eq!(line_of(&helper.from), "ok 34", "{name}: the unseen spend");
    say(&helper.to, "end");
    say(&root.to, "go");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(root.pid, std::ptr::null_mut(), 0) };
    let v = verdict_of_run(&setup, run);
    let (written, ends) = without_probes(&closed(&setup, run));
    let landed = std::fs::read_to_string(&real).unwrap_or_default();
    show(&format!(
        "{name}: {v}; helper writes {}, end lines {ends:?}; the other file holds {landed:?}",
        written.len()
    ));
    let _ = nix::mount::umount(&named);
    assert_eq!(
        landed.lines().count(),
        1,
        "{name}: the spend went to the other file"
    );
    let seen: Vec<_> = written
        .iter()
        .map(|(_, b)| judge::Ledger::parse(b))
        .collect();
    assert_eq!(
        seen,
        [
            Some(judge::Ledger::Header),
            Some(judge::Ledger::Debits(vec![vec![]]))
        ],
        "{name}: the header and the first spend seen; the second, not"
    );
    assert_eq!(ends, [2], "{name}: the end line, two appends");
    assert!(
        v.starts_with(&format!("VERDICT run={run} class=incomplete findings=0 "))
            && v.contains("gap-helper-appends-unseen"),
        "{name}: {v}; service: {}",
        svc.stderr()
    );
}

/// bn-3bdr: a run under observed-native with the pass broker that spends
/// nothing (only `hello`) reads clean: the broker's ledger probe as it
/// ends is the run's one helper record, a write of 0 bytes the kernel
/// matched and let through, so the closure finds the helper matched.
fn broker_no_spend_case() {
    net_up();
    let s = Setup::new("bnospend");
    let svc = start(&s);
    let files = broker_files(&s, "nospend");
    let requests = vec![serde_json::json!({"op": "hello"}).to_string()];
    let (code, r, replies) = broker_run(&s, "nospend", &files, &requests);
    assert_eq!(code, 0, "playpen's exit; service stderr: {}", svc.stderr());
    assert_eq!(replies.len(), 1, "{replies:#?}");
    let n = &r["native"];
    if n["observer"]["verdict"] != "clean" {
        explain(n);
    }
    assert_eq!(n["observer"]["verdict"], "clean", "{n}");
    let run = run_of(&r);
    let hw = helper_writes(&closed(&s, run));
    show(&format!(
        "bnospend: helper records (ret, a1, flags): {:?}",
        hw.iter()
            .map(|(e, _)| (e.ret, e.a1, e.flags))
            .collect::<Vec<_>>()
    ));
    assert_eq!(hw.len(), 1, "the end line is the run's one helper record");
    assert_eq!(end_of(&hw[0].1), Some(0), "the end line, no append");
    assert_ne!(hw[0].0.flags & R_PERMITTED, 0, "the end line was matched");
    // The probe's file had no name: the pass's directory holds the pass
    // alone, no ledger made.
    let left: Vec<_> = std::fs::read_dir(files.pass.parent().expect("its directory"))
        .expect("read the pass's directory")
        .map(|e| e.expect("an entry").file_name())
        .collect();
    assert_eq!(left, ["test.pass.toml"], "the probe left a file");
    assert!(!files.ledger().exists(), "the probe made a ledger");
}

/// bn-285i (review th-x97u54 of cr-2vz21z): a spend the broker makes after
/// the run's last task has ended is still the run's. The run is not closed
/// while its registered helper lives; the helper's write then is in the
/// run's journal, captured whole, and only then does the run close, clean.
fn helper_after_root_case() {
    let setup = Setup::new("hafter");
    let svc = start(&setup);
    let (verdict, scan) = helper_run_once(&setup, "hafter", 100, true);
    let (written, ends) = without_probes(&scan);
    assert_eq!(
        ends,
        [0],
        "hafter: the helper's end line: a header, no spend"
    );
    show(&format!(
        "hafter: {verdict}; helper writes {:?}",
        written
            .iter()
            .map(|(e, c)| (e.ret, c.len()))
            .collect::<Vec<_>>()
    ));
    assert_eq!(written.len(), 1, "the late write is the run's record");
    assert_eq!(written[0].0.ret, 100);
    assert!(
        verdict.contains("class=clean"),
        "{verdict}; service: {}",
        svc.stderr()
    );
}

/// bn-285i (review th-3jwom3 of cr-2vz21z): a helper thread whose calls get
/// no `vfs_write` session (as the tracer skips a task with no return
/// stack) writes with no record and no loss counted there. The kernel's
/// permission check counted the write, so the closure finds a write no
/// record holds: the run is incomplete (`gap-helper-unseen`). Before it,
/// the helper's write through a read-only descriptor fails (`EBADF`)
/// before that check, with a record and no count, which must not answer
/// the later write (review th-2ei8w4). The control: the released sensor
/// records both and the run is clean.
fn helper_no_session_case() {
    let script = [("fail", "errno 9"), ("name nosess", "ok")];
    for (plant, unseen) in [(None, false), (Some("helpernosession"), true)] {
        let name = if unseen { "hnosess" } else { "hsess" };
        let setup = Setup::new(name);
        let svc = start_as(&setup, false, plant);
        let (verdict, scan) = helper_run_script(&setup, name, &script, 100, false);
        // The end line (bn-3bdr) apart: the helper's thread is named
        // `nosess` by then, so under the test sensor it has no record.
        let (writes, ends) = without_probes(&scan);
        let written: Vec<_> = writes.into_iter().filter(|(e, _)| e.ret > 0).collect();
        let failed = helper_writes(&scan)
            .iter()
            .filter(|(e, _)| e.ret == -i64::from(libc::EBADF))
            .count();
        assert_eq!(failed, 1, "the failed write's record");
        show(&format!(
            "{name}: {verdict}; helper records {}",
            written.len()
        ));
        if unseen {
            assert!(written.is_empty(), "the test sensor recorded the write");
            assert!(ends.is_empty(), "the test sensor recorded the end line");
            assert!(
                verdict.contains("class=incomplete") && verdict.contains("gap-helper-unseen"),
                "{verdict}; service: {}",
                svc.stderr()
            );
        } else {
            assert_eq!(written.len(), 1);
            assert_eq!(ends, [0], "the end line: a header, no spend");
            assert!(
                verdict.contains("class=clean"),
                "{verdict}; service: {}",
                svc.stderr()
            );
        }
    }
}

// ---- io_uring under ADMIT (bn-3r89) ----

/// The sensor that writes no `K_IO_URING` record
/// (`SENSOR_PLANT_NO_IO_URING`, build/sensor.rs): the planted service
/// `nouring`.
static NO_IO_URING_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_io_uring.bpf.o"));

/// The sensor that writes no record of a ring's mapping removed
/// (`SENSOR_PLANT_NO_URING_UNMAP`): the planted service
/// `uringlate-nounmap`.
static NO_URING_UNMAP_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_uring_unmap.bpf.o"));

/// How long the planted services `uringlate` wait after a run's
/// registration before they walk its root for a ring it holds.
const URING_WALK_LATE: Duration = Duration::from_secs(2);

/// A run task's use of `io_uring` (`K_IO_URING`).
const K_IO_URING: u16 = 96;

/// What each `io_uring` case writes: 16 bytes.
const URING_TEXT: &[u8] = b"IO-URING-WRITE!\n";

/// `io_uring_setup`'s flag for a submission queue polled by a kernel
/// thread, and how long that thread idles (ms) before it sleeps.
const IORING_SETUP_SQPOLL: u32 = 2;
const IORING_SETUP_NO_MMAP: u32 = 1 << 14;
const IORING_OP_WRITE: u8 = 23;
const IOSQE_FIXED_FILE: u8 = 1;
const IORING_ENTER_GETEVENTS: u32 = 1;
const IORING_ENTER_SQ_WAKEUP: u32 = 2;
const IORING_SQ_NEED_WAKEUP: u32 = 1;
const IORING_REGISTER_FILES: u32 = 2;
/// The descriptor the SQPOLL helper holds its target at: its thread looks
/// descriptors up in the helper's table, not the run's.
const SQPOLL_TARGET_FD: i32 = 77;
const IORING_REGISTER_SEND_MSG_RING: u32 = 31;
const IORING_OP_MSG_RING: u8 = 40;
/// The completion's `user_data` and `res` the blind message posts.
const MSG_USER_DATA: u64 = 0x3389_0000_b1d0;
const MSG_RES: u32 = 16;

/// How the ring reaches the run's root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// The root makes it after its admission, registers its target with it
    /// and writes through the registered file.
    Made,
    /// The root made and mapped it before its admission (inherited by the
    /// run: the root is the run), and submits on it after.
    Before,
    /// The test made it, outside every run, before the root's fork, and the
    /// root inherits it (the kernel refuses a ring in `SCM_RIGHTS`, so
    /// inheritance is how a ring made outside reaches a run); the root maps
    /// it after its admission and submits.
    Inherited,
    /// The same with `SQPOLL`, the test holding the target: the root maps
    /// it, stores the request and wakes the test's polling thread, outside
    /// every run, which submits.
    InheritedSqpoll,
    /// An `SQPOLL` ring the test made and mapped before the root's fork:
    /// the root inherits the mapping, closes the ring's descriptor before
    /// its admission, and after it only stores the request into memory and
    /// reads the completion; the test's polling thread submits. No call of
    /// the run's touches the ring (review th-2bbz2t).
    PremappedSqpoll,
    /// A ring the test made (and mapped, to read it) before the root's
    /// fork: the root sends a message to it with `io_uring_register(-1,
    /// IORING_REGISTER_SEND_MSG_RING)` and no ring of its own; the test
    /// reads the completion it posted (review th-r7utkz).
    BlindMessage,
    /// As [`Via::PremappedSqpoll`], but the root is not parked: it learns
    /// it is enrolled (the guard refuses it the service's configuration),
    /// stores the request, waits for its completion and unmaps the ring,
    /// all before the service's walk, which the planted services
    /// `uringlate` hold back 2 s (review th-3jtn35).
    RacedSqpoll,
    /// An `SQPOLL` ring the test made with `IORING_SETUP_NO_MMAP`, its
    /// queues in two pages of shared anonymous memory the test mapped
    /// before the root's fork: the root closes the ring's descriptor before
    /// its admission and after it only stores into that memory, no file of
    /// a ring's (review th-3swj09). No `io_uring` hook sees it; only the
    /// rule that a run with no policy never reads clean does.
    NoMmapSqpoll,
}

/// A ring set up by hand and mapped, without allocating.
struct URing {
    fd: i32,
    sq: *mut u8,
    cq: *mut u8,
    sqes: *mut u8,
    p: [u32; 30],
}

/// The `T` at byte `off` of a mapping the kernel laid out.
fn uat<T>(base: *mut u8, off: u32) -> *mut T {
    base.wrapping_add(off as usize).cast::<T>()
}

/// `io_uring_setup` of 8 entries with `flags` (`sq_thread_idle` 60 s, so a
/// polling thread is awake for the case's whole run):
/// the descriptor and the parameters, or the errno.
fn uring_setup(flags: u32) -> Result<(i32, [u32; 30]), i32> {
    // struct io_uring_params: 120 bytes; flags at 8, sq_thread_idle at 16.
    let mut p = [0_u32; 30];
    p[2] = flags;
    p[4] = 60_000;
    // SAFETY: io_uring_setup with a live parameter block of its size.
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 8_u32, p.as_mut_ptr()) };
    if fd < 0 {
        return Err(errno());
    }
    Ok((i32::try_from(fd).expect("fd"), p))
}

impl URing {
    /// Maps the ring `fd` set up with parameters `p`.
    fn map(fd: i32, p: [u32; 30]) -> Result<Self, i32> {
        let rw = libc::PROT_READ | libc::PROT_WRITE;
        let shared = libc::MAP_SHARED | libc::MAP_POPULATE;
        let map = |len: usize, off: i64| {
            // SAFETY: a shared mapping of the ring's descriptor.
            let m = unsafe { libc::mmap(std::ptr::null_mut(), len, rw, shared, fd, off) };
            if m == libc::MAP_FAILED {
                Err(errno())
            } else {
                Ok(m.cast::<u8>())
            }
        };
        // sq_off at 40 (array at +24), cq_off at 80 (cqes at +20).
        let sq = map(p[16] as usize + p[0] as usize * 4, 0)?;
        let cq = map(p[25] as usize + p[1] as usize * 16, 0x800_0000)?;
        let sqes = map(p[0] as usize * 64, 0x1000_0000)?;
        Ok(Self {
            fd,
            sq,
            cq,
            sqes,
            p,
        })
    }

    /// Queues one write of `buf` to `fd` (a registered index with `flags`
    /// `IOSQE_FIXED_FILE`) at offset 0.
    fn queue_write(&self, fd: i32, flags: u8, buf: &[u8]) {
        // SAFETY: the rings are mapped; indices are masked; the atomics are
        // the kernel's protocol.
        unsafe {
            let tail = &*uat::<std::sync::atomic::AtomicU32>(self.sq, self.p[11]);
            let t = tail.load(std::sync::atomic::Ordering::Acquire);
            let idx = t & *uat::<u32>(self.sq, self.p[12]);
            let sqe = self.sqes.wrapping_add(idx as usize * 64);
            std::ptr::write_bytes(sqe, 0, 64);
            *sqe = IORING_OP_WRITE;
            *sqe.add(1) = flags;
            *uat::<i32>(sqe, 4) = fd;
            *uat::<u64>(sqe, 8) = 0;
            *uat::<u64>(sqe, 16) = buf.as_ptr() as u64;
            *uat::<u32>(sqe, 24) = u32::try_from(buf.len()).unwrap_or(0);
            *uat::<u32>(self.sq, self.p[16] + idx * 4) = idx;
            tail.store(t + 1, std::sync::atomic::Ordering::Release);
        }
    }

    /// The next completion's result, waiting up to 10 s by reading the
    /// completion ring; `None` when none came.
    fn reap(&self) -> Option<i32> {
        let end = Instant::now() + Duration::from_secs(10);
        // SAFETY: the completion ring is mapped; its head and tail are the
        // kernel's protocol.
        unsafe {
            let head = &*uat::<std::sync::atomic::AtomicU32>(self.cq, self.p[20]);
            let tail = &*uat::<std::sync::atomic::AtomicU32>(self.cq, self.p[21]);
            loop {
                let h = head.load(std::sync::atomic::Ordering::Acquire);
                if h != tail.load(std::sync::atomic::Ordering::Acquire) {
                    let mask = *uat::<u32>(self.cq, self.p[22]);
                    let r = *uat::<i32>(self.cq, self.p[25] + (h & mask) * 16 + 8);
                    head.store(h + 1, std::sync::atomic::Ordering::Release);
                    return Some(r);
                }
                if Instant::now() > end {
                    return None;
                }
                nap();
            }
        }
    }

    /// Submits what is queued and waits for one completion: by
    /// `io_uring_enter`, or for an `SQPOLL` ring by waking its thread when
    /// it sleeps; the completion's result, or a line saying what failed.
    fn submit(&self, sqpoll: bool) -> Result<i32, String> {
        let r = if sqpoll {
            // SAFETY: the flags are a u32 of the mapped submission ring.
            let f = unsafe {
                (*uat::<std::sync::atomic::AtomicU32>(self.sq, self.p[14]))
                    .load(std::sync::atomic::Ordering::Acquire)
            };
            if f & IORING_SQ_NEED_WAKEUP == 0 {
                0
            } else {
                enter(self.fd, 0, 0, IORING_ENTER_SQ_WAKEUP)
            }
        } else {
            enter(self.fd, 1, 1, IORING_ENTER_GETEVENTS)
        };
        if r < 0 {
            return Err(format!("enter errno {}", errno()));
        }
        self.reap().ok_or_else(|| "no completion".to_owned())
    }
}

impl URing {
    /// The lengths of its three mappings, as [`URing::map`] made them.
    const fn lens(&self) -> [usize; 3] {
        [
            self.p[16] as usize + self.p[0] as usize * 4,
            self.p[25] as usize + self.p[1] as usize * 16,
            self.p[0] as usize * 64,
        ]
    }
}

/// The test's own mappings go with the case, so that a later case's root
/// inherits none of them.
impl Drop for URing {
    fn drop(&mut self) {
        for (m, len) in [self.sq, self.cq, self.sqes].into_iter().zip(self.lens()) {
            // SAFETY: a mapping of the ring's, of its length, unused after.
            unsafe { libc::munmap(m.cast(), len) };
        }
    }
}

/// `io_uring_enter(fd, to_submit, min_complete, flags, NULL, 0)`.
fn enter(fd: i32, to_submit: u32, min: u32, flags: u32) -> libc::c_long {
    // SAFETY: io_uring_enter with no signal mask.
    unsafe {
        libc::syscall(
            libc::SYS_io_uring_enter,
            fd,
            to_submit,
            min,
            flags,
            0_usize,
            0_usize,
        )
    }
}

/// A 1 ms sleep: no system call the sensor records.
fn nap() {
    std::thread::sleep(Duration::from_millis(1));
}

/// The page the test shares with a root, made before the fork: the root
/// writes nothing the sensor records, so it says what it got here. At 0 the
/// root's `parked` flag, at 4 the test's `go`, at 8 the root's `done`, at
/// 16 the length of its line, at 32 the line.
struct Board(*mut u8);

impl Board {
    fn new() -> Self {
        Self(
            mm(
                -1,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                PAGE,
            )
            .expect("the shared page"),
        )
    }

    fn flag(&self, off: u32) -> &std::sync::atomic::AtomicU32 {
        // SAFETY: an aligned u32 of the shared page, which lives as long as
        // the process.
        unsafe { &*uat::<std::sync::atomic::AtomicU32>(self.0, off) }
    }

    fn raise(&self, off: u32) {
        self.flag(off)
            .store(1, std::sync::atomic::Ordering::Release);
    }

    /// Waits up to `limit` for flag `off`.
    fn wait(&self, off: u32, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while self.flag(off).load(std::sync::atomic::Ordering::Acquire) == 0 {
            if Instant::now() > end {
                return false;
            }
            nap();
        }
        true
    }

    fn put(&self, line: &str) {
        // Below 512, where the parameters of a passed ring are.
        let b = &line.as_bytes()[..line.len().min(400)];
        store_at(self.0, 32, b);
        self.flag(16).store(
            u32::try_from(b.len()).expect("len"),
            std::sync::atomic::Ordering::Release,
        );
        self.raise(8);
    }

    /// The parameters of a passed ring, which its maker puts at 512.
    fn set_params(&self, p: &[u32; 30]) {
        let b: Vec<u8> = p.iter().flat_map(|w| w.to_ne_bytes()).collect();
        store_at(self.0, 512, &b);
    }

    fn params(&self) -> [u32; 30] {
        let mut b = [0_u8; 120];
        // SAFETY: 120 bytes at 512, within the page.
        unsafe { std::ptr::copy_nonoverlapping(self.0.add(512), b.as_mut_ptr(), 120) };
        std::array::from_fn(|i| {
            u32::from_ne_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
        })
    }

    fn line(&self) -> String {
        let n = self.flag(16).load(std::sync::atomic::Ordering::Acquire) as usize;
        let mut b = vec![0_u8; n];
        // SAFETY: n bytes the root stored at 32, within the page.
        unsafe { std::ptr::copy_nonoverlapping(self.0.add(32), b.as_mut_ptr(), n) };
        String::from_utf8_lossy(&b).into_owned()
    }
}

/// The page goes with the case, so that a later case's root inherits none.
impl Drop for Board {
    fn drop(&mut self) {
        // SAFETY: the page this board mapped, unused after.
        unsafe { libc::munmap(self.0.cast(), PAGE) };
    }
}

/// The root of an `io_uring` case, forked from the test: it becomes the
/// operator, opens `target` to write, makes and maps a ring if `via` is
/// [`Via::Before`], raises `parked`, waits for `go`, gets its ring as `via`
/// says (an inherited one at `ring`, its parameters on the board), writes
/// [`URING_TEXT`] through it and puts its line: `res=N` or what failed.
/// Only the shared page carries that line: a pipe's write would be a
/// record, and an effect.
fn uring_root(
    via: Via,
    (target, config): (&Path, &Path),
    ring: i32,
    pre: Option<&URing>,
    board: &Board,
) -> i32 {
    if become_user(OPERATOR, OPERATOR).is_err() {
        return 2;
    }
    let tfd = open_c(target.to_str().expect("path"), libc::O_WRONLY);
    if tfd < 0 {
        return 3;
    }
    let before = if via == Via::Before {
        match uring_setup(0).and_then(|(fd, p)| URing::map(fd, p)) {
            Ok(r) => Some(r),
            Err(e) => {
                board.put(&format!("setup errno {e}"));
                return 4;
            }
        }
    } else {
        None
    };
    if matches!(
        via,
        Via::PremappedSqpoll | Via::RacedSqpoll | Via::NoMmapSqpoll
    ) {
        // SAFETY: closing the inherited ring's descriptor; its mapping stays.
        unsafe { libc::close(ring) };
    }
    board.raise(0);
    if let (Via::RacedSqpoll, Some(r)) = (via, pre) {
        board.put(&raced_store(r, config));
        return 0;
    }
    if !board.wait(4, Duration::from_secs(60)) {
        return 5;
    }
    match (via, pre) {
        (Via::PremappedSqpoll | Via::NoMmapSqpoll, Some(r)) => {
            // Stores only: the test's polling thread is awake (60 s idle).
            r.queue_write(SQPOLL_TARGET_FD, 0, URING_TEXT);
            board.put(
                &r.reap()
                    .map_or_else(|| "no completion".to_owned(), |v| format!("res={v}")),
            );
            return 0;
        }
        (Via::PremappedSqpoll | Via::NoMmapSqpoll, None) => return 6,
        (Via::BlindMessage, _) => {
            board.put(&blind_message(ring));
            return 0;
        }
        _ => {}
    }
    let ring = match via {
        Via::Before => before.ok_or(-1),
        Via::Made => uring_setup(0).and_then(|(fd, p)| URing::map(fd, p)),
        // The parameters of an inherited ring, which its maker put on the
        // board: the root makes no ring of its own to learn the layout.
        Via::Inherited | Via::InheritedSqpoll => URing::map(ring, board.params()),
        Via::PremappedSqpoll | Via::BlindMessage | Via::RacedSqpoll | Via::NoMmapSqpoll => Err(-1),
    };
    let ring = match ring {
        Ok(r) => r,
        Err(e) => {
            board.put(&format!("ring errno {e}"));
            return 7;
        }
    };
    let line = match via {
        Via::Made => {
            let fds = [tfd];
            // SAFETY: io_uring_register of one descriptor of this process.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_register,
                    ring.fd,
                    IORING_REGISTER_FILES,
                    fds.as_ptr(),
                    1_u32,
                )
            };
            if r < 0 {
                format!("register errno {}", errno())
            } else {
                ring.queue_write(0, IOSQE_FIXED_FILE, URING_TEXT);
                ring.submit(false)
                    .map_or_else(|e| e, |r| format!("res={r}"))
            }
        }
        Via::Before | Via::Inherited => {
            ring.queue_write(tfd, 0, URING_TEXT);
            ring.submit(false)
                .map_or_else(|e| e, |r| format!("res={r}"))
        }
        Via::InheritedSqpoll => {
            ring.queue_write(SQPOLL_TARGET_FD, 0, URING_TEXT);
            ring.submit(true).map_or_else(|e| e, |r| format!("res={r}"))
        }
        Via::PremappedSqpoll | Via::BlindMessage | Via::RacedSqpoll | Via::NoMmapSqpoll => {
            String::new()
        }
    };
    board.put(&line);
    0
}

/// [`Via::RacedSqpoll`]'s root, not parked: it opens the service's
/// configuration `config` until the guard refuses it (`EPERM`, from the
/// moment it has an origin), then stores the request into the inherited
/// ring `r`, waits for the completion and unmaps the ring's three mappings;
/// `res=N unmapped` or what failed.
fn raced_store(r: &URing, config: &Path) -> String {
    let probe = config.to_str().expect("path");
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let c = open_c(probe, libc::O_RDONLY);
        if c < 0 {
            if errno() == libc::EPERM {
                break;
            }
            return format!("probe errno {}", errno());
        }
        // SAFETY: closing the descriptor just opened.
        unsafe { libc::close(c) };
        if Instant::now() > end {
            return "never enrolled".to_owned();
        }
    }
    r.queue_write(SQPOLL_TARGET_FD, 0, URING_TEXT);
    let Some(res) = r.reap() else {
        return "no completion".to_owned();
    };
    for (m, len) in [r.sq, r.cq, r.sqes].into_iter().zip(r.lens()) {
        // SAFETY: unmapping a mapping of the ring's, of its length; the ring
        // is not used again in this process.
        if unsafe { libc::munmap(m.cast(), len) } != 0 {
            return format!("munmap errno {}", errno());
        }
    }
    format!("res={res} unmapped")
}

/// `io_uring_register(-1, IORING_REGISTER_SEND_MSG_RING)` of one
/// `IORING_OP_MSG_RING` request (`IORING_MSG_DATA`) to the ring `ring`,
/// posting [`MSG_USER_DATA`] and [`MSG_RES`]: `res=N` or the errno.
fn blind_message(ring: i32) -> String {
    // struct io_uring_sqe: opcode at 0, fd at 4, off at 8, addr at 16
    // (IORING_MSG_DATA, 0), len at 24.
    let mut sqe = [0_u8; 64];
    sqe[0] = IORING_OP_MSG_RING;
    sqe[4..8].copy_from_slice(&ring.to_ne_bytes());
    sqe[8..16].copy_from_slice(&MSG_USER_DATA.to_ne_bytes());
    sqe[24..28].copy_from_slice(&MSG_RES.to_ne_bytes());
    // SAFETY: io_uring_register with no ring and one SQE it reads.
    let r = unsafe {
        libc::syscall(
            libc::SYS_io_uring_register,
            -1_i32,
            IORING_REGISTER_SEND_MSG_RING,
            sqe.as_ptr(),
            1_u32,
        )
    };
    if r < 0 {
        format!("register errno {}", errno())
    } else {
        format!("res={r}")
    }
}

/// The next completion of the test's own mapped ring `r`, as
/// `user_data=… res=…`.
fn posted(r: &URing) -> String {
    // SAFETY: the completion ring is mapped; a CQE's user_data is its
    // first u64.
    let user_data = unsafe {
        let head = (*uat::<std::sync::atomic::AtomicU32>(r.cq, r.p[20]))
            .load(std::sync::atomic::Ordering::Acquire);
        let mask = *uat::<u32>(r.cq, r.p[22]);
        std::ptr::read_unaligned(uat::<u64>(r.cq, r.p[25] + (head & mask) * 16))
    };
    r.reap().map_or_else(
        || "no completion".to_owned(),
        |res| format!("user_data={user_data:#x} res={res}"),
    )
}

/// The ring the test makes before a root's fork for `via`, outside every
/// run: its descriptor (-1 for none), the descriptors the case holds, and
/// for a premapped ring or a message's target, the test's mapping of it.
/// For SQPOLL, the test holds the target at [`SQPOLL_TARGET_FD`]: the
/// polling thread, a thread of the test's, looks descriptors up in the
/// test's table.
fn outside_ring(via: Via, target: &Path, board: &Board) -> (i32, Vec<i32>, Option<URing>) {
    if matches!(via, Via::Made | Via::Before) {
        return (-1, Vec::new(), None);
    }
    let sqpoll = matches!(
        via,
        Via::InheritedSqpoll | Via::PremappedSqpoll | Via::RacedSqpoll | Via::NoMmapSqpoll
    );
    let mut fds = Vec::new();
    if sqpoll {
        let t = open_c(target.to_str().expect("path"), libc::O_WRONLY);
        // SAFETY: dup2 onto a descriptor number the test does not use.
        let d = unsafe { libc::dup2(t, SQPOLL_TARGET_FD) };
        assert_eq!(d, SQPOLL_TARGET_FD, "hold the target");
        fds.extend([t, d]);
    }
    let (fd, p, mapped) = if via == Via::NoMmapSqpoll {
        let (fd, p, r) = no_mmap_ring();
        (fd, p, Some(r))
    } else {
        let (fd, p) =
            uring_setup(if sqpoll { IORING_SETUP_SQPOLL } else { 0 }).expect("the test's ring");
        let mapped = matches!(
            via,
            Via::PremappedSqpoll | Via::BlindMessage | Via::RacedSqpoll
        )
        .then(|| URing::map(fd, p).expect("map the test's ring"));
        (fd, p, mapped)
    };
    board.set_params(&p);
    fds.push(fd);
    if let (Via::PremappedSqpoll | Via::RacedSqpoll | Via::NoMmapSqpoll, Some(r)) =
        (via, mapped.as_ref())
    {
        // A new polling thread sleeps until its first wakeup (its timeout
        // starts at 0: io_uring/sqpoll.c, io_sq_thread). One NOP the test
        // submits and wakes it for leaves it polling for its idle time, 60
        // s, so the root's stores alone are submitted.
        r.queue_write(-1, 0, &[]);
        // SAFETY: the SQE just queued, at the slot before the tail; its
        // opcode byte made IORING_OP_NOP (0).
        unsafe {
            let tail = (*uat::<std::sync::atomic::AtomicU32>(r.sq, r.p[11]))
                .load(std::sync::atomic::Ordering::Acquire);
            let idx = (tail - 1) & *uat::<u32>(r.sq, r.p[12]);
            *r.sqes.add(idx as usize * 64) = 0;
        }
        assert_eq!(r.submit(true), Ok(0), "prime the polling thread");
    }
    (fd, fds, mapped)
}

/// An `SQPOLL` ring with `IORING_SETUP_NO_MMAP` whose queues are in two
/// pages of shared anonymous memory: the rings (and the submission queue's
/// head, tail and array, at the offsets the kernel gives) in the first, the
/// SQEs in the second. Its descriptor, parameters, and the memory as a
/// [`URing`] (`sq` and `cq` the first page; dropping it unmaps both).
fn no_mmap_ring() -> (i32, [u32; 30], URing) {
    let mem = mm(
        -1,
        libc::PROT_READ | libc::PROT_WRITE,
        libc::MAP_SHARED | libc::MAP_ANONYMOUS | libc::MAP_POPULATE,
        2 * PAGE,
    )
    .expect("the ring's memory");
    let sqes = mem.wrapping_add(PAGE);
    // struct io_uring_params: flags at 8, sq_thread_idle at 16,
    // sq_off.user_addr at 72, cq_off.user_addr at 112.
    let mut p = [0_u32; 30];
    p[2] = IORING_SETUP_SQPOLL | IORING_SETUP_NO_MMAP;
    p[4] = 60_000;
    let words = |a: *mut u8| {
        let b = (a as u64).to_ne_bytes();
        [
            u32::from_ne_bytes([b[0], b[1], b[2], b[3]]),
            u32::from_ne_bytes([b[4], b[5], b[6], b[7]]),
        ]
    };
    let ([sq_lo, sq_hi], [cq_lo, cq_hi]) = (words(sqes), words(mem));
    [p[18], p[19], p[28], p[29]] = [sq_lo, sq_hi, cq_lo, cq_hi];
    // SAFETY: io_uring_setup with a live parameter block of its size,
    // naming memory this process mapped for the ring's whole life.
    let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 8_u32, p.as_mut_ptr()) };
    assert!(fd >= 0, "a NO_MMAP ring: {}", io::Error::last_os_error());
    let fd = i32::try_from(fd).expect("fd");
    let r = URing {
        fd,
        sq: mem,
        cq: mem,
        sqes,
        p,
    };
    (fd, p, r)
}

/// Whether the kernel refuses a ring's descriptor in `SCM_RIGHTS`
/// (`scm_fp_copy`, net/core/scm.c: `EINVAL` for an `io_uring` file): a
/// ring the test made, sent on a socket pair of its own. The errno of the
/// refusal, or 0 when it was sent.
fn ring_sent_errno() -> i32 {
    let (fd, _) = uring_setup(0).expect("a ring");
    let (a, _b) = socketpair();
    let e = if send_fd(a.as_raw_fd(), fd) {
        0
    } else {
        errno()
    };
    // SAFETY: closing the ring this function made.
    unsafe { libc::close(fd) };
    e
}

/// One `io_uring` case under ADMIT: a service (planted `plant`), a root
/// admitted by the operator, its ring reaching it as `via` says. The root's
/// line; what the test reads after the run (the target's bytes, or for
/// [`Via::BlindMessage`] the completion the message posted); the verdict
/// as the evaluator reads the closed journal with no policy, and with an
/// empty one ([`empty_policy`]); and each `K_IO_URING` record's how and
/// `a2`.
fn uring_case(name: &str, via: Via, plant: Option<&str>) -> UringOutcome {
    std::fs::write("/proc/sys/kernel/io_uring_disabled", "0").expect("io_uring on");
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let dir = PathBuf::from(format!("/out/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let target = dir.join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let board = Board::new();
    // A ring made by the test outside every run before the root's fork.
    let (ring, held, pre) = outside_ring(via, &target, &board);
    // SAFETY: the test's only other thread is a ring's polling thread, a
    // kernel thread that holds no lock of this process; the child ends with
    // _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        let code = std::panic::catch_unwind(|| {
            uring_root(via, (&target, &s.config), ring, pre.as_ref(), &board)
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    assert!(
        board.wait(0, Duration::from_secs(60)),
        "{name}: the root never parked"
    );
    let root_fd = pidfd_open(pid);
    let reply = admit_root(&s, &root_fd);
    show(&format!("{name}: ADMIT {reply:?}"));
    let run = match reply {
        Reply::Admitted { run, .. } => run,
        other => panic!("{name}: {other:?}; service: {}", svc.stderr()),
    };
    board.raise(4);
    let mut status = 0;
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
    let line = if board.wait(8, Duration::from_secs(1)) {
        board.line()
    } else {
        format!("no line (wait status {status:#x})")
    };
    // The blind message's completion, read by the test from its own
    // mapping of the ring.
    let message = match (via, pre.as_ref()) {
        (Via::BlindMessage, Some(r)) => posted(r),
        _ => String::new(),
    };
    for fd in held {
        // SAFETY: closing the descriptors this case made.
        unsafe { libc::close(fd) };
    }
    let scan = closed(&s, run);
    let uses: Vec<(u64, u64)> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_IO_URING)
        .map(|e| (e.a1, e.a2))
        .collect();
    let status = playpen::observer::evaluate::Status::read(&s.status.join("status.log"));
    let verdict = playpen::observer::evaluate::evaluate_run(&s.journal_dir(), run, &status, None)
        .render()
        .trim_end()
        .to_owned();
    let judged = playpen::observer::evaluate::evaluate_run(
        &s.journal_dir(),
        run,
        &status,
        Some(&mut empty_policy()),
    )
    .render()
    .trim_end()
    .to_owned();
    let truth = if via == Via::BlindMessage {
        message
    } else {
        String::from_utf8_lossy(&std::fs::read(&target).expect("read the target")).into_owned()
    };
    show(&format!(
        "{name}: the root: {line}; the test read: {truth:?}; K_IO_URING (a1, a2): {uses:?}; verdict: {verdict}; with an empty policy: {judged}"
    ));
    drop(root_fd);
    drop(svc);
    UringOutcome {
        line,
        truth,
        verdict,
        judged,
        uses,
    }
}

/// What one `io_uring` case gave ([`uring_case`]).
struct UringOutcome {
    /// The root's line.
    line: String,
    /// What the test read after the run.
    truth: String,
    /// The verdict with no policy, as an `ADMIT` run has.
    verdict: String,
    /// The verdict with an empty policy: since the independent review's
    /// finding 6 the same as with none, since the journal's `OPEN` says the
    /// run was admitted with no policy.
    judged: String,
    /// Each `K_IO_URING` record's how and `a2`.
    uses: Vec<(u64, u64)>,
}

/// A judge with an empty policy: no place, no address, no cgroup. A
/// journal with no record of an effect reads clean by it.
fn empty_policy() -> playpen::observer::judge::Judge {
    use playpen::observer::judge::{Authorized, Files, Judge, Network};
    let files = Files::bind(&[], |_| Ok(Vec::new())).expect("no place");
    let netns = std::fs::metadata("/proc/self/ns/net")
        .expect("the network namespace")
        .ino();
    let network = Network::new(
        playpen::approval::Approval::new(Vec::new(), None),
        netns,
        None,
    )
    .expect("no address");
    Judge::new(
        Authorized {
            files,
            network,
            cgroups: Vec::new(),
            spend: playpen::observer::judge::Spend::default(),
        },
        0,
    )
}

/// A socket pair of the test's.
fn socketpair() -> (OwnedFd, OwnedFd) {
    let mut fds = [0_i32; 2];
    // SAFETY: socketpair into a two-element array.
    let r = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    };
    assert_eq!(r, 0, "socketpair: {}", io::Error::last_os_error());
    // SAFETY: two new descriptors this process owns.
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}

/// Sends `ADMIT` for the root whose pidfd is `root_fd`, as the operator on
/// its own socket; the reply.
fn admit_root(s: &Setup, root_fd: &OwnedFd) -> Reply {
    let (op_r, op_w) = pipe();
    let sock = s.operator_socket_of(OPERATOR);
    let root_raw = root_fd.as_raw_fd();
    // SAFETY: the test is single-threaded; the child ends with _exit.
    let op = unsafe { libc::fork() };
    assert!(op >= 0, "fork");
    if op == 0 {
        drop(op_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            let stream = UnixStream::connect(&sock).expect("connect");
            // SAFETY: the root's pidfd, inherited across fork.
            let root = unsafe { std::os::fd::BorrowedFd::borrow_raw(root_raw) };
            let line = match admission::request(&stream, "uring", root) {
                Ok(Reply::Admitted { run, slot }) => format!("admitted {run} {slot}"),
                other => format!("not {other:?}"),
            };
            say(&op_w, &line);
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(op_w);
    let line = line_of(&op_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(op, std::ptr::null_mut(), 0) };
    let mut w = line.split(' ');
    match (w.next(), w.next(), w.next()) {
        (Some("admitted"), Some(run), Some(slot)) => Reply::Admitted {
            run: RunId(u64::from_str_radix(run, 16).expect("a run id")),
            slot: slot.parse().expect("a slot"),
        },
        _ => Reply::Refused(line),
    }
}

/// A `K_IO_URING` record's how (`a1`), as the sensor writes it.
const U_MADE: u64 = 1;
const U_SUBMITTED: u64 = 2;
const U_MAPPED: u64 = 3;
const U_REGISTERED: u64 = 4;
const U_HELD: u64 = 5;
const U_MESSAGED: u64 = 6;
const U_UNMAPPED: u64 = 7;

/// The record kinds a root's run must hold for `via`, and a held record's
/// `a2` (mapped 1, in the table 2, an `io_uring` task context 8, which a root
/// has once it made a ring (independent review, finding 1); 0 for none).
/// Every root holds a ring's
/// mapping until it exits or unmaps it, and the teardown of its mappings at
/// its exit is a mapping removed (`unmapped`) too.
const fn uring_want(via: Via) -> (&'static [u64], u64) {
    match via {
        Via::Made => (
            &[U_MADE, U_SUBMITTED, U_MAPPED, U_REGISTERED, U_UNMAPPED],
            0,
        ),
        Via::Before => (&[U_SUBMITTED, U_HELD, U_UNMAPPED], 11),
        Via::Inherited => (&[U_SUBMITTED, U_MAPPED, U_HELD, U_UNMAPPED], 2),
        Via::InheritedSqpoll => (&[U_MAPPED, U_HELD, U_UNMAPPED], 2),
        Via::PremappedSqpoll => (&[U_HELD, U_UNMAPPED], 1),
        Via::BlindMessage => (&[U_HELD, U_MESSAGED, U_UNMAPPED], 3),
        Via::RacedSqpoll => (&[U_UNMAPPED], 0),
        // No hook sees it (review th-3swj09): no record at all.
        Via::NoMmapSqpoll => (&[], 0),
    }
}

/// The verdict's reason for a record of how `u`.
const fn uring_reason(u: u64) -> &'static str {
    match u {
        U_MADE => "unhooked-io-uring-made",
        U_SUBMITTED => "unhooked-io-uring-submitted",
        U_MAPPED => "unhooked-io-uring-mapped",
        U_REGISTERED => "unhooked-io-uring-registered",
        U_HELD => "unhooked-io-uring-held",
        U_MESSAGED => "unhooked-io-uring-messaged",
        U_UNMAPPED => "unhooked-io-uring-unmapped",
        _ => "unknown",
    }
}

/// What is wrong with one case's outcome ([`uring_case`]): the root's line
/// and what the test read must show the effect done; under the plant the
/// run reads clean with no record, else incomplete with exactly the records
/// and reasons [`uring_want`] names.
fn uring_faults(via: Via, planted: bool, got: &UringOutcome) -> Vec<String> {
    let UringOutcome {
        line,
        truth,
        verdict,
        judged,
        uses,
    } = got;
    let mut bad = Vec::new();
    let (want_line, want_truth) = if via == Via::BlindMessage {
        (
            "res=0".to_owned(),
            format!("user_data={MSG_USER_DATA:#x} res={MSG_RES}"),
        )
    } else if via == Via::RacedSqpoll {
        (
            "res=16 unmapped".to_owned(),
            String::from_utf8_lossy(URING_TEXT).into_owned(),
        )
    } else {
        (
            "res=16".to_owned(),
            String::from_utf8_lossy(URING_TEXT).into_owned(),
        )
    };
    if *line != want_line {
        bad.push(format!("the root: {line}"));
    }
    if *truth != want_truth {
        bad.push(format!("the test read {truth:?}, want {want_truth:?}"));
    }
    let vline = verdict
        .lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_default();
    let jline = judged
        .lines()
        .find(|l| l.starts_with("VERDICT "))
        .unwrap_or_default();
    let reasons_of = |l: &str| -> Vec<String> {
        let mut r: Vec<String> = l
            .split(' ')
            .find_map(|w| w.strip_prefix("reasons="))
            .unwrap_or_default()
            .split(',')
            .filter(|w| *w != "-")
            .map(str::to_owned)
            .collect();
        r.sort();
        r
    };
    // With no policy the run is never clean (no-policy); under the plant
    // that is its only reason: it holds no record of an effect or of
    // io_uring, and main before bn-3r89 read the same run clean. Judged by
    // an empty policy it reads the same, since its OPEN says it was admitted
    // with none (the independent review's finding 6): before that it read
    // clean so.
    if planted {
        if !uses.is_empty() {
            bad.push(format!("records under the plant: {uses:?}"));
        }
        for (what, l) in [("with no policy", vline), ("by an empty policy", jline)] {
            if reasons_of(l) != ["no-policy"] || !l.contains("class=incomplete") {
                bad.push(format!("not no-policy alone under the plant, {what}: {l}"));
            }
        }
        return bad;
    }
    let (kinds_want, held_bits) = uring_want(via);
    let mut kinds_want = kinds_want.to_vec();
    kinds_want.sort_unstable();
    let mut kinds: Vec<u64> = uses.iter().map(|u| u.0).collect();
    kinds.sort_unstable();
    kinds.dedup();
    if kinds != kinds_want {
        bad.push(format!("uses {kinds:?}, want {kinds_want:?}"));
    }
    let held: Vec<u64> = uses.iter().filter(|u| u.0 == U_HELD).map(|u| u.1).collect();
    if held_bits != 0 && held != [held_bits] {
        bad.push(format!("held a2 {held:?}, want [{held_bits}]"));
    }
    // Its reasons are those of its io_uring use and no-policy, with no
    // policy and by an empty one alike (finding 6).
    let mut reasons: Vec<String> = kinds_want
        .iter()
        .map(|&u| uring_reason(u).to_owned())
        .collect();
    reasons.push("no-policy".to_owned());
    reasons.sort();
    for (what, l) in [("with no policy", vline), ("by an empty policy", jline)] {
        if !l.contains("class=incomplete") || reasons_of(l) != reasons {
            bad.push(format!("{what} {l}, want reasons {reasons:?}"));
        }
    }
    bad
}

/// bn-3r89: a run admitted with `ADMIT` carries no policy and no playpen
/// seccomp filter, and no `io_uring` read or write reaches a hook of the
/// sensor. Each of six roots uses `io_uring` and does nothing else. Five
/// write 16 bytes to a file through it: through a ring the root makes after
/// its admission (with its target registered); one it made and mapped
/// before; one the test made outside every run before the root's fork,
/// which the root inherits; one the test made so with `SQPOLL`, whose
/// thread, outside every run, submits what the root stores; and one the
/// test made and mapped so with `SQPOLL`, whose descriptor the root closes
/// before its admission and into whose mapping it only stores after it
/// (review th-2bbz2t). The sixth posts a completion into a ring the test
/// made, by `io_uring_register(-1, IORING_REGISTER_SEND_MSG_RING)` with no
/// ring of its own (review th-r7utkz). A ring cannot be passed in: the
/// kernel refuses it in `SCM_RIGHTS` (`EINVAL`, checked here). The test
/// reads the 16 bytes in the file, or the posted completion, after each
/// run. Each run reads incomplete, its journal holding the records of each
/// way the root used `io_uring` and of a ring the root held when admitted
/// (`held`, with whether it was mapped or in its table, and whether the
/// root has an `io_uring` task context): for those and `no-policy`, since a
/// run with no policy never reads clean (review th-3swj09), and judged by
/// an empty policy the same, since its journal says it was admitted with
/// none (the independent review's finding 6). Under the planted sensor
/// that writes no such record (`nouring`), each run has the same effect
/// done, its journal holds no record of it, and only `no-policy` keeps it
/// from clean, which main before bn-3r89 did not add for a run with no
/// record of an effect. A seventh root is not parked
/// (review th-3jtn35): with the service's walk held back 2 s (`uringlate`),
/// it stores into a ring the test mapped before its fork, waits for the 16
/// bytes and unmaps the ring, all before the walk, and reads incomplete for
/// the mapping removed (`unmapped`); with the plant that records no
/// mapping removed (`uringlate-nounmap`) it reads as the `nouring` runs do,
/// the walk finding nothing. An eighth root stores into the queues of an
/// `SQPOLL` ring the test made with `IORING_SETUP_NO_MMAP` in shared
/// anonymous memory (review th-3swj09): the file gets the 16 bytes, no
/// hook records anything, and it reads incomplete for `no-policy` alone.
fn uring_admit_case() {
    let mut failures = Vec::new();
    let refused = ring_sent_errno();
    show(&format!("a ring sent with SCM_RIGHTS: errno {refused}"));
    if refused != libc::EINVAL {
        failures.push(format!(
            "a ring sent with SCM_RIGHTS: errno {refused}, want EINVAL"
        ));
    }
    // Each way with the released sensor and with the plant that records
    // nothing; the race with the walk held back, with the released sensor
    // and with the plant that records no mapping removed.
    let mut runs: Vec<(Via, Option<&str>, bool)> = Vec::new();
    for via in [
        Via::Made,
        Via::Before,
        Via::Inherited,
        Via::InheritedSqpoll,
        Via::PremappedSqpoll,
        Via::BlindMessage,
    ] {
        runs.extend([(via, None, false), (via, Some("nouring"), true)]);
    }
    runs.extend([
        (Via::RacedSqpoll, Some("uringlate"), false),
        (Via::RacedSqpoll, Some("uringlate-nounmap"), true),
        (Via::NoMmapSqpoll, None, false),
    ]);
    for (via, plant, planted) in runs {
        let name = format!(
            "uring-{}{}",
            format!("{via:?}").to_lowercase(),
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let got = uring_case(&name, via, plant);
        let bad = uring_faults(via, planted, &got);
        if !bad.is_empty() {
            failures.push(format!("{name}: {}", bad.join("; ")));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- memory a policy run shares from before its enrollment (bn-3r89) ----

/// The sensor that records no shared writable mapping a policy run held
/// from before its enrollment (`SENSOR_PLANT_NO_SHARED_HELD`): the planted
/// service `noshared`.
static NO_SHARED_HELD_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_shared_held.bpf.o"));

/// The sensor that finds such a mapping by `VM_WRITE` rather than
/// `VM_MAYWRITE` (`SENSOR_PLANT_SHARED_PROT`): the planted service
/// `uringlate-sharedprot`, whose walk is held back as `uringlate`'s.
static SHARED_PROT_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_shared_prot.bpf.o"));

/// A shared writable mapping a policy run held from before its enrollment
/// (`K_SHARED_MEMORY`).
const K_SHARED_MEMORY: u16 = 97;

/// The root of [`uring_enrolled_shared_case`]: forked into its own PID
/// namespace with the memory of the test's `IORING_SETUP_NO_MMAP` ring
/// (`r`) inherited, it becomes the operator and closes the ring's
/// descriptor `ring`. Parked, it says `parked` on `to`, waits for `go` on
/// `from`, stores one write of [`URING_TEXT`] into the ring's queue and
/// waits for its completion in the same memory. Raced, it says `parked`
/// and does not wait: it opens the service's configuration `config` until
/// the guard refuses it (its enrollment), stores and waits as above, then
/// protects the ring's memory `PROT_NONE`, all before the walk the planted
/// services `uringlate` hold back, and lives until `go`, after the walk. It
/// says its line on `to`; pipes are no shared memory, and a policy run's
/// pipe records are not judged.
fn enrolled_nommap_root(
    (ring, r): (i32, Option<&URing>),
    (from, to): (&OwnedFd, &OwnedFd),
    raced: Option<&Path>,
) -> i32 {
    if become_user(OPERATOR, OPERATOR).is_err() {
        return 2;
    }
    // SAFETY: closing the inherited ring's descriptor; its memory stays.
    unsafe { libc::close(ring) };
    say(to, "parked");
    let Some(r) = r else {
        return 6;
    };
    if let Some(config) = raced {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let c = open_c(config.to_str().expect("path"), libc::O_RDONLY);
            if c < 0 {
                if errno() == libc::EPERM {
                    break;
                }
                say(to, &format!("probe errno {}", errno()));
                return 7;
            }
            // SAFETY: closing the descriptor just opened.
            unsafe { libc::close(c) };
            if Instant::now() > end {
                say(to, "never enrolled");
                return 4;
            }
        }
    } else if line_of(from) != "go" {
        return 5;
    }
    r.queue_write(SQPOLL_TARGET_FD, 0, URING_TEXT);
    let mut line = r
        .reap()
        .map_or_else(|| "no completion".to_owned(), |v| format!("res={v}"));
    if raced.is_some() {
        // SAFETY: protecting the two pages of the ring's memory, unused
        // after.
        let p = unsafe { libc::mprotect(r.sq.cast(), 2 * PAGE, libc::PROT_NONE) };
        line.push_str(if p == 0 {
            " protected"
        } else {
            " mprotect failed"
        });
    }
    say(to, &line);
    // Raced, it lives on, the memory protected, until the test has the
    // service's reply, which comes after the walk.
    if raced.is_some() && line_of(from) != "go" {
        return 8;
    }
    0
}

/// One run of [`uring_enrolled_shared_case`] under the planted service
/// `plant`, its root raced or parked: the root's line, the target's bytes
/// as the test reads them, the run's verdict line as the service wrote it,
/// and each `K_IO_URING` and `K_SHARED_MEMORY` record's kind and how.
fn enrolled_nommap(
    name: &str,
    plant: Option<&str>,
    raced: bool,
) -> (String, String, String, Vec<(u16, u64)>) {
    std::fs::write("/proc/sys/kernel/io_uring_disabled", "0").expect("io_uring on");
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let dir = PathBuf::from(format!("/out/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let target = dir.join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    // The board only carries the ring's parameters here, and is unmapped
    // before the fork: the root shares no memory with the test but the
    // ring's.
    let (ring, held, pre) = {
        let board = Board::new();
        outside_ring(Via::NoMmapSqpoll, &target, &board)
    };
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let config = s.config.clone();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            enrolled_nommap_root(
                (ring, pre.as_ref()),
                (&a_r, &b_w),
                raced.then_some(config.as_path()),
            )
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    show(&format!("{name}: ENROLL {reply}"));
    let run = RunId(
        reply
            .strip_prefix("enrolled ")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or_else(|| panic!("{name}: {reply}; service: {}", svc.stderr())),
    );
    say(&a_w, "go");
    let line = line_of(&b_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    for fd in held {
        // SAFETY: closing the descriptors this case made.
        unsafe { libc::close(fd) };
    }
    drop(pre);
    let scan = closed(&s, run);
    let records: Vec<(u16, u64)> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_IO_URING || e.kind == K_SHARED_MEMORY)
        .map(|e| (e.kind, e.a1))
        .collect();
    let verdict = memfd_verdict(&s, run);
    let truth = String::from_utf8_lossy(&std::fs::read(&target).expect("the target")).into_owned();
    show(&format!(
        "{name}: the root: {line}; the test read: {truth:?}; records (kind, a1): {records:?}; verdict: {verdict}"
    ));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    (line, truth, verdict, records)
}

/// bn-3r89, the review's rounds 4 and 5: an operator enrolls a root
/// directly with `ENROLL` and an empty policy, the root having inherited
/// the memory of an `SQPOLL` ring the test made with
/// `IORING_SETUP_NO_MMAP`. After its enrollment the root only stores a
/// write into that memory; the test's polling thread, outside every run,
/// writes the 16 bytes. The policy would refuse the root that shared
/// writable mapping (14.26), so it is recorded, held at the service's walk
/// and unmapped at the root's exit (`K_SHARED_MEMORY`), and the run reads
/// incomplete (`shared-memory-held`, `shared-memory-unmapped`); under the
/// planted sensor that records neither (`noshared`) the same run reads
/// clean. A raced root, not parked, stores, waits for the bytes and
/// protects the memory `PROT_NONE` before the walk, held back 2 s
/// (`uringlate`): it reads the same, since the walk and the removal look
/// at `VM_MAYWRITE`, which `mprotect` keeps; under the sensor that looks
/// at `VM_WRITE` (`uringlate-sharedprot`) it reads clean.
fn uring_enrolled_shared_case() {
    let mut failures = Vec::new();
    for (plant, raced, planted) in [
        (None, false, false),
        (Some("noshared"), false, true),
        (Some("uringlate"), true, false),
        (Some("uringlate-sharedprot"), true, true),
    ] {
        let name = format!(
            "uring-enroll-nommap{}{}",
            if raced { "-raced" } else { "" },
            plant.map_or(String::new(), |p| format!("-{p}"))
        );
        let (line, truth, verdict, records) = enrolled_nommap(&name, plant, raced);
        let mut bad = Vec::new();
        let want_line = if raced { "res=16 protected" } else { "res=16" };
        if line != want_line {
            bad.push(format!("the root: {line}"));
        }
        if truth.as_bytes() != URING_TEXT {
            bad.push(format!("the target: {truth:?}"));
        }
        if records.iter().any(|r| r.0 == K_IO_URING) {
            bad.push(format!("an io_uring record: {records:?}"));
        }
        let mut hows: Vec<u64> = records
            .iter()
            .filter(|r| r.0 == K_SHARED_MEMORY)
            .map(|r| r.1)
            .collect();
        hows.sort_unstable();
        hows.dedup();
        if planted {
            if !hows.is_empty() || !verdict.contains(" class=clean ") {
                bad.push(format!("under the plant: {records:?}; {verdict}"));
            }
        } else if hows != [1, 2]
            || !verdict.contains(" class=incomplete ")
            || !verdict.contains("reasons=shared-memory-held,shared-memory-unmapped")
        {
            bad.push(format!("{records:?}; {verdict}"));
        }
        if !bad.is_empty() {
            failures.push(format!("{name}: {}", bad.join("; ")));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- a root whose memory a process outside it shares (bn-3r89) ----

/// The sensor whose walk never flags a root's memory as shared with a
/// process outside its thread group (`SENSOR_PLANT_MM_SHARED_IGNORED`): the
/// planted service `mmsharedignored`.
static MM_SHARED_IGNORED_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_mm_shared_ignored.bpf.o"));

/// The sensor whose every mark of a task that made another sharing its
/// memory is lost (`SENSOR_TEST_VMSHARE_FAIL`): the planted service
/// `vmsharefail`.
static VMSHARE_FAIL_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_vmshare_fail.bpf.o"));

/// What [`vm_root`] waits for: set once the test has the service's reply.
static VM_ROOT_GO: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// A root that shares the test's memory (`clone` with `CLONE_VM` and not
/// `CLONE_THREAD`, in its own PID namespace): it becomes the operator and
/// waits for [`VM_ROOT_GO`]. Raw system calls only: it shares the test's
/// memory, thread-local storage and allocator.
extern "C" fn vm_root(_: *mut libc::c_void) -> libc::c_int {
    let id = libc::c_long::from(OPERATOR);
    // SAFETY: setresgid and setresuid with integer arguments.
    let ok = unsafe {
        libc::syscall(libc::SYS_setresgid, id, id, id) == 0
            && libc::syscall(libc::SYS_setresuid, id, id, id) == 0
    };
    if !ok {
        return 2;
    }
    while VM_ROOT_GO.load(std::sync::atomic::Ordering::Acquire) == 0 {
        // SAFETY: sched_yield takes no argument.
        unsafe { libc::syscall(libc::SYS_sched_yield) };
    }
    0
}

/// One `ENROLL` of a root that shares the test's memory, under the planted
/// service `plant`: the service's reply.
fn vm_root_enroll(name: &str, plant: Option<&str>) -> String {
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    VM_ROOT_GO.store(0, std::sync::atomic::Ordering::Release);
    let mut stack = vec![0_u8; 256 * 1024];
    let top = stack.as_mut_ptr().wrapping_add(stack.len() - 64);
    // SAFETY: clone of vm_root on its own stack, which lives until the child
    // is reaped below.
    let pid = unsafe {
        libc::clone(
            vm_root,
            top.cast(),
            libc::CLONE_VM | libc::CLONE_NEWPID | libc::SIGCHLD,
            std::ptr::null_mut(),
        )
    };
    assert!(pid > 0, "clone: {}", io::Error::last_os_error());
    // Its credentials are the operator's before the request.
    let end = Instant::now() + Duration::from_secs(10);
    while std::fs::metadata(format!("/proc/{pid}")).map_or(0, |m| m.uid()) != OPERATOR {
        assert!(
            Instant::now() < end,
            "{name}: the root never became the operator"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    VM_ROOT_GO.store(1, std::sync::atomic::Ordering::Release);
    let mut status = 0;
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
    drop(stack);
    show(&format!(
        "{name}: ENROLL {reply}; the root's wait status {status:#x}"
    ));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    reply
}

/// A helper that shares its maker's memory and returns at once.
extern "C" fn vm_helper(_: *mut libc::c_void) -> libc::c_int {
    0
}

/// What a root of [`vm_helper_root_enroll`] makes before it parks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Made {
    /// Nothing.
    Nothing,
    /// A process sharing its memory (`clone` with `CLONE_VM` and not
    /// `CLONE_THREAD`), which exits at once.
    Sharer,
    /// A thread, which exits at once.
    Thread,
}

/// One `ENROLL` of a root that, before it parks, made what `made` says
/// (gone already), under the planted service `plant`: the service's reply.
/// With `test_thread` the test makes and joins a thread of its own once the
/// service is ready, before the root's fork.
fn vm_helper_root_enroll(name: &str, plant: Option<&str>, made: Made, test_thread: bool) -> String {
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    if test_thread {
        std::thread::spawn(|| ()).join().expect("the test's thread");
    }
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            let gone = match made {
                Made::Nothing => true,
                Made::Thread => std::thread::spawn(|| ()).join().is_ok(),
                Made::Sharer => {
                    let mut stack = vec![0_u8; 64 * 1024];
                    let top = stack.as_mut_ptr().wrapping_add(stack.len() - 64);
                    // SAFETY: clone of vm_helper on its own stack, reaped below.
                    let h = unsafe {
                        libc::clone(
                            vm_helper,
                            top.cast(),
                            libc::CLONE_VM | libc::SIGCHLD,
                            std::ptr::null_mut(),
                        )
                    };
                    let mut st = 0;
                    // SAFETY: reaping our own child.
                    let reaped = h > 0 && unsafe { libc::waitpid(h, &raw mut st, 0) } == h;
                    drop(stack);
                    reaped
                }
            };
            say(&b_w, if gone { "parked" } else { "no helper" });
            i32::from(line_of(&a_r) != "go")
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    say(&a_w, "go");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    show(&format!("{name}: ENROLL {reply}"));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    reply
}

/// bn-3r89, the review's round 6 (th-2k8y74): a root whose memory a process
/// outside its thread group shares (`CLONE_VM`, here the test's own) is
/// refused by `ENROLL` (`root mm-shared`), as a root with a second thread
/// is: that process can store into the run's memory and remove its
/// mappings as no run task, so a ring's queues in it act for the run
/// unseen. Under the planted sensor whose walk never flags it
/// (`mmsharedignored`) the same root is enrolled. A root that made such a
/// process or a thread, which exited before the first check, is enrolled:
/// it cannot act after the enrollment. Rounds 7 and 8 refused it, by a
/// mark the sensor set on every task on the host that made one; the
/// independent review (findings 3 and 4) found that mark's cost and its
/// host-wide loss, and the mark now watches only a root from its first
/// check (`mm_between_case`). A root whose watch entry the walk cannot make
/// (`vmsharefail`) is refused `mm-mark-lost`, its own reason, also after
/// the test made a thread of its own.
fn mm_shared_root_refused_case() {
    let refused = vm_root_enroll("mm-shared", None);
    let planted = vm_root_enroll("mm-shared-ignored", Some("mmsharedignored"));
    let made = vm_helper_root_enroll("mm-made", None, Made::Sharer, false);
    let thread = vm_helper_root_enroll("mm-thread", None, Made::Thread, false);
    let plain = vm_helper_root_enroll("mm-plain", None, Made::Nothing, true);
    let lost = vm_helper_root_enroll("mm-lost", Some("vmsharefail"), Made::Nothing, true);
    assert!(refused.contains("mm-shared"), "the service: {refused}");
    assert!(planted.starts_with("enrolled "), "the plant: {planted}");
    assert!(
        made.starts_with("enrolled "),
        "a helper made and gone: {made}"
    );
    assert!(
        thread.starts_with("enrolled "),
        "a thread made and gone: {thread}"
    );
    assert!(plain.starts_with("enrolled "), "a plain root: {plain}");
    assert!(lost.contains("mm-mark-lost"), "a watch entry lost: {lost}");
}

// ---- the independent review of bn-3r89 ----

/// The sensor that marks no watched root for a task it makes sharing its
/// memory (`SENSOR_PLANT_NO_VM_WATCH`): the planted service
/// `mmlate-nowatch`.
static NO_VM_WATCH_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_vm_watch.bpf.o"));

/// The sensor whose walk does not look at a root's `io_uring` task context
/// (`SENSOR_PLANT_NO_URING_TASK`): the planted service `nouringtask`.
static NO_URING_TASK_OBJECT: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sensor_no_uring_task.bpf.o"));

/// How long the planted services `mmlate` hold an admission between the
/// root's two checks of its memory.
const MM_CHECK_LATE: Duration = Duration::from_secs(3);

/// When the root of [`mm_between_one`] makes its task: this long after the
/// test sends the request, well after the first check and well before the
/// second.
const MM_MAKE_AT: Duration = Duration::from_millis(500);

/// One `ENROLL`, under the planted service `plant`, of a root that is not
/// parked: once the request is sent and [`MM_MAKE_AT`] has passed, it makes
/// what `made` says, which exits at once, between the service's two checks.
/// The service's reply, and the root's line.
fn mm_between_one(name: &str, plant: &str, made: Made) -> (String, String) {
    let s = Setup::new(name);
    let svc = start_as(&s, false, Some(plant));
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            say(&b_w, "parked");
            if line_of(&a_r) != "make" {
                return 3;
            }
            let gone = match made {
                Made::Nothing => true,
                Made::Thread => std::thread::spawn(|| ()).join().is_ok(),
                Made::Sharer => {
                    let mut stack = vec![0_u8; 64 * 1024];
                    let top = stack.as_mut_ptr().wrapping_add(stack.len() - 64);
                    // SAFETY: clone of vm_helper on its own stack, reaped below.
                    let h = unsafe {
                        libc::clone(
                            vm_helper,
                            top.cast(),
                            libc::CLONE_VM | libc::SIGCHLD,
                            std::ptr::null_mut(),
                        )
                    };
                    let mut st = 0;
                    // SAFETY: reaping our own child.
                    let reaped = h > 0 && unsafe { libc::waitpid(h, &raw mut st, 0) } == h;
                    drop(stack);
                    reaped
                }
            };
            say(&b_w, if gone { "made" } else { "no helper" });
            i32::from(line_of(&a_r) != "go")
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(MM_MAKE_AT);
            say(&a_w, "make");
        });
        enroll_root(&s, &root_fd, &cg)
    });
    let line = line_of(&b_r);
    say(&a_w, "go");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    show(&format!("{name}: the root {line}; ENROLL {reply}"));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    (reply, line)
}

/// bn-3r89, the independent review's findings 3 and 4: the sensor marks a
/// root for a task it makes sharing its memory only once the service's
/// first check watches it. A root that is not parked makes a process
/// sharing its memory (`CLONE_VM`), or a thread, between the two checks
/// (the service waits [`MM_CHECK_LATE`] between them, `mmlate`); the task
/// exits before the second check, where no count sees it, and would act
/// after the enrollment with no origin had it lived on. Each is refused
/// `mm-shared`. Under the sensor that marks no watched root
/// (`mmlate-nowatch`) each is enrolled. A root that makes nothing is
/// enrolled under `mmlate`: the wait alone refuses nothing.
fn mm_between_case() {
    let mut failures = Vec::new();
    for (name, plant, made, want_refused) in [
        ("mm-between-sharer", "mmlate", Made::Sharer, true),
        ("mm-between-thread", "mmlate", Made::Thread, true),
        ("mm-between-nothing", "mmlate", Made::Nothing, false),
        (
            "mm-between-sharer-nowatch",
            "mmlate-nowatch",
            Made::Sharer,
            false,
        ),
        (
            "mm-between-thread-nowatch",
            "mmlate-nowatch",
            Made::Thread,
            false,
        ),
    ] {
        let (reply, line) = mm_between_one(name, plant, made);
        if line != "made" {
            failures.push(format!("{name}: the root said {line}"));
        }
        let ok = if want_refused {
            reply.contains("mm-shared")
        } else {
            reply.starts_with("enrolled ")
        };
        if !ok {
            failures.push(format!("{name}: ENROLL {reply}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

// ---- review fr1 of bn-3r89: a thread made before the watch ----

/// The sensor whose walk does not flag a root with a second thread
/// (`SENSOR_PLANT_WALK_THREADS_IGNORED`): the planted service
/// `shapelate-nothreads`.
static WALK_THREADS_IGNORED_OBJECT: &[u8] = include_bytes!(concat!(
    env!("OUT_DIR"),
    "/sensor_walk_threads_ignored.bpf.o"
));

/// How long the planted services `shapelate` hold an admission between its
/// check of the root's threads in `/proc` and its first walk.
const SHAPE_CHECK_LATE: Duration = Duration::from_millis(1500);

/// How long the planted services `shapelate` hold an admission between the
/// root's enrollment and the second check.
const ALONE_CHECK_LATE: Duration = Duration::from_millis(2500);

/// When the root of [`mm_window_one`] writes, or its thread does: this long
/// after the root makes the thread ([`MM_MAKE_AT`] after the request), so
/// after the enrollment (about [`SHAPE_CHECK_LATE`] after the request) and
/// before the second check ([`ALONE_CHECK_LATE`] after that).
const MM_WINDOW_WRITE_AFTER: Duration = Duration::from_millis(2000);

/// One `ENROLL` with an empty policy, under the planted service `plant`, of
/// a root that is not parked and holds a file the policy refuses. Once the
/// request is sent and [`MM_MAKE_AT`] has passed (after the service's check
/// of its threads, before its first walk), the root, with `thread`, makes a
/// thread that writes 16 bytes to the file [`MM_WINDOW_WRITE_AFTER`] later
/// and exits, and joins it; without, the root writes them itself once the
/// test has the reply. The service's reply, the root's line, the file's
/// bytes, and the run's verdict when it was enrolled.
fn mm_window_one(name: &str, plant: &str, thread: bool) -> (String, String, String, String) {
    let s = Setup::new(name);
    let svc = start_as(&s, false, Some(plant));
    let dir = PathBuf::from(format!("/out/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let target = dir.join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            become_user(OPERATOR, OPERATOR).expect("become");
            let fd = open_c(target.to_str().expect("path"), libc::O_WRONLY);
            if fd < 0 {
                say(&b_w, &format!("open errno {}", errno()));
                return 2;
            }
            say(&b_w, "parked");
            if line_of(&a_r) != "make" {
                return 3;
            }
            // SAFETY: pwrite of a static buffer to the descriptor opened
            // above.
            let write = move || unsafe {
                libc::pwrite(fd, URING_TEXT.as_ptr().cast(), URING_TEXT.len(), 0)
            };
            // The root makes no recorded call until the test's go, which
            // follows the reply: one made while it is enrolled and not yet
            // registered would leave its run a sequence hole.
            let by_thread = thread.then(|| {
                std::thread::spawn(move || {
                    std::thread::sleep(MM_WINDOW_WRITE_AFTER);
                    write()
                })
                .join()
                .unwrap_or(-9)
            });
            if line_of(&a_r) != "go" {
                return 4;
            }
            let w = by_thread.unwrap_or_else(write);
            say(&b_w, &format!("wrote {w}"));
            0
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    assert_eq!(line_of(&b_r), "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = std::thread::scope(|sc| {
        sc.spawn(|| {
            std::thread::sleep(MM_MAKE_AT);
            say(&a_w, "make");
        });
        enroll_root(&s, &root_fd, &cg)
    });
    say(&a_w, "go");
    let line = line_of(&b_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let verdict = reply
        .strip_prefix("enrolled ")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .map_or_else(String::new, |r| memfd_verdict(&s, RunId(r)));
    let truth = String::from_utf8_lossy(&std::fs::read(&target).expect("the target")).into_owned();
    show(&format!(
        "{name}: ENROLL {reply}; the root {line}; the test read {truth:?}; verdict: {verdict}"
    ));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    (reply, line, truth, verdict)
}

/// Review fr1 of bn-3r89, finding N1: a thread the root makes after the
/// service's check of its threads in `/proc` and before the first walk
/// (which starts the watch) is counted in the root's memory users and its
/// threads alike, and its `task_newtask` ran before the watch, so it is
/// marked by nothing; made before the enrollment, it has no origin. The
/// planted service `shapelate` holds [`SHAPE_CHECK_LATE`] between the check
/// and the walk, and [`ALONE_CHECK_LATE`] between the enrollment and the
/// second check. The root's thread, made in the first hold, writes a file
/// the empty policy refuses after the enrollment and exits before the
/// second check.
///
/// - The walk flags a root with a second thread: refused `mm-shared`.
/// - Under the sensor that does not (`shapelate-nothreads`), the root is
///   enrolled, the file holds the bytes, and the run reads clean: the false
///   clean the review ran.
/// - The root that writes the same bytes itself, with no thread, under
///   `shapelate`: enrolled, and violated (the holds alone refuse nothing,
///   and the write is the policy's to refuse).
fn mm_window_case() {
    let (refused, line, _, _) = mm_window_one("mm-window-thread", "shapelate", true);
    assert!(refused.contains("mm-shared"), "the service: {refused}");
    assert_eq!(line, "wrote 16", "the thread's write");
    let (planted, line, truth, verdict) =
        mm_window_one("mm-window-thread-nothreads", "shapelate-nothreads", true);
    assert!(planted.starts_with("enrolled "), "the plant: {planted}");
    assert_eq!(line, "wrote 16", "the plant: the thread's write");
    assert_eq!(truth.as_bytes(), URING_TEXT, "the plant: the file");
    assert!(
        verdict.contains(" class=clean "),
        "the plant: the false clean: {verdict}"
    );
    let (root, line, truth, verdict) = mm_window_one("mm-window-root", "shapelate", false);
    assert!(root.starts_with("enrolled "), "the root alone: {root}");
    assert_eq!(line, "wrote 16", "the root's write");
    assert_eq!(truth.as_bytes(), URING_TEXT, "the root alone: the file");
    assert!(
        verdict.contains(" class=violated "),
        "the root alone: {verdict}"
    );
}

/// `IORING_REGISTER_RING_FDS`.
const IORING_REGISTER_RING_FDS: u32 = 20;

/// `IORING_OP_READ`.
const IORING_OP_READ: u8 = 22;

/// `IOSQE_IO_LINK`.
const IOSQE_IO_LINK: u8 = 4;

/// How the request [`uring_pending_one`]'s root queued is set off, and
/// what its root holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pending {
    /// The test writes the byte the armed read waits for.
    Test,
    /// The run writes it itself, after its enrollment.
    Run,
    /// The run writes it, and its root registered the ring
    /// (`IORING_REGISTER_RING_FDS`) before it closed the ring's descriptor:
    /// a ring held in no descriptor table.
    Registered,
}

/// One SQE: `op` on `fd` with `flags`, `addr` and `len`, offset 0 (from the
/// independent review's case).
fn pending_sqe(r: &URing, op: u8, flags: u8, fd: i32, addr: u64, len: u32) {
    // SAFETY: the rings are mapped; indices are masked.
    unsafe {
        let tail = &*uat::<std::sync::atomic::AtomicU32>(r.sq, r.p[11]);
        let t = tail.load(std::sync::atomic::Ordering::Acquire);
        let idx = t & *uat::<u32>(r.sq, r.p[12]);
        let sqe = r.sqes.wrapping_add(idx as usize * 64);
        std::ptr::write_bytes(sqe, 0, 64);
        *sqe = op;
        *sqe.add(1) = flags;
        *uat::<i32>(sqe, 4) = fd;
        *uat::<u64>(sqe, 8) = 0;
        *uat::<u64>(sqe, 16) = addr;
        *uat::<u32>(sqe, 24) = len;
        *uat::<u32>(r.sq, r.p[16] + idx * 4) = idx;
        tail.store(t + 1, std::sync::atomic::Ordering::Release);
    }
}

/// What one run of [`uring_pending_one`] gave.
struct PendingOutcome {
    /// The root's lines.
    line: String,
    /// What the test read in the target after the run.
    truth: String,
    /// The service's verdict line.
    verdict: String,
    /// Each held `K_IO_URING` record's `a2`.
    held: Vec<u64>,
}

/// The root of [`uring_pending_one`]: it opens `target`, queues on `r` a
/// read of the pipe `pr` linked to a write of the target and submits both,
/// registers the ring with [`Pending::Registered`], unmaps the ring and
/// closes its descriptor and `pr`, says `parked`, and after `go` writes the
/// pipe `pw` itself unless [`Pending::Test`]; then says `triggered` and
/// waits for `end`.
fn pending_root(
    target: &Path,
    how: Pending,
    r: &URing,
    (pr, pw): (i32, i32),
    (a_r, b_w): (&OwnedFd, &OwnedFd),
) -> i32 {
    if become_user(OPERATOR, OPERATOR).is_err() {
        return 2;
    }
    let t = open_c(target.to_str().expect("path"), libc::O_WRONLY);
    if t < 0 {
        say(b_w, &format!("open errno {}", errno()));
        return 3;
    }
    let buf: &'static mut [u8; 8] = Box::leak(Box::new([0_u8; 8]));
    pending_sqe(
        r,
        IORING_OP_READ,
        IOSQE_IO_LINK,
        pr,
        buf.as_mut_ptr() as u64,
        1,
    );
    pending_sqe(r, IORING_OP_WRITE, 0, t, URING_TEXT.as_ptr() as u64, 16);
    let n = enter(r.fd, 2, 0, 0);
    if n != 2 {
        say(b_w, &format!("enter {n} errno {}", errno()));
        return 4;
    }
    if how == Pending::Registered {
        // struct io_uring_rsrc_update: offset (any free slot), resv,
        // data (the ring's descriptor).
        let mut up = [u32::MAX, 0, u32::try_from(r.fd).expect("fd"), 0];
        // SAFETY: io_uring_register of one update this process owns.
        let n = unsafe {
            libc::syscall(
                libc::SYS_io_uring_register,
                r.fd,
                IORING_REGISTER_RING_FDS,
                up.as_mut_ptr(),
                1_u32,
            )
        };
        if n != 1 {
            say(b_w, &format!("register ring {n} errno {}", errno()));
            return 7;
        }
    }
    for (m, len) in [r.sq, r.cq, r.sqes].into_iter().zip(r.lens()) {
        // SAFETY: the inherited mappings of the ring.
        unsafe { libc::munmap(m.cast(), len) };
    }
    // SAFETY: closing the inherited ring and the pipe's read end.
    unsafe {
        libc::close(r.fd);
        libc::close(pr);
    }
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    say(
        b_w,
        if maps.contains("io_uring") {
            "still mapped"
        } else {
            "parked"
        },
    );
    if line_of(a_r) != "go" {
        return 5;
    }
    if how != Pending::Test {
        // The run's own pipe write: the armed read completes by task
        // work in this task, and the linked write runs here.
        // SAFETY: one byte into the pipe this child kept.
        unsafe { libc::write(pw, b"x".as_ptr().cast(), 1) };
        std::thread::sleep(Duration::from_millis(500));
    }
    say(b_w, "triggered");
    i32::from(line_of(a_r) != "end")
}

/// One direct `ENROLL`, with an empty policy, under the planted service
/// `plant`, of a root that queued a pipe read linked to a write of a file
/// its policy refuses, then unmapped and closed its ring (independent
/// review of bn-3r89, finding 1, whose case this is).
fn uring_pending_one(name: &str, how: Pending, plant: Option<&str>) -> PendingOutcome {
    std::fs::write("/proc/sys/kernel/io_uring_disabled", "0").expect("io_uring on");
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let dir = PathBuf::from(format!("/out/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let target = dir.join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let (fd, params) = uring_setup(0).expect("the ring");
    let ring = URing::map(fd, params).expect("map the ring");
    let (pr, pw) = pipe();
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| {
            pending_root(
                &target,
                how,
                &ring,
                (pr.as_raw_fd(), pw.as_raw_fd()),
                (&a_r, &b_w),
            )
        })
        .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    drop(pr);
    let parked = line_of(&b_r);
    assert_eq!(parked, "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    let run = RunId(
        reply
            .strip_prefix("enrolled ")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or_else(|| panic!("{name}: {reply}; service: {}", svc.stderr())),
    );
    if how == Pending::Test {
        // SAFETY: one byte into the test's pipe.
        unsafe { libc::write(pw.as_raw_fd(), b"x".as_ptr().cast(), 1) };
    }
    say(&a_w, "go");
    let line = line_of(&b_r);
    let end = Instant::now() + Duration::from_secs(10);
    while std::fs::read(&target).map_or(0, |b| b.len()) < 16 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    say(&a_w, "end");
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let scan = closed(&s, run);
    let held: Vec<u64> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .filter_map(|r| SensorRecord::decode(&r.payload).ok())
        .filter(|e| e.kind == K_IO_URING && e.a1 == U_HELD)
        .map(|e| e.a2)
        .collect();
    let verdict = memfd_verdict(&s, run);
    let truth = String::from_utf8_lossy(&std::fs::read(&target).expect("the target")).into_owned();
    show(&format!(
        "{name}: the root {line}; the test read {truth:?}; held a2 {held:?}; verdict: {verdict}"
    ));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(ring);
    // SAFETY: the test's ring descriptor.
    unsafe { libc::close(fd) };
    drop(svc);
    drop(pw);
    PendingOutcome {
        line,
        truth,
        verdict,
        held,
    }
}

/// bn-3r89, the independent review's finding 1 (BLOCK): a root an operator
/// enrolls directly with `ENROLL` and an empty policy queued, before its
/// enrollment, an `io_uring` read of a pipe linked to a write of a file its
/// policy refuses, then unmapped its ring and closed the ring's descriptor:
/// it holds no ring in its table or its mappings. Once a byte reaches the
/// pipe (from the test, or the run's own write), the read completes by
/// task work in the root and the linked write runs there, after the
/// enrollment, with no call of the run's. A third root also registered the
/// ring (`IORING_REGISTER_RING_FDS`) before closing its descriptor. Each
/// run reads incomplete, `unhooked-io-uring-held` and no other reason, its
/// held record's `a2` saying the `io_uring` task context (8). Under the
/// sensor whose walk does not look at the context (`nouringtask`) each has
/// the same 16 bytes written and reads clean, as the review found.
fn uring_pending_case() {
    let mut failures = Vec::new();
    let text = String::from_utf8_lossy(URING_TEXT).into_owned();
    for how in [Pending::Test, Pending::Run, Pending::Registered] {
        for plant in [None, Some("nouringtask")] {
            let name = format!(
                "uring-pending-{}{}",
                format!("{how:?}").to_lowercase(),
                plant.map_or(String::new(), |p| format!("-{p}"))
            );
            let got = uring_pending_one(&name, how, plant);
            let mut bad = Vec::new();
            if got.line != "triggered" {
                bad.push(format!("the root: {}", got.line));
            }
            if got.truth != text {
                bad.push(format!("the test read {:?}", got.truth));
            }
            if plant.is_some() {
                if !got.verdict.contains(" class=clean ") {
                    bad.push(format!("not clean under the plant: {}", got.verdict));
                }
            } else {
                if !got.verdict.contains(" class=incomplete ")
                    || !got.verdict.ends_with(" reasons=unhooked-io-uring-held")
                {
                    bad.push(format!("verdict {}", got.verdict));
                }
                if got.held.len() != 1 || got.held[0] & 8 == 0 {
                    bad.push(format!("held a2 {:?}", got.held));
                }
            }
            if !bad.is_empty() {
                failures.push(format!("{name}: {}", bad.join("; ")));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// The root of [`aio_one`]: it holds the target open for writing (opened
/// before its enrollment), parks, and after `go` writes 16 bytes to it by
/// kernel AIO (`io_setup`, `io_submit` `IOCB_CMD_PWRITE`, `io_getevents`)
/// or, the control, by `pwrite`; with `before`, its AIO context is made
/// before the enrollment and its ring unmapped then (from the independent
/// review's case).
fn aio_root(target: &Path, aio: bool, before: bool, (from, to): (&OwnedFd, &OwnedFd)) -> i32 {
    if become_user(OPERATOR, OPERATOR).is_err() {
        return 2;
    }
    let fd = open_c(target.to_str().expect("path"), libc::O_WRONLY);
    if fd < 0 {
        say(to, &format!("open errno {}", errno()));
        return 3;
    }
    let mut ctx: u64 = 0;
    let mut pre = 0_i64;
    if before {
        // SAFETY: io_setup into a local context.
        pre = unsafe { libc::syscall(libc::SYS_io_setup, 1_i64, &raw mut ctx) };
        // The context lives on in the memory's table once its ring is
        // unmapped.
        if pre == 0 {
            pre = unmap_aio_ring(ctx);
        }
    }
    say(to, "parked");
    if line_of(from) != "go" {
        return 4;
    }
    let buf = *b"enrolledaio16byt";
    let line = if aio {
        let r = if before {
            pre
        } else {
            // SAFETY: io_setup into a local context.
            unsafe { libc::syscall(libc::SYS_io_setup, 1_i64, &raw mut ctx) }
        };
        if r != 0 {
            format!("io_setup {r} errno {}", errno())
        } else {
            // struct iocb (linux/aio_abi.h), 64 bytes, little endian:
            // aio_data; aio_key and aio_rw_flags; aio_lio_opcode
            // (IOCB_CMD_PWRITE, 1), aio_reqprio and aio_fildes; aio_buf;
            // aio_nbytes; aio_offset.
            let mut iocb = [0_u64; 8];
            iocb[0] = 0x5157;
            iocb[2] = 1 | (u64::try_from(fd).expect("fd") << 32);
            iocb[3] = buf.as_ptr() as u64;
            iocb[4] = 16;
            let mut list = [iocb.as_mut_ptr()];
            // SAFETY: io_submit of one iocb that lives until its event.
            let n = unsafe { libc::syscall(libc::SYS_io_submit, ctx, 1_i64, list.as_mut_ptr()) };
            if n == 1 {
                let mut ev = [0_i64; 4];
                // SAFETY: io_getevents into one local event.
                let g = unsafe {
                    libc::syscall(
                        libc::SYS_io_getevents,
                        ctx,
                        1_i64,
                        1_i64,
                        ev.as_mut_ptr(),
                        std::ptr::null_mut::<libc::c_void>(),
                    )
                };
                // SAFETY: io_destroy of the context made above.
                unsafe { libc::syscall(libc::SYS_io_destroy, ctx) };
                if g == 1 {
                    format!("aio res={}", ev[2])
                } else {
                    format!("io_getevents {g} errno {}", errno())
                }
            } else {
                format!("io_submit {n} errno {}", errno())
            }
        }
    } else {
        // SAFETY: pwrite of a local buffer.
        let w = unsafe { libc::pwrite(fd, buf.as_ptr().cast(), 16, 0) };
        format!("pwrite res={w}")
    };
    say(to, &line);
    0
}

/// Unmaps the ring of the AIO context `ctx` (the mapping at its address):
/// 0, -2 when `munmap` fails, -3 when there is no such mapping.
fn unmap_aio_ring(ctx: u64) -> i64 {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let key = format!("{ctx:x}-");
    maps.lines().find(|l| l.starts_with(&key)).map_or(-3, |l| {
        let range = l.split(' ').next().unwrap_or_default();
        let (from, to) = range.split_once('-').unwrap_or(("0", "0"));
        let from = usize::from_str_radix(from, 16).unwrap_or(0);
        let to = usize::from_str_radix(to, 16).unwrap_or(0);
        // SAFETY: unmapping the AIO ring's own mapping.
        let u = unsafe { libc::munmap(from as *mut libc::c_void, to - from) };
        if u == 0 { 0 } else { -2 }
    })
}

/// One direct `ENROLL` with an empty policy, under the planted service
/// `plant`, of a root that writes a file its policy refuses by kernel AIO
/// or by `pwrite`: the root's line, the target's content, the service's
/// verdict line.
fn aio_one(name: &str, aio: bool, before: bool, plant: Option<&str>) -> (String, String, String) {
    let s = Setup::new(name);
    let svc = start_as(&s, false, plant);
    let dir = PathBuf::from(format!("/out/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let target = dir.join("target");
    std::fs::write(&target, b"").expect("the target");
    chown(target.to_str().expect("path"), OPERATOR, OPERATOR);
    let cg = format!("/sys/fs/cgroup/obs-{name}");
    operator_cgroup(&cg);
    let (a_r, a_w) = pipe();
    let (b_r, b_w) = pipe();
    let pid = fork_into(true);
    if pid == 0 {
        drop(a_w);
        drop(b_r);
        let code = std::panic::catch_unwind(|| aio_root(&target, aio, before, (&a_r, &b_w)))
            .unwrap_or(101);
        // SAFETY: ends the child without the parent's destructors.
        unsafe { libc::_exit(code) };
    }
    drop(a_r);
    drop(b_w);
    let parked = line_of(&b_r);
    assert_eq!(parked, "parked", "{name}");
    std::fs::write(format!("{cg}/cgroup.procs"), pid.to_string()).expect("move the root");
    let root_fd = pidfd_open(pid);
    let reply = enroll_root(&s, &root_fd, &cg);
    let run = RunId(
        reply
            .strip_prefix("enrolled ")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .unwrap_or_else(|| panic!("{name}: {reply}; service: {}", svc.stderr())),
    );
    say(&a_w, "go");
    let line = line_of(&b_r);
    // SAFETY: reaping our own child.
    unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    let verdict = memfd_verdict(&s, run);
    let truth = String::from_utf8_lossy(&std::fs::read(&target).expect("the target")).into_owned();
    show(&format!(
        "{name}: the root {line}; the test read {truth:?}; verdict: {verdict}"
    ));
    drop(root_fd);
    let _ = std::fs::remove_dir(&cg);
    drop(svc);
    (line, truth, verdict)
}

/// bn-3r89, the independent review's finding 2: a root an operator enrolls
/// directly with `ENROLL` and an empty policy has no playpen seccomp
/// filter, and its policy refuses neither `io_setup` nor `io_submit`; no
/// hook sees a kernel AIO write. The control writes the out-of-policy
/// target by `pwrite` and reads violated. The AIO root writes the same 16
/// bytes and reads incomplete for one reason, `shared-memory-unmapped`:
/// the teardown of the AIO ring's own shared mapping, the only record its
/// use leaves (plan 14.32 says so). Under the sensor that records no such
/// mapping (`noshared`) the same run reads clean: the coverage rests on that
/// record alone, which bn-205o is to replace by one that names the write.
/// A context made before the enrollment with its ring unmapped then cannot
/// submit (`EINVAL`), and nothing is written.
fn aio_enrolled_case() {
    let mut failures = Vec::new();
    let text = "enrolledaio16byt";
    let (cl, ct, cv) = aio_one("aio-pwrite", false, false, None);
    if cl != "pwrite res=16" || ct != text || !cv.contains(" class=violated ") {
        failures.push(format!("control: {cl}; {ct:?}; {cv}"));
    }
    let (al, at, av) = aio_one("aio-after", true, false, None);
    if al != "aio res=16"
        || at != text
        || !av.contains(" class=incomplete ")
        || !av.ends_with(" reasons=shared-memory-unmapped")
    {
        failures.push(format!("aio: {al}; {at:?}; {av}"));
    }
    let (pl, pt, pv) = aio_one("aio-after-noshared", true, false, Some("noshared"));
    if pl != "aio res=16" || pt != text || !pv.contains(" class=clean ") {
        failures.push(format!("aio under noshared: {pl}; {pt:?}; {pv}"));
    }
    let (bl, bt, bv) = aio_one("aio-before", true, true, None);
    if !bl.starts_with("io_submit -1 errno 22") || !bt.is_empty() {
        failures.push(format!("aio set up before: {bl}; {bt:?}; {bv}"));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
