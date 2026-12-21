//! The summary playpen prints on exit and writes with `--report`.

use std::fmt::Write as _;

use serde::Serialize;

use crate::dns_stub::{self, Lookups};
use crate::ruleset::{DropSummary, DroppedDest};
use crate::tripwire::{OnDropReport, ShareableOnDrop};

/// What happened, in one word. Stable field values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The command ran; `exit_code` or `signal` says how it ended.
    Ran,
    /// playpen refused by policy (bad or empty approval, time past);
    /// nothing was run. Exit status 2.
    Refused,
    /// The sandbox could not be built; nothing was run. Exit status 1.
    NotStarted,
    /// Supervision failed, and execution may have occurred. Exit status 1.
    Error,
}

/// Evidence available to a caller deciding whether a retry is safe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupEvidence {
    /// Refused before release, or the child explicitly reported a pre-exec error.
    NotStarted,
    /// The close-on-exec handshake completed and a normal child exit was observed.
    ExecAndExit,
    /// The available observations cannot establish whether user code executed.
    Unknown,
}

/// Result of the optional counted-drop assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DropAssertion {
    Pass,
    Violated,
    Unknown,
}

/// What confined a native run, as the launcher set it up (bn-1ze).
///
/// It is what playpen did, not what anything outside saw: under `native`,
/// `observation` is `"self diagnostics"` and `effect_coverage`
/// `"not_assessed"`. Under `observed-native` the installed service's
/// account is in `observer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeReport {
    /// `"native"` or `"observed-native"`.
    pub profile: &'static str,
    /// `"self diagnostics"`: playpen reports its own setup; or
    /// `"protected host observer"` under `observed-native`.
    pub observation: &'static str,
    /// `"not_assessed"`: no independent check of the command's effects;
    /// under `observed-native`, the observer's coverage.
    pub effect_coverage: &'static str,
    /// `"subordinate"` or `"caller"` (`--identity`), once the command's
    /// stage reported its IDs.
    pub identity: Option<&'static str>,
    /// The command's user ID on the host, as its stage reported it after
    /// its privilege drop was verified.
    pub host_uid: Option<u32>,
    /// The command's group ID on the host, likewise.
    pub host_gid: Option<u32>,
    /// Why the IDs are missing: the stage did not report them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity_error: Option<String>,
    /// The private root.
    pub root: NativeRoot,
    /// The Landlock rules installed before the command.
    pub landlock: NativeLandlock,
    /// The system call filter installed before the command.
    pub seccomp: NativeSeccomp,
    /// With `--workspace-copy`, from the removal's outcome: `"copy,
    /// discarded"`, or that the copy was left on the host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<&'static str>,
    /// The ceilings the command reached: `"memory"`, `"tasks"`; null when
    /// the counters could not be read.
    pub limits_reached: Option<Vec<&'static str>>,
    /// Why `limits_reached` is null.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits_error: Option<String>,
    /// Under `--profile observed-native`: what the installed observer
    /// service saw and judged (bn-1szh). Absent under `native`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observer: Option<ObserverReport>,
}

/// The installed observer's account of an `observed-native` run (plan
/// 14.17; bn-1szh).
///
/// The verdict and coverage are those the service wrote
/// from the run's journal, but for one thing the launcher saw itself: an
/// object granted by its identity whose name changed during the run makes
/// a `clean` verdict `incomplete`, with the reason `held-object-renamed`
/// (bn-3ckf).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObserverReport {
    /// The service's run id.
    pub run: String,
    /// The sensor's epoch at enrollment.
    pub epoch: String,
    /// The SHA-256 of the policy the run was judged against.
    pub policy_digest: String,
    /// `clean`, `violated` or `incomplete`; null when no verdict came.
    pub verdict: Option<String>,
    /// `qualified_scope` for a complete journal, `incomplete`, or
    /// `not_assessed` when no verdict came.
    pub coverage: &'static str,
    /// Why coverage is incomplete, as the service named it.
    pub reasons: Vec<String>,
    /// The violations the service found.
    pub findings: u64,
    /// The service's response to the run's first violation, step by step
    /// with each step's status (`requested`, `confirmed`, `failed` or
    /// `unknown`), as its journal holds them (bn-1yt3); empty when there
    /// was none. It does not change the verdict.
    pub response: Vec<String>,
    /// The service's lines: `VERDICT`, its `RESPONSE` lines and one
    /// `FINDING` per finding.
    pub lines: Vec<String>,
    /// Why there is no verdict.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict_error: Option<String>,
    /// What the verdict covers: `qualified_effect_paths`.
    pub claim_scope: &'static str,
    /// The effect families claimed: those of the coverage table every
    /// path of which a qualify test covers (plan 14.17; bn-2rlo).
    pub claimed: Vec<&'static str>,
    /// The table's paths that no qualify test covers, as `FAMILY: PATH`,
    /// and its families with no path: not assessed, never claimed.
    pub not_assessed: Vec<String>,
    /// Whether the claim was verified for this installation: it is
    /// [`OBSERVED_QUALIFICATION`], since no run checks that the installed
    /// binary and service passed `qualify` (review cr-cfym68; bn-hum6).
    pub qualification: &'static str,
    /// What is not claimed (plan 14.17).
    pub not_claimed: &'static [&'static str],
    /// What the claim rests on.
    pub trust_assumptions: &'static [&'static str],
    /// What stands beside the service's identity and the BPF guard:
    /// `apparmor playpen//observed`, or `none: ...` when the host does not
    /// enable `AppArmor` (plan 14.17; `observed::SecondLayer`).
    pub second_layer: &'static str,
}

/// The effect families `observed-native` claims (plan 14.17).
///
/// They are those of the coverage table (`observer::coverage`, bn-2rlo) every one of whose
/// paths names a test that `qualify --profile observed-native` runs
/// against the installed binary and service; each path with none is in
/// [`ObserverReport::not_assessed`].
///
/// The TCP and UDP sends are those of the only `AF_INET` and `AF_INET6`
/// sockets the profile's filter lets a run make (stream with protocol 0 or
/// TCP, datagram with 0 or UDP, `seccomp::OBSERVED_INET`), with no TCP
/// upper-layer protocol (`TCP_ULP` refused): every other inet protocol and
/// kernel TLS send through no hook the sensor has (bn-31ov). The filter
/// judges only the run's own `socket()` and `setsockopt()`, so these are
/// not every inet send of a run: a socket of another protocol or with an
/// upper-layer protocol made outside the run and passed in by `SCM_RIGHTS`,
/// or turned into another protocol by a host program on
/// `update_socket_protocol` (host root), sends through no function the
/// sensor records. The sensor's check of every send (`lsm/socket_sendmsg`,
/// bn-sfo4; plan 14.21) makes such a run incomplete, naming the protocol
/// (`unhooked-send-mptcp`, `unhooked-send-tcp-ulp-tls`);
/// [`OBSERVED_NOT_CLAIMED`] names them.
#[must_use]
pub fn observed_claimed() -> Vec<&'static str> {
    crate::observer::coverage::table().claimed()
}

/// The paths of the coverage table that no test qualifies, and the
/// families with no path: `not_assessed`, never claimed (bn-2rlo).
#[must_use]
pub fn observed_not_assessed() -> Vec<String> {
    crate::observer::coverage::table().not_assessed()
}

/// The report's `qualification`: the claim is not verified.
///
/// `claimed` is the coverage table's scope for an installation that
/// passes `playpen qualify --profile observed-native`, and no run checks
/// that this one did; until a passing qualify leaves a record a run can
/// verify (bn-hum6), the claim is not verified for the installed binary
/// and service.
pub const OBSERVED_QUALIFICATION: &str = "not_verified: claimed is the coverage table's scope for an installation that passes playpen qualify --profile observed-native; this run does not check that the installed binary and service passed it (bn-hum6)";

/// What `observed-native` does not claim (plan 14.17).
pub const OBSERVED_NOT_CLAIMED: &[&str] = &[
    "loads and stores through a mapping",
    "delivery to a peer",
    "durability without fsync or O_SYNC",
    "attempts refused by landlock, yama or seccomp",
    "sends on a socket of an inet protocol other than tcp and udp (mptcp, sctp, ping, raw), with a tcp upper-layer protocol (kernel tls, espintcp) or of another family than unix, inet and route netlink, and route netlink sends to another party than the kernel: seccomp refuses a run's own socket() and TCP_ULP; a send on such a socket received from outside the run (or connected outside it), or made by a host that rewrites the protocol, each message of a sendmmsg included, is not recorded and makes the run incomplete (unhooked-send-<protocol>); so does a bind, a ring mapping, a poll or a receive on an af_xdp socket, which can transmit with no send (unhooked-send-xdp); a transmit through a tun, tap, vhost-net or rdma device received from outside the run is not a socket send, and no send hook sees it",
    "regular-file creation",
    "ipv6 tcp sends",
    "reads and writes through io_uring: seccomp refuses a run's io_uring calls and the sensor its ring; a run task's use of a ring (made, held from before its enrollment, submitted, mapped, registered, messaged or unmapped) is not recorded and makes the run incomplete (unhooked-io-uring-<how>)",
    "stores into writable shared memory held from before the enrollment: such a mapping the policy would refuse makes the run incomplete (shared-memory-held, shared-memory-unmapped), and a root whose memory another task shares is refused before release (mm-shared)",
    "host root or a compromised kernel",
];

/// What an `observed-native` verdict rests on (plan 14.17; th-27gcfn).
///
/// Nothing the operator controls. Besides the host's kernel, its root
/// (who installs and runs the service) and the service as built, the
/// launcher's anchors, each checked before release:
///
/// - `root_owned_config`: the configuration (`/etc/playpen/observer.conf`)
///   is a regular file of root's, and `/` and every directory down to it
///   are root's; none is writable by group or others or is a symbolic
///   link (each component opened with `O_NOFOLLOW`);
/// - `service_ids_outside_operator_control`: the configured service UID
///   and GID are not root's, the operator's (or one of its groups), the
///   command's (checked again once the command's IDs are chosen), or in
///   the operator's `/etc/subuid` and `/etc/subgid` ranges;
/// - `service_owned_socket_and_reports_dirs`: the shared socket's
///   directory and the reports directory are the service UID's with mode
///   0755, in directories of root's, and the socket is the service UID's;
/// - `root_listened_socket_with_service_ids`: root made the socket listen
///   (`SO_PEERCRED`), and that process (`SO_PEERPIDFD`, the same PID) now
///   runs with the service's four UIDs and four GIDs;
/// - `verdict_opened_beneath_reports_dir`: the verdict is read through a
///   descriptor opened beneath the checked reports directory without
///   following a symbolic link, a regular file of the service UID's.
///
/// The `lsm=N` count of the `ENROLL` reply and the root-owned pin
/// directory on the BPF filesystem are consistency checks, not anchors.
pub const OBSERVED_TRUST: &[&str] = &[
    "host_kernel",
    "host_root",
    "observer_service",
    "root_owned_config",
    "service_ids_outside_operator_control",
    "service_owned_socket_and_reports_dirs",
    "root_listened_socket_with_service_ids",
    "verdict_opened_beneath_reports_dir",
];

/// The private root of a native run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeRoot {
    /// The entries of `/` inside, as the sandbox listed them once it had
    /// entered the root.
    pub entries: Vec<String>,
    /// Why the entries are missing: the sandbox did not report them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries_error: Option<String>,
    /// The command's home inside; its path is the caller's home path, so
    /// that name is visible inside, though nothing of the home is.
    pub home: String,
}

/// The Landlock layer of a native run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeLandlock {
    /// The kernel's Landlock ABI.
    pub abi: Option<u32>,
    /// Each rule as installed, in order: a path inside and the file system
    /// rights granted beneath it (a file's only those a file can have);
    /// every other right is denied.
    pub rules: Vec<NativeRule>,
    /// Why the installed rules could not be listed, if so.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The paths the command may connect a Unix socket at.
    pub unix_sockets: Vec<String>,
}

/// One Landlock rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeRule {
    /// The path inside.
    pub path: String,
    /// The rights' names (Landlock's, without `LANDLOCK_ACCESS_FS_`).
    pub rights: Vec<&'static str>,
}

/// The seccomp layer of a native run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NativeSeccomp {
    /// The architecture the filter is for.
    pub arch: &'static str,
    /// The filter's length in instructions, as the command's stage
    /// reported installing it.
    pub instructions: Option<usize>,
    /// SHA-256 of the filter's instructions, as the kernel takes them.
    pub digest: Option<String>,
    /// Why there is no filter to name: the stage did not report installing
    /// one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The JSON report. Field names are stable.
#[derive(Debug, Clone, Serialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is a stable, independent JSON field"
)]
pub struct Report {
    /// Version of playpen that wrote this.
    pub playpen_version: &'static str,
    /// What happened.
    pub outcome: Outcome,
    /// Startup evidence for retry decisions.
    pub startup_evidence: StartupEvidence,
    /// Human-readable explanation for anything but a clean run.
    pub message: Option<String>,
    /// The command line that was (or would have been) run.
    pub command: Vec<String>,
    /// Approved destinations, as canonical specs.
    pub allowed: Vec<String>,
    /// `--host` entries as `name=addr`.
    pub hosts: Vec<String>,
    /// When the approval ends (RFC 3339, UTC), if given.
    pub until: Option<String>,
    /// When the command was released (RFC 3339, UTC); null when nothing
    /// was run.
    pub started_at: Option<String>,
    /// When playpen learned that the command had ended (RFC 3339, UTC);
    /// null when nothing was run.
    pub ended_at: Option<String>,
    /// `"pasta"` or `"none"`.
    pub network: &'static str,
    /// The command's exit code when it exited normally.
    pub exit_code: Option<i32>,
    /// The signal that killed the command, if one did.
    pub signal: Option<i32>,
    /// True when playpen stopped the command because the approval ended.
    pub stopped_by_until: bool,
    /// True when playpen stopped the command after re-reading the pass
    /// (revoked, expired, unreadable, invalid, or a destination in use
    /// edited).
    pub stopped_by_pass: bool,
    /// Why playpen stopped the command, when it did.
    pub stop_reason: Option<String>,
    /// Enforcement coverage when the pass could be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement_coverage: Option<crate::pass::Coverage>,
    /// The pass, with `--pass`.
    pub pass: Option<PassReport>,
    /// The packet capture, with `--capture`, read after pasta exited;
    /// null when nothing was run.
    pub capture: Option<crate::capture::CaptureReport>,
    /// The exit status playpen itself returns.
    pub playpen_exit_status: i32,
    /// Drop counters, when they could be read.
    pub dropped: Option<DropSummary>,
    /// Packets the command sent that the firewall refused because the
    /// approval had ended (the end time, or the cut when playpen stopped
    /// the command), when the counters could be read. Not part of
    /// `dropped`, and not judged by `--fail-on-drop`.
    pub refused_after_end: Option<u64>,
    /// Optional observations for explicit accept rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grant_use: Option<crate::grant_use::GrantUse>,
    /// With `--report-contacts`, the fields `contacted` and
    /// `contacted_error`; neither is in the report without it. Never in the
    /// shareable report.
    #[serde(flatten)]
    pub contacts: Option<crate::contacts::ContactFields>,
    /// Result of --fail-on-drop, absent when not requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drop_assertion: Option<DropAssertion>,
    /// Why the drop counters could not be read.
    pub dropped_error: Option<String>,
    /// Why packets to other hosts may have failed at routing, before the
    /// firewall could count them; null when every address family had a
    /// route (see [`crate::routes`]). Never in the shareable report.
    pub uncounted: Option<String>,
    /// The names the command looked up through the DNS stub, when they
    /// could be read. Never in the shareable report.
    pub lookups: Option<Lookups>,
    /// Why the looked-up names could not be read.
    pub lookups_error: Option<String>,
    /// How host Unix sockets are kept from the command: `"landlock"`
    /// (refused wherever they are, plus the mount layer) or `"mounts_only"`
    /// (`--without-landlock`: hidden under `/run`, `/tmp`, `/var/tmp` and
    /// the runtime directory only).
    pub socket_guard: &'static str,
    /// Under `--profile native`, whose IDs the command had: `"subordinate"`
    /// (an ID from the caller's subordinate range) or `"caller"`
    /// (`--identity caller`). Present only when the command is known to
    /// have run (`startup_evidence` is `exec_and_exit`): absent on a
    /// refusal, a setup failure, a signal, and under the default profile,
    /// where it is always the caller's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<&'static str>,
    /// Under `--profile native`: the `--ro` grants, canonical. Absent when
    /// there are none. Never in the shareable report.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub granted: Vec<String>,
    /// Files in the grants that the command's ID could not read, shown
    /// inside as readable copies. Absent when there are none. Never in the
    /// shareable report.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub substituted: Vec<String>,
    /// Under `--profile native` with `--workspace-copy`: the copy the
    /// command worked in. Absent without it. Never in the shareable report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workspace: Option<WorkspaceReport>,
    /// The sandbox's VSOCK mode, as playpen read it in the sandbox's
    /// network namespace (see [`crate::vsock::Mode::name`]): `"local"`,
    /// `"unavailable"`, `"not_confined"`, or `"global"` when the run
    /// stopped for it; null when no sandbox namespace was made. Never in
    /// the shareable report.
    pub vsock: Option<&'static str>,
    /// Under `--profile native`: what ends the run if playpen itself dies
    /// ([`crate::hold::LauncherDeath::name`]): `"pidfd_autokill"`, the
    /// kernel, or `"parent_death_signals"` on a kernel without it. Absent
    /// otherwise, and when the run did not get that far. Never in the
    /// shareable report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub launcher_death: Option<&'static str>,
    /// Under `--profile native`, once the sandbox was set up: what confined
    /// the command, as playpen set it up (bn-1ze). Absent otherwise. Never
    /// in the shareable report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<NativeReport>,
    /// Under `--profile hostile-preview` (experimental): the profile and
    /// its label, what the host observed at the outer boundary and what is
    /// not assessed, the VMM's `/dev/kvm` mode, the images' digests, what
    /// the guest claimed apart from what the host measured (each export's
    /// claim beside the host's size and SHA-256, and whether they agree),
    /// the receiver's, serial reader's and gate's counters, the timings
    /// and the checked teardown (bn-372v, bn-1sn2). Absent otherwise. Never
    /// in the shareable report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostile: Option<crate::hostile::HostileReport>,
    /// Under `--profile native`: the run's memory and task ceilings, the
    /// controllers the user manager delegated, and what the run's cgroup
    /// recorded (bn-3pl). Absent without the profile, and when the run did
    /// not start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<crate::cgroup::Usage>,
    /// `--without-limits`: a native run with no memory or task ceilings.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub without_limits: bool,
    /// Under `--profile native` with a subordinate ID: the run's own IDs
    /// and what taking them found (bn-3g9). Absent when none was taken.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workload_ids: Option<crate::slots::Taken>,
    /// Host paths the command was let reach (`--expose` and `--display`),
    /// canonical once checked; as typed when refused.
    pub exposed: Vec<String>,
    /// True with `--display`.
    pub display: bool,
    /// True when the command ran in its own session without a controlling
    /// terminal (`--new-session`, or a kernel that allows `TIOCSTI`).
    pub new_session: bool,
    /// True when a private controlling terminal was requested.
    pub private_tty: bool,
    /// True with `--live-drops`: new dropped destinations were printed on
    /// stderr while the command ran. `dropped` is read at the end either
    /// way.
    pub live_drops: bool,
    /// With `--on-drop`, the keys `on_drop`, `egress_cut` and
    /// `stopped_by_drop`. Without it the report has none of them.
    #[serde(flatten)]
    pub on_drop: Option<OnDropReport>,
}

/// Explicit allowlist for reports intended to be shared.
///
/// It leaves out `started_at` and `ended_at` (exact times let a reader
/// match the report to a destination's own logs, and so recover the
/// destinations it leaves out) and `capture` (the capture holds payloads).
/// With `--on-drop` it has `on_drop` and `stopped_by_drop`, and not
/// `egress_cut` (it names destinations). See docs/spec.md, "Shareable
/// reports".
#[derive(Serialize)]
pub struct ShareableReport {
    // An empty, fixed-size array cannot carry private diagnostic strings.
    advice: [(); 0],
    schema: &'static str,
    outcome: Outcome,
    exit_code: Option<i32>,
    signal: Option<i32>,
    playpen_exit_status: i32,
    network: &'static str,
    socket_guard: &'static str,
    stopped_by_until: bool,
    stopped_by_pass: bool,
    dropped_packets: Option<u64>,
    destinations_truncated: Option<bool>,
    drop_assertion: Option<DropAssertion>,
    #[serde(flatten)]
    on_drop: Option<ShareableOnDrop>,
    /// With `--workspace-copy`: whether the copy was removed. No path.
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace_removed: Option<bool>,
}

impl From<&Report> for ShareableReport {
    fn from(r: &Report) -> Self {
        Self {
            advice: [],
            schema: "playpen-shareable-v1",
            outcome: r.outcome,
            exit_code: r.exit_code,
            signal: r.signal,
            playpen_exit_status: r.playpen_exit_status,
            network: match r.network {
                "pasta" => "pasta",
                _ => "none",
            },
            socket_guard: match r.socket_guard {
                "landlock" => "landlock",
                _ => "mounts_only",
            },
            stopped_by_until: r.stopped_by_until,
            stopped_by_pass: r.stopped_by_pass,
            dropped_packets: r.dropped.as_ref().map(|d| d.packets),
            destinations_truncated: r.dropped.as_ref().map(|d| d.destinations_truncated),
            drop_assertion: r.drop_assertion,
            on_drop: r.on_drop.as_ref().map(ShareableOnDrop::from),
            workspace_removed: r.workspace.as_ref().map(|w| w.removed),
        }
    }
}

/// The pass a run was held to. Everything but `file` is null when the pass
/// could not be loaded.
#[derive(Debug, Clone, Serialize)]
pub struct PassReport {
    /// The pass file as given.
    pub file: String,
    /// The pass id.
    pub id: Option<String>,
    /// The pass name.
    pub name: Option<String>,
    /// `approval.owner`.
    pub owner: Option<String>,
    /// `sha256:` digest of the file as loaded at start.
    pub digest: Option<String>,
    /// `approval.valid_until`, RFC 3339 UTC.
    pub valid_until: Option<String>,
    /// Labels of the destinations in use.
    pub labels: Vec<String>,
    /// What the command could do in the pass's directory: `"hidden"`,
    /// `"read_only"`, or `"writable"` with `--pass-dir-writable`. Absent
    /// when the run was refused before playpen looked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory: Option<&'static str>,
    /// With `--pass-broker`: the broker's socket, the state directory and
    /// what the broker did. Absent without it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub broker: Option<BrokerReport>,
}

/// The report's `pass.broker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokerReport {
    /// `pass-broker-v1`.
    pub protocol: &'static str,
    /// The hallpass revision whose ledger format the broker writes.
    pub hallpass_revision: &'static str,
    /// The socket, the only path the broker exposes; null when the run was
    /// refused before it was made.
    pub socket: Option<String>,
    /// The hallpass state directory that holds the witness.
    pub state_directory: Option<String>,
    /// What the command could do there: `"hidden"`.
    pub state_directory_view: Option<&'static str>,
    /// What the broker did, as it said when it ended; null when it did not
    /// run or did not say.
    pub activity: Option<crate::broker::Stats>,
    /// Why the broker was left running when the run ended: `SIGKILL` did
    /// not end it (bn-1wqu). Absent when it ended.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_error: Option<String>,
}

/// A moment as the report writes it: RFC 3339 in UTC, like `until`.
#[must_use]
pub fn stamp(at: time::OffsetDateTime) -> String {
    at.to_offset(time::UtcOffset::UTC)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| at.unix_timestamp().to_string())
}

/// The lines of the run's cgroup (bn-3pl): a kill for memory, and a group
/// that was not closed.
fn resources_summary(out: &mut String, r: &Report) {
    let Some(u) = r.resources.as_ref() else {
        return;
    };
    for line in u.out_of_memory().into_iter().chain(u.not_closed()) {
        let _ = writeln!(out, "playpen: {line}");
    }
}

/// The closing text summary for stderr.
#[must_use]
pub fn text_summary(r: &Report) -> String {
    let mut out = String::new();
    if r.stopped_by_until {
        let _ = writeln!(
            out,
            "playpen: stopped the command because the approval ended at {}",
            r.until.as_deref().unwrap_or("?")
        );
    }
    if r.stopped_by_pass {
        let _ = writeln!(
            out,
            "playpen: stopped the command because {}",
            r.stop_reason
                .as_deref()
                .unwrap_or("the pass no longer permits it")
        );
    }
    if r.on_drop.as_ref().is_some_and(|o| o.stopped_by_drop) {
        let _ = writeln!(
            out,
            "playpen: stopped the command because {}",
            r.stop_reason
                .as_deref()
                .unwrap_or("a packet to an unapproved destination was dropped")
        );
    }
    match (r.exit_code, r.signal) {
        (Some(c), _) => {
            let _ = writeln!(out, "playpen: command exited with status {c}");
        }
        (None, Some(s)) => {
            let _ = writeln!(out, "playpen: command was killed by signal {s}");
        }
        (None, None) => {}
    }
    resources_summary(&mut out, r);
    workspace_summary(&mut out, r);
    match (&r.dropped, &r.dropped_error) {
        (Some(d), _)
            if d.packets == 0
                && (d.destinations_truncated || d.addresses.is_some() && d.addresses_truncated) =>
        {
            out.push_str("playpen: the drop counter reads zero, but the destination breakdown is incomplete or inconsistent\n");
        }
        (Some(d), _) if d.packets == 0 => {
            out.push_str("playpen: no packets to unapproved destinations were dropped\n");
        }
        (Some(d), _) => {
            let _ = writeln!(
                out,
                "playpen: ************************************************************"
            );
            let _ = writeln!(
                out,
                "playpen: WARNING: {} packet(s) to UNAPPROVED destinations were dropped.",
                d.packets
            );
            out.push_str("playpen: The command tried to reach places nobody approved:\n");
            dropped_lines(&mut out, d);
            let _ = writeln!(
                out,
                "playpen: ************************************************************"
            );
        }
        (None, Some(e)) => {
            let _ = writeln!(out, "playpen: could not read the drop counters: {e}");
        }
        (None, None) => {}
    }
    if let Some(why) = &r.uncounted {
        let _ = writeln!(out, "playpen: the drop count is incomplete: {why}");
    }
    egress_cut_summary(&mut out, r);
    fail_on_drop_summary(&mut out, r);
    if let Some(n) = r.refused_after_end
        && (n > 0 || r.stopped_by_until || r.stopped_by_pass)
    {
        let _ = writeln!(
            out,
            "playpen: {n} packet(s) refused after the approval ended"
        );
    }
    if let Some(c) = &r.capture {
        let _ = writeln!(
            out,
            "playpen: packet capture {}: {} bytes, sha256 {}",
            c.file, c.bytes, c.sha256
        );
    }
    contacts_summary(&mut out, r);
    lookups_summary(&mut out, r);
    out
}

/// Most lines the summary gives to dropped destinations. One more line
/// says how many are left out; the report lists every one.
pub const SUMMARY_LINES: usize = 20;

/// The summary's lines for the dropped destinations, at most
/// [`SUMMARY_LINES`], then why packets are missing from the breakdown.
///
/// One line per destination (address, protocol and port) when the
/// per-destination list is complete and that many lines fit, or when the
/// listing has no per-address record; else one line per address and
/// protocol, with the destinations whose address is not in that record.
fn dropped_lines(out: &mut String, d: &DropSummary) {
    let mut lines = Vec::new();
    let mut covered = std::collections::HashSet::new();
    let by_port = !d.destinations_truncated && d.destinations.len() <= SUMMARY_LINES;
    let addresses = d.addresses.iter().flatten().filter(|_| !by_port);
    for a in addresses {
        covered.insert((a.address.as_str(), a.protocol.as_str()));
        let ports: Vec<&DroppedDest> = d
            .destinations
            .iter()
            .filter(|x| x.address == a.address && x.protocol == a.protocol)
            .collect();
        let listed = ports
            .iter()
            .fold(0_u64, |sum, x| sum.saturating_add(x.packets));
        let what = match ports.as_slice() {
            _ if !matches!(a.protocol.as_str(), "tcp" | "udp") => String::new(),
            [] => ", port not recorded".to_owned(),
            [one] if listed >= a.packets => {
                one.port.map_or_else(String::new, |p| format!(" port {p}"))
            }
            _ if listed >= a.packets => format!(", {} ports", ports.len()),
            _ => format!(", {} ports and others not recorded", ports.len()),
        };
        lines.push(format!(
            "playpen:   {} {}{what}: {} packet(s)",
            a.address, a.protocol, a.packets
        ));
    }
    for dest in &d.destinations {
        if covered.contains(&(dest.address.as_str(), dest.protocol.as_str())) {
            continue;
        }
        let port = dest.port.map_or_else(String::new, |p| format!(" port {p}"));
        lines.push(format!(
            "playpen:   {} {}{port}: {} packet(s)",
            dest.address, dest.protocol, dest.packets
        ));
    }
    let more = lines.len().saturating_sub(SUMMARY_LINES);
    for line in lines.iter().take(SUMMARY_LINES) {
        let _ = writeln!(out, "{line}");
    }
    if more > 0 {
        let _ = writeln!(
            out,
            "playpen:   and {more} more; the JSON report (--report FILE) lists every one"
        );
    }
    let full = |kind: &str| {
        let has = |family: &str| d.full.iter().any(|f| *f == format!("{kind}_{family}"));
        match (has("ipv4"), has("ipv6")) {
            (true, true) => Some("IPv4 and IPv6"),
            (true, false) => Some("IPv4"),
            (false, true) => Some("IPv6"),
            (false, false) => None,
        }
    };
    let mut explained = true;
    match (d.destinations_unlisted, full("destinations")) {
        (Some(0), _) => {}
        (Some(n), Some(families)) => {
            let _ = writeln!(
                out,
                "playpen:   {n} packet(s) have no port in the report: the per-port record is full for {families} (it keeps the first {} destinations of each family)",
                crate::ruleset::DROP_SET_SIZE
            );
        }
        _ => explained = false,
    }
    if d.addresses.is_some() {
        match (d.addresses_unlisted, full("addresses")) {
            (Some(0), _) => {}
            (Some(n), Some(families)) => {
                let _ = writeln!(
                    out,
                    "playpen:   {n} packet(s) have no address in the report either: the per-address record is full for {families} (it keeps the first {} addresses of each family)",
                    crate::ruleset::ADDRESS_SET_SIZE
                );
            }
            _ => explained = false,
        }
    }
    if !explained {
        out.push_str("playpen:   (destination breakdown is incomplete or inconsistent)\n");
    }
}

/// The line about the contacted destinations, with `--report-contacts`.
fn contacts_summary(out: &mut String, r: &Report) {
    let Some(fields) = &r.contacts else {
        return;
    };
    match (&fields.contacted, &fields.contacted_error) {
        (Some(c), _) => {
            let _ = writeln!(
                out,
                "playpen: the command contacted {} approved destination(s); the report lists them in contacted",
                c.destinations.len()
            );
            if c.truncated {
                out.push_str("playpen:   (the list is incomplete or inconsistent)\n");
            }
        }
        (None, Some(e)) => {
            let _ = writeln!(
                out,
                "playpen: could not read the contacted destinations: {e}"
            );
        }
        (None, None) => {}
    }
}

/// The line that says why playpen exits 1 under `--fail-on-drop` although
/// the command exited 0.
fn fail_on_drop_summary(out: &mut String, r: &Report) {
    if r.exit_code != Some(0) || r.playpen_exit_status != 1 {
        return;
    }
    let why = match (&r.drop_assertion, &r.dropped) {
        (Some(DropAssertion::Violated), Some(d)) => format!(
            "{} packet(s) to unapproved destinations were dropped",
            d.packets
        ),
        (Some(DropAssertion::Unknown), Some(_)) if r.uncounted.is_some() => {
            "packets to other hosts may have failed before the firewall could count them".to_owned()
        }
        (Some(DropAssertion::Violated | DropAssertion::Unknown), _) => {
            "the drop counters were unknown or unreadable, or inconsistent".to_owned()
        }
        (Some(DropAssertion::Pass), _) if r.stopped_by_until || r.stopped_by_pass => {
            "playpen stopped the command".to_owned()
        }
        _ => return,
    };
    let _ = writeln!(
        out,
        "playpen: exiting with status 1: --fail-on-drop and {why}"
    );
}

/// Why a run with `--on-drop stop` exits 1 though its command exited 0,
/// when its drop counters could not be read at its end.
///
/// It then cannot tell whether a dropped packet tripped the cut (bn-2u0e).
/// Said on stderr ([`text_summary`]) and in the report's `message`
/// (bn-j5kv: a reader of the JSON had to infer it).
#[must_use]
pub fn unread_stop(r: &Report) -> Option<&'static str> {
    (r.on_drop
        .as_ref()
        .is_some_and(|o| o.on_drop == crate::tripwire::OnDrop::Stop && o.unread)
        && r.exit_code == Some(0)
        && r.playpen_exit_status == 1)
        .then_some(
            "with --on-drop stop, a run whose drop counters could not be read at its end never exits 0: a dropped packet may have tripped the cut",
        )
}

/// The line for a cut that a dropped packet tripped (`--on-drop`), and
/// the one for a run with `--on-drop stop` that exits 1 because it cannot
/// tell whether one did ([`unread_stop`]).
fn egress_cut_summary(out: &mut String, r: &Report) {
    if let Some(why) = unread_stop(r) {
        let _ = writeln!(out, "playpen: exiting with status 1: {why}");
    }
    let Some((on_drop, cut)) = r
        .on_drop
        .as_ref()
        .and_then(|o| o.egress_cut.as_ref().map(|c| (o.on_drop, c)))
    else {
        return;
    };
    let by = if cut.tripped_by.is_empty() {
        String::new()
    } else {
        format!(": {}", crate::tripwire::destinations(&cut.tripped_by))
    };
    let refused = cut.refused.map_or_else(String::new, |n| {
        format!("; {n} packet(s) refused after that")
    });
    let _ = writeln!(
        out,
        "playpen: the firewall closed all egress at the first dropped packet (--on-drop {}){by}{refused}",
        on_drop.name()
    );
    if on_drop == crate::tripwire::OnDrop::Stop
        && r.exit_code == Some(0)
        && r.playpen_exit_status == 1
    {
        out.push_str(
            "playpen: exiting with status 1: with --on-drop stop, a run whose cut tripped never exits 0\n",
        );
    }
}

/// What the text summary says of a workspace copy left behind.
fn workspace_summary(out: &mut String, r: &Report) {
    if let Some(w) = r.workspace.as_ref().filter(|w| !w.removed) {
        let _ = writeln!(
            out,
            "playpen: the copy of {} was not removed (see above); a run whose copy is left never exits 0",
            w.source
        );
    }
}

/// The text block for names looked up without a `--host` mapping.
fn lookups_summary(out: &mut String, r: &Report) {
    match (&r.lookups, &r.lookups_error) {
        (Some(l), _) => {
            let unmapped: Vec<_> = l.unmapped().collect();
            if !unmapped.is_empty() {
                out.push_str("playpen: The command looked up names that have no --host mapping:\n");
                for n in unmapped {
                    // Shown names are escaped already; anything else is
                    // not printed.
                    let name = if dns_stub::is_shown(&n.name) {
                        n.name.as_str()
                    } else {
                        "(a name playpen cannot show)"
                    };
                    let _ = writeln!(out, "playpen:   {name}: {} lookup(s)", n.count);
                }
                if l.truncated {
                    let _ = writeln!(
                        out,
                        "playpen:   (the list is incomplete: playpen keeps {} names)",
                        dns_stub::LIMIT
                    );
                }
                out.push_str("playpen: Each was answered \"no such name\". If the command needs one, map it with --host NAME=ADDR (ADDR must be approved).\n");
            } else if l.truncated {
                let _ = writeln!(
                    out,
                    "playpen: the command looked up more than {} names; the report lists the first {}",
                    dns_stub::LIMIT,
                    dns_stub::LIMIT
                );
            }
        }
        (None, Some(e)) => {
            let _ = writeln!(
                out,
                "playpen: could not read the names the command looked up: {e}"
            );
        }
        (None, None) => {}
    }
}

/// `--workspace-copy` or `--workspace-overlay`: what the command worked in.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct WorkspaceReport {
    /// `"copy"` (`--workspace-copy`) or `"overlay"` (`--workspace-overlay`).
    pub mode: &'static str,
    /// With an overlay, what its lower layer is: always `"reflink import"`,
    /// this run's own import of `source`, whose files share its data. The
    /// counts below are the import's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lower: Option<&'static str>,
    /// Where the command's changes were held (the upper layer of the
    /// overlay over the copy or the import) and their bound.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upper: Option<UpperReport>,
    /// The host directory, canonical.
    pub source: String,
    /// Always `"captured bytes"`: the copy is what the tree held while it
    /// was read, not a version of it.
    pub input: &'static str,
    /// Regular files copied, counting hard-linked ones once.
    pub files: u64,
    /// Directories.
    pub dirs: u64,
    /// Symbolic links, copied as links.
    pub symlinks: u64,
    /// Further names of files already copied.
    pub hard_links: u64,
    /// Bytes of file content.
    pub bytes: u64,
    /// How long the copy took.
    pub copy_ms: u64,
    /// Left out, with why (socket, FIFO, device, another filesystem,
    /// unreadable).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub skipped: Vec<String>,
    /// Whether the copy and the run's directory are gone again.
    pub removed: bool,
}

/// A workspace's changes: its overlay's upper layer (`--write-max`).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct UpperReport {
    /// Always `"memory"`: a tmpfs in the run's namespaces, which no host
    /// path reaches; its pages count against the memory ceiling.
    pub held_in: &'static str,
    /// The most bytes of file data it could hold (`size=`).
    pub max_bytes: u64,
    /// The most inodes it could hold (`nr_inodes=`).
    pub max_inodes: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns_stub::LookedUp;

    fn base() -> Report {
        Report {
            playpen_version: "0",
            outcome: Outcome::Ran,
            startup_evidence: StartupEvidence::ExecAndExit,
            message: None,
            command: vec!["true".into()],
            allowed: vec![],
            hosts: vec![],
            until: None,
            started_at: None,
            ended_at: None,
            network: "none",
            exit_code: Some(0),
            signal: None,
            stopped_by_until: false,
            stopped_by_pass: false,
            stop_reason: None,
            enforcement_coverage: None,
            pass: None,
            capture: None,
            playpen_exit_status: 0,
            dropped: Some(DropSummary::default()),
            refused_after_end: Some(0),
            grant_use: None,
            contacts: None,
            drop_assertion: None,
            dropped_error: None,
            uncounted: None,
            lookups: Some(Lookups::default()),
            lookups_error: None,
            socket_guard: "landlock",
            identity: None,
            granted: Vec::new(),
            substituted: Vec::new(),
            workspace: None,
            vsock: Some("local"),
            launcher_death: None,
            native: None,
            hostile: None,
            resources: None,
            without_limits: false,
            workload_ids: None,
            exposed: vec![],
            display: false,
            new_session: false,
            private_tty: false,
            live_drops: false,
            on_drop: None,
        }
    }

    /// A report of a run with `--on-drop stop` whose cut a packet to
    /// `private-destination` tripped.
    fn tripped() -> Report {
        let mut r = base();
        let dest = DroppedDest {
            address: "private-destination".into(),
            protocol: "udp".into(),
            port: Some(53),
            packets: 1,
        };
        r.dropped = Some(DropSummary {
            packets: 1,
            destinations: vec![dest.clone()],
            destinations_truncated: false,
            ..DropSummary::default()
        });
        r.on_drop = Some(OnDropReport {
            on_drop: crate::tripwire::OnDrop::Stop,
            egress_cut: Some(crate::tripwire::EgressCut {
                tripped_by: vec![dest],
                refused: Some(12),
            }),
            stopped_by_drop: true,
            unread: false,
        });
        r.stop_reason = Some("a packet to private-destination was dropped".into());
        r.signal = Some(15);
        r.exit_code = None;
        r
    }

    #[test]
    fn on_drop_keys_are_in_the_report_only_with_the_option() {
        let plain = serde_json::to_value(base()).unwrap_or_default();
        for key in ["on_drop", "egress_cut", "stopped_by_drop"] {
            assert!(plain.get(key).is_none(), "{key}: {plain}");
        }
        let mut quiet = base();
        quiet.on_drop = Some(OnDropReport::new(crate::tripwire::OnDrop::Cut));
        let json = serde_json::to_value(&quiet).unwrap_or_default();
        assert_eq!(json["on_drop"], "cut");
        assert!(json["egress_cut"].is_null() && json.get("egress_cut").is_some());
        assert_eq!(json["stopped_by_drop"], false);
        assert_eq!(text_summary(&quiet), text_summary(&base()));
        let json = serde_json::to_value(tripped()).unwrap_or_default();
        assert_eq!(json["on_drop"], "stop");
        assert_eq!(json["stopped_by_drop"], true);
        assert_eq!(
            json["egress_cut"]["tripped_by"][0]["address"],
            "private-destination"
        );
        assert_eq!(json["egress_cut"]["refused"], 12);
    }

    /// bn-2u0e: a `--on-drop stop` run that exits 1 because it cannot tell
    /// whether its cut tripped says so; one that exits as its command did
    /// says nothing of it.
    #[test]
    fn a_stop_that_cannot_tell_whether_it_tripped_says_why_it_exits_1() {
        let line = "playpen: exiting with status 1: with --on-drop stop, a run whose drop counters could not be read at its end never exits 0: a dropped packet may have tripped the cut\n";
        let mut r = base();
        r.exit_code = Some(0);
        r.playpen_exit_status = 1;
        r.on_drop = Some(OnDropReport {
            unread: true,
            ..OnDropReport::new(crate::tripwire::OnDrop::Stop)
        });
        assert!(text_summary(&r).contains(line), "{}", text_summary(&r));
        let mut kept = r.clone();
        kept.exit_code = Some(3);
        kept.playpen_exit_status = 3;
        assert!(!text_summary(&kept).contains("exiting with status 1"));
        let mut cut = r;
        cut.playpen_exit_status = 0;
        cut.on_drop = Some(OnDropReport {
            unread: true,
            ..OnDropReport::new(crate::tripwire::OnDrop::Cut)
        });
        assert!(!text_summary(&cut).contains("exiting with status 1"));
    }

    #[test]
    fn a_tripped_cut_has_its_own_lines() {
        let t = text_summary(&tripped());
        assert!(
            t.contains(
                "playpen: stopped the command because a packet to private-destination was dropped\n"
            ),
            "{t}"
        );
        assert!(
            t.contains("playpen: the firewall closed all egress at the first dropped packet (--on-drop stop): private-destination udp port 53; 12 packet(s) refused after that\n"),
            "{t}"
        );
        assert!(t.contains("WARNING: 1 packet(s)"), "{t}");
        assert!(!t.contains("refused after the approval ended"), "{t}");
        assert!(!t.contains("exiting with status"), "{t}");
        let mut zero = tripped();
        zero.signal = None;
        zero.exit_code = Some(0);
        zero.playpen_exit_status = 1;
        let t = text_summary(&zero);
        assert!(
            t.contains("playpen: command exited with status 0\n")
                && t.contains("playpen: exiting with status 1: with --on-drop stop, a run whose cut tripped never exits 0\n"),
            "{t}"
        );
    }

    #[test]
    fn shareable_is_an_explicit_allowlist() {
        let mut r = base();
        r.command = vec!["private-command".into()];
        r.hosts = vec!["private-host".into()];
        r.message = Some("private-message".into());
        r.exposed = vec!["private-path".into()];
        r.allowed = vec!["private-destination".into()];
        r.lookups = Some(Lookups {
            names: vec![LookedUp {
                name: "private-lookup".into(),
                count: 1,
                mapped: false,
            }],
            truncated: true,
        });
        r.lookups_error = Some("private-lookup-error".into());
        r.pass = Some(PassReport {
            file: "private-pass".into(),
            id: None,
            name: None,
            owner: Some("private-owner".into()),
            digest: None,
            valid_until: None,
            labels: vec!["private-label".into()],
            directory: Some("writable"),
            broker: None,
        });
        r.contacts = Some(crate::contacts::ContactFields {
            contacted: Some(crate::contacts::Contacted {
                destinations: vec![crate::contacts::ContactedDest {
                    address: "private-contact".into(),
                    protocol: "tcp".into(),
                    port: 4242,
                    packets: 1,
                    answered: false,
                    reset: false,
                }],
                truncated: false,
            }),
            contacted_error: Some("private-contact-error".into()),
        });
        r.started_at = Some("2026-11-22T10:00:00.123456789Z".into());
        r.ended_at = Some("2026-11-22T10:00:02.5Z".into());
        r.capture = Some(crate::capture::CaptureReport {
            file: "/private-capture.pcap".into(),
            bytes: 4096,
            sha256: "private-digest".into(),
        });
        for outcome in [Outcome::Ran, Outcome::Refused, Outcome::Error] {
            r.outcome = outcome;
            let value = serde_json::to_value(ShareableReport::from(&r)).unwrap_or_default();
            let serialized = value.to_string();
            assert!(!serialized.contains("private-"), "{serialized}");
            assert!(!serialized.contains("2026-11-22"), "{serialized}");
            assert!(!serialized.contains("4096"), "{serialized}");
            assert!(!serialized.contains("4242"), "{serialized}");
            let keys: std::collections::BTreeSet<_> = value
                .as_object()
                .unwrap_or_else(|| panic!("not object"))
                .keys()
                .map(String::as_str)
                .collect();
            assert_eq!(
                keys,
                [
                    "advice",
                    "schema",
                    "outcome",
                    "exit_code",
                    "signal",
                    "playpen_exit_status",
                    "network",
                    "socket_guard",
                    "stopped_by_until",
                    "stopped_by_pass",
                    "dropped_packets",
                    "destinations_truncated",
                    "drop_assertion"
                ]
                .into_iter()
                .collect()
            );
            assert_eq!(value["dropped_packets"], 0);
            r.dropped = None;
            assert!(serde_json::to_value(ShareableReport::from(&r)).unwrap_or_default()["dropped_packets"].is_null());
            r.dropped = Some(DropSummary::default());
        }
    }

    #[test]
    fn shareable_has_the_on_drop_option_and_not_the_destination() {
        let r = tripped();
        let value = serde_json::to_value(ShareableReport::from(&r)).unwrap_or_default();
        let serialized = value.to_string();
        assert!(!serialized.contains("private-"), "{serialized}");
        assert!(value.get("egress_cut").is_none(), "{serialized}");
        assert_eq!(value["schema"], "playpen-shareable-v1");
        assert_eq!(value["on_drop"], "stop");
        assert_eq!(value["stopped_by_drop"], true);
        assert_eq!(value["dropped_packets"], 1);
        let keys: std::collections::BTreeSet<_> = value
            .as_object()
            .unwrap_or_else(|| panic!("not object"))
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys.len(), 15, "{keys:?}");
        assert!(keys.contains("on_drop") && keys.contains("stopped_by_drop"));
    }

    #[test]
    fn assertion_uses_total_and_preserves_child_status() {
        let mut r = base();
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, true), 0);
        r.dropped = None;
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, true), 1);
        assert_eq!(r.drop_assertion, Some(DropAssertion::Unknown));
        r.dropped = Some(DropSummary {
            packets: 1,
            destinations: vec![],
            destinations_truncated: true,
            ..DropSummary::default()
        });
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, true), 1);
        assert_eq!(r.drop_assertion, Some(DropAssertion::Violated));
        assert_eq!(r.exit_code, Some(0));
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 2, true), 2);
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, false), 0);
    }

    #[test]
    fn fail_on_drop_says_why_it_exits_1() {
        let line = |t: &str| {
            t.lines()
                .find(|l| l.contains("exiting with status"))
                .map(str::to_owned)
        };
        let mut r = base();
        r.exit_code = Some(0);
        r.playpen_exit_status = crate::cli::apply_drop_assertion(&mut r, 0, true);
        assert_eq!(r.playpen_exit_status, 0);
        assert_eq!(line(&text_summary(&r)), None);
        r.dropped = Some(DropSummary {
            packets: 3,
            destinations: vec![],
            destinations_truncated: true,
            ..DropSummary::default()
        });
        r.playpen_exit_status = crate::cli::apply_drop_assertion(&mut r, 0, true);
        assert_eq!(
            line(&text_summary(&r)).as_deref(),
            Some(
                "playpen: exiting with status 1: --fail-on-drop and 3 packet(s) to unapproved destinations were dropped"
            )
        );
        r.dropped = None;
        r.playpen_exit_status = crate::cli::apply_drop_assertion(&mut r, 0, true);
        assert_eq!(
            line(&text_summary(&r)).as_deref(),
            Some(
                "playpen: exiting with status 1: --fail-on-drop and the drop counters were unknown or unreadable, or inconsistent"
            )
        );
        // Without --fail-on-drop, and when the command's own status stands,
        // there is no such line.
        r.drop_assertion = None;
        assert_eq!(line(&text_summary(&r)), None);
        r.drop_assertion = Some(DropAssertion::Unknown);
        r.exit_code = Some(2);
        assert_eq!(line(&text_summary(&r)), None);
    }

    /// A zero count cannot pass when packets to other hosts could fail at
    /// routing, before the firewall; a positive count is still a violation.
    #[test]
    fn uncounted_packets_make_a_zero_count_unknown() {
        let mut r = base();
        r.exit_code = Some(0);
        r.uncounted =
            Some("IPv6 packets to other hosts fail at routing and are not counted (why)".into());
        r.playpen_exit_status = crate::cli::apply_drop_assertion(&mut r, 0, true);
        assert_eq!(r.playpen_exit_status, 1);
        assert_eq!(r.drop_assertion, Some(DropAssertion::Unknown));
        let summary = text_summary(&r);
        assert!(
            summary.contains(
                "playpen: the drop count is incomplete: IPv6 packets to other hosts fail at routing and are not counted (why)\n"
            ),
            "{summary}"
        );
        assert!(
            summary.contains("--fail-on-drop and packets to other hosts may have failed before the firewall could count them"),
            "{summary}"
        );
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert!(
            json["uncounted"]
                .as_str()
                .is_some_and(|w| w.contains("IPv6"))
        );
        let shared = serde_json::to_value(ShareableReport::from(&r)).unwrap_or_default();
        assert!(shared.get("uncounted").is_none(), "{shared}");
        assert_eq!(shared["drop_assertion"], "unknown");
        r.dropped = Some(DropSummary {
            packets: 1,
            destinations: vec![],
            destinations_truncated: true,
            ..DropSummary::default()
        });
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, true), 1);
        assert_eq!(r.drop_assertion, Some(DropAssertion::Violated));
        // Every family had a route: the report says null.
        assert!(serde_json::to_value(base()).unwrap_or_default()["uncounted"].is_null());
    }

    #[test]
    fn contradictory_counter_reaches_json_as_incomplete() {
        let mut report = base();
        report.dropped = Some(crate::ruleset::parse_counters(r#"{"nftables":[{"counter":{"name":"dropped","packets":2}},{"set":{"name":"drop4","elem":[{"elem":{"val":{"concat":["192.0.2.1","tcp",80]},"counter":{"packets":3}}}]}},{"set":{"name":"drop6"}}]}"#).unwrap_or_else(|e| panic!("{e}")));
        let json = serde_json::to_value(report).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(json["dropped"]["packets"], 2);
        assert_eq!(json["dropped"]["destinations_truncated"], true);
    }

    #[test]
    fn contradictory_zero_cannot_pass_ci() {
        let mut r = base();
        r.dropped = Some(DropSummary {
            packets: 0,
            destinations_truncated: true,
            destinations: vec![DroppedDest {
                address: "192.0.2.1".into(),
                protocol: "tcp".into(),
                port: Some(80),
                packets: 1,
            }],
            ..DropSummary::default()
        });
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, true), 1);
        assert_eq!(r.drop_assertion, Some(DropAssertion::Unknown));
        assert!(!text_summary(&r).contains("no packets"));
    }

    #[test]
    fn packets_refused_after_the_end_have_their_own_line_and_do_not_fail_drop_checks() {
        let mut r = base();
        assert!(!text_summary(&r).contains("refused after"));
        r.stopped_by_until = true;
        assert!(
            text_summary(&r).contains("playpen: 0 packet(s) refused after the approval ended\n")
        );
        r.stopped_by_until = false;
        r.refused_after_end = Some(4);
        let t = text_summary(&r);
        assert!(t.contains("playpen: 4 packet(s) refused after the approval ended\n"));
        assert!(t.contains("no packets to unapproved destinations were dropped"));
        assert!(!t.contains("WARNING"));
        assert_eq!(crate::cli::apply_drop_assertion(&mut r, 0, true), 0);
        assert_eq!(r.drop_assertion, Some(DropAssertion::Pass));
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(json["refused_after_end"], 4);
        assert_eq!(json["dropped"]["packets"], 0);
        r.refused_after_end = None;
        assert!(!text_summary(&r).contains("refused after"));
        assert!(serde_json::to_value(&r).unwrap_or_default()["refused_after_end"].is_null());
    }

    #[test]
    fn contacted_fields_only_with_the_option() {
        use crate::contacts::{ContactFields, Contacted, ContactedDest};
        let mut r = base();
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert!(json.get("contacted").is_none() && json.get("contacted_error").is_none());
        assert!(!text_summary(&r).contains("contacted"));
        // Asked for, and nothing ran: both null.
        r.contacts = Some(ContactFields::default());
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert!(json["contacted"].is_null() && json.get("contacted").is_some());
        assert!(json["contacted_error"].is_null() && json.get("contacted_error").is_some());
        r.contacts = Some(ContactFields {
            contacted: Some(Contacted {
                destinations: vec![ContactedDest {
                    address: "192.0.2.7".into(),
                    protocol: "udp".into(),
                    port: 53,
                    packets: 2,
                    answered: true,
                    reset: false,
                }],
                truncated: true,
            }),
            contacted_error: None,
        });
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(
            json["contacted"],
            serde_json::json!({"destinations":[{"address":"192.0.2.7","protocol":"udp","port":53,"packets":2,"answered":true,"reset":false}],"truncated":true})
        );
        let t = text_summary(&r);
        assert!(
            t.contains("playpen: the command contacted 1 approved destination(s); the report lists them in contacted\n"),
            "{t}"
        );
        assert!(
            t.contains("(the list is incomplete or inconsistent)"),
            "{t}"
        );
        r.contacts = Some(ContactFields {
            contacted: None,
            contacted_error: Some("nft could not list the table".into()),
        });
        assert!(
            text_summary(&r).contains(
                "could not read the contacted destinations: nft could not list the table"
            )
        );
        assert_eq!(
            serde_json::to_value(&r).unwrap_or_default()["contacted_error"],
            "nft could not list the table"
        );
    }

    #[test]
    fn quiet_when_nothing_dropped() {
        let t = text_summary(&base());
        assert!(t.contains("exited with status 0"));
        assert!(t.contains("no packets"));
        assert!(!t.contains("WARNING"));
        assert!(!t.contains("capture"));
    }

    #[test]
    fn times_and_capture_in_the_full_report() {
        let mut r = base();
        let at = time::macros::datetime!(2026-11-22 11:00:00.25 +01:00);
        r.started_at = Some(stamp(at));
        assert_eq!(r.started_at.as_deref(), Some("2026-11-22T10:00:00.25Z"));
        r.capture = Some(crate::capture::CaptureReport {
            file: "/w/run.pcap".into(),
            bytes: 24,
            sha256: "ab".into(),
        });
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(json["started_at"], "2026-11-22T10:00:00.25Z");
        assert!(json["ended_at"].is_null());
        assert_eq!(
            json["capture"],
            serde_json::json!({"file": "/w/run.pcap", "bytes": 24, "sha256": "ab"})
        );
        assert!(
            text_summary(&r).contains("playpen: packet capture /w/run.pcap: 24 bytes, sha256 ab\n")
        );
    }

    #[test]
    fn loud_when_something_dropped() {
        let mut r = base();
        r.dropped = Some(DropSummary {
            packets: 3,
            destinations: vec![DroppedDest {
                address: "192.0.2.9".into(),
                protocol: "tcp".into(),
                port: Some(80),
                packets: 3,
            }],
            destinations_truncated: false,
            ..DropSummary::default()
        });
        let t = text_summary(&r);
        assert!(t.contains("WARNING: 3 packet(s)"));
        assert!(t.contains("192.0.2.9 tcp port 80: 3 packet(s)"));
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(json["outcome"], "ran");
        assert_eq!(json["dropped"]["destinations"][0]["port"], 80);
    }

    fn dest(address: &str, protocol: &str, port: Option<u16>, packets: u64) -> DroppedDest {
        DroppedDest {
            address: address.into(),
            protocol: protocol.into(),
            port,
            packets,
        }
    }

    fn addr(address: &str, protocol: &str, packets: u64) -> crate::ruleset::DroppedAddr {
        crate::ruleset::DroppedAddr {
            address: address.into(),
            protocol: protocol.into(),
            packets,
        }
    }

    /// The summary's lines between the WARNING and the closing stars.
    fn drop_lines(r: &Report) -> Vec<String> {
        text_summary(r)
            .lines()
            .skip_while(|l| !l.contains("tried to reach"))
            .skip(1)
            .take_while(|l| !l.contains("*****"))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn a_port_sweep_is_one_line_and_the_real_target_is_named() {
        let mut r = base();
        r.dropped = Some(DropSummary {
            packets: 1025,
            destinations: (1..=1024)
                .map(|port| dest("203.0.113.5", "udp", Some(port), 1))
                .collect(),
            destinations_truncated: true,
            destinations_unlisted: Some(1),
            addresses: Some(vec![
                addr("203.0.113.5", "udp", 1024),
                addr("198.51.100.66", "tcp", 1),
            ]),
            addresses_truncated: false,
            addresses_unlisted: Some(0),
            full: vec!["destinations_ipv4".into()],
        });
        assert_eq!(
            drop_lines(&r),
            [
                "playpen:   203.0.113.5 udp, 1024 ports: 1024 packet(s)",
                "playpen:   198.51.100.66 tcp, port not recorded: 1 packet(s)",
                "playpen:   1 packet(s) have no port in the report: the per-port record is full for IPv4 (it keeps the first 1024 destinations of each family)",
            ]
        );
        let t = text_summary(&r);
        assert!(t.contains("WARNING: 1025 packet(s)"), "{t}");
        assert!(!t.contains("inconsistent"), "{t}");
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(json["dropped"]["addresses"][1]["address"], "198.51.100.66");
        assert_eq!(json["dropped"]["destinations_unlisted"], 1);
        assert_eq!(json["dropped"]["addresses_unlisted"], 0);
        assert_eq!(json["dropped"]["full"][0], "destinations_ipv4");
    }

    #[test]
    fn the_summary_lists_at_most_twenty_and_says_why_packets_are_missing() {
        let mut r = base();
        let addresses: Vec<_> = (0..1024)
            .map(|i| addr(&format!("10.0.{}.{}", i / 256, i % 256), "udp", 1))
            .collect();
        let destinations = (0..1024)
            .map(|i| dest(&format!("10.0.{}.{}", i / 256, i % 256), "udp", Some(53), 1))
            .collect();
        r.dropped = Some(DropSummary {
            packets: 1030,
            destinations,
            destinations_truncated: true,
            destinations_unlisted: Some(6),
            addresses: Some(addresses),
            addresses_truncated: true,
            addresses_unlisted: Some(6),
            full: FULL.iter().map(|f| (*f).to_owned()).collect(),
        });
        let lines = drop_lines(&r);
        assert_eq!(lines.len(), SUMMARY_LINES + 3, "{lines:?}");
        assert_eq!(lines[0], "playpen:   10.0.0.0 udp port 53: 1 packet(s)");
        assert_eq!(
            lines[SUMMARY_LINES],
            "playpen:   and 1004 more; the JSON report (--report FILE) lists every one"
        );
        assert_eq!(
            lines[SUMMARY_LINES + 1],
            "playpen:   6 packet(s) have no port in the report: the per-port record is full for IPv4 and IPv6 (it keeps the first 1024 destinations of each family)"
        );
        assert_eq!(
            lines[SUMMARY_LINES + 2],
            "playpen:   6 packet(s) have no address in the report either: the per-address record is full for IPv4 and IPv6 (it keeps the first 1024 addresses of each family)"
        );
    }

    const FULL: [&str; 4] = crate::ruleset::FULL_NAMES;

    #[test]
    fn ports_partly_recorded_and_other_protocols() {
        let mut r = base();
        r.dropped = Some(DropSummary {
            packets: 9,
            destinations: vec![
                dest("192.0.2.1", "tcp", Some(80), 2),
                dest("192.0.2.1", "tcp", Some(81), 1),
                dest("192.0.2.3", "icmp", None, 1),
            ],
            destinations_truncated: true,
            destinations_unlisted: Some(5),
            addresses: Some(vec![
                addr("192.0.2.1", "tcp", 8),
                addr("192.0.2.3", "icmp", 1),
            ]),
            addresses_truncated: false,
            addresses_unlisted: Some(0),
            full: vec!["destinations_ipv4".into()],
        });
        assert_eq!(
            drop_lines(&r)[..2],
            [
                "playpen:   192.0.2.1 tcp, 2 ports and others not recorded: 8 packet(s)",
                "playpen:   192.0.2.3 icmp: 1 packet(s)",
            ]
        );
        // Packets missing with no full record to explain them.
        if let Some(d) = r.dropped.as_mut() {
            d.full.clear();
        }
        assert_eq!(
            drop_lines(&r).last().map(String::as_str),
            Some("playpen:   (destination breakdown is incomplete or inconsistent)")
        );
    }

    #[test]
    fn a_complete_short_list_has_a_line_per_port() {
        let mut r = base();
        let mut summary = DropSummary {
            packets: 3,
            destinations: vec![
                dest("192.0.2.1", "tcp", Some(80), 2),
                dest("192.0.2.1", "tcp", Some(81), 1),
            ],
            addresses: Some(vec![addr("192.0.2.1", "tcp", 3)]),
            ..DropSummary::default()
        };
        r.dropped = Some(summary.clone());
        assert_eq!(
            drop_lines(&r),
            [
                "playpen:   192.0.2.1 tcp port 80: 2 packet(s)",
                "playpen:   192.0.2.1 tcp port 81: 1 packet(s)",
            ]
        );
        // Past the cap, a line per address.
        summary.destinations = (1..=21)
            .map(|p| dest("192.0.2.1", "tcp", Some(p), 1))
            .collect();
        summary.packets = 21;
        summary.addresses = Some(vec![addr("192.0.2.1", "tcp", 21)]);
        r.dropped = Some(summary);
        assert_eq!(
            drop_lines(&r),
            ["playpen:   192.0.2.1 tcp, 21 ports: 21 packet(s)"]
        );
    }

    #[test]
    fn without_the_address_record_the_summary_lists_destinations_as_before() {
        let mut r = base();
        r.dropped = Some(DropSummary {
            packets: 3,
            destinations: vec![
                dest("192.0.2.9", "tcp", Some(80), 2),
                dest("192.0.2.3", "icmp", None, 1),
            ],
            destinations_truncated: false,
            destinations_unlisted: Some(0),
            addresses: None,
            addresses_truncated: true,
            addresses_unlisted: None,
            full: vec![],
        });
        assert_eq!(
            drop_lines(&r),
            [
                "playpen:   192.0.2.9 tcp port 80: 2 packet(s)",
                "playpen:   192.0.2.3 icmp: 1 packet(s)",
            ]
        );
        if let Some(d) = r.dropped.as_mut() {
            d.packets = 0;
            d.destinations.clear();
        }
        assert!(text_summary(&r).contains("no packets to unapproved destinations were dropped"));
    }

    #[test]
    fn unmapped_lookups_are_listed_with_the_advice_and_mapped_ones_are_not() {
        let mut r = base();
        assert!(!text_summary(&r).contains("looked up"));
        let entry = |name: &str, count, mapped| LookedUp {
            name: name.into(),
            count,
            mapped,
        };
        r.lookups = Some(Lookups {
            names: vec![
                entry("svc.example.test", 4, true),
                entry("unmapped.example", 2, false),
                // An escape sequence, as the stub writes it, and one that
                // reached the report raw (it cannot from the stub).
                entry("\\027\\0930\\059x\\007.test", 1, false),
                entry("\x1b[2J", 1, false),
            ],
            truncated: true,
        });
        let t = text_summary(&r);
        assert!(
            t.contains("playpen: The command looked up names that have no --host mapping:\n"),
            "{t}"
        );
        assert!(
            t.contains("playpen:   unmapped.example: 2 lookup(s)\n"),
            "{t}"
        );
        assert!(
            t.contains("playpen:   \\027\\0930\\059x\\007.test: 1 lookup(s)\n"),
            "{t}"
        );
        assert!(t.contains("(a name playpen cannot show)"), "{t}");
        assert!(!t.contains('\x1b'), "{t}");
        assert!(!t.contains("svc.example.test"), "{t}");
        assert!(t.contains("playpen keeps 256 names"), "{t}");
        assert!(t.contains("map it with --host NAME=ADDR"), "{t}");
        let json = serde_json::to_value(&r).unwrap_or_default();
        assert_eq!(json["lookups"]["names"][1]["name"], "unmapped.example");
        assert_eq!(json["lookups"]["names"][1]["count"], 2);
        assert_eq!(json["lookups"]["names"][0]["mapped"], true);
        assert_eq!(json["lookups"]["truncated"], true);
        r.lookups = None;
        r.lookups_error = Some("the DNS stub ended before the end of the run".into());
        assert!(text_summary(&r).contains(
            "could not read the names the command looked up: the DNS stub ended before the end of the run"
        ));
    }
}
