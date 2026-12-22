//! The namespace mechanism: build the sandbox, run the command in it, tear
//! it down and read the drop counters.
//!
//! Process tree (each arrow is a `fork`):
//!
//! ```text
//! playpen (P, host namespaces)
//!  └─ C   new user + network namespace, mapped root inside, and in it the
//!     │   sandbox's network namespace in VSOCK mode local (see
//!     │   [`crate::vsock`]); loads the ruleset, later reads the counters.
//!     │   Never runs user code.
//!     ├─ D   the DNS stub on 127.0.0.1 port 53 (see `dns_stub`); binds,
//!     │      then drops every capability and, with Landlock, confines
//!     │      itself to its descriptors; answers `--host` names only.
//!     └─ S   unshares a PID namespace, waits for its init.
//!        └─ I   PID 1 of the new PID namespace, in a private mount
//!           │   namespace: mounts /proc, the resolver files, hides host
//!           │   daemon sockets; forwards signals, reaps orphans.
//!           └─ X   nested user namespace mapped back to the caller's own
//!                  uid/gid, no capabilities, no_new_privs; execs the command.
//!  └─ W   only when the command shares the caller's terminal job: stays
//!         in P's process group and reports the signals it is sent.
//! ```
//!
//! `pasta` is started by P after C reports the ruleset is loaded and
//! verified, and attaches to C's namespaces. Until that moment the network
//! namespace has nothing but `lo`, so there is no window in which traffic
//! could leave unfiltered. Under `--no-network` C adds the discard
//! interface after the ruleset instead, and with pasta C adds the default
//! routes pasta did not, before the command exists (see
//! [`crate::routes`]); either failure is reported as `uncounted WHY`.
//!
//! Children report to P over one pipe with one line per event; P talks to C
//! over another pipe (the byte `g` means "go", end of file means "abort").
//! After "go" the same pipe reaches I: `f` asks it to freeze (SIGSTOP)
//! every process in the sandbox, `t` to thaw the ones it froze. P sends
//! them when it is suspended (Ctrl-Z) and continued, so the command never
//! runs while P, which enforces the end time and re-reads the pass, is
//! stopped. The signals P passes on to the command travel on this pipe
//! too, one byte each (see [`signal_byte`]). This distinguishes forwarded
//! signals from copies received by helpers in the caller's process group.
//! When the command shares that group, a signal sent to the whole group has
//! reached the command already; [`Witness`] says how P tells.
//! P also sends `b` every second. When I hears nothing from P for
//! [`SILENCE_LIMIT`] (P was stopped with SIGSTOP, which it cannot catch,
//! or is stuck), I freezes the sandbox by itself until P is heard again.
//!
//! P has a third pipe, to C alone (I never sees it). When P decides to stop
//! the command because the approval ended or the pass withdrew it, it sends
//! [`CUT`] there. C adds the one element of the ruleset's `cut` set, which
//! refuses every packet that is not loopback, and answers `cut` on the
//! report pipe. Only then does P print the notice and send SIGTERM (see
//! [`Cut`]). From the approval's end time the ruleset refuses the same
//! traffic by itself, whatever P does.
//!
//! With [`Plan::watch_drops`], C also reads the drop counter every
//! [`live_drops::INTERVAL`] while the command runs and sends each new
//! dropped destination on the report pipe as `denied JSON`; P passes it on
//! ([`Events::denied`]).
//!
//! With [`Plan::on_drop`] the ruleset closes all egress by itself at the
//! first packet it drops (see [`crate::tripwire`]). The first reading that
//! finds the drop counter above zero also sends `tripped JSON`. P reports
//! it ([`Events::tripped`]), and with [`OnDrop::Stop`] stops the command as
//! at the end time: [`CUT`] (the element is there already, so nothing
//! changes), the notice, SIGTERM, the grace, SIGKILL.

use std::ffi::OsString;
use std::fs;
use std::fs::File;
use std::io::Write as _;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) use crate::tool_start::ToolCommand;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::mount::{MsFlags, mount};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::pty::{Winsize, openpty};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl;
use nix::sys::signal::{SigSet, SigmaskHow, Signal, kill, sigprocmask};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::socket::{AddressFamily, SockFlag, SockProtocol, SockType, socket};
use nix::sys::termios::tcgetattr;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{
    ForkResult, Gid, Pid, Uid, getgid, getpgrp, getpid, getppid, getuid, pipe2, read,
};

use crate::approval::Approval;
use crate::live_drops::{self, LiveDrops};
use crate::pass::{PassWatch, Recheck};
use crate::resolver::{self, HostEntry};
use crate::ruleset::{self, DropSummary, Instrumentation};
use crate::tripwire::OnDrop;

/// How long the command gets between SIGTERM and SIGKILL when the approval
/// ends.
pub const GRACE: Duration = Duration::from_secs(3);

/// Signals P and I pass on to the command.
const FORWARDED: [Signal; 7] = [
    Signal::SIGINT,
    Signal::SIGTERM,
    Signal::SIGHUP,
    Signal::SIGQUIT,
    Signal::SIGUSR1,
    Signal::SIGUSR2,
    Signal::SIGWINCH,
];

/// `si_code` of signals the kernel generated itself, for example a terminal's
/// Ctrl-C. In attached mode the terminal already signals its foreground job.
const SI_KERNEL: i32 = 0x80;

/// `si_code` of a signal sent with `kill(2)`, the only call that can address
/// a whole process group.
const SI_USER: i32 = 0;

/// How long a signal I received from outside its PID namespace counts
/// against a group send, from the moment P read I's report.
const CONTROL_WINDOW: Duration = Duration::from_millis(500);

/// How long P waits for W or I to answer [`SYNC`]. Without an answer P
/// passes the signal on, as it did before there was a witness.
const SYNC_LIMIT: Duration = Duration::from_secs(1);

/// Everything the sandbox needs to know. Built and checked by the CLI.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent settings of one run, each from its own option"
)]
pub struct Plan {
    /// Optional private loopback HTTP response for offline runs.
    pub fixture: Option<crate::fixture::Fixture>,
    /// What is approved.
    pub approval: Approval,
    /// `--host` entries.
    pub hosts: Vec<HostEntry>,
    /// Whether to attach pasta (false for `--no-network`).
    pub network: bool,
    /// Number of grants instrumented for first-match packet counts.
    pub grant_counters: usize,
    /// Record the destinations the command contacts through a grant
    /// (`--report-contacts`).
    pub report_contacts: bool,
    /// Addresses to add to `lo` before the ruleset loads (test aid).
    pub lo_addrs: Vec<IpAddr>,
    /// Extra paths to hide from the command (`--hide`).
    pub hide: Vec<PathBuf>,
    /// Host paths brought back in deliberately (`--expose`, `--display`):
    /// bound into place over the mount layer and let through Landlock.
    /// Canonical, existing paths.
    pub exposed: Vec<PathBuf>,
    /// Refuse connections to host Unix sockets with Landlock (false for
    /// `--without-landlock`, which also walks `/run`, `/tmp` and `/var/tmp`
    /// for sockets to cover).
    pub landlock: bool,
    /// Run the command in a new session without a controlling terminal
    /// (`--new-session`, or automatically where `TIOCSTI` is allowed), so
    /// it cannot push input into the caller's terminal.
    pub new_session: bool,
    /// The command and its arguments.
    pub command: Vec<OsString>,
    /// The `nft` binary.
    pub nft: PathBuf,
    /// The `pasta` binary.
    pub pasta: PathBuf,
    /// With `--capture`: the file pasta writes its packet capture to.
    pub capture: Option<std::sync::Arc<crate::capture::Capture>>,
    /// With `--pass`: the pass file to re-read while the command runs. A
    /// re-read can stop the run, never change the rules.
    pub watch: Option<PassWatch>,
    /// With `--pass`: how the pass's directory is kept from the command,
    /// unless it is hidden already or `--pass-dir-writable` was given.
    pub pass_dir: Option<DirGuard>,
    /// With `--events-fd`, `--live-drops` or `--on-drop`: C reads the drop
    /// counter every [`crate::live_drops::INTERVAL`] while the command
    /// runs, and P reports each new dropped destination
    /// ([`Events::denied`]).
    pub watch_drops: bool,
    /// With `--on-drop`: the ruleset closes all egress at the first packet
    /// it drops, and needs [`Plan::watch_drops`] for P to learn of it.
    pub on_drop: Option<OnDrop>,
    /// With `--pass-broker`: the socket P serves the pass on (see
    /// [`crate::broker`]). Its path must be in [`Plan::exposed`].
    pub broker: Option<std::sync::Arc<crate::broker::Broker>>,
    /// With `--pass-broker`: the hallpass state directory, hidden from the
    /// command unless it is hidden already.
    pub state_dir: Option<DirGuard>,
    /// Directories bound onto themselves inside, shallowest first, so the
    /// command can neither rename nor remove them (see [`pinned_dirs`]).
    pub pinned: Vec<PathBuf>,
    /// With `--profile native`: the command runs as this subordinate ID,
    /// not as the caller ([`crate::identity`]).
    pub workload: Option<crate::identity::Workload>,
    /// `--profile native`: the private root and the allowlisted
    /// environment; the command's ID is [`Plan::workload`]'s, or the
    /// caller's without one (`--identity caller`).
    pub native: bool,
    /// With `--profile native`: the command's private home
    /// ([`crate::root::home_for`]).
    pub home: Option<PathBuf>,
    /// With `--profile native`: the `--ro` grants, canonical, shallowest
    /// first ([`crate::grants`]).
    pub grants: Vec<crate::grants::Object>,
    /// Files in the grants shown as readable copies (empty with
    /// `--identity caller`, which reads them as the caller).
    pub substitutes: Vec<crate::grants::Object>,
    /// With a subordinate ID: this playpen's executable when the command's
    /// ID could not run it, shown at its path as a copy it can
    /// ([`crate::grants::own_copy`]; bn-2y72).
    pub own_copy: Option<crate::grants::Object>,
    /// `--workspace-copy` or `--workspace-overlay`: where the workspace goes
    /// inside and what P made for it.
    pub workspace: Option<WorkspacePlan>,
    /// `--env`: under `native` added to the allowlisted environment
    /// ([`crate::environ`]); under the default profile a `NAME=VALUE` sets
    /// the variable and a bare `NAME` changes nothing. Under both, the last
    /// option for a name decides ([`crate::environ::deciding`]).
    pub env: Vec<crate::environ::EnvArg>,
    /// `PLAYPEN_TEST_OPEN_DIR`, for the tests only (bn-cwk).
    pub test_open_dir: TestOpenDir,
    /// Under `--profile native`: the memory and task ceilings of the run's
    /// cgroup ([`crate::cgroup`]).
    pub limits: Option<crate::cgroup::Limits>,
    /// Under `--profile observed-native`: the service and what the
    /// launcher grants itself ([`ObservePlan`]).
    pub observe: Option<ObservePlan>,
}

/// What `--profile observed-native` adds to the plan (bn-1szh).
#[derive(Debug, Clone)]
pub struct ObservePlan {
    /// The installed service, checked ([`crate::observed::preflight`]).
    pub service: crate::observed::Service,
    /// The grants of the objects the launcher holds open for the run
    /// ([`crate::observed::Held`]).
    pub held: Vec<crate::observer::policy::Grant>,
    /// The run's label in the service's status log.
    pub label: String,
    /// For the tests only (`PLAYPEN_TEST_STOP_BEFORE_ENROLL`): P stops
    /// itself with `SIGSTOP` just before it sends `ENROLL`, so a test can
    /// see that nothing of the command runs before (ADM-02).
    pub stop_before_enroll: bool,
}

/// For the tests only (`PLAYPEN_TEST_OPEN_DIR=on`, bn-cwk): a
/// world-writable directory `/open` in the native private root.
///
/// It lies outside every Landlock rule, on the root's writable tmpfs, so
/// a test can tell Landlock's refusal from the mounts' and modes': they
/// would let the command write there. The file rules stay on: there is
/// no way to turn them off at run time, in any build (review cr-1lm7fj
/// removed one), so the directory gives the command nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestOpenDir {
    /// No `/open` (every real run).
    Absent,
    /// `/open`, under the file rules.
    Present,
}

/// The variable that sets [`TestOpenDir`].
pub const TEST_OPEN_DIR: &str = "PLAYPEN_TEST_OPEN_DIR";

impl TestOpenDir {
    /// From [`TEST_OPEN_DIR`]: unset or `on`; without `--profile native`
    /// always [`Self::Absent`].
    ///
    /// # Errors
    /// On any other value under `--profile native`.
    pub fn from_env(native: bool) -> Result<Self, String> {
        let v = std::env::var_os(TEST_OPEN_DIR);
        Self::from_value(native, v.as_deref())
    }

    /// As [`Self::from_env`], for `value`.
    ///
    /// # Errors
    /// As [`Self::from_env`].
    pub fn from_value(native: bool, value: Option<&std::ffi::OsStr>) -> Result<Self, String> {
        match (native, value.map(std::ffi::OsStr::to_str)) {
            (false, _) | (true, None) => Ok(Self::Absent),
            (true, Some(Some("on"))) => Ok(Self::Present),
            (true, Some(_)) => Err(format!("{TEST_OPEN_DIR} takes only on")),
        }
    }
}

/// Every directory from the one below `/` down to each of `dirs`, with
/// symbolic links resolved, shallowest first.
///
/// Each is bound onto itself inside the sandbox. A directory that is a
/// mount point in the command's mount namespace cannot be renamed or
/// removed (`EBUSY`), and the command holds no capability over those
/// mounts, so it cannot unmount them. So no path to the pass's directory
/// or the hallpass state directory can be made to lead elsewhere from
/// inside, while what is in them stays as writable as before.
pub fn pinned_dirs<'a>(dirs: impl IntoIterator<Item = &'a Path>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = dirs
        .into_iter()
        .map(|d| fs::canonicalize(d).unwrap_or_else(|_| d.to_path_buf()))
        .flat_map(|d| {
            d.ancestors()
                .filter(|a| a.parent().is_some())
                .map(Path::to_path_buf)
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    out.dedup();
    out
}

/// Binds `dir` onto itself, recursively so every mount below it stays as
/// it is, and writable as it was: it becomes a mount point the command
/// cannot rename, remove or unmount.
fn pin_dir(dir: &Path) -> Result<(), String> {
    mount(
        Some(dir),
        dir,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| format!("cannot keep the command from moving {}: {e}", dir.display()))
}

/// The working directory again, through the mounts just made: a bind of
/// one of its ancestors leaves the old working directory in the tree
/// below, where the masks above do not apply. Refuses when the path now
/// leads to another directory.
fn reenter_cwd(plan: &Plan) -> Result<(), String> {
    let Ok(cwd) = std::env::current_dir() else {
        return Ok(());
    };
    if !plan.pinned.iter().any(|p| cwd.starts_with(p)) {
        return Ok(());
    }
    let before = nix::sys::stat::stat(".")
        .map_err(|e| format!("cannot inspect the working directory: {e}"))?;
    nix::unistd::chdir(&cwd).map_err(|e| {
        format!(
            "cannot enter the working directory {} again: {e}",
            cwd.display()
        )
    })?;
    let after = nix::sys::stat::stat(".")
        .map_err(|e| format!("cannot inspect the working directory: {e}"))?;
    if (before.st_dev, before.st_ino) == (after.st_dev, after.st_ino) {
        Ok(())
    } else {
        Err(format!(
            "the working directory {} is hidden inside the sandbox (by --hide or the pass's guard); run from another directory",
            cwd.display()
        ))
    }
}

/// A directory that the command must not change, and what it sees of it.
///
/// Mounted before the mount layer, while the path still leads to the real
/// directory, and before the hidden paths, so the `/dev/null` binds over
/// the files in it go on top.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirGuard {
    /// The directory bound onto itself, read-only: the command reads what
    /// is in it, and can create, rename, link or remove no entry, nor write
    /// a file in it.
    ReadOnly(PathBuf),
    /// An empty read-only tmpfs over it, as with `--hide`.
    Hidden(PathBuf),
}

/// `--workspace-copy` or `--workspace-overlay` in the plan.
///
/// The directory's host path, where the workspace appears inside, and the
/// copy P made (with an overlay, its lower layer), which stage I must find
/// again.
#[derive(Debug, Clone)]
pub struct WorkspacePlan {
    /// The host directory, canonical.
    pub host: PathBuf,
    /// The copy in the run's directory.
    pub copy: crate::grants::Object,
    /// A copy, or an overlay over it.
    pub kind: crate::workspace::Kind,
    /// With an overlay: its upper tmpfs's bound (`--write-max`).
    pub write_max: Option<crate::overlay::Bound>,
}

impl Plan {
    fn grant_counter_count(&self) -> usize {
        self.grant_counters
            .min(self.approval.rules().len())
            .min(crate::grant_use::LIMIT)
    }

    /// What the ruleset of this run holds beyond the approval: P renders
    /// it, and C verifies it and reads its counters at teardown.
    fn instrumentation(&self) -> Instrumentation {
        Instrumentation {
            grant_counters: self.grant_counter_count(),
            record_contacts: self.report_contacts,
            tripwire: self.on_drop.is_some(),
        }
    }
}

/// How the command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandStatus {
    /// Exited with this code.
    Exited(i32),
    /// Killed by this signal number.
    Signaled(i32),
}

/// The result of a run in which the command was started.
#[derive(Debug, Clone)]
pub struct RunResult {
    /// How the command ended.
    pub status: CommandStatus,
    /// True when playpen stopped the command because the approval ended.
    pub stopped_by_until: bool,
    /// Why playpen stopped the command after re-reading the pass, if it did.
    pub stopped_by_pass: Option<String>,
    /// The drop counters, or why they could not be read.
    pub drops: Result<DropSummary, String>,
    /// Observed per-grant packet counts in instrumentation order.
    pub grant_packets: Vec<Option<u64>>,
    /// The names the command looked up, or why they could not be read.
    pub lookups: Result<crate::dns_stub::Lookups, String>,
    /// Packets the time rule or the cut refused on their way out; `None`
    /// when the counters could not be read.
    pub refused_after_end: Option<u64>,
    /// With `--pass-broker`: what the broker did, when it said.
    pub broker: Option<crate::broker::Stats>,
    /// With `--pass-broker`: why the broker was left running, when
    /// `SIGKILL` did not end it (bn-1wqu).
    pub broker_left: Option<String>,
    /// With `--on-drop stop`: playpen stopped the command because it could
    /// no longer read the drop counters, and why (bn-1wqu).
    pub stopped_blind: Option<String>,
    /// What C left running, each with why: an `nft` that `SIGKILL` did not
    /// end (bn-1wqu, review finding 2: said whether or not the run has a
    /// cgroup of its own).
    pub left_running: Vec<String>,
    /// With `--report-contacts`: the destinations the command contacted
    /// through a grant, or why they could not be read. `None` without it.
    pub contacts: Option<Result<crate::contacts::Contacted, String>>,
    /// With `--on-drop`: the destinations a reading found when the cut
    /// tripped, if a reading did.
    pub tripped_by: Option<Vec<ruleset::DroppedDest>>,
    /// True when playpen stopped the command because the cut tripped
    /// (`--on-drop stop`).
    pub stopped_by_drop: bool,
    /// Packets the cut alone refused on their way out; `None` when the
    /// counter could not be read.
    pub cut_packets: Option<u64>,
    /// Why packets to other hosts may have failed at routing, before the
    /// ruleset could count them; `None` when every address family had a
    /// route (see [`crate::routes`]).
    pub uncounted: Option<String>,
    /// Under `--profile native`: what the run's cgroup recorded
    /// ([`crate::cgroup`]).
    pub resources: Option<crate::cgroup::Usage>,
    /// Under `--profile native`: what the sandbox's stages reported setting
    /// up (bn-1ze).
    pub reported: Reported,
    /// Under `--profile observed-native`: the run the service enrolled.
    pub observed: Option<crate::observed::Enrolled>,
    /// Under `--profile observed-native`: the service said it was ending
    /// the run, and why (bn-1yt3).
    pub stopped_by_observer: Option<crate::observer::respond::Ending>,
}

/// What the sandbox's stages reported setting up for a native run, each
/// part said by the stage that did it, just after it did; `None` for a
/// part not said (bn-1ze, review cr-d15j48).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reported {
    /// The command's user and group IDs on the host, from X once its
    /// privilege drop was verified.
    pub ids: Option<(u32, u32)>,
    /// The entries of `/` in the private root, from I once it entered it.
    pub root_entries: Option<Vec<String>>,
    /// The Landlock rules X installed, as `[path, rights]`.
    pub landlock: Option<Vec<(String, u64)>>,
    /// The system call filter X installed: instructions and digest.
    pub seccomp: Option<(usize, String)>,
}

/// Whether egress was closed in the firewall when playpen began to stop
/// the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cut {
    /// The ruleset refuses every packet that is not loopback, in both
    /// directions, from before the notice and SIGTERM on. Also when the
    /// sandbox was gone already, so nothing in it could send.
    Closed,
    /// The setup process could not add the cut, or did not confirm it
    /// within [`CUT_LIMIT`]; the text says which. The sandbox is killed at
    /// once instead, without the grace.
    Failed(String),
}

/// Why the command did not run, or what went wrong after it started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunError {
    /// The sandbox could not be built; the command was never started.
    NotStarted(String),
    /// Execution may have occurred, and the supervisor lacks complete evidence.
    Failed(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotStarted(m) => write!(f, "{m}; nothing was run"),
            Self::Failed(m) => f.write_str(m),
        }
    }
}

/// Things P reports while the command runs.
pub trait Events {
    /// Close any supervisor-only event writer in the freshly forked setup child.
    fn in_setup_child(&mut self) {}
    /// Validate any caller-supplied scope pin immediately before releasing the child.
    ///
    /// # Errors
    /// A changed or withdrawn scope prevents launch.
    fn before_start(&mut self) -> Result<(), String> {
        Ok(())
    }
    /// The sandbox is ready and the command is about to start.
    fn starting(&mut self);
    /// The command was released ("go" was sent) at `at`.
    fn released(&mut self, _at: time::OffsetDateTime) {}
    /// P learned at `at` that the command had ended: from init's report of
    /// its exit status, or from the end of the sandbox when none came.
    fn ended(&mut self, _at: time::OffsetDateTime) {}
    /// The approval ended; egress is closed as `cut` says, and the command
    /// is being stopped.
    fn until_reached(&mut self, cut: &Cut);
    /// Approved addresses that turned out to be the sandbox's own: pasta
    /// gave them to its interface, so connections to them stay inside.
    fn own_addresses(&mut self, _addresses: &[IpAddr]) {}
    /// Packets to other hosts fail at routing in this sandbox and are not
    /// counted, for the reason given (see [`crate::routes`]). Said once,
    /// after [`Events::starting`].
    fn uncounted(&mut self, _why: &str) {}
    /// C found the sandbox's VSOCK mode (see [`crate::vsock`]). Said before
    /// [`Events::starting`], and also when the run stops for it
    /// ([`crate::vsock::Mode::Global`]).
    fn vsock(&mut self, _mode: crate::vsock::Mode) {}
    /// Native: what ends the run if playpen itself dies, said before the
    /// command starts.
    fn launcher_death(&mut self, _how: crate::hold::LauncherDeath) {}
    /// Native, with the kernel's hold ([`crate::hold`]): P saw I, PID 1 of
    /// the run's PID namespace, end on its pidfd after C ended. The kernel
    /// ends that process only once every other process of the namespace is
    /// gone, so no process of the run is left
    /// ([`crate::slots::Slot::release_ended`], bn-33em). Said on every
    /// outcome that got that far, a failed run's included.
    fn namespace_ended(&mut self) {}
    /// A re-read of the pass found an edit that changes nothing in use.
    fn pass_edited(&mut self, message: &str);
    /// A re-read of the pass withdrew the approval; egress is closed as
    /// `cut` says, and the command is being stopped for this reason.
    fn pass_withdrawn(&mut self, reason: &str, cut: &Cut);
    /// With [`Plan::watch_drops`]: a reading while the command ran found
    /// packets dropped to `denied`, a destination not reported before.
    /// `packets` is the count at that reading.
    fn denied(&mut self, _denied: &live_drops::Denied) {}
    /// With [`Plan::watch_drops`]: the drop counter could not be read while
    /// the command ran, for the reason given. Said once; later readings are
    /// still tried.
    fn denied_unreadable(&mut self, _why: &str) {}
    /// With [`Plan::on_drop`]: a reading found that a dropped packet has
    /// closed all egress, sent to one of `tripped_by` (empty when the
    /// reading could not list them). With `stopping`, the command is being
    /// stopped and egress is closed as it says; without, the command keeps
    /// running. Said once, and not when the command is being stopped
    /// already or has ended.
    fn tripped(&mut self, _tripped_by: &[ruleset::DroppedDest], _stopping: Option<&Cut>) {}
    /// A pipe that holds back records for a slow reader (`--events-fd`),
    /// while some wait: P's loop polls it for room and then calls
    /// [`Events::flush`]. P never blocks on the pipe.
    fn backlog(&self) -> Option<std::cell::Ref<'_, std::fs::File>> {
        None
    }
    /// Writes what the pipe of [`Events::backlog`] takes now; never waits.
    fn flush(&mut self) {}
}

/// Number of threads in this process, from `/proc/self/status`.
///
/// # Errors
/// When the file cannot be read.
pub fn thread_count() -> Result<u32, String> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("cannot read /proc/self/status: {e}"))?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| "no Threads: line in /proc/self/status".to_owned())
}

/// Marks every inherited descriptor above stderr close-on-exec, so the
/// command gets stdin, stdout and stderr and nothing else (an inherited
/// socket could belong to the host's network namespace).
fn cloexec_inherited_fds() -> Result<(), String> {
    let entries =
        fs::read_dir("/proc/self/fd").map_err(|e| format!("cannot list /proc/self/fd: {e}"))?;
    let fds: Vec<i32> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
        .filter(|&fd| fd > 2)
        .collect();
    for fd in fds {
        // SAFETY: `fd` came from /proc/self/fd a moment ago; nothing in this
        // single-threaded process closes descriptors in between, and we only
        // set a flag on it through a borrowed handle that does not outlive
        // this statement. The directory handle used for the listing is
        // already closed; if `fd` was that one, fcntl fails with EBADF, which
        // we ignore.
        let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
        let _ = fcntl(borrowed, FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC));
    }
    Ok(())
}

pub(crate) fn write_line(fd: &OwnedFd, line: &str) {
    let mut bytes = line.replace('\n', " ").into_bytes();
    bytes.push(b'\n');
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        match nix::unistd::write(fd, rest) {
            Ok(n) => rest = &rest[n..],
            Err(Errno::EINTR) => {}
            Err(_) => return,
        }
    }
}

fn send_byte(fd: &OwnedFd, b: u8) {
    loop {
        match nix::unistd::write(fd, &[b]) {
            Err(Errno::EINTR) => {}
            _ => return,
        }
    }
}

fn write_file(path: &str, contents: &str) -> Result<(), String> {
    fs::write(path, contents).map_err(|e| format!("cannot write {path}: {e}"))
}

fn exit_now(code: i32) -> ! {
    std::process::exit(code)
}

/// Forks. The caller must be single-threaded.
pub(crate) fn fork_checked() -> Result<ForkResult, String> {
    // SAFETY: only the pass broker starts threads, and it never forks; P
    // checks that the process is single-threaded before the first fork
    // (`run` refuses otherwise), so every process that forks is
    // single-threaded when it does. In a
    // single-threaded process there is no lock another thread could hold
    // across the fork, so the child may allocate and run ordinary Rust code.
    unsafe { nix::unistd::fork() }.map_err(|e| format!("fork failed: {e}"))
}

/// Signals P, C, S and I block and read from a signalfd (I) or leave
/// pending (C, S). Job-control signals are included so that only the
/// command can be stopped by the terminal: P handles SIGTSTP itself (see
/// the module comment), and never stops for terminal input or output.
fn blocked_set() -> SigSet {
    let mut set = SigSet::empty();
    for s in FORWARDED {
        set.add(s);
    }
    for s in [
        Signal::SIGCHLD,
        Signal::SIGTSTP,
        Signal::SIGCONT,
        Signal::SIGTTIN,
        Signal::SIGTTOU,
    ] {
        set.add(s);
    }
    set
}

/// Refuses standard input, output or error that is a socket or a packet
/// device through which the command could reach the network outside the
/// filter.
///
/// First, under every profile (the hostile preview checks the same in
/// `cli::hostile`): a character device of a packet driver (tun and tap,
/// macvtap and ipvtap, vhost, PPP, RDMA, VFIO, UIO), or one whose driver
/// cannot be named, which writes, `ioctl`s and mappings on it can turn
/// into packets on the host's network with no socket at all
/// ([`crate::packet_device`], bn-1zpi).
///
/// They come from the caller, so they belong to the host's network
/// namespace, and stay there whatever the command does with them. Allowed:
/// anything that is not a socket, and Unix sockets (connecting one, or
/// sending by address, to a socket of the host is refused by Landlock, for
/// pathname and abstract addresses alike). Refused: every IP socket.
/// A UDP socket can send to any address even when connected; a TCP socket
/// can be connected to any address, and a connected one too, because
/// `connect` with `AF_UNSPEC` dissolves the connection first. Every other
/// address family is refused as well.
///
/// Without Landlock (`landlock` false) nothing refuses those connections,
/// and the host's abstract sockets, which the sandbox's own network
/// namespace does not have, are reachable through a socket made outside.
/// Then a Unix socket is let in only if it cannot be pointed anywhere: a
/// connected stream or sequenced-packet socket, or a listening one.
///
/// # Errors
/// With a message saying which descriptor and what to do.
pub fn check_stdio(landlock: bool) -> Result<(), String> {
    use nix::sys::socket::{SockaddrLike as _, SockaddrStorage, getpeername, getsockname};
    use nix::sys::socket::{getsockopt, sockopt};
    use std::os::fd::AsRawFd as _;
    crate::packet_device::check_stdio()?;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let fds = [
        ("standard input", stdin.as_fd()),
        ("standard output", stdout.as_fd()),
        ("standard error", stderr.as_fd()),
    ];
    for (name, fd) in fds {
        let Ok(st) = nix::sys::stat::fstat(fd) else {
            continue;
        };
        if st.st_mode & libc::S_IFMT != libc::S_IFSOCK {
            continue;
        }
        let raw = fd.as_raw_fd();
        let family = getsockname::<SockaddrStorage>(raw)
            .ok()
            .and_then(|a| a.family());
        let ty = getsockopt(&fd, sockopt::SockType).ok();
        let listening = getsockopt(&fd, sockopt::AcceptConn).unwrap_or(false);
        let connected = getpeername::<SockaddrStorage>(raw).is_ok();
        let what = match family {
            Some(AddressFamily::Unix) => {
                let fixed = listening
                    || (connected && matches!(ty, Some(SockType::Stream | SockType::SeqPacket)));
                if landlock || fixed {
                    continue;
                }
                "a Unix socket that is not a connected stream, which (with --without-landlock) the command could connect to any Unix socket of the host, abstract ones included"
            }
            Some(AddressFamily::Inet | AddressFamily::Inet6) => match ty {
                Some(SockType::Stream) if listening => {
                    "a listening TCP socket, through which anyone could connect to the command"
                }
                Some(SockType::Stream) if connected => {
                    "a connected TCP socket, which the command could disconnect and connect again to any address"
                }
                Some(SockType::Stream) => {
                    "an unconnected TCP socket, which the command could connect to any address"
                }
                _ => {
                    "a datagram or raw IP socket, through which the command could send to any address"
                }
            },
            _ => "a socket of a kind playpen does not let through (not a Unix socket)",
        };
        return Err(format!(
            "{name} is {what}, outside the filter: it belongs to the host's network. Give the command a pipe, a file or a terminal instead (for example add `| cat`, or `< /dev/null`)"
        ));
    }
    Ok(())
}

/// Under `--profile native`: refuses a directory or `O_PATH` standard stream.
///
/// The command keeps its standard streams across `pivot_root`, and could
/// open files under such a descriptor, outside its private root.
///
/// # Errors
/// Naming the stream.
pub fn check_native_stdio() -> Result<(), String> {
    use std::os::fd::AsFd as _;
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    for (name, fd) in [
        ("standard input", stdin.as_fd()),
        ("standard output", stdout.as_fd()),
        ("standard error", stderr.as_fd()),
    ] {
        let Ok(st) = nix::sys::stat::fstat(fd) else {
            continue;
        };
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let path_only = fcntl(fd, FcntlArg::F_GETFL)
            .is_ok_and(|f| OFlag::from_bits_retain(f).contains(OFlag::O_PATH));
        if is_dir || path_only {
            return Err(format!(
                "{name} is {}, through which the command could open host files outside its private root (--profile native); give it a pipe, a file or a terminal instead",
                if is_dir {
                    "a directory"
                } else {
                    "an O_PATH descriptor"
                }
            ));
        }
    }
    Ok(())
}

/// Byte P sends I: stop every process in the sandbox.
const FREEZE: u8 = b'f';
/// Byte P sends I: continue the processes it stopped.
const THAW: u8 = b't';
/// Byte P sends C: build the PID namespace and start the command.
const GO: u8 = b'g';
/// Under `--profile observed-native`, the byte P sends I once the observer
/// service enrolled the run: start the command. Until then I, parked after
/// building the root, starts nothing (bn-1szh).
const RELEASE: u8 = b'r';
/// Byte P sends I every [`BEAT_INTERVAL`] while the command runs: P is
/// running, so the end time and the pass are being watched.
const BEAT: u8 = b'b';

/// P asks I to decide whether a keyboard stop belongs to an inner job or to
/// the whole playpen invocation.
const PRIVATE_TSTP: u8 = b'z';

/// Byte P sends W and I: report every signal received so far, then answer.
const SYNC: u8 = b'q';

/// Byte W answers [`SYNC`] with, after its reports.
const SYNCED: u8 = b'k';

/// Added to a [`signal_byte`] when P's whole process group was sent the
/// signal: I passes it on only if the command has left that group.
const GROUP_SENT: u8 = 0x10;

/// Byte P sends C on their own pipe: close all egress in the firewall now,
/// and answer `cut` (or `cuterr WHY`) on the report pipe.
const CUT: u8 = b'x';

/// How long P waits for C to confirm [`CUT`]. Adding the element takes
/// milliseconds; without an answer in this time P kills the sandbox
/// instead of giving the command the grace (see [`Cut::Failed`]).
pub const CUT_LIMIT: Duration = Duration::from_secs(2);

/// How long C lets nft take to add the cut and confirm it
/// ([`close_egress_within`]); past it nft is killed and C answers P with
/// why. Under [`CUT_LIMIT`], so P learns why rather than that C did not
/// answer, unless nft cannot be killed (in uninterruptible sleep): C then
/// names it as left running ([`run_bounded`], bn-j5kv).
const C_CUT_WITHIN: Duration = Duration::from_millis(1500);
const _: () = assert!(C_CUT_WITHIN.as_millis() < CUT_LIMIT.as_millis());

/// How often P tells I that it is running.
const BEAT_INTERVAL: Duration = Duration::from_secs(1);

/// How long I lets the command run without a sign of P before it freezes
/// the sandbox.
///
/// P is silent when it is stopped (SIGSTOP cannot be caught,
/// so P cannot ask for the freeze as it does for Ctrl-Z) or stuck; nothing
/// then enforces the end time or re-reads the pass. Several intervals, so
/// a busy machine does not freeze the command by mistake.
pub const SILENCE_LIMIT: Duration = Duration::from_secs(5);

/// The byte P sends I to have it pass `sig` on to the command: 1 to 7, the
/// signal's place in [`FORWARDED`]. `None` for any other signal.
fn signal_byte(sig: Signal) -> Option<u8> {
    let at = FORWARDED.iter().position(|s| *s == sig)?;
    u8::try_from(at + 1).ok()
}

/// The signal a byte from P stands for, if it is one of [`signal_byte`]'s.
fn byte_signal(byte: u8) -> Option<Signal> {
    FORWARDED.get(usize::from(byte).checked_sub(1)?).copied()
}

/// The place of a [`signal_byte`] in [`FORWARDED`].
fn byte_index(byte: u8) -> Option<usize> {
    usize::from(byte)
        .checked_sub(1)
        .filter(|at| *at < FORWARDED.len())
}

/// The signal a byte from P stands for when it carries [`GROUP_SENT`].
fn byte_group_signal(byte: u8) -> Option<Signal> {
    (byte & 0xf0 == GROUP_SENT)
        .then(|| byte_signal(byte & 0x0f))
        .flatten()
}

/// P asks I to pass `sig` on to the command.
fn pass_on(down_w: &OwnedFd, sig: Signal) {
    if let Some(b) = signal_byte(sig) {
        send_byte(down_w, b);
    }
}

/// Whether playpen was started interactively.
///
/// That is when standard input and output are both a terminal and playpen
/// is in that terminal's foreground, in its session: someone at a prompt,
/// not a script or a test harness that redirects either. A native run then
/// gets a private terminal unless asked otherwise (bn-h8l).
#[must_use]
pub fn interactive() -> bool {
    // SAFETY: isatty, tcgetpgrp, tcgetsid, getpgrp and getsid take plain
    // values and change nothing.
    unsafe {
        let session = libc::getsid(0);
        [libc::STDIN_FILENO, libc::STDOUT_FILENO]
            .into_iter()
            .all(|fd| {
                libc::isatty(fd) == 1
                    && libc::tcgetpgrp(fd) == libc::getpgrp()
                    && libc::tcgetsid(fd) == session
            })
    }
}

/// True when this kernel lets an unprivileged process push input into its
/// controlling terminal with `TIOCSTI`.
///
/// That is when `dev.tty.legacy_tiocsti` is not 0, or the setting does not
/// exist because the kernel predates it.
#[must_use]
pub fn tiocsti_allowed() -> bool {
    fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti").map_or(true, |v| v.trim() != "0")
}

/// Runs the plan. Returns when the command and the sandbox are gone.
///
/// # Errors
/// [`RunError::NotStarted`] when anything fails before the command starts
/// (the message says why, and, where `AppArmor` restricts user namespaces,
/// what the operator can do about it); [`RunError::Failed`] for trouble
/// afterwards.
pub fn run(plan: &Plan, events: &mut dyn Events) -> Result<RunResult, RunError> {
    run_with_output(plan, events, false, false)
}

/// Reserve stdout for the final report when requested by the CLI.
pub(crate) fn run_with_output(
    plan: &Plan,
    events: &mut dyn Events,
    stdout_report: bool,
    private_terminal_requested: bool,
) -> Result<RunResult, RunError> {
    run_sandbox(plan, events, stdout_report, private_terminal_requested)
}

/// Resources for the opt-in private terminal. The relay owns the master side;
/// the slave stays open in P so it can be inherited through sandbox setup and
/// closed only after I has reported the command's exit.
struct PrivateTerminal {
    relay: crate::terminal_relay::Relay,
    slave: Option<OwnedFd>,
    monitor: Option<OwnedFd>,
    streams: [bool; 3],
}

#[derive(Clone, Copy)]
struct PrivateTtyFds {
    slave: RawFd,
    master: RawFd,
}

impl PrivateTerminal {
    fn prepare(stdout_report: bool) -> Result<Self, String> {
        // Open /dev/tty independently of stdio: an explicit private tty owns
        // keyboard input even when every standard stream is redirected. This
        // open-file description also survives session-leader death.
        let raw_tty = unsafe {
            libc::open(
                c"/dev/tty".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if raw_tty < 0 {
            return Err(format!(
                "a private terminal (--private-tty, or a native run at a prompt) needs a controlling terminal: {}",
                Errno::last()
            ));
        }
        let host_tty = unsafe { OwnedFd::from_raw_fd(raw_tty) };
        let host_group = getpgrp();
        let foreground = unsafe { libc::tcgetpgrp(host_tty.as_raw_fd()) };
        if foreground < 0 || foreground != host_group.as_raw() {
            return Err(
                "a private terminal (--private-tty, or a native run at a prompt) needs to run in the caller terminal's foreground process group"
                    .into(),
            );
        }
        let host_session = unsafe { libc::tcgetsid(host_tty.as_raw_fd()) };
        if host_session < 0 || unsafe { libc::getsid(0) } != host_session {
            return Err("a private terminal (--private-tty, or a native run at a prompt) needs the caller's controlling terminal".into());
        }

        let mut streams = [false; 3];
        for (index, fd) in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
            .into_iter()
            .enumerate()
        {
            if unsafe { libc::isatty(fd) } != 1 {
                continue;
            }
            if unsafe { libc::tcgetsid(fd) } != host_session
                || unsafe { libc::tcgetpgrp(fd) } != host_group.as_raw()
            {
                return Err(format!(
                    "a private terminal (--private-tty, or a native run at a prompt) cannot preserve terminal-connected standard {} on a different terminal",
                    ["input", "output", "error"][index]
                ));
            }
            streams[index] = true;
        }
        // `run --json` moves stdout to stderr in C before exec. Match that
        // final descriptor layout so a redirected stderr stays redirected.
        if stdout_report {
            streams[1] = streams[2];
        }

        let termios = tcgetattr(host_tty.as_fd())
            .map_err(|e| format!("cannot read terminal settings: {e}"))?;
        let mut winsize = std::mem::MaybeUninit::<Winsize>::zeroed();
        // SAFETY: TIOCGWINSZ writes one `winsize` value to this valid buffer.
        if unsafe {
            libc::ioctl(
                host_tty.as_raw_fd(),
                libc::TIOCGWINSZ as libc::Ioctl,
                winsize.as_mut_ptr(),
            )
        } < 0
        {
            return Err(format!("cannot read terminal size: {}", Errno::last()));
        }
        // SAFETY: ioctl succeeded and initialized the complete winsize value.
        let winsize = unsafe { winsize.assume_init() };
        let pair = openpty(Some(&winsize), Some(&termios))
            .map_err(|e| format!("cannot create a private terminal: {e}"))?;
        let slave = pair.slave;
        // I needs its own-namespace view of the private foreground group.
        let monitor_raw = unsafe { libc::fcntl(pair.master.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if monitor_raw < 0 {
            return Err(format!(
                "cannot retain private terminal monitor: {}",
                Errno::last()
            ));
        }
        // SAFETY: fcntl duplicated the live master descriptor into a new fd.
        let monitor = unsafe { OwnedFd::from_raw_fd(monitor_raw) };
        // Keep the descriptor through fork, but never let it leak past exec.
        fcntl(slave.as_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
            .map_err(|e| format!("cannot protect private terminal descriptor: {e}"))?;
        fcntl(monitor.as_fd(), FcntlArg::F_SETFD(FdFlag::FD_CLOEXEC))
            .map_err(|e| format!("cannot protect private terminal monitor: {e}"))?;
        // SAFETY: run_sandbox verified this process is single-threaded before
        // creating the relay helper.
        let relay = unsafe { crate::terminal_relay::Relay::start(pair.master, host_tty) }
            .map_err(|e| format!("cannot start the private terminal relay: {e}"))?;
        Ok(Self {
            relay,
            slave: Some(slave),
            monitor: Some(monitor),
            streams,
        })
    }

    fn fds(&self) -> Option<PrivateTtyFds> {
        Some(PrivateTtyFds {
            slave: self.slave.as_ref()?.as_raw_fd(),
            master: self.monitor.as_ref()?.as_raw_fd(),
        })
    }

    fn stop(mut self) -> std::io::Result<()> {
        self.slave.take();
        self.monitor.take();
        self.relay.stop()
    }
}

impl Drop for PrivateTerminal {
    fn drop(&mut self) {
        self.slave.take();
        self.monitor.take();
        let _ = self.relay.stop();
    }
}

/// True when `kernel.apparmor_restrict_unprivileged_userns` is 1.
#[must_use]
pub fn apparmor_restricts() -> bool {
    fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|v| v.trim() == "1")
}

/// C's line before its failure when a step in the new user namespace that a
/// user-namespace restriction denies (setgroups, the ID maps, the sandbox's
/// network namespace) failed with `EPERM` or `EACCES`.
const USERNS_DENIED: &str = "usernsdenied";

/// Sends [`USERNS_DENIED`] when `errno` is one a user-namespace restriction
/// gives.
fn note_userns_denied(up_w: &OwnedFd, errno: Option<i32>, step: &str) {
    if matches!(errno, Some(libc::EPERM | libc::EACCES)) {
        write_line(up_w, &format!("{USERNS_DENIED} {step}"));
    }
}

/// The refusal of a namespace setup that ended before "ready": with the
/// `AppArmor` hint only when C said a restricted step was denied.
fn setup_refusal(why: String, userns_denied: Option<&str>, restricted: bool) -> String {
    if userns_denied.is_some() {
        with_apparmor_hint(why, restricted)
    } else {
        why
    }
}

/// Adds what to do on systems where `AppArmor` restricts unprivileged user
/// namespaces.
///
/// There the namespace is created but holds no capabilities, so the first
/// privileged step inside fails with a bare "permission denied". Only a
/// refusal where C said such a step was denied ([`USERNS_DENIED`]) gets the
/// hint: one for another cause, such as a kernel without the Landlock
/// rights the profile needs or a cgroup that cannot be set up, would send
/// the operator to change `AppArmor` for nothing (bn-j64, bn-35y).
#[must_use]
pub fn with_apparmor_hint(message: String, restricted: bool) -> String {
    if !restricted {
        return message;
    }
    format!(
        "{message}. This system restricts unprivileged user namespaces with AppArmor (kernel.apparmor_restrict_unprivileged_userns = 1), which is the likely cause. An administrator can allow playpen with the AppArmor profile it ships (apparmor/playpen in the release bundle, packaging/apparmor/playpen in the source; README \"Install\"), which lets /usr/local/bin/playpen itself create user namespaces and not the programs it starts, or set kernel.apparmor_restrict_unprivileged_userns to 0 for the whole machine; `playpen doctor` shows the setting"
    )
}

/// The run's cgroup, with its ceilings: from the user manager, or under
/// `--profile observed-native` also a delegated cgroup playpen holds
/// alone; `None` with `--without-limits`.
fn run_group(plan: &Plan) -> Result<Option<crate::cgroup::RunGroup>, String> {
    let Some(limits) = plan.limits else {
        return Ok(None);
    };
    if plan.observe.is_some() {
        crate::cgroup::setup_observed(limits).map(Some).map_err(|e| {
            format!("{e}; --profile observed-native needs a cgroup of its own for the run, from your user manager or a cgroup delegated to you that holds playpen alone")
        })
    } else {
        crate::cgroup::setup(limits)
            .map(Some)
            .map_err(|e| format!("{e}; --without-limits runs without them"))
    }
}

fn run_sandbox(
    plan: &Plan,
    events: &mut dyn Events,
    stdout_report: bool,
    private_terminal_requested: bool,
) -> Result<RunResult, RunError> {
    let not_started = RunError::NotStarted;
    admit(plan).map_err(not_started)?;
    // Before anything is forked, so that P alone moves into the scope and
    // what P starts after this (the broker, the witness) runs in its
    // group, outside the command's ceilings (bn-3pl).
    let group = run_group(plan).map_err(not_started)?;
    // B is forked first, while P is single-threaded and holds no pipe to
    // the sandbox; B's threads never fork.
    let broker = crate::broker::start_for(plan).map_err(not_started)?;
    let mask = blocked_set();
    sigprocmask(SigmaskHow::SIG_BLOCK, Some(&mask), None)
        .map_err(|e| not_started(format!("cannot block signals: {e}")))?;
    let sigfd = SignalFd::with_flags(&mask, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
        .map_err(|e| not_started(format!("cannot create signalfd: {e}")))?;
    let private_tty = if private_terminal_requested {
        Some(PrivateTerminal::prepare(stdout_report).map_err(not_started)?)
    } else {
        None
    };
    let private_fds = private_tty.as_ref().and_then(PrivateTerminal::fds);
    let tty_streams = private_tty.as_ref().map_or([false; 3], |tty| tty.streams);
    let (up_r, up_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| not_started(format!("pipe: {e}")))?;
    let (down_r, down_w) =
        pipe2(OFlag::O_CLOEXEC).map_err(|e| not_started(format!("pipe: {e}")))?;
    // P to C alone: I reads the down pipe after "go", so a byte for C there
    // could be read by I instead.
    let (control_r, control_w) =
        pipe2(OFlag::O_CLOEXEC).map_err(|e| not_started(format!("pipe: {e}")))?;
    let (hold_p, hold_s) = hold_pair(plan).map_err(not_started)?;
    let ids = Ids {
        uid: getuid(),
        gid: getgid(),
        parent: getpid(),
    };
    let job =
        JobControl::for_run(plan.new_session, private_terminal_requested).map_err(not_started)?;
    let ruleset_text = ruleset::render_instrumented(&plan.approval, plan.instrumentation());
    let files = SandboxFiles::build(plan);
    // Before any sandbox namespace exists: a namespace that exists when
    // the vsock module is loaded is global.
    let vsock_host = crate::vsock::prepare();

    match fork_checked().map_err(not_started)? {
        ForkResult::Child => {
            // First: every process of the sandbox starts from C, in the
            // run's group.
            if let Some(g) = &group
                && let Err(e) = crate::cgroup::join(&g.procs)
            {
                write_line(&up_w, &format!("fail {e}"));
                exit_now(1);
            }
            events.in_setup_child();
            close_broker_fds(plan, broker.as_ref());
            drop((up_r, down_w, control_w, sigfd, hold_p));
            if stdout_report && let Err(e) = nix::unistd::dup2_stdout(std::io::stderr()) {
                write_line(
                    &up_w,
                    &format!("fail cannot route workload stdout to stderr: {e}"),
                );
                exit_now(1);
            }
            let code = match stage_c(
                plan,
                &ids,
                vsock_host,
                &ruleset_text,
                &files,
                &up_w,
                &down_r,
                control_r,
                hold_s,
                job,
                private_fds,
                tty_streams,
            ) {
                Ok(()) => 0,
                Err(msg) => {
                    write_line(&up_w, &format!("fail {msg}"));
                    1
                }
            };
            exit_now(code);
        }
        ForkResult::Parent { child } => {
            drop(up_w);
            drop(down_r);
            drop(control_r);
            drop(hold_s);
            let channels = Channels {
                up_r,
                down_w,
                control_w,
                broker,
                hold: hold_p,
                cgroup: group.as_ref().map(|g| g.scope.join("run")),
            };
            let result = parent(plan, child, &sigfd, channels, events, job, private_tty);
            with_usage(result, group.map(crate::cgroup::RunGroup::finish))
        }
    }
}

/// The run's result with what its cgroup recorded (bn-3pl). At the
/// memory ceiling the kernel may kill a stage rather than the command;
/// then the failure says why the run ended. A group that was not closed
/// is said on every outcome (review cr-1bqx8p).
fn with_usage(
    result: Result<RunResult, RunError>,
    usage: Option<crate::cgroup::Usage>,
) -> Result<RunResult, RunError> {
    match result {
        Ok(mut r) => {
            r.resources = usage;
            Ok(r)
        }
        Err(RunError::Failed(m)) => Err(RunError::Failed(with_notes(m, usage.as_ref(), true))),
        Err(RunError::NotStarted(m)) => {
            Err(RunError::NotStarted(with_notes(m, usage.as_ref(), false)))
        }
    }
}

/// A failure's message with what the run's cgroup says: why the run may
/// have ended (`oom`), and that the group was not closed.
fn with_notes(m: String, usage: Option<&crate::cgroup::Usage>, oom: bool) -> String {
    let notes = usage.into_iter().flat_map(|u| {
        oom.then(|| u.out_of_memory())
            .flatten()
            .into_iter()
            .chain(u.not_closed())
    });
    notes.fold(m, |m, n| format!("{m}; {n}"))
}

/// P's checks and settings before it starts anything: one thread, not
/// root, the Landlock the plan needs, inherited descriptors closed on exec,
/// SIGCHLD at its default.
fn admit(plan: &Plan) -> Result<(), String> {
    match thread_count() {
        Ok(1) => {}
        Ok(n) => {
            return Err(format!(
                "playpen must be single-threaded to create a user namespace, but has {n} threads"
            ));
        }
        Err(e) => return Err(e),
    }
    if getuid().is_root() {
        return Err(
            "playpen is meant to run as an ordinary user, not root; run it without sudo".to_owned(),
        );
    }
    if let Some(refusal) = landlock_refusal(plan) {
        return Err(refusal);
    }
    cloexec_inherited_fds()?;
    waitable_children()
}

/// SIGCHLD back to its default before P forks anything. An ignored SIGCHLD
/// (or `SA_NOCLDWAIT`) survives `exec` from whatever started playpen; with
/// it the kernel reaps P's children itself and sends P no SIGCHLD, and P
/// would not learn that C has died (review cr-3dz31h).
pub(crate) fn waitable_children() -> Result<(), String> {
    let dfl = nix::sys::signal::SigAction::new(
        nix::sys::signal::SigHandler::SigDfl,
        nix::sys::signal::SaFlags::empty(),
        SigSet::empty(),
    );
    // SAFETY: installs the default disposition; no handler code runs.
    unsafe { nix::sys::signal::sigaction(Signal::SIGCHLD, &dfl) }
        .map(drop)
        .map_err(|e| format!("cannot restore the default SIGCHLD disposition: {e}"))
}

/// Whether `child` has ended, without reaping it: P reaps C once, at the
/// end of the run. See [`ended_by`].
fn has_ended(child: Pid) -> bool {
    // SAFETY: waitid writes only into `info`, which outlives the call.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let id = libc::id_t::try_from(child.as_raw()).unwrap_or(0);
    #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
    // One call, no retry: with WNOHANG it does not sleep, so it has nothing
    // to be interrupted in, and a filter that answers EINTR every time
    // must not keep P here (review cr-3dz31h).
    // SAFETY: as above; WNOWAIT leaves the child to be reaped later.
    let r = unsafe {
        libc::waitid(
            libc::P_PID,
            id,
            &raw mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    ended_by(if r == 0 {
        // SAFETY: waitid filled `info`; si_pid is 0 when nothing has ended.
        Ok(unsafe { info.si_pid() })
    } else {
        Err(Errno::last())
    })
}

/// What a `waitid` result says of C: ended when it names C, when there is
/// no such child (ECHILD), and when the call failed at all, EINTR included. P cannot tell
/// C is alive then (a seccomp filter P inherits could refuse the call),
/// and the run must not go on without knowing (review cr-3dz31h).
fn ended_by(r: Result<libc::pid_t, Errno>) -> bool {
    r != Ok(0)
}

/// Native: the socket over which S hands P the pidfd that holds the run
/// (bn-2dm): P's end, S's end.
fn hold_pair(plan: &Plan) -> Result<(Option<OwnedFd>, Option<OwnedFd>), String> {
    if !plan.native {
        return Ok((None, None));
    }
    let (p, s) = crate::hold::pair()?;
    Ok((Some(p), Some(s)))
}

/// In C: nothing in the sandbox holds the broker's listening socket or
/// P's pipes to it. Closed by number: the objects that own them are never
/// dropped in C, which ends with exit.
fn close_broker_fds(plan: &Plan, link: Option<&crate::broker::Link>) {
    let fds = plan
        .broker
        .iter()
        .flat_map(|b| b.listener_fds())
        .chain(link.map(crate::broker::Link::raw_fds).into_iter().flatten());
    for fd in fds {
        // SAFETY: plain close of descriptors this process never uses again.
        unsafe { libc::close(fd) };
    }
}

/// P's ends of its pipes to the sandbox.
struct Channels {
    /// Lines from C, S and I.
    up_r: OwnedFd,
    /// Bytes to C ("go") and after that to I.
    down_w: OwnedFd,
    /// Bytes to C alone ([`CUT`]).
    control_w: OwnedFd,
    /// To the pass broker, with `--pass-broker`.
    broker: Option<crate::broker::Link>,
    /// Native: where S sends I's autokill pidfd ([`crate::hold`]).
    hold: Option<OwnedFd>,
    /// Native: the run's cgroup directory, which P made ([`crate::cgroup`]).
    cgroup: Option<PathBuf>,
}

/// Why this kernel's Landlock cannot run `plan`, if it cannot. Under
/// `--profile native` its file rules need every right of ABI 9, and the
/// refusal names those the kernel lacks (bn-cwk).
fn landlock_refusal(plan: &Plan) -> Option<String> {
    let missing = crate::landlock::missing_native_rights(crate::landlock::abi());
    if !plan.native || missing.is_empty() {
        return (plan.landlock && !crate::landlock::resolve_unix_supported())
            .then(landlock_missing);
    }
    Some(format!(
        "--profile native needs Landlock ABI {} for its file rules, and this kernel lacks the rights {}; use a newer kernel (with landlock in its lsm= list)",
        crate::landlock::RESOLVE_UNIX_ABI,
        missing.join(", ")
    ))
}

/// Why the run cannot start when Landlock cannot refuse Unix socket
/// connections.
#[must_use]
pub fn landlock_missing() -> String {
    let have = crate::landlock::abi().map_or_else(
        || "Landlock is not enabled in this kernel".to_owned(),
        |v| format!("this kernel has Landlock ABI {v}"),
    );
    format!(
        "playpen needs Landlock ABI {} or later to keep the command away from host Unix sockets (a host daemon reached through one can open connections for it), and {have}. Use a newer kernel (with landlock in its lsm= list), or run with --without-landlock to rely on hiding by mounts only: sockets under /run, /tmp, /var/tmp and the runtime directory are then hidden, sockets elsewhere (for example in the home directory) stay reachable",
        crate::landlock::RESOLVE_UNIX_ABI
    )
}

pub(crate) struct Ids {
    pub(crate) uid: Uid,
    pub(crate) gid: Gid,
    pub(crate) parent: Pid,
}

/// Generated contents bound over host files inside the sandbox.
#[derive(Debug, Clone)]
struct SandboxFiles {
    hosts: String,
    resolv: String,
    nsswitch: Option<String>,
    /// Directories replaced by fresh private ones.
    covers: Vec<crate::sockets::Cover>,
    /// `--hide`.
    hide: Vec<PathBuf>,
    /// `--expose` and `--display`.
    exposed: Vec<PathBuf>,
    /// Walk `/run`, `/tmp` and `/var/tmp` and cover every socket found
    /// (`--without-landlock`).
    walk: bool,
}

impl SandboxFiles {
    fn build(plan: &Plan) -> Self {
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .map(|h| h.trim().to_owned());
        let nsswitch = fs::read_to_string("/etc/nsswitch.conf")
            .ok()
            .map(|t| resolver::nsswitch_conf(&t));
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        Self {
            hosts: resolver::hosts_file(&plan.hosts, hostname.as_deref()),
            resolv: resolver::resolv_conf(),
            nsswitch,
            covers: crate::sockets::covers(getuid(), runtime_dir.as_deref()),
            hide: plan.hide.clone(),
            exposed: plan.exposed.clone(),
            walk: !plan.landlock,
        }
    }
}

// ---------------------------------------------------------------- P ----

#[derive(Default)]
struct ParentState {
    buf: Vec<u8>,
    failure: Option<String>,
    /// The step a user-namespace restriction denies that C said was denied.
    userns_denied: Option<String>,
    status_error: Option<String>,
    private_tstp: Option<bool>,
    init: Option<Pid>,
    started: bool,
    status: Option<CommandStatus>,
    /// When the exit status was read.
    ended_at: Option<time::OffsetDateTime>,
    drops: Option<Result<DropSummary, String>>,
    grant_packets: Vec<Option<u64>>,
    lookups: Option<Result<crate::dns_stub::Lookups, String>>,
    ready: bool,
    eof: bool,
    /// Approved addresses C found on the sandbox's own interfaces.
    own: Vec<IpAddr>,
    /// [`SYNC`] bytes sent to I, and how many it has answered.
    asked: u64,
    synced: u64,
    /// When P read I's report of a signal from outside its PID namespace,
    /// by place in [`FORWARDED`].
    outside: [Option<Instant>; FORWARDED.len()],
    /// C's answer to [`CUT`]: done, or why not.
    cut: Option<Result<(), String>>,
    /// Packets refused after the approval ended, from C's last reading.
    refused_after_end: Option<u64>,
    /// New dropped destinations from C's readings while the command runs,
    /// not yet reported.
    denied: Vec<live_drops::Denied>,
    /// Why C could not read the drop counter while the command ran, not yet
    /// reported.
    denied_error: Option<String>,
    /// The contacted destinations C read at teardown, or why it could not.
    contacts: Option<Result<crate::contacts::Contacted, String>>,
    /// With `--on-drop`: the destinations C sent when it found the cut
    /// tripped.
    tripped: Option<Vec<ruleset::DroppedDest>>,
    /// The same, until P has acted on the trip.
    trip_pending: Option<Vec<ruleset::DroppedDest>>,
    /// The `cut` counter, read by C at teardown.
    cut_packets: Option<u64>,
    /// Why packets to other hosts fail at routing, from C.
    uncounted: Option<String>,
    /// What C's bounded runs left running, each with why (bn-1wqu).
    left_running: Vec<String>,
    /// Why C stopped reading the drop counters while the command runs
    /// (bn-1wqu).
    blind: Option<String>,
    /// Why C's readings of the drop counters have kept failing past
    /// [`live_drops::FAILING_BLIND`] (bn-2u0e).
    failing: Option<String>,
    /// The reasons C gave that [`Events::uncounted`] has not been told yet.
    uncounted_unsaid: Option<String>,
    /// The sandbox's VSOCK mode, from C.
    vsock: Option<crate::vsock::Mode>,
    /// Under `--profile native`: what the stages reported setting up.
    reported: Reported,
    /// Under `--profile observed-native`: what I reported before it parked.
    parked: Parked,
}

/// What I reports under `--profile observed-native` before it parks: the
/// places it bound in the run's mount namespace, the run's network
/// namespace, and that it has parked (bn-1szh).
#[derive(Default)]
struct Parked {
    grants: Vec<crate::observer::policy::Grant>,
    grant_error: Option<String>,
    netns: Option<u64>,
    done: bool,
}

impl ParentState {
    fn handle_line(&mut self, line: &str) {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        match word {
            "ready" => self.ready = true,
            USERNS_DENIED => self.userns_denied = Some(rest.to_owned()),
            "vsock" => self.vsock = crate::vsock::Mode::parse(rest),
            "landlock" => {
                self.reported.landlock = serde_json::from_str(rest).ok();
            }
            ROOT_ENTRIES => {
                self.reported.root_entries = serde_json::from_str(rest).ok();
            }
            "seccomp" => {
                self.reported.seccomp = rest
                    .split_once(' ')
                    .and_then(|(n, d)| Some((n.parse().ok()?, d.to_owned())));
            }
            "ids" => {
                self.reported.ids = rest
                    .split_once(' ')
                    .and_then(|(u, g)| Some((u.parse().ok()?, g.parse().ok()?)));
            }
            "denied" | "deniederr" | "tripped" | "blind" | "failing" => {
                self.reading_line(word, rest);
            }
            "cut" => self.cut = Some(Ok(())),
            "cuterr" => self.cut = Some(Err(rest.to_owned())),
            "afterend" => self.refused_after_end = rest.parse().ok(),
            "cutcount" => self.cut_packets = rest.parse().ok(),
            "fail" => {
                if self.failure.is_none() {
                    self.failure = Some(rest.to_owned());
                }
            }
            "init" => self.init = rest.parse::<i32>().ok().map(Pid::from_raw),
            "grant" => match crate::observer::policy::Grant::decode(rest) {
                Ok(g) => self.parked.grants.push(g),
                Err(e) => {
                    self.parked.grant_error.get_or_insert(e);
                }
            },
            "netns" => self.parked.netns = rest.parse().ok(),
            "parked" => self.parked.done = true,
            "statuserr" => self.status_error = Some(rest.to_owned()),
            "private-tstp" => self.private_tstp = Some(rest == "outer"),
            "own" => self.own = rest.split(' ').filter_map(|a| a.parse().ok()).collect(),
            "uncounted" => {
                let join = |before: Option<String>| {
                    before.map_or_else(|| rest.to_owned(), |b| format!("{b}; {rest}"))
                };
                self.uncounted = Some(join(self.uncounted.take()));
                self.uncounted_unsaid = Some(join(self.uncounted_unsaid.take()));
            }
            "synced" => self.synced += 1,
            "outside" => {
                if let Some(at) = rest.parse().ok().and_then(byte_index) {
                    self.outside[at] = Some(Instant::now());
                }
            }
            "started" => self.started = true,
            "exit" => self.status = rest.parse().ok().map(CommandStatus::Exited),
            "signal" => self.status = rest.parse().ok().map(CommandStatus::Signaled),
            "drops" => {
                self.drops = Some(
                    serde_json::from_str::<DropSummary>(rest)
                        .map_err(|e| format!("bad counter report: {e}")),
                );
            }
            "dropserr" => self.drops = Some(Err(rest.to_owned())),
            "left" => {
                sayln!("playpen: {rest}");
                self.left_running.push(rest.to_owned());
            }
            "grants" => self.grant_packets = serde_json::from_str(rest).unwrap_or_default(),
            "lookups" => {
                self.lookups = Some(
                    serde_json::from_str::<crate::dns_stub::Lookups>(rest)
                        .map(crate::dns_stub::Lookups::sanitized)
                        .map_err(|e| format!("bad lookup report at column {}", e.column())),
                );
            }
            "lookupserr" => self.lookups = Some(Err(rest.to_owned())),
            "contacts" => {
                self.contacts = Some(
                    serde_json::from_str(rest)
                        .map_err(|e| format!("bad report of contacted destinations: {e}")),
                );
            }
            "contactserr" => self.contacts = Some(Err(rest.to_owned())),
            _ => {}
        }
    }

    /// A line of C's live readings of the drop counters.
    fn reading_line(&mut self, word: &str, rest: &str) {
        match word {
            "denied" => {
                if let Ok(d) = serde_json::from_str::<live_drops::Denied>(rest) {
                    self.denied.push(d);
                }
            }
            "deniederr" => self.denied_error = Some(rest.to_owned()),
            "tripped" if self.tripped.is_none() => {
                let list: Vec<ruleset::DroppedDest> =
                    serde_json::from_str(rest).unwrap_or_default();
                self.tripped = Some(list.clone());
                self.trip_pending = Some(list);
            }
            "blind" => self.blind = Some(rest.to_owned()),
            "failing" => self.failing = Some(rest.to_owned()),
            _ => {}
        }
    }

    fn receive(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
        while let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=pos).collect();
            self.handle_line(&String::from_utf8_lossy(&line[..pos]));
            if self.status.is_some() && self.ended_at.is_none() {
                self.ended_at = Some(time::OffsetDateTime::now_utc());
            }
        }
    }

    /// After GO, only an explicit pre-exec diagnostic proves refusal.
    fn launch_result(&self) -> Result<(), RunError> {
        if let Some(msg) = &self.status_error {
            return Err(RunError::Failed(msg.clone()));
        }
        match (&self.failure, self.started) {
            (None, true) => Ok(()),
            (Some(msg), false) => Err(RunError::NotStarted(msg.clone())),
            _ => Err(RunError::Failed(
                "the supervisor lost reliable startup evidence; the command may have executed"
                    .into(),
            )),
        }
    }

    /// Reads what is available on `fd` and handles complete lines.
    fn pump(&mut self, fd: &OwnedFd) {
        let mut chunk = [0u8; 8192];
        match read(fd, &mut chunk) {
            Ok(0) => self.eof = true,
            Ok(n) => self.receive(&chunk[..n]),
            Err(Errno::EINTR | Errno::EAGAIN) => {}
            Err(_) => self.eof = true,
        }
    }

    /// Passes on C's reports that packets to other hosts are not counted,
    /// each once.
    fn report_uncounted(&mut self, events: &mut dyn Events) {
        if let Some(why) = self.uncounted_unsaid.take() {
            events.uncounted(&why);
        }
    }

    /// Passes on what C's readings found while the command ran: each new
    /// dropped destination, and the first failure.
    fn report_denied(&mut self, events: &mut dyn Events) {
        for dest in std::mem::take(&mut self.denied) {
            events.denied(&dest);
        }
        if let Some(why) = self.denied_error.take() {
            events.denied_unreadable(&why);
        }
    }
}

/// Waits until `fd` has data or `deadline` passes. Returns false on timeout.
fn wait_readable(fd: &OwnedFd, deadline: Instant) -> bool {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let ms = u16::try_from(left.as_millis().min(10_000)).unwrap_or(10_000);
        let mut fds = [PollFd::new(fd.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, PollTimeout::from(ms.max(1))) {
            Ok(0) | Err(Errno::EINTR) => {}
            Ok(_) | Err(_) => return true,
        }
    }
}

/// Asks C to close all egress in the firewall ([`CUT`]) and waits up to
/// [`CUT_LIMIT`] for its answer. Lines that arrive meanwhile are handled
/// as usual.
fn cut_egress(st: &mut ParentState, up_r: &OwnedFd, control_w: &OwnedFd) -> Cut {
    st.cut = None;
    send_byte(control_w, CUT);
    let deadline = Instant::now() + CUT_LIMIT;
    loop {
        match &st.cut {
            Some(Ok(())) => return Cut::Closed,
            Some(Err(why)) => return Cut::Failed(why.clone()),
            None => {}
        }
        // C has ended, and with it everything in the sandbox: nothing is
        // left that could send.
        if st.eof {
            return Cut::Closed;
        }
        if !wait_readable(up_r, deadline) {
            return Cut::Failed(format!(
                "the sandbox did not confirm the cut within {} s",
                CUT_LIMIT.as_secs()
            ));
        }
        st.pump(up_r);
    }
}

/// After the cut: SIGTERM and the grace when egress is closed, SIGKILL at
/// once when it may not be.
fn stop_after_cut(
    cut: &Cut,
    init: Option<Pid>,
    child: Pid,
    down_w: &OwnedFd,
    shutdown: &mut Shutdown,
) {
    shutdown.request(Instant::now());
    match cut {
        Cut::Closed => stop_command(init, child, down_w),
        Cut::Failed(_) => {
            let _ = kill(init.unwrap_or(child), Signal::SIGKILL);
            shutdown.killed = true;
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one event loop; splitting it would scatter its state"
)]
fn parent(
    plan: &Plan,
    child: Pid,
    sigfd: &SignalFd,
    channels: Channels,
    events: &mut dyn Events,
    job: JobControl,
    mut private_tty: Option<PrivateTerminal>,
) -> Result<RunResult, RunError> {
    let Channels {
        up_r,
        down_w,
        control_w,
        broker: link,
        hold,
        cgroup,
    } = channels;
    let broker = link.as_ref();
    let up_r = &up_r;
    let deadline = plan.approval.ends_at.map(|end| {
        let left = end.at() - time::OffsetDateTime::now_utc();
        Deadline {
            monotonic: Instant::now() + left.try_into().unwrap_or(Duration::ZERO),
            wall: end.at(),
        }
    });
    let mut st = ParentState::default();
    // Phase 1: C builds the namespaces and loads the ruleset.
    let setup_deadline = Instant::now() + Duration::from_secs(30);
    while !st.ready && st.failure.is_none() && !st.eof {
        if !wait_readable(up_r, setup_deadline) {
            st.failure = Some("the namespace setup did not finish within 30 seconds".into());
            break;
        }
        st.pump(up_r);
    }
    if let Some(mode) = st.vsock {
        events.vsock(mode);
    }
    // C stops at a global namespace itself, and says the mode before
    // "ready"; a "ready" without a mode it may run with is not trusted.
    if st.ready && st.failure.is_none() && st.vsock.is_none_or(|m| m == crate::vsock::Mode::Global)
    {
        st.ready = false;
        st.failure = Some(st.vsock.map_or_else(
            || "the namespace setup did not say the sandbox's VSOCK mode".into(),
            |_| crate::vsock::refusal(None),
        ));
    }
    if !st.ready {
        let _ = kill(child, Signal::SIGKILL);
        #[expect(
            clippy::disallowed_methods,
            reason = "C, playpen's own fork, which runs no program itself and whose waits are bounded (bn-3cwg), was just sent SIGKILL"
        )]
        let _ = waitpid(child, None);
        let why = st
            .failure
            .unwrap_or_else(|| "the namespace setup ended without saying why".into());
        return Err(RunError::NotStarted(setup_refusal(
            why,
            st.userns_denied.as_deref(),
            apparmor_restricts(),
        )));
    }

    // Phase 2: connectivity.
    let mut pasta = None;
    if plan.network {
        match crate::pasta::start(&plan.pasta, child, plan.capture.as_deref()) {
            Ok(p) => pasta = Some(p),
            Err(e) => {
                drop(down_w);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "C, playpen's own fork, which runs no program itself and whose waits are bounded (bn-3cwg), reads the end of down_w and leaves; nothing the runner started holds down_w, even stuck in its exec (tool_start keeps only its own pipes, bn-1nil)"
                )]
                let _ = waitpid(child, None);
                return Err(RunError::NotStarted(e));
            }
        }
    }
    let mut watch = plan.watch.clone();
    let mut withdrawn = None;
    if let Some(d) = deadline
        && d.passed(Instant::now(), time::OffsetDateTime::now_utc())
    {
        withdrawn = Some("the approval ended while the sandbox was being built".to_owned());
    } else if let Some(w) = watch.as_mut() {
        match w.recheck(time::OffsetDateTime::now_utc()) {
            Recheck::Unchanged => {}
            Recheck::Edited(m) => events.pass_edited(&m),
            Recheck::Stop(why) => {
                withdrawn = Some(format!("while the sandbox was being built, {why}"));
            }
        }
    }
    let withdrawn = withdrawn
        .or_else(|| events.before_start().err())
        .or_else(|| {
            deadline
                .filter(|d| d.passed(Instant::now(), time::OffsetDateTime::now_utc()))
                .map(|_| "the approval ended during the final launch check".to_owned())
        });
    if let Some(why) = withdrawn {
        drop(down_w);
        #[expect(
            clippy::disallowed_methods,
            reason = "C, playpen's own fork, which runs no program itself and whose waits are bounded (bn-3cwg), reads the end of down_w and leaves; nothing the runner started holds down_w, even stuck in its exec (tool_start keeps only its own pipes, bn-1nil)"
        )]
        let _ = waitpid(child, None);
        if let Some(p) = pasta {
            p.stop();
        }
        return Err(RunError::NotStarted(why));
    }
    events.starting();
    // Under --no-network C has said it before "ready".
    st.report_uncounted(events);
    send_byte(&down_w, GO);
    if plan.observe.is_none() {
        events.released(time::OffsetDateTime::now_utc());
    }
    // Native: C makes S, and S makes I, only after "go"; P takes the pidfd
    // that holds the run and keeps it until C has ended (bn-2dm). Until
    // then S holds it, and a pidfd still in the socket when P dies is
    // closed with it, which ends I as well.
    let mut held_init = None;
    // I's pidfd once P has killed I by it, after C ended early.
    let mut killed_init: Option<OwnedFd> = None;
    if let Some(sock) = hold {
        match crate::hold::receive(&sock, Instant::now() + Duration::from_secs(30)) {
            Ok(fd) => {
                events.launcher_death(if fd.is_some() {
                    crate::hold::LauncherDeath::Kernel
                } else {
                    crate::hold::LauncherDeath::Signals
                });
                held_init = fd;
            }
            Err(e) => {
                let _ = kill(child, Signal::SIGKILL);
                drop(down_w);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "C, playpen's own fork, which runs no program itself and whose waits are bounded (bn-3cwg), was just sent SIGKILL"
                )]
                let _ = waitpid(child, None);
                if let Some(p) = pasta {
                    p.stop();
                }
                return Err(RunError::Failed(e));
            }
        }
    }

    // Observed: I has built the root and parked; the service enrolls it,
    // and only then is it released (bn-1szh).
    let mut observed = None;
    // The service's connection, for its requests to write the run's cgroup
    // files (bn-1yt3).
    let mut service_link: Option<crate::observed::Link> = None;
    // The service said it was ending the run, and why.
    let mut stopped_by_observer = None;
    if let Some(obs) = &plan.observe {
        match enroll_parked(
            obs,
            plan,
            &mut st,
            up_r,
            held_init.as_ref(),
            cgroup.as_deref(),
            broker,
        ) {
            Ok((e, l)) => {
                send_byte(&down_w, RELEASE);
                events.released(time::OffsetDateTime::now_utc());
                observed = Some(e);
                service_link = Some(l);
            }
            Err(why) => {
                // Never released: I is killed by its pidfd, and the rest of
                // the run with it.
                if let Some(fd) = held_init.take() {
                    let _ = crate::hold::kill_and_wait(&fd, crate::hold::KILL_WAIT, false);
                }
                let _ = kill(child, Signal::SIGKILL);
                drop(down_w);
                #[expect(
                    clippy::disallowed_methods,
                    reason = "C, playpen's own fork, which runs no program itself and whose waits are bounded (bn-3cwg), was just sent SIGKILL"
                )]
                let _ = waitpid(child, None);
                if let Some(p) = pasta {
                    p.stop();
                }
                return Err(RunError::NotStarted(why));
            }
        }
    }

    // Phase 3: the command runs.
    let mut shutdown = Shutdown::default();
    let mut stopped_by_pass: Option<String> = None;
    let mut stopped_by_drop = false;
    let mut stopped_blind: Option<String> = None;
    let mut blind_acted = false;
    let mut terminal_failure: Option<String> = None;
    // P could not open its watch on I's end (bn-1sbp, review th-rng2tn).
    let mut watch_failure: Option<String> = None;
    let mut next_recheck = watch.as_ref().map(|w| Instant::now() + w.interval);
    let mut next_beat = Instant::now();
    let mut witness: Option<Witness> = None;
    let mut witness_due = job == JobControl::CallerTerminal;
    // I's end (bn-1sbp): a pidfd of P's own, and since when I has been
    // exiting without ending.
    let mut init_end = InitEnd::default();
    while !st.eof {
        let now = Instant::now();
        // W must be newer than I: see `Witness`.
        if witness_due && let Some(init) = st.init {
            witness_due = false;
            witness = Witness::start(init, held_init.is_some());
        }
        if let Some(tty) = private_tty.as_mut()
            && terminal_failure.is_none()
            && let Err(e) = tty.relay.check()
        {
            terminal_failure = Some(format!("private terminal relay failed: {e}"));
            tell_broker(broker, "the private terminal failed");
            shutdown.request(now);
            stop_command(st.init, child, &down_w);
        }
        // Tell I that P is running and looking at the clock and the pass.
        if now >= next_beat {
            send_byte(&down_w, BEAT);
            next_beat = now + BEAT_INTERVAL;
        }
        let mut wake = next_beat;
        // The end time is checked before the pass is read again: when both
        // are due (playpen was stopped across the end), the end time wins.
        if let Some(d) = deadline
            && shutdown.started.is_none()
        {
            if d.passed(now, time::OffsetDateTime::now_utc()) {
                // The time rule refuses this traffic from the end second on;
                // the cut also covers a monotonic deadline that comes first.
                let cut = cut_egress(&mut st, up_r, &control_w);
                events.until_reached(&cut);
                tell_broker(broker, "the approval ended");
                stop_after_cut(&cut, st.init, child, &down_w, &mut shutdown);
            } else {
                wake = wake.min(d.monotonic);
            }
        }
        if let (Some(w), Some(due)) = (watch.as_mut(), next_recheck)
            && shutdown.started.is_none()
        {
            if now >= due {
                match w.recheck(time::OffsetDateTime::now_utc()) {
                    Recheck::Unchanged => {}
                    Recheck::Edited(m) => events.pass_edited(&m),
                    Recheck::Stop(why) => {
                        // Egress is closed before anything is said or sent.
                        let cut = cut_egress(&mut st, up_r, &control_w);
                        events.pass_withdrawn(&why, &cut);
                        tell_broker(broker, &why);
                        stopped_by_pass = Some(why);
                        stop_after_cut(&cut, st.init, child, &down_w, &mut shutdown);
                    }
                }
                next_recheck = Some(Instant::now() + w.interval);
            }
            if let Some(due) = next_recheck {
                wake = wake.min(due);
            }
        }
        if shutdown.take_kill(now) {
            let _ = kill(st.init.unwrap_or(child), Signal::SIGKILL);
        } else if let Some(due) = shutdown.kill_at() {
            wake = wake.min(due);
        }
        // I is PID 1 of the run's PID namespace: the kernel ends it only
        // once every task in that namespace has ended, and a task in
        // uninterruptible sleep holds that, and with it S, C and P, without
        // bound (bn-1sbp). Past ZAP_WAIT the tasks are named, left, and C
        // is killed (S with it), so that P goes on.
        if let Some(init) = st.init {
            // Said now, and again as the run's error when it has ended.
            if let Err(why) = init_end.open(init, now) {
                sayln!("playpen: {why}");
                tell_broker(broker, "the run's first process cannot be watched");
                watch_failure = Some(why);
                shutdown.request(now);
                stop_command(st.init, child, &down_w);
            }
            let left = init_end.check(init, now);
            if !left.is_empty() {
                for why in &left {
                    sayln!("playpen: {why}");
                }
                st.left_running.extend(left);
                let _ = kill(child, Signal::SIGKILL);
            }
            if let Some(due) = init_end.due() {
                wake = wake.min(due);
            }
        }
        let ms = u16::try_from(
            wake.saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 10_000),
        )
        .unwrap_or(10_000);
        let (up_ready, link_ready) = {
            let backlog = events.backlog();
            let mut fds = vec![
                PollFd::new(up_r.as_fd(), PollFlags::POLLIN),
                PollFd::new(sigfd.as_fd(), PollFlags::POLLIN),
            ];
            let link_at = service_link.as_ref().map(|l| {
                fds.push(PollFd::new(l.fd(), PollFlags::POLLIN));
                fds.len() - 1
            });
            if let Some(w) = &witness {
                fds.push(PollFd::new(w.answers.as_fd(), PollFlags::POLLIN));
            }
            // Records wait for the `--events-fd` reader: wake when the pipe
            // has room for them.
            if let Some(pipe) = &backlog {
                fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLOUT));
            }
            match poll(&mut fds, PollTimeout::from(ms)) {
                Ok(_) | Err(Errno::EINTR) => {}
                Err(e) => {
                    return Err(RunError::Failed(format!("poll failed: {e}")));
                }
            }
            (
                fds[0].revents().is_some_and(|r| !r.is_empty()),
                link_at.is_some_and(|i| fds[i].revents().is_some_and(|r| !r.is_empty())),
            )
        };
        if up_ready {
            st.pump(up_r);
        }
        // Done before anything else: the service waits for the answer.
        if link_ready && let Some(l) = service_link.as_mut() {
            let open = l.serve();
            // The broker stops spending as soon as the service says it ends
            // the run, beside the sensor's refusal of its writes (bn-285i).
            if stopped_by_observer.is_none()
                && let Some(why) = l.responding
            {
                tell_broker(
                    broker,
                    &format!("the observer service is ending the run ({})", why.word()),
                );
            }
            stopped_by_observer = stopped_by_observer.or(l.responding);
            if !open {
                service_link = None;
            }
        }
        events.flush();
        if !st.own.is_empty() {
            events.own_addresses(&std::mem::take(&mut st.own));
        }
        st.report_uncounted(events);
        st.report_denied(events);
        // The firewall has closed all egress at a dropped packet. With
        // `stop` P stops the command as at the end time; its cut request
        // changes nothing, but confirms the cut before the notice. Nothing
        // is said when the command is being stopped already or has ended;
        // the summary tells.
        if let Some(tripped_by) = st.trip_pending.take()
            && shutdown.started.is_none()
            && st.status.is_none()
        {
            if plan.on_drop == Some(OnDrop::Stop) {
                let cut = cut_egress(&mut st, up_r, &control_w);
                events.tripped(&tripped_by, Some(&cut));
                tell_broker(broker, "the firewall dropped a packet (--on-drop stop)");
                stopped_by_drop = true;
                stop_after_cut(&cut, st.init, child, &down_w, &mut shutdown);
            } else {
                events.tripped(&tripped_by, None);
            }
        }
        // C can no longer read the drop counters while the command runs
        // (bn-1wqu), or its readings have kept failing (bn-2u0e: an nft
        // that errs, prints garbage, or is killed at its deadline at every
        // reading). With `--on-drop stop` P cannot see a drop any more, so
        // it stops the command as at a drop rather than go on blind;
        // otherwise, when C stopped reading, it says, now, that drops are
        // no longer reported live (C reads on while its readings fail).
        if !blind_acted
            && let Some(why) = st.blind.clone().or_else(|| {
                st.failing
                    .clone()
                    .filter(|_| plan.on_drop == Some(OnDrop::Stop))
            })
            && shutdown.started.is_none()
            && st.status.is_none()
        {
            blind_acted = true;
            if plan.on_drop == Some(OnDrop::Stop) {
                sayln!(
                    "playpen: the drop counters can no longer be read ({why}): --on-drop stop cannot see a drop, so the command is stopped"
                );
                tell_broker(
                    broker,
                    "the drop counters can no longer be read (--on-drop stop)",
                );
                stopped_blind = Some(why);
                shutdown.request(Instant::now());
                stop_command(st.init, child, &down_w);
            } else {
                sayln!(
                    "playpen: the drop counters can no longer be read ({why}): dropped destinations are no longer reported while the command runs{}",
                    if plan.on_drop == Some(OnDrop::Cut) {
                        "; --on-drop cut still closes egress in the kernel at a drop, but playpen cannot tell whether it has"
                    } else {
                        ""
                    }
                );
            }
        }
        // W's reports are read before P's own signals. A signal for the
        // whole group is pending here by the time W can have reported it,
        // so a report with no signal of P's own beside it is not a group's.
        if let Some(w) = witness.as_mut() {
            w.absorb();
        }
        if st.private_tstp.take() == Some(true) {
            if let Some(tty) = private_tty.as_mut()
                && let Err(e) = tty.relay.pause()
            {
                terminal_failure = Some(format!("cannot pause private terminal relay: {e}"));
            }
            suspend(&down_w);
        }
        // Read whether or not poll saw a signal: one that came after poll
        // returned belongs with the reports of W's just read.
        while let Ok(Some(info)) = sigfd.read_signal() {
            let Ok(sig) = Signal::try_from(i32::try_from(info.ssi_signo).unwrap_or(0)) else {
                continue;
            };
            match sig {
                // C gone, killed or not: nothing of the run may outlive it,
                // and I's parent-death signal is not there to see to it
                // under the kernel's hold (bn-2dm).
                Signal::SIGCHLD => {
                    if held_init.is_some() && has_ended(child) {
                        // W first: a copy of P, it may still hold a copy
                        // of the pidfd; ending it (by its own pidfd, and
                        // waiting) leaves P's the last (review cr-3dz31h).
                        witness = None;
                        // Killed by the pidfd, which P keeps to see I end
                        // (bn-33em); where the signal is refused, closing
                        // it ends I as before.
                        if let Some(fd) = held_init.take()
                            && crate::hold::kill(&fd, false).is_ok()
                        {
                            killed_init = Some(fd);
                        }
                    }
                }
                Signal::SIGTTIN | Signal::SIGTTOU => {}
                // Signals are read only after "go"; I reads the bytes
                // once its loop runs, even if they come before that.
                Signal::SIGTSTP
                    if job == JobControl::PrivateTerminal && info.ssi_code == SI_KERNEL =>
                {
                    send_byte(&down_w, PRIVATE_TSTP);
                }
                Signal::SIGTSTP => {
                    if let Some(tty) = private_tty.as_mut()
                        && let Err(e) = tty.relay.pause()
                    {
                        terminal_failure =
                            Some(format!("cannot pause private terminal relay: {e}"));
                    }
                    suspend(&down_w);
                }
                Signal::SIGCONT => {
                    if let Some(tty) = private_tty.as_mut()
                        && let Err(e) = tty.relay.resume()
                    {
                        terminal_failure =
                            Some(format!("cannot resume private terminal relay: {e}"));
                    }
                    send_byte(&down_w, THAW);
                }
                Signal::SIGWINCH
                    if job == JobControl::PrivateTerminal && info.ssi_code == SI_KERNEL =>
                {
                    if let Some(tty) = private_tty.as_mut()
                        && let Err(e) = tty.relay.resize()
                    {
                        terminal_failure = Some(format!("cannot resize private terminal: {e}"));
                    }
                }
                Signal::SIGWINCH if job == JobControl::PrivateTerminal => {
                    pass_on(&down_w, sig);
                }
                // The kernel's SIGHUP goes to a whole process group: the
                // terminal's foreground group when the session leader
                // exits, a stopped job's group when the shell's death
                // leaves it orphaned (see `leave_caller_job`). The command
                // has its copy if it is still in P's group; a shell inside
                // has a group of its own, and I passes it on to that.
                Signal::SIGHUP
                    if info.ssi_code == SI_KERNEL && job == JobControl::CallerTerminal =>
                {
                    pass_on_group_sent(&down_w, sig);
                }
                // An attached foreground workload receives the terminal's
                // signal directly. Detached helpers have already left this
                // group, so P is the single route into a new session.
                _ if info.ssi_code == SI_KERNEL && job == JobControl::CallerTerminal => {}
                // Sent with kill(2) while the command shares P's group: to
                // P alone, or to the group and so to the command as well.
                _ if info.ssi_code == SI_USER && job == JobControl::CallerTerminal => {
                    if group_sent(sig, &mut witness, &mut st, up_r, &down_w) {
                        pass_on_group_sent(&down_w, sig);
                    } else {
                        pass_on(&down_w, sig);
                    }
                }
                _ => pass_on(&down_w, sig),
            }
        }
        // A report of W's that met no signal of P's is dropped here, so it
        // cannot be taken for part of a later send.
        if witness.as_mut().is_some_and(Witness::forget) {
            witness = None;
        }
        if terminal_failure.is_some() && shutdown.started.is_none() {
            tell_broker(broker, "the private terminal failed");
            shutdown.request(Instant::now());
            stop_command(st.init, child, &down_w);
        }
    }
    drop(down_w);
    drop(witness);
    // The service's notice comes before its response ends anything, so a
    // run it ended has it waiting here if the loop did not read it.
    if let Some(l) = service_link.as_mut() {
        l.serve();
        stopped_by_observer = stopped_by_observer.or(l.responding);
    }
    st.report_uncounted(events);
    st.report_denied(events);
    events.ended(st.ended_at.unwrap_or_else(time::OffsetDateTime::now_utc));
    if init_end.stuck {
        // C was killed in a wait for S; it ends at once.
        if let Err(why) = reap_within(child, REAP_WAIT) {
            st.left_running.push(why);
        }
    } else {
        #[expect(
            clippy::disallowed_methods,
            reason = "C lives as long as the run, by design; a C stuck at its end takes the reap_within branch above (bn-1sbp)"
        )]
        let _ = waitpid(child, None);
    }
    // C has ended, normally after S and I, or killed: either way nothing of
    // the run may outlive it. P kills I by its pidfd, as closing it would,
    // and waits until I has ended: I is PID 1 of the run's PID namespace,
    // and the kernel lets it end only once every other process of that
    // namespace is gone, so then no process of the run runs as its IDs
    // (bn-33em). Closing the pidfd after it ends I too, if it is not over.
    // With I stuck at its end (bn-1sbp) the wait could only time out.
    if !init_end.stuck
        && held_init
            .take()
            .or_else(|| killed_init.take())
            .is_some_and(|fd| {
                crate::hold::kill_and_wait(&fd, crate::hold::KILL_WAIT, false).is_ok()
            })
    {
        events.namespace_ended();
    }
    if let Some(tty) = private_tty.take()
        && let Err(e) = tty.stop()
    {
        terminal_failure = Some(format!(
            "private terminal output did not drain cleanly: {e}"
        ));
    }
    if let Some(p) = pasta {
        p.stop();
    }
    let (broker, broker_left) = link.map_or((None, None), crate::broker::Link::finish);
    if let Some(why) = &broker_left {
        sayln!("playpen: {why}");
    }
    st.launch_result()?;
    if let Some(error) = terminal_failure.or_else(|| {
        watch_failure.map(|why| {
            std::iter::once(why)
                .chain(st.left_running.iter().cloned())
                .collect::<Vec<_>>()
                .join("; ")
        })
    }) {
        return Err(RunError::Failed(error));
    }
    let status = match st.status {
        Some(s) => s,
        // The service's response kills every task of the run with
        // SIGKILL, I among them, possibly before I reported the command.
        None if shutdown.killed || stopped_by_observer.is_some() => {
            CommandStatus::Signaled(Signal::SIGKILL as i32)
        }
        None => {
            return Err(RunError::Failed(
                "the sandbox ended without reporting the command's exit status".into(),
            ));
        }
    };
    Ok(RunResult {
        status,
        stopped_by_until: shutdown.started.is_some()
            && stopped_by_pass.is_none()
            && !stopped_by_drop
            && stopped_blind.is_none(),
        stopped_by_pass,
        drops: st
            .drops
            .unwrap_or_else(|| Err("the drop counters were not reported".into())),
        grant_packets: st.grant_packets,
        lookups: st
            .lookups
            .unwrap_or_else(|| Err("the names the command looked up were not reported".into())),
        refused_after_end: st.refused_after_end,
        broker,
        broker_left,
        stopped_blind,
        left_running: std::mem::take(&mut st.left_running),
        contacts: plan.report_contacts.then(|| {
            st.contacts
                .unwrap_or_else(|| Err("the contacted destinations were not reported".into()))
        }),
        tripped_by: st.tripped,
        stopped_by_drop,
        cut_packets: st.cut_packets,
        uncounted: st.uncounted,
        resources: None,
        reported: st.reported,
        observed,
        stopped_by_observer,
    })
}

/// Under `--profile observed-native`: waits until I has parked, with the
/// places it bound, and has the service enroll it (bn-1szh). The run's
/// policy is those places, the objects the launcher holds, the run's
/// network namespace and the approval.
fn enroll_parked(
    obs: &ObservePlan,
    plan: &Plan,
    st: &mut ParentState,
    up_r: &OwnedFd,
    root: Option<&OwnedFd>,
    cgroup: Option<&Path>,
    broker: Option<&crate::broker::Link>,
) -> Result<(crate::observed::Enrolled, crate::observed::Link), String> {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !st.parked.done && st.failure.is_none() && !st.eof {
        if !wait_readable(up_r, deadline) {
            return Err("the run's setup did not park within 30 seconds".into());
        }
        st.pump(up_r);
    }
    if let Some(f) = &st.failure {
        return Err(f.clone());
    }
    if !st.parked.done {
        return Err("the run's setup ended before it parked".into());
    }
    if let Some(e) = &st.parked.grant_error {
        return Err(format!(
            "the run's setup reported a place it could not bind: {e}"
        ));
    }
    let root = root.ok_or(
        "this kernel gave the launcher no pidfd of the run's init, so the observer cannot enroll it",
    )?;
    let cgroup = cgroup.ok_or("the run has no cgroup of its own for the observer")?;
    let netns = st
        .parked
        .netns
        .ok_or("the run's setup did not report its network namespace")?;
    let mut grants = std::mem::take(&mut st.parked.grants);
    grants.extend(obs.held.iter().copied());
    grants.push(crate::observed::anonymous_grant()?);
    // The run's pass broker socket (bn-285i) is among `obs.held`
    // (`observed::Held::with_broker_socket`).
    let mut doc = crate::observer::policy::PolicyDoc::new(grants, netns, &plan.approval);
    // With --pass-broker the broker is the run's helper (bn-285i): its
    // ledger writes are judged against the pass as it was at the start.
    let helper = match (broker, &plan.watch) {
        (Some(b), Some(w)) => {
            let dir = w
                .dir()
                .identity()
                .map_err(|e| format!("cannot name the pass's directory to the observer: {e}"))?;
            doc = doc.with_broker(crate::observed::spend_of(w.start_pass()), dir);
            Some(
                b.pidfd()
                    .map_err(|e| format!("cannot name the pass broker to the observer: {e}"))?,
            )
        }
        (Some(_), None) => return Err("--pass-broker needs --pass".into()),
        (None, _) => None,
    };
    if obs.stop_before_enroll {
        let _ = nix::sys::signal::raise(Signal::SIGSTOP);
    }
    crate::observed::enroll(
        &obs.service,
        &obs.label,
        root.as_fd(),
        cgroup,
        &doc,
        helper.as_ref().map(AsFd::as_fd),
    )
}

/// Tells the broker, if there is one, that P is stopping the command.
fn tell_broker(broker: Option<&crate::broker::Link>, why: &str) {
    if let Some(b) = broker {
        b.stopping(why);
    }
}

/// The first withdrawal starts grace. Repeated withdrawals leave it fixed.
#[derive(Default)]
struct Shutdown {
    started: Option<Instant>,
    killed: bool,
}

impl Shutdown {
    fn request(&mut self, now: Instant) {
        self.started.get_or_insert(now);
    }

    fn kill_at(&self) -> Option<Instant> {
        self.started.filter(|_| !self.killed).map(|t| t + GRACE)
    }

    fn take_kill(&mut self, now: Instant) -> bool {
        if self.kill_at().is_some_and(|deadline| now >= deadline) {
            self.killed = true;
            true
        } else {
            false
        }
    }
}

/// When the approval ends, on two clocks.
///
/// The monotonic deadline is fixed when the sandbox starts, so setting the
/// system clock back cannot extend the run. But that clock stands still
/// while the machine is suspended, and the approval's end is a moment in
/// real time, so the wall clock is looked at as well: the approval is over
/// as soon as either clock says so.
#[derive(Debug, Clone, Copy)]
struct Deadline {
    monotonic: Instant,
    wall: time::OffsetDateTime,
}

impl Deadline {
    fn passed(self, now: Instant, wall_now: time::OffsetDateTime) -> bool {
        now >= self.monotonic || wall_now >= self.wall
    }
}

/// Ctrl-Z (or SIGTSTP from anyone): have I stop every process in the
/// sandbox, then stop P itself, so the shell sees playpen as stopped. When
/// P is continued, it reads SIGCONT and has I continue them.
fn suspend(down_w: &OwnedFd) {
    send_byte(down_w, FREEZE);
    let _ = kill(getpid(), Signal::SIGSTOP);
}

/// First step of stopping the command: ask the sandbox's init to pass
/// SIGTERM on to it; SIGKILL to C if there is no init yet.
fn stop_command(init: Option<Pid>, child: Pid, down_w: &OwnedFd) {
    if init.is_some() {
        pass_on(down_w, Signal::SIGTERM);
    } else {
        let _ = kill(child, Signal::SIGKILL);
    }
}

/// P asks I to pass `sig` on to the command only if the command has left
/// P's process group: the whole group was sent this signal.
fn pass_on_group_sent(down_w: &OwnedFd, sig: Signal) {
    if let Some(b) = signal_byte(sig) {
        send_byte(down_w, b | GROUP_SENT);
    }
}

/// True when the signal P just read was sent to P's whole process group,
/// so the kernel has given every member its own copy.
///
/// That is when W received it too and I, outside the group, did not. A
/// sender that picks playpen's processes one by one (`killall playpen`)
/// reaches I as well, and the command not at all: P passes that on.
fn group_sent(
    sig: Signal,
    witness: &mut Option<Witness>,
    st: &mut ParentState,
    up_r: &OwnedFd,
    down_w: &OwnedFd,
) -> bool {
    let Some(at) = signal_byte(sig).and_then(byte_index) else {
        return false;
    };
    let Some(w) = witness.as_mut() else {
        return false;
    };
    if !w.saw(at) {
        return false;
    }
    let fresh =
        |st: &ParentState| st.outside[at].is_some_and(|read| read.elapsed() < CONTROL_WINDOW);
    if fresh(st) {
        return false;
    }
    // I may hold a report it has not written yet.
    send_byte(down_w, SYNC);
    st.asked += 1;
    let deadline = Instant::now() + SYNC_LIMIT;
    while st.synced < st.asked {
        if st.eof || !wait_readable(up_r, deadline) {
            return false;
        }
        st.pump(up_r);
    }
    !fresh(st)
}

// ---------------------------------------------------------------- W ----

/// P's side of W, the witness for signals sent to P's whole process group.
///
/// `kill(-pgid)` gives each member of the group a copy, and nothing in a
/// copy says whether it was sent to the group or to one process. When the
/// command shares P's group (an attached terminal job), P has to know:
/// passing a group's signal on gives the command a second copy, not
/// passing on a signal sent to P alone loses it.
///
/// W is a child of P that stays in P's group and does nothing but report
/// the signals it receives. I leaves the group, and the caller's session,
/// once the command is forked (see [`leave_caller_job`]). A signal P
/// receives is then
///
/// - for P alone when W did not receive it: passed on;
/// - for the group when W received it and I did not: the command has its
///   copy (I passes it on all the same if the command left the group);
/// - for playpen's processes one by one when W and I both received it, as
///   `killall playpen` or `kill $(pidof playpen)` send it: passed on. W and
///   I look the same to such a sender (same name, same command line,
///   neither dumpable); only the process group and the session (and so the
///   controlling terminal) tell them apart.
///
/// W is forked after I, so its PID is the higher one. A sender that walks
/// `/proc` reaches I before W in ascending order and P last in descending
/// order; either way I's copy exists by the time P has W's report and its
/// own signal. What is left is a sender that signals P and W and not I: by
/// PID, or by name within P's group, session or terminal (`pkill -g`, `-s`
/// or `-t` with `playpen`). That signal is taken for a group's and not
/// passed on.
struct Witness {
    pid: Pid,
    /// Under the kernel's hold: W's own autokill pidfd ([`Witness::start`]).
    pidfd: Option<OwnedFd>,
    /// For the tests only ([`REFUSE_WITNESS_KILL`]).
    kill_refused: bool,
    /// Write end: one [`SYNC`] per question. Closing it ends W.
    ask: Option<OwnedFd>,
    /// Read end, non-blocking: a [`signal_byte`] per signal W received,
    /// [`SYNCED`] per question.
    answers: OwnedFd,
    asked: u64,
    answered: u64,
    /// Reports read in this turn of P's loop, by place in [`FORWARDED`].
    seen: [bool; FORWARDED.len()],
    lost: bool,
}

impl Witness {
    /// Forks W. `None` when it cannot be had; P then passes on every
    /// signal, as it does for a job without a witness.
    ///
    /// With `held` (P holds I's autokill pidfd), W is created held as well
    /// ([`crate::hold::HELD_FLAGS`]): it is a copy of P, holding P's
    /// descriptors, the pidfd among them, until it closes them, and it must
    /// not keep the run alive after P if it is stopped before that (review
    /// cr-3dz31h). The kernel ends it with P from the moment it exists.
    fn start(init: Pid, held: bool) -> Option<Self> {
        let (ask_r, ask_w) = pipe2(OFlag::O_CLOEXEC).ok()?;
        let (answers_r, answers_w) = pipe2(OFlag::O_CLOEXEC).ok()?;
        fcntl(answers_r.as_fd(), FcntlArg::F_SETFL(OFlag::O_NONBLOCK)).ok()?;
        let parent = getpid();
        // Read before the fork: the child only acts on it.
        let stop_at_birth = std::env::var_os(STOP_WITNESS).is_some();
        let (child, pidfd) = if held {
            match crate::hold::clone_held(crate::hold::HELD_FLAGS).ok()? {
                Some(crate::hold::Cloned::Child) => {
                    witness_born(stop_at_birth);
                    witness_main(parent, &ask_r, &answers_w)
                }
                Some(crate::hold::Cloned::Parent { child, pidfd }) => (child, Some(pidfd)),
                // A kernel that took the flags for I takes them for W.
                None => return None,
            }
        } else {
            match fork_checked().ok()? {
                ForkResult::Child => {
                    witness_born(stop_at_birth);
                    witness_main(parent, &ask_r, &answers_w)
                }
                ForkResult::Parent { child } => (child, None),
            }
        };
        let witness = Self {
            pid: child,
            pidfd,
            kill_refused: std::env::var_os(REFUSE_WITNESS_KILL).is_some(),
            ask: Some(ask_w),
            answers: answers_r,
            asked: 0,
            answered: 0,
            seen: [false; FORWARDED.len()],
            lost: false,
        };
        // PIDs wrapped around between the two forks: the order the type
        // relies on does not hold.
        (child > init).then_some(witness)
    }

    /// Reads what W has written.
    fn absorb(&mut self) {
        let mut buf = [0u8; 64];
        loop {
            match read(&self.answers, &mut buf) {
                Ok(0) => self.lost = true,
                Ok(n) => {
                    for &b in &buf[..n] {
                        if b == SYNCED {
                            self.answered += 1;
                        } else if let Some(at) = byte_index(b) {
                            self.seen[at] = true;
                        }
                    }
                    continue;
                }
                Err(Errno::EINTR) => continue,
                Err(Errno::EAGAIN) => {}
                Err(_) => self.lost = true,
            }
            return;
        }
    }

    /// True when W received the signal at `at` in [`FORWARDED`] no later
    /// than now. Uses the report up.
    fn saw(&mut self, at: usize) -> bool {
        self.absorb();
        if !self.seen[at] {
            self.sync();
        }
        std::mem::take(&mut self.seen[at])
    }

    /// Has W report every signal it has received so far.
    fn sync(&mut self) {
        let sent = self.ask.as_ref().is_some_and(|ask| {
            loop {
                match nix::unistd::write(ask, &[SYNC]) {
                    Err(Errno::EINTR) => {}
                    wrote => return wrote == Ok(1),
                }
            }
        });
        if !sent {
            self.lost = true;
        }
        self.asked += 1;
        let deadline = Instant::now() + SYNC_LIMIT;
        while self.answered < self.asked && !self.lost {
            if wait_readable(&self.answers, deadline) {
                self.absorb();
            } else {
                self.lost = true;
            }
        }
    }

    /// Drops the reports left over. True when W is of no use any more.
    const fn forget(&mut self) -> bool {
        self.seen = [false; FORWARDED.len()];
        self.lost
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.ask.take();
        if let Some(fd) = self.pidfd.take() {
            // Auto-reaped: by its pidfd, never by a PID that may be reused.
            if let Err(e) =
                crate::hold::kill_and_wait(&fd, crate::hold::KILL_WAIT, self.kill_refused)
            {
                // Closing `fd`, the only copy of W's autokill pidfd, makes
                // the kernel end W: no system call a seccomp filter could
                // refuse, and no wait that can hang (review cr-3dz31h).
                // Only waiting for it is lost.
                sayln!(
                    "playpen: cannot end the witness process and wait for it ({e}); its pidfd is closed, which ends it"
                );
            }
            drop(fd);
            return;
        }
        let _ = kill(self.pid, Signal::SIGKILL);
        #[expect(
            clippy::disallowed_methods,
            reason = "the witness W, playpen's own fork, which runs no program, was just sent SIGKILL"
        )]
        while waitpid(self.pid, None) == Err(Errno::EINTR) {}
    }
}

/// For the tests only: W stops itself as soon as it exists, while it still
/// holds its copies of P's descriptors, so a test can kill P inside that
/// window (review cr-3dz31h). It gives no one more than a SIGSTOP to W
/// would.
const STOP_WITNESS: &str = "PLAYPEN_TEST_STOP_WITNESS";

/// For the tests only: P acts as if the kernel refused to signal W through
/// its pidfd, as a seccomp filter P inherits could, so a test can see that
/// W and the run still end (review cr-3dz31h). It only takes a way of
/// ending W away from P.
const REFUSE_WITNESS_KILL: &str = "PLAYPEN_TEST_REFUSE_WITNESS_KILL";

fn witness_born(stop: bool) {
    if stop {
        let _ = nix::sys::signal::raise(Signal::SIGSTOP);
    }
}

/// W. Never returns into P's code: this process is a copy of P and must
/// not run its destructors (one of them stops pasta) or flush its buffers.
fn witness_main(parent: Pid, ask: &OwnedFd, answers: &OwnedFd) -> ! {
    let code = i32::from(witness_loop(parent, ask, answers).is_err());
    // SAFETY: `_exit` takes no pointers and only ends this process.
    unsafe { libc::_exit(code) }
}

fn witness_loop(parent: Pid, ask: &OwnedFd, answers: &OwnedFd) -> Result<(), String> {
    die_with_parent(parent)?;
    // As I is: a sender that selects by executable must find both or neither.
    prctl::set_dumpable(false).map_err(|e| format!("PR_SET_DUMPABLE: {e}"))?;
    // P's descriptors, among them the pipe whose closing tells I that P
    // is gone, and the caller's standard streams.
    close_fds_except(&[ask.as_raw_fd(), answers.as_raw_fd()])?;
    let mut set = SigSet::empty();
    for s in FORWARDED {
        set.add(s);
    }
    // Blocked already: the mask is P's.
    let sigfd = SignalFd::with_flags(&set, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
        .map_err(|e| format!("cannot create signalfd: {e}"))?;
    loop {
        let mut fds = [
            PollFd::new(sigfd.as_fd(), PollFlags::POLLIN),
            PollFd::new(ask.as_fd(), PollFlags::POLLIN),
        ];
        match poll(&mut fds, PollTimeout::NONE) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(format!("poll failed: {e}")),
        }
        let mut questions = 0;
        if fds[1].revents().is_some_and(|r| !r.is_empty()) {
            let mut b = [0u8; 16];
            match read(ask, &mut b) {
                Ok(0) => return Ok(()),
                Ok(n) => questions = n,
                Err(Errno::EINTR) => {}
                Err(e) => return Err(format!("read failed: {e}")),
            }
        }
        // After the question, so the answer covers every signal sent
        // before P asked.
        let mut out = Vec::new();
        while let Ok(Some(info)) = sigfd.read_signal() {
            let sig = i32::try_from(info.ssi_signo)
                .ok()
                .and_then(|n| Signal::try_from(n).ok());
            if info.ssi_code == SI_USER
                && let Some(b) = sig.and_then(signal_byte)
            {
                out.push(b);
            }
        }
        out.resize(out.len() + questions, SYNCED);
        let mut rest = &out[..];
        while !rest.is_empty() {
            match nix::unistd::write(answers, rest) {
                Ok(n) => rest = &rest[n..],
                Err(Errno::EINTR) => {}
                Err(e) => return Err(format!("write failed: {e}")),
            }
        }
    }
}

/// Closes every descriptor of this process but `keep`.
pub(crate) fn close_fds_except(keep: &[RawFd]) -> Result<(), String> {
    let entries =
        fs::read_dir("/proc/self/fd").map_err(|e| format!("cannot list /proc/self/fd: {e}"))?;
    let fds: Vec<RawFd> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse().ok()))
        .filter(|fd| !keep.contains(fd))
        .collect();
    for fd in fds {
        // SAFETY: only called in W, in the DNS stub, and in K and V of the
        // VMM's jail (crate::vmm_jail), which never again use, or drop, any
        // of the objects they inherited that own these descriptors: each
        // ends with `_exit` (V with `exec` or `_exit`). The listing's own descriptor
        // is closed already; closing its number again fails with EBADF.
        unsafe { libc::close(fd) };
    }
    Ok(())
}

// ---------------------------------------------------------------- C ----

pub(crate) fn die_with_parent(parent: Pid) -> Result<(), String> {
    prctl::set_pdeathsig(Signal::SIGKILL).map_err(|e| format!("PR_SET_PDEATHSIG: {e}"))?;
    if getppid() != parent {
        return Err("playpen exited during setup".into());
    }
    Ok(())
}

/// Keeps a crashing process of the sandbox from handing its memory image to
/// the host. Where `core_pattern` is a pipe (systemd-coredump), the kernel
/// runs the host's handler whatever the size limit is, unless the limit is
/// exactly 1: a limit of 0 does not stop a piped handler. Both limits are
/// set, so nothing in the sandbox can raise the soft one again; raising the
/// hard one needs `CAP_SYS_RESOURCE` in the initial user namespace. C, and so
/// every process it starts, has these limits. Hosts whose `core_pattern` is
/// a coredump socket are not covered: the kernel connects to it whatever the
/// limit is.
pub(crate) fn limit_core_dumps() -> Result<(), String> {
    let one = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: `one` is a valid rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const one) } != 0 {
        return Err(format!(
            "cannot limit core dumps (RLIMIT_CORE): {}",
            Errno::last()
        ));
    }
    Ok(())
}

/// With `--profile native`: H, a child C forks before it unshares, and so a
/// process outside C's new user namespace, which is where `newuidmap` and
/// `newgidmap` must run. H waits until C has unshared, maps C's namespace
/// (0 to the caller, [`crate::identity::INNER`] to the workload's ID), sends
/// back `ok` or what the tools said, and exits.
pub(crate) struct Mapper {
    child: Pid,
    go: OwnedFd,
    result: OwnedFd,
}

impl Mapper {
    pub(crate) fn start(w: &crate::identity::Workload, ids: &Ids) -> Result<Self, String> {
        let (go_r, go_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
        let (res_r, res_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
        let c = getpid();
        match fork_checked()? {
            ForkResult::Child => {
                drop(go_w);
                drop(res_r);
                let line = Self::helper(w, ids, c, &go_r);
                write_line(&res_w, &line);
                exit_now(0);
            }
            ForkResult::Parent { child } => Ok(Self {
                child,
                go: go_w,
                result: res_r,
            }),
        }
    }

    /// H's work; never returns an error, only the line for C.
    fn helper(w: &crate::identity::Workload, ids: &Ids, c: Pid, go: &OwnedFd) -> String {
        if die_with_parent(c).is_err() {
            return "cannot set the mapping helper to die with its parent".into();
        }
        let mut byte = [0u8];
        loop {
            match read(go, &mut byte) {
                Ok(1) => break,
                Err(Errno::EINTR) => {}
                // C went away or failed before unsharing.
                _ => return "C did not ask for its map".into(),
            }
        }
        for (tool, own, workload, what) in [
            (&w.newuidmap, ids.uid.as_raw(), w.uid, "user"),
            (&w.newgidmap, ids.gid.as_raw(), w.gid, "group"),
        ] {
            let mut cmd = ToolCommand::new(tool);
            cmd.args(crate::identity::map_args(c.as_raw(), own, workload));
            // Bounded (bn-3cwg): a tool in uninterruptible sleep is killed
            // at its deadline, or left and named, and C hears why.
            match run_tool(&cmd, tool_wait::MAP) {
                Ok(o) if o.status.success() => {}
                Ok(o) => {
                    return format!(
                        "cannot map the command's {what} ID {workload}: {} {}: {}",
                        tool.display(),
                        o.status,
                        o.stderr_text()
                    );
                }
                Err(e) => {
                    return format!(
                        "cannot map the command's {what} ID {workload}: {} {e}",
                        tool.display()
                    );
                }
            }
        }
        "ok".into()
    }

    /// How long C waits for H's result: both tools at their bound, each
    /// with the reap of one that `SIGKILL` did not end, and a second for H
    /// itself; under the setup's 30 s (bn-3cwg).
    const RESULT_WAIT: Duration =
        Duration::from_secs(2 * (tool_wait::MAP.as_secs() + REAP_WAIT.as_secs()) + 1);

    /// Called by C once it has unshared its user namespace. Waits for H's
    /// result at most [`Self::RESULT_WAIT`], then kills H; reaps H within
    /// [`REAP_WAIT`] either way, and names it when it did not end
    /// (bn-3cwg).
    pub(crate) fn map(self) -> Result<(), String> {
        send_byte(&self.go, 1);
        drop(self.go);
        let end = Instant::now() + Self::RESULT_WAIT;
        let mut line = Vec::new();
        let mut buf = [0u8; 512];
        let late = loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break true;
            }
            let mut fds = [PollFd::new(self.result.as_fd(), PollFlags::POLLIN)];
            let ms = u16::try_from(left.as_millis().saturating_add(1)).unwrap_or(u16::MAX);
            match poll(&mut fds, PollTimeout::from(ms)) {
                Ok(0) | Err(Errno::EINTR) => continue,
                Ok(_) => {}
                Err(e) => {
                    let _ = kill(self.child, Signal::SIGKILL);
                    let left = reap_within(self.child, REAP_WAIT).err();
                    return Err(format!(
                        "cannot wait for the mapping helper's result: {e}{}",
                        left_note(&left.into_iter().collect::<Vec<_>>(), false)
                    ));
                }
            }
            match read(&self.result, &mut buf) {
                Ok(0) => break false,
                Ok(n) => line.extend_from_slice(&buf[..n]),
                Err(Errno::EINTR | Errno::EAGAIN) => {}
                Err(e) => return Err(format!("cannot read the mapping helper's result: {e}")),
            }
        };
        if late {
            let _ = kill(self.child, Signal::SIGKILL);
        }
        let left = reap_within(self.child, REAP_WAIT).err();
        if late {
            return Err(format!(
                "the mapping helper (newuidmap, newgidmap) did not answer within {} s and was killed{}",
                Self::RESULT_WAIT.as_secs(),
                left_note(&left.into_iter().collect::<Vec<_>>(), false)
            ));
        }
        match String::from_utf8_lossy(&line).trim() {
            "ok" => Ok(()),
            "" => Err("the mapping helper ended without a result".into()),
            why => Err(why.to_owned()),
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "C receives the inherited sandbox setup channels and private tty descriptors, and hands S its end of the hold"
)]
fn stage_c(
    plan: &Plan,
    ids: &Ids,
    vsock_host: crate::vsock::Host,
    ruleset_text: &str,
    files: &SandboxFiles,
    up_w: &OwnedFd,
    down_r: &OwnedFd,
    control_r: OwnedFd,
    hold: Option<OwnedFd>,
    job: JobControl,
    private_fds: Option<PrivateTtyFds>,
    tty_streams: [bool; 3],
) -> Result<(), String> {
    die_with_parent(ids.parent)?;
    limit_core_dumps()?;
    if job == JobControl::PrivateTerminal {
        // Keep the setup process out of the caller's process group before any
        // later group-directed signal can become pending for the workload.
        make_process_group()?;
    }
    let mapper = match &plan.workload {
        Some(w) => Some(Mapper::start(w, ids)?),
        None => None,
    };
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET).map_err(|e| {
        format!(
            "cannot create a user and network namespace ({e}); run `playpen doctor` to see what is missing"
        )
    })?;
    if let (Some(mapper), Some(w)) = (mapper, &plan.workload) {
        // `setgroups` stays allowed: X drops the caller's supplementary
        // groups with it.
        mapper.map()?;
        // What the tools wrote, as this namespace sees it: exactly the two
        // extents asked for, before anything runs under them.
        for (path, own, workload) in [
            ("/proc/self/uid_map", ids.uid.as_raw(), w.uid),
            ("/proc/self/gid_map", ids.gid.as_raw(), w.gid),
        ] {
            let text = fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
            crate::identity::check_map(&text, own, workload).map_err(|e| {
                format!("the command's ID map is not the one asked for ({path}): {e}")
            })?;
        }
    } else {
        for (path, contents) in [
            ("/proc/self/setgroups", "deny".to_owned()),
            ("/proc/self/uid_map", format!("0 {} 1", ids.uid)),
            ("/proc/self/gid_map", format!("0 {} 1", ids.gid)),
        ] {
            fs::write(path, contents).map_err(|e| {
                note_userns_denied(up_w, e.raw_os_error(), path);
                format!("cannot write {path}: {e}")
            })?;
        }
    }
    // This network namespace is the intermediate one: it only gives the
    // sandbox's namespace, created from it next, VSOCK mode local. C leaves
    // it with that unshare; nothing holds it, and the kernel frees it.
    // Everything below (lo, nft, the discard interface, pasta, D, S and the
    // command) is in the sandbox's namespace.
    let asked = crate::vsock::ask_local();
    unshare(CloneFlags::CLONE_NEWNET).map_err(|e| {
        note_userns_denied(up_w, Some(e as i32), "network namespace");
        format!("cannot create the sandbox's network namespace ({e})")
    })?;
    let vsock = crate::vsock::sandbox_mode(vsock_host);
    write_line(up_w, &format!("vsock {}", vsock.name()));
    if vsock == crate::vsock::Mode::Global {
        return Err(crate::vsock::refusal(asked.err().as_deref()));
    }
    crate::netlink::set_link_up(crate::netlink::LO_INDEX)
        .map_err(|e| format!("cannot bring lo up inside the namespace: {e}"))?;
    for addr in &plan.lo_addrs {
        crate::netlink::add_address(crate::netlink::LO_INDEX, *addr)
            .map_err(|e| format!("cannot add {addr} to lo: {e}"))?;
    }
    load_ruleset(&plan.nft, ruleset_text)?;
    let with = plan.instrumentation();
    verify_ruleset(&plan.nft, &plan.approval, with)?;
    // After the ruleset: the kernel's own reports when the interface comes
    // up meet its uncounted drop rule. A packet to another host now has a
    // route, so the ruleset counts and refuses it (see `routes`).
    if !plan.network
        && let Err(why) = crate::routes::make_discard_interface()
    {
        write_line(up_w, &format!("uncounted {why}"));
    }
    // Made now, so that C can watch S and P's control pipe at once later,
    // and a failure stops the run before anything runs.
    let mut chld = SigSet::empty();
    chld.add(Signal::SIGCHLD);
    let chld = SignalFd::with_flags(&chld, SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK)
        .map_err(|e| format!("cannot create signalfd: {e}"))?;
    write_line(up_w, "ready");

    let mut go = [0u8; 1];
    match read(down_r, &mut go) {
        Ok(1) if go[0] == GO => {}
        _ => exit_now(0),
    }
    // pasta is attached and has configured the namespace. No command exists
    // yet.
    if plan.network {
        // A family the host has no default route for gets one into pasta's
        // interface, so its packets reach the ruleset (see `routes`).
        if let Err(why) = crate::routes::route_missing_families() {
            write_line(up_w, &format!("uncounted {why}"));
        }
        let own = own_approved_addresses(plan);
        if !own.is_empty() {
            let list: Vec<String> = own.iter().map(ToString::to_string).collect();
            write_line(up_w, &format!("own {}", list.join(" ")));
        }
    }
    // This process holds every capability over the network namespace. It
    // stayed dumpable only so pasta (same user, outside) could open its
    // /proc/PID/ns entries; pasta is attached now and no command exists
    // yet. From here on nothing running as the same user may ptrace it or
    // open its /proc entries, and every child inherits that.
    prctl::set_dumpable(false).map_err(|e| format!("PR_SET_DUMPABLE: {e}"))?;
    // Before the command exists, while this process can bind port 53.
    let stub = crate::dns_stub::Stub::start(&plan.hosts, plan.landlock)?;

    match fork_checked()? {
        ForkResult::Child => {
            // Only C stops the stub; S keeps no handle on it. P's control
            // pipe and C's signals are C's alone.
            drop(stub);
            drop(control_r);
            drop(chld);
            let code = match stage_s(
                plan,
                files,
                up_w,
                down_r,
                hold,
                job,
                private_fds,
                tty_streams,
            ) {
                Ok(()) => 0,
                Err(msg) => {
                    write_line(up_w, &format!("fail {msg}"));
                    1
                }
            };
            exit_now(code);
        }
        ForkResult::Parent { child } => {
            // S alone sends on it.
            drop(hold);
            let live = plan.watch_drops.then(|| LiveDrops::new(with.tripwire));
            watch_sandbox(&plan.nft, live, child, &control_r, &chld, up_w);
        }
    }
    // S has ended, and with it the command: nothing can look up a name now.
    stub.report(up_w);
    report_counters(&plan.nft, with, plan.approval.ends_at.is_some(), up_w);
    send_left_running(up_w);
    Ok(())
}

/// C's work while the command runs: wait for S to end, close all egress in
/// the firewall when P asks ([`CUT`]), and, with `live` (for
/// [`Plan::watch_drops`]), read the drop counter every
/// [`live_drops::INTERVAL`] ([`read_drops_live`]).
///
/// One `poll` over P's control pipe and C's SIGCHLD, with the next reading
/// as its timeout; another duty for C while the command runs is one more
/// descriptor here. C answers every [`CUT`], so P never waits for an
/// answer that will not come; the element is added once by C (with
/// `--on-drop` the ruleset may have added it before, and adding it again
/// changes nothing). A reading waits for `nft` (about 1 ms, about 40 ms
/// when it lists the table with both drop sets full), and a [`CUT`] that
/// comes meanwhile is answered right after it.
fn watch_sandbox(
    nft: &Path,
    mut live: Option<LiveDrops>,
    s: Pid,
    control_r: &OwnedFd,
    chld: &SignalFd,
    up_w: &OwnedFd,
) {
    // False once P has closed its end: P is gone, and PR_SET_PDEATHSIG
    // ends C as well.
    let mut listening = true;
    let mut cut: Option<Result<(), String>> = None;
    let mut next_reading = Instant::now() + live_drops::INTERVAL;
    loop {
        // Once a listing has been left running, no other is started
        // ([`LEFT_ANY`]): the readings end, and P is told so once, so that
        // `--on-drop stop` does not go on blind (bn-1wqu).
        if live.is_some() && LEFT_ANY.load(std::sync::atomic::Ordering::Relaxed) {
            live = None;
            write_line(
                up_w,
                "blind an nft listing of the drop counters was left running, and no other is started",
            );
        }
        let timeout = live.as_mut().map_or(PollTimeout::NONE, |live| {
            if Instant::now() >= next_reading {
                read_drops_live(nft, live, up_w);
                send_left_running(up_w);
                // A fixed schedule, unless C fell a whole interval behind.
                let now = Instant::now();
                next_reading += live_drops::INTERVAL;
                if next_reading <= now {
                    next_reading = now + live_drops::INTERVAL;
                }
            }
            let left = next_reading.saturating_duration_since(Instant::now());
            // Rounded up, so poll does not return just before the reading
            // is due.
            PollTimeout::from(u16::try_from(left.as_millis().saturating_add(1)).unwrap_or(u16::MAX))
        });
        let mut fds = vec![PollFd::new(chld.as_fd(), PollFlags::POLLIN)];
        if listening {
            fds.push(PollFd::new(control_r.as_fd(), PollFlags::POLLIN));
        }
        match poll(&mut fds, timeout) {
            Ok(_) | Err(Errno::EINTR) => {}
            // C can no longer answer a cut nor see S end: it fails closed,
            // ending S and so the command, and waits for S only within
            // [`REAP_WAIT`] (NIT 4 of bn-j5kv's independent review,
            // bn-3cwg). P hears why on the `left` line, as it would of
            // anything C left.
            Err(e) => {
                let _ = kill(s, Signal::SIGKILL);
                let why = reap_within(s, REAP_WAIT)
                    .err()
                    .map_or_else(String::new, |w| format!("; stage S {w}"));
                note_left(&format!(
                    "stage C could no longer watch the command (poll: {e}), so it was killed{why}"
                ));
                return;
            }
        }
        let asked = fds
            .get(1)
            .and_then(PollFd::revents)
            .is_some_and(|r| !r.is_empty());
        if asked {
            let mut bytes = [0u8; 16];
            match read(control_r, &mut bytes) {
                Ok(0) => listening = false,
                Ok(n) => {
                    for _ in bytes[..n].iter().filter(|&&b| b == CUT) {
                        match cut.get_or_insert_with(|| close_egress_within(nft, C_CUT_WITHIN)) {
                            Ok(()) => write_line(up_w, "cut"),
                            Err(why) => write_line(up_w, &format!("cuterr {why}")),
                        }
                        // An nft the cut's deadline could not end is said
                        // at once, as a listing's is, and as the cut's
                        // (bn-j5kv).
                        send_left_running_as(up_w, &format!("the cut's nft ({}): ", nft.display()));
                    }
                }
                Err(Errno::EINTR | Errno::EAGAIN) => {}
                Err(_) => listening = false,
            }
        }
        // SIGCHLD also comes from the nft run by `close_egress_within` and
        // `read_drops_live`, and from the DNS stub, which `Stub::report`
        // reaps.
        while let Ok(Some(_)) = chld.read_signal() {}
        #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
        match waitpid(s, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(Errno::EINTR) => {}
            _ => return,
        }
    }
}

/// One reading for [`watch_sandbox`] (see [`crate::live_drops`]): the
/// `dropped` counter, and the whole table when the counter has moved since
/// the last listing. Sends each destination not sent before to P as
/// `denied JSON`, and the first failure as `deniederr WHY`.
///
/// Packets refused by the cut or the time rule are counted in `cut` and
/// `late`, not in `dropped`, so after the end of egress there is nothing
/// new to send.
///
/// With `--on-drop` the ruleset closes egress by itself, and every packet
/// counted in `dropped` has tripped the cut on its way (see
/// [`crate::tripwire`]). So the first reading that finds the counter above
/// zero also sends `tripped JSON`, after the `denied` lines: the
/// destinations of this reading's listing (the drop sets hold nothing
/// else once the cut has tripped), at most [`live_drops::SHOWN`] of them,
/// so that the line stays one write; none when the listing failed. It
/// does not matter whether C has added the element too.
fn read_drops_live(nft: &Path, live: &mut LiveDrops, up_w: &OwnedFd) {
    let started = Instant::now();
    let counter = list_dropped_counter(nft).and_then(|json| live_drops::parse_dropped(&json));
    let fresh = counter.clone().and_then(|packets| {
        if live.moved(packets) {
            list_table(nft).and_then(|table| live.fresh(packets, &table))
        } else {
            Ok(Vec::new())
        }
    });
    if let Ok(list) = &fresh {
        for dest in list {
            if let Ok(json) = serde_json::to_string(dest) {
                write_line(up_w, &format!("denied {json}"));
            }
        }
    }
    if let Ok(packets) = counter
        && live.tripped(packets)
    {
        let list = fresh.as_deref().unwrap_or_default();
        let shown: Vec<&ruleset::DroppedDest> = list
            .iter()
            .take(live_drops::SHOWN)
            .map(|d| &d.dest)
            .collect();
        let json = serde_json::to_string(&shown).unwrap_or_else(|_| "[]".into());
        write_line(up_w, &format!("tripped {json}"));
    }
    match fresh {
        Ok(_) => live.succeeded(),
        Err(why) => {
            // Short enough to stay one write, and so one line, on the pipe
            // S and I write to as well.
            let why: String = why.chars().take(512).collect();
            if live.first_failure() {
                write_line(up_w, &format!("deniederr {why}"));
            }
            // Failing since a bound (bn-2u0e): said once, for `--on-drop
            // stop` to act on as when a listing is left running.
            if let Some(since) = live.failed(started, Instant::now()) {
                write_line(
                    up_w,
                    &format!(
                        "failing the readings have failed for {} s: {why}",
                        since.as_secs()
                    ),
                );
            }
        }
    }
}

/// `nft --json list counter inet playpen dropped`.
fn list_dropped_counter(nft: &Path) -> Result<String, String> {
    let mut cmd = ToolCommand::new(nft);
    cmd.args([
        "--json",
        "list",
        "counter",
        "inet",
        ruleset::TABLE,
        "dropped",
    ]);
    listing(nft, &cmd, NFT_WAIT, "the drop counter")
}

/// The least time [`close_egress_within`] needs left to read the cut back:
/// a healthy listing of the cut set takes milliseconds.
const READ_BACK_MIN: Duration = Duration::from_millis(250);

/// Adds the element [`ruleset::CUT_MARK`] to the [`ruleset::CUT_SET`]:
/// from now on the ruleset refuses every packet that is not loopback, in
/// both directions.
///
/// Nothing else in the table changes. Bounded and
/// confirmed, for stage C's cut ([`C_CUT_WITHIN`], bn-j5kv) and the hostile
/// preview's: nft must add the cut and a read-back of [`ruleset::CUT_SET`]
/// must show it holding exactly [`ruleset::CUT_MARK`], both within
/// `limit`. Each nft runs in its own process group, its output is read
/// without blocking and capped ([`run_bounded`]), and past the deadline the
/// group is killed and reaped; one that `SIGKILL` does not end is left
/// running and named. An nft that exits 0 without adding the element is a
/// failure.
///
/// # Errors
/// When nft cannot be run, fails, does not finish in time, or the read-back
/// does not confirm the cut.
pub fn close_egress_within(nft: &Path, limit: Duration) -> Result<(), String> {
    let deadline = Instant::now() + limit;
    let added =
        run_bounded(&cut_command(nft), deadline).map_err(|e| format!("nft add element {e}"))?;
    if !added.status.success() {
        return Err(format!(
            "nft add element failed ({}): {}",
            added.status,
            added.stderr_text()
        ));
    }
    // An add that took nearly the whole bound leaves too little time to
    // read it back: no nft is started only to be killed (NIT 2 of
    // bn-j5kv's independent review, bn-3cwg). It fails closed, as a
    // read-back that timed out.
    if deadline.saturating_duration_since(Instant::now()) < READ_BACK_MIN {
        return Err(format!(
            "the cut could not be confirmed: nft add element left less than {} ms of the {} ms to read it back",
            READ_BACK_MIN.as_millis(),
            limit.as_millis()
        ));
    }
    let mut list = nft_command(nft);
    list.args([
        "--json",
        "list",
        "set",
        "inet",
        ruleset::TABLE,
        ruleset::CUT_SET,
    ]);
    let shown = run_bounded(&list, deadline)
        .map_err(|e| format!("the cut could not be confirmed: nft list set {e}"))?;
    if !shown.status.success() {
        return Err(format!(
            "the cut could not be confirmed: nft list set failed ({}): {}",
            shown.status,
            shown.stderr_text()
        ));
    }
    if shown.truncated {
        return Err("the cut could not be confirmed: nft list set printed more than 64 KiB".into());
    }
    match cut_mark_present(&shown.stdout) {
        Ok(true) => Ok(()),
        Ok(false) => Err(
            "the cut could not be confirmed: after nft add element exited 0, the cut set does not hold the cut mark"
                .into(),
        ),
        Err(e) => Err(format!("the cut could not be confirmed: {e}")),
    }
}

/// Whether `nft --json list set inet TABLE CUT_SET` output shows that set
/// holding exactly [`ruleset::CUT_MARK`]: one set object, of this table and
/// name, whose elements include that number itself (not a string, range
/// or prefix of it).
///
/// # Errors
/// When the output is not that listing.
pub(crate) fn cut_mark_present(json: &[u8]) -> Result<bool, String> {
    let value: serde_json::Value =
        serde_json::from_slice(json).map_err(|e| format!("nft printed no JSON listing: {e}"))?;
    let sets: Vec<&serde_json::Value> = value["nftables"]
        .as_array()
        .ok_or("nft's listing has no nftables array")?
        .iter()
        .filter_map(|o| o.get("set"))
        .collect();
    let [set] = sets.as_slice() else {
        return Err(format!("nft's listing has {} sets, not 1", sets.len()));
    };
    if set["family"] != "inet" || set["table"] != ruleset::TABLE || set["name"] != ruleset::CUT_SET
    {
        return Err(format!("nft listed another set: {set}"));
    }
    let Some(elements) = set.get("elem") else {
        return Ok(false);
    };
    let elements = elements
        .as_array()
        .ok_or("the cut set's elements are not a list")?;
    Ok(elements
        .iter()
        .any(|e| e.as_u64() == Some(u64::from(ruleset::CUT_MARK))))
}

/// One read of at most one chunk from a pipe poll said was ready; false
/// when the pipe is done with: at its end, on an error, or once `into`
/// holds [`CAPTURE_MAX`] bytes (then the caller closes it, so a writer that
/// goes on gets EPIPE or SIGPIPE instead of being read for ever).
fn read_once(
    r: &mut dyn std::io::Read,
    into: &mut Vec<u8>,
    truncated: &mut bool,
    cap: usize,
) -> bool {
    let mut chunk = [0u8; 4096];
    match r.read(&mut chunk) {
        Ok(0) => false,
        Ok(n) => {
            let room = cap.saturating_sub(into.len());
            into.extend_from_slice(&chunk[..n.min(room)]);
            if into.len() >= cap {
                // What follows is not read: count it as cut short.
                *truncated = true;
                return false;
            }
            true
        }
        Err(e) => matches!(
            e.kind(),
            std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
        ),
    }
}

/// Which of the open descriptors `fds` have something to read (or are at
/// their end), waiting at most `wait`; with none open, a 2 ms pause.
fn fds_ready<const N: usize>(
    fds: [Option<std::os::fd::BorrowedFd<'_>>; N],
    wait: PollTimeout,
) -> Result<[bool; N], Errno> {
    let mut polled: Vec<PollFd<'_>> = fds
        .iter()
        .flatten()
        .map(|fd| PollFd::new(*fd, PollFlags::POLLIN))
        .collect();
    let mut ready = [false; N];
    if polled.is_empty() {
        std::thread::sleep(Duration::from_millis(2));
        return Ok(ready);
    }
    match poll(&mut polled, wait) {
        Ok(n) if n > 0 => {
            let mut it = polled.iter();
            for (i, fd) in fds.iter().enumerate() {
                if fd.is_some() {
                    ready[i] = it
                        .next()
                        .is_some_and(|f| f.revents().is_some_and(|r| !r.is_empty()));
                }
            }
            Ok(ready)
        }
        Ok(_) | Err(Errno::EINTR) => Ok(ready),
        Err(e) => Err(e),
    }
}

/// The most characters of nft's stderr an error message carries.
const MESSAGE_MAX: usize = 1024;
/// The most of each of stdout and stderr [`run_bounded`] keeps.
const CAPTURE_MAX: usize = 64 * 1024;
/// After the process has exited, how long [`run_bounded`] still reads what
/// its pipes hold; a descendant still holding them is then killed.
const DRAIN_AFTER_EXIT: Duration = Duration::from_millis(50);

/// How long a teardown waits for a process it has sent `SIGKILL` before it
/// leaves it (bn-1wqu). `SIGKILL` ends any process at its next return from
/// the kernel, at once in practice; one that is still there after this is
/// in uninterruptible sleep, and ends only when that wait does, which no
/// signal can hasten.
pub(crate) const REAP_WAIT: Duration = Duration::from_secs(2);

/// Waits, up to `wait`, for the child `pid` to end, and reaps it. It never
/// waits longer: past `wait` the child is left, unreaped, and the error
/// says what it was doing ([`stuck`]). A child already reaped (`ECHILD`)
/// has ended.
///
/// # Errors
/// The child had not ended within `wait`, or cannot be waited for.
pub(crate) fn reap_within(pid: Pid, wait: Duration) -> Result<(), String> {
    let end = Instant::now() + wait;
    loop {
        #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) => {}
            Ok(_) | Err(Errno::ECHILD) => return Ok(()),
            Err(Errno::EINTR) => continue,
            Err(e) => return Err(format!("PID {pid} cannot be waited for: {e}")),
        }
        if Instant::now() >= end {
            return Err(stuck(pid, wait));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Why the process `pid` was left, by its threads' states in `/proc`:
/// `PID N had not ended W ms after SIGKILL: its thread T is in
/// uninterruptible sleep (state D, waiting in WCHAN) ...`. A process whose
/// leader has exited is not reaped until its last thread has, so a thread
/// other than the leader can be the one that holds it.
pub(crate) fn stuck(pid: Pid, wait: Duration) -> String {
    let state = |at: &str| {
        let stat = fs::read_to_string(format!("{at}/stat")).unwrap_or_default();
        stat.rsplit_once(") ")
            .and_then(|(_, rest)| rest.chars().next())
    };
    let wchan = |at: &str| {
        fs::read_to_string(format!("{at}/wchan"))
            .ok()
            .map(|w| w.trim().to_owned())
            .filter(|w| !w.is_empty() && w != "0")
    };
    let mut tids: Vec<u32> = fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    tids.sort_unstable();
    let asleep = tids.iter().find_map(|tid| {
        let at = format!("/proc/{pid}/task/{tid}");
        (state(&at) == Some('D')).then(|| (*tid, wchan(&at)))
    });
    // A process whose main thread has exited (`pthread_exit`) is a zombie
    // leader while its other threads live (review th-padv33 of
    // cr-2tm4la): say what one of those does, or that they cannot be
    // listed, not only the leader's state.
    let live = tids.iter().find_map(|tid| {
        let at = format!("/proc/{pid}/task/{tid}");
        (i32::try_from(*tid) != Ok(pid.as_raw()))
            .then(|| state(&at))
            .flatten()
            .filter(|c| !matches!(c, 'Z' | 'X'))
            .map(|c| (*tid, c))
    });
    let others = fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|st| {
            st.lines()
                .find_map(|l| l.strip_prefix("Threads:"))
                .and_then(|n| n.trim().parse::<u32>().ok())
        })
        .unwrap_or(1)
        > 1;
    let doing = match (asleep, state(&format!("/proc/{pid}"))) {
        (None, Some('Z')) if live.is_some() => {
            let (tid, c) = live.unwrap_or_default();
            format!("its main thread has exited; its thread {tid} is in state {c}")
        }
        (None, Some('Z')) if others => "its main thread has exited, and its other threads cannot be listed, so what they are waiting in is not known".to_owned(),
        (Some((tid, wchan)), _) => format!(
            "{} in uninterruptible sleep (state D{}), which no signal interrupts; it ends when that wait does",
            if i32::try_from(tid) == Ok(pid.as_raw()) {
                "it is".to_owned()
            } else {
                format!("its thread {tid} is")
            },
            wchan.map_or_else(String::new, |w| format!(", waiting in {w}"))
        ),
        (None, Some(c)) => format!("it is in state {c}"),
        (None, None) => "its state cannot be read".to_owned(),
    };
    format!(
        "PID {pid} had not ended {} ms after SIGKILL: {doing}",
        wait.as_millis()
    )
}

/// `; it was left running: WHY; WHY` for what [`kill_and_reap`] (or
/// [`run_bounded`] after an exit) left; empty when nothing was left. What
/// an `nft` left is also kept for [`take_left_running`] (`nft`); what
/// another program left is said in the error alone, which names it.
fn left_note(left: &[String], nft: bool) -> String {
    if left.is_empty() {
        return String::new();
    }
    if nft {
        keep_left(left);
    }
    format!("; it was left running: {}", left.join("; "))
}

/// Keeps `why` for [`take_left_running`], without setting [`LEFT_ANY`]:
/// what was left is not an `nft`, and does not stand in a listing's way
/// (the DNS stub, bn-1sbp).
pub(crate) fn note_left(why: &str) {
    LEFT_RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(why.to_owned());
}

/// Keeps each of `left` for [`take_left_running`], and sets [`LEFT_ANY`].
fn keep_left(left: &[String]) {
    if left.is_empty() {
        return;
    }
    LEFT_RUNNING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .extend(left.iter().cloned());
    LEFT_ANY.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The processes in `/proc` whose process group is `pgid`, but for `pgid`
/// itself.
fn group_members(pgid: Pid) -> Vec<Pid> {
    #[cfg(test)]
    GROUP_SCANS.with(|n| n.set(n.get() + 1));
    let mut members: Vec<Pid> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&n| n != pgid.as_raw())
        .filter(|n| {
            // `PID (COMM) STATE PPID PGRP ...`; COMM can hold `) `.
            fs::read_to_string(format!("/proc/{n}/stat"))
                .ok()
                .and_then(|stat| {
                    let (_, rest) = stat.rsplit_once(") ")?;
                    rest.split(' ').nth(2)?.parse::<i32>().ok()
                })
                == Some(pgid.as_raw())
        })
        .map(Pid::from_raw)
        .collect();
    members.sort_unstable();
    members
}

#[cfg(test)]
thread_local! {
    /// How many times this thread scanned `/proc` for a group's members.
    static GROUP_SCANS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Reaps `member` if it is a child of this process that has ended, and says
/// whether it did. By its own PID, so no other child's status is taken; and
/// by `waitpid`, not by its state in `/proc`: a process whose main thread
/// has exited is a zombie there while another of its threads lives, and is
/// not reaped until that one has ended.
fn reaped_member(member: Pid) -> bool {
    #[expect(
        clippy::disallowed_methods,
        reason = "WNOHANG: never waits; PID 1's reap of a group member it adopted (bn-2rw2)"
    )]
    // SAFETY: waitpid(2) with no status asked for.
    let r = unsafe { libc::waitpid(member.as_raw(), std::ptr::null_mut(), libc::WNOHANG) };
    r == member.as_raw()
}

/// Waits until `end` for the process group `pgid`, already sent `SIGKILL`,
/// to hold nothing but its leader; says what is left of it then ([`stuck`],
/// review th-3j3al0 of cr-1m4dwt: a listing can fork a child that blocks in
/// uninterruptible sleep and exit, and that child outlives the kill).
///
/// PID 1 of a PID namespace (S of a hostile run) adopts a member whose
/// parent has ended, and nothing else reaps it: it reaps each here, or one
/// that `SIGKILL` ended would be waited for until `end`, then named as left
/// running (bn-2rw2: a cut past its 0.5 s, and the final listing refused).
fn group_left(pgid: Pid, end: Instant) -> Vec<String> {
    let init = nix::unistd::getpid().as_raw() == 1;
    loop {
        let mut members = group_members(pgid);
        if init {
            members.retain(|&m| !reaped_member(m));
        }
        if members.is_empty() {
            return Vec::new();
        }
        if Instant::now() >= end {
            return members
                .into_iter()
                .map(|m| format!("in its process group, {}", stuck(m, REAP_WAIT)))
                .collect();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Sends `SIGKILL` to the unreaped child `pid` and to the group it leads.
///
/// By its PID too, and first: a child makes its own group, so one stopped,
/// stalled or not yet run since its fork has none, `killpg` finds nothing,
/// and it would go on to run its program after playpen said it was killed
/// (review th-kdlqc2 of cr-3ry0rn: an nft's ruleset applied after the
/// refusal). Not reaped, its PID is its own; killed first, it can start
/// nothing that the group's kill then misses.
fn kill_leader_and_group(pid: Pid) {
    let _ = kill(pid, Signal::SIGKILL);
    let _ = nix::sys::signal::killpg(pid, Signal::SIGKILL);
}

/// Kills the group of the unreaped leader `pid` and waits, at most
/// [`REAP_WAIT`] in all, for the leader to end (reaping it) and for the
/// rest of the group to end; says what was left, and what outside the
/// group still holds one of the pipes `open` then (review th-uqo8m7 of
/// cr-1m4dwt: a descendant that left the group is not reached by its
/// `SIGKILL`, whichever way the run ends).
///
/// When `pid` leads no group of its own (`group` false: a program other
/// than nft, in its caller's group, bn-3cwg), the same for `pid` alone: no
/// other process of its caller's group is signalled.
///
/// Its descendants, by parent, are read before the kill and killed with it
/// (bn-3cwg's NIT 1, bn-1nil): what `SIGKILL` does not end of them within
/// the same wait is named. A descendant that started a session or group
/// of its own is found all the same, as long as its parent lives.
fn kill_and_reap(pid: Pid, open: &[std::os::fd::BorrowedFd<'_>], group: bool) -> Vec<String> {
    let end = Instant::now() + REAP_WAIT;
    let below = if group { Vec::new() } else { descendants(pid) };
    if group {
        kill_leader_and_group(pid);
    } else {
        let _ = kill(pid, Signal::SIGKILL);
        for d in &below {
            let _ = kill(*d, Signal::SIGKILL);
        }
    }
    let mut left: Vec<String> = reap_within(pid, REAP_WAIT).err().into_iter().collect();
    left.extend(group_left(pid, end));
    left.extend(descendants_left(&below, end));
    left.extend(held_from_outside(pid, open).into_iter().map(|h| {
        format!(
            "outside its process group, PID {h} still held its output when the group was killed"
        )
    }));
    left
}

/// Waits until `end` for each of `pids`, already sent `SIGKILL`, to end;
/// names what is left of them then ([`stuck`]). One that is a zombie has
/// ended: its parent, not this, reaps it.
fn descendants_left(pids: &[Pid], end: Instant) -> Vec<String> {
    let alive = |p: &Pid| {
        fs::read_to_string(format!("/proc/{p}/stat"))
            .ok()
            .and_then(|st| st.rsplit_once(") ").and_then(|(_, r)| r.chars().next()))
            .is_some_and(|c| !matches!(c, 'Z' | 'X'))
    };
    loop {
        let left: Vec<&Pid> = pids.iter().filter(|p| alive(p)).collect();
        if left.is_empty() {
            return Vec::new();
        }
        if Instant::now() >= end {
            return left
                .into_iter()
                .map(|p| format!("started by it, {}", stuck(*p, REAP_WAIT)))
                .collect();
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The descriptors of whichever of `out` and `err` are still open.
fn open_pipes<'a>(
    out: Option<&'a File>,
    err: Option<&'a File>,
) -> Vec<std::os::fd::BorrowedFd<'a>> {
    [out.map(AsFd::as_fd), err.map(AsFd::as_fd)]
        .into_iter()
        .flatten()
        .collect()
}

/// The processes other than the leader `pid` and the members of its
/// group that hold one of the pipes `open`. They are not signalled: a PID
/// read from `/proc` may name another process by the time a signal
/// reached it.
fn held_from_outside(pid: Pid, open: &[std::os::fd::BorrowedFd<'_>]) -> Vec<Pid> {
    if open.is_empty() {
        return Vec::new();
    }
    let members = group_members(pid);
    pipe_holders(open)
        .into_iter()
        .filter(|h| *h != pid && !members.contains(h))
        .collect()
}

/// The processes other than this one with an open descriptor for one of
/// the pipes `fds` (by their inode, `pipe:[INODE]` in `/proc/PID/fd`).
fn pipe_holders(fds: &[std::os::fd::BorrowedFd<'_>]) -> Vec<Pid> {
    let inodes: Vec<String> = fds
        .iter()
        .filter_map(|fd| nix::sys::stat::fstat(fd).ok())
        .map(|st| format!("pipe:[{}]", st.st_ino))
        .collect();
    let me = getpid().as_raw();
    let mut holders: Vec<Pid> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter(|&n| n != me)
        .filter(|n| {
            fs::read_dir(format!("/proc/{n}/fd"))
                .into_iter()
                .flatten()
                .flatten()
                .any(|fd| {
                    fs::read_link(fd.path())
                        .ok()
                        .and_then(|l| l.to_str().map(str::to_owned))
                        .is_some_and(|l| inodes.contains(&l))
                })
        })
        .map(Pid::from_raw)
        .collect();
    holders.sort_unstable();
    holders
}

/// Set once [`run_bounded`] has left a process running in this process:
/// from then on [`listing`] starts no `nft`, so a stage that reads the
/// counters every 2 s while the command runs leaves at most one listing
/// behind, not one per reading (review th-3j3al0 of cr-1m4dwt).
static LEFT_ANY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Sends P a `left WHY` line for each process [`run_bounded`] has left
/// running since the last call, as soon as C learns of it.
fn send_left_running(up_w: &OwnedFd) {
    send_left_running_as(up_w, "");
}

/// [`send_left_running`], each line's WHY led by `what`: which nft it was.
fn send_left_running_as(up_w: &OwnedFd, what: &str) {
    for why in take_left_running() {
        // One line, so one write on the pipe others write to as well.
        write_line(up_w, &format!("left {}", left_line(what, &why)));
    }
}

/// The most characters of a `left` line's WHY.
const LEFT_LINE_MAX: usize = 1024;

/// `what` then `why` on one line of at most [`LEFT_LINE_MAX`] characters.
///
/// `why` names the process and its state, so it is the part kept: a
/// `what` too long for the rest (an operator's long `PLAYPEN_NFT` path)
/// loses its middle to `…` (review th-1fsrow of cr-1cf1an).
fn left_line(what: &str, why: &str) -> String {
    // Every control character, not only a newline, is a space: the line
    // is one line on P's pipe and on stderr whatever the path holds (NIT 1
    // of bn-j5kv's independent review, bn-3cwg).
    let flat = |t: &str| -> String {
        t.chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    };
    let (what, why) = (flat(what), flat(why));
    let (what_n, why_n) = (what.chars().count(), why.chars().count());
    if what_n + why_n <= LEFT_LINE_MAX {
        return format!("{what}{why}");
    }
    let room = LEFT_LINE_MAX.saturating_sub(why_n);
    if room < 2 {
        return why.chars().take(LEFT_LINE_MAX).collect();
    }
    let head = (room - 1) / 2;
    let tail = room - 1 - head;
    let mut s: String = what.chars().take(head).collect();
    s.push('…');
    s.extend(what.chars().skip(what_n - tail));
    s.push_str(&why);
    s
}

/// What [`run_bounded`] left running in this process, until taken: C sends
/// each to P as it ends (`left WHY`), so that the run's result says it
/// whatever the run's error text that named it became (review finding 2
/// of bn-1wqu).
static LEFT_RUNNING: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Takes what [`run_bounded`] has left running so far.
pub(crate) fn take_left_running() -> Vec<String> {
    std::mem::take(
        &mut *LEFT_RUNNING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// What [`run_bounded`] got.
pub(crate) struct Ran {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Whether either stream reached [`CAPTURE_MAX`]: it was then closed
    /// unread, so anything after (if there was any) is not here.
    pub truncated: bool,
}

impl Ran {
    /// Stderr for a message: control characters escaped, at most
    /// [`MESSAGE_MAX`] characters, and a note of what was left out.
    fn stderr_text(&self) -> String {
        use std::fmt::Write as _;
        let all = String::from_utf8_lossy(&self.stderr);
        let mut chars = all.trim().chars();
        let mut text: String = chars
            .by_ref()
            .take(MESSAGE_MAX)
            .flat_map(|c| {
                let escape = c.is_control() && c != '\n';
                let escaped: Vec<char> = if escape {
                    c.escape_default().collect()
                } else {
                    vec![c]
                };
                escaped
            })
            .collect();
        if chars.next().is_some() {
            let _ = write!(text, " [first {MESSAGE_MAX} characters shown]");
        }
        if self.truncated {
            text.push_str(" [output truncated at 64 KiB]");
        }
        text
    }
}

/// Runs `cmd` in a process group of its own, reading its stdout and
/// stderr without blocking (at most [`CAPTURE_MAX`] bytes of each), until
/// it has exited and its pipes are closed, or [`DRAIN_AFTER_EXIT`] after
/// its exit. Whatever is left of its group is then killed, so a background
/// descendant holding a pipe neither blocks this nor outlives it. Past
/// `deadline` the group is killed and reaped and this is an error. A
/// leader that `SIGKILL` does not end within [`REAP_WAIT`] (in
/// uninterruptible sleep) is left running, unreaped, and the error says so
/// (bn-1wqu): this never waits longer than that.
///
/// # Errors
/// When `cmd` cannot be started or waited for, or does not end in time.
pub(crate) fn run_bounded(cmd: &ToolCommand, deadline: Instant) -> Result<Ran, String> {
    run_bounded_capped(cmd, deadline, CAPTURE_MAX)
}

/// [`run_bounded`], keeping up to `cap` bytes of each stream.
fn run_bounded_capped(cmd: &ToolCommand, deadline: Instant, cap: usize) -> Result<Ran, String> {
    run_bounded_input(cmd, deadline, cap, None)
}

/// [`run_bounded_capped`], with `input` as its stdin (else `/dev/null`).
fn run_bounded_input(
    cmd: &ToolCommand,
    deadline: Instant,
    cap: usize,
    input: Option<OwnedFd>,
) -> Result<Ran, String> {
    let nft = Opts {
        cap,
        kind: Kind::Nft,
    };
    run_bounded_with(cmd, deadline, input, nft)
}

/// How long a program other than `nft` that playpen runs may take, by what
/// it does (bn-3cwg). Each is far above what a healthy one takes and far
/// below the deadline of what waits for it.
pub(crate) mod tool_wait {
    use std::time::Duration;
    /// `newuidmap` or `newgidmap`: one write to `/proc/PID/uid_map`.
    pub const MAP: Duration = Duration::from_secs(5);
    /// `pasta` until it has configured the namespace and forked to the
    /// background.
    pub const PASTA: Duration = Duration::from_secs(10);
    /// `busctl --user`: one D-Bus call to the user manager, whose own
    /// timeout is set to [`BUSCTL_CALL`].
    pub const BUSCTL: Duration = Duration::from_secs(15);
    /// What `busctl --timeout` is given, under [`BUSCTL`].
    pub const BUSCTL_CALL: Duration = Duration::from_secs(10);
    /// `playpen probe overlay-idmap`: one idmapped mount in a fresh
    /// namespace.
    pub const OVERLAY_PROBE: Duration = Duration::from_secs(10);
    /// The HTTP fixture's launcher until it ends, and its server until its
    /// exec has finished: both from the launcher's start.
    pub const FIXTURE: Duration = Duration::from_secs(5);
}

/// Runs `cmd`, a program other than `nft`, as [`run_bounded`] does, within
/// `limit` (bn-3cwg): past it the group is killed, and what `SIGKILL` did
/// not end is said in the error, which the caller leads with the
/// program's name. What it leaves does not stop later `nft` listings.
///
/// # Errors
/// When `cmd` cannot be started or waited for, does not end in time, or
/// left something running.
pub(crate) fn run_tool(cmd: &ToolCommand, limit: Duration) -> Result<Ran, String> {
    let tool = Opts {
        cap: CAPTURE_MAX,
        kind: Kind::Tool,
    };
    run_bounded_with(cmd, Instant::now() + limit, None, tool)
}

/// [`run_tool`] for `playpen cleanup` at a run's launch: in a process group
/// of its own, killed whole past `limit`, and what it says on its stderr is
/// passed on to this process's as it comes, so that a cleanup left behind
/// holds a pipe of playpen's and not playpen's stderr.
///
/// All it says is passed on, in its order and before anything this process
/// says next; only `limit` bounds how much. While the reader of this
/// process's stderr takes nothing, nothing more is read from the cleanup,
/// which waits in its write as it would on that stderr itself, and `limit`
/// still ends it. What it had written by then is passed on after the kill,
/// a write that waits for that reader as this process's own next line does.
///
/// # Errors
/// As [`run_tool`].
pub(crate) fn run_cleanup(cmd: &ToolCommand, limit: Duration) -> Result<Ran, String> {
    let cleanup = Opts {
        // Never reached: `stderr` is emptied as it is read, and what is left
        // at its exit is a full pipe and one read.
        cap: 4 * CAPTURE_MAX,
        kind: Kind::Cleanup,
    };
    let mut ran = run_bounded_with(cmd, Instant::now() + limit, None, cleanup)?;
    // What it wrote as it ended.
    relay_stderr(&mut ran.stderr);
    Ok(ran)
}

/// Whether a write of one read (4 KiB, `PIPE_BUF`) to stderr would not
/// wait for its reader; a stderr that cannot be written to counts, as the
/// write fails at once.
fn stderr_has_room() -> bool {
    let err = std::io::stderr();
    let mut fds = [PollFd::new(err.as_fd(), PollFlags::POLLOUT)];
    !matches!(poll(&mut fds, PollTimeout::ZERO), Ok(0) | Err(Errno::EINTR))
}

/// Passes on `said` and what the pipe `err` still holds, once its writer
/// has gone or was killed.
fn relay_rest(err: Option<&mut File>, said: &mut Vec<u8>) {
    use std::io::Read as _;
    relay_stderr(said);
    if let Some(err) = err {
        // More than a pipe holds; the pipe does not block.
        let _ = err.take(1 << 20).read_to_end(said);
        relay_stderr(said);
    }
}

/// Writes `said` to stderr and empties it; a failed write loses it, as any
/// of playpen's own lines.
fn relay_stderr(said: &mut Vec<u8>) {
    use std::io::Write as _;
    if !said.is_empty() {
        let _ = std::io::stderr().lock().write_all(said);
        said.clear();
    }
}

/// [`run_tool`] for a program that forks a daemon of its own session and
/// exits (pasta): once it has exited, this reads on until its pipes close
/// or `limit`, and kills nothing it left; past `limit` its group is killed
/// as [`run_tool`]'s is, which the daemon, in a session of its own, is not
/// in.
///
/// # Errors
/// As [`run_tool`].
pub(crate) fn run_tool_detached(cmd: &ToolCommand, limit: Duration) -> Result<Ran, String> {
    let detached = Opts {
        cap: CAPTURE_MAX,
        kind: Kind::Daemon,
    };
    run_bounded_with(cmd, Instant::now() + limit, None, detached)
}

/// How [`run_bounded_with`] runs a program.
#[derive(Clone, Copy)]
struct Opts {
    /// The most bytes of each stream kept.
    cap: usize,
    kind: Kind,
}

/// What [`run_bounded_with`] runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// An `nft`: it runs in a process group of its own, which is killed
    /// with it, and what it leaves is kept for [`take_left_running`] and
    /// stops later listings ([`LEFT_ANY`]).
    Nft,
    /// Another program: it stays in its caller's group, so that a kill of
    /// that group ([`run_cleanup`]'s, a terminal's) reaches it, and is
    /// killed with its descendants alone (bn-3cwg).
    Tool,
    /// A [`Self::Tool`] that leaves a daemon: after its exit, read on until
    /// its pipes close and kill nothing.
    Daemon,
    /// [`run_cleanup`]'s: a group of its own, killed with it, and its
    /// stderr passed on.
    Cleanup,
}

impl Kind {
    /// It leads a process group of its own.
    const fn own_group(self) -> bool {
        matches!(self, Self::Nft | Self::Cleanup)
    }

    /// What is said of one past its deadline.
    const fn killed(self) -> &'static str {
        if self.own_group() {
            "was killed with its process group"
        } else {
            "was killed"
        }
    }
}

/// The bounded runner: every wait on a program a run starts goes through
/// it, from the start of its exec (bn-1nil) to its end (bn-3cwg);
/// `clippy.toml` refuses `Command::spawn` and the unbounded waits of
/// `std::process` everywhere else, but for the tooling marked bn-ryp6.
/// The program is started by [`crate::tool_start::start`], which returns
/// with its PID before its exec has finished: an exec that stalls on a
/// mount that stops answering reads is past `deadline` killed and named
/// as any other program that does not end.
fn run_bounded_with(
    cmd: &ToolCommand,
    deadline: Instant,
    input: Option<OwnedFd>,
    o: Opts,
) -> Result<Ran, String> {
    let cap = o.cap;
    let started = crate::tool_start::start(cmd, input, o.kind.own_group())
        .map_err(|e| format!("cannot be run: {e}"))?;
    let pid = started.pid;
    let mut out_pipe = Some(started.stdout);
    let mut err_pipe = Some(started.stderr);
    let mut status_pipe = Some(started.status);
    let (mut stdout, mut stderr, mut truncated) = (Vec::new(), Vec::new(), false);
    let mut exited: Option<Instant> = None;
    // Each pass does a bounded amount of work (one poll of at most 5 ms and
    // at most one read per pipe), so the deadline is checked at least every
    // pass whatever the process writes.
    loop {
        if Instant::now() >= deadline {
            // The leader is not reaped yet, so its ID still names the group.
            return Err(format!(
                "{}{}",
                past_deadline(status_pipe.is_some(), exited.is_some(), o.kind.killed()),
                end_early(
                    pid,
                    out_pipe.as_ref(),
                    err_pipe.as_mut(),
                    &mut stderr,
                    o.kind
                )
            ));
        }
        let wait_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 5);
        let [out_ready, err_ready, status_ready] = match fds_ready(
            [
                out_pipe.as_ref().map(AsFd::as_fd),
                // A cleanup's next words wait until its last are passed on.
                err_pipe
                    .as_ref()
                    .filter(|_| o.kind != Kind::Cleanup || stderr.is_empty())
                    .map(AsFd::as_fd),
                status_pipe.as_ref().map(AsFd::as_fd),
            ],
            PollTimeout::from(u16::try_from(wait_ms).unwrap_or(5)),
        ) {
            Ok(ready) => ready,
            Err(e) => {
                return Err(format!(
                    "cannot poll its output: {e}{}",
                    end_early(
                        pid,
                        out_pipe.as_ref(),
                        err_pipe.as_mut(),
                        &mut stderr,
                        o.kind
                    )
                ));
            }
        };
        if status_ready && let Some(p) = status_pipe.as_mut() {
            match crate::tool_start::exec_status(p) {
                None => {}
                Some(Ok(())) => status_pipe = None,
                Some(Err(errno)) => {
                    // The child exits 127 at once: reaped within REAP_WAIT.
                    let left: Vec<String> = reap_within(pid, REAP_WAIT).err().into_iter().collect();
                    return Err(format!(
                        "cannot be run: {}{}",
                        std::io::Error::from_raw_os_error(errno),
                        left_note(&left, o.kind == Kind::Nft)
                    ));
                }
            }
        }
        if out_ready
            && let Some(p) = out_pipe.as_mut()
            && !read_once(p, &mut stdout, &mut truncated, cap)
        {
            out_pipe = None;
        }
        if err_ready
            && let Some(p) = err_pipe.as_mut()
            && !read_once(p, &mut stderr, &mut truncated, cap)
        {
            err_pipe = None;
        }
        if o.kind == Kind::Cleanup && stderr_has_room() {
            relay_stderr(&mut stderr);
        }
        if exited.is_none() && has_exited(pid) {
            exited = Some(Instant::now());
        }
        let closed = out_pipe.is_none() && err_pipe.is_none();
        // A detached program's daemon closes its copy of the pipes as it
        // leaves the group; until then this reads on, to the deadline. The
        // exec's status is read first: a child that has exited has closed
        // its end, so the next pass reads it.
        if let Some(at) = exited
            && status_pipe.is_none()
            && (closed || (o.kind != Kind::Daemon && at.elapsed() >= DRAIN_AFTER_EXIT))
        {
            break;
        }
    }
    finish_exited(pid, (out_pipe, err_pipe), (stdout, stderr, truncated), o)
}

/// Whether the child `pid` has exited, without reaping it: until then its
/// ID is its own and its group's. One that cannot be asked after counts.
fn has_exited(pid: Pid) -> bool {
    use nix::sys::wait::{Id, waitid};
    #[expect(
        clippy::disallowed_methods,
        reason = "WNOHANG: never waits; the runner's check that its program has exited (bn-1nil)"
    )]
    let state = waitid(
        Id::Pid(pid),
        WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG | WaitPidFlag::WNOWAIT,
    );
    !matches!(state, Ok(WaitStatus::StillAlive))
}

/// For [`run_bounded_with`], when it gives up on `pid`: kills it (with its
/// group if it has one, with its descendants if not), reaps it within
/// [`REAP_WAIT`], and says what was left; passes on what a cleanup had
/// written by then.
fn end_early(
    pid: Pid,
    out: Option<&File>,
    err: Option<&mut File>,
    stderr: &mut Vec<u8>,
    kind: Kind,
) -> String {
    let left = kill_and_reap(pid, &open_pipes(out, err.as_deref()), kind.own_group());
    if kind == Kind::Cleanup {
        relay_rest(err, stderr);
    }
    left_note(&left, kind == Kind::Nft)
}

/// What [`run_bounded_with`] says of a program it killed at its deadline:
/// one whose exec had not finished (`starting`, bn-1nil), one that had
/// exited while a descendant held its output, or one still running.
fn past_deadline(starting: bool, exited: bool, killed: &str) -> String {
    if starting {
        format!("did not start in time (its exec had not finished) and {killed}")
    } else if exited {
        format!("did not finish in time and {killed} (it had exited, a descendant held its output)")
    } else {
        format!("did not finish in time and {killed}")
    }
}

/// For [`run_bounded_with`], once the leader `pid` has exited (unreaped):
/// ends what is left of its group (but for a detached program), says
/// what was left, and reaps the leader.
fn finish_exited(
    pid: Pid,
    (mut out_pipe, mut err_pipe): (Option<File>, Option<File>),
    (mut stdout, mut stderr, mut truncated): (Vec<u8>, Vec<u8>, bool),
    o: Opts,
) -> Result<Ran, String> {
    let cap = o.cap;
    // The leader has exited but is not reaped: its group's ID is still its
    // own. Anything left in the group is a descendant of nft's: it is
    // killed. When something still holds the output, what `SIGKILL` does
    // not end within [`REAP_WAIT`] is left and said, as a leader would be
    // (review th-3j3al0 of cr-1m4dwt). When the output has closed, as it
    // has for every healthy nft, the group is killed and not looked for in
    // `/proc`: that scan reads every process's `stat` and cost about 7 ms
    // a call on a host of 1 000 processes (bn-2u0e). A descendant that
    // closed its output and outlives the kill is then not said: nft does
    // not fork, and one that does is outside what playpen defends against
    // (plan §14.35). A program other than nft is in its caller's group,
    // and its descendants were moved to a reaper when it exited, so none
    // of them is found by its parent any more: one that closed the output
    // is not said either (bn-1nil).
    if o.kind != Kind::Daemon {
        let left = end_group(
            pid,
            (&mut out_pipe, &mut err_pipe),
            (&mut stdout, &mut stderr, &mut truncated),
            cap,
        );
        if o.kind == Kind::Nft {
            keep_left(&left);
        } else if !left.is_empty() {
            // Not kept anywhere: the caller's error is where it is said.
            let _ = reap_within(pid, Duration::ZERO);
            if o.kind == Kind::Cleanup {
                relay_rest(err_pipe.as_mut(), &mut stderr);
            }
            return Err(format!(
                "exited, but what it started outlived it{}",
                left_note(&left, false)
            ));
        }
    }
    let status = reap_exited(pid)?;
    Ok(Ran {
        status,
        stdout,
        stderr,
        truncated,
    })
}

/// Reaps the child `pid`, which has exited (`waitid` with `WNOWAIT` said
/// so), and returns how it ended.
///
/// # Errors
/// When it cannot be reaped.
fn reap_exited(pid: Pid) -> Result<std::process::ExitStatus, String> {
    use std::os::unix::process::ExitStatusExt as _;
    let mut raw: libc::c_int = 0;
    loop {
        // WNOHANG: it has exited, so this returns its status at once, and
        // never waits if it somehow has not (bn-1nil).
        #[expect(
            clippy::disallowed_methods,
            reason = "WNOHANG: never waits; the runner's reap of a child that has exited (bn-1nil)"
        )]
        // SAFETY: waitpid(2) on this process's own child, into a local.
        let r = unsafe { libc::waitpid(pid.as_raw(), &raw mut raw, libc::WNOHANG) };
        match r {
            r if r == pid.as_raw() => return Ok(std::process::ExitStatus::from_raw(raw)),
            -1 if Errno::last() == Errno::EINTR => {}
            0 => return Err(format!("PID {pid} had not ended when it was to be reaped")),
            _ => return Err(format!("cannot be waited for: {}", Errno::last())),
        }
    }
}

/// For [`run_bounded`], once the leader `pid` has exited (unreaped): kills
/// its group, and, only when its output is still open, says what is left
/// ([`left_after_exit`]).
fn end_group(
    pid: Pid,
    pipes: (&mut Option<File>, &mut Option<File>),
    bufs: (&mut Vec<u8>, &mut Vec<u8>, &mut bool),
    cap: usize,
) -> Vec<String> {
    if pipes.0.is_none() && pipes.1.is_none() {
        let _ = nix::sys::signal::killpg(pid, Signal::SIGKILL);
        return Vec::new();
    }
    left_after_exit(pid, pipes, bufs, cap)
}

/// For [`run_bounded`], once the leader `pid` has exited (unreaped):
/// kills what is left of its group and says what `SIGKILL` did not end
/// within [`REAP_WAIT`], and what outside the group still holds its output
/// by then, reading on until it ends.
fn left_after_exit(
    pid: Pid,
    (out_pipe, err_pipe): (&mut Option<File>, &mut Option<File>),
    (stdout, stderr, truncated): (&mut Vec<u8>, &mut Vec<u8>, &mut bool),
    cap: usize,
) -> Vec<String> {
    let end = Instant::now() + REAP_WAIT;
    let _ = nix::sys::signal::killpg(pid, Signal::SIGKILL);
    let mut left = group_left(pid, end);
    // A descendant that left the group can still hold the output: read on
    // until the pipes end or `end`, then name whoever still holds them.
    // It is not killed: a PID found in `/proc` may be another process by
    // the time a signal reached it.
    while (out_pipe.is_some() || err_pipe.is_some()) && Instant::now() < end {
        let [o, e] = fds_ready(
            [
                out_pipe.as_ref().map(AsFd::as_fd),
                err_pipe.as_ref().map(AsFd::as_fd),
            ],
            PollTimeout::from(5u16),
        )
        .unwrap_or([false, false]);
        if o && let Some(p) = out_pipe.as_mut()
            && !read_once(p, stdout, truncated, cap)
        {
            *out_pipe = None;
        }
        if e && let Some(p) = err_pipe.as_mut()
            && !read_once(p, stderr, truncated, cap)
        {
            *err_pipe = None;
        }
    }
    let open: Vec<std::os::fd::BorrowedFd<'_>> = [
        out_pipe.as_ref().map(AsFd::as_fd),
        err_pipe.as_ref().map(AsFd::as_fd),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !open.is_empty() {
        // Members of the group still there are said above already.
        let members = group_members(pid);
        let holders = held_from_outside(pid, &open);
        if holders.is_empty() && members.is_empty() {
            left.push(format!(
                "something outside its process group still held its output {} ms after it exited",
                REAP_WAIT.as_millis()
            ));
        }
        left.extend(holders.into_iter().map(|h| {
            format!(
                "outside its process group, PID {h} still held its output {} ms after it exited",
                REAP_WAIT.as_millis()
            )
        }));
    }
    left
}

/// The nft call that adds the cut mark to the cut set.
fn cut_command(nft: &Path) -> ToolCommand {
    let element = format!("{{ {} }}", ruleset::CUT_MARK);
    let mut cmd = nft_command(nft);
    cmd.args([
        "add",
        "element",
        "inet",
        ruleset::TABLE,
        ruleset::CUT_SET,
        &element,
    ]);
    cmd
}

/// The addresses approved on their own that belong to an interface of this
/// network namespace.
///
/// pasta gives the sandbox the addresses of the host's interface it copies,
/// so a destination that is one of them is local here: a connection to it
/// never reaches pasta, and so never the host. Addresses playpen itself put
/// on `lo` (`--lo-addr`) are meant to be local and are left out.
fn own_approved_addresses(plan: &Plan) -> Vec<IpAddr> {
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut own: Vec<IpAddr> = interfaces
        .filter_map(|interface| {
            let address = interface.address?;
            address
                .as_sockaddr_in()
                .map(|v4| IpAddr::V4(v4.ip()))
                .or_else(|| address.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip())))
        })
        .filter(|ip| !plan.lo_addrs.contains(ip))
        .filter(|ip| {
            let alone =
                |rule: &crate::approval::AllowRule| rule.net.is_single() && rule.net.addr() == *ip;
            plan.approval.rules().iter().any(alone)
        })
        .collect();
    own.sort_unstable();
    own.dedup();
    own
}

fn nft_command(nft: &Path) -> ToolCommand {
    ToolCommand::new(nft)
}

/// Loads `text` with `nft -f -` within [`NFT_WAIT`] (bn-2u0e): past it, nft
/// is killed with its process group, and one that `SIGKILL` does not end
/// is left running and said ([`run_bounded`]). The ruleset is nft's stdin
/// from a memfd, so no write of it can block on an nft that does not read.
/// The setup's own deadline (30 s) is longer, so a load that does not
/// answer is the error, naming nft, not the setup.
///
/// # Errors
/// When nft cannot be run, refuses the ruleset, or does not answer in time.
pub(crate) fn load_ruleset(nft: &Path, text: &str) -> Result<(), String> {
    load_ruleset_within(nft, text, NFT_WAIT)
}

fn load_ruleset_within(nft: &Path, text: &str, limit: Duration) -> Result<(), String> {
    let input = ruleset_input(text)?;
    let mut cmd = ToolCommand::new(nft);
    cmd.args(["-f", "-"]);
    let out =
        run_bounded_input(&cmd, Instant::now() + limit, CAPTURE_MAX, Some(input)).map_err(|e| {
            e.strip_prefix("did not finish in time and was killed with its process group")
                .map_or_else(
                    || format!("{} could not load the ruleset: {e}", nft.display()),
                    |rest| {
                        format!(
                            "{} did not load the ruleset within {} s and was killed{rest}",
                            nft.display(),
                            limit.as_secs_f32()
                        )
                    },
                )
        })?;
    if !out.status.success() {
        return Err(format!(
            "nft refused the ruleset ({}): {}",
            out.status,
            out.stderr_text()
        ));
    }
    Ok(())
}

/// A memfd holding `text`, read from its start: [`load_ruleset`]'s stdin.
fn ruleset_input(text: &str) -> Result<OwnedFd, String> {
    let fail = |what: &str| {
        format!(
            "cannot {what} the ruleset's memfd: {}",
            std::io::Error::last_os_error()
        )
    };
    // SAFETY: memfd_create takes a NUL-terminated name.
    let fd = unsafe { libc::memfd_create(c"playpen-ruleset".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(fail("make"));
    }
    // SAFETY: a new descriptor this process owns.
    let mut f = fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    f.write_all(text.as_bytes())
        .map_err(|e| format!("cannot write the ruleset's memfd: {e}"))?;
    std::io::Seek::rewind(&mut f).map_err(|e| format!("cannot rewind the ruleset's memfd: {e}"))?;
    Ok(OwnedFd::from(f))
}

/// How long one `nft` listing may take (bn-1wqu). A listing takes about
/// 1 ms, about 40 ms with both drop sets full.
pub(crate) const NFT_WAIT: Duration = Duration::from_secs(10);

/// The most of a listing kept: more than the table can hold, the drop sets
/// full included.
const LISTING_MAX: usize = 64 * 1024 * 1024;

/// `nft --json list table inet playpen`, within [`NFT_WAIT`].
///
/// # Errors
/// When nft cannot be run, fails, prints what is not UTF-8, or does not
/// answer in time: it is then killed, or named as left running.
pub(crate) fn list_table(nft: &Path) -> Result<String, String> {
    list_table_within(nft, NFT_WAIT)
}

pub(crate) fn list_table_within(nft: &Path, limit: Duration) -> Result<String, String> {
    let mut cmd = ToolCommand::new(nft);
    // nft prints `meta time` as a date in its own time zone.
    cmd.env("TZ", crate::nft_readback::LISTING_TZ).args([
        "--json",
        "list",
        "table",
        "inet",
        ruleset::TABLE,
    ]);
    listing(nft, &cmd, limit, "the table")
}

/// Runs the nft listing `cmd` within `limit` and returns its output.
fn listing(nft: &Path, cmd: &ToolCommand, limit: Duration, what: &str) -> Result<String, String> {
    if LEFT_ANY.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(format!(
            "{what} was not listed: an earlier nft of this run was left running, and no other is started"
        ));
    }
    let out = run_bounded_capped(cmd, Instant::now() + limit, LISTING_MAX).map_err(|e| {
        e.strip_prefix("did not finish in time and was killed with its process group")
            .map_or_else(
                || format!("{} could not list {what}: {e}", nft.display()),
                |rest| {
                    format!(
                        "{} did not answer a listing of {what} within {} s and was killed{rest}",
                        nft.display(),
                        limit.as_secs_f32()
                    )
                },
            )
    })?;
    if out.truncated {
        return Err(format!(
            "nft printed more than {} MiB listing {what}",
            LISTING_MAX >> 20
        ));
    }
    if !out.status.success() {
        return Err(format!(
            "nft could not list {what} ({}): {}",
            out.status,
            out.stderr_text()
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| "nft printed non-UTF-8 output".into())
}

fn verify_ruleset(nft: &Path, approval: &Approval, with: Instrumentation) -> Result<(), String> {
    let json = list_table(nft).map_err(|e| format!("cannot verify the ruleset: {e}"))?;
    crate::nft_readback::verify_instrumented(&json, approval, with)
        .map_err(|e| format!("the loaded ruleset is not the one playpen built: {e}"))
}

/// C's teardown lines from one listing of the table: the drops, the
/// packets refused after the end, the cut's own count, and what `with`
/// recorded.
fn report_counters(nft: &Path, with: Instrumentation, timed: bool, up: &OwnedFd) {
    let snapshot = list_table(nft);
    match snapshot
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|json| ruleset::parse_counters(json))
    {
        Ok(summary) => {
            let json = serde_json::to_string(&summary).unwrap_or_default();
            write_line(up, &format!("drops {json}"));
        }
        Err(e) => write_line(up, &format!("dropserr {e}")),
    }
    if let Ok(refused) = snapshot
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|json| ruleset::parse_refused_after_end(json, timed, false))
    {
        write_line(up, &format!("afterend {refused}"));
    }
    if with.record_contacts {
        report_contacts(snapshot.as_deref(), up);
    }
    // The cut's packets alone: with `--on-drop`, the ones refused after the
    // trip (see `tripwire::OnDropReport::observe`).
    if let Ok(cut) = snapshot
        .as_ref()
        .map_err(Clone::clone)
        .and_then(|json| live_drops::parse_counter(json, ruleset::CUT_COUNTER))
    {
        write_line(up, &format!("cutcount {cut}"));
    }
    if with.grant_counters != 0
        && let Ok(snapshot) = snapshot
    {
        let counters = crate::grant_use::read_packets(&snapshot, with.grant_counters);
        let json = serde_json::to_string(&counters).unwrap_or_default();
        write_line(up, &format!("grants {json}"));
    }
}

/// With `--report-contacts`: the destinations in the teardown listing, as
/// one `contacts JSON` line, or `contactserr WHY`.
fn report_contacts(snapshot: Result<&str, &String>, up: &OwnedFd) {
    match snapshot
        .map_err(Clone::clone)
        .and_then(crate::contacts::parse)
    {
        Ok(contacted) => {
            let json = serde_json::to_string(&contacted).unwrap_or_default();
            write_line(up, &format!("contacts {json}"));
        }
        Err(e) => write_line(up, &format!("contactserr {e}")),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JobControl {
    CallerTerminal,
    PrivateGroup,
    NewSession,
    PrivateTerminal,
}

impl JobControl {
    fn forward(self, child: Pid, sig: Signal, private_fds: Option<PrivateTtyFds>) {
        let target = match self {
            Self::CallerTerminal => child,
            Self::NewSession => Pid::from_raw(-child.as_raw()),
            Self::PrivateTerminal => {
                let Some(fds) = private_fds else {
                    return;
                };
                // X owns the private terminal session. I sees the foreground
                // group number in I's PID namespace and signals it here.
                let foreground = unsafe { libc::tcgetpgrp(fds.master) };
                if foreground <= 1 {
                    return;
                }
                Pid::from_raw(-foreground)
            }
            Self::PrivateGroup => match nix::unistd::getpgid(Some(child)) {
                // The workload may make its own session or change groups.
                // Never translate an invisible group or PID 1 to kill(0/-1).
                Ok(group) if group.as_raw() > 1 => Pid::from_raw(-group.as_raw()),
                _ => child,
            },
        };
        let _ = kill(target, sig);
    }

    fn for_run(new_session: bool, private_tty: bool) -> Result<Self, String> {
        if private_tty {
            return Ok(Self::PrivateTerminal);
        }
        if new_session {
            return Ok(Self::NewSession);
        }
        // Linux stat field 7 is tty_nr. A process can still open its
        // controlling terminal even when all three standard streams are pipes.
        let stat = fs::read("/proc/self/stat").map_err(|e| format!("cannot read tty_nr: {e}"))?;
        let fields = stat.rsplitn(2, |&b| b == b')').next().unwrap_or_default();
        let tty = fields
            .split(u8::is_ascii_whitespace)
            .filter(|v| !v.is_empty())
            .nth(4)
            .ok_or("missing tty_nr in /proc/self/stat")?;
        Ok(if tty == b"0" {
            Self::PrivateGroup
        } else {
            Self::CallerTerminal
        })
    }
}

fn make_process_group() -> Result<(), String> {
    nix::unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0))
        .map_err(|e| format!("cannot create a process group: {e}"))
}

/// I, in an attached job, once it has forked the command into the caller's
/// process group: leaves that group, and the caller's session as well.
///
/// Out of the group, so that a signal for the whole group reaches the
/// command and not I; P's witness relies on that (see [`Witness`]).
///
/// Out of the session, so that I does not keep the group from being
/// orphaned. When the shell dies, the kernel sends SIGHUP and SIGCONT to
/// each of its jobs that is stopped and left orphaned: no member has a
/// parent in another process group of the same session. The command's
/// parent is I. Were I still in the session, a run stopped with Ctrl-Z
/// whose shell is killed would never be continued: P stopped, the sandbox
/// frozen, for ever. Outside the session, I stands where the host's init
/// stands for a job without playpen. One difference is left: a process
/// group the command itself makes is orphaned from the start, not once the
/// shell is gone (docs/DESIGN.md, "A stopped run whose shell dies").
///
/// `setsid` cannot fail here (I leads no group, and no group has I's PID);
/// if it did, I would at least leave the group. If I cannot leave even
/// that, P takes every signal for one sent to playpen's processes one by
/// one and passes it on.
fn leave_caller_job() {
    if nix::unistd::setsid().is_err() {
        let _ = make_process_group();
    }
}

// ---------------------------------------------------------------- S ----

#[expect(
    clippy::too_many_arguments,
    reason = "S passes I's setup channels, the hold and private tty descriptors"
)]
fn stage_s(
    plan: &Plan,
    files: &SandboxFiles,
    up_w: &OwnedFd,
    down_r: &OwnedFd,
    hold: Option<OwnedFd>,
    job: JobControl,
    private_fds: Option<PrivateTtyFds>,
    tty_streams: [bool; 3],
) -> Result<(), String> {
    prctl::set_pdeathsig(Signal::SIGKILL).map_err(|e| format!("PR_SET_PDEATHSIG: {e}"))?;
    if let Some(sock) = hold {
        match crate::hold::clone_init()? {
            Some(crate::hold::Cloned::Child) => {
                drop(sock);
                let code = match stage_i(
                    plan,
                    files,
                    up_w,
                    down_r,
                    true,
                    job,
                    private_fds,
                    tty_streams,
                ) {
                    Ok(code) => code,
                    Err(msg) => {
                        write_line(up_w, &format!("fail {msg}"));
                        1
                    }
                };
                exit_now(code);
            }
            Some(crate::hold::Cloned::Parent { child, pidfd }) => {
                // Opened before the pidfd is sent: I cannot have been
                // reaped yet. A failure drops the pidfd, which ends I.
                let watch = crate::hold::watch(child)?;
                let sent = crate::hold::send(&sock, Some(&pidfd));
                // P's is the only copy left; if sending failed, closing
                // this one ends I.
                drop(pidfd);
                drop(sock);
                sent?;
                write_line(up_w, &format!("init {child}"));
                crate::hold::wait_ended(watch);
                return Ok(());
            }
            None => {
                crate::hold::send(&sock, None)?;
                drop(sock);
            }
        }
    }
    unshare(CloneFlags::CLONE_NEWPID).map_err(|e| format!("cannot create a PID namespace: {e}"))?;
    match fork_checked()? {
        ForkResult::Child => {
            let code = match stage_i(
                plan,
                files,
                up_w,
                down_r,
                false,
                job,
                private_fds,
                tty_streams,
            ) {
                Ok(code) => code,
                Err(msg) => {
                    write_line(up_w, &format!("fail {msg}"));
                    1
                }
            };
            exit_now(code);
        }
        ForkResult::Parent { child } => {
            write_line(up_w, &format!("init {child}"));
            #[expect(
                clippy::disallowed_methods,
                reason = "S waits for I, which lives as long as the run, by design"
            )]
            let _ = waitpid(child, None);
            Ok(())
        }
    }
}

// ---------------------------------------------------------------- I ----

/// The refusal when the mounts cannot be made private. With EPERM the
/// usual cause is a sandbox around playpen whose mounts are locked, so the
/// message says so.
fn mounts_private_error(e: Errno) -> String {
    if e == Errno::EPERM {
        format!(
            "cannot make mounts private: {e}; playpen cannot run inside playpen, or inside another sandbox that locks its mounts"
        )
    } else {
        format!("cannot make mounts private: {e}")
    }
}

/// `--profile native` in stage I: a root Playpen built, with nothing of the
/// host's tree but what [`crate::root`] lists and the `--ro` grants. The
/// guards and socket covers of [`setup_files`] have nothing to act on there; `--hide`
/// still does for what the root brings in. Its paths are resolved here, in
/// the host's view, so a link on the host cannot lead past the mask.
fn enter_native_root(
    plan: &Plan,
    files: &SandboxFiles,
    workspace: Option<&(OwnedFd, OwnedFd)>,
    terminal: Option<RawFd>,
) -> Result<(), String> {
    let hide = resolve_native_hides(&files.hide)?;
    let workspace = plan
        .workspace
        .as_ref()
        .zip(workspace)
        .map(|(w, (run, top))| match w.kind {
            crate::workspace::Kind::Copy => Ok::<_, String>(crate::root::Workspace::Copy {
                host: w.host.as_path(),
                top,
                bound: w
                    .write_max
                    .ok_or("--workspace-copy: the plan has no bound for the changes")?,
            }),
            // The view the command gets: with a subordinate ID, mapped so
            // that the caller's files are its own.
            crate::workspace::Kind::Overlay => Ok(crate::root::Workspace::Overlay {
                host: w.host.as_path(),
                run,
                view_as: plan.workload.as_ref().map(|_| crate::identity::INNER),
                bound: w
                    .write_max
                    .ok_or("--workspace-overlay: the plan has no bound for the upper layer")?,
            }),
        })
        .transpose()?;
    crate::root::enter(
        &crate::root::EtcFiles {
            hosts: &files.hosts,
            resolv: &files.resolv,
            nsswitch: files.nsswitch.as_deref(),
        },
        // The command's ID as I sees it: INNER, or with --identity caller
        // root of C's namespace, which X maps back to the caller.
        if plan.workload.is_some() {
            crate::identity::INNER
        } else {
            0
        },
        plan.home
            .as_deref()
            .unwrap_or_else(|| Path::new(crate::root::FALLBACK_HOME)),
        &crate::root::Grants {
            paths: &plan.grants,
            substitutes: &plan.substitutes,
            broker: plan.broker.as_ref().and_then(|b| b.run_dir()),
            own: plan.own_copy.as_ref(),
        },
        workspace.as_ref(),
        terminal,
        plan.test_open_dir != TestOpenDir::Absent,
    )?;
    for path in &hide {
        hide_path(path)?;
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "I's setup channels, whether the kernel holds it, and private tty descriptors"
)]
fn stage_i(
    plan: &Plan,
    files: &SandboxFiles,
    up_w: &OwnedFd,
    down_r: &OwnedFd,
    kernel_hold: bool,
    job: JobControl,
    private_fds: Option<PrivateTtyFds>,
    tty_streams: [bool; 3],
) -> Result<i32, String> {
    // The copy is opened in I's mount namespace (a bind needs a mount of
    // its own namespace), given to the command, and removed here once
    // everything in the run has ended: the caller cannot remove what a
    // subordinate ID owns.
    let mut held = None;
    let result = stage_i_run(
        plan,
        files,
        up_w,
        down_r,
        kernel_hold,
        job,
        private_fds,
        tty_streams,
        &mut held,
    );
    if let Some((run, top)) = held {
        drop(top);
        end_the_rest();
        // P finds the copy still there and says so in the report; this
        // says why. An overlay's import is the caller's, and P removes it
        // once the run's mounts are gone with its namespaces; its upper
        // tmpfs goes with them.
        if plan
            .workspace
            .as_ref()
            .is_some_and(|w| w.kind == crate::workspace::Kind::Copy)
            && let Err(e) = crate::workspace::remove_tree(&run, crate::workspace::TREE)
        {
            sayln!("playpen: {e}");
        }
    }
    result
}

/// Under `--profile observed-native`, in I once the root is built: binds
/// each place `native` grants ([`crate::observer::judge::native_places`])
/// to its kernel identities in this mount namespace and reports them, with
/// the run's network namespace, then parks: it reads one byte from P and
/// goes on to start the command only if it is [`RELEASE`], which P sends
/// once the service has enrolled I (bn-1szh). Nothing here runs the
/// command, and P is the only process holding the other end.
fn park(plan: &Plan, up_w: &OwnedFd, down_r: &OwnedFd) -> Result<(), String> {
    let home = plan
        .home
        .as_deref()
        .unwrap_or_else(|| Path::new(crate::root::FALLBACK_HOME));
    let grants: Vec<PathBuf> = plan.grants.iter().map(|g| g.path.clone()).collect();
    let places = crate::observer::judge::native_places(&crate::observer::judge::NativeRequest {
        home,
        grants: &grants,
        workspace: None,
        exposed: &[],
    });
    for place in &places {
        for g in bind_place(place)? {
            write_line(up_w, &format!("grant {}", g.encode()));
        }
    }
    let netns = fs::metadata("/proc/self/ns/net")
        .map_err(|e| format!("cannot read the run's network namespace: {e}"))?;
    write_line(
        up_w,
        &format!("netns {}", std::os::unix::fs::MetadataExt::ino(&netns)),
    );
    write_line(up_w, "parked");
    let mut b = [0_u8; 1];
    loop {
        match read(down_r, &mut b) {
            Ok(1) if b[0] == RELEASE => return Ok(()),
            Err(Errno::EINTR) => {}
            _ => return Err("the launcher did not release the run".into()),
        }
    }
}

/// `STATX_ATTR_MOUNT_ROOT`: the path is the root of a mount.
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;

/// The kernel identities of `place` in this mount namespace, as grants. A
/// place that is not there grants nothing; a host tree is bound by its
/// mount only where one is mounted at it (following links), never by the
/// filesystem it lies on; a run filesystem by its superblock; `/dev` by
/// the device number of each node in it and in `/dev/pts`.
fn bind_place(
    place: &crate::observer::judge::Place,
) -> Result<Vec<crate::observer::policy::Grant>, String> {
    use crate::observer::judge::{Identity, PlaceKind};
    use crate::observer::policy::Grant;
    let grant = |identity| Grant {
        kind: place.kind,
        access: place.access,
        identity,
    };
    let path = &place.path;
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| format!("{} holds a NUL byte", path.display()))?;
    // SAFETY: statx fills a zeroed struct statx.
    let mut st: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a live struct.
    let r = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            c.as_ptr(),
            0,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID_UNIQUE,
            &raw mut st,
        )
    };
    if r != 0 {
        let e = Errno::last();
        if e == Errno::ENOENT {
            return Ok(Vec::new());
        }
        return Err(format!("cannot read {}: {e}", path.display()));
    }
    let dev = libc::makedev(st.stx_dev_major, st.stx_dev_minor);
    Ok(match place.kind {
        PlaceKind::RunFilesystem => vec![grant(Identity::Superblock(dev))],
        PlaceKind::HostTree | PlaceKind::HostSockets => {
            if st.stx_attributes_mask & STATX_ATTR_MOUNT_ROOT != 0
                && st.stx_attributes & STATX_ATTR_MOUNT_ROOT != 0
            {
                vec![grant(Identity::Mount(st.stx_mnt_id))]
            } else {
                Vec::new()
            }
        }
        PlaceKind::Devices => {
            let mut out = Vec::new();
            for dir in [path.clone(), path.join("pts")] {
                let Ok(entries) = fs::read_dir(&dir) else {
                    continue;
                };
                for e in entries.flatten() {
                    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
                    let Ok(m) = fs::symlink_metadata(e.path()) else {
                        continue;
                    };
                    let t = m.file_type();
                    if t.is_char_device() || t.is_block_device() {
                        out.push(grant(Identity::Device(m.rdev())));
                    }
                }
            }
            out.sort_by_key(|g| match g.identity {
                Identity::Device(d) => d,
                _ => 0,
            });
            out.dedup();
            out
        }
        PlaceKind::Held => Vec::new(),
    })
}

/// How long I may take to end once it has begun to exit before P names
/// the tasks that hold it and goes on (bn-1sbp).
const ZAP_WAIT: Duration = Duration::from_secs(5);

/// P's watch on the end of I, PID 1 of the run's PID namespace (bn-1sbp).
/// It reads I's `/proc/PID/stat` through one descriptor opened as soon as
/// I is known, read again from its start each time: nothing that needs a
/// new descriptor, which can fail under descriptor or memory pressure,
/// stands between P and the bound (review th-3p1b44 of cr-2tm4la). That
/// descriptor names I's task, never a later process given its PID. Should
/// it not open, P cannot bound I's end by reading it, so it stops the run
/// then, at its start, and fails it (review th-rng2tn); the path is opened
/// at each look while the run stops, and whatever those readings say, I is
/// taken as held once [`GRACE`] and [`ZAP_WAIT`] have passed since the
/// failed open without a reading of its end (round 3 of th-rng2tn). A
/// reading that fails other than by I being gone leaves the count running.
#[derive(Default)]
struct InitEnd {
    stat: Option<fs::File>,
    /// [`Self::open`] has been tried.
    tried: bool,
    /// When P first knew I, for the hook's delay.
    first_seen: Option<Instant>,
    /// When the open failed: the run is being stopped, and this bounds it.
    failed_at: Option<Instant>,
    /// The hook: every reading fails, as under lasting descriptor pressure.
    refused: bool,
    exiting_since: Option<Instant>,
    /// I had not ended [`ZAP_WAIT`] after it began to exit.
    stuck: bool,
}

/// What I's `/proc/PID/stat` says of its end.
#[derive(Debug, PartialEq, Eq)]
enum InitState {
    /// Gone or a zombie: it has ended.
    Ended,
    /// Running its own code.
    Running,
    /// `PF_EXITING`: in the kernel's exit, which waits for the namespace.
    Exiting,
    /// The reading failed.
    Unknown,
}

impl InitState {
    /// From the text of `/proc/PID/stat`.
    fn of(stat: &str) -> Self {
        /// `PF_EXITING`.
        const EXITING: u64 = 0x4;
        // After the command name: state ppid pgrp session tty tpgid flags.
        let Some((_, rest)) = stat.rsplit_once(") ") else {
            return Self::Unknown;
        };
        let mut f = rest.split(' ');
        let state = f.next().and_then(|s| s.chars().next());
        let flags = f.nth(5).and_then(|s| s.parse::<u64>().ok());
        match (state, flags) {
            (Some('Z' | 'X'), _) => Self::Ended,
            (Some(_), Some(flags)) if flags & EXITING != 0 => Self::Exiting,
            (Some(_), Some(_)) => Self::Running,
            _ => Self::Unknown,
        }
    }
}

/// For the tests only: P acts as if opening I's `/proc/PID/stat` failed
/// with `EMFILE`, and every later reading of it failed, so a test can see
/// the run stopped, failed and bounded (review th-rng2tn of cr-2tm4la). A
/// value that is a number of milliseconds delays P's first look by that
/// long, at most [`ZAP_WAIT`] (review th-12fpil of cr-2tm4la: a delay
/// without bound would defer the watch, and with it the bound, for ever),
/// so a test's task can be in D by then. It only takes P's watch on I away,
/// which stops the run.
const REFUSE_INIT_WATCH: &str = "PLAYPEN_TEST_REFUSE_INIT_WATCH";

/// The delay a [`REFUSE_INIT_WATCH`] value asks for, at most [`ZAP_WAIT`].
fn refuse_init_watch_delay(value: &str) -> Duration {
    value
        .parse::<u64>()
        .map_or(Duration::ZERO, Duration::from_millis)
        .min(ZAP_WAIT)
}

impl InitEnd {
    /// Opens the descriptor [`Self::read`] reads, once, the first time P
    /// knows I. An error says why P cannot bound I's end; I already gone
    /// is not one.
    fn open(&mut self, init: Pid, now: Instant) -> Result<(), String> {
        if self.tried || self.stat.is_some() {
            return Ok(());
        }
        let hook = std::env::var(REFUSE_INIT_WATCH).ok();
        if let Some(delay) = hook.as_deref().map(refuse_init_watch_delay) {
            let first = *self.first_seen.get_or_insert(now);
            if now.saturating_duration_since(first) < delay {
                return Ok(());
            }
        }
        self.tried = true;
        let opened = if hook.is_some() {
            self.refused = true;
            Err(std::io::Error::from_raw_os_error(libc::EMFILE))
        } else {
            fs::File::open(format!("/proc/{init}/stat"))
        };
        match opened {
            Ok(f) => {
                self.stat = Some(f);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                self.failed_at = Some(now);
                Err(format!(
                    "cannot watch the run's first process, PID {init} (/proc/{init}/stat: {e}): without it a task of the run that never ends could hold playpen without bound, so the command is stopped"
                ))
            }
        }
    }

    /// When [`Self::check`] next has something to decide, for P's wait.
    fn due(&self) -> Option<Instant> {
        if self.stuck {
            return None;
        }
        [
            self.exiting_since.map(|t| t + ZAP_WAIT),
            self.failed_at.map(|t| t + GRACE + ZAP_WAIT),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn read(&mut self, init: Pid) -> InitState {
        use std::os::unix::fs::FileExt as _;
        let path = format!("/proc/{init}/stat");
        if self.refused {
            return InitState::Unknown;
        }
        if self.stat.is_none() && self.tried {
            self.stat = fs::File::open(&path).ok();
        }
        let gone = |e: &std::io::Error| {
            e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
        };
        let text = if let Some(f) = self.stat.as_ref() {
            let mut buf = [0u8; 1024];
            match f.read_at(&mut buf, 0) {
                Ok(0) => return InitState::Ended,
                Ok(n) => String::from_utf8_lossy(&buf[..n]).into_owned(),
                Err(e) if gone(&e) => return InitState::Ended,
                Err(_) => return InitState::Unknown,
            }
        } else {
            match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) if gone(&e) => return InitState::Ended,
                Err(_) => return InitState::Unknown,
            }
        };
        InitState::of(&text)
    }

    /// What holds I, once it has been exiting for [`ZAP_WAIT`] without
    /// ending; empty until then, and after it has been said once.
    fn check(&mut self, init: Pid, now: Instant) -> Vec<String> {
        if self.stuck {
            return Vec::new();
        }
        match self.read(init) {
            InitState::Ended => {
                self.exiting_since = None;
                return Vec::new();
            }
            InitState::Running => self.exiting_since = None,
            InitState::Exiting => {
                self.exiting_since.get_or_insert(now);
            }
            // Counted on if it was exiting: a reading that fails does not
            // hold the bound back.
            InitState::Unknown => {}
        }
        // Once the watch has failed, the run is being stopped: past its
        // bound, I is held whatever the readings say (th-rng2tn).
        if self.due().is_none_or(|due| now < due) {
            return Vec::new();
        }
        self.stuck = true;
        let held = descendants(init);
        if held.is_empty() {
            return vec![format!(
                "the run's first process, PID {init}, had not ended {} s after {}, held by a task of its PID namespace that playpen cannot see",
                if self.failed_at.is_some() {
                    (GRACE + ZAP_WAIT).as_secs()
                } else {
                    ZAP_WAIT.as_secs()
                },
                if self.failed_at.is_some() {
                    "it was stopped"
                } else {
                    "it began to exit"
                }
            )];
        }
        held.into_iter()
            .map(|pid| {
                format!(
                    "a task of the run holds its PID namespace open and was left running: {}",
                    stuck(pid, ZAP_WAIT)
                )
            })
            .collect()
    }
}

/// The processes below `pid`, by their parent in `/proc/PID/stat`.
fn descendants(pid: Pid) -> Vec<Pid> {
    let parents: Vec<(i32, i32)> = fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
        .filter_map(|n| {
            let stat = fs::read_to_string(format!("/proc/{n}/stat")).ok()?;
            let parent = stat.rsplit_once(") ")?.1.split(' ').nth(1)?.parse().ok()?;
            Some((n, parent))
        })
        .collect();
    let mut out = Vec::new();
    let mut next = vec![pid.as_raw()];
    while let Some(p) = next.pop() {
        for &(n, pp) in &parents {
            if pp == p && !out.contains(&Pid::from_raw(n)) {
                out.push(Pid::from_raw(n));
                next.push(n);
            }
        }
    }
    out.sort_unstable();
    out
}

/// Kills every process left in the run's PID namespace and reaps them. I is
/// its process 1, which the signal skips.
fn end_the_rest() {
    // Outside a PID namespace of its own, -1 would reach the caller's
    // processes.
    if getpid() != Pid::from_raw(1) {
        return;
    }
    let _ = nix::sys::signal::kill(Pid::from_raw(-1), Signal::SIGKILL);
    #[expect(
        clippy::disallowed_methods,
        reason = "I, PID 1 of the run's namespace, reaps what it just killed; P bounds its own wait for I (bn-1sbp)"
    )]
    while let Err(Errno::EINTR) | Ok(_) = waitpid(None::<Pid>, None) {}
}

#[expect(
    clippy::too_many_arguments,
    reason = "I's setup channels, private tty descriptors and the held copy"
)]
fn stage_i_run(
    plan: &Plan,
    files: &SandboxFiles,
    up_w: &OwnedFd,
    down_r: &OwnedFd,
    kernel_hold: bool,
    job: JobControl,
    private_fds: Option<PrivateTtyFds>,
    tty_streams: [bool; 3],
    held: &mut Option<(OwnedFd, OwnedFd)>,
) -> Result<i32, String> {
    // With the kernel's hold, P's pidfd ends I; a parent-death signal would
    // only stand in for it, and hide it if it failed (bn-2dm).
    if !kernel_hold {
        prctl::set_pdeathsig(Signal::SIGKILL).map_err(|e| format!("PR_SET_PDEATHSIG: {e}"))?;
    }
    if job == JobControl::PrivateTerminal {
        if private_fds.is_none() {
            return Err("private terminal descriptors were lost".into());
        }
    } else if job != JobControl::CallerTerminal {
        // Leave the caller's group before forking the workload. A
        // group signal during setup must never become pending in the workload.
        make_process_group()?;
    }
    // A private IPC namespace: System V shared memory, semaphores and
    // message queues, and POSIX message queues, of host processes are not
    // reachable from inside.
    unshare(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWIPC)
        .map_err(|e| format!("cannot create a mount and IPC namespace: {e}"))?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(mounts_private_error)?;
    mount(
        Some("proc"),
        "/proc",
        Some("proc"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None::<&str>,
    )
    .map_err(|e| format!("cannot mount /proc for the new PID namespace: {e}"))?;
    if let Some(w) = plan.workspace.as_ref() {
        let (run, top) = crate::workspace::open_held(&w.copy).map_err(|e| w.kind.named(e))?;
        *held = Some((run, top));
        // An overlay's lower layer stays the caller's and is never written:
        // the command's ID gets the tree through the mapped view.
        if let Some((_, top)) = held.as_ref()
            && plan.workload.is_some()
            && w.kind == crate::workspace::Kind::Copy
        {
            crate::workspace::chown_tree(top, crate::identity::INNER)?;
        }
    }
    if plan.native {
        enter_native_root(plan, files, held.as_ref(), private_fds.map(|f| f.slave))?;
        // What is at / now, for the report (bn-1ze, review cr-d15j48).
        write_line(up_w, &root_entries_line()?);
        if plan.observe.is_some() {
            // The request for `playpen//observed` on the command's exec,
            // made while I has no origin: once the service enrolls I, a
            // write of a run task's to /proc/self/attr is judged, an
            // out-of-policy file write that makes the run `violated`
            // (bn-2e1v). `AppArmor` copies a task's pending exec request
            // to the child at fork (`aa_dup_task_ctx`), so X, forked below,
            // execs the command under it; I never execs.
            stack_command_profile(true)?;
            park(plan, up_w, down_r)?;
        }
    } else {
        setup_files(plan, files)?;
    }

    let (err_r, err_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    let sigfd = SignalFd::with_flags(
        &blocked_set(),
        SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK,
    )
    .map_err(|e| format!("cannot create signalfd: {e}"))?;
    let child = match fork_checked()? {
        ForkResult::Child => {
            drop(err_r);
            drop(sigfd);
            let msg = match stage_x(plan, job, private_fds, tty_streams, &err_w) {
                Ok(never) => match never {},
                Err(msg) => msg,
            };
            write_line(&err_w, &msg);
            exit_now(127);
        }
        ForkResult::Parent { child } => child,
    };
    // The command shares the caller's process group, which it got from I.
    // I leaves it now (see `leave_caller_job`). From inside, that group has
    // no number: both read 0 here.
    let shared_group = (job == JobControl::CallerTerminal).then(|| {
        let group = getpgrp();
        leave_caller_job();
        group
    });
    drop(err_w);
    let Some(failure) = read_x_status(&err_r, up_w) else {
        return Ok(1);
    };
    if !failure.trim().is_empty() {
        #[expect(
            clippy::disallowed_methods,
            reason = "X said its exec failed and leaves with 127"
        )]
        let _ = waitpid(child, None);
        return Err(failure.trim().to_owned());
    }
    write_line(up_w, "started");
    match init_loop(child, job, shared_group, private_fds, &sigfd, up_w, down_r) {
        Ok(code) => Ok(code),
        Err(msg) => {
            write_line(up_w, &format!("statuserr {msg}"));
            Ok(1)
        }
    }
}

/// I's work while the command runs: pass the signals P names on to
/// the workload, freeze and thaw on P's request, reap orphans, and report how
/// the command ended.
///
/// PID 1 also accepts signals sent to it by processes in its own PID
/// namespace. Signals from outside the namespace use P's control pipe;
/// with `shared_group` (the group the command was started in, which I has
/// left) I tells P of the ones it receives all the same, because they show
/// that a sender reached playpen's processes one by one.
#[expect(
    clippy::too_many_lines,
    reason = "one event loop; splitting it would scatter its state"
)]
fn init_loop(
    child: Pid,
    job: JobControl,
    shared_group: Option<Pid>,
    private_fds: Option<PrivateTtyFds>,
    sigfd: &SignalFd,
    up_w: &OwnedFd,
    down_r: &OwnedFd,
) -> Result<i32, String> {
    let mut frozen: Vec<Pid> = Vec::new();
    // When P was last heard, whether P asked for the freeze in force
    // (Ctrl-Z), and whether I froze the sandbox because P went silent.
    let mut heard = Instant::now();
    let mut asked = false;
    let mut silent = false;
    loop {
        let mut fds = [
            PollFd::new(sigfd.as_fd(), PollFlags::POLLIN),
            PollFd::new(down_r.as_fd(), PollFlags::POLLIN),
        ];
        // Wake when P has been silent too long; while frozen for that,
        // every interval, to stop whatever a pass of the freeze missed.
        // Not after Ctrl-Z: P asked for that freeze before it stopped.
        let timeout = if asked {
            PollTimeout::NONE
        } else {
            let left = if silent {
                BEAT_INTERVAL
            } else {
                (heard + SILENCE_LIMIT).saturating_duration_since(Instant::now())
            };
            PollTimeout::from(u16::try_from(left.as_millis() + 1).unwrap_or(u16::MAX))
        };
        match poll(&mut fds, timeout) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => return Err(format!("poll failed: {e}")),
        }
        let from_p = fds[1].revents().is_some_and(|r| !r.is_empty());
        let mut syncs = 0;
        if from_p {
            let mut b = [0u8; 16];
            match read(down_r, &mut b) {
                // P holds the other end until the sandbox is gone, so
                // this is P's death. PR_SET_PDEATHSIG is on its way down
                // the chain; do not depend on it (it is lost if a parent
                // dies before its child has asked for it). Init's exit
                // kills everything in the sandbox.
                Ok(0) | Err(Errno::EBADF) => {
                    return Err("playpen itself is gone; the sandbox was stopped".into());
                }
                Ok(n) => {
                    // Any byte shows that P runs. The sandbox I froze for
                    // P's silence continues, unless P itself asked for a
                    // freeze that still holds.
                    heard = Instant::now();
                    if silent {
                        silent = false;
                        if !asked {
                            thaw(&mut frozen);
                        }
                    }
                    for &byte in &b[..n] {
                        match byte {
                            SYNC => syncs += 1,
                            FREEZE => {
                                asked = true;
                                freeze(&mut frozen);
                            }
                            THAW => {
                                asked = false;
                                thaw(&mut frozen);
                            }
                            PRIVATE_TSTP if job == JobControl::PrivateTerminal => {
                                let fds =
                                    private_fds.ok_or("private terminal descriptors were lost")?;
                                let foreground = unsafe { libc::tcgetpgrp(fds.master) };
                                let session = unsafe { libc::tcgetsid(fds.master) };
                                if foreground > 1 && session > 1 && foreground != session {
                                    let _ = kill(Pid::from_raw(-foreground), Signal::SIGTSTP);
                                    write_line(up_w, "private-tstp inner");
                                } else {
                                    write_line(up_w, "private-tstp outer");
                                }
                            }
                            _ => {
                                if let Some(sig) = byte_signal(byte) {
                                    job.forward(child, sig, private_fds);
                                } else if let Some(sig) = byte_group_signal(byte)
                                    && nix::unistd::getpgid(Some(child)).ok() != shared_group
                                {
                                    // The group was sent this signal, and
                                    // the command is not in it any more
                                    // (a shell with job control).
                                    job.forward(child, sig, private_fds);
                                }
                            }
                        }
                    }
                }
                Err(_) => {}
            }
        }
        if !asked && heard.elapsed() >= SILENCE_LIMIT {
            if !silent {
                silent = true;
                sayln!(
                    "playpen: playpen itself has been stopped or stuck for {} s, so nothing enforces the end time or re-reads the pass; the command is paused until playpen continues (`fg`, or `kill -CONT` its process)",
                    SILENCE_LIMIT.as_secs()
                );
            }
            freeze(&mut frozen);
        }
        // Every signal there is, so that the answer to P's SYNC covers
        // all that were sent before P asked.
        loop {
            let info = match sigfd.read_signal() {
                Ok(Some(info)) => info,
                Ok(None) | Err(Errno::EINTR | Errno::EAGAIN) => break,
                Err(e) => return Err(format!("signalfd read failed: {e}")),
            };
            let Ok(sig) = Signal::try_from(i32::try_from(info.ssi_signo).unwrap_or(0)) else {
                continue;
            };
            if sig == Signal::SIGCHLD {
                if reap(child, up_w) {
                    return Ok(0);
                }
                continue;
            }
            // Job-control signals are P's business (freeze and thaw).
            if !FORWARDED.contains(&sig) || info.ssi_code == SI_KERNEL {
                continue;
            }
            // A sender outside this PID namespace shows as pid 0.
            if info.ssi_pid > 1 {
                job.forward(child, sig, private_fds);
            } else if shared_group.is_some()
                && info.ssi_code == SI_USER
                && info.ssi_pid == 0
                && let Some(b) = signal_byte(sig)
            {
                write_line(up_w, &format!("outside {b}"));
            }
        }
        for _ in 0..syncs {
            write_line(up_w, "synced");
        }
    }
}

/// Reaps every process that has ended. True when the command was among
/// them; how it ended is then reported to P.
fn reap(child: Pid, up_w: &OwnedFd) -> bool {
    loop {
        #[expect(clippy::disallowed_methods, reason = "WNOHANG: never waits")]
        match waitpid(None::<Pid>, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(pid, code)) if pid == child => {
                write_line(up_w, &format!("exit {code}"));
                return true;
            }
            Ok(WaitStatus::Signaled(pid, s, _)) if pid == child => {
                write_line(up_w, &format!("signal {}", s as i32));
                return true;
            }
            Ok(WaitStatus::StillAlive) | Err(_) => return false,
            Ok(_) => {}
        }
    }
}

/// The processes in this PID namespace other than init, with their state
/// letter from `/proc/PID/stat`.
fn sandbox_processes() -> Vec<(Pid, char)> {
    let Ok(dir) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    dir.filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str().and_then(|n| n.parse::<i32>().ok()))
        .filter(|&pid| pid > 1)
        .filter_map(|pid| {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // The state follows the command name, which is in parentheses
            // and may itself contain ") ".
            let state = stat.rsplit_once(") ")?.1.chars().next()?;
            Some((Pid::from_raw(pid), state))
        })
        .collect()
}

/// Stops (SIGSTOP) every process in the sandbox that is not stopped
/// already, and remembers them. Processes stopped before (for example a job
/// a shell inside suspended) are left alone, so a later thaw does not
/// resume them. Repeated until a pass finds nothing new, so a child forked
/// during the pass is caught too.
fn freeze(frozen: &mut Vec<Pid>) {
    for _ in 0..20 {
        let mut new = false;
        for (pid, state) in sandbox_processes() {
            if frozen.contains(&pid) || matches!(state, 'T' | 't' | 'Z' | 'X') {
                continue;
            }
            if kill(pid, Signal::SIGSTOP).is_ok() {
                frozen.push(pid);
                new = true;
            }
        }
        if !new {
            break;
        }
    }
}

/// Continues the processes [`freeze`] stopped.
fn thaw(frozen: &mut Vec<Pid>) {
    for pid in frozen.drain(..) {
        let _ = kill(pid, Signal::SIGCONT);
    }
}

/// Where generated files are written before they are bound into place: a
/// tmpfs mounted over `/tmp` for a moment and detached again afterwards
/// (the bind mounts keep the files alive). A memfd cannot be used: the
/// kernel refuses to bind from its internal mount.
const STAGING: &str = "/tmp";

/// Binds `contents` read-only over `target`.
fn bind_contents(target: &str, name: &str, contents: &str) -> Result<(), String> {
    let source = format!("{STAGING}/{name}");
    fs::write(&source, contents).map_err(|e| format!("cannot write {source}: {e}"))?;
    mount(
        Some(source.as_str()),
        target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|e| format!("cannot bind the generated file over {target}: {e}"))?;
    mount(
        None::<&str>,
        target,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
        None::<&str>,
    )
    .map_err(|e| format!("cannot make {target} read-only: {e}"))?;
    Ok(())
}

/// The `--hide` paths of a native run, resolved in the host's view by I.
///
/// I is root of C's user namespace, which maps the workload's ID too, so it
/// can traverse whatever the command could: a path it finds absent
/// (`ENOENT`, `ENOTDIR`) does not exist for the command either, and is left
/// out. Any other error means the mask could not be placed, and the run
/// stops.
fn resolve_native_hides(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for p in paths {
        match fs::canonicalize(p) {
            Ok(c) => out.push(c),
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {}
            Err(e) => {
                return Err(format!(
                    "cannot resolve --hide {} to mask it inside the private root: {e}",
                    p.display()
                ));
            }
        }
    }
    Ok(out)
}

fn hide_path(path: &Path) -> Result<(), String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    // Follow a symlink to what it names; hide that.
    let meta = if meta.file_type().is_symlink() {
        match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => return Ok(()),
        }
    } else {
        meta
    };
    let result = if meta.is_dir() {
        mount(
            Some("tmpfs"),
            path,
            Some("tmpfs"),
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("size=4k,mode=0555"),
        )
    } else {
        mount(
            Some("/dev/null"),
            path,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
    };
    result.map_err(|e| format!("cannot hide {} from the command: {e}", path.display()))
}

/// Mounts `guard` (see [`DirGuard`]). A missing directory is an error: the
/// guard fails closed.
fn guard_dir(guard: &DirGuard) -> Result<(), String> {
    use nix::sys::statvfs::{FsFlags, statvfs};
    let failed = |dir: &Path, e: Errno| {
        format!(
            "cannot keep the command from changing {}: {e}",
            dir.display()
        )
    };
    match guard {
        DirGuard::Hidden(dir) => mount(
            Some("tmpfs"),
            dir,
            Some("tmpfs"),
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            Some("size=4k,mode=0555"),
        )
        .map_err(|e| failed(dir, e)),
        DirGuard::ReadOnly(dir) => {
            // Recursive, so a file system mounted below stays visible.
            mount(
                Some(dir),
                dir,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REC,
                None::<&str>,
            )
            .map_err(|e| failed(dir, e))?;
            // The remount must repeat the flags the kernel locked on the
            // host's mount (nosuid, nodev, noexec), or it fails with EPERM
            // (measured on a nosuid,nodev /tmp). The atime flags are kept
            // by the kernel; nosymfollow is not carried over.
            let host = statvfs(dir).map_err(|e| failed(dir, e))?;
            let mut keep = MsFlags::empty();
            for (st, ms) in [
                (FsFlags::ST_NOSUID, MsFlags::MS_NOSUID),
                (FsFlags::ST_NODEV, MsFlags::MS_NODEV),
                (FsFlags::ST_NOEXEC, MsFlags::MS_NOEXEC),
            ] {
                if host.flags().contains(st) {
                    keep |= ms;
                }
            }
            mount(
                None::<&str>,
                dir,
                None::<&str>,
                MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY | keep,
                None::<&str>,
            )
            .map_err(|e| failed(dir, e))
        }
    }
}

/// Mounts a fresh, empty, writable tmpfs over `cover.path` with the host
/// directory's mode, and creates its child directory if it has one.
fn cover_dir(cover: &crate::sockets::Cover) -> Result<(), String> {
    let opts = format!("mode={:o}", cover.mode);
    mount(
        Some("tmpfs"),
        &cover.path,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(opts.as_str()),
    )
    .map_err(|e| {
        format!(
            "cannot replace {} with a private directory: {e}",
            cover.path.display()
        )
    })?;
    if let Some(child) = &cover.child {
        let dir = cover.path.join(child);
        crate::sockets::mkdir_all(&dir)?;
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .map_err(|e| format!("cannot set the mode of {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// An exposed host path, held open from before the mount layer so it can
/// be bound back over it.
struct Held {
    path: PathBuf,
    fd: OwnedFd,
    dir: bool,
}

fn hold(path: &Path) -> Result<Held, String> {
    let fd = nix::fcntl::open(
        path,
        OFlag::O_PATH | OFlag::O_CLOEXEC,
        nix::sys::stat::Mode::empty(),
    )
    .map_err(|e| format!("cannot open the exposed path {}: {e}", path.display()))?;
    let dir = nix::sys::stat::fstat(&fd)
        .map(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR)
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?;
    Ok(Held {
        path: path.to_path_buf(),
        fd,
        dir,
    })
}

/// Binds an exposed path back into place if the mount layer hid it (the
/// path no longer names the same object).
fn restore(held: &Held) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    let orig = nix::sys::stat::fstat(&held.fd)
        .map_err(|e| format!("cannot stat {}: {e}", held.path.display()))?;
    if let Ok(now) = nix::sys::stat::stat(&held.path)
        && now.st_dev == orig.st_dev
        && now.st_ino == orig.st_ino
    {
        return Ok(());
    }
    if fs::symlink_metadata(&held.path).is_err() {
        if let Some(parent) = held.path.parent() {
            crate::sockets::mkdir_all(parent)?;
        }
        let made = if held.dir {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&held.path)
                .map_err(|e| e.to_string())
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&held.path)
                .map(drop)
                .map_err(|e| e.to_string())
        };
        made.map_err(|e| {
            format!(
                "cannot create a mount point for {}: {e}",
                held.path.display()
            )
        })?;
    }
    let source = format!("/proc/self/fd/{}", held.fd.as_raw_fd());
    mount(
        Some(source.as_str()),
        &held.path,
        None::<&str>,
        MsFlags::MS_BIND | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| format!("cannot expose {}: {e}", held.path.display()))
}

/// Finds the sockets to cover for `--without-landlock`.
fn walk_targets(files: &SandboxFiles) -> Result<Vec<PathBuf>, String> {
    let mut roots: Vec<PathBuf> = crate::sockets::WALK_ROOTS
        .iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .collect();
    roots.sort();
    roots.dedup();
    let mut skip: Vec<PathBuf> = files.covers.iter().map(|c| c.path.clone()).collect();
    skip.extend(files.exposed.iter().cloned());
    crate::sockets::find_sockets(&roots, &skip, crate::sockets::WALK_LIMIT)
}

fn setup_files(plan: &Plan, files: &SandboxFiles) -> Result<(), String> {
    // Everything that must be looked at in the host's view of the tree is
    // done first, before any of the mounts below change it.
    let held: Vec<Held> = files
        .exposed
        .iter()
        .map(|p| hold(p))
        .collect::<Result<_, _>>()?;
    let walked = if files.walk {
        walk_targets(files)?
    } else {
        Vec::new()
    };
    let mqueue = Path::new("/dev/mqueue").is_dir();

    // First, so every mask and guard below is mounted on top.
    for dir in &plan.pinned {
        pin_dir(dir)?;
    }
    stage_resolver_files(plan, files)?;
    for guard in [&plan.pass_dir, &plan.state_dir].into_iter().flatten() {
        guard_dir(guard)?;
    }
    for cover in &files.covers {
        cover_dir(cover)?;
    }
    if mqueue {
        // The fresh IPC namespace's own message queues; the host's queues
        // were reachable through the host's mqueue mount.
        mount(
            Some("mqueue"),
            "/dev/mqueue",
            Some("mqueue"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
        .map_err(|e| format!("cannot mount a private /dev/mqueue: {e}"))?;
    }
    for sock in &walked {
        match mount(
            Some("/dev/null"),
            sock,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        ) {
            // Removed on the host since the walk: nothing left to cover.
            Ok(()) | Err(Errno::ENOENT) => {}
            Err(e) => return Err(format!("cannot cover the socket {}: {e}", sock.display())),
        }
    }
    for h in &held {
        restore(h)?;
    }
    for path in &files.hide {
        hide_path(path)?;
    }
    reenter_cwd(plan)
}

fn stage_resolver_files(plan: &Plan, files: &SandboxFiles) -> Result<(), String> {
    mount(
        Some("tmpfs"),
        STAGING,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some("size=64k,mode=0700"),
    )
    .map_err(|e| format!("cannot mount a staging tmpfs on {STAGING}: {e}"))?;
    let result = bind_resolver_files(plan, files);
    nix::mount::umount2(STAGING, nix::mount::MntFlags::MNT_DETACH)
        .map_err(|e| format!("cannot remove the staging tmpfs from {STAGING}: {e}"))?;
    result
}

fn bind_resolver_files(plan: &Plan, files: &SandboxFiles) -> Result<(), String> {
    if Path::new("/etc/hosts").exists() {
        bind_contents("/etc/hosts", "hosts", &files.hosts)?;
    } else if !plan.hosts.is_empty() {
        return Err(
            "--host and --pass-hosts need /etc/hosts to exist on this system to bind over it"
                .into(),
        );
    }
    if fs::metadata("/etc/resolv.conf").is_ok() {
        bind_contents("/etc/resolv.conf", "resolv.conf", &files.resolv)?;
    }
    if let Some(ns) = &files.nsswitch {
        bind_contents("/etc/nsswitch.conf", "nsswitch.conf", ns)?;
    }
    Ok(())
}

// ---------------------------------------------------------------- X ----

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

pub(crate) fn clear_capabilities() -> Result<(), String> {
    let mut header = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [CapData {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // SAFETY: capset(2) reads one header and, for version 3, exactly two
    // data structs. Both are `repr(C)` with the kernel's layout
    // (`__user_cap_header_struct`, `__user_cap_data_struct`), live on the
    // stack for the whole call, and the kernel writes only to the header
    // (its version field) — which is why it is passed as a mutable pointer.
    let rc = unsafe { libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(format!("capset: {}", Errno::last()))
    }
}

/// Checks that this process has no capabilities left and cannot open raw
/// sockets in the network namespace.
pub(crate) fn verify_dropped(uid: Uid, gid: Gid) -> Result<(), String> {
    let status = fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("cannot read /proc/self/status: {e}"))?;
    for key in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .map(str::trim)
            .ok_or_else(|| format!("no {key} line in /proc/self/status"))?;
        if value.bytes().any(|b| b != b'0') {
            return Err(format!("{key} is {value}, not empty"));
        }
    }
    let nnp = status
        .lines()
        .find_map(|l| l.strip_prefix("NoNewPrivs:"))
        .map(str::trim);
    if nnp != Some("1") {
        return Err("no_new_privs is not set".into());
    }
    if getuid() != uid || getgid() != gid {
        return Err(format!(
            "running as uid {} gid {}, expected {uid} {gid}",
            getuid(),
            getgid()
        ));
    }
    for (family, ty, what) in [
        (AddressFamily::Inet, SockType::Raw, "a raw IPv4 socket"),
        (AddressFamily::Inet6, SockType::Raw, "a raw IPv6 socket"),
        (AddressFamily::Packet, SockType::Raw, "a packet socket"),
    ] {
        let proto = if family == AddressFamily::Packet {
            None
        } else {
            Some(SockProtocol::Icmp)
        };
        match socket(family, ty, SockFlag::SOCK_CLOEXEC, proto) {
            Err(Errno::EPERM | Errno::EACCES) => {}
            Ok(_) => return Err(format!("could still open {what}")),
            Err(e) => return Err(format!("opening {what} failed with {e}, expected EPERM")),
        }
    }
    if crate::netlink::set_link_up(crate::netlink::LO_INDEX) != Err(Errno::EPERM) {
        return Err("could still change interfaces through netlink".into());
    }
    Ok(())
}

/// Give the command a group distinct from init without making the command
/// a group leader. This preserves its ability to call `setsid()` after exec.
fn join_private_group() -> Result<(), String> {
    let (hold, release) = pipe2(OFlag::O_CLOEXEC).map_err(|e| format!("pipe: {e}"))?;
    let anchor = match fork_checked()? {
        ForkResult::Child => {
            drop(release);
            while read(&hold, &mut [0]) == Err(Errno::EINTR) {}
            exit_now(0);
        }
        ForkResult::Parent { child } => child,
    };
    let joined = nix::unistd::setpgid(anchor, anchor)
        .and_then(|()| nix::unistd::setpgid(Pid::from_raw(0), anchor));
    drop(release);
    #[expect(
        clippy::disallowed_methods,
        reason = "the anchor, playpen's own fork, which runs no program, leaves once release closes"
    )]
    while waitpid(anchor, None) == Err(Errno::EINTR) {}
    joined.map_err(|e| format!("cannot join the workload process group: {e}"))
}

fn stage_x(
    plan: &Plan,
    job: JobControl,
    private_fds: Option<PrivateTtyFds>,
    tty_streams: [bool; 3],
    status: &OwnedFd,
) -> Result<std::convert::Infallible, String> {
    if plan.workload.is_some() {
        // --profile native: C's namespace maps INNER to the workload's ID,
        // and setgroups is allowed in it. No nested namespace: the command
        // runs as INNER in C's namespace, without the caller's groups.
        let uid = Uid::from_raw(crate::identity::INNER);
        let gid = Gid::from_raw(crate::identity::INNER);
        nix::unistd::setgroups(&[]).map_err(|e| format!("setgroups: {e}"))?;
        nix::unistd::setresgid(gid, gid, gid).map_err(|e| format!("setresgid: {e}"))?;
        nix::unistd::setresuid(uid, uid, uid).map_err(|e| format!("setresuid: {e}"))?;
        clear_capabilities()?;
        prctl::set_no_new_privs().map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
        verify_dropped(uid, gid)
            .map_err(|e| format!("the privilege drop could not be verified: {e}"))?;
        if !nix::unistd::getgroups()
            .map_err(|e| format!("getgroups: {e}"))?
            .is_empty()
        {
            return Err(
                "the privilege drop could not be verified: supplementary groups remain".into(),
            );
        }
        // The IDs it now has, on the host, for the report (bn-1ze).
        let host = |map: &str, id: u32| fs::read_to_string(map).ok().and_then(|m| host_id(&m, id));
        if let (Some(u), Some(g)) = (
            host("/proc/self/uid_map", uid.as_raw()),
            host("/proc/self/gid_map", gid.as_raw()),
        ) {
            write_line(status, &format!("ids {u} {g}"));
        }
        return exec_command(plan, job, private_fds, tty_streams, status);
    }
    // Outer namespace ids of the caller: 0 inside the outer namespace maps
    // to the caller's uid/gid on the host. Read them from the outer map.
    let uid_map = fs::read_to_string("/proc/self/uid_map").unwrap_or_default();
    let gid_map = fs::read_to_string("/proc/self/gid_map").unwrap_or_default();
    let user_outer = outer_id(&uid_map).ok_or("cannot read the outer uid map")?;
    let group_outer = outer_id(&gid_map).ok_or("cannot read the outer gid map")?;
    unshare(CloneFlags::CLONE_NEWUSER)
        .map_err(|e| format!("cannot create the nested user namespace: {e}"))?;
    // Our /proc entries belong to root while non-dumpable; this process is
    // in the nested namespace now and holds nothing over the network
    // namespace, so it may be dumpable again (exec would reset it anyway).
    prctl::set_dumpable(true).map_err(|e| format!("PR_SET_DUMPABLE: {e}"))?;
    write_file("/proc/self/setgroups", "deny")?;
    write_file("/proc/self/uid_map", &format!("{user_outer} 0 1"))?;
    write_file("/proc/self/gid_map", &format!("{group_outer} 0 1"))?;
    let uid = Uid::from_raw(user_outer);
    let gid = Gid::from_raw(group_outer);
    nix::unistd::setresgid(gid, gid, gid).map_err(|e| format!("setresgid: {e}"))?;
    nix::unistd::setresuid(uid, uid, uid).map_err(|e| format!("setresuid: {e}"))?;
    clear_capabilities()?;
    prctl::set_no_new_privs().map_err(|e| format!("PR_SET_NO_NEW_PRIVS: {e}"))?;
    verify_dropped(uid, gid)
        .map_err(|e| format!("the privilege drop could not be verified: {e}"))?;
    if plan.native {
        // --identity caller: the caller's own IDs, read above from C's map
        // (bn-1ze).
        write_line(status, &format!("ids {user_outer} {group_outer}"));
    }
    exec_command(plan, job, private_fds, tty_streams, status)
}

/// Reads X's status until it execs: its Landlock rules, passed on to P,
/// and why it failed, if it did (empty when it ran the command). `None`
/// when the pipe could not be read; P was told.
fn read_x_status(err_r: &OwnedFd, up_w: &OwnedFd) -> Option<String> {
    let mut msg = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match read(err_r, &mut chunk) {
            Ok(0) => break,
            Ok(n) => msg.extend_from_slice(&chunk[..n]),
            Err(Errno::EINTR) => {}
            Err(e) => {
                write_line(up_w, &format!("statuserr cannot read exec status: {e}"));
                return None;
            }
        }
    }
    let text = String::from_utf8_lossy(&msg);
    let mut failure = String::new();
    for line in text.lines() {
        if line.starts_with(INSTALLED) || line.starts_with(SECCOMP) || line.starts_with("ids ") {
            write_line(up_w, line);
        } else {
            failure.push_str(line);
            failure.push('\n');
        }
    }
    Some(failure)
}

/// The word that starts I's report of the private root's entries.
const ROOT_ENTRIES: &str = "rootentries";

/// I's report of the entries of `/` in the private root it entered: the
/// word [`ROOT_ENTRIES`] and a sorted JSON list of names.
fn root_entries_line() -> Result<String, String> {
    let mut names = Vec::new();
    for e in fs::read_dir("/").map_err(|e| format!("cannot list the private root: {e}"))? {
        let e = e.map_err(|e| format!("cannot list the private root: {e}"))?;
        names.push(e.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(format!(
        "{ROOT_ENTRIES} {}",
        serde_json::to_string(&names).unwrap_or_default()
    ))
}

/// The word that starts X's report of the system call filter it
/// installed: then its length in instructions and its digest.
const SECCOMP: &str = "seccomp ";

/// The word that starts X's report of its Landlock rules.
const INSTALLED: &str = "landlock ";

/// X's report of the Landlock rules it installed: one line, the word
/// [`INSTALLED`] and a JSON list of `[path, rights]`.
fn installed_line(installed: &[(PathBuf, u64)]) -> String {
    let list: Vec<(String, u64)> = installed
        .iter()
        .map(|(p, a)| (p.to_string_lossy().into_owned(), *a))
        .collect();
    format!(
        "{INSTALLED}{}",
        serde_json::to_string(&list).unwrap_or_default()
    )
}

/// X's Landlock step: under `--profile native` the private root's file
/// rules with the Unix-socket rules (bn-cwk), otherwise the Unix-socket
/// rules alone, unless `--without-landlock`.
fn apply_landlock(plan: &Plan) -> Result<Option<Vec<(PathBuf, u64)>>, String> {
    if plan.native {
        // The private root's file rules, with the Unix-socket rules
        // (bn-cwk).
        let grants = plan
            .grants
            .iter()
            .map(|g| g.path.clone())
            .collect::<Vec<_>>();
        let mut rules = crate::landlock::native_rules(
            plan.home
                .as_deref()
                .unwrap_or_else(|| Path::new(crate::root::FALLBACK_HOME)),
            &grants,
            plan.workspace.as_ref().map(|w| w.host.as_path()),
        );
        if plan.fixture.is_some() {
            // The fixture helper is this binary, started after Landlock
            // so that it is as confined as the command: that one file,
            // read and run.
            rules.push((own_executable(plan), crate::landlock::READ_EXEC));
        }
        return crate::landlock::restrict_native(&rules, &plan.exposed)
            .map(Some)
            .map_err(|e| format!("cannot restrict the command with Landlock: {e}"));
    } else if plan.landlock {
        crate::landlock::restrict(&plan.exposed)
            .map_err(|e| format!("cannot restrict Unix socket connections with Landlock: {e}"))?;
    }
    Ok(None)
}

/// The file X runs to start this playpen again as the command's ID (the
/// `--fixture` helper): the run's copy where the command's ID could not
/// run the host's file (bn-2y72), otherwise `/proc/self/exe`, this
/// process's own.
fn own_executable(plan: &Plan) -> PathBuf {
    plan.own_copy
        .as_ref()
        .map_or_else(|| PathBuf::from("/proc/self/exe"), |o| o.path.clone())
}

/// X's last steps, whichever identity it took: Landlock, job control, the
/// signal mask, and the command's exec.
fn exec_command(
    plan: &Plan,
    job: JobControl,
    private_fds: Option<PrivateTtyFds>,
    tty_streams: [bool; 3],
    status: &OwnedFd,
) -> Result<std::convert::Infallible, String> {
    // Before Landlock, which may hide /proc/self/attr, and before the
    // fixture helper starts, which inherits it (bn-23ep). Under
    // `--profile observed-native` I asked already, before the service
    // enrolled it, and X inherited the request at its fork: a write of X's
    // here is a run task's, which the observer judges (bn-2e1v). X checks
    // that it holds the request, and runs nothing otherwise.
    if plan.observe.is_some() {
        check_observed_stack()?;
    } else {
        stack_command_profile(false)?;
    }
    if let Some(installed) = apply_landlock(plan)? {
        // What X installed, for the report (bn-1ze, review cr-d15j48): I
        // passes it to P. The pipe closes at exec.
        write_line(status, &installed_line(&installed));
    }
    match job {
        JobControl::NewSession => {
            nix::unistd::setsid().map_err(|e| format!("cannot start a new session: {e}"))?;
        }
        JobControl::PrivateGroup => join_private_group()?,
        JobControl::CallerTerminal => {}
        JobControl::PrivateTerminal => {
            let fds = private_fds.ok_or("private terminal descriptors were lost")?;
            nix::unistd::setsid()
                .map_err(|e| format!("cannot create private terminal session: {e}"))?;
            if unsafe { libc::ioctl(fds.slave, libc::TIOCSCTTY as libc::Ioctl, 0) } < 0 {
                return Err(format!(
                    "cannot make the private terminal controlling: {}",
                    Errno::last()
                ));
            }
            let group = getpgrp().as_raw();
            if unsafe { libc::tcsetpgrp(fds.slave, group) } != 0 {
                return Err(format!(
                    "cannot assign the private terminal: {}",
                    Errno::last()
                ));
            }
            for (fd, attach) in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO]
                .into_iter()
                .zip(tty_streams)
            {
                if attach && unsafe { libc::dup2(fds.slave, fd) } < 0 {
                    return Err(format!(
                        "cannot attach standard stream to private terminal: {}",
                        Errno::last()
                    ));
                }
            }
        }
    }
    sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)
        .map_err(|e| format!("cannot unblock signals: {e}"))?;
    let (program, args) = plan.command.split_first().ok_or("no command was given")?;
    // --profile native: the system call filter, built now and installed
    // last, just before exec (bn-7vr).
    let filter = if plan.observe.is_some() {
        Some(crate::seccomp::observed_program()?)
    } else if plan.native {
        Some(crate::seccomp::program()?)
    } else {
        None
    };
    let mut cmd = Command::new(program);
    if plan.native {
        // --profile native: the allowlisted environment, built inside the
        // private root so PATH keeps only what exists there.
        let home = plan
            .home
            .as_deref()
            .unwrap_or_else(|| Path::new(crate::root::FALLBACK_HOME));
        cmd.env_clear();
        cmd.envs(crate::environ::build(
            std::env::vars_os(),
            home,
            Path::is_dir,
            &plan.env,
        ));
    } else {
        // The last option for each name decides: a last bare NAME leaves
        // the inherited variable as it is (bn-1odz).
        for arg in crate::environ::deciding(&plan.env) {
            if let crate::environ::EnvArg::Set(name, value) = arg {
                cmd.env(name, value);
            }
        }
    }
    if let Some(fixture) = &plan.fixture {
        cmd.env("PLAYPEN_FIXTURE_URL", fixture.start(&own_executable(plan))?);
    }
    if let Some(b) = &plan.broker {
        // Under the native profile the run's own socket, in the private
        // root; the host-side one is not there (bn-y5f).
        cmd.env(crate::broker::ENV, b.command_socket());
    }
    cmd.args(args);
    if let Some(filter) = &filter {
        crate::seccomp::install(filter)?;
        // Installed: said for the report (bn-1ze, review cr-d15j48).
        write_line(
            status,
            &format!(
                "{SECCOMP}{} {}",
                filter.len(),
                crate::seccomp::digest(filter)
            ),
        );
    }
    let err = cmd.exec();
    Err(format!(
        "cannot run {}: {err}",
        Path::new(program).display()
    ))
}

/// The `AppArmor` profile that the shipped profile `playpen` (packaging/
/// apparmor/playpen) stacks on what it runs: it denies creating a user
/// namespace.
const COMMAND_STACK: &str = "stack playpen//command";

/// The profile X stacks instead under `--profile observed-native`
/// (bn-2e1v): `playpen//command`'s rules, and no signal or ptrace toward a
/// task outside the run, and none of the observer service's directories,
/// the BPF filesystem or a cgroup write.
const OBSERVED_STACK: &str = "stack playpen//observed";

/// What X does about the `AppArmor` stack for its next exec.
#[derive(Debug, PartialEq, Eq)]
enum StackRequest {
    /// Ask for the stack ([`COMMAND_STACK`] or [`OBSERVED_STACK`]): a
    /// component of the label is `playpen` (or one of its children other
    /// than the one asked for), which may create user namespaces. Refused,
    /// X runs nothing.
    Ask,
    /// A component is the child asked for already: nothing to ask, and
    /// nothing of the label may create user namespaces through Playpen's
    /// profile.
    Stacked,
    /// No component is Playpen's profile.
    Nothing,
}

/// The components of an `AppArmor` label as `/proc/PID/attr/apparmor/*`
/// reads it, each with its mode: `NAME (MODE)`, a stack whose profiles
/// share a mode `A//&B (MODE)`, and one whose modes differ
/// `A (MODE)//&B (MODE)`. The trailing newline or NUL is taken off; a
/// component with no mode of its own takes the label's last one;
/// `unconfined` has none.
pub(crate) fn label_parts(label: &[u8]) -> Vec<(&[u8], Option<&[u8]>)> {
    let mut label = label;
    while let [rest @ .., b'\n' | b'\0'] = label {
        label = rest;
    }
    let mut pieces = Vec::new();
    let mut rest = label;
    while let Some(i) = rest.windows(3).position(|w| w == b"//&") {
        pieces.push(&rest[..i]);
        rest = &rest[i + 3..];
    }
    pieces.push(rest);
    let mut parts: Vec<(&[u8], Option<&[u8]>)> = pieces
        .into_iter()
        .map(|p| {
            if p.ends_with(b")")
                && let Some(i) = p.windows(2).rposition(|w| w == b" (")
            {
                (&p[..i], Some(&p[i + 2..p.len() - 1]))
            } else {
                (p, None)
            }
        })
        .collect();
    let last = parts.last().and_then(|(_, m)| *m);
    for part in &mut parts {
        if part.1.is_none() {
            part.1 = last;
        }
    }
    parts
}

/// The components of an `AppArmor` label ([`label_parts`]), modes taken
/// off.
pub(crate) fn label_components(label: &[u8]) -> Vec<&[u8]> {
    label_parts(label).into_iter().map(|(n, _)| n).collect()
}

/// Whether every profile of `label` enforces: in complain mode (or kill,
/// unconfined, prompt...) a profile allows what it does not deny
/// explicitly, and `playpen//observed`'s signal and ptrace limits are
/// implicit (review th-2anr8k of bn-2e1v).
pub(crate) fn label_enforcing(label: &[u8]) -> bool {
    let parts = label_parts(label);
    !parts.is_empty() && parts.iter().all(|(_, m)| *m == Some(&b"enforce"[..]))
}

/// Whether a component of `label` is Playpen's profile `playpen` or one
/// of its children.
pub(crate) fn label_has_playpen(label: &[u8]) -> bool {
    label_components(label)
        .iter()
        .any(|c| *c == b"playpen" || c.starts_with(b"playpen//"))
}

/// What X does, given its label as `/proc/self/attr/apparmor/current`
/// reads (`NAME (MODE)`, a stack `A//&B (MODE)`), when the child of
/// `playpen` it stacks is `child` (`playpen//command`, or
/// `playpen//observed` under `--profile observed-native`). Each component
/// of a stack counts, so an outer profile stacked on `playpen` does not
/// hide it; bytes that are not UTF-8 are compared as they are. Another
/// child of `playpen` is asked over: under `playpen//command` the request
/// for `playpen//observed` is refused (it denies `change_profile`), and X
/// runs nothing.
fn command_stack_request(current: &[u8], child: &[u8]) -> StackRequest {
    let components = label_components(current);
    if components.contains(&child) {
        StackRequest::Stacked
    } else if components
        .iter()
        .any(|c| *c == b"playpen" || c.starts_with(b"playpen//"))
    {
        StackRequest::Ask
    } else {
        StackRequest::Nothing
    }
}

/// Whether X may go on when its `AppArmor` label cannot be read: only
/// when `AppArmor` is not the active security module for the task, which
/// the kernel answers with `EINVAL` (an `AppArmor` built in but not
/// enabled, as on Arch by default) or a missing file (no `AppArmor` in
/// the kernel). Any other error could hide the label `playpen`.
fn label_unread_is_no_apparmor(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::EINVAL)
}

/// Under the `AppArmor` profile `playpen`, which may create user
/// namespaces, X asks that the next exec stack `playpen//command` on its
/// label, whatever it executes (bn-23ep), or `playpen//observed` with
/// `observed` (`--profile observed-native`, bn-2e1v; there I asks, before
/// the service enrolls it, and X inherits the request). The command, the
/// fixture helper X starts and a command that is playpen itself then hold
/// no userns grant; the profile's exec rules alone would give
/// `/usr/local/bin/playpen` the label `playpen`. Without `AppArmor`, or
/// under a label without Playpen's profile, nothing is asked.
///
/// # Errors
/// When the label cannot be read although `AppArmor` is active, or holds
/// `playpen` and `AppArmor` refuses the request: the command would
/// otherwise be able to create user namespaces, or under `observed` reach
/// the observer service past the profile.
fn stack_command_profile(observed: bool) -> Result<(), String> {
    let (stack, child): (&str, &[u8]) = if observed {
        (OBSERVED_STACK, b"playpen//observed")
    } else {
        (COMMAND_STACK, b"playpen//command")
    };
    // The `AppArmor` file first: with another major security module,
    // /proc/self/attr/current is that module's.
    let current = match fs::read("/proc/self/attr/apparmor/current") {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::read("/proc/self/attr/current"),
        r => r,
    };
    let current = match current {
        Ok(c) => c,
        Err(e) if label_unread_is_no_apparmor(&e) => return Ok(()),
        Err(e) => {
            return Err(format!(
                "cannot read this process's AppArmor label, so cannot tell whether the \
                 command needs the profile playpen//command: {e}"
            ));
        }
    };
    if command_stack_request(&current, child) != StackRequest::Ask {
        return Ok(());
    }
    let write = |path: &str| {
        fs::OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, stack.as_bytes()))
    };
    write("/proc/self/attr/apparmor/exec")
        .or_else(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                write("/proc/self/attr/exec")
            } else {
                Err(e)
            }
        })
        .map_err(|e| {
            format!(
                "cannot stack the AppArmor profile {} on the command: {e}. \
                 Load the profile this release ships (apparmor/playpen in the release \
                 bundle, packaging/apparmor/playpen in the source; README \"Install\")",
                &stack["stack ".len()..]
            )
        })
}

/// The `AppArmor` attribute `name` of this process (`current`, `exec`):
/// `/proc/self/attr/apparmor/NAME`, or `/proc/self/attr/NAME` on a kernel
/// without that directory.
fn read_apparmor_attr(name: &str) -> std::io::Result<Vec<u8>> {
    match fs::read(format!("/proc/self/attr/apparmor/{name}")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::read(format!("/proc/self/attr/{name}"))
        }
        r => r,
    }
}

/// What X does under `--profile observed-native`, given its label
/// (`current`) and the label pending on its exec as the kernel reads it
/// back (`exec`; `None` when nothing is pending, which the kernel answers
/// with `EINVAL`), with `AppArmor` active: go on only when
/// `playpen//observed` is a component of the label the command will get,
/// there already or pending. A label with no Playpen profile is refused
/// too: the launcher refuses it first (`observed::second_layer`), and
/// with `AppArmor` enabled the second layer is required (plan 14.17;
/// review of bn-2e1v, F2). `Err` names what is wrong.
fn observed_stack_check(current: &[u8], exec: Option<&[u8]>) -> Result<(), String> {
    const CHILD: &[u8] = b"playpen//observed";
    let shown = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
    let enforced = |label: &[u8]| {
        if label_enforcing(label) {
            Ok(())
        } else {
            Err(format!(
                "the command's label would be {:?}, whose profiles do not all enforce",
                shown(label)
            ))
        }
    };
    match command_stack_request(current, CHILD) {
        StackRequest::Stacked => return enforced(current),
        StackRequest::Nothing => {
            return Err(format!(
                "AppArmor is enabled and the process runs as {:?}, under no profile of Playpen's",
                shown(current)
            ));
        }
        StackRequest::Ask => {}
    }
    match exec {
        Some(p) if command_stack_request(p, CHILD) == StackRequest::Stacked => enforced(p),
        Some(p) => Err(format!(
            "the label pending on the command's exec is {:?}, not a stack with playpen//observed",
            shown(p)
        )),
        None => Err(format!(
            "no label is pending on the command's exec, and the process runs as {:?}",
            shown(current)
        )),
    }
}

/// Under `--profile observed-native`, X's check, before Landlock and
/// before the command's exec, that the request I made before enrollment
/// ([`stack_command_profile`]) is pending on its exec and X inherited it
/// (bn-2e1v, review cr-2fgcgv): it reads, and writes nothing, since a
/// write to /proc/self/attr by an enrolled task is judged. Without it the
/// command would run under `playpen` or `playpen//command`, outside the
/// second layer, with nothing said.
///
/// # Errors
/// When `AppArmor` is active, X's label holds `playpen` without
/// `playpen//observed`, and `playpen//observed` is not in the label
/// pending on its exec; or when a label cannot be read although
/// `AppArmor` is active.
fn check_observed_stack() -> Result<(), String> {
    let current = match read_apparmor_attr("current") {
        Ok(c) => c,
        Err(e) if label_unread_is_no_apparmor(&e) => return Ok(()),
        Err(e) => {
            return Err(format!(
                "cannot read this process's AppArmor label, so cannot tell whether the \
                 command holds the profile playpen//observed: {e}"
            ));
        }
    };
    let exec = match read_apparmor_attr("exec") {
        Ok(p) => Some(p),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => None,
        Err(e) => {
            return Err(format!(
                "cannot read the AppArmor label pending on the command's exec: {e}"
            ));
        }
    };
    observed_stack_check(&current, exec.as_deref()).map_err(|why| {
        format!(
            "the AppArmor profile playpen//observed is not stacked on the command: {why}. \
             Load the profile this release ships (apparmor/playpen in the release bundle, \
             packaging/apparmor/playpen in the source; README \"Install\")"
        )
    })
}

/// The host id that id 0 of the outer namespace maps to, from a map that
/// reads `0 <host> 1`.
/// The ID on the parent namespace's side of `id` in a `uid_map` or
/// `gid_map`.
fn host_id(map: &str, id: u32) -> Option<u32> {
    map.lines().find_map(|l| {
        let mut w = l.split_whitespace().map(|x| x.parse::<u32>().ok());
        let (inside, outside, count) = (w.next()??, w.next()??, w.next()??);
        (id >= inside && id - inside < count).then(|| outside + (id - inside))
    })
}

fn outer_id(map: &str) -> Option<u32> {
    let mut words = map.split_whitespace();
    let inside = words.next()?;
    let outside = words.next()?;
    let count = words.next()?;
    if inside != "0" || count != "1" {
        return None;
    }
    outside.parse().ok()
}

/// Creates a private directory for pasta's PID file.
///
/// # Errors
/// When the directory cannot be created.
pub fn private_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let dir = base.join(format!("playpen-{}-{nanos}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    Ok(dir)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::process::Stdio;

    /// X stacks playpen//command under the profile playpen, in either
    /// mode, and when playpen is one component of a stack; asks nothing
    /// when playpen//command is there already or no component is
    /// Playpen's (bn-23ep, re-review N4).
    #[test]
    fn x_stacks_the_command_profile_only_under_playpen() {
        for label in [
            &b"playpen (enforce)\n"[..],
            b"playpen (complain)\n",
            b"playpen (unconfined)\n",
            b"playpen",
            b"playpen\0",
            b"foo//&playpen (enforce)\n",
            b"playpen//&foo (mixed)\n",
            b"foo\xff//&playpen (enforce)\n",
            b"playpen//null-x (enforce)\n",
        ] {
            let shown = String::from_utf8_lossy(label);
            assert_eq!(
                command_stack_request(label, b"playpen//command"),
                StackRequest::Ask,
                "{shown}"
            );
            assert_eq!(
                command_stack_request(label, b"playpen//observed"),
                StackRequest::Ask,
                "{shown}"
            );
        }
        for label in [
            &b"playpen//&playpen//command (enforce)\n"[..],
            b"foo//&playpen//&playpen//command (enforce)\n",
            b"playpen//command (enforce)\n",
        ] {
            let shown = String::from_utf8_lossy(label);
            assert_eq!(
                command_stack_request(label, b"playpen//command"),
                StackRequest::Stacked,
                "{shown}"
            );
            // Under observed-native, playpen//command is asked over (the
            // request is then refused, and X runs nothing).
            assert_eq!(
                command_stack_request(label, b"playpen//observed"),
                StackRequest::Ask,
                "{shown}"
            );
        }
        for label in [
            &b"playpen//&playpen//observed (enforce)\n"[..],
            b"foo//&playpen//&playpen//observed (enforce)\n",
            b"playpen//observed (enforce)\n",
        ] {
            let shown = String::from_utf8_lossy(label);
            assert_eq!(
                command_stack_request(label, b"playpen//observed"),
                StackRequest::Stacked,
                "{shown}"
            );
            assert_eq!(
                command_stack_request(label, b"playpen//command"),
                StackRequest::Ask,
                "{shown}"
            );
        }
        for label in [
            &b"unconfined\n"[..],
            b"playpenx (enforce)\n",
            b"xplaypen (enforce)\n",
            b"unprivileged_userns (enforce)\n",
            b"foo//&bar (enforce)\n",
            b"",
        ] {
            let shown = String::from_utf8_lossy(label);
            for child in [&b"playpen//command"[..], b"playpen//observed"] {
                assert_eq!(
                    command_stack_request(label, child),
                    StackRequest::Nothing,
                    "{shown}"
                );
            }
        }
        assert_eq!(COMMAND_STACK, "stack playpen//command");
        assert_eq!(OBSERVED_STACK, "stack playpen//observed");
    }

    /// Under `--profile observed-native`, X goes on only when the command
    /// will get `playpen//observed` (review cr-2fgcgv): the request I made
    /// is pending, or the label holds it already. A label of `playpen`'s
    /// with nothing pending, or with `playpen//command` pending, is
    /// refused, and so is one with no Playpen profile (F2).
    #[test]
    fn x_refuses_an_observed_run_whose_stack_is_not_pending() {
        let pending = &b"playpen//&playpen//observed (enforce)\n"[..];
        for (current, exec) in [
            (&b"playpen (enforce)\n"[..], Some(pending)),
            (
                b"foo//&playpen (enforce)\n",
                Some(b"foo//&playpen//&playpen//observed (enforce)\n"),
            ),
            // Nested: a run's command that is playpen holds the stack already.
            (b"playpen//&playpen//observed (enforce)\n", None),
            (
                b"playpen//&playpen//command//&playpen//observed (enforce)\n",
                None,
            ),
        ] {
            let shown = String::from_utf8_lossy(current);
            assert_eq!(observed_stack_check(current, exec), Ok(()), "{shown}");
        }
        for (current, exec) in [
            (&b"playpen (enforce)\n"[..], None),
            (
                b"playpen (enforce)\n",
                Some(&b"playpen//&playpen//command (enforce)\n"[..]),
            ),
            (b"playpen (enforce)\n", Some(b"playpen (enforce)\n")),
            (b"playpen//&playpen//command (enforce)\n", None),
            // Not enforcing (review th-2anr8k).
            (
                b"playpen (enforce)\n",
                Some(b"playpen//&playpen//observed (complain)\n"),
            ),
            (
                b"playpen (enforce)\n",
                Some(b"playpen (enforce)//&playpen//observed (complain)\n"),
            ),
            (b"playpen//&playpen//observed (complain)\n", None),
            // AppArmor active, and no profile of Playpen's (F2).
            (b"unconfined\n", None),
            (b"unconfined\n", Some(pending)),
            (b"foo (enforce)\n", None),
        ] {
            let shown = String::from_utf8_lossy(current);
            let r = observed_stack_check(current, exec);
            assert!(r.is_err(), "{shown}: {r:?}");
        }
    }

    /// X goes on without its label only when `AppArmor` is not active
    /// (EINVAL, or no such file); any other error stops it (N4).
    #[test]
    fn an_unread_label_stops_x_unless_apparmor_is_off() {
        assert!(label_unread_is_no_apparmor(
            &std::io::Error::from_raw_os_error(libc::EINVAL)
        ));
        assert!(label_unread_is_no_apparmor(
            &std::io::Error::from_raw_os_error(libc::ENOENT)
        ));
        for errno in [libc::EACCES, libc::EPERM, libc::EIO, libc::ENOMEM] {
            assert!(
                !label_unread_is_no_apparmor(&std::io::Error::from_raw_os_error(errno)),
                "{errno}"
            );
        }
    }

    /// A failed or refused run's message keeps the cgroup's notes: the
    /// group not closed, and for a run that started, a kill for memory.
    #[test]
    fn a_failed_run_says_its_cgroup_was_not_closed() {
        let usage = crate::cgroup::Usage {
            memory_max: 1 << 30,
            oom_kills: Some(1),
            ceiling_ooms: Some(1),
            cleanup: Some("cannot remove /x/run: EBUSY".into()),
            ..crate::cgroup::Usage::default()
        };
        let Err(RunError::Failed(m)) =
            with_usage(Err(RunError::Failed("ended".into())), Some(usage.clone()))
        else {
            panic!("not a failure");
        };
        assert!(m.starts_with("ended; the command ran out of memory"), "{m}");
        assert!(
            m.ends_with("the run's cgroup was not closed: cannot remove /x/run: EBUSY"),
            "{m}"
        );
        let Err(RunError::NotStarted(m)) =
            with_usage(Err(RunError::NotStarted("refused".into())), Some(usage))
        else {
            panic!("not a refusal");
        };
        assert_eq!(
            m,
            "refused; the run's cgroup was not closed: cannot remove /x/run: EBUSY"
        );
        let Err(RunError::Failed(m)) = with_usage(
            Err(RunError::Failed("ended".into())),
            Some(crate::cgroup::Usage::default()),
        ) else {
            panic!("not a failure");
        };
        assert_eq!(m, "ended");
    }

    /// Review cr-1lm7fj: the open-directory hook has one value, which
    /// adds the directory and nothing else; it does nothing without the
    /// native profile, and any other value (the removed `unguarded`
    /// included) is refused.
    #[test]
    fn the_open_dir_hook_only_adds_a_directory() {
        use std::ffi::OsStr;
        let v = |s: &'static str| Some(OsStr::new(s));
        assert_eq!(TestOpenDir::from_value(true, None), Ok(TestOpenDir::Absent));
        assert_eq!(
            TestOpenDir::from_value(true, v("on")),
            Ok(TestOpenDir::Present)
        );
        for value in ["unguarded", "guarded", "off", ""] {
            assert!(TestOpenDir::from_value(true, v(value)).is_err(), "{value}");
            assert_eq!(
                TestOpenDir::from_value(false, v(value)),
                Ok(TestOpenDir::Absent)
            );
        }
    }

    /// Review cr-3dz31h: only a `waitid` that ran and found nothing ended
    /// keeps the run; a refused call (EPERM, as from a seccomp filter)
    /// ends it like C's death.
    #[test]
    fn c_counts_as_ended_unless_waitid_says_it_is_alive() {
        assert!(!ended_by(Ok(0)), "nothing has ended");
        assert!(ended_by(Ok(4242)), "C has ended");
        for e in [
            Errno::ECHILD,
            Errno::EPERM,
            Errno::ENOSYS,
            Errno::EINVAL,
            Errno::EINTR,
        ] {
            assert!(ended_by(Err(e)), "{e}");
        }
    }

    /// A live child, a refused call apart, is still seen as alive, and an
    /// ended one as ended: the real call, not only the decision.
    #[test]
    fn has_ended_tells_a_live_child_from_an_ended_one() {
        // SAFETY: the child only pauses until it is killed.
        let child = match unsafe { nix::unistd::fork() }.unwrap_or_else(|e| panic!("{e}")) {
            ForkResult::Child => loop {
                // SAFETY: pause takes no arguments.
                unsafe { libc::pause() };
            },
            ForkResult::Parent { child } => child,
        };
        let alive = has_ended(child);
        let _ = kill(child, Signal::SIGKILL);
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while !has_ended(child) && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let ended = has_ended(child);
        let _ = waitpid(child, None);
        assert!(!alive, "a live child was taken for ended");
        assert!(ended, "a killed child was not seen to end");
    }

    #[test]
    fn every_directory_on_the_way_is_pinned_shallowest_first_and_once() {
        let pinned = pinned_dirs([
            Path::new("/nonexistent-a/b/c"),
            Path::new("/nonexistent-a/d"),
        ]);
        let want: Vec<PathBuf> = [
            "/nonexistent-a",
            "/nonexistent-a/b",
            "/nonexistent-a/d",
            "/nonexistent-a/b/c",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        assert_eq!(pinned, want);
        assert_eq!(pinned_dirs([Path::new("/")]), Vec::<PathBuf>::new());
    }

    #[test]
    fn startup_evidence_survives_fragmentation_and_truncation() {
        for (wire, expected) in [
            ("started\nexit 0\n", "handshake"),
            ("fail exec refused\n", "refused"),
            ("statuserr interrupted\n", "unknown"),
            ("started\nstatuserr lost status\n", "unknown"),
            ("fail refused\nstarted\n", "unknown"),
            ("init 3\n", "unknown"),
            ("fail partial", "unknown"),
        ] {
            // Enumerate every two cuts of each ordered status stream, including
            // empty reads. EINTR/EAGAIN leave the parser state untouched.
            for a in 0..=wire.len() {
                for b in a..=wire.len() {
                    let mut state = ParentState::default();
                    for chunk in [&wire[..a], &wire[a..b], &wire[b..]] {
                        state.receive(chunk.as_bytes());
                    }
                    let actual = match state.launch_result() {
                        Ok(()) => "handshake",
                        Err(RunError::NotStarted(_)) => "refused",
                        Err(RunError::Failed(_)) => "unknown",
                    };
                    assert_eq!(actual, expected, "{wire:?}, cuts {a}, {b}");
                }
            }
        }
    }

    #[test]
    fn host_id_reads_any_mapping() {
        let map = "         0       1000          1\n      1000     165534          1\n";
        assert_eq!(host_id(map, 0), Some(1000));
        assert_eq!(host_id(map, 1000), Some(165_534));
        assert_eq!(host_id(map, 7), None);
        assert_eq!(host_id("0 100000 65536", 5), Some(100_005));
    }

    #[test]
    fn outer_id_reads_single_mappings() {
        assert_eq!(outer_id("         0       1000          1\n"), Some(1000));
        assert_eq!(outer_id("0 0 4294967295"), None);
        assert_eq!(outer_id("1000 0 1"), None);
        assert_eq!(outer_id(""), None);
    }

    #[test]
    fn apparmor_hint_only_where_apparmor_restricts() {
        assert_eq!(
            with_apparmor_hint("cannot mount".into(), false),
            "cannot mount"
        );
        let m = with_apparmor_hint("cannot mount".into(), true);
        assert!(m.starts_with("cannot mount. "), "{m}");
        assert!(m.contains("apparmor/playpen in the release bundle"), "{m}");
        assert!(m.contains("packaging/apparmor/playpen"), "{m}");
        assert!(m.contains("not the programs it starts"), "{m}");
        assert!(m.contains("apparmor_restrict_unprivileged_userns"), "{m}");
    }

    /// The hint follows only a setup failure where C said a restricted step
    /// was denied, never a refusal for another cause (bn-j64 on Ubuntu
    /// 26.04: a kernel without Landlock ABI 9; review cr-24im5d: a cgroup
    /// that cannot be set up, or `EPERM` in a path).
    #[test]
    fn the_apparmor_hint_follows_only_a_denied_namespace_step() {
        let mut st = ParentState::default();
        st.receive(b"usernsdenied /proc/self/setgroups\nfail cannot write /proc/self/setgroups: Permission denied (os error 13)\n");
        assert_eq!(st.userns_denied.as_deref(), Some("/proc/self/setgroups"));
        let why = st.failure.clone().unwrap_or_default();
        assert!(
            setup_refusal(why, st.userns_denied.as_deref(), true)
                .contains("packaging/apparmor/playpen")
        );
        let mut st = ParentState::default();
        st.receive(b"fail cannot mount /tmp/EPERM-dir: Permission denied (os error 13)\n");
        assert_eq!(st.userns_denied, None);
        let why = st.failure.clone().unwrap_or_default();
        assert_eq!(setup_refusal(why.clone(), None, true), why);
        assert_eq!(
            setup_refusal("x".into(), Some("network namespace"), false),
            "x"
        );
    }

    #[test]
    fn deadline_and_withdrawal_share_an_irreversible_grace_period() {
        let base = Instant::now();
        let epoch = time::macros::datetime!(2026-11-18 22:00:00 UTC);
        let deadline = Deadline {
            monotonic: base + Duration::from_secs(5),
            wall: epoch + time::Duration::seconds(5),
        };
        // Three ordered supervisor polls. A wall reading may jump in either
        // direction, a poll can be late, and withdrawal can arrive at any poll.
        for first in 0..=5 {
            for second in first..=8 {
                for third in second..=11 {
                    for choices in 0_u32..216 {
                        let mut digits = choices;
                        let mut shutdown = Shutdown::default();
                        let mut first_stop = None;
                        let mut kill_sent = false;
                        for seconds in [first, second, third] {
                            let choice = digits % 6;
                            digits /= 6;
                            let wall_seconds = [-2, 5, 9][(choice % 3) as usize];
                            let withdrawn = choice >= 3;
                            let now = base + Duration::from_secs(seconds);
                            if deadline.passed(now, epoch + time::Duration::seconds(wall_seconds))
                                || withdrawn
                            {
                                shutdown.request(now);
                            }
                            if seconds >= 5 || wall_seconds >= 5 || withdrawn {
                                first_stop.get_or_insert(seconds);
                            }
                            assert_eq!(
                                shutdown.started,
                                first_stop.map(|s| base + Duration::from_secs(s))
                            );
                            let due = first_stop.is_some_and(|s| seconds >= s + GRACE.as_secs());
                            assert_eq!(shutdown.take_kill(now), due && !kill_sent);
                            kill_sent |= due;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn the_approval_is_over_when_either_clock_says_so() {
        let start = Instant::now();
        let wall = time::macros::datetime!(2026-11-18 22:00:00 UTC);
        let d = Deadline {
            monotonic: start + Duration::from_secs(3600),
            wall,
        };
        let sec = time::Duration::SECOND;
        assert!(!d.passed(start, wall - sec));
        assert!(d.passed(start + Duration::from_secs(3600), wall - sec));
        // The machine slept: the monotonic clock stood still, the end
        // came all the same.
        assert!(d.passed(start, wall));
        // The system clock was set back: the run is not extended.
        assert!(d.passed(start + Duration::from_secs(3601), wall - 7200 * sec));
    }

    #[test]
    fn signal_bytes_round_trip_and_do_not_collide() {
        for sig in FORWARDED {
            let b = signal_byte(sig);
            assert_eq!(b.and_then(byte_signal), Some(sig));
            let group = b.map(|b| b | GROUP_SENT);
            assert_eq!(group.and_then(byte_group_signal), Some(sig));
            assert_eq!(group.and_then(byte_signal), None);
            assert_eq!(b.and_then(byte_group_signal), None);
            for b in [b, group] {
                let others = [FREEZE, THAW, GO, BEAT, PRIVATE_TSTP, SYNC, SYNCED];
                assert!(b.is_some_and(|b| !others.contains(&b)));
            }
        }
        assert_eq!(signal_byte(Signal::SIGKILL), None);
        for b in [
            0,
            8,
            GROUP_SENT,
            GROUP_SENT | 8,
            FREEZE,
            THAW,
            GO,
            BEAT,
            PRIVATE_TSTP,
            SYNC,
            SYNCED,
        ] {
            assert_eq!(byte_signal(b), None);
            assert_eq!(byte_group_signal(b), None);
            assert_eq!(byte_index(b), None);
        }
    }

    #[test]
    fn parent_state_reads_the_installed_landlock_rules() {
        let installed = vec![
            (PathBuf::from("/"), 1u64 << 13),
            (PathBuf::from("/usr"), 13),
        ];
        let line = installed_line(&installed);
        assert!(line.starts_with(INSTALLED));
        let mut st = ParentState::default();
        st.handle_line(&line);
        assert_eq!(
            st.reported.landlock,
            Some(vec![("/".to_owned(), 1 << 13), ("/usr".to_owned(), 13)])
        );
    }

    #[test]
    fn parent_state_reads_the_vsock_mode() {
        let mut st = ParentState::default();
        st.handle_line("vsock local");
        assert_eq!(st.vsock, Some(crate::vsock::Mode::Local));
        st.handle_line("vsock not_confined");
        assert_eq!(st.vsock, Some(crate::vsock::Mode::NotConfined));
        // An unknown word is no mode, which P does not run with.
        st.handle_line("vsock isolated");
        assert_eq!(st.vsock, None);
    }

    #[test]
    fn parent_state_parses_lines() {
        let mut st = ParentState {
            failure: None,
            status_error: None,
            private_tstp: None,
            init: None,
            started: false,
            status: None,
            ended_at: None,
            drops: None,
            grant_packets: Vec::new(),
            lookups: None,
            ready: false,
            eof: false,
            own: Vec::new(),
            asked: 0,
            synced: 0,
            outside: [None; FORWARDED.len()],
            cut: None,
            refused_after_end: None,
            denied: Vec::new(),
            denied_error: None,
            contacts: None,
            tripped: None,
            trip_pending: None,
            cut_packets: None,
            uncounted: None,
            uncounted_unsaid: None,
            vsock: None,
            ..ParentState::default()
        };
        st.handle_line("uncounted IPv6 packets to other hosts fail at routing");
        st.handle_line("uncounted a second reason");
        assert_eq!(
            st.uncounted.as_deref(),
            Some("IPv6 packets to other hosts fail at routing; a second reason")
        );
        st.handle_line("cuterr nft could not close egress");
        assert_eq!(st.cut, Some(Err("nft could not close egress".into())));
        st.handle_line("cut");
        assert_eq!(st.cut, Some(Ok(())));
        st.handle_line("afterend 12");
        assert_eq!(st.refused_after_end, Some(12));
        st.handle_line(r#"contacts {"destinations":[{"address":"192.0.2.1","protocol":"tcp","port":443,"packets":1,"answered":true,"reset":false}],"truncated":false}"#);
        let Some(Ok(contacted)) = &st.contacts else {
            panic!("{:?}", st.contacts)
        };
        assert_eq!(contacted.destinations[0].port, 443);
        st.handle_line("contacts {\"destinations\":[{\"port\":-1}]}");
        assert!(matches!(&st.contacts, Some(Err(e)) if e.starts_with("bad report")));
        st.handle_line("contactserr nft could not list the table");
        assert_eq!(
            st.contacts,
            Some(Err("nft could not list the table".into()))
        );
        st.handle_line("own 192.0.2.10 2001:db8::10 nonsense");
        let own: Vec<IpAddr> = ["192.0.2.10", "2001:db8::10"]
            .iter()
            .filter_map(|a| a.parse().ok())
            .collect();
        assert_eq!(st.own, own);
        st.handle_line("synced");
        st.handle_line("outside 5");
        st.handle_line("outside 8");
        st.handle_line("outside usr1");
        assert_eq!(st.synced, 1);
        let reported: Vec<bool> = st.outside.iter().map(Option::is_some).collect();
        assert_eq!(reported, [false, false, false, false, true, false, false]);
        assert_eq!(FORWARDED[4], Signal::SIGUSR1);
        st.handle_line("ready");
        st.handle_line("init 4321");
        st.handle_line("started");
        st.handle_line("private-tstp outer");
        assert_eq!(st.private_tstp, Some(true));
        st.private_tstp = None;
        st.handle_line("exit 7");
        st.handle_line(
            r#"drops {"packets":2,"destinations":[],"destinations_truncated":true,"destinations_unlisted":2,"addresses":[{"address":"192.0.2.9","protocol":"tcp","packets":2}],"addresses_truncated":false,"addresses_unlisted":0,"full":["destinations_ipv4"]}"#,
        );
        assert!(st.ready && st.started);
        assert_eq!(st.init, Some(Pid::from_raw(4321)));
        assert_eq!(st.status, Some(CommandStatus::Exited(7)));
        assert!(
            matches!(&st.drops, Some(Ok(DropSummary { packets: 2, addresses: Some(a), full, .. })) if a.len() == 1 && full == &["destinations_ipv4"])
        );
        st.handle_line("signal 15");
        assert_eq!(st.status, Some(CommandStatus::Signaled(15)));
        st.handle_line(
            r#"lookups {"names":[{"name":"a.test","count":2,"mapped":false},{"name":"\u001b[2J","count":1,"mapped":false}],"truncated":false}"#,
        );
        let lookups = st.lookups.take().and_then(Result::ok).unwrap_or_default();
        assert_eq!(lookups.names.len(), 1);
        assert_eq!(lookups.names[0].name, "a.test");
        assert!(
            lookups.truncated,
            "an unusable entry makes the list incomplete"
        );
        st.handle_line("lookupserr the DNS stub ended before the end of the run");
        assert!(matches!(st.lookups, Some(Err(_))));
        st.handle_line("cutcount 37");
        assert_eq!(st.cut_packets, Some(37));
    }

    #[test]
    fn the_first_tripped_line_is_kept_and_acted_on_once() {
        let mut st = ParentState::default();
        st.receive(
            b"tripped [{\"address\":\"198.51.100.9\",\"protocol\":\"udp\",\"port\":9563,\"packets\":1}]\n",
        );
        let first = st.trip_pending.take().unwrap_or_default();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].address, "198.51.100.9");
        assert_eq!(first[0].port, Some(9563));
        assert_eq!(st.tripped.as_ref(), Some(&first));
        st.receive(b"tripped []\n");
        assert!(st.trip_pending.is_none(), "a second line is ignored");
        assert_eq!(st.tripped, Some(first));
        // A list that does not parse still says that the cut tripped.
        let mut st = ParentState::default();
        st.receive(b"tripped not-json\n");
        assert_eq!(st.trip_pending, Some(Vec::new()));
        assert_eq!(st.tripped, Some(Vec::new()));
    }

    /// Records what P passes on from C's readings while the command runs.
    #[derive(Default)]
    struct Seen {
        denied: Vec<live_drops::Denied>,
        unreadable: Vec<String>,
    }

    impl Events for Seen {
        fn starting(&mut self) {}
        fn until_reached(&mut self, _cut: &Cut) {}
        fn pass_edited(&mut self, _message: &str) {}
        fn pass_withdrawn(&mut self, _reason: &str, _cut: &Cut) {}
        fn denied(&mut self, denied: &live_drops::Denied) {
            self.denied.push(denied.clone());
        }
        fn denied_unreadable(&mut self, why: &str) {
            self.unreadable.push(why.to_owned());
        }
    }

    #[test]
    fn denied_lines_are_passed_on_once_each_in_order() {
        let mut st = ParentState::default();
        st.receive(
            b"denied {\"address\":\"192.0.2.2\",\"protocol\":\"udp\",\"port\":9602,\"packets\":3}\n\
              denied {\"address\":\"2001:db8::2\",\"protocol\":\"ipv6-icmp\",\"port\":null,\"packets\":1}\n\
              denied {\"address\":\"198.51.100.66\",\"protocol\":\"tcp\",\"port\":null,\"packets\":1,\"record\":\"address\"}\n\
              denied not json\n\
              deniederr nft could not list the drop counter\n",
        );
        let mut seen = Seen::default();
        st.report_denied(&mut seen);
        let got: Vec<_> = seen
            .denied
            .iter()
            .map(|d| {
                let r = &d.dest;
                (
                    r.address.as_str(),
                    r.protocol.as_str(),
                    r.port,
                    r.packets,
                    d.record,
                )
            })
            .collect();
        let (dest, addr) = (
            live_drops::RecordKind::Destination,
            live_drops::RecordKind::Address,
        );
        assert_eq!(
            got,
            [
                ("192.0.2.2", "udp", Some(9602), 3, dest),
                ("2001:db8::2", "ipv6-icmp", None, 1, dest),
                ("198.51.100.66", "tcp", None, 1, addr)
            ]
        );
        assert_eq!(seen.unreadable, ["nft could not list the drop counter"]);
        // Passed on once: nothing is left for the next call.
        st.report_denied(&mut seen);
        assert_eq!(seen.denied.len(), 3);
        assert_eq!(seen.unreadable.len(), 1);
    }

    #[test]
    fn the_command_ended_when_its_status_was_read() {
        let mut st = ParentState::default();
        st.receive(b"started\nexi");
        assert!(st.ended_at.is_none());
        let before = time::OffsetDateTime::now_utc();
        st.receive(b"t 0\ndrops {}\n");
        let ended = st.ended_at;
        assert!(ended.is_some_and(|t| t >= before));
        st.receive(b"signal 9\n");
        assert_eq!(st.ended_at, ended, "the first status counts");
    }

    /// A cut set listing as `nft --json list set` prints it.
    fn listing(elem: Option<serde_json::Value>, name: &str) -> Vec<u8> {
        let mut set = serde_json::json!({
            "family": "inet", "name": name, "table": ruleset::TABLE,
            "type": "mark", "handle": 3, "flags": ["dynamic"]
        });
        if let Some(e) = elem {
            set["elem"] = e;
        }
        serde_json::json!({"nftables": [{"metainfo": {"version": "1.1.7"}}, {"set": set}]})
            .to_string()
            .into_bytes()
    }

    #[test]
    fn the_cut_is_confirmed_only_by_the_exact_mark_in_the_cut_set() {
        use serde_json::json;
        let cut = ruleset::CUT_SET;
        assert_eq!(cut_mark_present(&listing(Some(json!([0])), cut)), Ok(true));
        assert_eq!(
            cut_mark_present(&listing(Some(json!([7, 0])), cut)),
            Ok(true)
        );
        assert_eq!(cut_mark_present(&listing(None, cut)), Ok(false));
        assert_eq!(cut_mark_present(&listing(Some(json!([])), cut)), Ok(false));
        for other in [
            json!([1]),
            json!([10]),
            json!(["0"]),
            json!([{"range": [0, 5]}]),
            json!([0.5]),
        ] {
            assert_eq!(
                cut_mark_present(&listing(Some(other.clone()), cut)),
                Ok(false),
                "{other}"
            );
        }
        assert!(cut_mark_present(&listing(Some(json!([0])), "seen4")).is_err());
        assert!(cut_mark_present(&listing(Some(json!(0)), cut)).is_err());
        assert!(cut_mark_present(b"not json").is_err());
        assert!(cut_mark_present(br#"{"nftables": []}"#).is_err());
        let mut two: serde_json::Value =
            serde_json::from_slice(&listing(Some(json!([0])), cut)).unwrap_or_default();
        let again = two["nftables"][1].clone();
        if let Some(a) = two["nftables"].as_array_mut() {
            a.push(again);
        }
        assert!(cut_mark_present(two.to_string().as_bytes()).is_err());
    }

    /// The variable that marks the processes one test starts (bn-dhm8):
    /// the tests below find what they started by it, never by a command
    /// line alone, which another test binary running on the host at the
    /// same time (another worker's suite), or anyone, may share.
    const TEST_MARK: &str = "PLAYPEN_TEST_MARK";

    /// A mark no other test carries: the test's name, this process's PID
    /// and a count.
    fn test_mark(name: &str) -> String {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("{name}.{}.{n}", std::process::id())
    }

    /// The processes started with `mark` (in the environment they were
    /// executed with) whose command line is exactly `args`.
    fn marked(mark: &str, args: &[&str]) -> Vec<Pid> {
        proc_pids()
            .filter(|pid| is_marked(*pid, mark, args))
            .map(Pid::from_raw)
            .collect()
    }

    /// The PIDs listed in /proc.
    fn proc_pids() -> impl Iterator<Item = i32> {
        fs::read_dir("/proc")
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
    }

    /// The process at `pid` now was started with `mark` and its command
    /// line is exactly `args`.
    fn is_marked(pid: i32, mark: &str, args: &[&str]) -> bool {
        let want = args.join("\0") + "\0";
        let entry = format!("{TEST_MARK}={mark}");
        fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| c == want.as_bytes())
            && fs::read(format!("/proc/{pid}/environ"))
                .is_ok_and(|env| env.split(|b| *b == 0).any(|v| v == entry.as_bytes()))
    }

    /// [`marked`], each with a pidfd opened before its process was checked
    /// (review th-3vw2fw of cr-34pi1f). A PID read from /proc can pass to
    /// another process before a signal by number reaches it; a pidfd stays
    /// the process it was opened for. Opened first, then checked: the
    /// process checked is the one the pidfd is for, or that one had ended
    /// before the check and a signal through it reaches nobody.
    fn marked_handles(mark: &str, args: &[&str]) -> Vec<(Pid, OwnedFd)> {
        proc_pids()
            .filter_map(|pid| {
                // SAFETY: pidfd_open takes a PID and flags and returns a
                // new descriptor, or -1.
                let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
                let fd = i32::try_from(r).ok().filter(|fd| *fd >= 0)?;
                // SAFETY: `fd` was just returned by pidfd_open; nothing
                // else owns it.
                let fd = unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
                is_marked(pid, mark, args).then_some((Pid::from_raw(pid), fd))
            })
            .collect()
    }

    /// Sends `signal` to the process of a handle from [`marked_handles`],
    /// through its pidfd, never by its number.
    fn signal_marked(handle: &(Pid, OwnedFd), signal: Signal) -> nix::Result<()> {
        use std::os::fd::AsRawFd as _;
        // SAFETY: pidfd_send_signal takes a pidfd, a signal number, a null
        // siginfo and flags.
        let r = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                handle.1.as_raw_fd(),
                signal as libc::c_int,
                std::ptr::null::<libc::siginfo_t>(),
                0_u32,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(nix::errno::Errno::last())
        }
    }

    /// Review th-3vw2fw of cr-34pi1f: a signal through a handle from
    /// [`marked_handles`] does not reach a process that took its PID after
    /// its own process ended. The PID is passed on on purpose, in a PID
    /// namespace of the test's own (by `ns_last_pid`), so a signal by
    /// number would reach the successor.
    #[test]
    fn a_marked_handle_does_not_signal_the_process_that_took_its_pid() {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let mut child = Command::new("unshare")
            .args(["--map-root-user", "--pid", "--fork", "--mount-proc", "--"])
            .arg(exe)
            .args([
                "--exact",
                "sandbox::tests::a_marked_handle_in_a_pid_namespace",
                "--include-ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("unshare: {e}"));
        let end = Instant::now() + Duration::from_secs(60);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(text.contains("REUSE-OK"), "{}: {text}", out.status);
    }

    #[test]
    #[ignore = "run in a PID namespace of its own by a_marked_handle_does_not_signal_the_process_that_took_its_pid"]
    fn a_marked_handle_in_a_pid_namespace() {
        use std::io::Write as _;
        let mark = test_mark("pid-reuse");
        let mut first = Command::new("sleep")
            .arg("32.81")
            .env(TEST_MARK, &mark)
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("{e}"));
        let pid = i32::try_from(first.id()).unwrap_or_else(|e| panic!("{e}"));
        let found = marked_handles(&mark, &["sleep", "32.81"]);
        let pids: Vec<i32> = found.iter().map(|(p, _)| p.as_raw()).collect();
        assert_eq!(pids, [pid], "the marked sleep");
        let _ = first.kill();
        let _ = first.wait();
        // The next process takes the PID the first had.
        fs::OpenOptions::new()
            .append(true)
            .open("/proc/sys/kernel/ns_last_pid")
            .and_then(|mut f| f.write_all((pid - 1).to_string().as_bytes()))
            .unwrap_or_else(|e| panic!("ns_last_pid: {e}"));
        let mut next = Command::new("sleep")
            .arg("32.82")
            .stdin(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("{e}"));
        let reused = next.id() == first.id();
        let sent = signal_marked(&found[0], Signal::SIGKILL);
        std::thread::sleep(Duration::from_millis(100));
        let alive = matches!(next.try_wait(), Ok(None));
        let _ = next.kill();
        let _ = next.wait();
        assert!(
            reused,
            "the PID was not passed on: {pid} then {}",
            next.id()
        );
        assert!(alive, "the process that took PID {pid} was killed");
        assert_eq!(sent, Err(nix::errno::Errno::ESRCH));
        eprintln!("REUSE-OK");
    }

    /// How many of [`marked`] there are.
    fn running(mark: &str, args: &[&str]) -> usize {
        marked(mark, args).len()
    }

    /// Writes the shell script `body` to `path`, executable, by a child
    /// process (bn-dhm8): a descriptor this process opened for writing would
    /// be inherited by a fork in another test's thread until that child's
    /// exec, and running the script meanwhile fails with ETXTBSY.
    pub fn write_script(path: &Path, body: &str) {
        let made = Command::new("sh")
            .args([
                "-c",
                "printf '#!/bin/sh\\n%s\\n' \"$2\" > \"$1\" && chmod 755 \"$1\"",
                "sh",
            ])
            .arg(path)
            .arg(body)
            .status()
            .expect("sh");
        assert!(made.success(), "cannot write {}", path.display());
    }

    /// bn-dhm8: a script [`write_script`] wrote runs while other threads
    /// of this process fork without pause, children that live on for 10 ms
    /// as the suite's forked tests do. Run alone: those children hold every
    /// descriptor of the process they were forked from, other tests' pipes
    /// too, which would hold those tests' bounded runs.
    #[test]
    fn a_script_written_for_a_test_runs_while_other_threads_fork() {
        let out = crate::forked_tests::run_alone(
            "sandbox::tests::script_runs_while_forking_alone",
            Duration::from_secs(60),
        );
        assert!(out.contains("SCRIPTS-OK"), "{out}");
    }

    #[test]
    #[ignore = "run alone by a_script_written_for_a_test_runs_while_other_threads_fork"]
    fn script_runs_while_forking_alone() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let dir = std::env::temp_dir().join(format!("bn-dhm8-etxtbsy-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let forking = std::sync::Arc::new(AtomicBool::new(true));
        let forks: Vec<_> = (0..4)
            .map(|_| {
                let forking = std::sync::Arc::clone(&forking);
                // As the suite's forked tests do: a child that runs on for
                // a while holds every descriptor it was forked with.
                std::thread::spawn(move || {
                    let mut kids = std::collections::VecDeque::new();
                    while forking.load(Ordering::Relaxed) {
                        // SAFETY: the child only sleeps and exits.
                        match unsafe { libc::fork() } {
                            0 => unsafe {
                                libc::usleep(10_000);
                                libc::_exit(0);
                            },
                            pid if pid > 0 => kids.push_back(Pid::from_raw(pid)),
                            _ => {}
                        }
                        while let Some(k) = kids.front().copied() {
                            match waitpid(k, Some(nix::sys::wait::WaitPidFlag::WNOHANG)) {
                                Ok(nix::sys::wait::WaitStatus::StillAlive) => break,
                                _ => {
                                    kids.pop_front();
                                }
                            }
                        }
                    }
                    for k in kids {
                        let _ = waitpid(k, None);
                    }
                })
            })
            .collect();
        let mut busy = Vec::new();
        for i in 0..200 {
            let p = dir.join(format!("s{i}"));
            write_script(&p, "exit 0");
            match Command::new(&p).status() {
                Ok(s) => assert!(s.success(), "{s}"),
                Err(e) => busy.push(format!("{i}: {e}")),
            }
        }
        forking.store(false, Ordering::Relaxed);
        for f in forks {
            let _ = f.join();
        }
        let _ = fs::remove_dir_all(&dir);
        assert!(
            busy.is_empty(),
            "{} of 200 could not run: {busy:?}",
            busy.len()
        );
        eprintln!("SCRIPTS-OK");
    }

    /// Processes with the command lines a test looks for but not its mark,
    /// as another suite's would be (bn-dhm8): the test must neither count
    /// nor kill them. Killed when dropped.
    struct Decoys(Vec<std::process::Child>);

    impl Decoys {
        fn start(lines: &[&[&str]]) -> Self {
            Self(
                lines
                    .iter()
                    .map(|a| {
                        Command::new(a[0])
                            .args(&a[1..])
                            .env_remove(TEST_MARK)
                            .stdin(std::process::Stdio::null())
                            .spawn()
                            .expect("a decoy")
                    })
                    .collect(),
            )
        }

        /// Every decoy is still running: the test did not kill another's
        /// process.
        fn all_alive(&mut self) -> bool {
            self.0.iter_mut().all(|c| matches!(c.try_wait(), Ok(None)))
        }
    }

    impl Drop for Decoys {
        fn drop(&mut self) {
            for c in &mut self.0 {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    /// bn-1wqu: an `nft` that does not answer a listing of the table is
    /// killed with its group at the limit, and the error says so; one that
    /// answers is read whole, past the 64 KiB `run_bounded` keeps of other
    /// commands. Bounded by the test as well, so a regression fails it.
    #[test]
    fn an_nft_listing_that_does_not_answer_is_killed_at_its_limit() {
        let dir = std::env::temp_dir().join(format!("bn-1wqu-nft-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        let script = |name: &str, body: &str| {
            let p = dir.join(name);
            write_script(&p, body);
            p
        };
        let mark = test_mark("nft-listing");
        let mut decoys = Decoys::start(&[&["sleep", "32.91"]]);
        let hung = script(
            "hung",
            &format!("export {TEST_MARK}={mark}; exec sleep 32.91"),
        );
        let big = script("big", "head -c 200000 /dev/zero | tr '\\0' x");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let started = Instant::now();
            let e = list_table_within(&hung, Duration::from_millis(300));
            let took = started.elapsed();
            let _ = tx.send((e, took, list_table_within(&big, Duration::from_secs(5))));
        });
        let (e, took, big) = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("the listing was held for 10 s by an nft that hung"));
        let e = e.err().unwrap_or_default();
        assert!(
            e.contains("did not answer a listing of the table within 0.3 s and was killed"),
            "{e}"
        );
        assert!(took < Duration::from_secs(1), "{took:?}");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            running(&mark, &["sleep", "32.91"]),
            0,
            "the hung nft was left"
        );
        assert!(decoys.all_alive(), "another's sleep 32.91 was killed");
        assert_eq!(big.map(|s| s.len()), Ok(200_000));
        let _ = fs::remove_dir_all(&dir);
    }

    /// bn-1wqu: `reap_within` reaps a child that has ended, and leaves one
    /// that has not by the limit, saying what it was doing; it never waits
    /// longer than the limit.
    #[test]
    fn a_bounded_reap_reaps_what_ended_and_names_what_did_not() {
        let mut done = Command::new("true").spawn().expect("true");
        let pid = Pid::from_raw(i32::try_from(done.id()).expect("pid"));
        assert_eq!(reap_within(pid, Duration::from_secs(5)), Ok(()));
        // Reaped above: this wait finds nothing left (ECHILD).
        assert!(done.wait().is_err());
        let mut on = Command::new("sleep").arg("30.92").spawn().expect("sleep");
        let pid = Pid::from_raw(i32::try_from(on.id()).expect("pid"));
        let started = Instant::now();
        let e = reap_within(pid, Duration::from_millis(200))
            .err()
            .unwrap_or_default();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(
            e.starts_with(&format!(
                "PID {pid} had not ended 200 ms after SIGKILL: it is in state S"
            )),
            "{e}"
        );
        let _ = on.kill();
        let _ = on.wait();
    }

    /// bn-3cwg: a program other than nft that does not answer is killed at
    /// its limit and said in the error; one that answers is read whole.
    #[test]
    fn run_tool_bounds_a_program_and_reads_one_that_answers() {
        let mut hung = ToolCommand::new("sleep");
        hung.arg("30.71");
        let started = Instant::now();
        let e = run_tool(&hung, Duration::from_millis(300))
            .err()
            .unwrap_or_default();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert!(
            e.starts_with("did not finish in time and was killed"),
            "{e}"
        );
        let mut ok = ToolCommand::new("sh");
        ok.args(["-c", "echo out; echo err >&2; exit 3"]);
        let ran = run_tool(&ok, Duration::from_secs(5)).expect("ran");
        assert_eq!(ran.status.code(), Some(3));
        assert_eq!(ran.stdout, b"out\n");
        assert_eq!(ran.stderr_text(), "err");
    }

    /// bn-3cwg: a detached program's daemon (a session of its own, its
    /// streams on /dev/null) outlives it and is not killed; one that keeps
    /// the output open costs the limit, and its group is killed.
    #[test]
    fn run_tool_detached_leaves_a_daemon_and_bounds_a_held_pipe() {
        let dir = std::env::temp_dir().join(format!("bn3cwg-detach-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let pid_file = dir.join("daemon.pid");
        let mut daemon = ToolCommand::new("sh");
        daemon.args([
            "-c",
            "setsid sh -c 'echo $$ >\"$0\"; exec sleep 30.72' \"$0\" </dev/null >/dev/null 2>&1 & exit 0",
            pid_file.to_str().expect("path"),
        ]);
        let started = Instant::now();
        let ran = run_tool_detached(&daemon, Duration::from_secs(5)).expect("ran");
        assert!(ran.status.success());
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let end = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Some(p) = fs::read_to_string(&pid_file)
                .ok()
                .and_then(|t| t.trim().parse::<i32>().ok())
            {
                break Pid::from_raw(p);
            }
            assert!(Instant::now() < end, "the daemon did not start");
            std::thread::sleep(Duration::from_millis(10));
        };
        std::thread::sleep(Duration::from_millis(200));
        assert!(kill(pid, None).is_ok(), "the daemon was killed");
        let _ = kill(pid, Signal::SIGKILL);
        let mut held = ToolCommand::new("sh");
        held.args(["-c", "sleep 30.73 & exit 0"]);
        let started = Instant::now();
        let e = run_tool_detached(&held, Duration::from_millis(400))
            .err()
            .unwrap_or_default();
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "{:?}",
            started.elapsed()
        );
        assert!(
            e.starts_with("did not finish in time and was killed (it had exited, a descendant held its output); it was left running: outside its process group, PID "),
            "{e}"
        );
        // The holder, in this test's own group, is named, not signalled.
        if let Some(p) = e
            .split("PID ")
            .nth(1)
            .and_then(|t| t.split(' ').next())
            .and_then(|n| n.parse::<i32>().ok())
        {
            let _ = kill(Pid::from_raw(p), Signal::SIGKILL);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Review th-kdlqc2 of cr-3ry0rn: a leader still without its group when
    /// it is killed.
    #[test]
    fn a_leader_killed_before_it_made_its_group_is_killed_all_the_same() {
        // SAFETY: the child calls pause(2) and _exit(2) only.
        let pid = match unsafe { nix::unistd::fork() }.expect("fork") {
            nix::unistd::ForkResult::Child => unsafe {
                libc::pause();
                libc::_exit(0)
            },
            nix::unistd::ForkResult::Parent { child } => child,
        };
        // As nft's child stopped between its fork and its setpgid.
        kill(pid, Signal::SIGSTOP).expect("stop it");
        assert_eq!(
            nix::sys::signal::killpg(pid, None),
            Err(Errno::ESRCH),
            "it has no group of its own yet"
        );
        let left = kill_and_reap(pid, &[], true);
        // Whatever the outcome, it is not left behind.
        let _ = kill(pid, Signal::SIGKILL);
        let _ = reap_within(pid, REAP_WAIT);
        assert_eq!(left, Vec::<String>::new());
    }

    /// Review th-yo7ojv of cr-cicu15: with `group`, a member of the group
    /// that outlives the group's `SIGKILL` is named, not only the leader.
    /// The member here is this test's own child, unreaped until the end, so
    /// it outlives the kill as a zombie, as a member in uninterruptible
    /// sleep outlives it in `reap_at_launch`'s cleanup.
    #[test]
    fn what_is_left_of_a_killed_group_is_named() {
        let mut leader = Command::new("sleep")
            .arg("30.75")
            .process_group(0)
            .spawn()
            .expect("sleep");
        let pgid = i32::try_from(leader.id()).expect("pid");
        let mut member = Command::new("sleep")
            .arg("30.76")
            .process_group(pgid)
            .spawn()
            .expect("sleep");
        let started = Instant::now();
        let left = kill_and_reap(Pid::from_raw(pgid), &[], true);
        let took = started.elapsed();
        // Now reaped: the zombie goes. The leader was reaped above.
        let _ = member.wait();
        assert!(leader.try_wait().is_err(), "not reaped");
        assert!(
            left.len() == 1
                && left[0].starts_with(&format!("in its process group, PID {} ", member.id())),
            "{left:?}"
        );
        assert!(
            took >= REAP_WAIT && took < REAP_WAIT + Duration::from_secs(2),
            "{took:?}"
        );
    }

    /// A `left` line keeps the PID and the state whatever the length of
    /// what leads it: a long `PLAYPEN_NFT` path loses its middle, not the
    /// PID (review th-1fsrow of cr-1cf1an).
    #[test]
    fn a_left_line_keeps_the_pid_whatever_the_path() {
        let why = "PID 145 had not ended 2000 ms after SIGKILL: it is in uninterruptible sleep (state D, waiting in percpu_rwsem_wait), which no signal interrupts; it ends when that wait does";
        let short = left_line("the cut's nft (/usr/bin/nft): ", why);
        assert_eq!(short, format!("the cut's nft (/usr/bin/nft): {why}"));
        let path = format!(
            "/run/{}/nft",
            std::iter::repeat_n("a".repeat(250), 16)
                .collect::<Vec<_>>()
                .join("/")
        );
        let line = left_line(&format!("the cut's nft ({path}): "), why);
        assert_eq!(line.chars().count(), LEFT_LINE_MAX, "{line}");
        assert!(line.starts_with("the cut's nft (/run/aaa"), "{line}");
        assert!(line.ends_with(&format!("a/nft): {why}")), "{line}");
        assert_eq!(line.matches('…').count(), 1, "{line}");
        let lines = left_line("x\ny\r\u{1b}[2J: ", "PID 1\nleft\t\u{7f}");
        assert_eq!(lines, "x y  [2J: PID 1 left  ");
        let huge = "W".repeat(5000);
        let only = left_line("what: ", &huge);
        assert_eq!(only, "W".repeat(LEFT_LINE_MAX));
    }

    /// A process that exits but leaves a descendant holding its stderr does
    /// not block the bounded run, and the descendant is killed; one that
    /// does not end is killed with its group at the deadline; output is
    /// capped.
    /// bn-2u0e: a bounded run whose output has closed once it exits (every
    /// healthy nft) does not scan `/proc` for its group; one whose output a
    /// descendant in its group still holds does, and kills that one.
    #[test]
    fn a_bounded_run_scans_proc_only_while_its_output_is_held() {
        let scans = || GROUP_SCANS.with(std::cell::Cell::get);
        let before = scans();
        let ran = run_bounded(
            &ToolCommand::new("true"),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(ran.status.success());
        assert_eq!(scans(), before, "a run whose output closed scanned /proc");
        let mark = test_mark("scan-held");
        let mut held = ToolCommand::new("sh");
        held.env(TEST_MARK, &mark)
            .args(["-c", "sleep 32.74 & exit 0"]);
        let ran = run_bounded(&held, Instant::now() + Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(ran.status.success());
        assert!(scans() > before, "a run whose output was held did not scan");
        assert!(
            marked(&mark, &["sleep", "32.74"]).is_empty(),
            "the descendant holding the output outlived the run: {:?}",
            marked(&mark, &["sleep", "32.74"])
        );
    }

    #[test]
    fn a_bounded_run_neither_blocks_on_a_held_pipe_nor_leaves_its_group() {
        let mark = test_mark("held-pipe");
        let mut decoys = Decoys::start(&[
            &["sleep", "32.71"],
            &["sleep", "32.72"],
            &["sleep", "32.73"],
        ]);
        let started = Instant::now();
        let mut held = ToolCommand::new("sh");
        held.env(TEST_MARK, &mark)
            .args(["-c", "sleep 32.71 & echo refused >&2; exit 1"]);
        let ran = run_bounded(&held, Instant::now() + Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            started.elapsed() < Duration::from_millis(1000),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(ran.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&ran.stderr).trim(), "refused");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            running(&mark, &["sleep", "32.71"]),
            0,
            "the background sleep was left"
        );

        let started = Instant::now();
        let mut hung = ToolCommand::new("sh");
        hung.env(TEST_MARK, &mark)
            .args(["-c", "sleep 32.72 & exec sleep 32.73"]);
        let e = run_bounded(&hung, Instant::now() + Duration::from_millis(300))
            .err()
            .unwrap_or_default();
        assert!(e.contains("did not finish in time"), "{e}");
        assert!(
            started.elapsed() < Duration::from_millis(1000),
            "{:?}",
            started.elapsed()
        );
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            running(&mark, &["sleep", "32.72"]) + running(&mark, &["sleep", "32.73"]),
            0
        );
        assert!(decoys.all_alive(), "another's sleep was killed");

        let mut loud = ToolCommand::new("head");
        loud.args(["-c", "100000", "/dev/zero"]);
        let ran = run_bounded(&loud, Instant::now() + Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{e}"));
        // The stream is closed unread at CAPTURE_MAX, so head ends either
        // by writing its last byte first or by SIGPIPE; the order depends
        // on scheduling.
        assert!(
            ran.status.success()
                || std::os::unix::process::ExitStatusExt::signal(&ran.status)
                    == Some(libc::SIGPIPE),
            "{:?}",
            ran.status
        );
        assert_eq!(ran.stdout.len(), CAPTURE_MAX);
        assert!(ran.truncated);
    }

    /// bn-1sbp, review th-3p1b44 of cr-2tm4la: what P reads of I's end.
    /// A command name holding `) ` does not move the fields.
    #[test]
    fn init_state_reads_the_exit_flag_after_the_command_name() {
        let line = |comm: &str, state: char, flags: u64| {
            format!("7 ({comm}) {state} 1 7 7 0 -1 {flags} 0 0 0 0 0 0 0 0 20 0 1 0 99 0 0\n")
        };
        assert_eq!(
            InitState::of(&line("playpen", 'S', 0x40_0000)),
            InitState::Running
        );
        assert_eq!(
            InitState::of(&line("playpen", 'S', 0x40_0044)),
            InitState::Exiting
        );
        assert_eq!(
            InitState::of(&line("a) S 1 1 1 0 -1 4", 'D', 0x40_0000)),
            InitState::Running
        );
        assert_eq!(
            InitState::of(&line("playpen", 'Z', 0x40_0044)),
            InitState::Ended
        );
        assert_eq!(InitState::of("garbage"), InitState::Unknown);
    }

    /// Review th-3p1b44 of cr-2tm4la: once I's stat is open, P reads it
    /// with no new descriptor, so a full descriptor table does not stop
    /// the watch; and with no descriptor at all, a count that has started
    /// still reaches the bound. Run alone: it lowers the process's
    /// descriptor limit.
    #[test]
    fn the_init_watch_needs_no_new_descriptor() {
        let out = crate::forked_tests::run_alone(
            "sandbox::tests::init_watch_no_descriptor_alone",
            Duration::from_secs(30),
        );
        assert!(out.contains("WATCH-OK"), "{out}");
    }

    #[test]
    #[ignore = "run alone by the_init_watch_needs_no_new_descriptor"]
    fn init_watch_no_descriptor_alone() {
        let set = |cur: u64, max: u64| {
            let l = libc::rlimit {
                rlim_cur: cur,
                rlim_max: max,
            };
            // SAFETY: a plain rlimit, by reference.
            assert_eq!(
                unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const l) },
                0
            );
        };
        let mut child = std::process::Command::new("sleep")
            .arg("30.81")
            .spawn()
            .expect("sleep");
        let pid = Pid::from_raw(i32::try_from(child.id()).expect("pid"));
        let mut kept = InitEnd::default();
        // As P does: open at its first look, then check.
        assert_eq!(kept.open(pid, Instant::now()), Ok(()));
        assert_eq!(kept.check(pid, Instant::now()), Vec::<String>::new());
        assert!(kept.stat.is_some(), "the stat was not kept open");
        let mut bare = InitEnd::default();
        // The lowest free descriptor number: every number below it is in
        // use (an inherited table can have gaps below its highest), so a
        // limit of it leaves no number an open could take.
        let lowest = {
            let f = fs::File::open("/proc/self/stat").expect("open");
            u64::try_from(std::os::fd::AsRawFd::as_raw_fd(&f)).expect("fd")
        };
        let mut old = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: as above.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut old) },
            0
        );
        set(lowest, old.rlim_max);
        let full = fs::File::open("/proc/self/stat").err();
        let opened = InitEnd::default().open(pid, Instant::now());
        let kept_reads = kept.read(pid);
        let bare_reads = bare.read(pid);
        // A count that started goes on through failed readings.
        let start = Instant::now();
        bare.exiting_since = Some(start);
        let left = bare.check(pid, start + ZAP_WAIT);
        set(old.rlim_cur, old.rlim_max);
        let _ = child.kill();
        let _ = child.wait();
        assert!(full.is_some(), "the descriptor table was not full");
        let why = opened.expect_err("the watch opened with a full table");
        assert!(
            why.contains("cannot watch the run's first process"),
            "{why}"
        );
        assert!(why.contains("so the command is stopped"), "{why}");
        assert_eq!(kept_reads, InitState::Running);
        assert_eq!(bare_reads, InitState::Unknown);
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(
            left[0].contains("had not ended 5 s after it began to exit"),
            "{left:?}"
        );
        eprintln!("WATCH-OK {}", left[0]);
    }

    /// Review th-rng2tn of cr-2tm4la: a watch that cannot be opened is an
    /// error the first time, never again, and I already gone is not one.
    #[test]
    fn the_init_watch_open_fails_once_and_a_gone_init_is_not_a_failure() {
        let mut w = InitEnd::default();
        assert_eq!(w.open(Pid::from_raw(i32::MAX), Instant::now()), Ok(()));
        assert!(w.stat.is_none());
        assert_eq!(
            w.open(
                Pid::from_raw(std::process::id().cast_signed()),
                Instant::now()
            ),
            Ok(())
        );
        assert!(w.stat.is_none(), "a second open was tried");
        let mut w = InitEnd::default();
        assert_eq!(
            w.open(
                Pid::from_raw(std::process::id().cast_signed()),
                Instant::now()
            ),
            Ok(())
        );
        assert!(w.stat.is_some());
    }

    /// Review th-12fpil of cr-2tm4la: the hook's delay is at most
    /// `ZAP_WAIT`, so it cannot defer P's watch, and its bound, for ever.
    #[test]
    fn the_refuse_init_watch_delay_is_bounded() {
        assert_eq!(refuse_init_watch_delay("1500"), Duration::from_millis(1500));
        assert_eq!(refuse_init_watch_delay("1"), Duration::from_millis(1));
        assert_eq!(refuse_init_watch_delay("yes"), Duration::ZERO);
        assert_eq!(refuse_init_watch_delay("18446744073709551615"), ZAP_WAIT);
        assert_eq!(refuse_init_watch_delay("5001"), ZAP_WAIT);
    }

    /// Round 3 of review th-rng2tn: after a failed open, with every reading
    /// failing, I is taken as held once `GRACE` and `ZAP_WAIT` have passed, and
    /// not before; a reading of its end still ends the watch.
    #[test]
    fn a_failed_watch_is_bounded_whatever_the_readings_say() {
        let mut child = std::process::Command::new("sleep")
            .arg("30.82")
            .spawn()
            .expect("sleep");
        let init = Pid::from_raw(i32::try_from(child.id()).expect("pid"));
        let at = Instant::now();
        let failed = |at| InitEnd {
            tried: true,
            failed_at: Some(at),
            refused: true,
            ..InitEnd::default()
        };
        let mut w = failed(at);
        assert_eq!(w.due(), Some(at + GRACE + ZAP_WAIT));
        assert_eq!(
            w.check(
                init,
                at + GRACE + ZAP_WAIT.saturating_sub(Duration::from_millis(1))
            ),
            Vec::<String>::new()
        );
        let left = w.check(init, at + GRACE + ZAP_WAIT);
        let _ = child.kill();
        let _ = child.wait();
        assert!(w.stuck, "{left:?}");
        assert_eq!(left.len(), 1, "{left:?}");
        assert!(
            left[0].contains("had not ended 8 s after it was stopped"),
            "{left:?}"
        );
        assert_eq!(w.due(), None);
        // A run whose first process has ended: nothing is left.
        let mut gone = failed(at);
        gone.refused = false;
        assert_eq!(
            gone.check(Pid::from_raw(i32::MAX), at + GRACE + ZAP_WAIT),
            Vec::<String>::new()
        );
        assert!(!gone.stuck);
    }

    /// A child whose main thread exits 50 ms after it starts and whose
    /// other thread sleeps 30 s. For a test run alone.
    fn child_without_its_main_thread() -> i32 {
        // SAFETY: the child makes system calls only: a thread, and the end
        // of its main thread.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // Raw: std's thread spawn may take a lock another thread held
            // at the fork.
            extern "C" fn sleeper(_: *mut libc::c_void) -> *mut libc::c_void {
                // SAFETY: a plain sleep.
                unsafe { libc::sleep(30) };
                std::ptr::null_mut()
            }
            // SAFETY: a new thread running `sleeper`, then the main thread
            // ends alone.
            unsafe {
                let mut t: libc::pthread_t = 0;
                if libc::pthread_create(&raw mut t, std::ptr::null(), sleeper, std::ptr::null_mut())
                    != 0
                {
                    libc::_exit(1);
                }
                libc::usleep(50_000);
                // The `exit` system call ends this thread alone, as
                // `pthread_exit` of a main thread does.
                libc::syscall(libc::SYS_exit, 0);
                libc::_exit(2);
            }
        }
        pid
    }

    /// A child that sleeps until it is killed.
    fn sleeping_child() -> i32 {
        // SAFETY: the child calls pause(2) and _exit(2) only.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // SAFETY: as above.
            unsafe {
                libc::pause();
                libc::_exit(0);
            }
        }
        pid
    }

    /// Waits, at most 10 s, until `/proc` gives the process `pid` the state
    /// `want`.
    fn until_state(pid: i32, want: char) {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            let stat = fs::read_to_string(format!("/proc/{pid}/stat")).expect("stat");
            if stat.contains(&format!(") {want} ")) {
                return;
            }
            assert!(Instant::now() < end, "PID {pid} is not in {want}: {stat}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// As PID 1: a group with a member that has ended and `survivor`, which
    /// stands for what `SIGKILL` does not end. The first is reaped and the
    /// second named, as `says`, and left; `ended_first`: the first has the
    /// lower PID, so is looked at first.
    fn a_survivor_beside_an_ended_member(survivor: fn() -> i32, says: &str, ended_first: bool) {
        let mut leader = Command::new("sleep")
            .arg("32.80")
            .process_group(0)
            .spawn()
            .expect("sleep");
        let led = Pid::from_raw(i32::try_from(leader.id()).expect("pid"));
        let ended = || {
            // SAFETY: the child calls setpgid(2) and _exit(2) only.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork");
            if pid == 0 {
                // SAFETY: as above.
                unsafe { libc::_exit(libc::setpgid(0, led.as_raw())) };
            }
            pid
        };
        let (gone, member) = if ended_first {
            let gone = ended();
            (gone, survivor())
        } else {
            let member = survivor();
            (ended(), member)
        };
        assert_eq!(gone < member, ended_first, "PIDs {gone} and {member}");
        // The survivor runs no program, so this can put it in the group.
        nix::unistd::setpgid(Pid::from_raw(member), led).expect("join the group");
        until_state(gone, 'Z');
        until_state(
            member,
            if says.contains("main thread") {
                'Z'
            } else {
                'S'
            },
        );
        let mut both = [Pid::from_raw(gone), Pid::from_raw(member)];
        both.sort_unstable();
        assert_eq!(group_members(led), both, "the group");

        let left = group_left(led, Instant::now() + Duration::from_millis(100));
        assert!(
            left.len() == 1
                && left[0].starts_with(&format!("in its process group, PID {member} "))
                && left[0].contains(says),
            "ended first: {ended_first}: {left:?}"
        );
        assert_eq!(
            waitpid(Pid::from_raw(gone), Some(WaitPidFlag::WNOHANG)),
            Err(Errno::ECHILD),
            "the ended member was not reaped"
        );
        let _ = kill(led, Signal::SIGKILL);
        let _ = leader.wait();
        let member = Pid::from_raw(member);
        let _ = kill(member, Signal::SIGKILL);
        assert_eq!(
            waitpid(member, None),
            Ok(WaitStatus::Signaled(member, Signal::SIGKILL, false)),
            "the survivor was reaped"
        );
    }

    /// bn-2rw2: as PID 1, the runner reaps a group member it adopted, so a
    /// killed helper is neither waited for nor named; it takes no other
    /// child's status; and what still lives is named and not reaped.
    #[test]
    fn as_pid_1_the_runner_reaps_the_members_it_adopted_and_no_other() {
        let out = crate::forked_tests::run_alone_under(
            &["unshare", "-Urpf", "--mount-proc", "--kill-child"],
            "sandbox::tests::pid_1_reaps_adopted_members_alone",
            Duration::from_secs(30),
        );
        assert!(out.contains("PID1-OK"), "{out}");
    }

    #[test]
    #[ignore = "run alone by as_pid_1_the_runner_reaps_the_members_it_adopted_and_no_other"]
    fn pid_1_reaps_adopted_members_alone() {
        assert_eq!(std::process::id(), 1, "the case tests nothing");
        // Another child, ended and not yet waited for.
        let mut other = Command::new("sh")
            .args(["-c", "exit 7"])
            .spawn()
            .expect("sh");
        until_state(i32::try_from(other.id()).expect("pid"), 'Z');

        let started = Instant::now();
        let mut held = ToolCommand::new("sh");
        held.args(["-c", "sleep 32.78 & echo refused >&2; exit 1"]);
        let ran = run_bounded(&held, Instant::now() + Duration::from_secs(10));
        let took = started.elapsed();
        assert_eq!(
            other.wait().map(|s| s.code()).map_err(|e| e.to_string()),
            Ok(Some(7)),
            "another child's status was taken"
        );
        let ran = ran.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ran.status.code(), Some(1));
        assert_eq!(String::from_utf8_lossy(&ran.stderr).trim(), "refused");
        assert_eq!(take_left_running(), Vec::<String>::new(), "named as left");
        assert!(
            !LEFT_ANY.load(std::sync::atomic::Ordering::Relaxed),
            "LEFT_ANY was set"
        );
        assert!(took < Duration::from_secs(1), "{took:?}");

        for (survivor, says) in [
            (sleeping_child as fn() -> i32, "it is in state S"),
            (
                child_without_its_main_thread,
                "its main thread has exited; its thread ",
            ),
        ] {
            for ended_first in [true, false] {
                a_survivor_beside_an_ended_member(survivor, says, ended_first);
            }
        }
        eprintln!("PID1-OK");
    }

    /// Review th-padv33 of cr-2tm4la: for a process whose main thread has
    /// exited while another thread lives, [`stuck`] says what that thread
    /// does, not only that the leader is a zombie. Run alone, so that the
    /// forked child can make a thread.
    #[test]
    fn a_stuck_process_whose_main_thread_exited_names_its_live_thread() {
        let out = crate::forked_tests::run_alone(
            "sandbox::tests::stuck_main_thread_exited_alone",
            Duration::from_secs(30),
        );
        assert!(out.contains("STUCK-OK"), "{out}");
    }

    #[test]
    #[ignore = "run alone by a_stuck_process_whose_main_thread_exited_names_its_live_thread"]
    fn stuck_main_thread_exited_alone() {
        let pid = child_without_its_main_thread();
        let p = Pid::from_raw(pid);
        let worker = || -> Option<String> {
            fs::read_dir(format!("/proc/{pid}/task"))
                .ok()?
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|t| *t != pid.to_string())
        };
        let end = Instant::now() + Duration::from_secs(5);
        let mut said = String::new();
        let mut tid = None;
        while Instant::now() < end {
            said = stuck(p, Duration::from_millis(1));
            tid = worker();
            if said.contains("main thread has exited") {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = nix::sys::signal::kill(p, Signal::SIGKILL);
        let _ = waitpid(p, None);
        let tid = tid.unwrap_or_else(|| panic!("no worker thread listed; stuck said {said:?}"));
        let want = format!("its main thread has exited; its thread {tid} is in state S");
        assert!(said.contains(&want), "{want:?} not in {said:?}");
        eprintln!("STUCK-OK {said}");
    }

    /// One at a time: the tests that read what [`run_bounded`] left share
    /// [`LEFT_RUNNING`] and [`LEFT_ANY`].
    static LEFT_TESTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Review th-3j3al0 of cr-1m4dwt: a descendant that has left the
    /// process group (so the group's `SIGKILL` does not reach it) and still
    /// holds the output once the process has exited is named, by PID, as
    /// left running, and from then on no listing is started. The run itself
    /// is not failed by it (its output is what nft printed), and it costs at
    /// most [`REAP_WAIT`] more.
    #[test]
    fn a_bounded_run_names_a_descendant_outside_its_group_that_holds_its_output() {
        let _one = LEFT_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let started = Instant::now();
        let mark = test_mark("setsid-held");
        let mut decoys = Decoys::start(&[&["sleep", "32.75"]]);
        let mut held = ToolCommand::new("sh");
        held.env(TEST_MARK, &mark)
            .args(["-c", "setsid sleep 32.75 & echo listed"]);
        let ran = run_bounded(&held, Instant::now() + Duration::from_secs(10))
            .unwrap_or_else(|e| panic!("{e}"));
        let took = started.elapsed();
        let left = take_left_running();
        let flagged = LEFT_ANY.swap(false, std::sync::atomic::Ordering::Relaxed);
        let found = marked_handles(&mark, &["sleep", "32.75"]);
        for handle in &found {
            let _ = signal_marked(handle, Signal::SIGKILL);
        }
        let pids: Vec<Pid> = found.iter().map(|(p, _)| *p).collect();
        assert!(decoys.all_alive(), "another's sleep 32.75 was killed");
        assert_eq!(String::from_utf8_lossy(&ran.stdout).trim(), "listed");
        assert_eq!(pids.len(), 1, "the setsid sleep: {pids:?}");
        let want = format!(
            "outside its process group, PID {} still held its output 2000 ms after it exited",
            pids[0]
        );
        assert_eq!(left, vec![want], "what was said left");
        assert!(flagged, "LEFT_ANY was not set");
        assert!(
            took >= REAP_WAIT && took < REAP_WAIT + Duration::from_millis(1000),
            "{took:?}"
        );
    }

    /// Review th-uqo8m7 of cr-1m4dwt: at the deadline too, a descendant
    /// outside the process group that holds the output is named as left
    /// running, and no listing is started after it.
    #[test]
    fn a_bounded_run_past_its_deadline_names_a_descendant_outside_its_group() {
        let _one = LEFT_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mark = test_mark("setsid-deadline");
        let mut decoys = Decoys::start(&[&["sleep", "32.76"]]);
        let mut hung = ToolCommand::new("sh");
        hung.env(TEST_MARK, &mark)
            .args(["-c", "setsid sleep 32.76 & exec sleep 32.77"]);
        let e = run_bounded(&hung, Instant::now() + Duration::from_millis(300))
            .err()
            .unwrap_or_default();
        let left = take_left_running();
        let flagged = LEFT_ANY.swap(false, std::sync::atomic::Ordering::Relaxed);
        let found = marked_handles(&mark, &["sleep", "32.76"]);
        for handle in &found {
            let _ = signal_marked(handle, Signal::SIGKILL);
        }
        let pids: Vec<Pid> = found.iter().map(|(p, _)| *p).collect();
        assert!(decoys.all_alive(), "another's sleep 32.76 was killed");
        assert_eq!(pids.len(), 1, "the setsid sleep: {pids:?}");
        let want = format!(
            "outside its process group, PID {} still held its output when the group was killed",
            pids[0]
        );
        assert!(e.contains("did not finish in time"), "{e}");
        assert!(e.contains(&want), "{want:?} not in {e:?}");
        assert_eq!(left, vec![want], "what was said left");
        assert!(flagged, "LEFT_ANY was not set");
    }

    /// th-17rvvk: a process that writes without end, as fast as it is read,
    /// on stdout or on stderr, does not hold the bounded run: the stream is
    /// closed at 64 KiB (the writer then dies of SIGPIPE), and one that
    /// lives on after that is killed with its group at the deadline (300
    /// ms). Bounds: each call returns within 1 s; the test itself gives up
    /// after 10 s, so a regression fails it instead of hanging the suite.
    #[test]
    fn a_bounded_run_is_not_held_by_a_process_that_floods_its_output() {
        let mark = test_mark("flood");
        let mut decoys = Decoys::start(&[&["sleep", "32.84"]]);
        let flood_mark = mark.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let flood = |args: &[&str]| {
                let mut cmd = ToolCommand::new("sh");
                cmd.env(TEST_MARK, &flood_mark)
                    .args(["-c", &args.join(" ")]);
                let started = Instant::now();
                let ran = run_bounded(&cmd, Instant::now() + Duration::from_millis(300));
                (ran, started.elapsed())
            };
            let dd = "dd if=/dev/zero bs=65536 status=none";
            let out = flood(&["exec", dd, "count=999999931"]);
            let err = flood(&["exec", dd, "count=999999932", ">&2"]);
            let on = flood(&["trap '' PIPE;", dd, "count=999999933;", "exec sleep 32.84"]);
            let _ = tx.send((out, err, on));
        });
        let (out, err, on) = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("run_bounded was held for 10 s by a flood"));
        for (name, (ran, took), stream) in [("stdout", out, 0), ("stderr", err, 1)] {
            assert!(took < Duration::from_secs(1), "{name}: {took:?}");
            let ran = ran.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(!ran.status.success(), "{name}: {}", ran.status);
            let got = if stream == 0 {
                &ran.stdout
            } else {
                &ran.stderr
            };
            assert_eq!(got.len(), CAPTURE_MAX, "{name}");
            assert!(ran.truncated, "{name}");
            // What a message carries of it is short and printable.
            let text = ran.stderr_text();
            assert!(text.len() < 8192, "{name}: {} bytes", text.len());
            assert!(!text.contains('\0'), "{name}");
            assert!(
                text.ends_with("[output truncated at 64 KiB]"),
                "{name}: {text}"
            );
        }
        let (ran, took) = on;
        assert!(took < Duration::from_secs(1), "{took:?}");
        let e = ran.err().unwrap_or_default();
        assert!(e.contains("did not finish in time"), "{e}");
        std::thread::sleep(Duration::from_millis(100));
        for args in [
            [
                "dd",
                "if=/dev/zero",
                "bs=65536",
                "status=none",
                "count=999999931",
            ],
            [
                "dd",
                "if=/dev/zero",
                "bs=65536",
                "status=none",
                "count=999999932",
            ],
            [
                "dd",
                "if=/dev/zero",
                "bs=65536",
                "status=none",
                "count=999999933",
            ],
        ] {
            assert_eq!(running(&mark, &args), 0, "{args:?} left");
        }
        assert_eq!(running(&mark, &["sleep", "32.84"]), 0, "sleep left");
        assert!(decoys.all_alive(), "another's sleep 32.84 was killed");
    }
}
