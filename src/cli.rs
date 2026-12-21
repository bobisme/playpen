//! Command-line interface.

pub(crate) mod discovery;
mod event_pipe;
mod hostile;
mod policy_test;
mod preview;
mod resolve;
use event_pipe::EventPipe;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use discovery::Format;
use time::OffsetDateTime;

use crate::approval::{Approval, EndsAt, parse_allow, parse_literal_addr};
use crate::capture::Capture;
use crate::pass::{
    self, FromPass, MIN_RECHECK_INTERVAL, NamedDestination, PassHosts, RECHECK_INTERVAL,
};
use crate::report::{Outcome, PassReport, Report, StartupEvidence, text_summary};
use crate::report_file::ReportFile;
use crate::resolver::{HostEntry, check_hosts, parse_host};
use crate::ruleset::Instrumentation;
use crate::sandbox::{self, CommandStatus, Events, Plan, RunError};
use crate::sockets;
use crate::tripwire::{self, OnDrop, OnDropReport};

/// Why `--pass` and `--allow` cannot be combined.
const PASS_AND_ALLOW: &str = "--pass and --allow cannot be combined: the pass lists every destination its owner approved in writing, and an --allow beside it would add a destination the owner did not approve. Add the destination to the pass (with the owner's written approval), or use --only LABEL to narrow the pass";

/// Exit status when playpen refuses by policy.
pub const EXIT_REFUSED: i32 = 2;
/// Exit status for any other playpen error.
pub const EXIT_ERROR: i32 = 1;

/// Run a command with its network egress limited to approved literal addresses.
#[derive(Debug, Parser)]
#[command(name = "playpen", version, about, disable_help_subcommand = true, after_help = discovery::ROOT)]
struct Cli {
    /// Output format. Defaults to FORMAT, then pretty on a terminal or text in a pipe.
    #[arg(long, global = true, value_enum)]
    format: Option<Format>,
    #[arg(long, global = true, hide = true, conflicts_with = "format")]
    json: bool,
    /// Disable color in CLI output.
    #[arg(long, global = true)]
    no_color: bool,
    #[command(subcommand)]
    command: Option<Cmd>,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Test expected packet decisions without loading a firewall.
    #[command(display_order = 5, after_help = discovery::POLICY)]
    PolicyTest(policy_test::PolicyTestArgs),
    /// Compare two full reports without executing either command.
    #[command(display_order = 6, after_help = discovery::COMPARE)]
    Compare { before: PathBuf, after: PathBuf },
    /// Print the --allow and --host options for what host names resolve to now.
    #[command(display_order = 8, after_help = discovery::RESOLVE)]
    Resolve(resolve::ResolveArgs),
    /// Print the narrowest --allow and --host options for what one run contacted.
    #[command(display_order = 7, after_help = discovery::SUGGEST)]
    Suggest {
        /// A full private report of a run with --report-contacts.
        report: PathBuf,
    },
    /// Run COMMAND with egress limited to a pass's destinations or the --allow ones.
    #[command(display_order = 3, after_help = discovery::RUN)]
    Run(RunArgs),
    /// Preview the validated run without starting helpers or writing a report.
    #[command(display_order = 2, after_help = discovery::PLAN)]
    Plan(RunArgs),
    /// Print the nftables ruleset that would be loaded; sends and creates nothing.
    #[command(display_order = 4, after_help = discovery::RULES)]
    Rules {
        /// Approved destination: ADDR:PORT/PROTO, ADDR:FROM-TO/PROTO or NET/PREFIX:PORTS/PROTO.
        #[arg(long = "allow", value_name = "SPEC")]
        allow: Vec<String>,
        /// Take the destinations from this hallpass pass instead of --allow.
        #[arg(long, value_name = "FILE")]
        pass: Option<PathBuf>,
        /// With --pass: only the destination with this label. Repeatable.
        #[arg(long = "only", value_name = "LABEL")]
        only: Vec<String>,
        /// With --pass: accepted as by run. Host names change no rule, so the
        /// output is the same.
        #[arg(long, requires = "pass")]
        pass_hosts: bool,
        /// When the approval ends (RFC 3339 with offset), as with run: adds the
        /// rule that refuses all but loopback from then. With --pass it can only
        /// be earlier than the pass's window end.
        #[arg(long, value_name = "RFC3339")]
        until: Option<String>,
        /// The ruleset run loads with --report-contacts: each grant goes to a
        /// chain that records its destination, then accepts.
        #[arg(long)]
        report_contacts: bool,
        /// As with run: the first refused packet closes all egress, and is
        /// dropped instead of rejected. cut and stop load the same ruleset.
        #[arg(long, value_enum, value_name = "ACTION")]
        on_drop: Option<OnDrop>,
    },
    /// Check that this machine can run playpen, and say exactly what is missing.
    #[command(display_order = 1, after_help = discovery::DOCTOR)]
    Doctor {
        /// Capability to demonstrate (offline avoids the pasta dependency).
        #[arg(long, value_enum, default_value = "egress")]
        mode: crate::doctor::Mode,
    },
    /// Run native sandbox qualification scenarios and report what executed.
    #[command(display_order = 9, after_help = discovery::QUALIFY)]
    Qualify {
        /// List scenario IDs and prerequisites, or a profile's rows, without executing any probes or tests.
        #[arg(long, conflicts_with_all = ["source", "required", "bones", "tests"])]
        list: bool,
        /// Explicit trusted source tree for integration-test scenarios and profile rows.
        #[arg(long, value_name = "PATH")]
        source: Option<PathBuf>,
        /// A scenario that this qualification job requires to execute.
        #[arg(long = "require", value_name = "SCENARIO")]
        required: Vec<String>,
        /// Run every required row of a profile against this executable instead of the scenarios.
        #[arg(long, value_enum, value_name = "PROFILE", conflicts_with = "required")]
        profile: Option<crate::qualification::Profile>,
        /// The Bones checkout the profile's workload row builds and tests (an input outside the source).
        #[arg(long, value_name = "PATH", requires = "profile")]
        bones: Option<PathBuf>,
        /// With --profile observed-native: a directory of root's holding the prebuilt `observed_qualify` suite.
        #[arg(long, value_name = "DIR", requires = "profile")]
        tests: Option<PathBuf>,
        /// With --profile observed-native, as root: put the host back as an
        /// interrupted qualification found it, from its pending-restore
        /// record, and remove the record once nothing qualify changed
        /// differs; a service that then does not start is reported (exit 1)
        /// and does not keep the record.
        #[arg(long, requires = "profile", conflicts_with_all = ["list", "source", "bones", "tests"])]
        restore: bool,
    },
    /// Show usage, examples and the suggested workflow for a public command.
    #[command(display_order = 10, after_help = discovery::HELP)]
    Help { command: Option<String> },
    /// Print the installed Playpen version.
    #[command(display_order = 11, after_help = discovery::VERSION)]
    Version,
    /// Remove what killed --profile native runs left under the cache,
    /// from inside their ID mapping. Runs still alive are not touched.
    #[command(display_order = 12, after_help = discovery::CLEANUP)]
    Cleanup {
        /// Say nothing when nothing was left (as each native run starts).
        #[arg(long)]
        quiet: bool,
    },
    /// The hostile backend's preview (plan §11.1); not public yet.
    #[command(hide = true)]
    Hostile {
        #[command(subcommand)]
        what: HostileCmd,
    },
    /// The installed observer service (plan 14.17); not public yet.
    #[command(hide = true)]
    Observer {
        #[command(subcommand)]
        what: ObserverCmd,
    },
    /// Checks run inside the sandbox by doctor and the tests.
    #[command(hide = true)]
    Probe {
        #[command(subcommand)]
        what: ProbeCmd,
    },
}

#[derive(Debug, Subcommand)]
enum HostileCmd {
    /// Download the pinned Firecracker release over HTTPS, check it against
    /// the SHA-256 compiled into playpen and its SHA256SUMS, and cache its
    /// firecracker binary where only you can write.
    Fetch {
        /// Check and install this tarball of the release instead of
        /// downloading it (offline use).
        #[arg(long, value_name = "FILE")]
        tarball: Option<PathBuf>,
    },
    /// Check the guest kernel (vmlinux) and root image (rootfs.ext4) in DIR,
    /// or downloaded with --download, against the SHA-256s and sizes
    /// compiled into playpen, and install them in the guest directory of
    /// playpen's cache, where a hostile run takes them. DIR is what
    /// packaging/guest/build-guest.sh build wrote (OUT). Nothing is
    /// installed unless both match.
    InstallGuest {
        /// The directory that holds vmlinux and rootfs.ext4.
        #[arg(value_name = "DIR", required_unless_present = "download")]
        from: Option<PathBuf>,
        /// Download the two images over HTTPS from this playpen's release
        /// (github.com/bobisme/playpen/releases/download/vVERSION), then
        /// check and install them as from a DIR.
        #[arg(long, conflicts_with = "from")]
        download: bool,
        /// With --download: the HTTPS URL that ends before /vmlinux and
        /// /rootfs.ext4, in place of this playpen's release (a mirror). The
        /// pins decide what is installed, not the host.
        #[arg(
            long,
            value_name = "URL",
            requires = "download",
            conflicts_with = "from"
        )]
        url: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ObserverCmd {
    /// Run the observer service: start as root, load and pin the sensor,
    /// make the service tree, drop to the service UID with no capability,
    /// and collect until SIGTERM.
    Serve {
        /// The service's configuration.
        #[arg(long, value_name = "FILE", default_value = crate::observer::service::CONFIG)]
        config: PathBuf,
    },
    /// Install the observer service, or upgrade it, as root, from the
    /// installed binary /usr/local/bin/playpen: the systemd unit, its user
    /// (systemd-sysusers), its tree (systemd-tmpfiles) and its
    /// configuration, then start it. When it runs already, it restarts once
    /// every run it admitted has ended, with a new epoch.
    Install {
        /// A user whose runs the service observes (a name or UID); repeat
        /// for each.
        #[arg(long = "operator", value_name = "USER", required = true)]
        operators: Vec<String>,
        /// The journals, the probe's journal and the verdicts: on a durable
        /// local filesystem.
        #[arg(long, value_name = "DIR", default_value = crate::observer::install::STATE_DIR)]
        state_dir: PathBuf,
        /// The status logs: on another durable local filesystem than the
        /// state directory.
        #[arg(long, value_name = "DIR", default_value = crate::observer::install::STATUS_DIR)]
        status_dir: PathBuf,
    },
    /// Uninstall the observer service, as root: refused while a run is
    /// open; otherwise stops and disables it and removes its unit, files,
    /// pins, sockets and configuration. Keeps the journals, verdicts and
    /// status logs, and the user that owns them.
    Uninstall {
        /// Remove the state and status directories too.
        #[arg(long)]
        purge: bool,
    },
    /// Say whether an observed-native qualification did not finish and
    /// left its pending-restore record (as root): exit 0 with none, 1 with
    /// one, which names the command that puts the host back, 2 when it
    /// cannot be read.
    Status,
    /// Remove the sensor's pins a stopped service left (the unit's
    /// `ExecStopPost`); refused while a service runs.
    #[command(hide = true)]
    Unpin,
}

#[derive(Debug, Subcommand)]
enum ProbeCmd {
    /// Serve the private HTTP fixture passed on standard input.
    HttpFixture,
    /// Start listeners, then try to reach targets.
    Reach {
        #[arg(long = "serve")]
        serve: Vec<String>,
        #[arg(long = "try")]
        tries: Vec<String>,
    },
    /// Try everything the command must not be able to do.
    Privs {
        #[arg(long, default_value = "nft")]
        nft: String,
    },
    /// Resolve a name with the system resolver.
    Resolve { name: String },
    /// Send one DNS message, given in hex, to the stub at 127.0.0.1 port
    /// 53 and describe the reply.
    Dns {
        #[arg(long)]
        tcp: bool,
        message: String,
    },
    /// Listen on Unix sockets, then connect to Unix sockets (@NAME:
    /// abstract) and close at once.
    Unix {
        #[arg(long = "listen")]
        listen: Vec<String>,
        #[arg(long = "try")]
        tries: Vec<String>,
    },
    /// Send one datagram by address to a Unix datagram socket.
    UnixSend { path: String },
    /// Rename and hard-link a file, and rename a directory, into another
    /// directory below DIR (default: the temporary directory).
    Reparent { dir: Option<PathBuf> },
    /// Take a descriptor passed over the Unix socket at PATH and send a
    /// datagram to ADDR:PORT through it.
    UnixRecvFd { path: String, to: String },
    /// Try to point the socket on standard output at TARGET instead;
    /// the result goes to standard error.
    StdoutReconnect { target: String },
    /// List the open file descriptors.
    Fds,
    /// Try the system calls and socket families the native profile's
    /// filter decides on; one JSON line each (bn-7vr).
    Syscalls,
    /// List interfaces visible in this network namespace.
    Interfaces,
    /// Whether this kernel ID-maps an overlay mounted in a user namespace
    /// (--workspace-overlay with a subordinate ID asks it before a run).
    OverlayIdmap,
    /// Read this network namespace's VSOCK mode, create an `AF_VSOCK` socket
    /// and, with --try PORT, connect it to CID 1 at PORT.
    Vsock {
        #[arg(long = "try", value_name = "PORT")]
        port: Option<u32>,
    },
    /// Try TIOCSTI on standard input and opening /dev/tty.
    Tty,
    /// Count deliveries of SIGUSR1 until SIGTERM.
    Signals,
    /// Listen on ADDR:PORT/tcp (or /udp) for MS milliseconds; print the
    /// connections (or datagrams, with the wall-clock time).
    Listen {
        target: String,
        #[arg(long, default_value_t = 5000)]
        ms: u64,
    },
    /// Send a numbered datagram to ADDR:PORT/udp every MS milliseconds
    /// until killed; print each result with the wall-clock time.
    Send {
        target: String,
        #[arg(long, default_value_t = 50)]
        every_ms: u64,
    },
}

#[derive(Debug, clap::Args)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent command-line switches"
)]
struct RunArgs {
    /// Load a Hallpass approval. Stop on expiry, revocation, or withdrawal of a selected grant.
    /// Cannot be combined with --allow.
    #[arg(help_heading = "Network policy", long, value_name = "FILE")]
    pass: Option<PathBuf>,
    /// With --pass: use only the destination with this label. Repeatable.
    #[arg(help_heading = "Network policy", long = "only", value_name = "LABEL")]
    only: Vec<String>,
    /// Approved destination: ADDR:PORT/PROTO, ADDR:FROM-TO/PROTO or
    /// NET/PREFIX:PORTS/PROTO; IPv6 in brackets. Repeatable.
    #[arg(help_heading = "Network policy", long = "allow", value_name = "SPEC")]
    allow: Vec<String>,
    /// Make NAME resolve to ADDR inside the sandbox (ADDR must be approved). Repeatable.
    #[arg(
        help_heading = "Network policy",
        long = "host",
        value_name = "NAME=ADDR"
    )]
    host: Vec<String>,
    /// With --pass: make the hostname of each selected single-address destination
    /// resolve to its address inside the sandbox. Looks nothing up, grants nothing;
    /// --host for the same name wins.
    #[arg(help_heading = "Network policy", long, requires = "pass")]
    pass_hosts: bool,
    /// With --pass: leave the pass's directory writable by the command. By
    /// default it is read-only inside (hidden if it holds only the pass), and
    /// a pass in or above the working directory is refused. With this, an edit
    /// that saves a new pass lets the command put back an unrevoked one.
    #[arg(help_heading = "Network policy", long, requires = "pass")]
    pass_dir_writable: bool,
    /// With --pass: serve the pass to the command over one Unix socket, path in
    /// `PLAYPEN_PASS_BROKER` (protocol pass-broker-v1). playpen reads the pass and
    /// records the command's spends in its ledger and the hallpass witness; the
    /// command gets no write access to the pass, ledger, witness or state directory,
    /// which is hidden.
    #[arg(
        help_heading = "Network policy",
        long,
        requires = "pass",
        conflicts_with = "pass_dir_writable"
    )]
    pass_broker: bool,
    /// When the approval ends (RFC 3339 with offset); the command is stopped
    /// then. With --pass it can only be earlier than the pass's window end.
    #[arg(help_heading = "Network policy", long, value_name = "RFC3339")]
    until: Option<String>,
    /// Allow only private loopback. No DNS or external network: a packet to
    /// any other host is dropped and counted, as with a network.
    #[arg(help_heading = "Network policy", long)]
    no_network: bool,
    /// At the first packet the firewall drops, close all egress but loopback:
    /// cut lets the command run on, stop also stops it (SIGTERM, 3 s, SIGKILL;
    /// learned within 2 s). Off by default: mDNS and LLMNR lookups, a client's
    /// own DNS server, a cloud metadata probe or an IPv6 try trip it too.
    #[arg(
        help_heading = "Network policy",
        long,
        value_enum,
        value_name = "ACTION"
    )]
    on_drop: Option<OnDrop>,
    /// Serve one literal HTTP fixture on private loopback in offline mode.
    #[arg(
        help_heading = "Launch and reporting",
        long,
        requires = "no_network",
        value_name = "FILE"
    )]
    fixture: Option<PathBuf>,
    /// Also hide this host path from the command (sockets/files: bound to
    /// /dev/null; directories: an empty read-only tmpfs). Repeatable.
    #[arg(help_heading = "Host access", long = "hide", value_name = "PATH")]
    hide: Vec<PathBuf>,
    /// Let the command reach this host socket, or every socket below this
    /// directory. Host Unix sockets are unreachable otherwise. Repeatable.
    #[arg(help_heading = "Host access", long = "expose", value_name = "PATH")]
    expose: Vec<PathBuf>,
    /// Let graphical programs reach the display: expose the Wayland and X11
    /// sockets the environment names, and the X authority file. An X11
    /// server lets any client type into other windows; off by default.
    #[arg(help_heading = "Host access", long)]
    display: bool,
    /// Run on a kernel without Landlock ABI 9: hide host sockets by mounts
    /// only (under /run, /tmp, /var/tmp and the runtime directory). Sockets
    /// elsewhere, and ones created after the start, stay reachable.
    #[arg(help_heading = "Host access", long)]
    without_landlock: bool,
    /// Run the command in a new session with no controlling terminal, so
    /// it cannot type into the caller's terminal. Automatic on kernels that
    /// allow TIOCSTI; then Ctrl-C still reaches the command, but programs
    /// cannot open /dev/tty.
    #[arg(help_heading = "Host access", long)]
    new_session: bool,
    /// Give the command a private controlling terminal with job control and one
    /// signal route. Requires exclusive keyboard input from a foreground controlling
    /// terminal. Stdin can come from a pipe or file.
    #[arg(help_heading = "Host access", long, conflicts_with = "new_session")]
    private_tty: bool,
    /// Write lifecycle JSON lines to an inherited pipe above stderr.
    #[arg(help_heading = "Launch and reporting", long, value_name = "FD")]
    events_fd: Option<i32>,
    /// Refuse pass terms that require an external enforcer.
    #[arg(help_heading = "Network policy", long)]
    require_enforced: bool,
    /// Require the effective scope to match the digest from playpen plan.
    #[arg(help_heading = "Launch and reporting", long, value_name = "SHA256")]
    expect_plan: Option<hallpass::Digest>,
    /// Exit 1 if the firewall dropped a packet, or cannot say. It counts each
    /// packet to another host that no grant allows, --no-network included;
    /// loopback, lookups the DNS stub answered and host Unix sockets are not
    /// counted. Unreadable counters or a family with no route make it unknown.
    #[arg(help_heading = "Launch and reporting", long)]
    fail_on_drop: bool,
    /// Print each new dropped destination on stderr while the command runs
    /// (read every 2 s; the first 8, then one line that says there are more,
    /// then the first 8 new addresses after that).
    /// --events-fd gets a denied record for each, with or without this option.
    #[arg(help_heading = "Launch and reporting", long)]
    live_drops: bool,
    /// Include bounded first-match grant packet counts in the private report.
    #[arg(
        help_heading = "Launch and reporting",
        long,
        conflicts_with = "shareable_report"
    )]
    report_grant_use: bool,
    /// Record each address, protocol and port the command opened a flow to
    /// through a grant, in the private report's contacted (1024 per address
    /// family), for playpen suggest.
    #[arg(
        help_heading = "Launch and reporting",
        long,
        conflicts_with = "shareable_report"
    )]
    report_contacts: bool,
    /// Write only the shareable allowlisted fields to the report.
    #[arg(help_heading = "Launch and reporting", long)]
    shareable_report: bool,
    /// Write the JSON summary to FILE (for every outcome, refusals included).
    #[arg(help_heading = "Launch and reporting", long, value_name = "FILE")]
    report: Option<PathBuf>,
    /// Write a pcap of every packet that crosses the sandbox's outside
    /// interface to FILE, a new file (mode 0600). It holds what was sent,
    /// credentials sent in clear included. Not with --no-network.
    #[arg(help_heading = "Launch and reporting", long, value_name = "FILE")]
    capture: Option<PathBuf>,
    /// Test aid: add ADDR to the sandbox's lo before the ruleset loads.
    #[arg(long = "lo-addr", hide = true, value_name = "ADDR")]
    lo_addr: Vec<String>,
    /// Pass the caller's variable NAME to the command, or set NAME to VALUE
    /// (bytes, as given). Under --profile native the command gets only
    /// HOME, PATH, TERM, LANG, LANGUAGE, LC_*, USER and LOGNAME otherwise.
    /// Repeatable; the last one for a NAME decides, and a last bare NAME the
    /// caller does not have leaves NAME as without --env.
    #[arg(
        help_heading = "Native profile",
        long = "env",
        value_name = "NAME[=VALUE]"
    )]
    env: Vec<OsString>,
    /// With --profile native, show the directory or file PATH inside at its
    /// host path, read-only, without setuid programs or
    /// devices. Files the command's ID could not read appear as readable
    /// copies, listed in the report. Repeatable.
    #[arg(help_heading = "Native profile", long = "ro", value_name = "PATH")]
    ro: Vec<PathBuf>,
    /// With --profile native, give the command its own copy of the
    /// directory DIR, at DIR's host path, as its working directory.
    /// The copy is the lower layer of an overlay and is not written: the
    /// changes are held in memory, on a tmpfs bounded by --write-max, and
    /// renaming a directory that came from DIR fails (EXDEV). The host's
    /// DIR is only read; the copy and every change are discarded when the
    /// run ends.
    #[arg(
        help_heading = "Native profile",
        long = "workspace-copy",
        value_name = "DIR"
    )]
    workspace_copy: Option<PathBuf>,
    /// With --profile native, give the command a writable overlay at DIR's
    /// host path, as its working directory, over this run's own reflink
    /// import of DIR, which shares DIR's file data instead of copying it.
    /// DIR and the cache directory must be on one btrfs or xfs filesystem,
    /// and with a subordinate ID the kernel must be Linux 7.3 or later;
    /// elsewhere it is refused. The host's DIR is only read; the changes
    /// are held in memory, on a tmpfs bounded by --write-max, and are
    /// discarded with the import when the run ends.
    #[arg(
        help_heading = "Native profile",
        long = "workspace-overlay",
        value_name = "DIR",
        conflicts_with = "workspace_copy"
    )]
    workspace_overlay: Option<PathBuf>,
    /// With --workspace-copy or --workspace-overlay, the most the command's changes to its workspace may hold, in bytes
    /// or with K, M, G or T (default: the --memory-max ceiling, 8G without one), and one inode per 4 KiB of it (at least
    /// 1024); past either, writes fail with "no space left on device". The changes are held in memory and count
    /// against --memory-max.
    #[arg(
        help_heading = "Native profile",
        long = "write-max",
        value_name = "SIZE"
    )]
    write_max: Option<String>,
    /// With --profile native, the most memory the command's processes may use together, in bytes or with K, M, G or T
    /// (default 8G); past it the run is killed and the report says it ran
    /// out of memory. Swap is not used.
    #[arg(
        help_heading = "Native profile",
        long = "memory-max",
        value_name = "SIZE"
    )]
    memory_max: Option<String>,
    /// With --profile native, the most processes and threads the command may have at once (default 4096); past it new
    /// ones are refused.
    #[arg(help_heading = "Native profile", long = "tasks-max", value_name = "N")]
    tasks_max: Option<u64>,
    /// With --profile native, run without the memory and task ceilings, for a host whose user manager delegates no cgroup
    /// (the report says so). The default, separate ID still needs the user manager, to lock the ID each run takes; with
    /// --identity caller none is needed.
    #[arg(help_heading = "Native profile", long = "without-limits")]
    without_limits: bool,
    /// `native` also confines the command on the host: it runs as an ID
    /// from your subordinate range instead of as you, in a private root
    /// with Landlock, a system call filter and memory and task ceilings
    /// (`playpen doctor` checks the host; docs/spec.md describes it).
    #[arg(help_heading = "Native profile", long, value_enum, default_value_t = Profile::Default)]
    profile: Profile,
    /// With --profile native, `caller` runs the command as you instead of as a subordinate ID, with the rest of the profile; for
    /// a host where the separate ID is not available (`playpen doctor` says
    /// why). The start line and the report say which.
    #[arg(help_heading = "Native profile", long, value_enum, default_value_t = Identity::Subordinate)]
    identity: Identity,
    /// With --profile observed-native, the observer service's configuration (default and installed:
    /// /etc/playpen/observer.conf). Another path is for tests; it must pass the same checks: a regular file of
    /// root's, in directories of root's, none writable by group or others and none a symbolic link.
    #[arg(
        help_heading = "Native profile",
        long = "observer-config",
        value_name = "FILE"
    )]
    observer_config: Option<PathBuf>,
    /// Admit --profile hostile-preview, which is experimental: the command
    /// runs in a disposable Firecracker guest from the pinned read-only
    /// images, reaches only the approved IPv4 destinations through the
    /// host's gate, and returns its output, exit status (as the guest
    /// claims it) and the --export artifacts over vsock.
    #[arg(help_heading = "Hostile preview", long)]
    experimental_hostile_preview: bool,
    /// With --profile hostile-preview, where a subordinate ID cannot open
    /// /dev/kvm: run the VMM with your own IDs and groups in the same jail
    /// (weaker: its separation from your files rests on the jail alone).
    #[arg(help_heading = "Hostile preview", long)]
    accept_weaker_vmm: bool,
    /// With --profile hostile-preview, an artifact to bring back: an
    /// absolute path in the guest. Repeatable (at most 4). Needs
    /// --artifacts.
    #[arg(
        help_heading = "Hostile preview",
        long = "export",
        value_name = "GUEST_PATH"
    )]
    export: Vec<PathBuf>,
    /// With --profile hostile-preview, a new directory (on disk) where the
    /// command's output, the guest's serial log and the artifacts
    /// (exports/INDEX.bin, as the host measured them) are kept.
    #[arg(help_heading = "Hostile preview", long, value_name = "DIR")]
    artifacts: Option<PathBuf>,
    /// Test aid: re-read the pass every MS milliseconds (50 up to the
    /// default interval; never longer).
    #[arg(long = "pass-recheck-ms", hide = true, value_name = "MS")]
    pass_recheck_ms: Option<u64>,
    /// The command to run, after `--`.
    #[arg(last = true, required = true, value_name = "COMMAND")]
    command: Vec<OsString>,
}

impl RunArgs {
    /// `--profile native` or `observed-native`: the native launch.
    const fn native(&self) -> bool {
        matches!(self.profile, Profile::Native | Profile::ObservedNative)
    }

    /// `--profile observed-native`.
    const fn observed(&self) -> bool {
        matches!(self.profile, Profile::ObservedNative)
    }
}

/// Entry point; returns the process exit status.
#[must_use]
pub fn main() -> i32 {
    // Before any child: an ignored SIGCHLD inherited across exec would make
    // every wait fail (the launch sweep, `newuidmap`, C) (review cr-3dz31h).
    if let Err(e) = crate::sandbox::waitable_children() {
        sayln!("playpen: {e}");
        return EXIT_ERROR;
    }
    let argv: Vec<_> = std::env::args_os().collect();
    let cli = match discovery::parse(&argv) {
        Ok(cli) => cli,
        Err(status) => return status,
    };
    // Internal subprocess protocols have a fixed wire format of their own.
    if let Some(Cmd::Probe { what }) = cli.command {
        return probe(what);
    }
    let format = match Format::resolve(cli.format, cli.json) {
        Ok(format) => format,
        Err(message) => {
            return discovery::error(Format::Text, "invalid-format", &message, EXIT_REFUSED);
        }
    };
    cli.command.map_or_else(
        || discovery::help(None, format),
        |cmd| dispatch(cmd, format),
    )
}

/// `playpen run`. First, before this process starts any thread or
/// process: an observed-native launcher in a delegated cgroup leaves it
/// for its `sup` group (bn-33b5), and is put back when the run's group
/// never took it over.
fn run_launch(args: &RunArgs, format: Format) -> i32 {
    if args.profile == Profile::ObservedNative {
        crate::cgroup::vacate_delegated();
    }
    let code = run(args, format);
    if let Some(e) = crate::cgroup::put_back_vacated() {
        sayln!("playpen: {e}");
    }
    code
}

fn dispatch(cmd: Cmd, format: Format) -> i32 {
    match cmd {
        Cmd::Help { command } => discovery::help(command.as_deref(), format),
        Cmd::Version => discovery::version(format),
        Cmd::Run(args) => run_launch(&args, format),
        Cmd::PolicyTest(args) => policy_test::run(&args, format),
        Cmd::Plan(args) => preview::print(&args, format),
        Cmd::Resolve(args) => resolve::run(&args, format),
        Cmd::Compare { before, after } => crate::compare::run_formatted(&before, &after, format),
        Cmd::Suggest { report } => crate::suggest::run_formatted(&report, format),
        Cmd::Rules {
            allow,
            pass,
            only,
            until,
            report_contacts,
            on_drop,
            ..
        } => rules(
            &allow,
            pass.as_deref(),
            &only,
            until.as_deref(),
            report_contacts,
            on_drop,
            format,
        ),
        Cmd::Doctor { mode } => crate::doctor::run_formatted(mode, format),
        Cmd::Cleanup { quiet } => cleanup(quiet, format),
        Cmd::Qualify {
            restore: true,
            profile,
            ..
        } => qualify_restore(profile, format),
        Cmd::Qualify {
            list: true,
            profile: Some(profile),
            ..
        } => crate::qualification::list_profile(profile, format),
        Cmd::Qualify { list: true, .. } => crate::qualification::list(format),
        Cmd::Qualify {
            source,
            profile: Some(profile),
            bones,
            tests,
            ..
        } => crate::qualification::run_profile(
            profile,
            source.as_deref(),
            bones.as_deref(),
            tests.as_deref(),
            format,
        ),
        Cmd::Qualify {
            source, required, ..
        } => crate::qualification::run_formatted(&required, source.as_deref(), format),
        Cmd::Hostile {
            what: HostileCmd::Fetch { tarball },
        } => hostile_fetch(tarball.as_deref(), format),
        Cmd::Hostile {
            what:
                HostileCmd::InstallGuest {
                    from,
                    download,
                    url,
                },
        } => hostile_install_guest(from.as_deref(), download, url, format),
        Cmd::Observer {
            what: ObserverCmd::Serve { config },
        } => crate::observer::service::serve(&config),
        Cmd::Observer {
            what:
                ObserverCmd::Install {
                    operators,
                    state_dir,
                    status_dir,
                },
        } => crate::observer::install::install(&crate::observer::install::InstallOptions {
            operators,
            state_dir,
            status_dir,
        }),
        Cmd::Observer {
            what: ObserverCmd::Uninstall { purge },
        } => crate::observer::install::uninstall(purge),
        Cmd::Observer {
            what: ObserverCmd::Unpin,
        } => crate::observer::install::unpin(),
        Cmd::Observer {
            what: ObserverCmd::Status,
        } => {
            let (code, said) = crate::qualification::pending::status();
            outln!("{said}");
            code
        }
        Cmd::Probe { what } => probe(what),
    }
}

/// `playpen qualify --profile observed-native --restore` (independent
/// review F4 of bn-2rlo).
fn qualify_restore(profile: Option<crate::qualification::Profile>, format: Format) -> i32 {
    if profile != Some(crate::qualification::Profile::ObservedNative) {
        return discovery::error(
            format,
            "invalid-request",
            "--restore is for --profile observed-native",
            2,
        );
    }
    if !nix::unistd::geteuid().is_root() {
        return discovery::error(format, "invalid-request", "--restore runs as root", 2);
    }
    let (code, said, outcome) = crate::qualification::pending::restore_command();
    if format == Format::Json {
        outln!(
            "{}",
            serde_json::json!({"ok": code == 0, "record": outcome.record(), "said": said})
        );
    } else {
        outln!("{said}");
    }
    code
}

/// `playpen hostile fetch`: an explicit step of its own, not part of doctor
/// (which checks and changes nothing) or of a launch (which only looks the
/// binary up, and must not reach the network on its own).
fn hostile_fetch(tarball: Option<&Path>, format: Format) -> i32 {
    use crate::firecracker::{self, Cache, FIRECRACKER, Source};
    let source = tarball.map_or(Source::Download, Source::Tarball);
    let result =
        Cache::from_env().and_then(|cache| firecracker::fetch(&FIRECRACKER, &cache, source));
    match result {
        Ok(v) => {
            let sha = firecracker::hex(v.sha256());
            if format == Format::Json {
                outln!(
                    "{}",
                    serde_json::json!({
                        "version": FIRECRACKER.version(),
                        "path": v.path().display().to_string(),
                        "sha256": sha,
                        "source": tarball.map_or_else(|| FIRECRACKER.url().to_owned(), |p| p.display().to_string()),
                        "advice": [],
                    })
                );
            } else {
                outln!(
                    "playpen: Firecracker {} checked and cached at {} (SHA-256 {sha})",
                    FIRECRACKER.version(),
                    v.path().display()
                );
            }
            0
        }
        Err(e) if e.is_refusal() => {
            discovery::error(format, "refused", &format!("refused: {e}"), EXIT_REFUSED)
        }
        Err(e) => discovery::error(format, "error", &e.to_string(), EXIT_ERROR),
    }
}

/// `playpen hostile install-guest DIR` or `--download [--url URL]`: the
/// guest images, checked against the compiled-in pins and installed
/// ([`crate::guest_image`]). A download goes into a staged directory that
/// the same install takes.
fn hostile_install_guest(
    from: Option<&Path>,
    download: bool,
    url: Option<String>,
    format: Format,
) -> i32 {
    use crate::firecracker::{Cache, hex};
    let (source, result) = match from {
        Some(from) if !download => (
            from.display().to_string(),
            Cache::from_env().and_then(|cache| crate::guest_image::install(&cache, from)),
        ),
        _ => {
            let base = url.unwrap_or_else(crate::guest_image::release_base);
            let result =
                Cache::from_env().and_then(|cache| crate::guest_image::download(&cache, &base));
            (base, result)
        }
    };
    match result {
        Ok(installed) => {
            if format == Format::Json {
                let images: Vec<_> = installed
                    .iter()
                    .map(|i| {
                        serde_json::json!({
                            "name": i.name,
                            "path": i.path.display().to_string(),
                            "sha256": hex(&i.sha256),
                        })
                    })
                    .collect();
                outln!(
                    "{}",
                    serde_json::json!({
                        "images": images,
                        "source": source,
                        "advice": [],
                    })
                );
            } else {
                for i in &installed {
                    let from = if download {
                        format!(
                            " downloaded from {},",
                            crate::guest_image::image_url(&source, i.name)
                        )
                    } else {
                        String::new()
                    };
                    outln!(
                        "playpen: {}{from} checked against its pin and installed at {} (SHA-256 {})",
                        i.name,
                        i.path.display(),
                        hex(&i.sha256)
                    );
                }
            }
            0
        }
        Err(e) => {
            // A download that did not install: the other way to get the
            // images, which needs no release (bn-cxk2).
            let advice: Vec<String> = if download {
                vec![format!(
                    "if no release of playpen {} carries the images yet, build them from a checkout of this playpen's revision with packaging/guest/build-guest.sh fetch DL and packaging/guest/build-guest.sh build DL OUT, then install them with playpen hostile install-guest OUT",
                    env!("CARGO_PKG_VERSION")
                )]
            } else {
                Vec::new()
            };
            if e.is_refusal() {
                discovery::error_with_advice(
                    format,
                    "refused",
                    &format!("refused: {e}; nothing was installed"),
                    EXIT_REFUSED,
                    &advice,
                )
            } else {
                discovery::error_with_advice(format, "error", &e.to_string(), EXIT_ERROR, &advice)
            }
        }
    }
}

fn rules(
    allow: &[String],
    pass_file: Option<&Path>,
    only: &[String],
    until: Option<&str>,
    report_contacts: bool,
    on_drop: Option<OnDrop>,
    format: Format,
) -> i32 {
    let refuse =
        |e: &str| discovery::error(format, "refused", &format!("refused: {e}"), EXIT_REFUSED);
    let now = OffsetDateTime::now_utc();
    let until = match until.map(EndsAt::parse).transpose() {
        Ok(until) => until,
        Err(e) => return refuse(&e.to_string()),
    };
    let mut notes = Vec::new();
    let (mut approval, identity) = if let Some(path) = pass_file {
        if !allow.is_empty() {
            return refuse(PASS_AND_ALLOW);
        }
        match pass::load(path, only, now) {
            Ok(p) => {
                notes = pass::unenforced_notes(&p);
                (p.approval, Some(p.identity))
            }
            Err(e) => return refuse(&e),
        }
    } else {
        if !only.is_empty() {
            return refuse(ONLY_WITHOUT_PASS);
        }
        let parsed = match allow
            .iter()
            .map(|spec| parse_allow(spec))
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(parsed) => parsed,
            Err(e) => return refuse(&e.to_string()),
        };
        (Approval::new(parsed, None), None)
    };
    if let Some(until) = until {
        if let Some(id) = &identity
            && let Err(e) = check_until_in_pass(until, id.valid_until)
        {
            return refuse(&e);
        }
        approval.ends_at = Some(until);
    }
    if let Err(e) = approval.check_active(now) {
        return refuse(&e.to_string());
    }
    let with = Instrumentation {
        record_contacts: report_contacts,
        tripwire: on_drop.is_some(),
        ..Instrumentation::default()
    };
    let text = crate::ruleset::render_instrumented(&approval, with);
    match format {
        Format::Text | Format::Pretty => {
            for note in &notes {
                sayln!("playpen: NOTE: {note}");
            }
            out!("{text}");
        }
        Format::Json => {
            let mut out = serde_json::json!({
                "allowed": approval.rules().iter().map(ToString::to_string).collect::<Vec<_>>(),
                "pass": identity.as_ref().map(pass_report),
                "until": approval.ends_at.map(EndsAt::to_rfc3339),
                "ruleset": text, "notes": notes, "advice": [],
            });
            if let Some(on_drop) = on_drop {
                out["on_drop"] = serde_json::json!(on_drop);
            }
            outln!("{out}");
        }
    }
    0
}

const ONLY_WITHOUT_PASS: &str = "--only narrows the destinations of a pass; it needs --pass FILE";

fn pass_report(id: &pass::PassIdentity) -> PassReport {
    PassReport {
        file: id.file.display().to_string(),
        id: Some(id.id.clone()),
        name: Some(id.name.clone()),
        owner: Some(id.owner.clone()),
        digest: Some(id.digest.to_string()),
        valid_until: Some(crate::hallpass_local::stamp(id.valid_until)),
        labels: id.labels.clone(),
        directory: None,
        broker: None,
    }
}

fn print_probe_lines(result: Result<Vec<serde_json::Value>, String>) -> i32 {
    match result {
        Ok(lines) => {
            for line in lines {
                outln!("{line}");
            }
            0
        }
        Err(e) => {
            sayln!("probe: {e}");
            EXIT_ERROR
        }
    }
}

fn probe(what: ProbeCmd) -> i32 {
    match what {
        ProbeCmd::HttpFixture => match crate::fixture::serve() {
            Ok(()) => 0,
            Err(e) => {
                sayln!("fixture: {e}");
                EXIT_ERROR
            }
        },
        ProbeCmd::Reach { serve, tries } => {
            let parse = |v: &[String]| -> Result<Vec<_>, String> {
                v.iter().map(|s| crate::probe::parse_target(s)).collect()
            };
            let result = parse(&serve)
                .and_then(|s| parse(&tries).map(|t| (s, t)))
                .and_then(|(s, t)| crate::probe::reach(&s, &t));
            print_probe_lines(result)
        }
        ProbeCmd::Privs { nft } => {
            outln!("{}", crate::probe::privs(&nft));
            0
        }
        ProbeCmd::Resolve { name } => {
            outln!("{}", crate::probe::resolve(&name));
            0
        }
        ProbeCmd::Dns { tcp, message } => {
            outln!("{}", crate::probe::dns(&message, tcp));
            0
        }
        ProbeCmd::Unix { listen, tries } => print_probe_lines(crate::probe::unix(&listen, &tries)),
        ProbeCmd::Syscalls => print_probe_lines(Ok(crate::probe::syscalls())),
        ProbeCmd::Fds => {
            outln!("{}", crate::probe::fds());
            0
        }
        ProbeCmd::Interfaces => {
            outln!("{}", crate::probe::interfaces());
            0
        }
        ProbeCmd::OverlayIdmap => {
            outln!("{}", crate::overlay::probe_idmap());
            0
        }
        ProbeCmd::Vsock { port } => {
            outln!("{}", crate::probe::vsock(port));
            0
        }
        ProbeCmd::UnixSend { path } => {
            outln!("{}", crate::probe::unix_send(&path));
            0
        }
        ProbeCmd::Reparent { dir } => {
            outln!("{}", crate::probe::reparent(dir.as_deref()));
            0
        }
        ProbeCmd::UnixRecvFd { path, to } => match to.parse() {
            Ok(to) => {
                outln!("{}", crate::probe::unix_recv_fd(&path, to));
                0
            }
            Err(e) => {
                sayln!("probe: {to:?}: {e}");
                EXIT_ERROR
            }
        },
        ProbeCmd::StdoutReconnect { target } => {
            sayln!("{}", crate::probe::stdout_reconnect(&target));
            0
        }
        ProbeCmd::Tty => {
            outln!("{}", crate::probe::tty());
            0
        }
        ProbeCmd::Signals => match crate::probe::signals() {
            Ok(v) => {
                outln!("{v}");
                0
            }
            Err(e) => {
                sayln!("probe: {e}");
                EXIT_ERROR
            }
        },
        traffic @ (ProbeCmd::Listen { .. } | ProbeCmd::Send { .. }) => probe_traffic(traffic),
    }
}

/// `probe listen` and `probe send`: traffic to or from a fixture.
fn probe_traffic(what: ProbeCmd) -> i32 {
    let result = match what {
        ProbeCmd::Listen { target, ms } => crate::probe::parse_target(&target).and_then(|t| {
            if t.udp {
                crate::probe::listen_udp(t, ms)
            } else {
                crate::probe::listen_tcp(t, ms)
            }
        }),
        ProbeCmd::Send { target, every_ms } => crate::probe::parse_target(&target)
            .and_then(|t| {
                if t.udp {
                    crate::probe::send_udp(t, Duration::from_millis(every_ms))
                } else {
                    Err(format!("{target:?}: probe send sends UDP only"))
                }
            })
            .map(|never| match never {}),
        _ => Err("not a traffic probe".into()),
    };
    match result {
        Ok(v) => {
            outln!("{v}");
            0
        }
        Err(e) => {
            sayln!("probe: {e}");
            EXIT_ERROR
        }
    }
}

/// Validated run request.
struct Checked {
    fixture: Option<crate::fixture::Fixture>,
    new_session: bool,
    approval: Approval,
    /// `--host`.
    hosts: Vec<HostEntry>,
    /// What `--pass-hosts` takes from the pass; `None` without it.
    pass_hosts: Option<PassHosts>,
    lo_addrs: Vec<IpAddr>,
    from_pass: Option<FromPass>,
    /// With `--pass`: what the command can do in the pass's directory.
    pass_dir: Option<PassDirView>,
    /// With `--pass-broker`: the hallpass state directory.
    broker: Option<BrokerView>,
    /// Every exposed path, canonical (`--expose` and `--display`).
    exposed: Vec<PathBuf>,
    /// The display sockets among them.
    display: Vec<PathBuf>,
    /// With `--profile native`: the command's subordinate ID; `None` with
    /// `--identity caller`.
    workload: Option<crate::identity::Workload>,
    /// `--profile native`.
    native: bool,
    /// `--ro`, canonical, shallowest first.
    grants: Vec<crate::grants::Object>,
    /// Files in the grants shown as readable copies.
    substitutes: Vec<crate::grants::Object>,
    /// This playpen's executable, shown as a copy the command's ID can
    /// run ([`crate::grants::own_copy`]; bn-2y72).
    own_copy: Option<crate::grants::Object>,
    /// `--workspace-copy` or `--workspace-overlay`, canonical.
    workspace: Option<crate::grants::Object>,
    /// Which of the two.
    workspace_kind: crate::workspace::Kind,
    /// With `--workspace-overlay`: the upper layer's bound.
    write_max: Option<crate::overlay::Bound>,
    /// `--env`.
    env: Vec<crate::environ::EnvArg>,
    /// `--profile native`: the run's memory and task ceilings.
    limits: Option<crate::cgroup::Limits>,
    /// `PLAYPEN_TEST_OPEN_DIR`, for the tests: it changes the private root,
    /// so the plan binds it (review bn-1gw F3).
    test_open_dir: sandbox::TestOpenDir,
    /// With `--profile observed-native`: the installed service, checked.
    observe: Option<crate::observed::Service>,
}

/// With `--pass-broker`: the hallpass state directory the broker writes
/// the witness in, which the command must not reach.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BrokerView {
    /// As the environment names it (`.../hallpass`).
    state: PathBuf,
    /// Hidden already, by `--hide` or the mount layer: nothing is added.
    hidden_already: bool,
}

/// The hallpass state directory for `--pass-broker`, or why the run is
/// refused: the directory is, or holds, the working directory, or lies in
/// an `--expose` path, so playpen cannot hide it.
fn broker_view(args: &RunArgs, exposed: &[PathBuf]) -> Result<BrokerView, String> {
    let state = crate::broker::StateGuard::path_from_env()?;
    let resolved = std::fs::canonicalize(&state).unwrap_or_else(|_| state.clone());
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|c| std::fs::canonicalize(c).ok());
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let covers: Vec<PathBuf> = sockets::covers(nix::unistd::getuid(), runtime_dir.as_deref())
        .into_iter()
        .map(|c| c.path)
        .collect();
    let hidden_already = dir_hidden(&resolved, &args.hide, &covers, exposed, cwd.as_deref());
    let shown = state.display();
    let risk = "the command could change or remove the witness the broker writes there";
    if !hidden_already {
        if let Some(c) = cwd.as_ref().filter(|c| c.starts_with(&resolved)) {
            return Err(format!(
                "--pass-broker: the hallpass state directory, {shown}, is or holds the working directory {}: {risk}, and playpen cannot hide the directory a command works in. Run from another directory, or set XDG_STATE_HOME to a directory outside it",
                c.display()
            ));
        }
        if let Some(e) = exposed.iter().find(|e| resolved.starts_with(e)) {
            return Err(format!(
                "--pass-broker: the hallpass state directory, {shown}, is inside --expose {}: {risk}. Expose less",
                e.display()
            ));
        }
    }
    Ok(BrokerView {
        state,
        hidden_already,
    })
}

/// What the command can do in the pass's directory (docs/DESIGN.md, "The
/// command and the pass file"). Each path is canonical.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PassDirView {
    /// Hidden already, by `--hide` or by the mount layer: nothing is added.
    Hidden,
    /// It holds only the pass and playpen's own files: playpen hides it.
    HiddenByPlaypen(PathBuf),
    /// It holds other files too: playpen makes it read-only.
    ReadOnly(PathBuf),
    /// `--pass-dir-writable`: left as it is, with a NOTE.
    Writable(PathBuf),
}

impl PassDirView {
    /// The mount playpen adds, if any.
    fn guard(&self) -> Option<sandbox::DirGuard> {
        match self {
            Self::HiddenByPlaypen(dir) => Some(sandbox::DirGuard::Hidden(dir.clone())),
            Self::ReadOnly(dir) => Some(sandbox::DirGuard::ReadOnly(dir.clone())),
            Self::Hidden | Self::Writable(_) => None,
        }
    }

    /// The report's `pass.directory`.
    const fn report(&self) -> &'static str {
        match self {
            Self::Hidden | Self::HiddenByPlaypen(_) => "hidden",
            Self::ReadOnly(_) => "read_only",
            Self::Writable(_) => "writable",
        }
    }

    /// The start-line clause; none when the operator hid the directory.
    /// The directory the clause names, if it names one.
    fn dir(&self) -> Option<&Path> {
        match self {
            Self::Hidden => None,
            Self::HiddenByPlaypen(dir) | Self::ReadOnly(dir) | Self::Writable(dir) => Some(dir),
        }
    }

    fn clause(&self) -> Option<String> {
        let (dir, what) = match self {
            Self::Hidden => return None,
            Self::HiddenByPlaypen(dir) => (dir, "hidden from the command"),
            Self::ReadOnly(dir) => (dir, "read-only for the command"),
            Self::Writable(dir) => (dir, "writable by the command, --pass-dir-writable"),
        };
        Some(format!("pass directory: {} ({what})", dir.display()))
    }
}

impl Checked {
    /// The entries from `--pass-hosts` (none without it).
    fn pass_entries(&self) -> &[pass::PassHost] {
        self.pass_hosts.as_ref().map_or(&[], |p| &p.entries)
    }

    /// Every name that resolves inside: the `--host` entries, then those
    /// from `--pass-hosts`.
    fn all_hosts(&self) -> Vec<HostEntry> {
        self.hosts
            .iter()
            .cloned()
            .chain(self.pass_entries().iter().map(|p| p.entry.clone()))
            .collect()
    }

    /// The same as text for the start line and the plan: `NAME=ADDR`, and
    /// `NAME=ADDR (pass: LABEL, ...)` for an entry from the pass.
    fn host_texts(&self) -> Vec<String> {
        self.hosts
            .iter()
            .map(|h| format!("{}={}", h.name, h.addr))
            .chain(self.pass_entries().iter().map(ToString::to_string))
            .collect()
    }
}

/// Under `--profile native`: the command's IDs, once its standard streams
/// are checked; `None` for the default profile.
fn native_workload(args: &RunArgs) -> Result<Option<crate::identity::Workload>, String> {
    match (args.profile, args.identity) {
        (Profile::Default | Profile::HostilePreview, Identity::Subordinate) => Ok(None),
        (Profile::Default | Profile::HostilePreview, Identity::Caller) => Err(
            "--identity caller applies only to --profile native: the default profile already runs the command as you"
                .into(),
        ),
        (Profile::ObservedNative, Identity::Caller) => Err(
            "--profile observed-native does not take --identity caller: the observer protects itself only from a workload under another UID than yours (plan 14.15)"
                .into(),
        ),
        (Profile::Native | Profile::ObservedNative, identity) => {
            sandbox::check_native_stdio()?;
            match identity {
                Identity::Subordinate => crate::identity::resolve().map(Some),
                Identity::Caller => Ok(None),
            }
        }
    }
}

/// The report's `identity` for a command known to have run.
const fn ran_identity(args: &RunArgs) -> Option<&'static str> {
    match (args.profile, args.identity) {
        (Profile::Default | Profile::HostilePreview, _) => None,
        (Profile::Native | Profile::ObservedNative, Identity::Subordinate) => Some("subordinate"),
        (Profile::Native | Profile::ObservedNative, Identity::Caller) => Some("caller"),
    }
}

/// Under `--profile observed-native`: the service's verdict on the run,
/// read from what it wrote from the journal (EVD-02); `None` otherwise.
fn observer_report(
    service: Option<&crate::observed::Service>,
    enrolled: Option<&crate::observed::Enrolled>,
) -> Option<crate::report::ObserverReport> {
    let (service, e) = service.zip(enrolled)?;
    if std::env::var_os(STOP_BEFORE_VERDICT).is_some() {
        let _ = nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP);
    }
    let verdict = crate::observed::read_verdict(service, e, crate::observed::VERDICT_WAIT);
    if let Err(why) = &verdict {
        sayln!("playpen: {why}");
    }
    let (verdict, verdict_error) = match verdict {
        Ok(v) => (Some(v), None),
        Err(why) => (None, Some(why)),
    };
    Some(crate::report::ObserverReport {
        run: e.run.to_string(),
        epoch: format!("{:016x}", e.epoch),
        policy_digest: format!("sha256:{}", e.policy),
        coverage: match verdict.as_ref().map(|v| v.class.as_str()) {
            None => "not_assessed",
            Some("incomplete") => "incomplete",
            Some(_) => "qualified_scope",
        },
        reasons: verdict.as_ref().map_or_default(|v| v.reasons.clone()),
        findings: verdict.as_ref().map_or(0, |v| v.findings),
        response: verdict.as_ref().map_or_default(|v| v.response.clone()),
        lines: verdict.as_ref().map_or_default(|v| v.lines.clone()),
        verdict: verdict.map(|v| v.class),
        verdict_error,
        claim_scope: "qualified_effect_paths",
        claimed: crate::report::observed_claimed(),
        not_assessed: crate::report::observed_not_assessed(),
        qualification: crate::report::OBSERVED_QUALIFICATION,
        not_claimed: crate::report::OBSERVED_NOT_CLAIMED,
        trust_assumptions: crate::report::OBSERVED_TRUST,
        second_layer: service.second_layer.report(),
    })
}

/// The reason an `observed-native` verdict gets when an object granted by
/// its identity has another name at the run's end ([`held_renamed`]).
pub const HELD_RENAMED: &str = "held-object-renamed";

/// Under `--profile observed-native`, once the verdict is read: each
/// object granted by its identity is named again ([`Held::renamed`]). One
/// whose name changed (its btrfs subvolume was deleted during the run, and
/// its device may have been given to a later one) makes a `clean` verdict
/// `incomplete`, with the reason [`HELD_RENAMED`], and is said on stderr
/// and in the message: a write the service judged by its grant may have
/// been to another file (bn-3ckf, independent review F1 of 653f5446).
///
/// [`Held::renamed`]: crate::observed::Held::renamed
fn held_renamed(report: &mut Report, held: Option<&crate::observed::Held>) {
    let Some(observer) = report.native.as_mut().and_then(|n| n.observer.as_mut()) else {
        return;
    };
    let renamed = held.map_or_default(crate::observed::Held::renamed);
    if renamed.is_empty() {
        return;
    }
    if observer.verdict.as_deref() == Some("clean") {
        observer.verdict = Some("incomplete".to_owned());
        observer.coverage = "incomplete";
    }
    observer.reasons.push(HELD_RENAMED.to_owned());
    for what in renamed {
        let why = format!(
            "{what}: a write the observer judged by its grant may have been to another file"
        );
        sayln!("playpen: {why}");
        report.message = Some(
            report
                .message
                .take()
                .map_or_else(|| why.clone(), |m| format!("{m}; {why}")),
        );
    }
}

/// Under `--profile native`: what confined the command (bn-1ze). The
/// Landlock rules are those the command's stage reported installing; the
/// rest comes from the plan the sandbox stages carried out.
fn native_report(
    plan: &Plan,
    args: &RunArgs,
    resources: Option<&crate::cgroup::Usage>,
    workspace: Option<&crate::report::WorkspaceReport>,
    reported: &crate::sandbox::Reported,
    ran: bool,
    observer: Option<crate::report::ObserverReport>,
) -> Option<crate::report::NativeReport> {
    if !plan.native {
        return None;
    }
    let home = plan
        .home
        .clone()
        .unwrap_or_else(|| PathBuf::from(crate::root::FALLBACK_HOME));
    let (installed, root_entries, seccomp) = (
        reported.landlock.as_deref(),
        reported.root_entries.as_deref(),
        reported.seccomp.as_ref(),
    );
    let (limits_reached, limits_error) = limits_reached(resources);
    let (ids, identity_error) = claimed_ids(reported.ids, ran);
    let (profile, observation, effect_coverage) = observer
        .as_ref()
        .map_or(("native", "self diagnostics", "not_assessed"), |o| {
            ("observed-native", "protected host observer", o.coverage)
        });
    Some(crate::report::NativeReport {
        profile,
        observation,
        effect_coverage,
        // As the command's stage reported them once its privilege drop was
        // verified (review cr-d15j48).
        identity: ids.and_then(|_| ran_identity(args)),
        host_uid: ids.map(|(u, _)| u),
        host_gid: ids.map(|(_, g)| g),
        identity_error,
        root: crate::report::NativeRoot {
            // As I listed them inside (review cr-d15j48).
            entries: root_entries.map_or_default(<[String]>::to_vec),
            entries_error: root_entries
                .is_none()
                .then(|| "the sandbox did not report the private root's entries".to_owned()),
            home: home.display().to_string(),
        },
        landlock: crate::report::NativeLandlock {
            abi: crate::landlock::abi(),
            // As X installed them and reported them (review cr-d15j48).
            rules: installed
                .unwrap_or_default()
                .iter()
                .map(|(path, access)| crate::report::NativeRule {
                    path: path.clone(),
                    rights: crate::landlock::right_names(*access),
                })
                .collect(),
            error: installed
                .is_none()
                .then(|| "the command's stage did not report the rules it installed".to_owned()),
            // The reported rules that let the command connect a socket.
            unix_sockets: installed
                .unwrap_or_default()
                .iter()
                .filter(|(_, a)| a & crate::landlock::ACCESS_FS_RESOLVE_UNIX != 0)
                .map(|(p, _)| p.clone())
                .collect(),
        },
        // As the command's stage reported installing it (review
        // cr-d15j48).
        seccomp: crate::report::NativeSeccomp {
            arch: std::env::consts::ARCH,
            instructions: seccomp.map(|(n, _)| *n),
            digest: seccomp.map(|(_, d)| d.clone()),
            error: seccomp.is_none().then(|| {
                "the command's stage did not report installing its system call filter".to_owned()
            }),
        },
        // From the removal's outcome, not from the request (review
        // cr-d15j48).
        workspace: plan
            .workspace
            .as_ref()
            .map(|w| workspace_disposition(w.kind, workspace.map(|w| w.removed))),
        limits_reached,
        limits_error,
        observer,
    })
}

/// The IDs the report claims for the command, or why none: only those its
/// stage reported, and only with evidence that the command ran with them.
/// The stage says them before exec, and a signal can come between (review
/// cr-d15j48), as for the report's `identity`.
fn claimed_ids(reported: Option<(u32, u32)>, ran: bool) -> (Option<(u32, u32)>, Option<String>) {
    match (reported, ran) {
        (None, _) => (
            None,
            Some("the command's stage did not report the IDs it runs with".to_owned()),
        ),
        (Some(_), false) => (
            None,
            Some(
                "nothing shows that the command was run (startup evidence unknown), so no IDs are claimed for it"
                    .to_owned(),
            ),
        ),
        (Some(ids), true) => (Some(ids), None),
    }
}

/// The ceilings a native run's command reached (`"memory"`, `"tasks"`), or
/// why that is not known: a counter that could not be read leaves the
/// list unknown rather than empty (review cr-d15j48). Without ceilings
/// (`--without-limits`) none can have been reached.
fn limits_reached(
    resources: Option<&crate::cgroup::Usage>,
) -> (Option<Vec<&'static str>>, Option<String>) {
    let Some(r) = resources else {
        return (Some(Vec::new()), None);
    };
    let (Some(ooms), Some(refused)) = (r.ceiling_ooms, r.tasks_refused) else {
        return (
            None,
            Some("the run's cgroup event counters could not be read".to_owned()),
        );
    };
    let mut out = Vec::new();
    if ooms > 0 {
        out.push("memory");
    }
    if refused > 0 {
        out.push("tasks");
    }
    (Some(out), None)
}

/// What became of a native run's workspace, a copy or an overlay, from
/// whether its removal succeeded (`None`: not recorded).
const fn workspace_disposition(
    kind: crate::workspace::Kind,
    removed: Option<bool>,
) -> &'static str {
    use crate::workspace::Kind;
    match (kind, removed) {
        (Kind::Copy, Some(true)) => "copy, discarded",
        (Kind::Copy, Some(false)) => "copy, left on the host: its removal failed",
        (Kind::Copy, None) => "copy, removal not recorded",
        (Kind::Overlay, Some(true)) => "overlay, discarded",
        (Kind::Overlay, Some(false)) => "overlay, left on the host: its removal failed",
        (Kind::Overlay, None) => "overlay, removal not recorded",
    }
}

/// Whose IDs the command runs with under `--profile native` (`--identity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Identity {
    /// An ID from the caller's subordinate range ([`crate::identity`]).
    Subordinate,
    /// The caller's own, as under the default profile.
    Caller,
}

/// The confinement profile of `run` (`--profile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Profile {
    /// The command runs as the caller, with its network confined.
    Default,
    /// The command runs as a subordinate ID of the caller's.
    Native,
    /// `native`, observed by the installed observer service: the run is
    /// enrolled before it is released, and its verdict comes from the
    /// service's journal (needs the service; plan 14.17).
    ObservedNative,
    /// Experimental: the command runs in a disposable Firecracker guest
    /// (needs --experimental-hostile-preview).
    HostilePreview,
}

/// The options `--profile native` does not take yet, each with its reason:
/// the command is not the caller, so what only the caller can use would
/// not work inside, and a run must not start without what was asked for.
fn native_refusals(args: &RunArgs) -> Result<(), String> {
    sandbox::TestOpenDir::from_env(true)?;
    // No filter for this architecture: refused, never run without it.
    crate::seccomp::program()?;
    let other_user = if args.identity == Identity::Caller {
        "the private root has no path for it yet"
    } else {
        "the command runs as another user"
    };
    for (given, option, why) in [
        (
            !args.expose.is_empty(),
            "--expose",
            "the caller's sockets are not open to that user",
        ),
        (
            args.display,
            "--display",
            "the caller's display sockets are not open to that user",
        ),
        (
            args.pass_dir_writable,
            "--pass-dir-writable",
            "that user cannot write the caller's pass directory",
        ),
    ] {
        if given {
            return Err(format!(
                "--profile native does not take {option} yet: {other_user}, and {why}"
            ));
        }
    }
    if args.observed() {
        // bn-1szh: the observer judges every effect of the run against what
        // was granted, by kernel identity; these are not bound yet.
        for (given, option, why) in [
            (
                args.without_limits,
                "--without-limits",
                "the observer needs the run's own cgroup, for the guard and to freeze and end the run",
            ),
            (
                args.workspace_copy.is_some() || args.workspace_overlay.is_some(),
                "a workspace",
                "the observer cannot yet tell the workspace's filesystem from the host's",
            ),
        ] {
            if given {
                return Err(format!(
                    "--profile observed-native does not take {option} yet: {why}"
                ));
            }
        }
        crate::seccomp::observed_program()?;
    }
    if args.without_landlock {
        // The root brings in the host's /usr. Read-only stops writes, not
        // connect(2): only Landlock keeps the command from a pathname Unix
        // socket there, one made after the start included.
        return Err(
            "--profile native does not take --without-landlock: the private root brings in the host's /usr, and without Landlock nothing would keep the command from a host Unix socket there"
                .into(),
        );
    }
    Ok(())
}

/// `--expose` and `--display`, checked: every path exists, none lies in a
/// `--hide` path.
fn check_exposed(args: &RunArgs) -> Result<(Vec<PathBuf>, Vec<PathBuf>), String> {
    let mut exposed = Vec::new();
    for p in &args.expose {
        exposed.push(sockets::check_expose(p)?);
    }
    let mut display = Vec::new();
    if args.display {
        let env = |k: &str| std::env::var(k).ok();
        let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
        for p in sockets::display_paths(
            env("WAYLAND_DISPLAY").as_deref(),
            env("DISPLAY").as_deref(),
            env("XAUTHORITY").as_deref(),
            runtime_dir.as_deref(),
        )? {
            display.push(sockets::check_expose(&p)?);
        }
    }
    exposed.extend(display.iter().cloned());
    exposed.sort();
    exposed.dedup();
    for h in &args.hide {
        let Ok(hidden) = std::fs::canonicalize(h) else {
            continue;
        };
        if let Some(e) = exposed.iter().find(|e| e.starts_with(&hidden)) {
            return Err(format!(
                "{} is both exposed and inside --hide {}; give one or the other",
                e.display(),
                h.display()
            ));
        }
    }
    Ok((exposed, display))
}

/// The approval from `--pass`, narrowed by `--only` and `--until`.
fn check_pass(args: &RunArgs, path: &Path, now: OffsetDateTime) -> Result<FromPass, String> {
    if !args.allow.is_empty() {
        return Err(PASS_AND_ALLOW.into());
    }
    if args.no_network {
        return Err(
            "--no-network and --pass contradict each other: --no-network allows no destination at all; give one or the other"
                .into(),
        );
    }
    let mut from_pass = pass::load(path, &args.only, now)?;
    if let Some(text) = &args.until {
        let until = EndsAt::parse(text).map_err(|e| e.to_string())?;
        check_until_in_pass(until, from_pass.identity.valid_until)?;
        from_pass.approval.ends_at = Some(until);
    }
    from_pass.watch.require_enforced = args.require_enforced;
    from_pass.watch.pass_hosts = args.pass_hosts;
    if let Some(ms) = args.pass_recheck_ms {
        from_pass.watch.interval =
            Duration::from_millis(ms).clamp(MIN_RECHECK_INTERVAL, RECHECK_INTERVAL);
    }
    Ok(from_pass)
}

/// Refuses an `--until` later than the pass's `valid_until`.
fn check_until_in_pass(until: EndsAt, valid_until: OffsetDateTime) -> Result<(), String> {
    if until.at() > valid_until {
        return Err(format!(
            "--until {} is later than the pass's valid_until {}; --until can only end the run earlier than the window the owner approved. Leave --until out to run until {}",
            until.to_rfc3339(),
            crate::hallpass_local::stamp(valid_until),
            crate::hallpass_local::stamp(valid_until)
        ));
    }
    Ok(())
}

/// Every `--host` address, and every address `--pass-hosts` took from the
/// pass, must be in a destination of the pass that is in use. A host name
/// the pass mentions grants nothing. `pass_hosts`: the option was given, so
/// the refusal does not suggest it.
fn check_pass_hosts(
    hosts: &[HostEntry],
    from_pass: &FromPass,
    pass_hosts: bool,
) -> Result<(), String> {
    for h in hosts {
        if !from_pass.approval.covers_addr(h.addr) {
            return Err(format!(
                "--host {}={}: {} is not in any destination of the pass in use ({}), for any port, so the name would lead to an address nobody approved; map the name to an address the pass lists{}{}",
                h.name,
                h.addr,
                h.addr,
                from_pass.identity.labels.join(", "),
                from_pass.approval.edge_hint(h.addr),
                hostname_hint(&from_pass.named, &[], !pass_hosts)
            ));
        }
    }
    Ok(())
}

/// Names the pass mentions that no `--host` maps: they are not resolved.
/// With `suggest_pass_hosts`, also says that `--pass-hosts` maps the ones
/// on a single address.
fn hostname_hint(
    named: &[NamedDestination],
    hosts: &[HostEntry],
    suggest_pass_hosts: bool,
) -> String {
    let unmapped: Vec<&NamedDestination> = named
        .iter()
        .filter(|n| {
            !hosts
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case(&n.hostname))
        })
        .collect();
    if unmapped.is_empty() {
        return String::new();
    }
    let list: Vec<String> = unmapped
        .iter()
        .map(|n| {
            let addr = if n.address.is_some() {
                n.destination.clone()
            } else {
                format!("ADDR-IN-{}", n.destination)
            };
            format!("--host {}={addr} (destination {})", n.hostname, n.label)
        })
        .collect();
    let option = if suggest_pass_hosts && unmapped.iter().any(|n| n.address.is_some()) {
        "; --pass-hosts maps the name of each single-address destination to its address"
    } else {
        ""
    };
    format!(
        "; host names in the pass grant nothing and are not resolved; if the tool needs them, map them with {}{option}",
        list.join(", ")
    )
}

/// `--env`, `--ro` and `--workspace-copy` or `--workspace-overlay`, checked.
struct NativeInputs {
    env: Vec<crate::environ::EnvArg>,
    grants: Vec<crate::grants::Object>,
    substitutes: Vec<crate::grants::Object>,
    own_copy: Option<crate::grants::Object>,
    workspace: Option<crate::grants::Object>,
    workspace_kind: crate::workspace::Kind,
    write_max: Option<crate::overlay::Bound>,
    limits: Option<crate::cgroup::Limits>,
}

fn native_inputs(args: &RunArgs, subordinate: bool) -> Result<NativeInputs, String> {
    let env = parse_env(&args.env)?;
    let (grants, substitutes) = check_grants(args, subordinate)?;
    // Under the native profile only: the default profile has no private
    // root, and with --identity caller the command runs with your groups.
    let own_copy = (args.native() && subordinate)
        .then(|| crate::grants::own_copy(&grants, &substitutes))
        .flatten();
    let (workspace, workspace_kind) = check_workspace(args, &grants)?;
    let limits = check_limits(args)?;
    let write_max = check_write_max(args, workspace.is_some(), limits.as_ref())?;
    Ok(NativeInputs {
        env,
        grants,
        substitutes,
        own_copy,
        workspace,
        workspace_kind,
        write_max,
        limits,
    })
}

/// The start line's words for the bound of the workspace's changes.
fn upper_clause(
    bound: Option<crate::overlay::Bound>,
    limits: Option<&crate::cgroup::Limits>,
) -> String {
    let Some(b) = bound else {
        return "with no bound recorded".into();
    };
    let counted = limits.map_or_else(
        || "with --without-limits, no memory ceiling counts it".to_owned(),
        |l| {
            format!(
                "counted against the memory ceiling ({})",
                crate::cgroup::human(l.memory_max)
            )
        },
    );
    format!(
        "at most {} and {} inodes (--write-max; past either, writes fail with no space left on device), {counted}",
        crate::cgroup::human(b.bytes),
        b.inodes
    )
}

/// `--write-max`: the bound of the workspace's changes (its overlay's upper
/// tmpfs), by default the memory ceiling, or
/// [`crate::cgroup::DEFAULT_MEMORY_MAX`] without one, so that it is finite
/// with `--without-limits` too; refused without a workspace.
fn check_write_max(
    args: &RunArgs,
    workspace: bool,
    limits: Option<&crate::cgroup::Limits>,
) -> Result<Option<crate::overlay::Bound>, String> {
    if !workspace {
        return if args.write_max.is_some() {
            Err("--write-max bounds the changes to a workspace: it needs --workspace-copy or --workspace-overlay".into())
        } else {
            Ok(None)
        };
    }
    let bytes = match args.write_max.as_deref() {
        Some(text) => crate::cgroup::parse_size(text).map_err(|e| format!("--write-max: {e}"))?,
        None => limits.map_or(crate::cgroup::DEFAULT_MEMORY_MAX, |l| l.memory_max),
    };
    crate::overlay::Bound::of(bytes).map(Some)
}

/// `--memory-max` and `--tasks-max`: the native profile's ceilings, its
/// defaults where not given; refused without the profile (bn-3pl).
fn check_limits(args: &RunArgs) -> Result<Option<crate::cgroup::Limits>, String> {
    if !args.native() {
        if args.memory_max.is_some() || args.tasks_max.is_some() || args.without_limits {
            return Err(
                "--memory-max, --tasks-max and --without-limits are for --profile native: the default profile runs in no cgroup of its own"
                    .into(),
            );
        }
        return Ok(None);
    }
    if args.without_limits {
        if args.memory_max.is_some() || args.tasks_max.is_some() {
            return Err("--without-limits contradicts --memory-max and --tasks-max".into());
        }
        return Ok(None);
    }
    let memory_max = args
        .memory_max
        .as_deref()
        .map(crate::cgroup::parse_size)
        .transpose()
        .map_err(|e| format!("--memory-max: {e}"))?
        .unwrap_or(crate::cgroup::DEFAULT_MEMORY_MAX);
    let tasks_max = args.tasks_max.unwrap_or(crate::cgroup::DEFAULT_TASKS_MAX);
    if tasks_max == 0 {
        return Err("--tasks-max 0 would leave the command no process".into());
    }
    Ok(Some(crate::cgroup::Limits {
        memory_max,
        tasks_max,
    }))
}

/// How long a native run spends removing what killed runs left before it
/// starts; the rest waits for the next run or `playpen cleanup`.
const REAP_AT_LAUNCH: std::time::Duration = std::time::Duration::from_secs(5);

/// Runs `playpen cleanup --quiet` in a process group of its own, which says
/// what it removed on the shared stderr, and kills the group once
/// [`REAP_AT_LAUNCH`] has passed (review cr-29q25e): a large copy or a
/// stalled mapping tool cannot hold the launch. What it had not finished
/// stays dead for the next run.
fn reap_at_launch() {
    use std::os::unix::process::CommandExt as _;
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            sayln!("playpen: cannot look for what killed runs left: {e}");
            return;
        }
    };
    let child = std::process::Command::new(exe)
        .args(["cleanup", "--quiet"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .process_group(0)
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            sayln!("playpen: cannot look for what killed runs left: {e}");
            return;
        }
    };
    if ended_within(&child, REAP_AT_LAUNCH) {
        // It has ended: this reaps it at once.
        let _ = crate::sandbox::wait_within(&mut child, Duration::ZERO, true);
        return;
    }
    // Killed with its group, and reaped within `REAP_WAIT`: one that
    // `SIGKILL` does not end is left and named, never waited for
    // (bn-3cwg).
    let left = crate::sandbox::wait_within(&mut child, Duration::ZERO, true)
        .err()
        .and_then(|e| {
            e.split_once("; it was left running: ")
                .map(|(_, w)| w.to_owned())
        })
        .map_or_else(String::new, |w| format!(" (it was left running: {w})"));
    sayln!(
        "playpen: stopped removing what killed runs left after {} s{left}; the rest waits for the next run or `playpen cleanup`",
        REAP_AT_LAUNCH.as_secs()
    );
}

/// Whether `child` has ended within `limit`, without reaping it, so its ID
/// names it until it is waited for. Polls a pidfd: the launch goes on as
/// soon as the child ends, and no thread is started, since the launcher
/// must be single-threaded to create a user namespace (bn-1ho). A pidfd
/// that cannot be had counts as not ended, so the child is stopped.
fn ended_within(child: &std::process::Child, limit: std::time::Duration) -> bool {
    use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};
    let Ok(pid) = libc::pid_t::try_from(child.id()) else {
        return false;
    };
    // SAFETY: pidfd_open takes a process ID and flags and returns a new
    // descriptor or -1.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    let Ok(fd) = i32::try_from(fd) else {
        return false;
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: the descriptor was just returned and nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    readable_within(limit, |ms| {
        let mut fds = [nix::poll::PollFd::new(
            fd.as_fd(),
            nix::poll::PollFlags::POLLIN,
        )];
        nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(ms))
    })
}

/// Calls `poll` with what is left of `limit` in milliseconds until it
/// reports a ready descriptor (true) or `limit` has passed (false). An
/// interrupted call is retried only while time is left, so a `poll` that
/// is always interrupted, as under a filter that makes it fail with EINTR,
/// still ends at the limit (review cr-236pg9). Any other error is false.
fn readable_within(
    limit: std::time::Duration,
    mut poll: impl FnMut(u16) -> nix::Result<i32>,
) -> bool {
    let deadline = std::time::Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let ms = u16::try_from(left.as_millis()).unwrap_or(u16::MAX);
        match poll(ms) {
            Ok(n) if n > 0 => return true,
            Ok(_) | Err(nix::errno::Errno::EINTR) if left.is_zero() => return false,
            Ok(_) | Err(nix::errno::Errno::EINTR) => {}
            Err(_) => return false,
        }
    }
}

/// `playpen cleanup`: 0 when nothing dead is left, 1 otherwise. The lines
/// go to stderr in every format; in JSON, stdout gets one object
/// ([`cleanup_json`]) and nothing else.
fn cleanup(quiet: bool, format: Format) -> i32 {
    let runs = match crate::workspace::runs_dir() {
        Ok(r) => r,
        Err(e) => {
            sayln!("playpen: {e}");
            if format == Format::Json {
                let reaped = crate::reap::Reaped {
                    error: Some(e),
                    ..crate::reap::Reaped::default()
                };
                outln!("{}", cleanup_json(None, &reaped, None, false));
            }
            return EXIT_ERROR;
        }
    };
    let reaped = crate::reap::reap(&runs);
    // The IDs after the copies, which they may own; said after them too.
    let ids = sweep_slots(&runs);
    let (live, live_elsewhere) = live_runs(&runs, &reaped, ids.as_ref());
    let lines = reaped.lines();
    if lines.is_empty() && !quiet {
        sayln!(
            "playpen: nothing left by killed runs in {}{}{}",
            runs.display(),
            if live > 0 {
                format!("; {live} run(s) still alive, left alone")
            } else {
                String::new()
            },
            if live_elsewhere > 0 {
                format!("; {live_elsewhere} run(s) alive under other caches")
            } else {
                String::new()
            }
        );
    }
    for line in &lines {
        sayln!("{line}");
    }
    let ids_unfinished = match &ids {
        Some(Ok(s)) => {
            let (lines, unfinished) = swept_outcome(s, quiet);
            for line in lines {
                sayln!("{line}");
            }
            unfinished
        }
        Some(Err(e)) => {
            sayln!("playpen: cannot look for the IDs killed runs held: {e}");
            true
        }
        None => false,
    };
    let complete = !reaped.left_something() && !ids_unfinished;
    if format == Format::Json {
        outln!(
            "{}",
            cleanup_json(Some(&runs), &reaped, ids.as_ref(), complete)
        );
    }
    if complete { 0 } else { EXIT_ERROR }
}

/// The live runs a cleanup of `runs` left alone (bn-6f33): those of `runs`,
/// and those of other runs directories (other caches'). A run of `runs` is
/// alive when its directory's lock is held or its directory is being made
/// (`reaped`), or when it holds a slot naming `runs` (`ids`), as a native
/// run without a workspace copy does; a run with both is counted once, by
/// its launcher's process ID, which names both. The runs of other runs
/// directories are those holding slots. A run with neither a directory nor
/// a slot (`--identity caller` without a copy) holds no lock and is not
/// counted.
fn live_runs(
    runs: &Path,
    reaped: &crate::reap::Reaped,
    ids: Option<&Result<crate::slots::Swept, String>>,
) -> (usize, usize) {
    let alive = match ids {
        Some(Ok(s)) => s.alive.as_slice(),
        _ => &[],
    };
    let here = alive
        .iter()
        .filter(|(dir, pid)| dir == runs && !reaped.live_launchers.contains(pid))
        .count();
    let elsewhere = alive.iter().filter(|(dir, _)| dir != runs).count();
    (reaped.live + here, elsewhere)
}

/// The JSON result of `playpen cleanup` (spec 4.4.2): what it removed, what
/// it could not and why, the runs alive it left alone, and the IDs it freed
/// or kept. `ids` is null when the IDs were not looked at.
fn cleanup_json(
    runs: Option<&Path>,
    reaped: &crate::reap::Reaped,
    ids: Option<&Result<crate::slots::Swept, String>>,
    complete: bool,
) -> serde_json::Value {
    use serde_json::json;
    let ids_in = ids;
    let ids = ids.map(|ids| match ids {
        Ok(s) => json!({
            "freed": s.freed,
            "kept": s.kept.iter().map(|(uid, why)| json!({"uid": uid, "error": why})).collect::<Vec<_>>(),
            "unjudged": s.unjudged,
            "held": s.held,
            "error": null,
        }),
        Err(e) => json!({
            "freed": [], "kept": [], "unjudged": [], "held": [], "error": e,
        }),
    });
    let elsewhere = match ids_in {
        Some(Ok(s)) => elsewhere_by_dir(s),
        _ => Vec::new(),
    };
    let (live, live_elsewhere) =
        runs.map_or((reaped.live, 0), |runs| live_runs(runs, reaped, ids_in));
    let here = reaped.left_something()
        || match ids_in {
            Some(Ok(s)) => !s.kept.is_empty() || !s.unjudged.is_empty(),
            Some(Err(_)) => true,
            None => false,
        };
    let mut advice = Vec::new();
    if !complete && (here || elsewhere.is_empty()) {
        advice.push(json!({
            "level": "warn",
            "type": "unfinished",
            "message": "Something killed runs left remains or could not be looked for: read not_removed, error and ids. Fix the cause named, then run playpen cleanup again.",
        }));
    }
    if !complete {
        for (dir, _) in &elsewhere {
            let command = cleanup_command(dir);
            advice.push(json!({
                "level": "warn",
                "type": "elsewhere",
                "runs_dir": dir.display().to_string(),
                "command": command,
                "message": format!(
                    "A killed run left something under another cache's runs directory, {}, which this cleanup does not sweep: run {} to remove it and free its IDs.",
                    dir.display(),
                    command.as_deref().map_or_else(
                        || "playpen cleanup with the XDG_CACHE_HOME whose runs directory that is".to_owned(),
                        |c| format!("`{c}`"),
                    )
                ),
            }));
        }
    }
    json!({
        "runs_dir": runs.map(|r| r.display().to_string()),
        "removed": reaped.removed.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "not_removed": reaped.failed.iter().map(|(p, why)| json!({"path": p.display().to_string(), "error": why})).collect::<Vec<_>>(),
        "live": live,
        "live_elsewhere": live_elsewhere,
        "error": reaped.error,
        "ids": ids,
        "elsewhere": elsewhere.iter().map(|(dir, ids)| json!({
            "runs_dir": dir.display().to_string(),
            "command": cleanup_command(dir),
            "ids": ids.iter().map(|(uid, why)| json!({"uid": uid, "error": why})).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "complete": complete,
        "advice": advice,
    })
}

/// The dead runs' slots a sweep found naming other runs directories,
/// grouped by runs directory, in the order first seen.
fn elsewhere_by_dir(s: &crate::slots::Swept) -> Vec<(PathBuf, Vec<(u32, String)>)> {
    let mut out: Vec<(PathBuf, Vec<(u32, String)>)> = Vec::new();
    for (dir, uid, why) in &s.elsewhere {
        match out.iter_mut().find(|(d, _)| d == dir) {
            Some((_, ids)) => ids.push((*uid, why.clone())),
            None => out.push((dir.clone(), vec![(*uid, why.clone())])),
        }
    }
    out
}

/// The command that cleans the runs directory `runs` of another cache:
/// `XDG_CACHE_HOME=CACHE playpen cleanup`, the cache quoted for a POSIX
/// shell. `None` when `runs` is not a cache's `playpen/runs`, as no
/// playpen names one.
fn cleanup_command(runs: &Path) -> Option<String> {
    if !runs.is_absolute() || !runs.ends_with("playpen/runs") {
        return None;
    }
    let cache = runs.parent()?.parent()?.to_str()?;
    let bare = !cache.is_empty()
        && cache
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-+:,@%".contains(&b));
    let cache = if bare {
        cache.to_owned()
    } else {
        format!("'{}'", cache.replace('\'', "'\\''"))
    };
    Some(format!("XDG_CACHE_HOME={cache} playpen cleanup"))
}

/// Frees the IDs of killed runs once nothing of theirs is left (bn-3g9).
/// `None` when the caller has no slots: no subordinate range or no runtime
/// directory; an error when the slots could not be read.
fn sweep_slots(runs: &Path) -> Option<Result<crate::slots::Swept, String>> {
    let (uids, gids) = crate::identity::caller_ranges().ok()?;
    let slots = crate::slots::dir().ok()?;
    Some(crate::slots::sweep(uids, gids, runs, &slots))
}

/// What cleanup says of a sweep, and whether it is unfinished: an ID kept
/// out of use, or one not judged because another playpen process held its
/// lock throughout (review cr-2dzf3g). Runs alive now (`held`) are neither.
/// Not judged is not said under `--quiet`, at launch, where a run starting
/// is the usual holder; the exit status still says so.
fn swept_outcome(s: &crate::slots::Swept, quiet: bool) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    if !s.freed.is_empty() {
        lines.push(format!(
            "playpen: freed {} ID(s) that killed runs held: {}",
            s.freed.len(),
            s.freed
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    for (uid, why) in &s.kept {
        lines.push(format!(
            "playpen: user ID {uid}, which a killed run held, stays out of use: {why}"
        ));
    }
    if !quiet {
        for uid in &s.unjudged {
            lines.push(format!(
                "playpen: user ID {uid} was not judged: the run that had it has ended, but another process held its lock throughout; `playpen cleanup` looks again"
            ));
        }
    }
    // Another cache's dead runs are its cleanup's; said, not swept
    // (bn-20mt). Not said under --quiet, at launch, where it would repeat
    // on every run; the exit status still says so.
    if !quiet {
        for (dir, ids) in elsewhere_by_dir(s) {
            lines.push(format!(
                "playpen: user ID(s) {}, which killed runs held, are kept for {}, the runs directory of another cache, which this cleanup does not sweep: {}; {}",
                ids.iter()
                    .map(|(uid, _)| uid.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                dir.display(),
                ids.iter()
                    .map(|(_, why)| why.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
                cleanup_command(&dir).map_or_else(
                    || "run playpen cleanup with the XDG_CACHE_HOME whose runs directory that is".to_owned(),
                    |c| format!("run `{c}`"),
                )
            ));
        }
    }
    (
        lines,
        !s.kept.is_empty() || !s.unjudged.is_empty() || !s.elsewhere.is_empty(),
    )
}

/// The `--workspace-copy` host path, which the plan has only with one.
fn run_host(w: Option<&crate::grants::Object>) -> PathBuf {
    w.map_or_else(PathBuf::new, |o| o.path.clone())
}

/// Copies the `--workspace-copy` tree for the run ([`crate::workspace`]),
/// or imports the `--workspace-overlay` tree by reflink, and says what was
/// copied. With an overlay for a subordinate ID, the kernel is asked first
/// whether it can give that ID its view ([`crate::overlay::check_idmap`]).
fn copy_workspace(
    w: &crate::grants::Object,
    kind: crate::workspace::Kind,
    subordinate: bool,
    write_max: Option<crate::overlay::Bound>,
) -> Result<(crate::workspace::RunDir, crate::report::WorkspaceReport), String> {
    use crate::workspace::Kind;
    if kind == Kind::Overlay && subordinate {
        crate::overlay::check_idmap()?;
    }
    let runs = crate::workspace::runs_dir().map_err(|e| kind.named(e))?;
    let (run, c) = crate::workspace::prepare(w, &runs, kind)?;
    #[expect(clippy::cast_precision_loss, reason = "a size shown in MiB")]
    let mib = c.bytes as f64 / (1024.0 * 1024.0);
    let mut line = match kind {
        Kind::Copy => format!(
            "playpen: copied {} ({} file(s), {mib:.1} MiB) to work in, in {} ms",
            w.path.display(),
            c.files,
            c.millis
        ),
        Kind::Overlay => format!(
            "playpen: imported {} by reflink ({} file(s), {mib:.1} MiB shared with it, not copied) as the overlay's lower layer, in {} ms",
            w.path.display(),
            c.files,
            c.millis
        ),
    };
    if !c.skipped.is_empty() {
        let _ = write!(line, "; left out: {}", crate::workspace::listed(&c.skipped));
    }
    sayln!("{line}");
    let seen = crate::report::WorkspaceReport {
        mode: kind.name(),
        lower: (kind == Kind::Overlay).then_some("reflink import"),
        upper: write_max.map(|b| crate::report::UpperReport {
            held_in: "memory",
            max_bytes: b.bytes,
            max_inodes: b.inodes,
        }),
        source: w.path.display().to_string(),
        input: "captured bytes",
        files: c.files,
        dirs: c.dirs,
        symlinks: c.symlinks,
        hard_links: c.hard_links,
        bytes: c.bytes,
        copy_ms: c.millis,
        skipped: c
            .skipped
            .iter()
            .map(|(p, why)| format!("{} ({why})", p.display()))
            .collect(),
        removed: false,
    };
    Ok((run, seen))
}

/// Removes the run's directory once the run has ended. Stage I removed the
/// copy, which the caller could not; what is left is the caller's.
fn remove_workspace(
    run: crate::workspace::RunDir,
    seen: &mut crate::report::WorkspaceReport,
) -> Result<(), String> {
    let path = run.path.clone();
    let removed = crate::workspace::remove_run_dir(&path);
    drop(run);
    seen.removed = removed.is_ok();
    removed.map_err(|e| {
        format!(
            "{e}; the run's copy is left at {} for playpen to remove later",
            path.display()
        )
    })
}

/// `--workspace-copy` or `--workspace-overlay`: a directory that is not
/// `/`, a home or a directory holding one, nor a directory the private root
/// makes or brings in, and that no `--ro` grant is, lies in, or covers.
fn check_workspace(
    args: &RunArgs,
    grants: &[crate::grants::Object],
) -> Result<(Option<crate::grants::Object>, crate::workspace::Kind), String> {
    use crate::workspace::Kind;
    let (dir, kind) = match (&args.workspace_copy, &args.workspace_overlay) {
        (Some(d), _) => (d, Kind::Copy),
        (None, Some(d)) => (d, Kind::Overlay),
        (None, None) => return Ok((None, Kind::Copy)),
    };
    check_workspace_dir(args, grants, dir, kind)
        .map(|w| (Some(w), kind))
        .map_err(|e| kind.named(e))
}

fn check_workspace_dir(
    args: &RunArgs,
    grants: &[crate::grants::Object],
    dir: &Path,
    kind: crate::workspace::Kind,
) -> Result<crate::grants::Object, String> {
    if !args.native() {
        return Err(format!(
            "{} applies only to --profile native: the default profile works in the host's tree as it is",
            kind.flag()
        ));
    }
    workspace_source(dir, grants)
}

/// A `--workspace-copy` or `--workspace-overlay` source, checked as every
/// profile that copies one needs it: not your home or a directory holding
/// it (through links, and the passwd home as well as `$HOME`), not `/` or
/// a directory the private root makes or brings in, a directory, and
/// holding no `--ro` grant.
fn workspace_source(
    dir: &Path,
    grants: &[crate::grants::Object],
) -> Result<crate::grants::Object, String> {
    use std::os::unix::fs::MetadataExt as _;
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    let private = crate::root::home_for(env_home.as_deref().map(std::path::Path::as_os_str));
    let homes = crate::grants::homes(env_home.as_deref(), &private)?;
    if let Ok(path) = std::fs::canonicalize(dir)
        && let Some(home) = homes.iter().find(|h| h.starts_with(&path))
    {
        return Err(format!(
            "--workspace-copy {}: {} is or holds your home {}; name the project directory itself",
            dir.display(),
            path.display(),
            home.display()
        ));
    }
    let path =
        crate::grants::check(dir, &homes).map_err(|e| e.replacen("--ro", "--workspace-copy", 1))?;
    let meta = std::fs::symlink_metadata(&path)
        .map_err(|e| format!("--workspace-copy {}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!(
            "--workspace-copy {}: {} is not a directory",
            dir.display(),
            path.display()
        ));
    }
    if let Some(g) = grants.iter().find(|g| g.path.starts_with(&path)) {
        return Err(format!(
            "--workspace-copy {}: the grant --ro {} lies in it and would hide the workspace there; grant what the command needs outside it",
            dir.display(),
            g.path.display()
        ));
    }
    Ok(crate::grants::Object {
        path,
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

/// `--ro`: the grants and, for a subordinate ID, the files to substitute.
type Granted = (Vec<crate::grants::Object>, Vec<crate::grants::Object>);

fn check_grants(args: &RunArgs, subordinate: bool) -> Result<Granted, String> {
    if args.ro.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    if !args.native() {
        return Err(
            "--ro applies only to --profile native: the default profile shows the host's tree as it is"
                .into(),
        );
    }
    let env_home = std::env::var_os("HOME").map(PathBuf::from);
    let private = crate::root::home_for(env_home.as_deref().map(std::path::Path::as_os_str));
    let homes = crate::grants::homes(env_home.as_deref(), &private)?;
    let grants = crate::grants::check_all(&args.ro, &homes)?;
    let substitutes = if subordinate {
        crate::grants::plan(&grants)?
    } else {
        Vec::new()
    };
    Ok((grants, substitutes))
}

fn parse_env(args: &[OsString]) -> Result<Vec<crate::environ::EnvArg>, String> {
    args.iter().map(|a| crate::environ::parse(a)).collect()
}

/// `--pass`'s directory and `--pass-broker`, as the command would see them.
fn pass_views(
    args: &RunArgs,
    from_pass: Option<&FromPass>,
    exposed: &[PathBuf],
) -> Result<(Option<PassDirView>, Option<BrokerView>), String> {
    let pass_dir = from_pass
        .map(|p| pass_dir_view(args, p, exposed))
        .transpose()?;
    let broker = if args.pass_broker {
        Some(broker_view(args, exposed)?)
    } else {
        None
    };
    Ok((pass_dir, broker))
}

fn check(args: &RunArgs) -> Result<Checked, String> {
    if args.native() {
        native_refusals(args)?;
    }
    if args.capture.is_some() && args.no_network {
        return Err(
            "--capture and --no-network contradict each other: without a network there is no pasta and no outside interface to capture; give one or the other"
                .into(),
        );
    }
    let now = OffsetDateTime::now_utc();
    let (approval, from_pass) = approval_of(args, now)?;
    let mut hosts = Vec::new();
    for h in &args.host {
        hosts.push(parse_host(h).map_err(|e| e.to_string())?);
    }
    let mut pass_hosts = None;
    match &from_pass {
        Some(p) => {
            check_pass_hosts(&hosts, p, args.pass_hosts)?;
            if args.pass_hosts {
                let taken = pass::pass_hosts(&p.named, &hosts);
                let entries: Vec<HostEntry> =
                    taken.entries.iter().map(|h| h.entry.clone()).collect();
                check_pass_hosts(&entries, p, true)?;
                pass_hosts = Some(taken);
            }
        }
        None => check_hosts(&hosts, &approval).map_err(|e| e.to_string())?,
    }
    let lo_addrs = args
        .lo_addr
        .iter()
        .map(|a| parse_literal_addr(a).map_err(|e| format!("--lo-addr {a:?}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let (exposed, display) = check_exposed(args)?;
    let (pass_dir, broker) = pass_views(args, from_pass.as_ref(), &exposed)?;
    sandbox::check_stdio(!args.without_landlock)?;
    let workload = native_workload(args)?;
    let inputs = native_inputs(args, workload.is_some())?;
    // Last of the checks, before anything is built: the installed service
    // and its guard (bn-1szh).
    let observe = if args.observed() {
        Some(crate::observed::preflight(
            args.observer_config
                .as_deref()
                .unwrap_or_else(|| Path::new(crate::observer::service::CONFIG)),
            workload.as_ref().map(|w| (w.uid, w.gid)),
        )?)
    } else {
        None
    };
    Ok(Checked {
        fixture: args
            .fixture
            .as_deref()
            .map(crate::fixture::Fixture::load)
            .transpose()?,
        new_session: new_session(args),
        approval,
        hosts,
        pass_hosts,
        lo_addrs,
        from_pass,
        pass_dir,
        broker,
        exposed,
        display,
        native: args.native(),
        grants: inputs.grants,
        substitutes: inputs.substitutes,
        own_copy: inputs.own_copy,
        workspace: inputs.workspace,
        workspace_kind: inputs.workspace_kind,
        write_max: inputs.write_max,
        workload,
        env: inputs.env,
        limits: inputs.limits,
        test_open_dir: sandbox::TestOpenDir::from_env(args.native())?,
        observe,
    })
}

/// The run's approval: from `--pass`, or from `--allow` and `--until`;
/// checked active at `now`.
fn approval_of(
    args: &RunArgs,
    now: OffsetDateTime,
) -> Result<(Approval, Option<FromPass>), String> {
    let mut from_pass = None;
    let approval = if let Some(path) = &args.pass {
        let p = check_pass(args, path, now)?;
        let approval = p.approval.clone();
        from_pass = Some(p);
        approval
    } else {
        if !args.only.is_empty() {
            return Err(ONLY_WITHOUT_PASS.into());
        }
        let mut rules = Vec::new();
        for spec in &args.allow {
            rules.push(parse_allow(spec).map_err(|e| e.to_string())?);
        }
        if args.no_network && !rules.is_empty() {
            return Err(
                "--no-network and --allow contradict each other; give one or the other".into(),
            );
        }
        if !args.no_network && rules.is_empty() {
            return Err(
                "no --allow or --pass was given. An empty allow list is almost always a mistake: give the approved destinations with --pass FILE or --allow ADDR:PORT/PROTO, or use --no-network to run with loopback only"
                    .into(),
            );
        }
        let ends_at = args
            .until
            .as_deref()
            .map(EndsAt::parse)
            .transpose()
            .map_err(|e| e.to_string())?;
        Approval::new(rules, ends_at)
    };
    approval.check_active(now).map_err(|e| e.to_string())?;
    Ok((approval, from_pass))
}

/// How the command will see the pass's directory, or why the run is
/// refused: the directory is, or holds, the working directory, or an
/// `--expose` path gives the command the real directory. The command could
/// write there, and after an owner's edit that saves a new file it could
/// read the new pass and put an unrevoked one in its place.
fn pass_dir_view(
    args: &RunArgs,
    from_pass: &FromPass,
    exposed: &[PathBuf],
) -> Result<PassDirView, String> {
    let held = from_pass.watch.dir();
    let given = from_pass.identity.file.display();
    let dir = std::fs::canonicalize(held.path()).map_err(|e| {
        format!(
            "--pass {given}: cannot resolve the pass's directory {}: {e}",
            held.path().display()
        )
    })?;
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|c| std::fs::canonicalize(c).ok());
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let covers: Vec<PathBuf> = sockets::covers(nix::unistd::getuid(), runtime_dir.as_deref())
        .into_iter()
        .map(|c| c.path)
        .collect();
    if dir_hidden(&dir, &args.hide, &covers, exposed, cwd.as_deref()) {
        return Ok(PassDirView::Hidden);
    }
    if args.pass_dir_writable {
        return Ok(PassDirView::Writable(dir));
    }
    let shown = dir.display();
    let risk = "the command could write there, and after an edit that saves a new pass (sed -i and most editors do) read it and put an unrevoked one in its place before the next re-read";
    let accept = "or give --pass-dir-writable to run with that risk";
    let cwd_why = match cwd {
        Some(c) if c == dir => Some(String::from("is the working directory")),
        Some(c) if c.starts_with(&dir) => {
            Some(format!("holds the working directory {}", c.display()))
        }
        _ => None,
    };
    if let Some(why) = cwd_why {
        return Err(format!(
            "--pass {given}: the pass's directory, {shown}, {why}: {risk}. playpen cannot make the directory a command works in read-only or hide it. Move the pass to a directory of its own outside the working directory (playpen then makes that directory read-only for the command, or hides it), {accept}"
        ));
    }
    if let Some(e) = exposed.iter().find(|e| dir.starts_with(e)) {
        return Err(format!(
            "--pass {given}: the pass's directory, {shown}, is inside --expose {}: {risk}. playpen does not narrow what --expose gives the command. Move the pass to a directory of its own outside {}, hide its directory with --hide {shown}, {accept}",
            e.display(),
            e.display()
        ));
    }
    let file = held.file();
    let mut own: Vec<OsString> = vec![
        held.name().to_owned(),
        hallpass::ledger_path(&file)
            .file_name()
            .unwrap_or_default()
            .to_owned(),
    ];
    for p in [&args.report, &args.capture].into_iter().flatten() {
        if let Ok(p) = std::path::absolute(p)
            && let (Some(parent), Some(name)) = (p.parent(), p.file_name())
            && std::fs::canonicalize(parent).is_ok_and(|parent| parent == dir)
        {
            own.push(name.to_owned());
        }
    }
    Ok(if only_entries(&dir, &own) {
        PassDirView::HiddenByPlaypen(dir)
    } else {
        PassDirView::ReadOnly(dir)
    })
}

/// Whether every entry of `dir` has one of the `names`; false when it
/// cannot be listed.
fn only_entries(dir: &Path, names: &[OsString]) -> bool {
    std::fs::read_dir(dir).is_ok_and(|entries| {
        entries
            .map(|e| e.map(|e| e.file_name()))
            .all(|name| name.is_ok_and(|n| names.contains(&n)))
    })
}

fn enforce_coverage(args: &RunArgs, checked: &Checked) -> Result<(), String> {
    let Some(pass) = checked.from_pass.as_ref().filter(|_| args.require_enforced) else {
        return Ok(());
    };
    let c = &pass.coverage;
    if c.fully_enforced() {
        return Ok(());
    }
    let mut what = Vec::new();
    if !c.external_names.is_empty() {
        what.push(format!(
            "name restrictions on destinations: {}",
            c.external_names.join(", ")
        ));
    }
    if !c.external_ceilings.is_empty() {
        what.push(format!(
            "application ceilings: {}",
            c.external_ceilings.join(", ")
        ));
    }
    Err(format!(
        "--require-enforced: selected names or application ceilings require an external enforcer ({})",
        what.join("; ")
    ))
}

struct StderrEvents<'a> {
    pipe: &'a EventPipe,
    args: &'a RunArgs,
    start_line: StartLine,
    until: Option<String>,
    /// When the command was released.
    started_at: Option<OffsetDateTime>,
    /// When the supervisor learned that the command had ended.
    ended_at: Option<OffsetDateTime>,
    /// With `--live-drops`: destinations printed so far.
    live_shown: usize,
    /// With `--live-drops`: the addresses and protocols seen so far, and
    /// how many new ones were printed past the first lines.
    live_addresses: std::collections::BTreeSet<(String, String)>,
    live_new_addresses: usize,
    /// The sandbox's VSOCK mode, once C has found it.
    vsock: Option<crate::vsock::Mode>,
    /// Native: what ends the run if playpen dies, once S has said.
    launcher_death: Option<crate::hold::LauncherDeath>,
    /// Native: P saw the run's PID namespace end (bn-33em).
    namespace_ended: bool,
}

impl Events for StderrEvents<'_> {
    fn in_setup_child(&mut self) {
        self.pipe.close();
    }
    fn backlog(&self) -> Option<std::cell::Ref<'_, std::fs::File>> {
        self.pipe.backlog()
    }
    fn flush(&mut self) {
        self.pipe.flush();
    }
    fn before_start(&mut self) -> Result<(), String> {
        if self.args.expect_plan.is_some() || self.args.require_enforced {
            let current = check(self.args)?;
            enforce_coverage(self.args, &current)?;
            preview::match_pin(self.args, &current)?;
        }
        Ok(())
    }

    fn starting(&mut self) {
        self.pipe.send("starting", &serde_json::Value::Null);
        sayln!("{}", self.start_line.render(self.vsock));
    }
    fn vsock(&mut self, mode: crate::vsock::Mode) {
        self.vsock = Some(mode);
    }
    fn launcher_death(&mut self, how: crate::hold::LauncherDeath) {
        self.launcher_death = Some(how);
    }
    fn namespace_ended(&mut self) {
        self.namespace_ended = true;
    }
    fn released(&mut self, at: OffsetDateTime) {
        self.started_at = Some(at);
    }
    fn ended(&mut self, at: OffsetDateTime) {
        self.ended_at = Some(at);
    }
    fn until_reached(&mut self, cut: &sandbox::Cut) {
        self.pipe.send(
            "stopping",
            &serde_json::json!({"reason":"expiry","egress_closed":*cut == sandbox::Cut::Closed}),
        );
        sayln!(
            "playpen: the approval ended at {}; {}",
            self.until.as_deref().unwrap_or("?"),
            stopping(cut)
        );
    }
    fn own_addresses(&mut self, addresses: &[std::net::IpAddr]) {
        let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        let (verb, it) = if list.len() == 1 {
            ("is", "it")
        } else {
            ("are", "them")
        };
        sayln!(
            "playpen: NOTE: {} {verb} approved, but the sandbox has the same address on its own interface (it gets this host's addresses), so connections to {it} stay inside the sandbox and do not reach this host. A service on this host is reachable only at an address the sandbox does not have (docs/DESIGN.md, \"The host's own addresses\")",
            list.join(", ")
        );
    }
    fn uncounted(&mut self, why: &str) {
        sayln!(
            "playpen: NOTE: {why}. The drop counts of this run are incomplete: --fail-on-drop says unknown, and --on-drop and --live-drops do not see these packets"
        );
    }
    fn pass_edited(&mut self, message: &str) {
        sayln!("playpen: {message}");
    }
    fn pass_withdrawn(&mut self, reason: &str, cut: &sandbox::Cut) {
        self.pipe.send(
            "stopping",
            &serde_json::json!({"reason":"pass_withdrawn","egress_closed":*cut == sandbox::Cut::Closed}),
        );
        sayln!("playpen: {reason}; {}", stopping(cut));
    }
    fn denied(&mut self, denied: &crate::live_drops::Denied) {
        let dest = &denied.dest;
        self.pipe.send(
            "denied",
            &serde_json::json!({"address": dest.address, "protocol": dest.protocol,
                "port": dest.port, "packets": dest.packets, "record": denied.record}),
        );
        if !self.args.live_drops {
            return;
        }
        let shown = crate::live_drops::SHOWN;
        let port = match denied.record {
            crate::live_drops::RecordKind::Destination => "",
            crate::live_drops::RecordKind::Address => ", port not recorded",
        };
        let new_address = self
            .live_addresses
            .insert((dest.address.clone(), dest.protocol.clone()));
        self.live_shown += 1;
        if self.live_shown <= shown {
            sayln!(
                "playpen: dropped: {}{port} (not approved)",
                tripwire::destination(dest)
            );
            return;
        }
        if self.live_shown == shown + 1 {
            sayln!("playpen: dropped: more than {shown} destinations; see the summary at the end");
        }
        // Past the first lines, a new address still gets one: a sweep of
        // one address's ports cannot hide another address from stderr.
        if new_address {
            self.live_new_addresses += 1;
            if self.live_new_addresses <= shown {
                sayln!(
                    "playpen: dropped: {}{port} (not approved; a new address)",
                    tripwire::destination(dest)
                );
            } else if self.live_new_addresses == shown + 1 {
                sayln!(
                    "playpen: dropped: more than {shown} further addresses; see the summary at the end"
                );
            }
        }
    }
    fn denied_unreadable(&mut self, why: &str) {
        if self.args.live_drops {
            sayln!(
                "playpen: could not read the drop counter while the command runs: {why}; playpen tries again every {} s, and the summary at the end reports the drops as usual",
                crate::live_drops::INTERVAL.as_secs()
            );
        }
    }
    fn tripped(&mut self, tripped_by: &[crate::ruleset::DroppedDest], cut: Option<&sandbox::Cut>) {
        let on_drop = self.args.on_drop.unwrap_or(OnDrop::Cut);
        let reason = tripwire::reason(tripped_by, on_drop);
        match cut {
            Some(cut) => {
                self.pipe.send(
                    "stopping",
                    &serde_json::json!({"reason":"drop","egress_closed":*cut == sandbox::Cut::Closed}),
                );
                sayln!("playpen: {reason}; {}", stopping(cut));
            }
            None => sayln!(
                "playpen: {reason}; the firewall now refuses all traffic but loopback, and the command keeps running"
            ),
        }
    }
}

/// The rest of the notice that the command is being stopped.
fn stopping(cut: &sandbox::Cut) -> String {
    match cut {
        sandbox::Cut::Closed => format!(
            "the firewall now refuses all traffic but loopback; sending SIGTERM to the command (SIGKILL in {} s)",
            sandbox::GRACE.as_secs()
        ),
        sandbox::Cut::Failed(why) => format!(
            "egress could not be closed in the firewall ({why}), so the command is killed now with SIGKILL, without the grace"
        ),
    }
}

/// Where the native profile's Landlock rules let the command write
/// ([`crate::landlock::native_rules`]), as the start line says it: every
/// rule with a right beyond reading and executing, as the report lists
/// them (review bn-1gw F6).
const NATIVE_WRITES: &str = "Landlock lets the command write only in its home, /tmp, /var/tmp, /dev/shm and its workspace, and to the device nodes already in /dev (it cannot make new ones)";

/// The start-line clauses about host paths under `--profile native`: the
/// command's root holds nothing of the host's tree but `/usr` (read-only),
/// so the masks and guards of the default profile are not applied, and the
/// paths they would act on are named as absent.
fn native_root_clauses(c: &Checked, args: &RunArgs) -> Vec<String> {
    let mut out = vec![format!(
        "private root: the host's /usr read-only, and /etc, /dev, /tmp and an empty home at {} made for the run, /etc with copies of the links in the host's /etc/alternatives where it has one; nothing else of the host's tree; {NATIVE_WRITES}, and keeps it from any host Unix socket",
        crate::root::home_for(std::env::var_os("HOME").as_deref()).display()
    )];
    let mut env = vec![
        "HOME, PATH (entries that exist inside), TERM, LANG, LANGUAGE, LC_*, USER and LOGNAME"
            .to_owned(),
    ];
    let added = crate::environ::names(&c.env);
    if !added.is_empty() {
        env.push(format!("--env {}", added.join(", ")));
    }
    out.push(format!("environment: only {}", env.join(", and ")));
    out.push(c.limits.map_or_else(
        || "no memory or task ceilings (--without-limits)".to_owned(),
        |l| {
            format!(
                "memory: at most {} for all the command's processes, no swap; tasks: at most {} (a cgroup the user manager delegates; your own session could raise them)",
                crate::cgroup::Usage {
                    memory_max: l.memory_max,
                    ..crate::cgroup::Usage::default()
                }
                .memory_text(),
                l.tasks_max
            )
        },
    ));
    if !c.grants.is_empty() {
        let paths: Vec<String> = c
            .grants
            .iter()
            .map(|g| g.path.display().to_string())
            .collect();
        let mut line = format!(
            "read-only at their host paths, without setuid programs or devices: {} (their parent directories' names are visible inside)",
            paths.join(", ")
        );
        if !c.substitutes.is_empty() {
            let _ = write!(
                line,
                "; {} file(s) your subordinate ID could not read are shown as readable copies, listed in the report",
                c.substitutes.len()
            );
        }
        out.push(line);
    }
    if let Some(own) = &c.own_copy {
        out.push(format!(
            "{} is not executable by your subordinate ID: the command sees a copy of it there, the same bytes, which that ID can run",
            own.path.display()
        ));
    }
    if let Some(w) = &c.workspace {
        out.push(match c.workspace_kind {
            crate::workspace::Kind::Copy => format!(
                "workspace: a copy of {} at its host path, owned by the command and its working directory, without setuid programs or devices; the copy is the lower layer of an overlay and is not written, and every change goes to its upper layer, held in memory on a tmpfs no host path reaches, {}; renaming a directory that came from the tree fails (EXDEV: invalid cross-device link), as tools that fall back to copying handle; the host's directory is only read, and the copy and every change are discarded when the run ends",
                w.path.display(),
                upper_clause(c.write_max, c.limits.as_ref())
            ),
            crate::workspace::Kind::Overlay => format!(
                "workspace: an overlay at {}'s host path, owned by the command and its working directory, without setuid programs or devices; its lower layer is this run's reflink import of the directory, which nothing writes, and every change goes to its upper layer, held in memory on a tmpfs no host path reaches, {}; renaming a directory that came from the tree fails (EXDEV: invalid cross-device link), as tools that fall back to copying handle; the host's directory is only read, and the import and every change are discarded when the run ends",
                w.path.display(),
                upper_clause(c.write_max, c.limits.as_ref())
            ),
        });
    }
    if !args.hide.is_empty() {
        out.push(format!(
            "hidden: {} (masked where the private root brings them in, as below /usr; absent otherwise)",
            paths(&args.hide)
        ));
    }
    if let Some(dir) = c.pass_dir.as_ref().and_then(PassDirView::dir) {
        out.push(format!(
            "pass directory: {} (outside the private root)",
            dir.display()
        ));
    }
    out
}

fn paths(list: &[PathBuf]) -> String {
    list.iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// The clause groups about host Unix sockets and paths, one per line:
/// the socket guard, `--expose`, `--hide`, and the display sockets.
///
/// `--capture` adds its file to the hidden paths, but that file is not
/// listed under `hidden:`. The `packet capture:` clause already names it,
/// and the operator did not ask to hide it. The same holds for the pass,
/// its ledger and the `--report` file: playpen always hides them, the
/// operator did not ask, and `hidden:` stays the list the operator typed,
/// as in the plan.
fn sockets_clauses(c: &Checked, args: &RunArgs) -> Vec<String> {
    let mut out = vec![if args.without_landlock {
        String::from(
            "host Unix sockets: hidden under /run, /tmp, /var/tmp and the runtime directory only (--without-landlock); sockets elsewhere stay reachable",
        )
    } else if c.exposed.is_empty() && c.broker.is_some() {
        String::from("host Unix sockets: none reachable but the pass broker's")
    } else if c.exposed.is_empty() {
        String::from("host Unix sockets: none reachable")
    } else if c.broker.is_some() {
        String::from("host Unix sockets: only the exposed ones and the pass broker's")
    } else {
        String::from("host Unix sockets: only the exposed ones")
    }];
    let other: Vec<PathBuf> = c
        .exposed
        .iter()
        .filter(|p| !c.display.contains(p))
        .cloned()
        .collect();
    if !other.is_empty() {
        out.push(format!("exposed: {}", paths(&other)));
    }
    if !args.hide.is_empty() {
        out.push(format!("hidden: {}", paths(&args.hide)));
    }
    if !c.display.is_empty() {
        out.push(format!("display exposed: {}", paths(&c.display)));
    }
    out
}

/// What a listening program at `path` lets a client do, when that is to run
/// programs on the host or take it over; `None` for any other path.
///
/// The name and the directory decide: these daemons keep their sockets at
/// fixed places, and a copy under another name is not known.
fn escape_kind(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    let parent_name = parent.file_name().and_then(|n| n.to_str());
    let in_user_runtime = |dir: &Path| dir.parent().is_some_and(|p| p.ends_with("run/user"));
    match name {
        "bus" if in_user_runtime(parent) => Some("the D-Bus session bus"),
        "system_bus_socket" if parent_name == Some("dbus") => Some("the D-Bus system bus"),
        "private" if parent_name == Some("systemd") => Some("systemd's private socket"),
        "docker.sock" => Some("the Docker daemon's socket"),
        "podman.sock" => Some("the Podman socket"),
        "containerd.sock" => Some("the containerd socket"),
        _ => None,
    }
}

/// The places where the sockets of `escape_kind` live, for the user whose
/// runtime directory is `runtime`.
fn escape_candidates(runtime: Option<&Path>) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [
        "/run/dbus/system_bus_socket",
        "/run/systemd/private",
        "/run/docker.sock",
        "/run/podman/podman.sock",
        "/run/containerd/containerd.sock",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    if let Some(r) = runtime {
        for rel in [
            "bus",
            "systemd/private",
            "docker.sock",
            "podman/podman.sock",
        ] {
            v.push(r.join(rel));
        }
    }
    v
}

/// The NOTE lines for `--expose` paths that let the command run programs on
/// the host: a known socket (`escape_kind`), or a directory that is, or
/// holds, the runtime directory or one of those sockets. `runtime` is the
/// caller's runtime directory.
fn expose_notes(exposed: &[PathBuf], runtime: Option<&Path>) -> Vec<String> {
    let candidates = escape_candidates(runtime);
    let mut out = Vec::new();
    for e in exposed {
        if let Some(kind) = escape_kind(e) {
            out.push(format!(
                "NOTE: --expose {} gives the command {kind}. A program that talks to it can start programs on the host, outside the network filter, the hidden paths and Landlock; expose it only to a command you would also trust with a host shell",
                e.display()
            ));
        } else if e.is_dir()
            && (runtime.is_some_and(|r| r.starts_with(e))
                || candidates.iter().any(|c| c.starts_with(e) && c.exists()))
        {
            out.push(format!(
                "NOTE: --expose {} gives the command every socket in that directory, and it holds or leads to sockets that can start programs on the host (the D-Bus buses, systemd's private socket, docker.sock, podman.sock, containerd). Expose the one socket you need instead",
                e.display()
            ));
        }
    }
    out
}

/// The start line, built before the sandbox and printed once it is ready:
/// a short first line, then one `playpen:   ` line for each further clause
/// group, then the NOTE lines. A CI log filtered by the `playpen:` prefix
/// keeps every line.
struct StartLine {
    /// The first line, then the clause groups.
    lines: Vec<String>,
    /// The NOTE lines, each starting with a newline.
    notes: String,
}

impl StartLine {
    /// The start line as printed. The clause about VM sockets comes last:
    /// C finds the sandbox's VSOCK mode only once the sandbox's namespace
    /// exists, after the rest was built.
    fn render(&self, vsock: Option<crate::vsock::Mode>) -> String {
        let mut lines = self.lines.clone();
        if let Some(mode) = vsock {
            lines.push(mode.clause().to_owned());
        }
        let mut out = String::new();
        for (i, line) in lines.iter().enumerate() {
            if i > 0 {
                let _ = write!(out, "\n{CLAUSE_PREFIX}");
            }
            out.push_str(line);
        }
        out.push_str(&self.notes);
        out
    }
}

/// The start line without the clause about VM sockets (see
/// [`StartLine::render`]).
fn start_line(
    c: &Checked,
    args: &RunArgs,
    capture: Option<&Path>,
    broker: Option<&crate::broker::Broker>,
) -> StartLine {
    let mut lines = start_line_net(c, !args.no_network);
    if let Some(p) = capture {
        lines.push(format!("packet capture: {}", p.display()));
    }
    if args.live_drops {
        lines.push(format!(
            "dropped destinations printed while the command runs (the first {})",
            crate::live_drops::SHOWN
        ));
    }
    if args.report_contacts {
        lines.push("contacted destinations recorded".to_owned());
    }
    // What is recorded first, then what the first drop does.
    match args.on_drop {
        None => {}
        Some(OnDrop::Cut) => lines.push(
            "at the first dropped packet the firewall itself refuses all traffic but loopback, and the command runs on (--on-drop cut)".to_owned(),
        ),
        Some(OnDrop::Stop) => lines.push(
            "at the first dropped packet the firewall itself refuses all traffic but loopback, and playpen stops the command (--on-drop stop)".to_owned(),
        ),
    }
    if private_tty(args) {
        lines.push("private controlling terminal".to_owned());
    } else if c.new_session {
        lines
            .push("the command runs in its own session, without a controlling terminal".to_owned());
    }
    if let Some(w) = &c.workload {
        lines.push(format!(
            "the command runs as user ID {} and group ID {} from your subordinate range, not as you (--profile native)",
            w.uid, w.gid
        ));
    } else if c.native {
        lines.push(
            "the command runs as you (--identity caller): it can read and signal what you can, within the private root below"
                .to_owned(),
        );
    }
    if c.native {
        lines.extend(native_root_clauses(c, args));
        lines.push(
            "the report's native layers are what playpen set up (self diagnostics); nothing outside the run checks what the command did (effects not assessed)"
                .to_owned(),
        );
    } else {
        lines.extend(sockets_clauses(c, args));
        lines.extend(c.pass_dir.as_ref().and_then(PassDirView::clause));
    }
    if let (Some(b), Some(view)) = (broker, &c.broker) {
        lines.extend(broker_clauses(b, view));
    }
    StartLine {
        lines,
        notes: start_notes(c),
    }
}

/// The start-line clauses of `--pass-broker`: the socket, the only path it
/// adds, and the state directory the command cannot reach.
fn broker_clauses(b: &crate::broker::Broker, view: &BrokerView) -> Vec<String> {
    let hidden = if view.hidden_already {
        "hidden from the command already"
    } else {
        "hidden from the command"
    };
    vec![
        format!(
            "pass broker: {}{} ({}, in {}; hallpass {}); the only path it exposes. The command reads the pass and spends from its ledger through it, with no write access to the pass, the ledger or the witness",
            b.command_socket().display(),
            b.run_socket().map_or_else(String::new, |host| format!(
                ", the run's own socket, answering only the command's user ID (on the host: {})",
                host.display()
            )),
            crate::broker::PROTOCOL,
            crate::broker::ENV,
            &crate::broker::HALLPASS_REVISION[..12]
        ),
        format!(
            "hallpass state directory: {} ({hidden}; the broker writes the witness there)",
            view.state.display()
        ),
    ]
}

/// The prefix of each start-line clause after the first line.
const CLAUSE_PREFIX: &str = "playpen:   ";

/// The cloud instance metadata addresses (AWS, GCP, Azure and others use the
/// IPv4 one; AWS also serves the IPv6 one).
const METADATA_ADDRS: [IpAddr; 2] = [
    IpAddr::V4(std::net::Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(std::net::Ipv6Addr::new(
        0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254,
    )),
];

/// The NOTE for each cloud metadata address that a grant covers.
///
/// A grant covers the address when its network contains it and it allows
/// TCP on some port. `--allow` takes link-local addresses because the
/// operator typed them; a pass does not (docs/DESIGN.md).
fn metadata_notes(approval: &Approval) -> Vec<String> {
    METADATA_ADDRS
        .into_iter()
        .filter(|a| {
            approval
                .rules()
                .iter()
                .any(|r| r.proto == crate::approval::Proto::Tcp && r.covers_addr(*a))
        })
        .map(|a| {
            format!(
                "NOTE: the allow list includes {a}, the cloud instance metadata address; a command that reaches it may read this machine's cloud credentials"
            )
        })
        .collect()
}

/// The NOTE for a host where the sandbox's core-file limit of 1 byte does not
/// keep a crashing command's memory on the host side (docs/spec.md, section
/// 5, step 4). `pattern` is `/proc/sys/kernel/core_pattern`, or `None` when it
/// cannot be read. A pattern starting with `@` (or `@@`) names a coredump
/// socket, which the kernel connects to whatever the limit is; a file name
/// or a `|` pipe is covered by the limit and needs no note.
fn core_pattern_note(pattern: Option<&str>) -> Option<String> {
    match pattern.map(str::trim_start) {
        None => Some(
            "cannot read /proc/sys/kernel/core_pattern, so whether a crashing command's memory can reach a core handler on this host is unknown"
                .into(),
        ),
        Some(p) if p.starts_with('@') => Some(format!(
            "this host's core_pattern is a coredump socket ({}): if the command crashes, the kernel can send its memory to the program listening there, whatever the sandbox's core-file limit is",
            p.split_whitespace().next().unwrap_or(p)
        )),
        Some(_) => None,
    }
}

/// The NOTE lines that follow the start line, each starting with a newline.
fn start_notes(c: &Checked) -> String {
    let mut out = String::new();
    let pattern = std::fs::read_to_string("/proc/sys/kernel/core_pattern").ok();
    if let Some(note) = core_pattern_note(pattern.as_deref()) {
        let _ = write!(out, "\nplaypen: NOTE: {note}");
    }
    for note in metadata_notes(&c.approval) {
        let _ = write!(out, "\nplaypen: {note}");
    }
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            Some(PathBuf::from(format!(
                "/run/user/{}",
                nix::unistd::getuid()
            )))
        })
        .and_then(|p| std::fs::canonicalize(p).ok());
    for note in expose_notes(&c.exposed, runtime.as_deref()) {
        let _ = write!(out, "\nplaypen: {note}");
    }
    if c.observe
        .as_ref()
        .is_some_and(|s| s.second_layer == crate::observed::SecondLayer::NotEnabled)
    {
        out.push_str(
            "\nplaypen: NOTE: AppArmor is not enabled on this host: beside the observer service's own identity, its BPF guard stands alone (no playpen//observed)",
        );
    }
    for note in c.from_pass.iter().flat_map(pass::unenforced_notes) {
        let _ = write!(out, "\nplaypen: NOTE: {note}");
    }
    if c.broker.is_some()
        && c.from_pass
            .iter()
            .any(|p| !p.coverage.external_ceilings.is_empty())
    {
        out.push_str("\nplaypen: NOTE: with --pass-broker the broker refuses a spend over a ceiling and records the ones it allows, but it counts only what the command asks it to spend: the firewall does not count requests");
    }
    for note in c.pass_hosts.iter().flat_map(|p| &p.notes) {
        let _ = write!(out, "\nplaypen: NOTE: {note}");
    }
    if let Some(PassDirView::Writable(dir)) = &c.pass_dir {
        let _ = write!(
            out,
            "\nplaypen: NOTE: the pass's directory, {}, is writable by the command (--pass-dir-writable). Inside, the pass is /dev/null until it is replaced: an edit that writes a new file (sed -i and most editors do) makes the new pass visible there, and the command can read it and put another in its place before the next re-read. Keep the pass in a directory of its own, outside the working directory, and leave out --pass-dir-writable: playpen then makes that directory read-only for the command, or hides it",
            dir.display()
        );
    }
    out
}

/// Whether the command cannot reach `dir`: it is at or below a `hide`
/// directory, or one of the `covers` the mount layer replaces, that is not
/// the working directory `cwd` and does not hold it. An `exposed` path
/// brings back what a cover hides when it is at or above `dir` and at or
/// below the cover: the exposed paths are bound back after the covers, the
/// `--hide` paths are mounted after both (and `--expose` refuses a path
/// inside a `--hide` one). A process that starts in a hidden directory, or
/// below it, keeps reaching the real one through relative paths.
fn dir_hidden(
    dir: &Path,
    hide: &[PathBuf],
    covers: &[PathBuf],
    exposed: &[PathBuf],
    cwd: Option<&Path>,
) -> bool {
    let canonical = |p: &Path| std::fs::canonicalize(p).ok();
    let Some(dir) = canonical(dir) else {
        return false;
    };
    let cwd = cwd.and_then(canonical);
    let hides = |h: &PathBuf| {
        h.is_dir() && dir.starts_with(h) && !cwd.as_ref().is_some_and(|c| c.starts_with(h))
    };
    hide.iter().filter_map(|h| canonical(h)).any(|h| hides(&h))
        || covers
            .iter()
            .filter_map(|c| canonical(c))
            .filter(hides)
            .any(|c| {
                !exposed
                    .iter()
                    .any(|e| dir.starts_with(e) && e.starts_with(&c))
            })
}

/// The first line (the grant summary, the end time and what is dropped),
/// then the pass identity, the names and the end-of-egress clauses.
fn start_line_net(c: &Checked, network: bool) -> Vec<String> {
    let until = c.approval.ends_at.map_or_else(
        || "with no time limit".to_owned(),
        |e| format!("until {}", e.to_rfc3339()),
    );
    let mut names = String::from("no DNS");
    let list = c.host_texts();
    if !list.is_empty() {
        names.push_str(", names ");
        names.push_str(&list.join(", "));
    }
    for r in c.pass_hosts.iter().flat_map(|p| &p.replaced) {
        let _ = write!(names, "; --host {} replaces {r}", r.entry.name);
    }
    names.push_str("; lookups recorded");
    if !network {
        return vec![
            format!("playpen: no network, loopback only, {until}; everything else is dropped"),
            names,
        ];
    }
    let list: Vec<String> = c.approval.rules().iter().map(ToString::to_string).collect();
    let mut lines = vec![format!(
        "playpen: allowing only {} {until}; everything else is dropped",
        list.join(", ")
    )];
    if let Some(p) = &c.from_pass {
        lines.push(format!("under {}", pass::describe(&p.identity)));
    }
    lines.push(names);
    if let Some(p) = &c.from_pass {
        // With --pass-hosts the notes below say why a name is not mapped.
        if c.pass_hosts.is_none() {
            let hint = hostname_hint(&p.named, &c.hosts, true);
            if let Some(hint) = hint.strip_prefix("; ") {
                lines.push(hint.to_owned());
            }
        }
    }
    let ends = ends_clause(c);
    if let Some(ends) = ends.strip_prefix("; ") {
        lines.push(ends.to_owned());
    }
    lines
}

/// What the start line says about the end of egress in the firewall: from
/// the end second (the end time rounded down), and with a pass also when a
/// re-read withdraws it.
fn ends_clause(c: &Checked) -> String {
    let Some(second) = crate::ruleset::end_second(&c.approval) else {
        return String::new();
    };
    let at = OffsetDateTime::from_unix_timestamp(second)
        .map_or_else(|_| String::new(), |t| EndsAt::from_time(t).to_rfc3339());
    let or_pass = if c.from_pass.is_some() {
        ", or once a re-read withdraws the pass,"
    } else {
        ""
    };
    format!("; from {at}{or_pass} the firewall itself refuses all traffic but loopback")
}

fn base_report(args: &RunArgs) -> Report {
    Report {
        playpen_version: env!("CARGO_PKG_VERSION"),
        outcome: Outcome::Refused,
        startup_evidence: StartupEvidence::NotStarted,
        message: None,
        command: args
            .command
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        allowed: args.allow.clone(),
        hosts: args.host.clone(),
        until: args.until.clone(),
        started_at: None,
        ended_at: None,
        network: if args.no_network { "none" } else { "pasta" },
        exit_code: None,
        signal: None,
        stopped_by_until: false,
        stopped_by_pass: false,
        stop_reason: None,
        enforcement_coverage: None,
        pass: args.pass.as_ref().map(|p| PassReport {
            file: p.display().to_string(),
            id: None,
            name: None,
            owner: None,
            digest: None,
            valid_until: None,
            labels: Vec::new(),
            directory: None,
            broker: None,
        }),
        capture: None,
        playpen_exit_status: EXIT_REFUSED,
        dropped: None,
        refused_after_end: None,
        grant_use: None,
        contacts: args
            .report_contacts
            .then(crate::contacts::ContactFields::default),
        drop_assertion: None,
        dropped_error: None,
        uncounted: None,
        lookups: None,
        lookups_error: None,
        socket_guard: if args.without_landlock {
            "mounts_only"
        } else {
            "landlock"
        },
        // Set only once the command is known to have run (below).
        identity: None,
        granted: Vec::new(),
        substituted: Vec::new(),
        workspace: None,
        vsock: None,
        launcher_death: None,
        native: None,
        hostile: None,
        resources: None,
        without_limits: false,
        workload_ids: None,
        exposed: args
            .expose
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        display: args.display,
        new_session: new_session(args),
        private_tty: private_tty(args),
        live_drops: args.live_drops,
        on_drop: args.on_drop.map(OnDropReport::new),
    }
}

/// Whether the workload runs without a controlling terminal.
fn new_session(args: &RunArgs) -> bool {
    !private_tty(args) && (args.new_session || sandbox::tiocsti_allowed())
}

/// Whether the command gets a private terminal: when asked, and under the
/// native profile when playpen was started interactively and not asked for
/// a new session. The native profile does not hand the command the
/// caller's own terminal (docs/sandbox-plan.md 7.6; bn-h8l).
///
/// Whether playpen is at a prompt is decided once per process, the first
/// time it is asked, and every later answer is that one: the check, the
/// start line, the report and the launch cannot disagree if playpen leaves
/// the foreground in between (review cr-22ycmn). A private terminal then
/// refuses at launch, since it needs the foreground; it never falls back
/// to the caller's terminal.
fn private_tty(args: &RunArgs) -> bool {
    static INTERACTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    args.private_tty
        || (args.native() && !args.new_session && *INTERACTIVE.get_or_init(sandbox::interactive))
}

/// For the tests only: playpen stops itself just before it launches the
/// sandbox, after it has decided on the terminal, so a test can move it to
/// the background in between (review cr-22ycmn). It gives no one more than
/// a SIGSTOP to playpen would.
const STOP_BEFORE_LAUNCH: &str = "PLAYPEN_TEST_STOP_BEFORE_LAUNCH";

/// For the tests only: under `--profile observed-native`, playpen stops
/// itself just before it sends `ENROLL`, with the run's init parked, so a
/// test can check that nothing of the command has run (ADM-02, bn-1szh).
/// It gives no one more than a SIGSTOP to playpen would.
const STOP_BEFORE_ENROLL: &str = "PLAYPEN_TEST_STOP_BEFORE_ENROLL";

/// For the tests only: the launcher stops itself (`SIGSTOP`) before it
/// reads an `observed-native` run's verdict, so that a test can change
/// the reports directory under it (bn-1szh). It changes nothing the
/// launcher trusts.
const STOP_BEFORE_VERDICT: &str = "PLAYPEN_TEST_STOP_BEFORE_VERDICT";

/// The report as written to the file or stdout: pretty JSON and a newline.
fn render_report(report: &Report, shareable: bool) -> std::io::Result<Vec<u8>> {
    let mut out = if shareable {
        serde_json::to_vec_pretty(&crate::report::ShareableReport::from(report))?
    } else {
        let mut value = serde_json::to_value(report)?;
        value["advice"] = if report.startup_evidence == StartupEvidence::Unknown {
            serde_json::json!([{"level":"warn","type":"uncertain-startup","message":"Check for side effects before retrying this command."}])
        } else {
            serde_json::json!([])
        };
        serde_json::to_vec_pretty(&value)?
    };
    out.push(b'\n');
    Ok(out)
}

/// Writes the report: to the `--report` file, or to stdout with
/// `stdout_report`. When the command replaced the report file (see
/// [`ReportFile::replaced`]), playpen's exit status becomes 1 if it was 0,
/// `message` says so, and the report is written to the path again.
fn write_report(
    file: Option<&mut ReportFile>,
    report: &mut Report,
    shareable: bool,
    stdout_report: bool,
) -> Result<(), String> {
    let replaced = file.as_deref().and_then(|f| {
        f.replaced()
            .map(|why| (why, f.shown().display().to_string()))
    });
    if let Some((why, _)) = &replaced {
        if report.playpen_exit_status == 0 {
            report.playpen_exit_status = EXIT_ERROR;
        }
        let note = format!(
            "the report file was replaced while the command ran ({why}); playpen wrote this report to its path again"
        );
        report.message = Some(match report.message.take() {
            Some(m) => format!("{m}; {note}"),
            None => note,
        });
    }
    let written = render_report(report, shareable).and_then(|bytes| match file {
        Some(f) if replaced.is_some() => f.write_again(&bytes),
        Some(f) => f.write(&bytes),
        None if stdout_report => {
            let mut out = std::io::stdout().lock();
            match out.write_all(&bytes).and_then(|()| out.flush()) {
                // Nobody reads stdout any more: the report is lost, but
                // the run and playpen's exit status are not changed.
                Err(e) if crate::say::stdout_reader_gone(&e) => {
                    crate::say::stdout_lost();
                    sayln!("playpen: the report was not written: stdout is closed ({e})");
                    Ok(())
                }
                other => other,
            }
        }
        None => Ok(()),
    });
    match (written, replaced) {
        (Ok(()), None) => Ok(()),
        (Ok(()), Some((why, shown))) => {
            sayln!(
                "playpen: WARNING: the report file {shown} was replaced while the command ran ({why}); playpen wrote its report there again, and exits with status {}",
                report.playpen_exit_status
            );
            Ok(())
        }
        (Err(e), None) => Err(format!("could not write the final report: {e}")),
        (Err(e), Some((why, shown))) => Err(format!(
            "the report file {shown} was replaced while the command ran ({why}), and playpen could not write its report there again: {e}"
        )),
    }
}

/// playpen's own files besides the capture, which the command must not
/// read or replace: the pass, its ledger when it exists, and the report
/// when it is a regular file. Inside the sandbox each is `/dev/null`.
fn own_files(from_pass: Option<&pass::FromPass>, report: Option<&ReportFile>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = from_pass {
        let file = p.watch.dir().file();
        let ledger = hallpass::ledger_path(&file);
        out.push(file);
        if std::fs::symlink_metadata(&ledger).is_ok_and(|m| m.is_file()) {
            out.push(ledger);
        }
    }
    out.extend(report.and_then(ReportFile::hidden).map(Path::to_path_buf));
    out
}

/// The report's stop reason for a run the observer service ended, by why
/// it said it ended it (bn-1yt3).
const fn observer_stop_reason(ending: crate::observer::respond::Ending) -> &'static str {
    match ending {
        crate::observer::respond::Ending::Violation => {
            "the observer service found a violation and ended the run (native.observer.response)"
        }
        crate::observer::respond::Ending::Unjudged => {
            "the observer service could not judge a send of the run and ended it (native.observer.response)"
        }
        crate::observer::respond::Ending::Stopped => {
            "the observer service was stopped and ended the run (native.observer.response)"
        }
        crate::observer::respond::Ending::JournalFailed => {
            "the observer service's journals failed, so it ended the run and stopped (native.observer.response)"
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "a linear sequence of steps, each mapping to a report field"
)]
fn run(args: &RunArgs, format: Format) -> i32 {
    if args.profile == Profile::HostilePreview
        || args.experimental_hostile_preview
        || args.accept_weaker_vmm
        || !args.export.is_empty()
        || args.artifacts.is_some()
    {
        return hostile::run(args, format);
    }
    let stdout_report = format == Format::Json && args.report.is_none();
    if (args.shareable_report || args.report_grant_use || args.report_contacts)
        && args.report.is_none()
        && !stdout_report
    {
        return discovery::error(
            format,
            "missing-report",
            "choose --report FILE or --format json for this report option; nothing was run",
            EXIT_REFUSED,
        );
    }
    let pipe = match EventPipe::open(args.events_fd) {
        Ok(p) => p,
        Err(e) => {
            return discovery::error(
                format,
                "invalid-events-fd",
                &format!("refused: {e}; nothing was run"),
                EXIT_REFUSED,
            );
        }
    };
    let mut report = base_report(args);
    let finish = |file: Option<&mut ReportFile>, report: &mut Report| {
        if let Err(e) = write_report(file, report, args.shareable_report, stdout_report) {
            if report.playpen_exit_status == 0 {
                report.playpen_exit_status = EXIT_ERROR;
            }
            discovery::error(
                format,
                "report-write-failed",
                &e,
                report.playpen_exit_status,
            );
        }
        pipe.terminal(report);
        report.playpen_exit_status
    };
    if args.fail_on_drop {
        report.drop_assertion = Some(crate::report::DropAssertion::Unknown);
    }
    let mut report_file = match &args.report {
        Some(p) => match ReportFile::create(p) {
            Ok(f) => Some(f),
            Err(e) => {
                let message = format!(
                    "refused: cannot create the report file {}: {e}; nothing was run",
                    p.display()
                );
                pipe.terminal(&report);
                return discovery::error(format, "report-unwritable", &message, EXIT_REFUSED);
            }
        },
        None => None,
    };
    let mut checked = match check(args).and_then(|c| {
        preview::match_pin(args, &c)?;
        Ok(c)
    }) {
        Ok(c) => c,
        Err(e) => {
            sayln!("playpen: refused: {e}");
            if !e.contains("nothing was run") {
                sayln!("playpen: nothing was run");
            }
            report.message = Some(e);
            return finish(report_file.as_mut(), &mut report);
        }
    };
    report.enforcement_coverage = checked.from_pass.as_ref().map(|p| p.coverage.clone());
    if let Err(e) = enforce_coverage(args, &checked) {
        sayln!("playpen: refused: {e}; nothing was run");
        report.message = Some(e);
        return finish(report_file.as_mut(), &mut report);
    }
    // Created before anything is built, so that a name that is taken, a
    // link or a directory that cannot be used is a refusal.
    let capture = match args.capture.as_deref().map(Capture::create).transpose() {
        Ok(c) => c.map(Arc::new),
        Err(e) => {
            sayln!("playpen: refused: {e}; nothing was run");
            report.message = Some(e);
            return finish(report_file.as_mut(), &mut report);
        }
    };
    // When nothing was run, the capture file playpen created goes again.
    let discard = || {
        if let Some(c) = &capture {
            c.discard();
        }
    };
    // The socket and the state directory, before anything is built: an
    // unusable state directory is a refusal.
    let broker = match checked.broker.as_ref().map(|_| {
        crate::broker::StateGuard::open()
            .and_then(|s| crate::broker::Broker::create(s, checked.native, args.observed()))
    }) {
        Some(Ok(b)) => Some(Arc::new(b)),
        Some(Err(e)) => {
            discard();
            sayln!("playpen: refused: {e}; nothing was run");
            report.message = Some(e);
            return finish(report_file.as_mut(), &mut report);
        }
        None => None,
    };
    pipe.send("validated", &serde_json::Value::Null);
    report.allowed = checked
        .approval
        .rules()
        .iter()
        .map(ToString::to_string)
        .collect();
    report
        .hosts
        .extend(checked.pass_entries().iter().map(ToString::to_string));
    for path in &args.hide {
        if explicitly_missing(path) {
            sayln!(
                "playpen: NOTE: --hide path {} does not exist; nothing was hidden there",
                path.display()
            );
        }
    }
    report.until = checked.approval.ends_at.map(EndsAt::to_rfc3339);
    if let Some(p) = &checked.from_pass {
        report.pass = Some(PassReport {
            directory: checked.pass_dir.as_ref().map(PassDirView::report),
            broker: checked
                .broker
                .as_ref()
                .map(|_| crate::report::BrokerReport {
                    protocol: crate::broker::PROTOCOL,
                    hallpass_revision: crate::broker::HALLPASS_REVISION,
                    socket: broker
                        .as_ref()
                        .map(|b| b.command_socket().display().to_string()),
                    state_directory: broker
                        .as_ref()
                        .map(|b| b.state().path().display().to_string()),
                    state_directory_view: Some("hidden"),
                    activity: None,
                    end_error: None,
                }),
            ..pass_report(&p.identity)
        });
    }
    let fail = |report: &mut Report, file: Option<&mut ReportFile>, outcome, msg: String| {
        sayln!("playpen: {msg}");
        report.outcome = outcome;
        if outcome == Outcome::Error {
            report.startup_evidence = StartupEvidence::Unknown;
        }
        report.message = Some(msg);
        report.playpen_exit_status = EXIT_ERROR;
        finish(file, report)
    };
    let Some(nft) = crate::tools::nft() else {
        discard();
        return fail(
            &mut report,
            report_file.as_mut(),
            Outcome::NotStarted,
            "nft (nftables) was not found; install it or set PLAYPEN_NFT; nothing was run".into(),
        );
    };
    let pasta = if args.no_network {
        PathBuf::from("pasta")
    } else if let Some(p) = crate::tools::pasta() {
        p
    } else {
        discard();
        return fail(
            &mut report,
            report_file.as_mut(),
            Outcome::NotStarted,
            "pasta (from the passt package) was not found; install it, set PLAYPEN_PASTA, or use --no-network; nothing was run".into(),
        );
    };
    report.granted = checked
        .grants
        .iter()
        .map(|g| g.path.display().to_string())
        .collect();
    report.substituted = checked
        .substitutes
        .iter()
        .map(|g| g.path.display().to_string())
        .collect();
    report.exposed = checked
        .exposed
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    report.new_session = checked.new_session;
    // What killed runs left, before this run adds its own.
    if checked.native {
        reap_at_launch();
    }
    // This run's own IDs (bn-3g9), before its copy, which they will own,
    // and before the start line, which names them (bn-3hp).
    let mut slot = None;
    if let Some(w) = checked.workload.as_mut() {
        let taken = crate::workspace::runs_dir().and_then(|runs| {
            crate::slots::take(
                w.uids,
                w.gids,
                &runs,
                &crate::slots::dir()?,
                &crate::identity::usable,
            )
        });
        match taken {
            Ok((s, seen)) => {
                w.uid = s.uid;
                w.gid = s.gid;
                // The service's IDs again, against the IDs now chosen
                // (bn-1szh): the command must not run as its observer.
                if let Some(service) = checked.observe.as_ref()
                    && let Err(e) = crate::observed::recheck_workload(service, w.uid, w.gid)
                {
                    drop(s);
                    discard();
                    return fail(
                        &mut report,
                        report_file.as_mut(),
                        Outcome::NotStarted,
                        format!("{e}; nothing was run"),
                    );
                }
                if seen.others_in_range > 0 {
                    sayln!(
                        "playpen: {} process(es) run as IDs of your subordinate range outside playpen's, as a rootless container engine's do; the command's IDs are not among them, and a range reserved for playpen keeps it so",
                        seen.others_in_range
                    );
                }
                report.workload_ids = Some(seen);
                slot = Some(s);
            }
            Err(e) => {
                discard();
                return fail(
                    &mut report,
                    report_file.as_mut(),
                    Outcome::NotStarted,
                    format!("{e}; nothing was run"),
                );
            }
        }
    }
    let mut events = StderrEvents {
        pipe: &pipe,
        args,
        start_line: start_line(
            &checked,
            args,
            capture.as_deref().map(Capture::path),
            broker.as_deref(),
        ),
        until: report.until.clone(),
        started_at: None,
        ended_at: None,
        live_shown: 0,
        live_addresses: std::collections::BTreeSet::new(),
        live_new_addresses: 0,
        vsock: None,
        launcher_death: None,
        namespace_ended: false,
    };
    let grant_labels = if args.report_grant_use {
        checked
            .from_pass
            .as_ref()
            .map_or_else(Vec::new, pass::FromPass::rule_labels)
    } else {
        Vec::new()
    };
    let grant_counters = crate::grant_use::counter_count(&checked.approval, args.report_grant_use);
    let hosts = checked.all_hosts();
    let mut hide = args.hide.clone();
    // The command cannot open the capture: inside it is /dev/null.
    hide.extend(capture.as_deref().map(|c| c.path().to_path_buf()));
    // Nor the pass, its ledger or the report.
    hide.extend(own_files(checked.from_pass.as_ref(), report_file.as_ref()));
    let mut exposed = checked.exposed;
    let mut state_dir = None;
    let mut watch = checked.from_pass.map(|p| p.watch);
    if let (Some(b), Some(w)) = (&broker, watch.as_mut()) {
        // P stops the run when the state directory is moved, as for the
        // pass's directory.
        w.held.push(b.state().held());
    }
    let pinned = sandbox::pinned_dirs(
        watch
            .as_ref()
            .map(|w| w.dir().path())
            .into_iter()
            .chain(broker.as_ref().map(|b| b.state().canonical())),
    );
    if let (Some(b), Some(view)) = (&broker, &checked.broker) {
        // Canonical, as every exposed path is. Under the native profile the
        // run's own socket, at its path in the private root: Landlock lets
        // the command connect there, and the host-side one is not there.
        let socket = b.command_socket();
        exposed.push(std::fs::canonicalize(&socket).unwrap_or(socket));
        exposed.sort();
        if !view.hidden_already {
            state_dir = Some(sandbox::DirGuard::Hidden(
                b.state().canonical().to_path_buf(),
            ));
        }
    }
    // The copy last, just before the run: nothing refused it before.
    let mut workspace = match checked
        .workspace
        .as_ref()
        .map(|w| {
            copy_workspace(
                w,
                checked.workspace_kind,
                checked.workload.is_some(),
                checked.write_max,
            )
        })
        .transpose()
    {
        Ok(w) => w,
        Err(e) => {
            discard();
            return fail(
                &mut report,
                report_file.as_mut(),
                Outcome::NotStarted,
                format!("{e}; nothing was run"),
            );
        }
    };
    // Observed: the launcher's standard streams, held open until the
    // verdict is read, since a regular file among them is granted by its
    // identity alone (bn-1szh, comment 1).
    let held = match checked
        .observe
        .as_ref()
        .map(|_| {
            crate::observed::Held::stdio()
                .and_then(|h| {
                    if checked.fixture.is_some() {
                        h.with_own_exe()
                    } else {
                        Ok(h)
                    }
                })
                .and_then(|h| match broker.as_ref().and_then(|b| b.run_socket()) {
                    Some(sock) => h.with_broker_socket(sock),
                    None => Ok(h),
                })
        })
        .transpose()
    {
        Ok(h) => h,
        Err(e) => {
            discard();
            return fail(
                &mut report,
                report_file.as_mut(),
                Outcome::NotStarted,
                format!("{e}; nothing was run"),
            );
        }
    };
    let plan = Plan {
        fixture: checked.fixture,
        approval: checked.approval,
        hosts,
        network: !args.no_network,
        grant_counters,
        report_contacts: args.report_contacts,
        lo_addrs: checked.lo_addrs,
        hide,
        exposed,
        landlock: !args.without_landlock,
        new_session: checked.new_session,
        command: args.command.clone(),
        nft,
        pasta,
        capture: capture.clone(),
        watch,
        pass_dir: checked.pass_dir.as_ref().and_then(PassDirView::guard),
        pinned,
        watch_drops: args.events_fd.is_some() || args.live_drops || args.on_drop.is_some(),
        on_drop: args.on_drop,
        broker,
        state_dir,
        workload: checked.workload.clone(),
        native: checked.native,
        grants: checked.grants.clone(),
        substitutes: checked.substitutes.clone(),
        own_copy: checked.own_copy.clone(),
        workspace: workspace.as_ref().map(|(run, _)| sandbox::WorkspacePlan {
            host: run_host(checked.workspace.as_ref()),
            copy: run.tree.clone(),
            kind: checked.workspace_kind,
            write_max: checked.write_max,
        }),
        home: checked
            .native
            .then(|| crate::root::home_for(std::env::var_os("HOME").as_deref())),
        env: checked.env.clone(),
        // As checked, and bound by the plan: the variable is not read again.
        test_open_dir: checked.test_open_dir,
        limits: checked.limits,
        observe: checked
            .observe
            .clone()
            .zip(held.as_ref())
            .map(|(service, held)| sandbox::ObservePlan {
                service,
                held: held.grants().to_vec(),
                label: "playpen-run".to_owned(),
                stop_before_enroll: std::env::var_os(STOP_BEFORE_ENROLL).is_some(),
            }),
    };
    if std::env::var_os(STOP_BEFORE_LAUNCH).is_some() {
        let _ = nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP);
    }
    let private = private_tty(args);
    let checked_observe = plan.observe.as_ref().map(|o| o.service.clone());
    let outcome = sandbox::run_with_output(&plan, &mut events, stdout_report, private);
    if let Some((run, mut seen)) = workspace.take() {
        if let Err(e) = remove_workspace(run, &mut seen) {
            sayln!("playpen: {e}");
            report.message.get_or_insert(e);
        }
        report.workspace = Some(seen);
    }
    // Free for another run only once nothing of its IDs is left: with
    // I's end seen on its pidfd, no process of the run is (bn-33em).
    let ended = events.namespace_ended;
    if let Some(s) = slot.take() {
        let released = crate::workspace::runs_dir().and_then(|runs| {
            if ended {
                s.release_ended(&runs)
            } else {
                s.release(&runs)
            }
        });
        if let Err(e) = released {
            sayln!("playpen: {e}");
            if let Some(t) = report.workload_ids.as_mut() {
                t.release_error = Some(e);
            }
        }
    }
    report.started_at = events.started_at.map(crate::report::stamp);
    report.ended_at = events.ended_at.map(crate::report::stamp);
    report.vsock = events.vsock.map(crate::vsock::Mode::name);
    report.launcher_death = events.launcher_death.map(crate::hold::LauncherDeath::name);
    if let Some(c) = &capture {
        // pasta has exited: the file is complete.
        if report.started_at.is_none() {
            c.discard();
        } else {
            match c.summary() {
                Ok(s) => report.capture = Some(s),
                Err(e) => {
                    sayln!("playpen: {e}");
                    report.message.get_or_insert(e);
                }
            }
        }
    }
    let result = match outcome {
        Ok(r) => r,
        Err(e @ RunError::NotStarted(_)) => {
            return fail(
                &mut report,
                report_file.as_mut(),
                Outcome::NotStarted,
                e.to_string(),
            );
        }
        Err(e @ RunError::Failed(_)) => {
            return fail(
                &mut report,
                report_file.as_mut(),
                Outcome::Error,
                e.to_string(),
            );
        }
    };
    report.outcome = Outcome::Ran;
    report.stopped_by_until = result.stopped_by_until;
    if result.stopped_by_until {
        report.stop_reason = Some(format!(
            "the approval ended at {}",
            report.until.as_deref().unwrap_or("?")
        ));
    }
    if let Some(why) = result.stopped_by_pass {
        report.stopped_by_pass = true;
        report.stop_reason = Some(why);
    }
    if let Some(why) = &result.stopped_blind {
        report.stop_reason = Some(format!(
            "the drop counters could no longer be read ({why}), so a drop could not be seen (--on-drop stop)"
        ));
    }
    if let Some(ending) = result.stopped_by_observer {
        let why = observer_stop_reason(ending);
        sayln!("playpen: {why}");
        report.stop_reason = Some(why.into());
    }
    let code = match result.status {
        CommandStatus::Exited(c) => {
            report.startup_evidence = StartupEvidence::ExecAndExit;
            report.exit_code = Some(c);
            // X takes these IDs and verifies them just before exec: with
            // exec evidence the command had them.
            report.identity = ran_identity(args);
            c
        }
        CommandStatus::Signaled(s) => {
            report.startup_evidence = StartupEvidence::Unknown;
            report.signal = Some(s);
            128 + s
        }
    };
    if args.report_grant_use {
        report.grant_use = Some(crate::grant_use::GrantUse::summarize(
            plan.approval.rules(),
            &grant_labels,
            &result.grant_packets,
        ));
    }
    match result.drops {
        Ok(d) => report.dropped = Some(d),
        Err(e) => report.dropped_error = Some(e),
    }
    match result.lookups {
        Ok(l) => report.lookups = Some(l),
        Err(e) => report.lookups_error = Some(e),
    }
    if let (Some(fields), Some(read)) = (report.contacts.as_mut(), result.contacts) {
        match read {
            Ok(c) => fields.contacted = Some(c),
            Err(e) => fields.contacted_error = Some(e),
        }
    }
    report.refused_after_end = result.refused_after_end;
    report.uncounted = result.uncounted;
    report.resources = result.resources;
    if report.started_at.is_some() {
        report.native = native_report(
            &plan,
            args,
            report.resources.as_ref(),
            report.workspace.as_ref(),
            &result.reported,
            report.startup_evidence == StartupEvidence::ExecAndExit,
            observer_report(checked_observe.as_ref(), result.observed.as_ref()),
        );
        held_renamed(&mut report, held.as_ref());
    }
    if let Some(line) = report
        .resources
        .as_ref()
        .and_then(crate::cgroup::Usage::not_closed)
    {
        report.message.get_or_insert(line);
    }
    report.without_limits = args.without_limits;
    if let Some(b) = report.pass.as_mut().and_then(|p| p.broker.as_mut()) {
        b.activity = result.broker;
        b.end_error.clone_from(&result.broker_left);
    }
    // What the teardown left running (bn-1wqu) is said in the message too,
    // after what the cgroup could not close.
    let left_running = result.broker_left.is_some()
        || !result.left_running.is_empty()
        || result.stopped_blind.is_some();
    for why in result.broker_left.iter().chain(&result.left_running) {
        report.message = Some(
            report
                .message
                .take()
                .map_or_else(|| why.clone(), |m| format!("{m}; {why}")),
        );
    }
    if let Some(on_drop) = args.on_drop {
        let seen = tripwire::Observed {
            drops: report.dropped.as_ref(),
            live: result.tripped_by.as_deref(),
            cut_packets: result.cut_packets,
            refused_after_end: result.refused_after_end,
        };
        let (on, after_end) = OnDropReport::observe(on_drop, result.stopped_by_drop, seen);
        if let Some(cut) = on.egress_cut.as_ref().filter(|_| on.stopped_by_drop) {
            report.stop_reason = Some(tripwire::reason(&cut.tripped_by, on_drop));
        }
        report.on_drop = Some(on);
        report.refused_after_end = after_end;
    }
    let code = apply_drop_assertion(&mut report, code, args.fail_on_drop);
    let code = tripwire::exit_status(report.on_drop.as_ref(), code);
    let code = workspace_exit_status(report.workspace.as_ref(), code);
    let code = resources_exit_status(report.resources.as_ref(), code);
    let code = left_running_exit_status(left_running, code);
    report.playpen_exit_status = code;
    if let Some(why) = crate::report::unread_stop(&report) {
        report.message = Some(
            report
                .message
                .take()
                .map_or_else(|| why.to_owned(), |m| format!("{m}; {why}")),
        );
    }
    say!("{}", text_summary(&report));
    finish(report_file.as_mut(), &mut report)
}

/// A run whose workspace copy could not be removed never exits 0: the copy
/// was promised to be discarded. The command's own exit code stays in
/// `exit_code`.
pub(crate) fn workspace_exit_status(
    workspace: Option<&crate::report::WorkspaceReport>,
    code: i32,
) -> i32 {
    if code == 0 && workspace.is_some_and(|w| !w.removed) {
        EXIT_ERROR
    } else {
        code
    }
}

/// A run whose cgroup was not closed never exits 0, as for a copy left
/// (review cr-1bqx8p).
pub(crate) fn resources_exit_status(resources: Option<&crate::cgroup::Usage>, code: i32) -> i32 {
    if code == 0 && resources.is_some_and(|r| r.cleanup.is_some()) {
        EXIT_ERROR
    } else {
        code
    }
}

/// A run whose teardown left a process running never exits 0, as for a
/// cgroup not closed (bn-1wqu).
const fn left_running_exit_status(left_running: bool, code: i32) -> i32 {
    if code == 0 && left_running {
        EXIT_ERROR
    } else {
        code
    }
}

pub(crate) fn apply_drop_assertion(report: &mut Report, code: i32, enabled: bool) -> i32 {
    if !enabled {
        return code;
    }
    let assertion = match &report.dropped {
        Some(d) if d.packets > 0 => crate::report::DropAssertion::Violated,
        Some(d)
            if d.destinations.iter().any(|entry| entry.packets > 0)
                || d.addresses.iter().flatten().any(|entry| entry.packets > 0) =>
        {
            crate::report::DropAssertion::Unknown
        }
        // Packets that failed at routing may have gone uncounted.
        Some(_) if report.uncounted.is_some() => crate::report::DropAssertion::Unknown,
        Some(_) => crate::report::DropAssertion::Pass,
        None => crate::report::DropAssertion::Unknown,
    };
    report.drop_assertion = Some(assertion);
    if code == 0
        && (assertion != crate::report::DropAssertion::Pass
            || report.stopped_by_until
            || report.stopped_by_pass)
    {
        1
    } else {
        code
    }
}

/// An explicit hide target that is absent, including a dangling symlink.
/// Other metadata errors are left for the mount operation to report.
fn explicitly_missing(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Ok(meta) if meta.file_type().is_symlink() => {
            matches!(std::fs::metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    /// A poll that is always interrupted ends at the limit (review
    /// cr-236pg9); a ready descriptor ends it at once.
    #[test]
    fn an_always_interrupted_poll_ends_at_the_limit() {
        let limit = std::time::Duration::from_millis(30);
        let start = std::time::Instant::now();
        let mut calls = 0_u64;
        let ready = super::readable_within(limit, |_| {
            calls += 1;
            // A guard, so a loop that never ends fails rather than hangs.
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "never ended after {calls} calls"
            );
            Err(nix::errno::Errno::EINTR)
        });
        assert!(!ready);
        assert!(start.elapsed() >= limit);
        assert!(super::readable_within(limit, |_| Ok(1)));
    }

    use super::*;

    /// The start line names every place the native Landlock rules let the
    /// command write (review bn-1gw F6): each rule with a right beyond
    /// reading and executing, a directory where files can be made by its
    /// path (home and workspace by name), and `/dev`, where only the
    /// nodes already there take writes, as the device nodes.
    #[test]
    fn the_start_line_names_every_place_landlock_lets_the_command_write() {
        let (home, ws) = (Path::new("/home/u"), Path::new("/work/ws"));
        let rules = crate::landlock::native_rules(home, &[PathBuf::from("/srv/grant")], Some(ws));
        let mut writable = 0;
        for (path, rights) in &rules {
            let names = crate::landlock::right_names(*rights);
            if names
                .iter()
                .all(|n| ["EXECUTE", "READ_FILE", "READ_DIR"].contains(n))
            {
                continue;
            }
            writable += 1;
            let said = if path == home {
                "its home".to_owned()
            } else if path == ws {
                "its workspace".to_owned()
            } else if names.contains(&"MAKE_REG") {
                path.display().to_string()
            } else {
                format!("the device nodes already in {}", path.display())
            };
            let listed = NATIVE_WRITES
                .split([',', ' '])
                .collect::<Vec<_>>()
                .windows(said.split(' ').count())
                .any(|w| w.join(" ") == said);
            assert!(
                listed,
                "{} ({names:?}) is not named: {NATIVE_WRITES}",
                path.display()
            );
        }
        assert_eq!(writable, 6, "{rules:?}");
    }

    /// No IDs without the stage's report and exec evidence; a ceiling
    /// count that could not be read leaves the list unknown, not empty
    /// (review cr-d15j48).
    #[test]
    fn the_native_report_claims_only_what_it_has_evidence_for() {
        assert_eq!(claimed_ids(Some((5, 6)), true), (Some((5, 6)), None));
        let (ids, why) = claimed_ids(Some((5, 6)), false);
        assert_eq!(ids, None);
        assert!(why.unwrap_or_default().contains("startup evidence unknown"));
        let (ids, why) = claimed_ids(None, true);
        assert_eq!(ids, None);
        assert!(why.unwrap_or_default().contains("did not report"));

        let usage = |ooms, refused| crate::cgroup::Usage {
            ceiling_ooms: ooms,
            tasks_refused: refused,
            ..crate::cgroup::Usage::default()
        };
        assert_eq!(limits_reached(None), (Some(Vec::new()), None));
        assert_eq!(
            limits_reached(Some(&usage(Some(0), Some(0)))),
            (Some(Vec::new()), None)
        );
        assert_eq!(
            limits_reached(Some(&usage(Some(1), Some(2)))),
            (Some(vec!["memory", "tasks"]), None)
        );
        let (none, why) = limits_reached(Some(&usage(None, Some(0))));
        assert_eq!(none, None);
        assert!(why.is_some());
        assert_eq!(limits_reached(Some(&usage(Some(0), None))).0, None);
    }

    /// `--profile observed-native` takes `--pass-broker` (bn-285i): the
    /// launcher registers the broker with the observer service as the
    /// run's helper, whose ledger writes the observer judges and whose
    /// authority the response revokes. (Review F4 of bn-1yt3 refused it
    /// until then.) `native` takes it too.
    #[test]
    fn observed_native_takes_the_pass_broker() {
        let refusal = |profile: &str, broker: bool| {
            let mut argv = vec!["playpen", "run", "--profile", profile, "--pass", "/p"];
            if broker {
                argv.push("--pass-broker");
            }
            argv.extend_from_slice(&["--", "true"]);
            let cli = Cli::try_parse_from(argv).map_err(|e| e.to_string())?;
            let Some(Cmd::Run(run)) = cli.command else {
                return Err("not a run".to_owned());
            };
            native_refusals(&run)
        };
        assert_eq!(refusal("observed-native", true), Ok(()));
        assert_eq!(refusal("observed-native", false), Ok(()));
        assert_eq!(refusal("native", true), Ok(()));
    }

    /// `--write-max`: given, or the memory ceiling, or 8G with no
    /// ceiling, for a copy and an overlay alike; zero, a size that is none,
    /// and the option without a workspace are refused (reviews cr-1jbt7k,
    /// bn-2z7).
    #[test]
    fn the_write_bound_defaults_to_the_memory_ceiling_and_refuses_nonsense() {
        let bound = |workspace: &str, extra: &[&str]| {
            let mut argv = vec!["playpen", "run", "--profile", "native"];
            if !workspace.is_empty() {
                argv.extend_from_slice(&[workspace, "/tmp"]);
            }
            argv.extend_from_slice(extra);
            argv.extend_from_slice(&["--", "true"]);
            let cli = Cli::try_parse_from(argv).map_err(|e| e.to_string())?;
            let Some(Cmd::Run(run)) = cli.command else {
                return Err("not a run".to_owned());
            };
            let limits = check_limits(&run)?;
            check_write_max(&run, !workspace.is_empty(), limits.as_ref())
        };
        let of = |bytes: u64, inodes: u64| Ok(Some(crate::overlay::Bound { bytes, inodes }));
        for w in ["--workspace-copy", "--workspace-overlay"] {
            assert_eq!(
                bound(w, &["--write-max", "64M"]),
                of(64 << 20, 16384),
                "{w}"
            );
            assert_eq!(bound(w, &[]), of(8 << 30, 2 << 20), "{w}");
            assert_eq!(
                bound(w, &["--memory-max", "512M"]),
                of(512 << 20, 131_072),
                "{w}"
            );
            assert_eq!(bound(w, &["--without-limits"]), of(8 << 30, 2 << 20), "{w}");
            assert_eq!(bound(w, &["--write-max", "1M"]), of(1 << 20, 1024), "{w}");
            for bad in ["0", "lots", "0G", "-5"] {
                assert!(
                    bound(w, &["--write-max", bad]).is_err_and(|e| e.contains("--write-max")
                        || e.contains("unexpected argument")
                        || e.contains("is not a size")),
                    "{w} {bad}"
                );
            }
            assert!(
                bound(w, &["--write-max", "0"]).is_err_and(|e| e.starts_with("--write-max")),
                "{w} zero"
            );
        }
        assert_eq!(bound("", &[]), Ok(None));
        assert!(
            bound("", &["--write-max", "64M"])
                .is_err_and(|e| e.contains("needs --workspace-copy or --workspace-overlay")),
            "--write-max without a workspace"
        );
    }

    /// A copy whose removal failed is never reported as discarded
    /// (review cr-d15j48).
    /// A slot not judged leaves cleanup unfinished and is said, except
    /// under --quiet; a live run's slot does neither (review cr-2dzf3g).
    #[test]
    fn cleanup_is_unfinished_while_a_slot_was_not_judged() {
        use crate::slots::Swept;
        let live = Swept {
            held: vec![7],
            ..Swept::default()
        };
        assert_eq!(swept_outcome(&live, false), (Vec::new(), false));
        let unjudged = Swept {
            unjudged: vec![9],
            ..Swept::default()
        };
        let (lines, unfinished) = swept_outcome(&unjudged, false);
        assert!(unfinished);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("user ID 9 was not judged"), "{lines:?}");
        assert_eq!(swept_outcome(&unjudged, true), (Vec::new(), true));
        let kept = Swept {
            kept: vec![(5, "a process still runs".to_owned())],
            ..Swept::default()
        };
        assert!(swept_outcome(&kept, true).1);
    }

    /// A cleanup counts each live run once (bn-6f33): one with a directory
    /// and a slot by its launcher's process ID, one with a slot alone, one
    /// with a directory alone; and the runs of other caches apart.
    #[test]
    fn live_runs_counts_each_run_once() {
        use crate::reap::Reaped;
        use crate::slots::Swept;
        let runs = Path::new("/c/playpen/runs");
        let other = PathBuf::from("/d/playpen/runs");
        let reaped = Reaped {
            // PID 10 has a copy and a slot; the third directory is one being
            // made, or not named by a PID.
            live: 3,
            live_launchers: vec![10, 11],
            ..Reaped::default()
        };
        let swept = Ok(Swept {
            alive: vec![
                (runs.to_path_buf(), 10),
                (runs.to_path_buf(), 12),
                (other.clone(), 11),
                (other, 13),
            ],
            ..Swept::default()
        });
        assert_eq!(live_runs(runs, &reaped, Some(&swept)), (4, 2));
        assert_eq!(live_runs(runs, &reaped, None), (3, 0));
        let unread = Err("cannot read the slots".to_owned());
        assert_eq!(live_runs(runs, &reaped, Some(&unread)), (3, 0));
        let v = cleanup_json(Some(runs), &reaped, Some(&swept), true);
        assert_eq!(
            (&v["live"], &v["live_elsewhere"]),
            (&serde_json::json!(4), &serde_json::json!(2)),
            "{v}"
        );
    }

    /// The IDs a cleanup kept, could not judge or could not read appear in
    /// its JSON, and an unfinished one carries advice.
    #[test]
    fn cleanup_json_gives_the_ids_kept_and_why() {
        use crate::reap::Reaped;
        use crate::slots::Swept;
        let swept = Ok(Swept {
            freed: vec![3],
            kept: vec![(5, "a process still runs".to_owned())],
            held: vec![7],
            unjudged: vec![9],
            elsewhere: Vec::new(),
            alive: vec![(PathBuf::from("/c/playpen/runs"), 70)],
        });
        let v = cleanup_json(
            Some(Path::new("/c/playpen/runs")),
            &Reaped::default(),
            Some(&swept),
            false,
        );
        assert_eq!(v["ids"]["freed"], serde_json::json!([3]), "{v}");
        assert_eq!(
            v["ids"]["kept"],
            serde_json::json!([{"uid": 5, "error": "a process still runs"}]),
            "{v}"
        );
        assert_eq!(v["ids"]["held"], serde_json::json!([7]), "{v}");
        assert_eq!(v["ids"]["unjudged"], serde_json::json!([9]), "{v}");
        // The run holding slot 7 has no directory: it is live all the same.
        assert_eq!(
            (&v["live"], &v["live_elsewhere"]),
            (&serde_json::json!(1), &serde_json::json!(0)),
            "{v}"
        );
        assert_eq!(v["complete"], false, "{v}");
        assert_eq!(v["advice"][0]["type"], "unfinished", "{v}");
        let unread = Err("cannot read the slots".to_owned());
        let v = cleanup_json(None, &Reaped::default(), Some(&unread), false);
        assert_eq!(v["ids"]["error"], "cannot read the slots", "{v}");
        assert_eq!(v["runs_dir"], serde_json::Value::Null, "{v}");
        let v = cleanup_json(None, &Reaped::default(), None, true);
        assert_eq!(v["ids"], serde_json::Value::Null, "{v}");
        assert_eq!(v["advice"], serde_json::json!([]), "{v}");
    }

    /// A dead run's slot of another cache leaves cleanup unfinished, said
    /// except under --quiet, with the runs directory and the command that
    /// sweeps it in the JSON and its advice (bn-20mt).
    #[test]
    fn cleanup_names_another_caches_dead_runs_and_the_command_for_them() {
        use crate::reap::Reaped;
        use crate::slots::Swept;
        let a = PathBuf::from("/c/a b/playpen/runs");
        let swept = Swept {
            elsewhere: vec![
                (a.clone(), 5, "a process still runs".to_owned()),
                (a, 6, "a copy is left".to_owned()),
            ],
            ..Swept::default()
        };
        let command = "XDG_CACHE_HOME='/c/a b' playpen cleanup";
        let (lines, unfinished) = swept_outcome(&swept, false);
        assert!(unfinished);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("user ID(s) 5, 6"), "{lines:?}");
        assert!(lines[0].contains("/c/a b/playpen/runs"), "{lines:?}");
        assert!(lines[0].contains(command), "{lines:?}");
        assert_eq!(swept_outcome(&swept, true), (Vec::new(), true));
        let v = cleanup_json(
            Some(Path::new("/c/b/playpen/runs")),
            &Reaped::default(),
            Some(&Ok(swept)),
            false,
        );
        assert_eq!(
            v["elsewhere"],
            serde_json::json!([{
                "runs_dir": "/c/a b/playpen/runs",
                "command": command,
                "ids": [
                    {"uid": 5, "error": "a process still runs"},
                    {"uid": 6, "error": "a copy is left"},
                ],
            }]),
            "{v}"
        );
        // Only the other cache is unfinished: one advice entry, for it.
        assert_eq!(v["advice"].as_array().map(Vec::len), Some(1), "{v}");
        assert_eq!(v["advice"][0]["type"], "elsewhere", "{v}");
        assert_eq!(v["advice"][0]["runs_dir"], "/c/a b/playpen/runs", "{v}");
        assert_eq!(v["advice"][0]["command"], command, "{v}");
        let v = cleanup_json(None, &Reaped::default(), None, true);
        assert_eq!(v["elsewhere"], serde_json::json!([]), "{v}");
        assert_eq!(
            cleanup_command(Path::new("/h/.cache/playpen/runs")).as_deref(),
            Some("XDG_CACHE_HOME=/h/.cache playpen cleanup")
        );
        assert_eq!(
            cleanup_command(Path::new("/c/it's/playpen/runs")).as_deref(),
            Some("XDG_CACHE_HOME='/c/it'\\''s' playpen cleanup")
        );
        assert_eq!(cleanup_command(Path::new("/odd")), None);
        assert_eq!(cleanup_command(Path::new("")), None);
    }

    #[test]
    fn a_workspace_left_behind_is_not_called_discarded() {
        use crate::workspace::Kind;
        assert_eq!(
            workspace_disposition(Kind::Copy, Some(true)),
            "copy, discarded"
        );
        assert_eq!(
            workspace_disposition(Kind::Overlay, Some(true)),
            "overlay, discarded"
        );
        for kind in [Kind::Copy, Kind::Overlay] {
            let left = workspace_disposition(kind, Some(false));
            assert!(left.starts_with(kind.name()), "{left}");
            assert!(!left.contains("discarded") && left.contains("left on the host"));
            assert!(!workspace_disposition(kind, None).contains("discarded"));
        }
    }

    #[test]
    fn a_coredump_socket_or_an_unreadable_core_pattern_gets_a_note() {
        for socket in ["@/run/coredump.socket\n", "@@/run/coredump.socket", " @x"] {
            let note = core_pattern_note(Some(socket)).unwrap_or_default();
            assert!(note.contains("coredump socket"), "{socket:?}: {note}");
            assert!(note.contains(socket.trim()), "{socket:?}: {note}");
        }
        let unknown = core_pattern_note(None).unwrap_or_default();
        assert!(unknown.contains("unknown"), "{unknown}");
        // The limit covers a file name and a pipe to a handler.
        for covered in [
            "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F %I\n",
            "core\n",
            "/var/crash/core.%e.%p",
            "",
        ] {
            assert_eq!(core_pattern_note(Some(covered)), None, "{covered:?}");
        }
    }

    #[test]
    fn known_escape_sockets_are_named_by_place_and_others_are_not() {
        let kind = |p: &str| escape_kind(Path::new(p));
        assert_eq!(kind("/run/user/1000/bus"), Some("the D-Bus session bus"));
        assert_eq!(
            kind("/run/dbus/system_bus_socket"),
            Some("the D-Bus system bus")
        );
        assert_eq!(
            kind("/run/systemd/private"),
            Some("systemd's private socket")
        );
        assert_eq!(
            kind("/run/user/1000/systemd/private"),
            Some("systemd's private socket")
        );
        assert_eq!(kind("/run/docker.sock"), Some("the Docker daemon's socket"));
        assert_eq!(
            kind("/run/user/1000/podman/podman.sock"),
            Some("the Podman socket")
        );
        assert_eq!(
            kind("/run/containerd/containerd.sock"),
            Some("the containerd socket")
        );
        assert_eq!(kind("/run/user/1000/wayland-0"), None);
        assert_eq!(kind("/tmp/bus"), None);
        assert_eq!(kind("/run/user/1000/other/private"), None);
    }

    #[test]
    fn expose_notes_cover_the_socket_and_a_directory_that_holds_it() {
        let root = std::env::temp_dir().join(format!("playpen-notes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let runtime = root.join("run/user/1000");
        std::fs::create_dir_all(runtime.join("sub")).unwrap_or_else(|e| panic!("{e}"));
        let notes = |e: &[PathBuf]| expose_notes(e, Some(&runtime));
        let bus = runtime.join("bus");
        assert!(notes(&[bus])[0].contains("the D-Bus session bus"));
        // The runtime directory, and a directory above it.
        assert!(
            notes(std::slice::from_ref(&runtime))[0].contains("every socket in that directory")
        );
        assert!(notes(&[root.join("run")])[0].contains("every socket in that directory"));
        // A directory that holds neither, and a plain socket.
        assert_eq!(notes(&[runtime.join("sub")]).len(), 0);
        assert_eq!(notes(&[runtime.join("wayland-0")]).len(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A directory tree for [`dir_hidden`]: `root/sealed/pass`,
    /// `root/work` and a link `root/link` to `sealed`.
    fn tree(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("playpen-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["sealed/pass", "work"] {
            std::fs::create_dir_all(root.join(d)).unwrap_or_else(|e| panic!("{e}"));
        }
        std::os::unix::fs::symlink(root.join("sealed"), root.join("link"))
            .unwrap_or_else(|e| panic!("{e}"));
        root
    }

    #[test]
    fn a_pass_directory_is_hidden_only_below_a_hidden_directory_that_does_not_hold_the_cwd() {
        let root = tree("hidden");
        let pass = root.join("sealed/pass");
        let work = root.join("work");
        let hide = |h: &[&str]| -> Vec<PathBuf> { h.iter().map(|p| root.join(p)).collect() };
        // Each check twice: with the directory given as `--hide`, and as a
        // directory the mount layer replaces.
        let hidden = |h: &[&str], exposed: &[PathBuf], cwd: &Path| {
            let by_hide = dir_hidden(&pass, &hide(h), &[], exposed, Some(cwd));
            let by_cover = dir_hidden(&pass, &[], &hide(h), exposed, Some(cwd));
            (by_hide, by_cover)
        };
        // Nothing hidden.
        assert!(!dir_hidden(&pass, &[], &[], &[], Some(&work)));
        // The directory itself, or one above it, through a link or not.
        assert_eq!(hidden(&["sealed/pass"], &[], &work), (true, true));
        assert_eq!(hidden(&["sealed"], &[], &work), (true, true));
        assert_eq!(hidden(&["link"], &[], &work), (true, true));
        // A sibling is not enough.
        assert_eq!(hidden(&["work"], &[], &work), (false, false));
        // A hidden directory that holds the working directory is still
        // reachable through relative paths.
        assert_eq!(hidden(&["sealed"], &[], &pass), (false, false));
        assert_eq!(
            hidden(&["sealed"], &[], &root.join("sealed")),
            (false, false)
        );
        assert_eq!(hidden(&[""], &[], &work), (false, false));
        // An exposed path at or above the directory and at or below a
        // cover brings it back; a `--hide` directory is mounted after the
        // exposed paths, so nothing brings that back.
        let canonical = |p: &str| std::fs::canonicalize(root.join(p)).unwrap_or_default();
        let sealed = [canonical("sealed")];
        assert_eq!(hidden(&["sealed"], &sealed, &work), (true, false));
        assert_eq!(hidden(&["sealed/pass"], &sealed, &work), (true, true));
        assert_eq!(hidden(&["sealed"], &[canonical("")], &work), (true, true));
        // The directory itself, exposed, comes back from a cover; a path
        // below it does not bring it back.
        let itself = [canonical("sealed/pass")];
        std::fs::create_dir_all(root.join("sealed/pass/sock")).unwrap_or_else(|e| panic!("{e}"));
        let below = [canonical("sealed/pass/sock")];
        assert_eq!(hidden(&["sealed"], &itself, &work), (true, false));
        assert_eq!(hidden(&["sealed"], &below, &work), (true, true));
        // A hidden file is not a hidden directory.
        std::fs::write(root.join("file"), "").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(hidden(&["file"], &[], &work), (false, false));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn only_entries_lists_the_directory_and_refuses_what_it_cannot_list() {
        let root = tree("entries");
        let dir = root.join("sealed/pass");
        let names = |n: &[&str]| -> Vec<OsString> { n.iter().map(OsString::from).collect() };
        assert!(only_entries(&dir, &names(&[])));
        std::fs::write(dir.join("p.toml"), "").unwrap_or_else(|e| panic!("{e}"));
        assert!(only_entries(&dir, &names(&["p.toml", "p.toml.ledger"])));
        std::fs::write(dir.join("notes"), "").unwrap_or_else(|e| panic!("{e}"));
        assert!(!only_entries(&dir, &names(&["p.toml", "p.toml.ledger"])));
        assert!(!only_entries(&root.join("missing"), &names(&[])));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_vm_socket_clause_comes_after_the_other_clauses_and_before_the_notes() {
        let line = StartLine {
            lines: vec![
                "playpen: first".into(),
                "host Unix sockets: none reachable".into(),
            ],
            notes: "\nplaypen: NOTE: a note".into(),
        };
        assert_eq!(
            line.render(Some(crate::vsock::Mode::Local)),
            format!(
                "playpen: first\n{CLAUSE_PREFIX}host Unix sockets: none reachable\n{CLAUSE_PREFIX}{}\nplaypen: NOTE: a note",
                crate::vsock::Mode::Local.clause()
            )
        );
        assert_eq!(
            line.render(None),
            format!(
                "playpen: first\n{CLAUSE_PREFIX}host Unix sockets: none reachable\nplaypen: NOTE: a note"
            )
        );
    }
}
