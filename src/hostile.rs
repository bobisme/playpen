//! `playpen run --profile hostile-preview`: a command in a disposable
//! Firecracker guest (docs/sandbox-plan.md 11.1 and 14.18; bn-372v).
//!
//! Experimental. Refused unless the operator passes [`OPT_IN`]. What it
//! ties together, as S16's `launch.sh`, `scope.sh` and `super.sh` did:
//!
//! ```text
//! playpen (P, host namespaces; in the run's scope, leaf `sup`)
//!  ├─ pasta        the uplink, attached to C's namespaces once S has the TAP
//!  └─ C            new user namespace: 0 is the operator, INNER the VMM's
//!     │            slot ID (newuidmap); then new network, mount and PID
//!     │            namespaces. Waits for S.
//!     └─ S         PID 1 there, root of the run's user namespace: the TAP,
//!        │         the forward gate, the vsock directory, the VMM's jail;
//!        │         after the VMM: the counters, the TAP's and the vsock
//!        │         directory's removal.
//!        ├─ R      the receiver (crate::guest_channel::serve), in leaf `rcv`
//!        └─ K, V   the VMM's jail (crate::vmm_jail), V Firecracker, in leaf
//!                  `run` (the VMM's leaf)
//! ```
//!
//! P does everything that needs no namespace before C exists: it checks
//! the guest images against the pins compiled from
//! `packaging/guest/guest.lock` and looks Firecracker up in its cache
//! (`playpen hostile fetch`), takes a slot for the VMM's host IDs
//! ([`crate::slots`], as a native run takes one for its command), selects
//! the VMM's `/dev/kvm` mode ([`crate::kvm_access`]), asks the user manager
//! for the run's scope ([`crate::cgroup::setup`]: the VMM's leaf is the
//! scope's `run` group, [`VMM_MEMORY_MAX`] and [`VMM_TASKS_MAX`]), makes the
//! `rcv` leaf, and writes the run's files: a copy of Firecracker from the
//! verified descriptor, the VM config, the request drive and, with a
//! workspace, the read-only input image made from a copy of it. The guest
//! gets nothing of the host but these files as read-only drives, a TAP
//! behind the gate, and vsock.
//!
//! P has a pass re-read ([`crate::reread`]: a child does it, so P never
//! waits on the pass's filesystem) and watches the approval's end. With a
//! pass, the gate forwards only while a lease holds ([`crate::lease`]),
//! which each re-read that finds the pass good renews: P sends S the new end
//! and S tells the kernel. When none does, whatever the reason, the kernel
//! closes the network by itself and S ends the VMM. S starts the VMM only
//! once the first re-read has granted the lease. When the pass or the end
//! ends the run, or P gets `SIGINT`, `SIGTERM` or `SIGHUP`, it asks S to cut
//! ([`crate::ruleset::CUT_SET`]: from then the gate refuses all the guest's
//! traffic), and after [`GRACE`] to kill the VMM's leaf. The time rule in
//! the gate refuses traffic from the approval's end by itself.
//!
//! The VM has no API socket (`--no-api`), no MMDS and no snapshots: the
//! config holds only the keys [`check_before_boot`] allows and S checks the
//! file the VMM will read before it starts it, with the jail's entries:
//! every drive read-only, and every image bound read-only.
//!
//! Teardown is checked as S16 checked it ([`Teardown`]): no process under
//! the VMM's host ID, nothing holding the run's network namespace, both
//! leaves removed, pasta gone, the TAP and the vsock directory removed, no
//! host mount naming the run's directory, and the images' SHA-256s
//! unchanged. A run that is not clean never exits 0.
//!
//! IPv6: the guest kernel has none (`packaging/guest/kernel.config`), the
//! TAP has IPv6 off, and the gate refuses and counts any IPv6 from the
//! TAP; so no neighbour or router solicitation is sent, and none is
//! counted. The decision is to keep IPv6 off in the guest rather than let
//! link-local neighbour discovery through uncounted.

use std::ffi::OsString;
use std::fs;
use std::io::{Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::mount::{MsFlags, mount};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::sched::{CloneFlags, unshare};
use nix::sys::memfd::{MFdFlags, memfd_create};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::signalfd::{SfdFlags, SignalFd};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, pipe2, read};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::approval::Approval;
use crate::finishing::Held;
use crate::guest_channel::{self, Channel, Limits, Listeners, Request};
use crate::guest_net::{Tap, TapSpec};
use crate::kvm_access::{self, KvmReport, Mode};
use crate::lease::{Due, Keeper, monotonic};
use crate::mount_scan::Table;
use crate::pass::PassWatch;
use crate::reread::{Ending, Rereads, Step};
use crate::ruleset::IfName;
use crate::sandbox::{fork_checked, limit_core_dumps, write_line};
use crate::vmm_jail::{Access, Entry, JailError, Spec};

/// The option that admits the experimental profile.
pub const OPT_IN: &str = "--experimental-hostile-preview";

/// The profile's name.
pub const PROFILE: &str = "hostile-preview";

/// What the report calls the profile.
pub const LABEL: &str = "experimental";

/// The pins of the guest kernel and root image (`output` lines).
pub(crate) const LOCK: &str = include_str!("../packaging/guest/guest.lock");

/// The guest images, by file name.
pub const IMAGES: [&str; 2] = ["vmlinux", "rootfs.ext4"];

/// The VMM's leaf: `memory.max` (S16's).
pub const VMM_MEMORY_MAX: u64 = 768 << 20;
/// The VMM's leaf: `pids.max` (S16's).
pub const VMM_TASKS_MAX: u64 = 128;
/// The guest's memory.
pub const GUEST_MEMORY_MIB: u32 = 512;
/// The guest's vCPUs.
pub const GUEST_VCPUS: u32 = 2;
/// The TAP's name in the run's network namespace.
const TAP_NAME: &str = "tap0";
/// The host side of the guest's link, and the guest's address (S16's).
const HOST_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const GUEST_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const LINK_PREFIX: u8 = 30;
/// The guest's vsock context ID.
const GUEST_CID: u32 = 3;
/// The vsock directory in the VMM's root.
const VSOCK_IN_JAIL: &str = "/run/vsock";
/// The longest socket path the host binds: `sun_path` holds 108 bytes
/// with the terminating NUL.
pub const SOCKET_PATH_MAX: usize = 107;
/// After a cut, how long the guest may still run (its traffic refused and
/// counted) before its VMM is killed.
pub const GRACE: Duration = Duration::from_secs(2);
/// How long S lets nft take to cut; past it nft is killed, the cut has
/// failed, and S kills the VMM.
const CUT_WITHIN: Duration = Duration::from_millis(1500);
/// How long P waits for S to answer a cut (`cut` or `cutfail`); past it P
/// kills the VMM's leaf itself. Well under [`GRACE`], and under
/// [`CUT_WITHIN`], so a supervisor stuck anywhere is not waited for.
const CUT_ACK_WITHIN: Duration = Duration::from_millis(500);
/// How long after a stop P waits for the supervisor stage to finish and
/// report; past it P kills C, whose death ends S and so the run's PID
/// namespace (S is its init, and dies with its parent).
const SUPERVISOR_WITHIN: Duration = Duration::from_secs(10);
/// After that kill, how long P still reads S's pipe before it stops.
const PIPE_AFTER_KILL: Duration = Duration::from_secs(2);
/// How long a leaf may take to empty after its processes ended or were
/// killed (bn-1svk: 20 to 30 ms after `cgroup.kill`).
pub const LEAF_EMPTY_WITHIN: Duration = Duration::from_secs(5);
/// How long S waits for pasta's default route.
const UPLINK_WAIT: Duration = Duration::from_secs(10);

/// Firecracker's arguments: no API socket, the config file, warnings only.
const VMM_ARGS: [&str; 6] = [
    "firecracker",
    "--no-api",
    "--config-file",
    "/vm.json",
    "--level",
    "Warning",
];

/// The variable that plants a fault for the tests ([`Plant`]).
pub const PLANT_VAR: &str = "PLAYPEN_TEST_HOSTILE_PLANT";

/// Test aids that make a run fail, never pass.
///
/// A writable input drive, for one, which S must refuse before boot, or a
/// vsock directory left at teardown, which the run must report as not
/// cleaned. `PrivateMount` alone is no such fault: it changes
/// nothing of a run's defences or files and must not fail it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plant {
    /// Every real run.
    None,
    /// The input drive is configured writable and bound read-write.
    WritableInput,
    /// S does not remove the vsock directory.
    KeepVsockDir,
    /// The launcher kills the run's own VMM leaf ([`KILL_VMM_AFTER`]
    /// after the VMM started), as a crash of the VMM would end it.
    KillVmm,
    /// The teardown's process scan reads a proc root that does not exist.
    UnreadableProc,
    /// The teardown's mount scan reads a mountinfo that does not exist.
    UnreadableMountinfo,
    /// The launcher does not learn the run's network namespace.
    NoNetnsLink,
    /// The launcher's signalfd is made with `RLIMIT_NOFILE` lowered to its
    /// next descriptor, so the real call fails (EMFILE).
    FailSignalfd,
    /// S stops answering at the cut: it neither cuts nor reports.
    StallSupervisor,
    /// S binds a directory of the working directory onto itself, in the
    /// run's mount namespace and below one of mode 0: a mount of the run's
    /// filesystem that no `stat` of the teardown's reaches (bn-ydp6).
    PrivateMount,
    /// The same with the VMM's config, a file of the run's: the run fails.
    PrivateRunFile,
    /// While [`HOLD_RENEWALS`] is in the working directory, S is held up
    /// for 0.3 s before each send of a renewal, so that it gives the lease
    /// up as one that may end late (bn-2nj6).
    LateRenewals,
    /// S is held up between the lease's grant and the VMM's start: before
    /// its last look at P's requests while [`HOLD_CHECK`] is in the working
    /// directory, and after it while [`HOLD_START`] is; it makes
    /// [`START_HELD`] there first. And it does not answer the cut while
    /// [`HOLD_CUT`] is there (bn-2nj6).
    LateStart,
    /// The hashing of the images after the run waits while the file
    /// `hold-hash` is in playpen's working directory, and the removal of the
    /// run's files while `hold-remove` is; `end-held` says it does.
    SlowEnd,
    /// S bind-mounts the guest's output directory onto itself in the
    /// run's mount namespace (VM-03's host-mount plant).
    MountExport,
    /// The receiver serves with no cap on open or accepted connections
    /// (VM-03's bound plant).
    UncappedChannel,
    /// The receiver serves with no cap on the connections it accepts in a
    /// run, its open cap kept (VM-03's lifetime-cap plant, review
    /// cr-xx0e0y th-3k24x3).
    UncappedTotal,
    /// The VM config gets an `mmds-config` key, which the check before
    /// boot must refuse (VM-05's plant).
    ExtraVmKey,
}

/// What [`Plant::UnreadableProc`] and [`Plant::UnreadableMountinfo`] read.
const UNREADABLE: &str = "/proc/playpen-test-unreadable";

/// When [`Plant::KillVmm`] kills the VMM, after it started.
const KILL_VMM_AFTER: Duration = Duration::from_secs(2);

/// What [`Plant::LateRenewals`] waits for.
const HOLD_RENEWALS: &str = "hold-renewals";

/// What [`Plant::LateStart`] waits for, and what it makes.
const HOLD_CHECK: &str = "hold-check";
const HOLD_START: &str = "hold-start";
const HOLD_CUT: &str = "hold-cut";
const START_HELD: &str = "start-held";

/// Under [`Plant::LateStart`], waits while `file` is there.
fn held_up(plant: Plant, file: &str) {
    if plant != Plant::LateStart || !Path::new(file).exists() {
        return;
    }
    if file != HOLD_CUT {
        let _ = fs::write(START_HELD, "");
    }
    while Path::new(file).exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Under [`Plant::SlowEnd`], in a child that works in `/`, waits while
/// `file` is in `dir`.
fn end_held_up(plant: Plant, dir: &Path, file: &str) {
    if plant != Plant::SlowEnd || !dir.join(file).exists() {
        return;
    }
    let _ = fs::write(dir.join("end-held"), file);
    while dir.join(file).exists() {
        std::thread::sleep(Duration::from_millis(5));
    }
}

impl Plant {
    /// From [`PLANT_VAR`].
    ///
    /// # Errors
    /// On a value it does not know, and, in a release build, on a plant
    /// that removes a defence (see [`Plant::parse`]).
    pub fn from_env() -> Result<Self, String> {
        std::env::var_os(PLANT_VAR).map_or(Ok(Self::None), |v| {
            Self::parse(v.to_str().unwrap_or_default(), TEST_BUILD)
        })
    }

    /// The plant `value` names. Every plant exists only in a test build
    /// (`test_build`, [`TEST_BUILD`] in [`Plant::from_env`]: the
    /// `test-plants` feature): any other binary refuses every value, known
    /// or not, before anything starts and whatever the run's grants, so a
    /// value a real invocation inherits can neither weaken a defence nor
    /// leave state behind (bn-3ngg). No plant skips the cut or the
    /// approval's end in any build: NET-05's plants judge a defended run as
    /// if its cut came late (`tests/hostile_qualify.rs`). The qualify rows
    /// run their plants on a test build of the revision they qualify.
    ///
    /// # Errors
    /// On any value outside a test build; in one, on a value it does not
    /// know.
    pub fn parse(value: &str, test_build: bool) -> Result<Self, String> {
        if !test_build {
            return Err(format!(
                "{PLANT_VAR}={value:?} is refused: every test plant exists only in a test build of playpen (the test-plants feature), not in this one"
            ));
        }
        let plant = match value {
            "writable-input" => Self::WritableInput,
            "keep-vsock-dir" => Self::KeepVsockDir,
            "kill-vmm" => Self::KillVmm,
            "unreadable-proc" => Self::UnreadableProc,
            "unreadable-mountinfo" => Self::UnreadableMountinfo,
            "no-netns-link" => Self::NoNetnsLink,
            "fail-signalfd" => Self::FailSignalfd,
            "stall-supervisor" => Self::StallSupervisor,
            "private-mount" => Self::PrivateMount,
            "private-run-file" => Self::PrivateRunFile,
            "late-renewals" => Self::LateRenewals,
            "late-start" => Self::LateStart,
            "slow-end" => Self::SlowEnd,
            "mount-export" => Self::MountExport,
            "uncapped-channel" => Self::UncappedChannel,
            "uncapped-total" => Self::UncappedTotal,
            "extra-vm-key" => Self::ExtraVmKey,
            _ => {
                return Err(format!(
                    "{PLANT_VAR} takes only writable-input, keep-vsock-dir, kill-vmm, unreadable-proc, unreadable-mountinfo, no-netns-link, fail-signalfd, stall-supervisor, private-mount, private-run-file, late-renewals, late-start, slow-end, mount-export, uncapped-channel, uncapped-total or extra-vm-key"
                ));
            }
        };
        Ok(plant)
    }

    /// The failure S records for a plant that removes a defence, so that a
    /// run with it never passes, whatever else it shows; `None` for the
    /// plants whose own effect already fails the run.
    #[must_use]
    pub const fn failure(self) -> Option<&'static str> {
        match self {
            Self::MountExport => {
                Some("planted fault mount-export: the guest's output was bind-mounted")
            }
            Self::UncappedChannel => {
                Some("planted fault uncapped-channel: the receiver's connection caps were removed")
            }
            Self::UncappedTotal => Some(
                "planted fault uncapped-total: the receiver's cap on connections in a run was removed",
            ),
            Self::ExtraVmKey => Some("planted fault extra-vm-key: the VM config has mmds-config"),
            Self::None
            | Self::WritableInput
            | Self::KeepVsockDir
            | Self::KillVmm
            | Self::UnreadableProc
            | Self::UnreadableMountinfo
            | Self::NoNetnsLink
            | Self::FailSignalfd
            | Self::StallSupervisor
            | Self::PrivateMount
            | Self::PrivateRunFile
            | Self::LateRenewals
            | Self::LateStart
            | Self::SlowEnd => None,
        }
    }

    /// Why a run with this plant and `approval` is refused, if it is. A
    /// plant that removes a defence (one with a [`Plant::failure`]), which
    /// only a test build takes ([`Plant::parse`]), also runs only when
    /// every grant lies in [`PLANT_NET`].
    #[must_use]
    pub fn refusal(self, approval: &Approval) -> Option<String> {
        let failure = self.failure()?;
        let outside: Vec<String> = approval
            .rules()
            .iter()
            .filter(|r| !in_plant_net(r.net))
            .map(|r| format!("{}/{}", r.net.addr(), r.net.prefix()))
            .collect();
        (!outside.is_empty()).then(|| {
            format!(
                "{PLANT_VAR} is set ({failure}); a plant that removes a defence runs only when every grant is in {}/{} (TEST-NET-2), and {} is not",
                PLANT_NET.0,
                PLANT_NET.1,
                outside.join(", ")
            )
        })
    }
}

/// Whether this is a test build, one with the `test-plants` feature.
///
/// Only a test build takes a plant: a default build, `cargo run` and the
/// release refuse every value, and packaging/build-release.sh checks that
/// its release does.
pub const TEST_BUILD: bool = cfg!(feature = "test-plants");

/// TEST-NET-2 (RFC 5737), the documentation network the hostile tests
/// grant: on a host it reaches only what a test's pasta mapping makes of
/// it, so a defence planted away there exposes nothing real.
pub const PLANT_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(198, 51, 100, 0), 24);

/// Whether all of `net` lies in [`PLANT_NET`].
fn in_plant_net(net: crate::approval::Net) -> bool {
    match net.addr() {
        std::net::IpAddr::V4(a) => {
            net.prefix() >= PLANT_NET.1 && (u32::from(a) >> 8) == (u32::from(PLANT_NET.0) >> 8)
        }
        std::net::IpAddr::V6(_) => false,
    }
}

/// The SHA-256 and the size of guest image `name` in `lock`, a `guest.lock`.
///
/// They come from its one line `output NAME SHA256 SIZE`: each `None`
/// where that field is not well formed, and both `None` unless exactly
/// one `output NAME` line is there, so a digest and a size never come
/// from different lines (bn-cxk2).
#[must_use]
pub fn output_pin<'a>(lock: &'a str, name: &str) -> (Option<&'a str>, Option<u64>) {
    let mut lines = lock.lines().filter(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("output") && w.next() == Some(name)
    });
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return (None, None);
    };
    let mut w = line.split_whitespace().skip(2);
    let sha256 = w
        .next()
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    let size = w
        .next()
        .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|n| n.parse().ok());
    (sha256, size)
}

/// The pinned SHA-256 of a guest image, from `guest.lock`.
#[must_use]
pub fn pinned(name: &str) -> Option<&'static str> {
    output_pin(LOCK, name).0
}

/// The pinned size in bytes of a guest image, from `guest.lock`: the
/// field after its SHA-256 (bn-cxk2).
#[must_use]
pub fn pinned_size(name: &str) -> Option<u64> {
    output_pin(LOCK, name).1
}

/// Where the guest images are: `$XDG_CACHE_HOME/playpen/guest`, or
/// `~/.cache/playpen/guest` with the home from the account database.
///
/// # Errors
/// When neither gives an absolute path.
pub fn guest_dir() -> Result<PathBuf, String> {
    crate::firecracker::Cache::from_env()
        .map(|c| c.home().join("playpen/guest"))
        .map_err(|e| e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// SHA-256 of a file, lowercase hex.
///
/// # Errors
/// When it cannot be read.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("{}: {e}", path.display())),
        }
    }
    Ok(hex(&h.finalize()))
}

/// One file the guest reads, and its SHA-256 before and after the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageCheck {
    /// What it is.
    pub name: String,
    /// The host path.
    pub path: PathBuf,
    /// The pin it must equal, when it has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pinned: Option<String>,
    /// Before the VMM started.
    pub before: String,
    /// After the run; `None` when it could not be read.
    pub after: Option<String>,
}

impl ImageCheck {
    fn unchanged(&self) -> bool {
        self.after.as_deref() == Some(self.before.as_str())
    }
}

/// Finds the guest images in `dir` and checks each against its pin.
///
/// Each must be a regular file of the operator's that no one else may
/// write, with one link (as `install-guest` makes them), and its SHA-256
/// the pin.
///
/// # Errors
/// Naming the file, where it must be and why it is refused: missing, not
/// such a file, or another SHA-256 than the pin. `playpen hostile install-guest` puts
/// them there ([`crate::guest_image`]), from a directory or downloaded
/// with `--download`.
pub fn find_images(dir: &Path) -> Result<Vec<ImageCheck>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = Vec::new();
    for name in IMAGES {
        let pin = pinned(name).ok_or_else(|| format!("this playpen pins no {name}"))?;
        let path = dir.join(name);
        let where_ = || images_help(dir);
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("{} is not usable ({e}): {}", path.display(), where_()))?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "{} is not a regular file: {}",
                path.display(),
                where_()
            ));
        }
        let euid = nix::unistd::geteuid().as_raw();
        if meta.uid() != euid || meta.mode() & 0o022 != 0 || meta.nlink() != 1 {
            return Err(format!(
                "{} (UID {}, mode {:04o}, {} links) must be the operator's (UID {euid}), writable by no one else, with one link: {}",
                path.display(),
                meta.uid(),
                meta.mode() & 0o7777,
                meta.nlink(),
                where_()
            ));
        }
        let got = sha256_file(&path)?;
        if got != pin {
            return Err(format!(
                "{} has SHA-256 {got}, not the pinned {pin}: {}",
                path.display(),
                where_()
            ));
        }
        out.push(ImageCheck {
            name: name.to_owned(),
            path,
            pinned: Some(pin.to_owned()),
            before: got,
            after: None,
        });
    }
    Ok(out)
}

/// What the images must be and where, and how to put them there.
fn images_help(dir: &Path) -> String {
    format!(
        "the hostile preview needs the guest kernel vmlinux and root image rootfs.ext4 in {}, each with the SHA-256 this playpen pins (packaging/guest/guest.lock: vmlinux {}, rootfs.ext4 {}). Install them in one of two ways: build them with packaging/guest/build-guest.sh build DL OUT (reproducible) and install them with playpen hostile install-guest OUT; or download them with playpen hostile install-guest --download, which works only once the release of playpen {} carries them",
        dir.display(),
        pinned("vmlinux").unwrap_or("?"),
        pinned("rootfs.ext4").unwrap_or("?"),
        env!("CARGO_PKG_VERSION"),
    )
}

/// Opens the guest images' directory and takes a shared `flock` on it.
///
/// The directory in `cache` is opened as `playpen hostile install-guest`
/// opens it (no symbolic link, no directory another user may change,
/// `guest` the operator's with mode 0700). `install-guest` takes the lock
/// exclusive and refuses while any run holds it, so no install replaces an
/// image between a run's check of its pins and the end of its VMM: a run
/// keeps the returned lock until it has hashed the images again after the
/// VMM. The lock is advisory: another writer of the operator's (a plain
/// `mv`) is not held off, and only that second hash reports what it
/// changed. While an install holds the lock, a run says so and waits for it
/// up to [`crate::guest_image::LOCK_WAIT`], then refuses, naming the holder.
///
/// # Errors
/// When the directory is missing or breaks a rule, or cannot be locked.
pub fn lock_images(
    cache: &crate::firecracker::Cache,
) -> Result<(crate::guest_image::DirLock, PathBuf), String> {
    lock_images_unless(cache, &mut || false)
}

/// [`lock_images`], given up once `stopped` says so.
fn lock_images_unless(
    cache: &crate::firecracker::Cache,
    stopped: &mut dyn FnMut() -> bool,
) -> Result<(crate::guest_image::DirLock, PathBuf), String> {
    let say = &mut |line: &str| sayln!("{line}");
    lock_images_within(cache, crate::guest_image::LOCK_WAIT, say, stopped)
}

/// [`lock_images`], waiting at most `wait` (and the naming of the holder
/// after it, about [`crate::guest_image::HOLDERS_BUDGET`]), with each line
/// for the operator given to `say`, and only until `stopped`.
pub(crate) fn lock_images_within(
    cache: &crate::firecracker::Cache,
    wait: std::time::Duration,
    say: &mut dyn FnMut(&str),
    stopped: &mut dyn FnMut() -> bool,
) -> Result<(crate::guest_image::DirLock, PathBuf), String> {
    use crate::guest_image::{DirLock, describe_holders, lock_holders};
    use std::fs::TryLockError;
    let dir = cache.home().join("playpen/guest");
    let missing = |p: &Path| {
        crate::firecracker::Error::Refused(format!(
            "{} is not there: {}",
            p.display(),
            images_help(&dir)
        ))
    };
    let (f, path) = cache
        .open_chain(
            &crate::guest_image::DIRS,
            false,
            "the guest image cache",
            &missing,
        )
        .map_err(|e| e.to_string())?;
    let fail = |e: std::io::Error| format!("cannot lock {}: {e}", path.display());
    match f.try_lock_shared() {
        Ok(()) => return Ok((DirLock::held(f), path)),
        Err(TryLockError::WouldBlock) => {}
        Err(TryLockError::Error(e)) => return Err(fail(e)),
    }
    // The wait counts from here, naming the holder included, so the run
    // refuses within `wait` plus one naming at the end, each about
    // `HOLDERS_BUDGET` at most.
    let start = std::time::Instant::now();
    say(&format!(
        "playpen: waiting up to {} s for {}, which install-guest holds while it installs: it is locked by {}",
        wait.as_secs(),
        path.display(),
        describe_holders(&lock_holders(&f))
    ));
    loop {
        std::thread::sleep(std::time::Duration::from_millis(100));
        if stopped() {
            return Err(format!("stopped waiting for {}", path.display()));
        }
        match f.try_lock_shared() {
            Ok(()) => return Ok((DirLock::held(f), path)),
            Err(TryLockError::WouldBlock) if start.elapsed() < wait => {}
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "{} is still locked by {} after {} s; install-guest holds this lock while it installs. End that process or let it finish, then run again",
                    path.display(),
                    describe_holders(&lock_holders(&f)),
                    wait.as_secs()
                ));
            }
            Err(TryLockError::Error(e)) => return Err(fail(e)),
        }
    }
}

/// One drive of the VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Drive {
    /// Firecracker's drive ID.
    pub id: &'static str,
    /// Its path in the VMM's root.
    pub path: &'static str,
    /// The root device (the first, `/dev/vda`).
    pub root: bool,
    /// Read-only: always, but for the plant.
    pub read_only: bool,
}

/// The VM config file's JSON for `drives` (the root first, then
/// `/dev/vdb`, `/dev/vdc`), the TAP `tap` and the vsock socket in the
/// VMM's root. Only the keys [`check_before_boot`] allows.
#[must_use]
pub fn vm_config(drives: &[Drive], tap: &str) -> serde_json::Value {
    let boot_args = format!(
        "console=ttyS0 reboot=k panic=1 ip={GUEST_ADDR}::{HOST_ADDR}:{}::eth0:off",
        Ipv4Addr::from(u32::MAX << (32 - u32::from(LINK_PREFIX)))
    );
    serde_json::json!({
        "boot-source": {
            "kernel_image_path": "/vmlinux",
            "boot_args": boot_args,
        },
        "drives": drives.iter().map(|d| serde_json::json!({
            "drive_id": d.id,
            "path_on_host": d.path,
            "is_root_device": d.root,
            "is_read_only": d.read_only,
        })).collect::<Vec<_>>(),
        "machine-config": {
            "vcpu_count": GUEST_VCPUS,
            "mem_size_mib": GUEST_MEMORY_MIB,
        },
        "network-interfaces": [{
            "iface_id": "eth0",
            "guest_mac": "06:00:c0:00:02:02",
            "host_dev_name": tap,
        }],
        "vsock": {
            "guest_cid": GUEST_CID,
            "uds_path": format!("{VSOCK_IN_JAIL}/v.sock"),
        },
    })
}

/// The config keys a run may have: no `mmds-config`, no snapshot, no
/// logger or metrics file, no balloon, no entropy device.
const CONFIG_KEYS: [&str; 5] = [
    "boot-source",
    "drives",
    "machine-config",
    "network-interfaces",
    "vsock",
];

/// Checks, before the VMM starts, the config it will read and its jail.
///
/// Only [`CONFIG_KEYS`] (so MMDS, snapshots and the rest are
/// off), interfaces with only an ID, a MAC and the TAP, every drive
/// read-only and bound read-only, no writable entry but the vsock
/// directory and the devices, and Firecracker's arguments exactly
/// [`VMM_ARGS`] (no API socket, its filters on).
///
/// # Errors
/// What is refused.
pub fn check_before_boot(
    config: &serde_json::Value,
    entries: &[Entry],
    args: &[OsString],
) -> Result<(), String> {
    let obj = config.as_object().ok_or("the VM config is not an object")?;
    for key in obj.keys() {
        if !CONFIG_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "the VM config has {key:?}: MMDS, snapshots and every device but the drives, one network interface and vsock stay off"
            ));
        }
    }
    for iface in config["network-interfaces"]
        .as_array()
        .ok_or("the VM config's network-interfaces is not a list")?
    {
        let keys: Vec<&String> = iface
            .as_object()
            .map_or_else(Vec::new, |o| o.keys().collect());
        if keys.len() != 3
            || !["iface_id", "guest_mac", "host_dev_name"]
                .iter()
                .all(|k| keys.iter().any(|x| x == k))
        {
            return Err(format!(
                "a network interface has keys {keys:?}, not only iface_id, guest_mac and host_dev_name"
            ));
        }
    }
    let drives = config["drives"]
        .as_array()
        .ok_or("the VM config's drives is not a list")?;
    for d in drives {
        let id = d["drive_id"].as_str().unwrap_or("?");
        if d["is_read_only"] != serde_json::Value::Bool(true) {
            return Err(format!(
                "drive {id} is writable: every drive of the guest is read-only, and nothing of the host is shared writable"
            ));
        }
        let path = d["path_on_host"].as_str().unwrap_or("");
        match entries
            .iter()
            .find(|e| e.target.as_os_str().as_bytes() == path.as_bytes())
        {
            Some(e) if e.access == Access::Read => {}
            Some(e) => {
                return Err(format!(
                    "drive {id} ({path}) is bound {:?} in the VMM's root, not read-only",
                    e.access
                ));
            }
            None => return Err(format!("drive {id} ({path}) is not in the VMM's root")),
        }
    }
    if let Some(e) = entries.iter().find(|e| e.access == Access::ReadWrite) {
        return Err(format!(
            "{} is bound writable in the VMM's root",
            e.target.display()
        ));
    }
    let want: Vec<OsString> = VMM_ARGS.iter().map(OsString::from).collect();
    if args != want.as_slice() {
        return Err(format!(
            "Firecracker's arguments are {args:?}, not {VMM_ARGS:?} (no API socket, its own filters on)"
        ));
    }
    Ok(())
}

/// What the run asks.
#[derive(Debug)]
pub struct Plan {
    /// What is approved.
    pub approval: Approval,
    /// The command and its arguments, in the guest.
    pub command: Vec<OsString>,
    /// `NAME=VALUE` entries for the guest command.
    pub env: Vec<Vec<u8>>,
    /// The host directory copied into the read-only input image, checked
    /// as native checks a workspace source, and outside the run's
    /// directories ([`refuse_workspace_overlap`]).
    pub workspace: Option<crate::grants::Object>,
    /// The artifacts to export, as absolute guest paths.
    pub exports: Vec<Vec<u8>>,
    /// Where the receiver writes the command's output, the serial log and
    /// the exports: a new directory. Without it, a directory of the run's,
    /// removed at the end.
    pub artifacts: Option<PathBuf>,
    /// `--accept-weaker-vmm`.
    pub accept_weaker: bool,
    /// `nft`.
    pub nft: PathBuf,
    /// `pasta`.
    pub pasta: PathBuf,
    /// With `--pass`: the pass, re-read while the guest runs.
    pub watch: Option<PassWatch>,
    /// How often to re-read the pass.
    pub recheck: Duration,
    /// Show the guest's standard output on playpen's standard error
    /// (the report goes to standard output).
    pub stdout_to_stderr: bool,
    /// Test aid.
    pub plant: Plant,
}

/// The run's timings, from the host's wall clock.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Timings {
    /// From the scope's start to the VMM's exec.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope_to_exec_s: Option<f64>,
    /// Cold start: from the VMM's exec to the guest's init on serial.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_start_s: Option<f64>,
    /// Readiness: from the VMM's exec to the guest agent's READY on vsock.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub readiness_s: Option<f64>,
    /// From the VMM's exit to the teardown verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_to_cleanup_s: Option<f64>,
}

/// What the teardown left, checked from the host.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent checks of one teardown, each reported"
)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Teardown {
    /// Processes running as the VMM's host IDs (subordinate VMM only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm_id_processes: Option<usize>,
    /// Whether the same query found a process of the VMM's IDs once the
    /// VMM had started, so that none after is evidence (subordinate VMM
    /// only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm_id_seen_running: Option<bool>,
    /// Processes holding the run's network namespace, as the operator can
    /// see them.
    pub netns_holders: usize,
    /// The VMM's leaf, emptied and removed.
    pub vmm_leaf_removed: bool,
    /// The `rcv` leaf, emptied and removed.
    pub rcv_leaf_removed: bool,
    /// pasta has exited.
    pub uplink_gone: bool,
    /// The TAP was deleted and the kernel no longer had it.
    pub tap_removed: bool,
    /// The vsock directory is gone.
    pub vsock_dir_removed: bool,
    /// Host mounts naming the run's directory.
    pub host_mounts_naming_run: usize,
    /// Every image's SHA-256 is what it was before.
    pub images_unchanged: bool,
    /// What did not hold.
    pub problems: Vec<String>,
    /// What could not be checked and does not count: mounts that did not
    /// answer and are not mounts of the run's files ([`crate::mount_scan`]). The
    /// run's result stands.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
}

impl Teardown {
    /// Whether everything was removed and nothing changed.
    #[must_use]
    pub const fn cleaned(&self) -> bool {
        self.problems.is_empty()
    }
}

/// [`HostileReport::observation`]: what the host saw, and from where.
pub const OBSERVATION: &str = "outer boundary";

/// [`HostileReport::not_assessed`]: what the preview does not establish.
///
/// The guest's processes are not host tasks, so nothing is attributed to
/// one; the guest has no IPv6, so none is observed; and traffic towards
/// the guest is not reported.
pub const NOT_ASSESSED: [&str; 3] = ["guest_process_attribution", "ipv6", "inbound"];

/// One export: what the guest's header claimed, beside what the host
/// measured from the bytes it received, and whether they agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportCheck {
    /// The declared index the guest gave.
    pub index: usize,
    /// The guest path declared with `--export` at that index; null for an
    /// index that was not declared.
    pub declared: Option<String>,
    /// The guest's claim; null when nothing arrived for the index.
    pub claimed: Option<guest_channel::Claim>,
    /// What the host measured; null when nothing arrived for the index.
    pub measured: Option<MeasuredExport>,
    /// `"match"` (kept, and the size and SHA-256 the host measured are
    /// the claim's), `"mismatch"` (kept, but they differ), `"refused"`
    /// (not kept; `channel.exports` says why) or `"not_received"`. Any but
    /// `"match"` fails the run.
    pub result: &'static str,
}

/// The host's measurement of an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeasuredExport {
    /// Bytes received.
    pub size: u64,
    /// SHA-256 of those bytes, as the host computed it; null when they
    /// did not all arrive.
    pub sha256: Option<String>,
}

/// Each export connection of `channel` in arrival order, then each
/// declared export with none: the guest's claim beside the host's
/// measurement. `declared` is the `--export` paths in order.
#[must_use]
pub fn export_checks(channel: &guest_channel::Report, declared: &[Vec<u8>]) -> Vec<ExportCheck> {
    let path = |i: usize| {
        declared
            .get(i)
            .map(|p| String::from_utf8_lossy(p).into_owned())
    };
    let mut out: Vec<ExportCheck> = channel
        .exports
        .iter()
        .map(|x| ExportCheck {
            index: x.index,
            declared: path(x.index),
            claimed: Some(x.claim.clone()),
            measured: Some(MeasuredExport {
                size: x.host.size,
                sha256: x.host.sha256.clone(),
            }),
            result: if x.refused.is_some() {
                "refused"
            } else if x.verified() {
                "match"
            } else {
                "mismatch"
            },
        })
        .collect();
    for i in 0..declared.len() {
        if !channel.exports.iter().any(|x| x.index == i) {
            out.push(ExportCheck {
                index: i,
                declared: path(i),
                claimed: None,
                measured: None,
                result: "not_received",
            });
        }
    }
    out
}

/// The report's `hostile` record.
#[derive(Debug, Clone, Default, Serialize)]
pub struct HostileReport {
    /// [`PROFILE`].
    pub profile: &'static str,
    /// [`LABEL`].
    pub label: &'static str,
    /// [`OBSERVATION`]: every measurement here is the host's, of the VMM,
    /// the receiver, the forward gate and the teardown. The guest's own
    /// statements are claims, kept apart: `exit_claimed`, `channel.guest`
    /// and each export's `claimed`.
    pub observation: &'static str,
    /// [`NOT_ASSESSED`].
    pub not_assessed: Vec<&'static str>,
    /// Each export's claim beside the host's measurement
    /// ([`export_checks`]).
    pub exports: Vec<ExportCheck>,
    /// The VMM's `/dev/kvm` mode, once selected.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kvm: Option<KvmReport>,
    /// The VMM's host user and group ID: its slot, or the operator's for
    /// the caller-mapped VMM.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm_host_ids: Option<(u32, u32)>,
    /// What the VMM's jail saw when it checked its own restrictions, as
    /// the VMM's own IDs, just before the VMM ran: a file made in the vsock
    /// directory, a TCP bind and a UDP connect refused by Landlock, and
    /// `TUNSETPERSIST`, `PR_SET_PDEATHSIG` and an x32 call refused by the
    /// filter ([`crate::vmm_jail::CHECKED`]). The jail starts no VMM
    /// otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm_jail_checked: Option<String>,
    /// Firecracker's version.
    pub firecracker: &'static str,
    /// The files the guest reads, and their SHA-256s.
    pub images: Vec<ImageCheck>,
    /// What the host received over vsock and serial: the guest's claims
    /// apart from what the host measured.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<guest_channel::Report>,
    /// How the guest says its command ended (`exit N`, `signal N`):
    /// guest-attested, not observed by the host.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_claimed: Option<String>,
    /// Why the run failed, if it did: the receiver's failures, the VMM's
    /// and the supervisor's errors.
    pub failures: Vec<String>,
    /// The VMM's exit status, as its jail reported it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vmm_exit: Option<i32>,
    /// When S cut the guest's traffic, wall-clock seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut_at: Option<f64>,
    /// When the run was asked to stop (a signal, the approval's end, a
    /// withdrawn grant), wall-clock seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_asked_at: Option<f64>,
    /// Why the cut failed (nft refused, or did not finish in time and was
    /// killed); S then killed the VMM at once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut_error: Option<String>,
    /// S did not answer the cut in time, and playpen killed the VMM's leaf
    /// itself.
    pub cut_timed_out: bool,
    /// From the stop to the VMM's kill after a failed or unanswered cut.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_to_kill_s: Option<f64>,
    /// From the stop to the VMM's leaf seen empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_to_vmm_gone_s: Option<f64>,
    /// The gate's `cut` and `late` counters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cut_packets: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub late_packets: Option<u64>,
    /// With `--pass`: the gate's `lapsed` counter, packets refused because
    /// no re-read had confirmed the pass in time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lapsed_packets: Option<u64>,
    /// When the lease ran out and that ended the run, why:
    /// [`crate::reread::PLAYPEN_SLOW`], [`crate::reread::PASS_UNANSWERED`]
    /// or [`crate::reread::NOT_CHECKED`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass_lapse: Option<&'static str>,
    /// Packets each grant accepted from the guest, in the approval's order
    /// (IPv6 grants are withheld: `None`).
    pub grant_packets: Vec<Option<u64>>,
    /// The run's timings.
    pub timings: Timings,
    /// What the teardown left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub teardown: Option<Teardown>,
    /// Where the output and the exports are, with `--artifacts`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<PathBuf>,
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// Refused before the VMM started; nothing ran.
    NotStarted,
    /// The VMM started; see the report.
    Started,
}

/// What [`run`] gives the CLI.
#[derive(Debug)]
pub struct Outcome {
    /// Whether the VMM started.
    pub end: End,
    /// The `hostile` record.
    pub report: HostileReport,
    /// Why the run failed or was refused, if it was.
    pub message: Option<String>,
    /// The gate's drop counters.
    pub dropped: Option<Result<crate::ruleset::DropSummary, String>>,
    /// Packets refused after the approval ended or the cut.
    pub refused_after_end: Option<u64>,
    /// Why P stopped the run, if it did.
    pub stop_reason: Option<String>,
    /// The approval's end stopped it.
    pub stopped_by_until: bool,
    /// The pass stopped it.
    pub stopped_by_pass: bool,
    /// playpen's exit status: the guest's claimed code for a run that
    /// verified and cleaned up, else an error.
    pub exit_status: i32,
    /// The slot's IDs and what taking them found.
    pub ids: Option<crate::slots::Taken>,
    /// When the VMM started and ended (wall clock).
    pub started_at: Option<time::OffsetDateTime>,
    pub ended_at: Option<time::OffsetDateTime>,
}

fn wall() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// A run's directory: `$XDG_CACHE_HOME/playpen/hostile/PID-NANOS`, the
/// operator's, on disk; and its vsock parent, in the runtime directory so
/// that the socket paths stay short.
struct RunDirs {
    run: PathBuf,
    vsock_parent: PathBuf,
}

impl RunDirs {
    fn make() -> Result<Self, String> {
        let base = runs_base()?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .map_err(|e| format!("cannot make {}: {e}", base.display()))?;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let name = format!("{}-{nanos:09}", std::process::id());
        let run = base.join(&name);
        let runtime = runtime_dir();
        let vsock_parent = runtime.join(format!("playpen-hostile-{name}"));
        let dirs = Self { run, vsock_parent };
        // Before anything is made, so a refusal leaves nothing.
        socket_paths_fit(&dirs.vsock())?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dirs.run)
            .map_err(|e| format!("cannot make {}: {e}", dirs.run.display()))?;
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dirs.vsock_parent) {
            let _ = fs::remove_dir(&dirs.run);
            return Err(format!("cannot make {}: {e}", dirs.vsock_parent.display()));
        }
        Ok(dirs)
    }

    fn vsock(&self) -> PathBuf {
        self.vsock_parent.join("vsock")
    }

    /// Removes what the operator owns; the vsock directory must be gone.
    /// After `held` has given up, only for a while.
    fn remove(&self, plant: Plant, held: &mut Held) -> Result<(), String> {
        let here = std::env::current_dir().unwrap_or_default();
        let removed = held.last_try(&[], || {
            end_held_up(plant, &here, "hold-remove");
            // Its own problems are an answer; an error is that there is none.
            Ok(self.remove_all().err())
        });
        let (run, sockets) = (self.run.display(), self.vsock_parent.display());
        match removed {
            Ok(None) => Ok(()),
            Ok(Some(problems)) => {
                held.leaves(format!("{run}, {sockets}, or a part of them"));
                Err(problems)
            }
            Err(why) => {
                held.leaves(format!("{run} and {sockets}, or a part of them"));
                Err(format!(
                    "the run's files were not removed, or not all of them ({why}); {run} and {sockets} may still be there"
                ))
            }
        }
    }

    fn remove_all(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        if let Err(e) = fs::remove_dir_all(&self.run) {
            problems.push(format!("cannot remove {}: {e}", self.run.display()));
        }
        if let Err(e) = fs::remove_dir(&self.vsock_parent) {
            problems.push(format!(
                "cannot remove {}: {e}",
                self.vsock_parent.display()
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("; "))
        }
    }
}

/// Checks that the listeners' paths in `vsock` fit a socket address.
///
/// # Errors
/// When one is [`SOCKET_PATH_MAX`] bytes or longer.
pub fn socket_paths_fit(vsock: &Path) -> Result<(), String> {
    for port in [guest_channel::CONTROL_PORT, guest_channel::EXPORT_PORT] {
        let p = vsock.join(format!("v.sock_{port}"));
        if p.as_os_str().len() > SOCKET_PATH_MAX {
            return Err(format!(
                "the vsock socket path {} is {} bytes, over the {SOCKET_PATH_MAX} a socket address holds; use a shorter XDG_RUNTIME_DIR",
                p.display(),
                p.as_os_str().len()
            ));
        }
    }
    Ok(())
}

/// Copies Firecracker from the descriptor that was hashed into `to`
/// (mode 0555, the operator's), hashing what it writes.
fn install_firecracker(v: crate::firecracker::Verified, to: &Path) -> Result<String, String> {
    let pin = crate::firecracker::hex(crate::firecracker::FIRECRACKER.binary_sha256());
    let mut from = v.into_file();
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(to)
        .map_err(|e| format!("cannot create {}: {e}", to.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("cannot read Firecracker: {e}")),
        };
        h.update(&buf[..n]);
        out.write_all(&buf[..n])
            .map_err(|e| format!("cannot write {}: {e}", to.display()))?;
    }
    out.sync_all()
        .map_err(|e| format!("cannot write {}: {e}", to.display()))?;
    let got = hex(&h.finalize());
    if got != pin {
        return Err(format!(
            "Firecracker's copy has SHA-256 {got}, not the pinned {pin}"
        ));
    }
    fs::set_permissions(to, std::os::unix::fs::PermissionsExt::from_mode(0o555))
        .map_err(|e| format!("chmod {}: {e}", to.display()))?;
    Ok(got)
}

/// Bytes a tree takes, roughly: each file's size in whole 4 KiB blocks and
/// a block for every entry. Follows no link.
fn tree_bytes(dir: &Path) -> Result<u64, String> {
    let mut total = 0u64;
    let mut todo = vec![dir.to_owned()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            let e = e.map_err(|e| format!("{}: {e}", d.display()))?;
            let m = e
                .path()
                .symlink_metadata()
                .map_err(|x| format!("{}: {x}", e.path().display()))?;
            total = total.saturating_add(m.len().div_ceil(4096) * 4096 + 4096);
            if m.is_dir() {
                todo.push(e.path());
            }
        }
    }
    Ok(total)
}

/// Makes the read-only input image `image` from a copy of `dir`: ext4 with
/// no journal, made by `mke2fs -d`, which reads the tree and writes its
/// own file system; nothing of the host is shared.
/// Where each run's directory is made: `$XDG_CACHE_HOME/playpen/hostile`.
fn runs_base() -> Result<PathBuf, String> {
    crate::firecracker::Cache::from_env()
        .map(|c| c.home().join("playpen/hostile"))
        .map_err(|e| e.to_string())
}

/// Where each run's vsock directory is made: `$XDG_RUNTIME_DIR`, else the
/// temporary directory.
fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute() && p.is_dir())
        .unwrap_or_else(|| {
            // Absolute, as a child that works in `/` removes what is made here.
            let tmp = std::env::temp_dir();
            std::path::absolute(&tmp).unwrap_or(tmp)
        })
}

/// Refuses a `--workspace-copy` source that overlaps the run's directories.
///
/// That is, one that lies in a directory the run writes into or holds one
/// (the run directories under the cache, with
/// the input image being built, and the runtime directory with the vsock
/// sockets), as native refuses one over its run directories. Called
/// before anything is made; [`prepare`] asks again of the directories as made.
///
/// # Errors
/// When they overlap, or the cache has no absolute path.
pub fn refuse_workspace_overlap(source: &crate::grants::Object) -> Result<(), String> {
    crate::workspace::refuse_source_overlap(&runs_base()?, source)?;
    crate::workspace::refuse_source_overlap(&runtime_dir(), source)
}

/// The source is still the directory that was checked: the same device
/// and inode, through its canonical path.
fn same_source(source: &crate::grants::Object) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::symlink_metadata(&source.path)
        .map_err(|e| format!("--workspace-copy {}: {e}", source.path.display()))?;
    if !meta.is_dir() || meta.dev() != source.dev || meta.ino() != source.ino {
        return Err(format!(
            "--workspace-copy {}: it was replaced after it was checked",
            source.path.display()
        ));
    }
    Ok(())
}

/// The input image at `image`, of the tree `dir`.
///
/// mke2fs works in `caller`, the directory playpen was started in: what its
/// environment names may be relative, as `MKE2FS_CONFIG`.
fn make_input_image(
    mke2fs: &Path,
    caller: Option<&Path>,
    dir: &Path,
    image: &Path,
) -> Result<(), String> {
    let bytes = tree_bytes(dir)?;
    make_image_with(mke2fs, caller, dir, image, bytes, mke2fs_wait(bytes))
}

/// The mke2fs for [`make_input_image`], as an absolute path: the child that
/// runs it works in `/`.
fn find_mke2fs() -> Result<PathBuf, String> {
    let found = crate::tools::find("PLAYPEN_MKE2FS", "mke2fs")
        .map_err(|e| format!("--workspace-copy under the hostile preview {e}"))?
        .ok_or(
        "--workspace-copy under the hostile preview needs mke2fs (from e2fsprogs) to build the input image; install it or set PLAYPEN_MKE2FS",
    )?;
    // A bare name is looked for on PATH when it is started.
    if found.components().count() == 1 {
        return Ok(found);
    }
    std::path::absolute(&found).map_err(|e| format!("{}: {e}", found.display()))
}

/// [`make_input_image`] with mke2fs at `mke2fs`, for a tree of `bytes`,
/// within `limit` (bn-3cwg).
fn make_image_with(
    mke2fs: &Path,
    caller: Option<&Path>,
    dir: &Path,
    image: &Path,
    bytes: u64,
    limit: Duration,
) -> Result<(), String> {
    let kib = (bytes / 4 * 5 + (16 << 20)) / 1024;
    let mut cmd = crate::sandbox::ToolCommand::new(mke2fs);
    if let Some(caller) = caller {
        cmd.current_dir(caller);
    }
    cmd.args([
        "-q",
        "-t",
        "ext4",
        "-O",
        "^has_journal",
        "-E",
        "root_owner=0:0",
        "-d",
    ])
    .arg(dir)
    .arg(image)
    .arg(format!("{kib}k"))
    .dies_with_caller();
    // Bounded (bn-3cwg): it copies the tree, so its bound grows with it.
    let out = crate::sandbox::run_tool(&cmd, limit).map_err(|e| {
        format!(
            "mke2fs could not make the input image from {}: {} {e}",
            dir.display(),
            mke2fs.display()
        )
    })?;
    if !out.status.success() {
        return Err(format!(
            "mke2fs could not make the input image from {}: {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    fs::set_permissions(image, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .map_err(|e| format!("chmod {}: {e}", image.display()))
}

/// How long mke2fs may take to copy `bytes` into the input image: 60 s,
/// and a second more for each 16 MiB (bn-3cwg). A copy runs at hundreds of
/// MiB a second, so this is far above a healthy one.
const fn mke2fs_wait(bytes: u64) -> Duration {
    Duration::from_secs(60 + (bytes >> 24))
}

/// The value of `populated` in a leaf's `cgroup.events`.
fn populated(leaf: &Path) -> Option<bool> {
    fs::read_to_string(leaf.join("cgroup.events"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("populated "))
        .map(|v| v.trim() != "0")
}

/// Waits up to `within` for `leaf` to report `populated 0`; if it does
/// not, kills what is in it and waits as long again. Returns how long it
/// took.
///
/// # Errors
/// When it never empties, or cannot be read.
pub fn wait_leaf_empty(leaf: &Path, within: Duration) -> Result<Duration, String> {
    let start = Instant::now();
    let mut killed = false;
    let mut deadline = start + within;
    loop {
        match populated(leaf) {
            Some(false) => return Ok(start.elapsed()),
            Some(true) => {}
            None => return Err(format!("cannot read {}/cgroup.events", leaf.display())),
        }
        if Instant::now() >= deadline {
            if killed {
                return Err(format!(
                    "{} still has processes {} ms after cgroup.kill",
                    leaf.display(),
                    within.as_millis()
                ));
            }
            fs::write(leaf.join("cgroup.kill"), "1")
                .map_err(|e| format!("cannot kill {}: {e}", leaf.display()))?;
            killed = true;
            deadline = Instant::now() + within;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Empties and removes a leaf.
fn remove_leaf(leaf: &Path) -> Result<(), String> {
    if !leaf.exists() {
        return Ok(());
    }
    if populated(leaf) == Some(true) {
        fs::write(leaf.join("cgroup.kill"), "1")
            .map_err(|e| format!("cannot kill {}: {e}", leaf.display()))?;
    }
    wait_leaf_empty(leaf, LEAF_EMPTY_WITHIN)?;
    fs::remove_dir(leaf).map_err(|e| format!("cannot remove {}: {e}", leaf.display()))
}

/// A named counter of the table in `nft --json list table`.
fn counter(json: &str, name: &str) -> Option<u64> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    v["nftables"].as_array()?.iter().find_map(|o| {
        let c = o.get("counter")?;
        (c["table"] == crate::ruleset::TABLE && c["name"] == name)
            .then(|| c["packets"].as_u64())
            .flatten()
    })
}

/// Processes under `proc` (`/proc` in a run) whose network namespace is
/// `link`, as the operator can see them: a process of another user whose
/// link the operator may not read is not counted (the VMM's own IDs are
/// checked apart, [`Teardown::vmm_id_processes`]).
///
/// # Errors
/// When `proc` cannot be listed, or a process's link cannot be read for
/// any reason but that it has exited or is not the operator's to read:
/// the check did not run, and the teardown is not shown clean.
fn netns_holders(proc: &Path, link: &str) -> Result<usize, String> {
    let dir = fs::read_dir(proc).map_err(|e| format!("cannot list {}: {e}", proc.display()))?;
    let mut held = 0;
    for entry in dir {
        let entry = entry.map_err(|e| format!("cannot list {}: {e}", proc.display()))?;
        if !entry.file_name().as_bytes().iter().all(u8::is_ascii_digit) {
            continue;
        }
        let ns = entry.path().join("ns/net");
        match fs::read_link(&ns) {
            Ok(l) if l.as_os_str().as_bytes() == link.as_bytes() => held += 1,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) || e.raw_os_error() == Some(nix::libc::ESRCH) => {}
            Err(e) => return Err(format!("cannot read {}: {e}", ns.display())),
        }
    }
    Ok(held)
}

/// Opens a file that the receiver kept, without waiting for a writer when
/// something has put a FIFO in its place.
fn open_kept(path: &Path) -> std::io::Result<fs::File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("it is not a regular file any more"));
    }
    Ok(file)
}

/// The first serial line holding `marker`: its stamp.
fn serial_stamp(log: &Path, marker: &str) -> Option<f64> {
    let mut text = String::new();
    // More than the receiver keeps of it.
    let log = open_kept(log).ok()?;
    log.take(1 << 20).read_to_string(&mut text).ok()?;
    text.lines()
        .find(|l| l.contains(marker))?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

/// What S sends P at its end.
#[derive(Debug, Default, Serialize, Deserialize)]
struct SupReport {
    /// Errors of the supervisor stage, each failing the run.
    errors: Vec<String>,
    /// The check before boot refused.
    refused_before_boot: Option<String>,
    /// The VMM's exec, wall clock.
    vmm_started_at: Option<f64>,
    /// What the jail's check of its own restrictions saw before the VMM ran
    /// (`vmm_jail::Jailed::checked`).
    #[serde(default)]
    jail_checked: Option<String>,
    /// Its exit status and when S saw it.
    vmm_exit: Option<i32>,
    vmm_exited_at: Option<f64>,
    /// The cut, wall clock.
    cut_at: Option<f64>,
    /// Why the cut failed; S then killed the VMM at once.
    #[serde(default)]
    cut_error: Option<String>,
    /// The lease ended and S killed the VMM, wall clock.
    #[serde(default)]
    lapsed_at: Option<f64>,
    channel: Option<guest_channel::Report>,
    nft_json: Option<String>,
    tap_removed: bool,
    vsock_dir_removed: bool,
}

/// What C and S need, made by P before the fork.
struct Setup<'a> {
    plan: &'a Plan,
    parent: Pid,
    workload: crate::identity::Workload,
    mode: Mode,
    vmm_leaf: PathBuf,
    rcv_leaf: PathBuf,
    vsock: PathBuf,
    out: PathBuf,
    /// Where R writes its report, or why it failed.
    channel_report: PathBuf,
    channel_error: PathBuf,
    config: PathBuf,
    entries: Vec<Entry>,
    declared: usize,
}

fn exit_now(code: i32) -> ! {
    // SAFETY: ends a forked child without running the parent's
    // destructors.
    unsafe { libc::_exit(code) }
}

/// C: maps the run's user namespace, makes the network, mount and PID
/// namespaces, and runs S as their PID 1.
fn stage_c(s: &Setup<'_>, up: &OwnedFd, down: &OwnedFd) -> i32 {
    let fail = |e: String| {
        write_line(up, &format!("error {e}"));
        1
    };
    if let Err(e) = crate::sandbox::die_with_parent(s.parent).and_then(|()| limit_core_dumps()) {
        return fail(e);
    }
    let ids = crate::sandbox::Ids {
        uid: nix::unistd::getuid(),
        gid: nix::unistd::getgid(),
        parent: s.parent,
    };
    let mapper = match crate::sandbox::Mapper::start(&s.workload, &ids) {
        Ok(m) => m,
        Err(e) => return fail(e),
    };
    if let Err(e) = unshare(CloneFlags::CLONE_NEWUSER) {
        return fail(format!("cannot create the run's user namespace: {e}"));
    }
    if let Err(e) = mapper.map() {
        return fail(e);
    }
    for (path, own, vmm) in [
        ("/proc/self/uid_map", ids.uid.as_raw(), s.workload.uid),
        ("/proc/self/gid_map", ids.gid.as_raw(), s.workload.gid),
    ] {
        let ok = fs::read_to_string(path)
            .map_err(|e| format!("cannot read {path}: {e}"))
            .and_then(|t| crate::identity::check_map(&t, own, vmm));
        if let Err(e) = ok {
            return fail(format!("the run's ID map is not the one asked for: {e}"));
        }
    }
    if let Err(e) =
        unshare(CloneFlags::CLONE_NEWNET | CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID)
    {
        return fail(format!(
            "cannot create the run's network, mount and PID namespaces: {e}"
        ));
    }
    let (alive_r, alive_w) = match pipe2(OFlag::O_CLOEXEC) {
        Ok(p) => p,
        Err(e) => return fail(format!("pipe: {e}")),
    };
    match fork_checked() {
        Ok(ForkResult::Child) => {
            drop(alive_w);
            let report = stage_s(s, up, down, &alive_r);
            let json = serde_json::to_string(&report).unwrap_or_else(|e| {
                format!("{{\"errors\":[\"cannot encode the supervisor's report: {e}\"]}}")
            });
            write_line(up, &format!("report {json}"));
            exit_now(0);
        }
        Ok(ForkResult::Parent { child }) => {
            drop(alive_r);
            #[expect(
                clippy::disallowed_methods,
                reason = "C waits for the supervisor S, playpen's own fork, which runs no program, for as long as the run lasts; the hostile chain's waits are bn-3s38"
            )]
            loop {
                match waitpid(child, None) {
                    Ok(WaitStatus::Exited(_, c)) => return c,
                    Ok(WaitStatus::Signaled(_, sig, _)) => {
                        return fail(format!("the supervisor stage was killed by {sig}"));
                    }
                    Ok(_) | Err(Errno::EINTR) => {}
                    Err(e) => return fail(format!("wait for the supervisor stage: {e}")),
                }
            }
        }
        Err(e) => fail(e),
    }
}

/// [`Plant::PrivateMount`], and with `file` [`Plant::PrivateRunFile`].
fn private_mount(file: Option<&Path>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let (private, at) = (Path::new("private"), Path::new("private/self"));
    fs::create_dir_all(private)?;
    match file {
        Some(_) => fs::write(at, b"")?,
        None => fs::create_dir(at)?,
    }
    mount(
        Some(file.unwrap_or(at)),
        at,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )?;
    fs::set_permissions(private, fs::Permissions::from_mode(0o0))
}

/// Whether the read end `alive` of a pipe whose writer is C still has a
/// writer.
fn writer_alive(alive: &OwnedFd) -> bool {
    let mut fds = [PollFd::new(alive.as_fd(), PollFlags::POLLIN)];
    matches!(poll(&mut fds, PollTimeout::ZERO), Ok(0))
}

/// S, PID 1 of the run's namespaces and root of its user namespace. Never
/// returns an error: what failed is in the report, and what it made is
/// removed.
#[expect(
    clippy::too_many_lines,
    reason = "the supervisor's sequence, in order, with its teardown"
)]
fn stage_s(s: &Setup<'_>, up: &OwnedFd, down: &OwnedFd, alive: &OwnedFd) -> SupReport {
    let mut rep = SupReport::default();
    if let Some(why) = s.plan.plant.failure() {
        rep.errors.push(why.to_owned());
    }
    if let Err(e) = nix::sys::prctl::set_pdeathsig(Signal::SIGKILL) {
        rep.errors.push(format!("PR_SET_PDEATHSIG: {e}"));
        return rep;
    }
    if !writer_alive(alive) {
        rep.errors
            .push("the run's namespace holder ended during setup".into());
        return rep;
    }
    let private = mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| format!("cannot make the mounts private: {e}"))
    .and_then(|()| {
        mount(
            Some("proc"),
            "/proc",
            Some("proc"),
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
        .map_err(|e| format!("cannot mount /proc for the run's PID namespace: {e}"))
    });
    if let Err(e) = private {
        rep.errors.push(e);
        return rep;
    }
    let private = match s.plan.plant {
        Plant::PrivateMount => private_mount(None),
        Plant::PrivateRunFile => private_mount(Some(&s.config)),
        _ => Ok(()),
    };
    if let Err(e) = private {
        rep.errors.push(format!("the private mount's plant: {e}"));
    }
    // The TAP's owner and the vsock directory's follow the VMM's mode:
    // the subordinate VMM's IDs, or the operator (0 here) for the
    // caller-mapped VMM, which runs with the operator's host IDs.
    let inner = (crate::identity::INNER, crate::identity::INNER);
    let (tap_owner, owner) = match s.mode {
        Mode::Subordinate => (inner, Some(inner)),
        Mode::CallerMapped => ((0, 0), None),
    };
    let name = match IfName::new(TAP_NAME) {
        Ok(n) => n,
        Err(e) => {
            rep.errors.push(e.to_string());
            return rep;
        }
    };
    let tap = match Tap::create(&TapSpec {
        name,
        identity: s.mode.identity(),
        uid: tap_owner.0,
        gid: tap_owner.1,
        address: HOST_ADDR,
        prefix: LINK_PREFIX,
    }) {
        Ok(t) => t,
        Err(e) => {
            rep.errors.push(e);
            return rep;
        }
    };
    write_line(up, "tap");
    let gated = match tap
        .uplink(UPLINK_WAIT)
        .and_then(|u| u.load_gate(&s.plan.nft, &s.plan.approval, s.plan.watch.is_some()))
    {
        Ok(g) => g,
        Err(e) => {
            rep.errors.push(e);
            return rep;
        }
    };
    write_line(up, "gated");
    'run: {
        // The vsock directory and the listeners.
        let made = fs::DirBuilder::new()
            .mode(0o700)
            .create(&s.vsock)
            .map_err(|e| format!("cannot make {}: {e}", s.vsock.display()))
            .and_then(|()| match owner {
                Some((u, g)) => std::os::unix::fs::chown(&s.vsock, Some(u), Some(g))
                    .map_err(|e| format!("chown {}: {e}", s.vsock.display())),
                None => Ok(()),
            });
        if let Err(e) = made {
            rep.errors.push(e);
            break 'run;
        }
        let listeners = match Listeners::bind(&s.vsock, owner) {
            Ok(l) => l,
            Err(e) => {
                rep.errors.push(e);
                break 'run;
            }
        };
        let (serial_r, serial_w) = match pipe2(OFlag::O_CLOEXEC) {
            Ok(p) => p,
            Err(e) => {
                rep.errors.push(format!("pipe: {e}"));
                break 'run;
            }
        };
        let (stop_r, stop_w) = match pipe2(OFlag::O_CLOEXEC) {
            Ok(p) => p,
            Err(e) => {
                rep.errors.push(format!("pipe: {e}"));
                break 'run;
            }
        };
        // The receiver tells S when the guest's control connection ended
        // before DONE, and closes it when it ends: either way, while the
        // VMM runs, S then ends the VMM.
        let (lost_r, lost_w) = match pipe2(OFlag::O_CLOEXEC) {
            Ok(p) => p,
            Err(e) => {
                rep.errors.push(format!("pipe: {e}"));
                break 'run;
            }
        };
        let report_file = s.channel_report.clone();
        let receiver = match fork_checked() {
            Ok(ForkResult::Child) => {
                drop(serial_w);
                drop(stop_w);
                drop(lost_r);
                receive(s, listeners, serial_r, stop_r, lost_w, &report_file)
            }
            Ok(ForkResult::Parent { child }) => child,
            Err(e) => {
                rep.errors.push(e);
                break 'run;
            }
        };
        drop(listeners);
        drop(serial_r);
        drop(stop_r);
        drop(lost_w);
        if s.plan.plant == Plant::MountExport {
            // The receiver makes the output directory: the plant waits for
            // it, at most 10 s.
            let until = Instant::now() + Duration::from_secs(10);
            while !s.out.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(20));
            }
            if let Err(e) = mount(
                Some(&s.out),
                &s.out,
                None::<&str>,
                MsFlags::MS_BIND,
                None::<&str>,
            ) {
                rep.errors.push(format!("the mount-export plant: {e}"));
            }
        }
        // The VMM: its config and jail checked first.
        let args: Vec<OsString> = VMM_ARGS.iter().map(OsString::from).collect();
        let checked = fs::read(&s.config)
            .map_err(|e| format!("cannot read {}: {e}", s.config.display()))
            .and_then(|b| {
                serde_json::from_slice::<serde_json::Value>(&b)
                    .map_err(|e| format!("the VM config does not parse: {e}"))
            })
            .and_then(|c| check_before_boot(&c, &s.entries, &args));
        let mut jailed = None;
        let mut asked = Requests::new(s.plan.watch.is_some(), s.plan.plant);
        if let Err(e) = checked {
            rep.refused_before_boot = Some(e);
        } else if asked.wanted(s, down, up, &mut rep) {
            let spec = Spec {
                leaf: &s.vmm_leaf,
                identity: s.mode.identity(),
                uid: crate::identity::INNER,
                gid: crate::identity::INNER,
                entries: &s.entries,
                #[cfg(feature = "test-plants")]
                test_pause: None,
                #[cfg(feature = "test-plants")]
                test_weaken: None,
            };
            let started = gated.confirm(&spec).and_then(|confirmed| {
                // The guest never runs without its network: the lease is
                // granted when nothing but the start is left.
                let granted = asked.granted(s, down, up, &mut rep);
                held_up(s.plan.plant, HOLD_CHECK);
                // Right before the start, with or without a pass: a stop
                // asked for by now starts no VMM. One asked for later finds
                // the VMM: P kills its leaf until S has cut ([`Stop::tick`]).
                let go = granted && asked.more(PollTimeout::ZERO, s, down, up, &mut rep);
                held_up(s.plan.plant, HOLD_START);
                go.then(|| {
                    with_serial(&serial_w, || {
                        confirmed.start(Path::new("/firecracker"), &args)
                    })
                    .map_err(JailError::Jail)?
                })
                .transpose()
            });
            match started {
                Ok(Some(j)) => {
                    rep.vmm_started_at = Some(wall());
                    rep.jail_checked = Some(j.checked.clone());
                    write_line(up, "vmm");
                    jailed = Some(j);
                }
                Ok(None) => {}
                Err(e) => rep.errors.push(match kvm_access::at_boot(s.mode, e) {
                    Ok(refusal) => refusal.to_string(),
                    Err(why) => why,
                }),
            }
        }
        drop(serial_w);
        if let Some(j) = jailed {
            supervise_vmm(s, &j, down, up, &lost_r, &mut asked, &mut rep);
            match j.wait() {
                Ok(code) => rep.vmm_exit = Some(code),
                Err(e) => rep.errors.push(e),
            }
            rep.vmm_exited_at = Some(wall());
        }
        // Before the TAP goes, the receiver stops or the run ends: the
        // VMM's leaf must be empty (bn-1svk).
        if let Err(e) = wait_leaf_empty(&s.vmm_leaf, LEAF_EMPTY_WITHIN) {
            rep.errors.push(e);
        }
        drop(stop_w);
        #[expect(
            clippy::disallowed_methods,
            reason = "S waits for the receiver, playpen's own fork, which runs no program, which leaves when stop_w closes; the hostile chain's waits are bn-3s38"
        )]
        loop {
            match waitpid(receiver, None) {
                Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(Errno::ECHILD) => break,
                Ok(_) | Err(Errno::EINTR) => {}
                Err(e) => {
                    rep.errors.push(format!("wait for the receiver: {e}"));
                    break;
                }
            }
        }
        match fs::read(&report_file) {
            Ok(b) => match serde_json::from_slice(&b) {
                Ok(r) => rep.channel = Some(r),
                Err(e) => rep.errors.push(format!("the receiver's report: {e}")),
            },
            Err(_) => rep
                .errors
                .push(fs::read_to_string(&s.channel_error).map_or_else(
                    |e| format!("the receiver left no report: {e}"),
                    |t| format!("the receiver failed: {t}"),
                )),
        }
        match crate::sandbox::list_table(&s.plan.nft) {
            Ok(j) => rep.nft_json = Some(j),
            Err(e) => rep.errors.push(e),
        }
    }
    match gated.teardown() {
        Ok(()) => rep.tap_removed = true,
        Err(e) => rep.errors.push(e),
    }
    if s.plan.plant == Plant::KeepVsockDir {
        rep.vsock_dir_removed = !s.vsock.exists();
    } else {
        match fs::remove_dir_all(&s.vsock) {
            Ok(()) => rep.vsock_dir_removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => rep.vsock_dir_removed = true,
            Err(e) => rep
                .errors
                .push(format!("cannot remove {}: {e}", s.vsock.display())),
        }
    }
    rep
}

/// Runs `f` with standard input from `/dev/null` and standard output and
/// error on `serial`, which the VMM inherits; restores them after.
fn with_serial<T>(serial: &OwnedFd, f: impl FnOnce() -> T) -> Result<T, String> {
    let null = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")
        .map_err(|e| format!("cannot open /dev/null: {e}"))?;
    let saved: Vec<OwnedFd> = [1, 2]
        .iter()
        .map(|&fd| {
            // SAFETY: duplicating a standard descriptor; the result is owned.
            let d = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            if d < 0 {
                Err(format!("cannot save descriptor {fd}: {}", Errno::last()))
            } else {
                // SAFETY: a new descriptor of ours.
                Ok(unsafe { OwnedFd::from_raw_fd(d) })
            }
        })
        .collect::<Result<_, _>>()?;
    let dup = |from: i32, to: i32| {
        // SAFETY: dup2 onto a standard descriptor.
        if unsafe { libc::dup2(from, to) } < 0 {
            Err(format!("dup2 onto {to}: {}", Errno::last()))
        } else {
            Ok(())
        }
    };
    dup(null.as_raw_fd(), 0)?;
    dup(serial.as_raw_fd(), 1)?;
    dup(serial.as_raw_fd(), 2)?;
    let r = f();
    dup(saved[0].as_raw_fd(), 1)?;
    dup(saved[1].as_raw_fd(), 2)?;
    Ok(r)
}

/// S: the receiver wrote to `lost` (the guest's control connection ended
/// before DONE, so the guest can no longer report or be answered), or
/// closed it. The receiver closes it only when it ends, and it is told to
/// end only after the VMM has (and its leaf is empty), so an end of file
/// while the VMM runs means it ended early: it failed or was killed, and
/// nothing takes the guest's output. Either way S ends the VMM and records
/// why: a guest that cannot report would otherwise keep the run going,
/// perhaps for ever.
fn end_on_lost_control(setup: &Setup<'_>, lost: &OwnedFd, rep: &mut SupReport) {
    let mut byte = [0u8; 1];
    let why = loop {
        match read(lost, &mut byte) {
            Err(Errno::EINTR) => {}
            Ok(1) => {
                break "the guest's control connection ended before DONE, so the guest could no longer report".to_owned();
            }
            Ok(_) => {
                break "the receiver ended while the VMM ran, so nothing took the guest's output"
                    .to_owned();
            }
            Err(e) => break format!("the receiver's signal could not be read ({e})"),
        }
    };
    let killed = fs::write(setup.vmm_leaf.join("cgroup.kill"), "1");
    rep.errors.push(match killed {
        Ok(()) => format!("{why}: the VMM was ended"),
        Err(e) => format!("{why}, and the VMM's leaf could not be killed: {e}"),
    });
}

/// P's requests on `down`: `c` cut; `k` kill the VMM's leaf; `r` and 8
/// bytes, little-endian, renew the lease to end then.
struct Requests {
    buf: Vec<u8>,
    /// P's end of the pipe is open.
    open: bool,
    cut: bool,
    kill: bool,
    /// The lease, with `--pass`.
    lease: Option<Keeper>,
    plant: Plant,
}

impl Requests {
    fn new(leased: bool, plant: Plant) -> Self {
        Self {
            plant,
            buf: Vec::new(),
            open: true,
            cut: false,
            kill: false,
            lease: leased.then(Keeper::default),
        }
    }

    /// Reads all that P has sent; the caller has seen that there is some.
    /// All of it, before anything is acted on: a cut behind a renewal is
    /// seen first.
    fn read(&mut self, down: &OwnedFd) {
        // As much as the pipe holds.
        let mut chunk = vec![0u8; 1 << 16];
        match read(down, &mut chunk) {
            Ok(0) => self.open = false,
            Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            Err(Errno::EINTR) => {}
            Err(_) => self.open = false,
        }
        let mut at = 0;
        while let Some(&request) = self.buf.get(at) {
            at += 1;
            match request {
                b'c' => self.cut = true,
                b'k' => self.kill = true,
                b'r' => {
                    let Some(end) = self.buf.get(at..).and_then(<[u8]>::first_chunk) else {
                        at -= 1;
                        break;
                    };
                    at += end.len();
                    if let Some(lease) = &mut self.lease {
                        lease.ask(u64::from_le_bytes(*end));
                    }
                }
                _ => {}
            }
        }
        self.buf.drain(..at);
        if self.cut
            && let Some(lease) = &mut self.lease
        {
            lease.close();
        }
    }

    /// How long a poll may last.
    fn timeout(&self) -> PollTimeout {
        self.lease
            .as_ref()
            .and_then(|l| l.wait(monotonic()))
            .map_or(PollTimeout::NONE, |d| {
                // Rounded up, so that it does not wake just before.
                PollTimeout::try_from(d + Duration::from_millis(1)).unwrap_or(PollTimeout::MAX)
            })
    }

    fn act(&mut self) -> Due {
        let plant = self.plant;
        self.lease.as_mut().map_or(Due::Nothing, |lease| {
            lease.act(monotonic, |ms, replace| {
                if plant == Plant::LateRenewals && replace && Path::new(HOLD_RENEWALS).exists() {
                    std::thread::sleep(Duration::from_millis(300));
                }
                crate::netlink::put_lease(ms, replace)
            })
        })
    }

    /// With `--pass`, before the VMM: waits until the first re-read has
    /// found the pass good. False when the VMM must not start: P asked for
    /// the end, or is gone. The lease is not granted yet.
    fn wanted(
        &mut self,
        setup: &Setup<'_>,
        down: &OwnedFd,
        up: &OwnedFd,
        rep: &mut SupReport,
    ) -> bool {
        while self.lease.as_ref().is_some_and(|l| !l.wanted()) {
            if !self.more(PollTimeout::NONE, setup, down, up, rep) {
                return false;
            }
        }
        true
    }

    /// After [`Requests::wanted`]: grants the lease. False when the VMM
    /// must not start, also when the lease could not be granted.
    fn granted(
        &mut self,
        setup: &Setup<'_>,
        down: &OwnedFd,
        up: &OwnedFd,
        rep: &mut SupReport,
    ) -> bool {
        while self.lease.as_ref().is_some_and(|l| !l.granted()) {
            // What P sent meanwhile first: a stop, or a later end.
            if !self.more(PollTimeout::ZERO, setup, down, up, rep) {
                return false;
            }
            end_lease(self.act(), setup, up, rep);
            if rep.lapsed_at.is_some()
                || rep.cut_at.is_some()
                || rep.cut_error.is_some()
                || rep.refused_before_boot.is_some()
            {
                return false;
            }
            if self.lease.as_ref().is_some_and(|l| !l.granted())
                && !self.more(self.timeout(), setup, down, up, rep)
            {
                return false;
            }
        }
        true
    }

    /// Before the VMM: waits for P for at most `timeout`; false when P asked
    /// for the end, or is gone.
    fn more(
        &mut self,
        timeout: PollTimeout,
        setup: &Setup<'_>,
        down: &OwnedFd,
        up: &OwnedFd,
        rep: &mut SupReport,
    ) -> bool {
        let mut fds = [PollFd::new(down.as_fd(), PollFlags::POLLIN)];
        match poll(&mut fds, timeout) {
            Ok(0) | Err(Errno::EINTR) => {}
            Ok(_) => self.read(down),
            Err(e) => {
                rep.errors.push(format!("poll: {e}"));
                return false;
            }
        }
        if self.cut {
            cut(setup, up, rep);
        }
        self.open && !self.kill && !self.cut
    }
}

/// Cuts the guest's traffic, once, and tells P; a cut that fails ends the
/// VMM at once.
fn cut(setup: &Setup<'_>, up: &OwnedFd, rep: &mut SupReport) {
    if rep.cut_at.is_some() || rep.cut_error.is_some() {
        return;
    }
    match crate::sandbox::close_egress_within(&setup.plan.nft, CUT_WITHIN) {
        Ok(()) => {
            let at = wall();
            rep.cut_at = Some(at);
            write_line(up, &format!("cut {at:.6}"));
        }
        Err(e) => {
            // Fail closed: without the cut the guest still reaches its
            // grants, so it ends now.
            let killed = fs::write(setup.vmm_leaf.join("cgroup.kill"), "1");
            let at = wall();
            rep.errors.push(match killed {
                Ok(()) => format!("cannot cut: {e}; the VMM was killed at once"),
                Err(k) => {
                    format!("cannot cut: {e}; and the VMM's leaf could not be killed: {k}")
                }
            });
            write_line(up, &format!("cutfail {at:.6} {e}"));
            rep.cut_error = Some(e);
        }
    }
}

/// Kills the VMM because its lease is over.
fn kill_vmm(setup: &Setup<'_>, rep: &mut SupReport) {
    if let Err(e) = fs::write(setup.vmm_leaf.join("cgroup.kill"), "1") {
        rep.errors.push(format!(
            "the lease ended and the VMM's leaf could not be killed: {e}"
        ));
    }
}

/// The lease has ended, or may end late: the VMM ends, and in the second
/// case the traffic is cut too; P is told, and says why the run ended.
fn end_lease(due: Due, setup: &Setup<'_>, up: &OwnedFd, rep: &mut SupReport) {
    match due {
        Due::Nothing => {}
        Due::Lapsed(why) => {
            rep.lapsed_at = Some(wall());
            kill_vmm(setup, rep);
            write_line(up, &format!("lapsed {}", why.unwrap_or_default()));
        }
        // Only before the VMM ([`Requests::granted`]): nothing runs.
        Due::NotGranted(why) => {
            rep.refused_before_boot = Some(format!(
                "the lease of the run's network could not be granted within {} s: {why}; nothing was run",
                crate::lease::LEASE.as_secs()
            ));
        }
        // The VMM first: the kernel's lease may still be open, and nft may
        // take as long as [`CUT_WITHIN`]. And nobody else would end it
        // while P is stopped.
        Due::Cut(why) => {
            kill_vmm(setup, rep);
            write_line(up, &format!("late {why}"));
            cut(setup, up, rep);
        }
    }
}

/// While the VMM runs: P's requests ([`Requests`]) and the lease, until K,
/// the jail's keeper, ends.
fn supervise_vmm(
    setup: &Setup<'_>,
    jailed: &crate::vmm_jail::Jailed,
    down: &OwnedFd,
    up: &OwnedFd,
    lost: &OwnedFd,
    asked: &mut Requests,
    rep: &mut SupReport,
) {
    let keeper = match crate::hold::watch(jailed.keeper) {
        Ok(Some(fd)) => fd,
        Ok(None) => return,
        Err(e) => {
            rep.errors.push(e);
            return;
        }
    };
    let mut lost_open = true;
    loop {
        let mut fds = vec![PollFd::new(keeper.as_fd(), PollFlags::POLLIN)];
        if asked.open {
            fds.push(PollFd::new(down.as_fd(), PollFlags::POLLIN));
        }
        let lost_at = fds.len();
        if lost_open {
            fds.push(PollFd::new(lost.as_fd(), PollFlags::POLLIN));
        }
        match poll(&mut fds, asked.timeout()) {
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => {
                rep.errors.push(format!("poll: {e}"));
                return;
            }
        }
        let ready = |i: usize| {
            fds.get(i)
                .and_then(PollFd::revents)
                .is_some_and(|r| r.intersects(PollFlags::POLLIN | PollFlags::POLLHUP))
        };
        let (keeper_ended, requested) = (ready(0), asked.open && ready(1));
        let lost_now = lost_open && ready(lost_at);
        drop(fds);
        if keeper_ended {
            return;
        }
        if lost_now {
            lost_open = false;
            end_on_lost_control(setup, lost, rep);
        }
        if requested {
            asked.read(down);
            if asked.cut {
                if setup.plan.plant == Plant::StallSupervisor {
                    loop {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
                held_up(setup.plan.plant, HOLD_CUT);
                cut(setup, up, rep);
            }
            if std::mem::take(&mut asked.kill)
                && let Err(e) = fs::write(setup.vmm_leaf.join("cgroup.kill"), "1")
            {
                rep.errors.push(format!("cannot kill the VMM's leaf: {e}"));
            }
            if !asked.open {
                // P is gone: end the VMM.
                let _ = fs::write(setup.vmm_leaf.join("cgroup.kill"), "1");
            }
        }
        end_lease(asked.act(), setup, up, rep);
    }
}

/// R: joins the `rcv` leaf, serves the channel, writes its report next to
/// the output directory, exits.
fn receive(
    s: &Setup<'_>,
    listeners: Listeners,
    serial: OwnedFd,
    stop: OwnedFd,
    lost: OwnedFd,
    report_file: &Path,
) -> ! {
    let _ = nix::sys::prctl::set_pdeathsig(Signal::SIGKILL);
    let code = match guest_channel::join_leaf(&s.rcv_leaf).and_then(|()| {
        let uncapped = Limits {
            active: 1 << 20,
            total: 1 << 20,
            ..Limits::PREVIEW
        };
        let uncapped_total = Limits {
            total: 1 << 20,
            ..Limits::PREVIEW
        };
        let limits = match s.plan.plant {
            Plant::UncappedChannel => &uncapped,
            Plant::UncappedTotal => &uncapped_total,
            _ => &Limits::PREVIEW,
        };
        serve_channel(listeners, serial, stop, lost, &s.out, s.declared, limits)
    }) {
        Ok(report) => serde_json::to_vec(&report)
            .map_or(1, |json| fs::write(report_file, json).map_or(1, |()| 0)),
        Err(e) => {
            let _ = fs::write(&s.channel_error, e);
            1
        }
    };
    exit_now(code)
}

fn serve_channel(
    listeners: Listeners,
    serial: OwnedFd,
    stop: OwnedFd,
    lost: OwnedFd,
    out: &Path,
    declared: usize,
    limits: &Limits,
) -> Result<guest_channel::Report, String> {
    guest_channel::serve(
        Channel {
            listeners,
            serial: Some(serial),
            stop,
            lost: Some(lost),
        },
        out,
        declared,
        limits,
    )
}

const fn refuse(report: HostileReport, message: String) -> Outcome {
    Outcome {
        end: End::NotStarted,
        report,
        message: Some(message),
        dropped: None,
        refused_after_end: None,
        stop_reason: None,
        stopped_by_until: false,
        stopped_by_pass: false,
        exit_status: 1,
        ids: None,
        started_at: None,
        ended_at: None,
    }
}

/// What is shown once the run's files are gone.
#[derive(Debug, Default)]
pub struct Later {
    /// The command's output, and whether it goes to stderr.
    streams: Vec<(fs::File, bool)>,
    lines: Vec<String>,
}

impl Later {
    /// Shows it, to readers that may be slow: after [`Held::last_words`].
    pub fn show(self) {
        for line in self.lines {
            sayln!("{line}");
        }
        for (mut f, to_stderr) in self.streams {
            show(&mut f, to_stderr);
        }
    }
}

/// Runs the plan. The caller must be single-threaded, and holds the stop
/// signals since before it made anything.
#[must_use]
pub fn run(plan: &Plan, held: &mut Held) -> (Outcome, Later) {
    let mut later = Later::default();
    let mut out = run_held(plan, held, &mut later);
    if let Some(signal) = held.stopped() {
        use std::fmt::Write as _;
        // A step that failed for this has left no message; one that had
        // refused the run already has.
        let why = format!("playpen got {signal}");
        let mut message = format!("stopped: {why} before the guest was started; nothing was run");
        if let Some(refused) = out.message.filter(|m| !m.is_empty()) {
            let _ = write!(message, "; it had been refused already: {refused}");
        }
        for left in held.stuck() {
            let _ = write!(message, "; a child that prepared it was left: {left}");
        }
        if let Some(e) = out.report.teardown.as_ref().filter(|t| !t.cleaned()) {
            let _ = write!(message, "; {}", e.problems.join("; "));
        }
        out.report.failures.push(message.clone());
        out.message = Some(message);
        out.stop_reason = Some(why);
        out.exit_status = 1;
    } else if let Some(signal) = held.gave_up() {
        let e = format!(
            "playpen got {signal} again after the run had ended, and gave up on what was left to do"
        );
        out.report.failures.push(e.clone());
        out.message = Some(
            out.message
                .map_or_else(|| e.clone(), |m| format!("{e}; {m}")),
        );
        out.exit_status = 1;
    }
    (out, later)
}

fn run_held(plan: &Plan, held: &mut Held, later: &mut Later) -> Outcome {
    let mut report = HostileReport {
        profile: PROFILE,
        label: LABEL,
        observation: OBSERVATION,
        not_assessed: NOT_ASSESSED.to_vec(),
        firecracker: crate::firecracker::FIRECRACKER.version(),
        ..HostileReport::default()
    };
    match crate::sandbox::thread_count() {
        Ok(1) => {}
        Ok(_) => {
            return refuse(
                report,
                "the hostile preview must start from a single-threaded launcher".into(),
            );
        }
        Err(e) => return refuse(report, e),
    }
    // The images and Firecracker, verified. The images' lock is held until
    // the run has hashed them again after the VMM ([`lock_images`]).
    let images_lock = match crate::firecracker::Cache::from_env()
        .map_err(|e| e.to_string())
        .and_then(|cache| lock_images_unless(&cache, &mut || held.stopped().is_some()))
    {
        Ok((lock, dir)) => match held.child(&[], || find_images(&dir)) {
            Ok(i) => {
                report.images = i;
                lock
            }
            Err(e) => return refuse(report, held.unless_stopped(e)),
        },
        Err(e) => return refuse(report, held.unless_stopped(e)),
    };
    let verified = match crate::firecracker::Cache::from_env()
        .and_then(|cache| crate::firecracker::lookup(&crate::firecracker::FIRECRACKER, &cache))
    {
        Ok(v) => v,
        Err(e) => return refuse(report, e.to_string()),
    };
    // The VMM's host IDs: a slot, as a native run's command gets one.
    let mut workload = match crate::identity::resolve() {
        Ok(w) => w,
        Err(e) => return refuse(report, format!("the VMM's subordinate ID: {e}")),
    };
    let runs = match crate::workspace::runs_dir() {
        Ok(r) => r,
        Err(e) => return refuse(report, e),
    };
    if held.stopped().is_some() {
        return refuse(report, String::new());
    }
    let (slot, taken) = match crate::slots::dir().and_then(|d| {
        crate::slots::take(
            workload.uids,
            workload.gids,
            &runs,
            &d,
            &crate::identity::usable,
        )
    }) {
        Ok(t) => t,
        Err(e) => return refuse(report, format!("the VMM's ID: {e}")),
    };
    workload.uid = slot.uid;
    workload.gid = slot.gid;
    let (uid, gid) = (slot.uid, slot.gid);
    let mut out = with_slot(plan, report, (uid, gid), workload, verified, (held, later));
    out.ids = Some(taken);
    // In a child: it lists a directory of the cache, and waits up to 5 s for
    // the VMM's ID to be free.
    let here = std::env::current_dir().unwrap_or_default();
    let released = held
        .last_try(&[slot.as_raw_fd()], || {
            end_held_up(plan.plant, &here, "hold-release");
            Ok(slot.release(&runs).err())
        })
        .unwrap_or_else(|why| {
            Some(format!(
                "user ID {uid} stays out of use until the next run or playpen cleanup finds it free: it was not given back ({why})"
            ))
        });
    if let Some(e) = released {
        out.report.failures.push(e.clone());
        out.message.get_or_insert(e);
        out.exit_status = 1;
    }
    drop(images_lock);
    out
}

/// [`run`] once the VMM's slot `(uid, gid)` is held.
fn with_slot(
    plan: &Plan,
    mut report: HostileReport,
    (uid, gid): (u32, u32),
    workload: crate::identity::Workload,
    verified: crate::firecracker::Verified,
    (held, later): (&mut Held, &mut Later),
) -> Outcome {
    // The /dev/kvm mode, tried as the slot's IDs.
    let mappers = kvm_access::Mappers {
        newuidmap: workload.newuidmap.clone(),
        newgidmap: workload.newgidmap.clone(),
    };
    let detection = match kvm_access::detect(Path::new(kvm_access::KVM), (uid, gid), &mappers) {
        Ok(d) => d,
        Err(e) => return refuse(report, e),
    };
    let choice = match kvm_access::select(
        &detection,
        kvm_access::Request {
            accept_weaker: plan.accept_weaker,
            separate_identity_required: false,
        },
    ) {
        Ok(c) => c,
        Err(refused) => return refuse(report, refused.to_string()),
    };
    report.kvm = Some(KvmReport::of(&choice, &detection.device));
    report.vmm_host_ids = Some(match choice.mode {
        Mode::Subordinate => (uid, gid),
        Mode::CallerMapped => (
            nix::unistd::getuid().as_raw(),
            nix::unistd::getgid().as_raw(),
        ),
    });
    if held.stopped().is_some() {
        return refuse(report, String::new());
    }
    let dirs = match RunDirs::make() {
        Ok(d) => d,
        Err(e) => return refuse(report, e),
    };
    let mut out = with_dirs(
        plan,
        report,
        &dirs,
        choice.mode,
        workload,
        verified,
        (&mut *held, &mut *later),
    );
    if let Err(e) = dirs.remove(plan.plant, held) {
        let t = out.report.teardown.get_or_insert_with(Teardown::default);
        t.problems.push(e.clone());
        out.message
            .get_or_insert_with(|| format!("the run was not cleaned up: {e}"));
        out.exit_status = 1;
    }
    out
}

/// What [`prepare`] made: the jail's entries, the VM config's path, and the
/// hashes of the files.
#[derive(Debug, Serialize, Deserialize)]
struct Prepared {
    entries: Vec<Entry>,
    config: PathBuf,
    images: Vec<ImageCheck>,
}

/// Writes the run's files in `dirs`: Firecracker's copy, the request
/// drive, the input image, the VM config. In a child of playpen's.
#[expect(
    clippy::too_many_lines,
    reason = "each file of the run in turn, with its entry in the jail"
)]
fn prepare(
    plan: &Plan,
    dirs: &RunDirs,
    verified: crate::firecracker::Verified,
    (mke2fs, caller): (Option<&Path>, Option<&Path>),
    images: &[ImageCheck],
) -> Result<Prepared, String> {
    let fc = dirs.run.join("firecracker");
    let sha = install_firecracker(verified, &fc)?;
    let writable = plan.plant == Plant::WritableInput;
    let mut drives = vec![
        Drive {
            id: "rootfs",
            path: "/rootfs.ext4",
            root: true,
            read_only: true,
        },
        Drive {
            id: "request",
            path: "/request.img",
            root: false,
            read_only: true,
        },
    ];
    let image = |name: &str| {
        images
            .iter()
            .find(|i| i.name == name)
            .map(|i| i.path.clone())
            .ok_or_else(|| format!("no {name}"))
    };
    let mut entries = vec![
        Entry {
            source: fc.clone(),
            target: "/firecracker".into(),
            access: Access::Exec,
        },
        Entry {
            source: image("vmlinux")?,
            target: "/vmlinux".into(),
            access: Access::Read,
        },
        Entry {
            source: image("rootfs.ext4")?,
            target: "/rootfs.ext4".into(),
            access: Access::Read,
        },
    ];
    let mut request = Request {
        argv: plan.command.iter().map(|a| a.as_bytes().to_vec()).collect(),
        env: plan.env.clone(),
        cwd: None,
        input: None,
        exports: plan.exports.clone(),
    };
    let mut checks = vec![ImageCheck {
        name: "firecracker".into(),
        path: fc,
        pinned: Some(sha.clone()),
        before: sha,
        after: None,
    }];
    if let Some(ws) = &plan.workspace {
        // Again on the directories as made, through whatever links lie on
        // the way now, right before the copy.
        // The directories they were made in are taken from them: this is a
        // child in `/`, where a relative $TMPDIR would be another one.
        for made in [&dirs.run, &dirs.vsock_parent] {
            crate::workspace::refuse_source_overlap(made, ws)?;
            let parent = made.parent().ok_or("a run's directory has no parent")?;
            crate::workspace::refuse_source_overlap(parent, ws)?;
        }
        same_source(ws)?;
        let input = dirs.run.join("input.ext4");
        make_input_image(mke2fs.ok_or("no mke2fs")?, caller, &ws.path, &input)?;
        if writable {
            fs::set_permissions(&input, std::os::unix::fs::PermissionsExt::from_mode(0o644))
                .map_err(|e| format!("chmod {}: {e}", input.display()))?;
        }
        drives.push(Drive {
            id: "input",
            path: "/input.ext4",
            root: false,
            read_only: !writable,
        });
        entries.push(Entry {
            source: input.clone(),
            target: "/input.ext4".into(),
            access: if writable {
                Access::ReadWrite
            } else {
                Access::Read
            },
        });
        request.input = Some(b"/dev/vdc".to_vec());
        request.cwd = Some(b"/run/input".to_vec());
        checks.push(ImageCheck {
            name: "input".into(),
            before: sha256_file(&input)?,
            path: input,
            pinned: None,
            after: None,
        });
    }
    let req = dirs.run.join("request.img");
    request.write_drive(&req, &Limits::PREVIEW)?;
    checks.push(ImageCheck {
        name: "request".into(),
        before: sha256_file(&req)?,
        path: req.clone(),
        pinned: None,
        after: None,
    });
    entries.push(Entry {
        source: req,
        target: "/request.img".into(),
        access: Access::Read,
    });
    let config = dirs.run.join("vm.json");
    let mut vm = vm_config(&drives, TAP_NAME);
    if plan.plant == Plant::ExtraVmKey {
        vm["mmds-config"] = serde_json::json!({"network_interfaces": ["eth0"]});
    }
    let text = serde_json::to_vec_pretty(&vm).map_err(|e| format!("the VM config: {e}"))?;
    fs::write(&config, text).map_err(|e| format!("cannot write {}: {e}", config.display()))?;
    fs::set_permissions(&config, std::os::unix::fs::PermissionsExt::from_mode(0o444))
        .map_err(|e| format!("chmod {}: {e}", config.display()))?;
    entries.push(Entry {
        source: config.clone(),
        target: "/vm.json".into(),
        access: Access::Read,
    });
    for dev in ["/dev/kvm", "/dev/net/tun"] {
        entries.push(Entry {
            source: dev.into(),
            target: dev.into(),
            access: Access::Device,
        });
    }
    entries.push(Entry {
        source: dirs.vsock(),
        target: VSOCK_IN_JAIL.into(),
        access: Access::Sockets,
    });
    Ok(Prepared {
        entries,
        config,
        images: checks,
    })
}

/// Copies the command's output to memory, for `later`: it is shown once the
/// run's files are gone, and none of them may be open while they are removed,
/// for NFS and sshfs rename an open file instead (bn-3car). A child does it,
/// so a filesystem that does not answer holds playpen only until `held` gives
/// up. Each copy must have the bytes that the receiver says it kept; with no
/// word from it (`kept`), the run has failed for that already.
fn take_output(
    out_dir: &Path,
    stdout_to_stderr: bool,
    kept: Option<&guest_channel::Report>,
    held: &mut Held,
    later: &mut Later,
) -> Result<(), String> {
    // One more than the receiver keeps, so that a longer file shows.
    let max = Limits::PREVIEW.stdout_max.max(Limits::PREVIEW.stderr_max) + 1;
    let mut streams = Vec::new();
    for (name, to_stderr, kept) in [
        ("stdout", stdout_to_stderr, kept.map(|r| r.stdout.bytes)),
        ("stderr", true, kept.map(|r| r.stderr.bytes)),
    ] {
        let copy = memfd_create(c"playpen-output", MFdFlags::MFD_CLOEXEC)
            .map_err(|e| format!("memfd_create: {e}"))?;
        streams.push((name, fs::File::from(copy), to_stderr, kept));
    }
    let keep: Vec<_> = streams
        .iter()
        .map(|(_, copy, ..)| copy.as_raw_fd())
        .collect();
    let copy_one = |name: &str, mut copy: &fs::File, kept: Option<u64>| {
        let copied = match open_kept(&out_dir.join(name)) {
            Ok(f) => std::io::copy(&mut f.take(max), &mut copy),
            // The receiver never got that far.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && kept.is_none() => Ok(0),
            Err(e) => Err(e),
        };
        match (copied, kept) {
            (Err(e), _) => Some(format!("{name}: {e}")),
            (Ok(n), Some(kept)) if n != kept => Some(format!(
                "{name}: {kept} bytes were received, but its file had {}{n}",
                if n == max { "at least " } else { "" }
            )),
            (Ok(_), _) => None,
        }
    };
    let copied = held.last_try(&keep, || {
        let errors = streams
            .iter()
            .filter_map(|(name, copy, _, kept)| copy_one(name, copy, *kept));
        Ok(errors.collect::<Vec<_>>())
    });
    let mut errors = copied.unwrap_or_else(|e| vec![e]);
    for (name, mut copy, to_stderr, _) in streams {
        // The child wrote at the offset that both have.
        match std::io::Seek::rewind(&mut copy) {
            Ok(()) => later.streams.push((copy, to_stderr)),
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Hashes the images again, unless `held` gives up on it.
fn check_images(t: &mut Teardown, images: &mut [ImageCheck], plant: Plant, held: &mut Held) {
    let paths: Vec<PathBuf> = images.iter().map(|i| i.path.clone()).collect();
    let here = std::env::current_dir().unwrap_or_default();
    let after = held.child(&[], || {
        end_held_up(plant, &here, "hold-hash");
        Ok(paths
            .iter()
            .map(|p| sha256_file(p).ok())
            .collect::<Vec<_>>())
    });
    match after {
        Ok(after) => {
            for (i, after) in images.iter_mut().zip(after) {
                i.after = after;
            }
        }
        Err(why) => {
            t.problems.push(format!(
                "whether the images changed during the run was not checked: {why}"
            ));
            return;
        }
    }
    t.images_unchanged = images.iter().all(ImageCheck::unchanged);
    for i in images.iter().filter(|i| !i.unchanged()) {
        t.problems.push(format!(
            "{} ({}) changed: SHA-256 {} before, {} after",
            i.name,
            i.path.display(),
            i.before,
            i.after.as_deref().unwrap_or("unreadable")
        ));
    }
}

/// What is in the run's directories once it has ended.
#[derive(Debug, Serialize, Deserialize)]
struct LeftThere {
    /// All of it, for [`crate::mount_scan::scan`].
    files: Result<crate::mount_scan::Files, String>,
    /// The vsock directory.
    vsock: bool,
    /// The output's directory.
    out: bool,
    /// When the guest's first line came, by the serial log.
    guest_up: Option<f64>,
}

/// Looks at the run's directories, `holding` ([`crate::mount_scan::run_dirs`],
/// absolute), in a child: `--artifacts` can be on a filesystem that has
/// stopped answering, or go on growing, and `held` must be able to give up on
/// it. Every look at them after the run is here, in [`take_output`] or in
/// [`RunDirs::remove`]; none is playpen's own.
fn look_at_the_run(
    holding: &[PathBuf; 2],
    vsock: &Path,
    held: &mut Held,
) -> Result<LeftThere, String> {
    held.child(&[], || {
        Ok(LeftThere {
            files: crate::mount_scan::Files::of(&holding.each_ref().map(PathBuf::as_path)),
            vsock: vsock.exists(),
            out: holding[1].exists(),
            guest_up: serial_stamp(&holding[1].join("serial.log"), "playpen-init: up"),
        })
    })
}

/// Checks that no mount names any of `files` ([`crate::mount_scan`]), of the
/// host's and, when the run got that far, of its own namespace's.
///
/// The second is looked at here, after S, and not by S: S is PID 1 of the
/// run's PID namespace, and cannot end while a child of its is held up.
fn check_mounts(
    t: &mut Teardown,
    host: Result<Table, String>,
    own: Option<Result<Table, String>>,
    files: Result<crate::mount_scan::Files, String>,
    meanwhile: &mut dyn FnMut() -> bool,
) {
    let mut tables = Vec::new();
    let mut of_the_host = Vec::new();
    for (table, host) in [(Some(host), true), (own, false)] {
        match table {
            Some(Ok(table)) => {
                tables.push(table);
                of_the_host.push(host);
            }
            Some(Err(e)) => t.problems.push(format!(
                "{} mounts could not be checked for the run's directories: {e}",
                if host { "the host's" } else { "the run's own" }
            )),
            None => {}
        }
    }
    let found = crate::mount_scan::scan(&tables, files, meanwhile);
    for (naming, host) in found.naming.iter().zip(of_the_host) {
        if host {
            t.host_mounts_naming_run = naming.len();
        }
        if !naming.is_empty() {
            t.problems.push(format!(
                "{} {} mounts name the run's directories: {}",
                naming.len(),
                if host { "host" } else { "of the run's own" },
                naming.join("; ")
            ));
        }
    }
    t.problems.extend(
        found
            .problems
            .iter()
            .map(|e| format!("the mounts could not be checked for the run's directories: {e}")),
    );
    t.notices.extend(found.notices);
}

/// [`with_slot`] once the run's directories exist; the caller removes
/// them.
#[expect(
    clippy::too_many_lines,
    reason = "the run, then each check of its teardown"
)]
fn with_dirs(
    plan: &Plan,
    mut report: HostileReport,
    dirs: &RunDirs,
    mode: Mode,
    workload: crate::identity::Workload,
    verified: crate::firecracker::Verified,
    (held, later): (&mut Held, &mut Later),
) -> Outcome {
    let (uid, gid) = (workload.uid, workload.gid);
    let mke2fs = match plan.workspace.as_ref().map(|_| find_mke2fs()).transpose() {
        Ok(m) => m,
        Err(e) => return refuse(report, e),
    };
    let binary = verified.file().as_raw_fd();
    let images = report.images.clone();
    // Only its path, which waits for no filesystem; the child opens it. None
    // when it was deleted: nothing relative is found there then.
    let caller = std::env::current_dir().ok();
    let prepared = held.child(&[binary], move || {
        let mke2fs = (mke2fs.as_deref(), caller.as_deref());
        prepare(plan, dirs, verified, mke2fs, &images)
    });
    let Prepared {
        entries,
        config,
        images,
    } = match prepared {
        Ok(m) => m,
        Err(e) => return refuse(report, held.unless_stopped(e)),
    };
    report.images.extend(images);
    let holding = crate::mount_scan::run_dirs(&dirs.run, plan.artifacts.as_deref());
    let out_dir = holding[1].clone();
    // For the children that look there after the run: they work in `/`.
    let holding = holding.map(|d| std::path::absolute(&d).unwrap_or(d));
    // The scope: P in `sup`, the VMM's leaf `run`, and `rcv`.
    let group = match crate::cgroup::setup(crate::cgroup::Limits {
        memory_max: VMM_MEMORY_MAX,
        tasks_max: VMM_TASKS_MAX,
    }) {
        Ok(g) => g,
        Err(e) => return refuse(report, format!("the run's cgroup scope: {e}")),
    };
    if held.stopped().is_some() {
        let mut o = refuse(report, String::new());
        if let Some(c) = group.finish().cleanup {
            o.report.failures.push(c);
        }
        return o;
    }
    let scope_at = wall();
    let vmm_leaf = group.scope.join("run");
    let rcv_leaf = match guest_channel::make_rcv_leaf(&group.scope) {
        Ok(l) => l,
        Err(e) => {
            let mut o = refuse(report, e);
            if let Some(c) = group.finish().cleanup {
                o.report.failures.push(c);
            }
            return o;
        }
    };
    let setup = Setup {
        plan,
        parent: nix::unistd::getpid(),
        workload,
        mode,
        vmm_leaf,
        rcv_leaf: rcv_leaf.clone(),
        vsock: dirs.vsock(),
        out: out_dir.clone(),
        channel_report: dirs.run.join("channel.json"),
        channel_error: dirs.run.join("channel.err"),
        config,
        entries,
        declared: plan.exports.len(),
    };
    // The run takes the signals from here, one that has just come too.
    held.run_starts();
    let mut launched = launch(&setup, &mut report, scope_at, held);
    // The leaves: the VMM's (`run`) and `rcv`, each emptied (bounded) and
    // removed.
    let mut t = launched.teardown.clone();
    held.answer();
    let usage = group.finish();
    held.answer();
    t.vmm_leaf_removed = usage.cleanup.is_none();
    if let Some(c) = usage.cleanup {
        t.problems.push(c);
    }
    let rcv = remove_leaf(&rcv_leaf);
    t.rcv_leaf_removed = rcv.is_ok();
    if let Err(e) = rcv {
        t.problems.push(e);
    }
    held.answer();
    if mode == Mode::Subordinate {
        let n = crate::slots::Processes::read().map_or(1, |p| usize::from(p.runs_as(uid, gid)));
        t.vmm_id_processes = Some(n);
        if n > 0 {
            t.problems
                .push(format!("a process still runs as the VMM's ID {uid}"));
        }
        if t.vmm_id_seen_running == Some(false) {
            t.problems.push(format!(
                "no process ran as the VMM's ID {uid} while it ran: none after says nothing"
            ));
        }
    }
    let mountinfo = if plan.plant == Plant::UnreadableMountinfo {
        UNREADABLE
    } else {
        "/proc/self/mountinfo"
    };
    let seen = look_at_the_run(&holding, &dirs.vsock(), held);
    let (files, vsock_left, out_there) = match seen {
        Ok(l) => {
            report.timings.cold_start_s = l
                .guest_up
                .zip(launched.vmm_started_at)
                .map(|(up, at)| up - at);
            (l.files, l.vsock, l.out)
        }
        Err(why) => (
            Err(format!("what is in them was not listed: {why}")),
            false,
            // Not known: named, as it may be.
            true,
        ),
    };
    check_mounts(
        &mut t,
        Table::open(
            "the host's mounts",
            Path::new(mountinfo),
            Path::new("/proc/self/root"),
        ),
        launched.mounts.take(),
        files,
        &mut || held.gave_up().is_some(),
    );
    let notice = |n| format!("playpen: a notice of the teardown: {n}");
    later.lines.extend(t.notices.iter().map(notice));
    if vsock_left {
        t.vsock_dir_removed = false;
        t.problems.push(format!(
            "the vsock directory {} is still there",
            dirs.vsock().display()
        ));
    } else if !t.vsock_dir_removed {
        t.problems
            .push("the supervisor did not remove the vsock directory".into());
    }
    check_images(&mut t, &mut report.images, plan.plant, held);
    if let Some(at) = launched.vmm_exited_at {
        report.timings.exit_to_cleanup_s = Some(wall() - at);
    }
    // The command's output, as the host received it: shown, and with
    // --artifacts kept.
    let output = if launched.started {
        let kept = report.channel.as_ref();
        take_output(&holding[1], plan.stdout_to_stderr, kept, held, later)
    } else {
        Ok(())
    };
    if plan.artifacts.is_some() && out_there {
        report.artifacts = Some(out_dir);
    }
    let cleaned = t.cleaned();
    let problems = t.problems.join("; ");
    report.teardown = Some(t);
    let mut o = launched.outcome(report);
    if !cleaned {
        o.exit_status = 1;
        o.message
            .get_or_insert_with(|| format!("the run was not cleaned up: {problems}"));
    }
    if let Err(e) = output {
        let e = format!("the command's output is not whole, or could not be read: {e}");
        o.exit_status = 1;
        o.message = Some(o.message.map_or_else(|| e.clone(), |m| format!("{m}; {e}")));
        o.report.failures.push(e);
    }
    o
}

/// Copies a stream the host received to playpen's standard output, or
/// error when `to_stderr`.
fn show(f: &mut fs::File, to_stderr: bool) {
    if to_stderr {
        let _ = std::io::copy(f, &mut std::io::stderr().lock());
    } else {
        let mut out = std::io::stdout().lock();
        let _ = std::io::copy(f, &mut out);
        // An unfinished line too, before a report that goes there.
        let _ = std::io::Write::flush(&mut out);
    }
}

/// What [`launch`] found.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of one launch"
)]
#[derive(Debug, Default)]
struct Launched {
    started: bool,
    /// The VMM's exec, wall clock, from S's report.
    vmm_started_at: Option<f64>,
    vmm_exited_at: Option<f64>,
    teardown: Teardown,
    /// The mounts of the run's own namespace, held from its start so that
    /// they can be looked at once S has ended. `None` when the run did not
    /// get that far, and nothing of it was started.
    mounts: Option<Result<Table, String>>,
    message: Option<String>,
    refused: bool,
    dropped: Option<Result<crate::ruleset::DropSummary, String>>,
    refused_after_end: Option<u64>,
    stop_reason: Option<String>,
    stopped_by_until: bool,
    stopped_by_pass: bool,
    /// What the re-reads of the pass found, or did not, stopped it.
    ended_by_re_reads: bool,
    exit_status: i32,
    started_at: Option<time::OffsetDateTime>,
    ended_at: Option<time::OffsetDateTime>,
}

impl Launched {
    fn outcome(self, mut report: HostileReport) -> Outcome {
        // A refusal is a failure of the run, listed with the others.
        if self.refused
            && let Some(m) = &self.message
            && !report.failures.contains(m)
        {
            report.failures.push(m.clone());
        }
        Outcome {
            end: if self.started && !self.refused {
                End::Started
            } else {
                End::NotStarted
            },
            report,
            message: self.message,
            dropped: self.dropped,
            refused_after_end: self.refused_after_end,
            stop_reason: self.stop_reason,
            stopped_by_until: self.stopped_by_until,
            stopped_by_pass: self.stopped_by_pass,
            exit_status: self.exit_status,
            ids: None,
            started_at: self.started_at,
            ended_at: self.ended_at,
        }
    }
}

/// Lines from C and S.
struct Lines {
    fd: OwnedFd,
    buf: Vec<u8>,
    open: bool,
}

impl Lines {
    /// Reads what is there; returns the complete lines.
    fn read(&mut self) -> Vec<String> {
        let mut chunk = [0u8; 16384];
        match read(&self.fd, &mut chunk) {
            Ok(0) => self.open = false,
            Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            Err(Errno::EINTR | Errno::EAGAIN) => {}
            Err(_) => self.open = false,
        }
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=i).collect();
            out.push(String::from_utf8_lossy(&line[..i]).into_owned());
        }
        if !self.open && !self.buf.is_empty() {
            out.push(String::from_utf8_lossy(&self.buf).into_owned());
            self.buf.clear();
        }
        out
    }
}

/// A launch refused before C was forked: nothing of the supervisor stage
/// existed (no TAP, uplink or vsock directory), so its teardown has
/// nothing to have left; what P can see is still checked after.
const fn before_fork(mut l: Launched) -> Launched {
    l.refused = true;
    l.teardown.tap_removed = true;
    l.teardown.uplink_gone = true;
    l.teardown.vsock_dir_removed = true;
    l
}

/// The signalfd for [`stop_signals`]. Under [`Plant::FailSignalfd`] it is
/// made with the descriptor limit lowered to the next free descriptor, and
/// the limit is put back after.
fn stop_signal_fd(plant: Plant) -> Result<SignalFd, String> {
    let make = || {
        SignalFd::with_flags(
            &stop_signals(),
            SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC,
        )
        .map_err(|e| format!("signalfd: {e}"))
    };
    if plant != Plant::FailSignalfd {
        return make();
    }
    let mut old = nix::libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `old` is a valid rlimit that outlives the call.
    if unsafe { nix::libc::getrlimit(nix::libc::RLIMIT_NOFILE, &raw mut old) } != 0 {
        return Err(format!("getrlimit: {}", Errno::last()));
    }
    let next = nix::unistd::dup(std::io::stdin()).map_err(|e| e.to_string())?;
    let lowered = nix::libc::rlimit {
        rlim_cur: u64::try_from(std::os::fd::AsRawFd::as_raw_fd(&next)).unwrap_or(0),
        rlim_max: old.rlim_max,
    };
    drop(next);
    // SAFETY: both rlimits are valid and outlive the calls.
    if unsafe { nix::libc::setrlimit(nix::libc::RLIMIT_NOFILE, &raw const lowered) } != 0 {
        return Err(format!("setrlimit: {}", Errno::last()));
    }
    let result = make();
    // SAFETY: as above.
    if unsafe { nix::libc::setrlimit(nix::libc::RLIMIT_NOFILE, &raw const old) } != 0 {
        return Err(format!("setrlimit: {}", Errno::last()));
    }
    result
}

/// The signals P handles while the guest runs: each ends the run.
fn stop_signals() -> SigSet {
    crate::finishing::STOP.into_iter().collect()
}

/// What P decided to stop the run for, and when.
#[derive(Default)]
struct Stop {
    asked: Option<Instant>,
    /// When the stop was asked, wall clock.
    asked_at: Option<f64>,
    killed: bool,
    /// S answered the cut (`cut` or `cutfail`).
    answered: bool,
    /// When S killed the VMM after a failed cut, wall clock.
    failed_kill_at: Option<f64>,
    /// When P first killed the VMM's leaf itself, S not having answered in
    /// time.
    direct_kill_at: Option<f64>,
    /// P saw something in the VMM's leaf after the stop.
    vmm_seen: bool,
    /// When P saw the VMM's leaf empty after the stop, and empty since.
    gone_at: Option<f64>,
}

impl Stop {
    fn cut(&mut self, down: &OwnedFd, why: String, l: &mut Launched) {
        if self.asked.is_some() {
            return;
        }
        self.asked = Some(Instant::now());
        self.asked_at = Some(wall());
        l.stop_reason = Some(why);
        let _ = nix::unistd::write(down, b"c");
    }

    /// The pass, or the lease, ends the run.
    fn on_pass(
        &mut self,
        down: &OwnedFd,
        ending: Ending,
        l: &mut Launched,
        report: &mut HostileReport,
    ) {
        if self.asked.is_some() {
            return;
        }
        l.stopped_by_pass = ending.by_pass;
        l.ended_by_re_reads = true;
        report.pass_lapse = ending.lapse;
        self.cut(down, ending.why, l);
    }

    fn tick(&mut self, down: &OwnedFd, leaf: &Path) {
        let Some(at) = self.asked else {
            return;
        };
        let vmm = populated(leaf);
        if !self.answered
            && at.elapsed() >= CUT_ACK_WITHIN
            && (self.direct_kill_at.is_none() || vmm != Some(false))
        {
            // P owns the leaf (the operator's delegated cgroup), whatever
            // the VMM's IDs, so it can end the VMM without S. Not once
            // only: a kill does nothing to a VMM that S, held up in its
            // start, forks after it.
            let _ = fs::write(leaf.join("cgroup.kill"), "1");
            self.direct_kill_at.get_or_insert_with(wall);
        }
        match vmm {
            Some(false) => {
                self.gone_at.get_or_insert_with(wall);
            }
            // It was empty because the VMM had not started yet.
            Some(true) => {
                self.vmm_seen = true;
                self.gone_at = None;
            }
            None => {}
        }
        if !self.killed && at.elapsed() >= GRACE {
            self.killed = true;
            let _ = nix::unistd::write(down, b"k");
        }
    }
}

/// Forks C, starts pasta when S has the TAP, watches the approval, the
/// pass and the stop signals, and reads S's report.
#[expect(
    clippy::too_many_lines,
    reason = "the launcher's loop, then what it reads from the report"
)]
fn launch(s: &Setup<'_>, report: &mut HostileReport, scope_at: f64, held: &mut Held) -> Launched {
    let mut l = Launched {
        exit_status: 1,
        ..Launched::default()
    };
    let pipes = pipe2(OFlag::O_CLOEXEC).and_then(|u| pipe2(OFlag::O_CLOEXEC).map(|d| (u, d)));
    let ((up_r, up_w), (down_r, down_w)) = match pipes {
        Ok(p) => p,
        Err(e) => {
            l.message = Some(format!("pipe: {e}"));
            return before_fork(l);
        }
    };
    // S may be stopped for hours, with the pass good and the renewals
    // unread: a full pipe must not hold P, which would then answer no
    // signal. A renewal that does not fit is lost, and the next one or the
    // lease's end follows. A `c` or `k` that does not fit is not answered:
    // P kills the VMM's leaf and then C by itself ([`Stop::tick`]).
    if let Err(e) = fcntl(&down_w, FcntlArg::F_SETFL(OFlag::O_NONBLOCK)) {
        l.message = Some(format!("fcntl: {e}"));
        return before_fork(l);
    }
    // Blocked before the fork; C unblocks them in its own session.
    let mut old = SigSet::empty();
    if let Err(e) = nix::sys::signal::sigprocmask(
        nix::sys::signal::SigmaskHow::SIG_BLOCK,
        Some(&stop_signals()),
        Some(&mut old),
    ) {
        l.message = Some(format!("sigprocmask: {e}"));
        return before_fork(l);
    }
    // The stop signals are blocked: without the signalfd that reads them
    // they would never cut the gate or stop the VMM. Made before anything
    // starts; on failure the mask is restored and the run refused.
    let mut sigfd = match stop_signal_fd(s.plan.plant) {
        Ok(fd) => Some(fd),
        Err(e) => {
            let _ = nix::sys::signal::sigprocmask(
                nix::sys::signal::SigmaskHow::SIG_SETMASK,
                Some(&old),
                None,
            );
            l.message = Some(format!(
                "cannot watch for stop signals, so the run could not be stopped: {e}; nothing was started"
            ));
            return before_fork(l);
        }
    };
    let c = match fork_checked() {
        Ok(ForkResult::Child) => {
            drop(up_r);
            drop(down_w);
            drop(sigfd.take());
            let code = match nix::unistd::setsid()
                .map_err(|e| format!("setsid: {e}"))
                .and_then(|_| {
                    nix::sys::signal::sigprocmask(
                        nix::sys::signal::SigmaskHow::SIG_UNBLOCK,
                        Some(&stop_signals()),
                        None,
                    )
                    .map_err(|e| format!("sigprocmask: {e}"))
                }) {
                Ok(()) => stage_c(s, &up_w, &down_r),
                Err(e) => {
                    write_line(&up_w, &format!("error {e}"));
                    1
                }
            };
            exit_now(code);
        }
        Ok(ForkResult::Parent { child }) => child,
        Err(e) => {
            let _ = nix::sys::signal::sigprocmask(
                nix::sys::signal::SigmaskHow::SIG_SETMASK,
                Some(&old),
                None,
            );
            l.message = Some(e);
            return before_fork(l);
        }
    };
    drop(up_w);
    drop(down_r);
    let mut lines = Lines {
        fd: up_r,
        buf: Vec::new(),
        open: true,
    };
    let ends_at = s.plan.approval.ends_at.map(crate::approval::EndsAt::at);
    let mut rereads: Option<Rereads> = None;
    let mut stop = Stop::default();
    let mut pasta: Option<crate::pasta::Pasta> = None;
    let mut pasta_pid = None;
    let mut netns: Option<String> = None;
    let mut sup: Option<SupReport> = None;
    let mut errors: Vec<String> = Vec::new();
    let mut kill_vmm_at: Option<Instant> = None;
    let mut stalled_kill: Option<Instant> = None;
    // When S and C were seen to have ended.
    let mut run_ended: Option<time::OffsetDateTime> = None;
    // Once S and C have ended, the guest and its network are gone. When no
    // stop was asked for and a re-read was under way, its answer still
    // counts, and is waited for: a pass that nobody could confirm fails the
    // run. The re-reads' own limits bound that; only a signal ends it
    // sooner.
    while lines.open
        || (stop.asked.is_none()
            && l.started
            && sup.is_some()
            && rereads.as_ref().is_some_and(Rereads::unconfirmed))
    {
        let mut fds = Vec::new();
        if let Some(fd) = &sigfd {
            fds.push(PollFd::new(fd.as_fd(), PollFlags::POLLIN));
        }
        let line_at = fds.len();
        // Not once it has ended: it would be ready for ever.
        if lines.open {
            fds.push(PollFd::new(lines.fd.as_fd(), PollFlags::POLLIN));
        }
        if stop.asked.is_none()
            && let Some(fd) = rereads.as_ref().and_then(Rereads::pipe)
        {
            fds.push(PollFd::new(fd.as_fd(), PollFlags::POLLIN));
        }
        // Finer while a stop is pending: its deadlines and the VMM's end;
        // and while a re-read has answered and is about to exit.
        let wait = if stop.asked.is_some() {
            10u16
        } else if rereads.as_ref().is_some_and(Rereads::ending) {
            1
        } else {
            100
        };
        let _ = poll(&mut fds, PollTimeout::from(wait));
        let readable = |i: usize| {
            fds.get(i).and_then(PollFd::revents).is_some_and(|r| {
                r.intersects(PollFlags::POLLIN | PollFlags::POLLHUP | PollFlags::POLLERR)
            })
        };
        let got_signal = sigfd.is_some() && readable(0);
        let got_line = lines.open && readable(line_at);
        drop(fds);
        if got_signal && let Some(fd) = sigfd.as_mut() {
            while let Ok(Some(info)) = fd.read_signal() {
                let name = i32::try_from(info.ssi_signo)
                    .ok()
                    .and_then(|n| Signal::try_from(n).ok())
                    .map_or_else(|| info.ssi_signo.to_string(), |s| s.as_str().to_owned());
                stop.cut(&down_w, format!("playpen got {name}"), &mut l);
            }
        }
        if got_line {
            for line in lines.read() {
                let (word, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
                match word {
                    "tap" => {
                        let ns = if s.plan.plant == Plant::NoNetnsLink {
                            "nope"
                        } else {
                            "net"
                        };
                        netns = fs::read_link(format!("/proc/{c}/ns/{ns}"))
                            .ok()
                            .map(|p| p.to_string_lossy().into_owned());
                        // C is in S's mount namespace, which is private by
                        // now.
                        l.mounts = Some(Table::open(
                            "the run's own mounts",
                            Path::new(&format!("/proc/{c}/mountinfo")),
                            Path::new(&format!("/proc/{c}/root")),
                        ));
                        match crate::pasta::start(&s.plan.pasta, c, None) {
                            Ok(p) => {
                                pasta_pid = p.pid();
                                pasta = Some(p);
                            }
                            Err(e) => errors.push(format!("the uplink: {e}")),
                        }
                    }
                    // With a pass, S starts no VMM until the first of these
                    // finds it good.
                    "gated" => {
                        rereads = s
                            .plan
                            .watch
                            .clone()
                            .map(|w| Rereads::new(w, s.plan.recheck, monotonic()));
                    }
                    "lapsed" | "late" => {
                        if let Some(r) = rereads.as_mut() {
                            let ending = r.lapsed(monotonic(), Some(rest));
                            stop.on_pass(&down_w, ending, &mut l, report);
                        }
                        // S has ended the VMM already, or is cutting.
                        stop.answered |= word == "lapsed";
                    }
                    "cut" => stop.answered = true,
                    "cutfail" => {
                        stop.answered = true;
                        stop.failed_kill_at = rest.split(' ').next().and_then(|t| t.parse().ok());
                        let _ = fs::write(s.vmm_leaf.join("cgroup.kill"), "1");
                    }
                    "vmm" => {
                        l.started_at = time::OffsetDateTime::now_utc().into();
                        // The VMM ran, whether or not S reports later.
                        l.started = true;
                        if s.mode == Mode::Subordinate {
                            l.teardown.vmm_id_seen_running = Some(
                                crate::slots::Processes::read()
                                    .is_ok_and(|p| p.runs_as(s.workload.uid, s.workload.gid)),
                            );
                        }
                        if s.plan.plant == Plant::KillVmm {
                            kill_vmm_at = Some(Instant::now() + KILL_VMM_AFTER);
                        }
                    }
                    "error" => errors.push(rest.to_owned()),
                    "report" => match serde_json::from_str::<SupReport>(rest) {
                        Ok(r) => sup = Some(r),
                        Err(e) => errors.push(format!("the supervisor's report: {e}")),
                    },
                    _ => {}
                }
            }
        }
        if !lines.open && run_ended.is_none() {
            let at = time::OffsetDateTime::now_utc();
            run_ended = Some(at);
            if let Some(r) = rereads.as_mut() {
                r.run_ended(at);
            }
        }
        // Not for a run that was over in time and only waits for its last
        // check.
        if lines.open
            && let Some(end) = ends_at
            && time::OffsetDateTime::now_utc() >= end
            && stop.asked.is_none()
        {
            l.stopped_by_until = true;
            let shown = end
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default();
            stop.cut(&down_w, format!("the approval ended at {shown}"), &mut l);
        }
        if let Some(r) = rereads.as_mut()
            && stop.asked.is_none()
        {
            match r.step(monotonic()) {
                Step::Nothing => {}
                Step::Renew(end) => {
                    let mut request = [b'r'; 9];
                    request[1..].copy_from_slice(&end.to_le_bytes());
                    let _ = nix::unistd::write(&down_w, &request);
                }
                Step::End(mut ending) => {
                    if !lines.open {
                        ending.why = format!(
                            "the run had already ended, but at its last check {}",
                            ending.why
                        );
                    }
                    stop.on_pass(&down_w, ending, &mut l, report);
                }
            }
        }
        if stop.asked.is_some()
            && let Some(r) = &rereads
        {
            r.abandon();
        }
        if kill_vmm_at.is_some_and(|at| Instant::now() >= at) {
            kill_vmm_at = None;
            let _ = fs::write(s.vmm_leaf.join("cgroup.kill"), "1");
        }
        stop.tick(&down_w, &s.vmm_leaf);
        if let Some(at) = stop.asked {
            if stalled_kill.is_none() && at.elapsed() >= SUPERVISOR_WITHIN {
                let _ = nix::sys::signal::kill(c, Signal::SIGKILL);
                stalled_kill = Some(Instant::now());
                errors.push(format!(
                    "the supervisor stage did not finish within {} s of the stop; playpen killed it",
                    SUPERVISOR_WITHIN.as_secs()
                ));
            }
            if stalled_kill.is_some_and(|k| k.elapsed() >= PIPE_AFTER_KILL) {
                errors.push("its pipe stayed open after that; playpen stopped reading it".into());
                break;
            }
        }
    }
    drop(down_w);
    if let Some(Err(left)) = rereads.map(Rereads::finish) {
        errors.push(left);
    }
    if let Some(asked) = stop.asked_at {
        if stop.gone_at.is_none() && populated(&s.vmm_leaf) != Some(true) {
            stop.gone_at = Some(wall());
        }
        report.stop_asked_at = Some(asked);
        report.cut_timed_out = stop.direct_kill_at.is_some();
        report.stop_to_kill_s = stop
            .direct_kill_at
            .into_iter()
            .chain(stop.failed_kill_at)
            .reduce(f64::min)
            .map(|k| k - asked);
        // Not for a run that never had one.
        let had_vmm =
            l.started || stop.vmm_seen || sup.as_ref().is_some_and(|s| s.vmm_started_at.is_some());
        report.stop_to_vmm_gone_s = stop.gone_at.filter(|_| had_vmm).map(|g| g - asked);
        if stop.direct_kill_at.is_some() {
            errors.push(format!(
                "the supervisor did not answer the cut within {} ms; playpen killed the VMM's leaf itself",
                CUT_ACK_WITHIN.as_millis()
            ));
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "P waits for C, playpen's own fork, which runs no program, for as long as the run lasts; the hostile chain's waits are bn-3s38"
    )]
    loop {
        match waitpid(c, None) {
            Ok(WaitStatus::Exited(_, 0)) => break,
            Ok(WaitStatus::Exited(_, code)) => {
                errors.push(format!("the run's namespace holder exited {code}"));
                break;
            }
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                errors.push(format!("the run's namespace holder was killed by {sig}"));
                break;
            }
            Ok(_) | Err(Errno::EINTR) => {}
            Err(e) => {
                errors.push(format!("wait for the run's namespace holder: {e}"));
                break;
            }
        }
    }
    l.ended_at = run_ended.or_else(|| Some(time::OffsetDateTime::now_utc()));
    // One that comes from here on finds a run that has ended. It stays
    // pending: `old` holds the stop signals too ([`Held`]), but for one that
    // playpen was started to ignore, which goes back to being ignored.
    drop(sigfd);
    let _ =
        nix::sys::signal::sigprocmask(nix::sys::signal::SigmaskHow::SIG_SETMASK, Some(&old), None);
    held.answer();
    if let Some(p) = pasta.take() {
        p.stop();
    }
    held.answer();
    l.teardown.uplink_gone =
        pasta_pid.is_none_or(|p| crate::pasta::gone(p, Duration::from_secs(2)));
    if !l.teardown.uplink_gone {
        l.teardown.problems.push("pasta is still running".into());
    }
    let proc = if s.plan.plant == Plant::UnreadableProc {
        UNREADABLE
    } else {
        "/proc"
    };
    match netns.as_deref().map(|ns| netns_holders(Path::new(proc), ns)) {
        Some(Ok(n)) => {
            l.teardown.netns_holders = n;
            if n > 0 {
                l.teardown.problems.push(format!(
                    "{n} processes still hold the run's network namespace"
                ));
            }
        }
        Some(Err(e)) => l.teardown.problems.push(format!(
            "the run's network namespace could not be checked for holders: {e}"
        )),
        None => l.teardown.problems.push(
            "the run's network namespace was not read while it ran, so its holders were not checked"
                .into(),
        ),
    }
    let Some(sup) = sup else {
        errors.push("the supervisor stage sent no report".into());
        l.message = Some(errors.join("; "));
        report.failures = errors;
        l.teardown
            .problems
            .push("the supervisor stage did not report its teardown".into());
        return l;
    };
    l.started |= sup.vmm_started_at.is_some();
    report.vmm_jail_checked.clone_from(&sup.jail_checked);
    l.teardown.tap_removed = sup.tap_removed;
    if !sup.tap_removed {
        l.teardown.problems.push("the TAP was not removed".into());
    }
    l.teardown.vsock_dir_removed = sup.vsock_dir_removed;
    l.vmm_exited_at = sup.vmm_exited_at;
    report.vmm_exit = sup.vmm_exit;
    report.cut_at = sup.cut_at;
    report.cut_error.clone_from(&sup.cut_error);
    l.vmm_started_at = sup.vmm_started_at;
    if let Some(at) = sup.vmm_started_at {
        report.timings.scope_to_exec_s = Some(at - scope_at);
        report.timings.readiness_s = sup
            .channel
            .as_ref()
            .and_then(|c| c.ready_received_at.as_deref())
            .and_then(|t| t.parse::<f64>().ok())
            .map(|t| t - at);
    }
    errors.extend(sup.errors);
    if let Some(why) = &sup.refused_before_boot {
        l.refused = true;
        errors.insert(0, format!("refused before boot: {why}"));
    }
    if let Some(code) = sup.vmm_exit
        && code != 0
    {
        errors.push(format!("the VMM exited with status {code}"));
    }
    if let Some(json) = &sup.nft_json {
        l.dropped = Some(crate::ruleset::parse_counters(json));
        l.refused_after_end = crate::ruleset::parse_refused_after_end(
            json,
            ends_at.is_some(),
            s.plan.watch.is_some(),
        )
        .ok();
        report.lapsed_packets = counter(json, crate::ruleset::LAPSED_COUNTER);
        report.cut_packets = counter(json, crate::ruleset::CUT_COUNTER);
        report.late_packets = counter(json, crate::ruleset::LATE_COUNTER);
        report.grant_packets = crate::grant_use::read_packets(json, s.plan.approval.rules().len());
    }
    if let Some(ch) = &sup.channel {
        if l.started && !l.refused {
            errors.extend(ch.failures());
        }
        report.exit_claimed.clone_from(&ch.guest.exit);
        report.exports = export_checks(ch, &s.plan.exports);
    } else if l.started {
        errors.push("the receiver sent no report".into());
    }
    let claimed = sup.channel.as_ref().and_then(|ch| {
        let exit = ch.guest.exit.as_deref()?;
        exit.strip_prefix("exit ")
            .and_then(|n| n.parse::<i32>().ok())
            .or_else(|| {
                exit.strip_prefix("signal ")
                    .and_then(|n| n.parse::<i32>().ok())
                    .map(|n| 128 + n)
            })
    });
    report.channel = sup.channel;
    if let Some(why) = &l.stop_reason {
        // S starts nothing before the first re-read finds the pass good.
        let refused = l.ended_by_re_reads && !l.started;
        l.refused |= refused;
        errors.insert(
            0,
            if refused {
                format!("refused: {why}; nothing was run")
            } else {
                format!("stopped: {why}")
            },
        );
    }
    l.exit_status = match claimed {
        Some(code) if errors.is_empty() => code,
        _ => 1,
    };
    if !errors.is_empty() {
        l.message = Some(errors.join("; "));
    }
    report.failures = errors;
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-3cwg: an mke2fs that does not answer is killed at its bound and
    /// named. Its own bound is 60 s and more ([`mke2fs_wait`], checked
    /// below), so this gives it 300 ms.
    #[test]
    fn an_mke2fs_that_does_not_answer_is_killed_at_its_bound_and_named() {
        let dir = std::env::temp_dir().join(format!("bn3cwg-mke2fs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tree")).expect("mkdir");
        let mke2fs = dir.join("mke2fs");
        crate::sandbox::tests::write_script(&mke2fs, "exec sleep 600");
        let started = std::time::Instant::now();
        let e = make_image_with(
            &mke2fs,
            None,
            &dir.join("tree"),
            &dir.join("image"),
            0,
            Duration::from_millis(300),
        )
        .err()
        .unwrap_or_default();
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(
            e,
            format!(
                "mke2fs could not make the input image from {}: {} did not finish in time and was killed",
                dir.join("tree").display(),
                mke2fs.display()
            )
        );
        assert_eq!(mke2fs_wait(0), Duration::from_secs(60));
        assert_eq!(mke2fs_wait(1 << 30), Duration::from_secs(124));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every plant value, with the plant it names in a test build.
    const PLANTS: [(&str, Plant); 17] = [
        ("writable-input", Plant::WritableInput),
        ("keep-vsock-dir", Plant::KeepVsockDir),
        ("kill-vmm", Plant::KillVmm),
        ("unreadable-proc", Plant::UnreadableProc),
        ("unreadable-mountinfo", Plant::UnreadableMountinfo),
        ("no-netns-link", Plant::NoNetnsLink),
        ("fail-signalfd", Plant::FailSignalfd),
        ("stall-supervisor", Plant::StallSupervisor),
        ("private-mount", Plant::PrivateMount),
        ("private-run-file", Plant::PrivateRunFile),
        ("late-renewals", Plant::LateRenewals),
        ("late-start", Plant::LateStart),
        ("slow-end", Plant::SlowEnd),
        ("mount-export", Plant::MountExport),
        ("uncapped-channel", Plant::UncappedChannel),
        ("uncapped-total", Plant::UncappedTotal),
        ("extra-vm-key", Plant::ExtraVmKey),
    ];

    /// A release build refuses every plant value, and what is no plant,
    /// naming the value and the test build (bn-3ngg F8: nothing that can
    /// weaken a defence or leave state behind is reachable in a shipped
    /// build); a test build takes each plant and refuses what is no plant.
    #[test]
    fn a_release_build_refuses_every_plant() {
        for (name, plant) in PLANTS {
            assert_eq!(Plant::parse(name, true), Ok(plant), "{name}");
            let why = Plant::parse(name, false).expect_err(name);
            assert!(
                why.contains(&format!("{PLANT_VAR}={name:?}"))
                    && why.contains("exists only in a test build"),
                "{why}"
            );
        }
        for value in ["no-such-plant", ""] {
            let why = Plant::parse(value, false).expect_err(value);
            assert!(why.contains("exists only in a test build"), "{why}");
            let why = Plant::parse(value, true).expect_err(value);
            assert!(why.contains("takes only"), "{why}");
        }
        for (name, plant) in PLANTS {
            let removes = [
                "mount-export",
                "uncapped-channel",
                "uncapped-total",
                "extra-vm-key",
            ]
            .contains(&name);
            assert_eq!(plant.failure().is_some(), removes, "{name}");
        }
        // The test build's refusal of an unknown value lists every plant:
        // qualify's PLANTS-refused row reads its list from there (Mythos
        // F6).
        let why = Plant::parse("no-such-plant", true).expect_err("unknown");
        let listed = why
            .split_once("takes only ")
            .map_or_else(String::new, |(_, l)| l.replace(" or ", ", "));
        let listed: Vec<&str> = listed.split(", ").collect();
        assert_eq!(listed, PLANTS.map(|(name, _)| name), "{why}");
        assert_eq!(TEST_BUILD, cfg!(feature = "test-plants"));
    }

    /// No build has a plant that skips the cut or the approval's end
    /// (review cr-xx0e0y, th-3tw2i5): a test build is a standalone
    /// executable too, and one that reported a cut it did not make would
    /// let a guest's stream go on after its stop or expiry. The names the
    /// NET-05 plants once had are refused in both kinds of build: a test
    /// build knows no such plant, and lists none.
    #[test]
    fn no_build_has_a_plant_that_skips_the_cut_or_the_end() {
        for name in ["no-cut", "no-cut-no-end"] {
            assert!(Plant::parse(name, false).is_err(), "{name}");
            let why = Plant::parse(name, true).expect_err(name);
            assert!(why.contains("takes only"), "{name}: {why}");
            assert!(!why.contains("no-cut"), "{name}: {why}");
        }
    }

    /// A plant that removes a defence runs only on grants inside
    /// TEST-NET-2; the plants that remove none, and no plant, run on any.
    #[test]
    fn a_plant_that_removes_a_defence_is_refused_outside_test_net_2() {
        let approval = |specs: &[&str]| {
            Approval::new(
                specs
                    .iter()
                    .map(|s| crate::approval::parse_allow(s).expect("rule"))
                    .collect(),
                None,
            )
        };
        let inside = approval(&["198.51.100.1:80/tcp", "198.51.100.0/24:53/udp"]);
        let outside = approval(&["198.51.100.1:80/tcp", "203.0.113.5:443/tcp"]);
        let wider = approval(&["198.51.0.0/16:80/tcp"]);
        let v6 = approval(&["[2001:db8::1]:80/tcp"]);
        let none = approval(&[]);
        for plant in [
            Plant::MountExport,
            Plant::UncappedChannel,
            Plant::UncappedTotal,
            Plant::ExtraVmKey,
        ] {
            assert_eq!(plant.refusal(&inside), None, "{plant:?}");
            assert_eq!(plant.refusal(&none), None, "{plant:?}");
            let why = plant.refusal(&outside).expect("refused");
            assert!(
                why.contains("203.0.113.5/32") && !why.contains("198.51.100.1/32"),
                "{why}"
            );
            assert!(
                why.contains(PLANT_VAR) && why.contains("TEST-NET-2"),
                "{why}"
            );
            assert!(plant.refusal(&wider).is_some(), "{plant:?}");
            assert!(plant.refusal(&v6).is_some(), "{plant:?}");
        }
        for plant in [Plant::None, Plant::KillVmm, Plant::KeepVsockDir] {
            assert_eq!(plant.refusal(&outside), None, "{plant:?}");
        }
    }

    fn drives(read_only: bool) -> Vec<Drive> {
        vec![
            Drive {
                id: "rootfs",
                path: "/rootfs.ext4",
                root: true,
                read_only: true,
            },
            Drive {
                id: "input",
                path: "/input.ext4",
                root: false,
                read_only,
            },
        ]
    }

    fn entries(input: Access) -> Vec<Entry> {
        let e = |t: &str, access| Entry {
            source: "/dev/null".into(),
            target: t.into(),
            access,
        };
        vec![
            e("/firecracker", Access::Exec),
            e("/vmlinux", Access::Read),
            e("/rootfs.ext4", Access::Read),
            e("/input.ext4", input),
            e("/vm.json", Access::Read),
            e("/dev/kvm", Access::Device),
            e(VSOCK_IN_JAIL, Access::Sockets),
        ]
    }

    fn args() -> Vec<OsString> {
        VMM_ARGS.iter().map(OsString::from).collect()
    }

    #[test]
    fn the_images_are_pinned_from_the_lock() {
        for name in IMAGES {
            let pin = pinned(name).unwrap_or_default();
            assert_eq!(pin.len(), 64, "{name}");
        }
        assert_eq!(pinned("firecracker"), None);
        // The sizes of the images the digests name (bn-cxk2).
        assert_eq!(pinned_size("vmlinux"), Some(18_774_848));
        assert_eq!(pinned_size("rootfs.ext4"), Some(134_217_728));
        assert_eq!(pinned_size("firecracker"), None);
    }

    /// One `output` line gives an image's digest and size; a line without
    /// a size gives the digest alone; two lines for one image give
    /// neither, so the two never come from different lines (bn-cxk2
    /// review, F9).
    #[test]
    fn an_images_digest_and_size_come_from_its_one_line() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let one = format!("suite x\noutput vmlinux {a} 10\noutput rootfs.ext4 {b} 20\n");
        assert_eq!(output_pin(&one, "vmlinux"), (Some(a.as_str()), Some(10)));
        assert_eq!(
            output_pin(&one, "rootfs.ext4"),
            (Some(b.as_str()), Some(20))
        );
        assert_eq!(output_pin(&one, "firecracker"), (None, None));
        let no_size = format!("output vmlinux {a}\n");
        assert_eq!(output_pin(&no_size, "vmlinux"), (Some(a.as_str()), None));
        let bad = format!("output vmlinux {a} 1O\noutput rootfs.ext4 xyz 20\n");
        assert_eq!(output_pin(&bad, "vmlinux"), (Some(a.as_str()), None));
        assert_eq!(output_pin(&bad, "rootfs.ext4"), (None, Some(20)));
        let two = format!("output vmlinux {a}\noutput vmlinux {b} 10\n");
        assert_eq!(output_pin(&two, "vmlinux"), (None, None));
    }

    /// The config playpen writes passes; MMDS (VM-05), a snapshot, a
    /// logger, an MMDS-enabled interface, a writable drive, a drive bound
    /// writable and an API socket are each refused before boot.
    #[test]
    fn mmds_snapshots_the_api_socket_and_writable_drives_are_refused_before_boot() {
        let good = vm_config(&drives(true), "tap0");
        assert_eq!(
            check_before_boot(&good, &entries(Access::Read), &args()),
            Ok(())
        );
        for key in [
            "mmds-config",
            "snapshot",
            "logger",
            "metrics",
            "balloon",
            "entropy",
        ] {
            let mut c = good.clone();
            c[key] = serde_json::json!({});
            let e = check_before_boot(&c, &entries(Access::Read), &args()).expect_err(key);
            assert!(e.contains("MMDS, snapshots"), "{e}");
        }
        let mut c = good.clone();
        c["network-interfaces"][0]["allow_mmds_requests"] = serde_json::json!(true);
        assert!(check_before_boot(&c, &entries(Access::Read), &args()).is_err());
        let writable = vm_config(&drives(false), "tap0");
        let e = check_before_boot(&writable, &entries(Access::Read), &args()).expect_err("rw");
        assert!(e.contains("drive input is writable"), "{e}");
        let e = check_before_boot(&good, &entries(Access::ReadWrite), &args()).expect_err("bind");
        assert!(e.contains("not read-only"), "{e}");
        let mut missing = entries(Access::Read);
        missing.retain(|e| e.target != Path::new("/input.ext4"));
        assert!(check_before_boot(&good, &missing, &args()).is_err());
        for bad in [
            vec![
                "firecracker",
                "--config-file",
                "/vm.json",
                "--level",
                "Warning",
            ],
            vec![
                "firecracker",
                "--api-sock",
                "/run/fc.sock",
                "--config-file",
                "/vm.json",
            ],
            vec![
                "firecracker",
                "--no-api",
                "--config-file",
                "/vm.json",
                "--no-seccomp",
            ],
            // As long as the real ones: only the values differ.
            vec![
                "firecracker",
                "--api-sock",
                "/run/fc.sock",
                "--config-file",
                "/vm.json",
                "--no-seccomp",
            ],
        ] {
            let a: Vec<OsString> = bad.iter().map(OsString::from).collect();
            let e = check_before_boot(&good, &entries(Access::Read), &a).expect_err("args");
            assert!(e.contains("no API socket"), "{e}");
        }
    }

    #[test]
    fn the_config_has_no_mmds_and_read_only_drives() {
        let c = vm_config(&drives(true), "tap0");
        let keys: Vec<&String> = c.as_object().map_or_else(Vec::new, |o| o.keys().collect());
        assert_eq!(keys.len(), CONFIG_KEYS.len());
        assert!(c.get("mmds-config").is_none());
        let boot = c["boot-source"]["boot_args"].as_str().unwrap_or_default();
        assert!(
            boot.contains("ip=192.0.2.2::192.0.2.1:255.255.255.252::eth0:off"),
            "{boot}"
        );
        assert_eq!(c["vsock"]["uds_path"], "/run/vsock/v.sock");
    }

    #[test]
    fn socket_paths_over_a_socket_address_are_refused() {
        assert_eq!(
            socket_paths_fit(Path::new("/run/user/1000/x/vsock")),
            Ok(())
        );
        let long = format!("/run/{}/vsock", "d".repeat(100));
        let e = socket_paths_fit(Path::new(&long)).expect_err("long");
        assert!(e.contains("over the 107"), "{e}");
        // 107 bytes exactly fit; 108 do not.
        let fits = format!("/{}", "a".repeat(107 - "/vsock/v.sock_5000".len() - 1));
        let fits = format!("{fits}/vsock");
        assert_eq!(Path::new(&fits).join("v.sock_5000").as_os_str().len(), 107);
        assert_eq!(socket_paths_fit(Path::new(&fits)), Ok(()));
        let over = format!("{}x", fits.trim_end_matches("/vsock"));
        assert!(socket_paths_fit(&Path::new(&over).join("vsock")).is_err());
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "playpen-hostile-{name}-{}-{}",
            std::process::id(),
            wall()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        dir
    }

    /// A teardown scan that cannot run is an error, never a count of 0.
    #[test]
    fn the_netns_scan_counts_holders_and_fails_when_it_cannot_look() {
        let proc = scratch("proc");
        let link = |pid: &str, target: &str| {
            fs::create_dir_all(proc.join(pid).join("ns")).unwrap_or_else(|e| panic!("{e}"));
            std::os::unix::fs::symlink(target, proc.join(pid).join("ns/net"))
                .unwrap_or_else(|e| panic!("{e}"));
        };
        link("12", "net:[4026532001]");
        link("13", "net:[4026531840]");
        fs::create_dir_all(proc.join("self")).unwrap_or_else(|e| panic!("{e}"));
        // Exited between the listing and the read: not counted.
        fs::create_dir_all(proc.join("14")).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(netns_holders(&proc, "net:[4026532001]"), Ok(1));
        assert_eq!(netns_holders(&proc, "net:[4026539999]"), Ok(0));
        let e = netns_holders(&proc.join("gone"), "net:[4026532001]").expect_err("no proc");
        assert!(e.starts_with("cannot list"), "{e}");
        // A link that cannot be read for another reason (here ENOTDIR).
        fs::write(proc.join("15"), b"").unwrap_or_else(|e| panic!("{e}"));
        let e = netns_holders(&proc, "net:[4026532001]").expect_err("unreadable");
        assert!(e.starts_with("cannot read"), "{e}");
        let _ = fs::remove_dir_all(&proc);
    }

    #[test]
    fn missing_or_changed_images_are_refused_naming_where_they_go() {
        let dir = std::env::temp_dir().join(format!("playpen-hostile-img-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let e = find_images(&dir).expect_err("missing");
        assert!(e.contains(&dir.display().to_string()), "{e}");
        assert!(e.contains("playpen hostile install-guest OUT"), "{e}");
        assert!(e.contains("packaging/guest/build-guest.sh build"), "{e}");
        assert!(e.contains(pinned("vmlinux").unwrap_or("?")), "{e}");
        fs::write(dir.join("vmlinux"), b"not the kernel").unwrap_or_else(|e| panic!("{e}"));
        let e = find_images(&dir).expect_err("changed");
        assert!(e.contains("not the pinned"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// F7: an image someone else may write, or with a second link, is
    /// refused before it is hashed, naming the file and its mode and links.
    #[test]
    fn images_others_may_write_or_with_another_link_are_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("playpen-hostile-imgmode-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let k = dir.join("vmlinux");
        fs::write(&k, b"not the kernel").unwrap_or_else(|e| panic!("{e}"));
        let e = find_images(&dir).expect_err("changed");
        assert!(e.contains("not the pinned"), "{e}");
        fs::set_permissions(&k, fs::Permissions::from_mode(0o664))
            .unwrap_or_else(|e| panic!("{e}"));
        let e = find_images(&dir).expect_err("group-writable");
        assert!(e.contains(&format!("{} (UID", k.display())), "{e}");
        assert!(e.contains("mode 0664, 1 links"), "{e}");
        assert!(e.contains("writable by no one else, with one link"), "{e}");
        fs::set_permissions(&k, fs::Permissions::from_mode(0o444))
            .unwrap_or_else(|e| panic!("{e}"));
        fs::hard_link(&k, dir.join("elsewhere")).unwrap_or_else(|e| panic!("{e}"));
        let e = find_images(&dir).expect_err("two links");
        assert!(e.contains("mode 0444, 2 links"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A receiver's record of a run: export 0 kept as claimed, export 1
    /// kept with one byte changed (so the host's SHA-256 is not the
    /// claim's), then sent again and refused, and export 2 never sent.
    fn fixture_channel() -> (guest_channel::Report, [String; 3]) {
        let sha = |b: &[u8]| hex(&Sha256::digest(b));
        let data = b"made in the guest\n".to_vec();
        let mut bad = data.clone();
        bad[0] ^= 1;
        let claim = guest_channel::Claim {
            size: data.len() as u64,
            sha256: sha(&data),
        };
        let kept = |bytes: &[u8], file: &str| guest_channel::Measured {
            size: bytes.len() as u64,
            sha256: Some(sha(bytes)),
            file: Some(PathBuf::from(file)),
        };
        let report = guest_channel::Report {
            declared: 3,
            guest: guest_channel::Guest {
                ready: Some("playpen-agent 1".into()),
                exit: Some("exit 0".into()),
                done: true,
                ..guest_channel::Guest::default()
            },
            exports: vec![
                guest_channel::Export {
                    index: 0,
                    claim: claim.clone(),
                    host: kept(&data, "exports/0.bin"),
                    refused: None,
                },
                guest_channel::Export {
                    index: 1,
                    claim: claim.clone(),
                    host: kept(&bad, "exports/1.bin"),
                    refused: None,
                },
                guest_channel::Export {
                    index: 1,
                    claim: claim.clone(),
                    host: guest_channel::Measured::default(),
                    refused: Some("a repeat of export 1".into()),
                },
            ],
            ..guest_channel::Report::default()
        };
        (report, [sha(&data), sha(&bad), claim.sha256])
    }

    #[test]
    fn each_export_shows_the_claim_beside_the_host_measurement_and_a_mismatch_fails() {
        let (channel, [good, changed, claimed]) = fixture_channel();
        let declared: Vec<Vec<u8>> = ["/tmp/a", "/tmp/b", "/tmp/c"]
            .iter()
            .map(|p| p.as_bytes().to_vec())
            .collect();
        let checks = export_checks(&channel, &declared);
        let got: Vec<(usize, Option<&str>, &str)> = checks
            .iter()
            .map(|c| (c.index, c.declared.as_deref(), c.result))
            .collect();
        assert_eq!(
            got,
            [
                (0, Some("/tmp/a"), "match"),
                (1, Some("/tmp/b"), "mismatch"),
                (1, Some("/tmp/b"), "refused"),
                (2, Some("/tmp/c"), "not_received"),
            ]
        );
        // The measured field is the host's own SHA-256 of what it kept,
        // never the claim: for export 1 they differ.
        let sha_of = |c: &ExportCheck| c.measured.as_ref().and_then(|m| m.sha256.clone());
        assert_eq!(sha_of(&checks[0]).as_deref(), Some(good.as_str()));
        assert_eq!(sha_of(&checks[1]).as_deref(), Some(changed.as_str()));
        assert_ne!(changed, claimed);
        assert_eq!(
            checks[1].claimed.as_ref().map(|c| c.sha256.as_str()),
            Some(claimed.as_str())
        );
        assert_eq!(sha_of(&checks[2]), None);
        assert!(checks[3].claimed.is_none() && checks[3].measured.is_none());
        // The mismatch fails the run, naming both values.
        let failures = channel.failures();
        assert!(
            failures
                .iter()
                .any(|f| f.starts_with("export 1: the host measured")
                    && f.contains(&changed)
                    && f.contains(&claimed)),
            "{failures:?}"
        );
    }

    #[test]
    fn a_report_built_from_a_fixture_run_carries_each_field_with_claims_apart() {
        let (channel, [_, changed, claimed]) = fixture_channel();
        let mut report = HostileReport {
            profile: PROFILE,
            label: LABEL,
            observation: OBSERVATION,
            not_assessed: NOT_ASSESSED.to_vec(),
            firecracker: crate::firecracker::FIRECRACKER.version(),
            ..HostileReport::default()
        };
        report.exports = export_checks(&channel, &[b"/tmp/a".to_vec(), b"/tmp/b".to_vec()]);
        report.exit_claimed.clone_from(&channel.guest.exit);
        report.failures = channel.failures();
        report.channel = Some(channel);
        report.teardown = Some(Teardown::default());
        report.cut_packets = Some(0);
        report.late_packets = Some(0);
        report.grant_packets = vec![Some(3), None];
        let v = serde_json::to_value(&report).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v["profile"], "hostile-preview");
        assert_eq!(v["label"], "experimental");
        assert_eq!(v["observation"], "outer boundary");
        assert_eq!(
            v["not_assessed"],
            serde_json::json!(["guest_process_attribution", "ipv6", "inbound"])
        );
        for key in [
            "firecracker",
            "images",
            "channel",
            "exit_claimed",
            "failures",
            "cut_packets",
            "late_packets",
            "grant_packets",
            "timings",
            "teardown",
            "exports",
        ] {
            assert!(v.get(key).is_some(), "{key}: {v}");
        }
        // The receiver's and the serial reader's counters, and the
        // guest's claims in a record of their own.
        for key in ["counts", "guest", "serial", "stdout", "stderr", "exports"] {
            assert!(v["channel"].get(key).is_some(), "channel.{key}: {v}");
        }
        let x = &v["exports"][1];
        assert_eq!(x["result"], "mismatch", "{x}");
        assert_eq!(x["claimed"]["sha256"], claimed.as_str(), "{x}");
        assert_eq!(x["measured"]["sha256"], changed.as_str(), "{x}");
        assert!(
            v["failures"].as_array().is_some_and(|f| f.iter().any(|f| f
                .as_str()
                .is_some_and(|f| f.starts_with("export 1: the host measured")))),
            "{v}"
        );
    }
}
