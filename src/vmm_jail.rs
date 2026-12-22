//! The VMM's jail (docs/sandbox-plan.md 11.1 and 14.18; bn-1svk).
//!
//! The upstream jailer needs root: it makes device nodes and host cgroups.
//! The rootless hostile preview builds its own jail around the VMM, as
//! S16's `vmmjail` did. [`spawn`] runs as root of the run's user namespace,
//! which maps 0 to the caller and the run's VMM ID to one subordinate ID
//! (§7.2, §7.4), inside the run's network namespace. It forks K, the
//! keeper, which:
//!
//! - takes `SIGTERM` as its parent-death signal, with a handler that
//!   writes the leaf's `cgroup.kill` and exits: when the caller dies, the
//!   whole leaf (K, V and anything V started) is killed, whatever V did to
//!   its own parent-death signal ([`keeper_dies_with_caller`]);
//! - sets `RLIMIT_CORE` to 1, soft and hard, so a crash hands no memory
//!   image to the host's core handler even where that is a pipe
//!   (`crate::sandbox::limit_core_dumps`);
//! - joins the VMM's cgroup leaf;
//! - unshares a mount and a PID namespace and forks V, the VMM, which is PID
//!   1 of the new PID namespace, and then waits for V and exits as V did
//!   (128 and the signal when V was killed). K forwards no signal: the
//!   supervisor ends the run with `cgroup.kill`.
//!
//! V, in order:
//!
//! - makes its mounts private and builds a tmpfs root that holds only the
//!   [`Entry`]s: each bound from the host, read-only unless writable,
//!   `nosuid`, and `nodev` unless a device; enters it with `pivot_root`,
//!   detaches the old root and makes `/` read-only;
//! - closes every descriptor but standard input, output and error;
//! - takes the VMM's identity ([`Identity`]). A subordinate VMM empties its
//!   bounding set, drops its supplementary groups, sets its real, effective
//!   and saved IDs to the VMM's and empties every capability set. A
//!   caller-mapped VMM (bn-200y, for a host whose `/dev/kvm` only a group
//!   may open) first enters a user namespace of its own that maps only the
//!   VMM's IDs, to the caller's, and keeps the caller's groups; then the
//!   same drops. Each of these is checked;
//! - sets `SIGKILL` as its parent-death signal and then checks that K is
//!   still there, as K may have ended before the signal was armed (review
//!   cr-i38723); sets `no_new_privs`. V is PID 1 of its PID namespace, so
//!   when it dies the kernel kills every process in that namespace and its
//!   descendants: a child that forks, calls `setsid` or becomes a
//!   subreaper cannot outlive it;
//! - applies a Landlock domain that grants only the entries' rights, no
//!   TCP or UDP port, and scopes abstract Unix sockets and signals
//!   ([`crate::landlock::restrict_vmm`]);
//! - adds a seccomp filter that refuses `ioctl(TUNSETPERSIST)` and
//!   `prctl(PR_SET_PDEATHSIG)` with `EPERM`, so the program can neither
//!   un-persist a TAP nor clear or change its parent-death signal, and
//!   refuses the x32 call range ([`crate::seccomp::tunsetpersist_program`]); the VMM adds its own
//!   filters after it;
//! - checks its own restrictions ([`self_check`]): a file in the vsock
//!   directory, a TCP bind and a UDP connect each refused by Landlock, and
//!   `TUNSETPERSIST`, `PR_SET_PDEATHSIG` and an x32 call each refused by
//!   the filter. Neither the domain nor the filter can be read from
//!   outside, so the report carries what this check saw ([`CHECKED`]);
//! - opens each [`Access::Device`] entry for reading and writing and closes
//!   it again: a VMM that cannot open `/dev/kvm` under its identity fails
//!   here with the errno ([`JailError::Device`]), before the program runs;
//! - runs the program with an empty environment.
//!
//! Any step that fails stops V before the program runs, and [`spawn`]
//! returns what failed. The S16 checks C09, C11, C12 and C13 are the tests
//! in `tests/vmm_jail.rs`, which read the jailed process from outside.

use std::ffi::{CString, OsString};
use std::fs;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

use nix::errno::Errno;
use nix::fcntl::{OFlag, open};
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl;
use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
use nix::sys::socket::{AddressFamily, SockFlag, SockType, SockaddrIn, socket};
use nix::sys::stat::Mode;
use nix::sys::statvfs::{FsFlags, statvfs};
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Gid, Pid, Uid, getpid, getppid, pipe2, read};
use serde::{Deserialize, Serialize};

use crate::sandbox::{
    clear_capabilities, close_fds_except, fork_checked, limit_core_dumps, thread_count, write_line,
};

/// K's descriptor for its leaf's `cgroup.kill`, read by
/// [`on_caller_death`]; -1 until K stores it.
static LEAF_KILL: AtomicI32 = AtomicI32::new(-1);

/// K's parent-death handler: kills the leaf, then ends K. Only
/// async-signal-safe calls. If the write fails, K still ends, and V's own
/// parent-death signal (which the filter keeps it from clearing) ends V.
extern "C" fn on_caller_death(_: libc::c_int) {
    let fd = LEAF_KILL.load(Ordering::Relaxed);
    // SAFETY: `write` and `_exit` are async-signal-safe; `fd` is K's own
    // descriptor for `cgroup.kill`, open for as long as K runs.
    unsafe {
        libc::write(fd, b"1".as_ptr().cast(), 1);
        libc::_exit(FAILED);
    }
}

/// K dies with the caller, and takes the leaf with it: `SIGTERM` as its
/// parent-death signal, handled by [`on_caller_death`], unblocked whatever
/// mask K inherited. Checks after arming that the caller is still there.
fn keeper_dies_with_caller(caller: Pid, kill: &OwnedFd) -> Result<(), String> {
    LEAF_KILL.store(kill.as_raw_fd(), Ordering::Relaxed);
    let action = SigAction::new(
        SigHandler::Handler(on_caller_death),
        SaFlags::empty(),
        SigSet::all(),
    );
    // SAFETY: the handler makes only async-signal-safe calls.
    unsafe { sigaction(Signal::SIGTERM, &action) }.map_err(|e| err("sigaction", e))?;
    let mut term = SigSet::empty();
    term.add(Signal::SIGTERM);
    term.thread_unblock()
        .map_err(|e| err("unblock SIGTERM", e))?;
    prctl::set_pdeathsig(Signal::SIGTERM).map_err(|e| err("PR_SET_PDEATHSIG", e))?;
    if getppid() != caller {
        return Err(err("start", "the caller exited during setup"));
    }
    Ok(())
}

/// What the VMM may do with an [`Entry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    /// The VMM's program: a regular file, read-only, executable.
    Exec,
    /// The kernel, a read-only image or the VM config: a regular file (or
    /// a directory), read-only.
    Read,
    /// A writable image: a regular file, read and write.
    ReadWrite,
    /// A device node (`/dev/kvm`, `/dev/net/tun`): read, write and device
    /// ioctl; the only kind bound without `nodev`.
    Device,
    /// The vsock directory: writable, where the VMM makes, connects to and
    /// removes sockets, and nothing else.
    Sockets,
}

impl Access {
    const fn rights(self) -> u64 {
        match self {
            Self::Exec => crate::landlock::VMM_EXEC,
            Self::Read => crate::landlock::VMM_READ,
            Self::ReadWrite | Self::Device => crate::landlock::VMM_DEVICE,
            Self::Sockets => crate::landlock::VMM_SOCKETS,
        }
    }

    const fn writable(self) -> bool {
        matches!(self, Self::ReadWrite | Self::Device | Self::Sockets)
    }

    fn fits(self, kind: fs::FileType) -> bool {
        match self {
            Self::Exec | Self::ReadWrite => kind.is_file(),
            Self::Read => kind.is_file() || kind.is_dir(),
            Self::Device => kind.is_char_device(),
            Self::Sockets => kind.is_dir(),
        }
    }
}

/// A path as its bytes: serde takes a `PathBuf` only when it is UTF-8, and
/// `$XDG_RUNTIME_DIR` need not be.
mod path_bytes {
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use serde::{Deserialize as _, Deserializer, Serialize as _, Serializer};

    pub fn serialize<S: Serializer>(path: &Path, s: S) -> Result<S::Ok, S::Error> {
        path.as_os_str().serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PathBuf, D::Error> {
        OsString::deserialize(d).map(PathBuf::from)
    }
}

/// One path in the VMM's root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// The host path.
    #[serde(with = "path_bytes")]
    pub source: PathBuf,
    /// Where it is in the VMM's root: absolute, no `.` or `..`.
    pub target: PathBuf,
    /// What the VMM may do with it.
    pub access: Access,
}

/// Whose identity the VMM runs with (docs/sandbox-plan.md 14.18;
/// [`crate::kvm_access`] chooses).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// A subordinate ID of its own, mapped in the run's user namespace,
    /// with no supplementary groups.
    Subordinate,
    /// The caller's host IDs and supplementary groups, through a user
    /// namespace of the VMM's own that maps only them. Weaker: its
    /// separation from the caller's files and processes rests on the jail
    /// alone, not on its identity.
    CallerMapped,
}

/// The jail of one VMM.
#[derive(Debug, Clone)]
pub struct Spec<'a> {
    /// The VMM's cgroup leaf, a directory under `/sys/fs/cgroup`.
    pub leaf: &'a Path,
    /// Whose identity the VMM takes.
    pub identity: Identity,
    /// The VMM's user ID: for [`Identity::Subordinate`] in the run's user
    /// namespace, for [`Identity::CallerMapped`] in the VMM's own, where it
    /// maps the caller's ID. Not 0.
    pub uid: u32,
    /// The VMM's group ID, likewise; not 0.
    pub gid: u32,
    /// Everything the VMM's root holds.
    pub entries: &'a [Entry],
    /// Test aid: V sleeps this long after its credential change, before it
    /// arms its parent-death signal, so a test can end K in that window
    /// (the function `test_pause`). Only in a build with the `test-plants` feature
    /// (bn-pnr3): the release has neither the field nor the sleep. `None`
    /// outside the tests.
    #[cfg(feature = "test-plants")]
    #[doc(hidden)]
    pub test_pause: Option<std::time::Duration>,
    /// Test plant: one restriction V leaves out or aims at nothing, so a
    /// test can show that V's check of its restrictions ([`self_check`])
    /// then starts no VMM (bn-35mn). Only in a build with the `test-plants`
    /// feature: the release has neither the field nor the code that acts
    /// on it. `None` outside the tests.
    #[cfg(feature = "test-plants")]
    #[doc(hidden)]
    pub test_weaken: Option<Weaken>,
}

/// A restriction a test plant takes from V ([`Spec::test_weaken`]). Only
/// in a build with the `test-plants` feature.
#[cfg(feature = "test-plants")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weaken {
    /// No Landlock domain.
    NoLandlock,
    /// A Landlock domain that handles no TCP or UDP right.
    NoNetworkRules,
    /// A Landlock domain that handles TCP but no UDP right.
    NoUdpRules,
    /// The filter without one of its rules.
    Filter(crate::seccomp::VmmRule),
}

/// A running jail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jailed {
    /// K, the keeper: the jail's process outside the PID namespace.
    pub keeper: Pid,
    /// V, the VMM, as the caller's PID namespace numbers it.
    pub vmm: Pid,
    /// What V's check of its own restrictions saw, just before the program
    /// ran ([`self_check`]): [`CHECKED`], or the same with `landlock none`
    /// for a spec with no vsock directory.
    pub checked: String,
}

/// Where V builds its root. Its own mount namespace covers the host's
/// directory there; the sources are opened before.
const STAGE: &str = "/tmp";
/// Where the host's root goes in `pivot_root`, before it is detached.
const OLD: &str = ".old";
/// V's exit status when a step of the jail failed.
const FAILED: i32 = 120;

fn err(what: &str, e: impl std::fmt::Display) -> String {
    format!("the VMM's jail: {what}: {e}")
}

/// Why [`spawn`] did not start the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JailError {
    /// The VMM, under its identity and in its jail, could not open this
    /// device entry (its path in the VMM's root) for reading and writing.
    Device {
        /// The entry's target.
        path: PathBuf,
        /// What `open` returned.
        errno: Errno,
    },
    /// Any other step failed, or the jail was not well formed.
    Jail(String),
}

impl std::fmt::Display for JailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device { path, errno } => write!(
                f,
                "the VMM's jail: the VMM cannot open {} under its identity: {}",
                path.display(),
                errno.desc()
            ),
            Self::Jail(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for JailError {}

impl From<JailError> for String {
    fn from(e: JailError) -> Self {
        e.to_string()
    }
}

impl From<String> for JailError {
    fn from(why: String) -> Self {
        Self::Jail(why)
    }
}

/// Checks a jail before anything runs; returns the program as a C string.
fn check(spec: &Spec<'_>, program: &Path) -> Result<CString, String> {
    if spec.uid == 0 || spec.gid == 0 {
        return Err(err("the VMM's IDs", "the VMM must not run as 0"));
    }
    let mut targets: Vec<&Path> = Vec::with_capacity(spec.entries.len());
    for e in spec.entries {
        let t = &e.target;
        let normal = t.is_absolute()
            && t.components()
                .skip(1)
                .all(|c| matches!(c, Component::Normal(_)))
            && t.components().count() > 1
            && t.components().collect::<PathBuf>().as_os_str() == t.as_os_str();
        if !normal || t.starts_with(Path::new("/").join(OLD)) {
            return Err(err(
                &format!("target {}", t.display()),
                "not a plain absolute path",
            ));
        }
        if let Some(other) = targets
            .iter()
            .find(|o| o.starts_with(t) || t.starts_with(o))
        {
            return Err(err(
                &format!("target {}", t.display()),
                format!("it overlaps {}", other.display()),
            ));
        }
        targets.push(t);
        let kind = fs::symlink_metadata(&e.source)
            .map_err(|x| err(&format!("source {}", e.source.display()), x))?
            .file_type();
        if !e.access.fits(kind) {
            return Err(err(
                &format!("source {}", e.source.display()),
                format!("not the kind of file {:?} takes", e.access),
            ));
        }
    }
    if !spec
        .entries
        .iter()
        .any(|e| e.access == Access::Exec && e.target == program)
    {
        return Err(err(
            &format!("program {}", program.display()),
            "not an executable entry of the root",
        ));
    }
    CString::new(program.as_os_str().as_bytes()).map_err(|e| err("program", e))
}

/// Starts `program` (a path in the VMM's root) with `args` (its argument
/// list, the program's name first) in the jail `spec` describes; returns
/// once the program runs.
///
/// The caller must be single-threaded and root of the run's user
/// namespace, which maps the VMM's IDs. It stays where it is: only K and V
/// join the leaf and the new namespaces. K and V die with the caller.
///
/// # Errors
/// [`JailError::Device`] when the VMM could not open a device entry;
/// [`JailError::Jail`] when the jail is not well formed, or any other step
/// failed before the program ran. The program then never ran, and K is
/// reaped.
pub fn spawn(spec: &Spec<'_>, program: &Path, args: &[OsString]) -> Result<Jailed, JailError> {
    let program_c = check(spec, program)?;
    let args_c = args
        .iter()
        .map(|a| CString::new(a.as_bytes()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| err("arguments", e))?;
    if thread_count()? != 1 {
        return Err(JailError::Jail(err(
            "start",
            "the jail must be started from a single-threaded process",
        )));
    }
    let procs = open(
        &spec.leaf.join("cgroup.procs"),
        OFlag::O_WRONLY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| err(&format!("open the leaf {}", spec.leaf.display()), e))?;
    let kill = open(
        &spec.leaf.join("cgroup.kill"),
        OFlag::O_WRONLY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| err(&format!("open the leaf {}", spec.leaf.display()), e))?;
    let (status_r, status_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| err("pipe", e))?;
    let caller = getpid();
    match fork_checked()? {
        ForkResult::Child => {
            drop(status_r);
            let fds = Leaf {
                procs: &procs,
                kill: &kill,
            };
            let code = keeper(spec, caller, &fds, status_w, &program_c, &args_c);
            // SAFETY: K ends here without returning into the caller's code.
            unsafe { libc::_exit(code) }
        }
        ForkResult::Parent { child } => {
            drop(status_w);
            drop(procs);
            drop(kill);
            started(child, &status_r)
        }
    }
}

/// The caller's side of [`spawn`]: K's and V's status lines until V runs
/// the program (the pipe closes) or a step failed.
fn started(keeper: Pid, status: &OwnedFd) -> Result<Jailed, JailError> {
    let mut text = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match read(status, &mut buf) {
            Ok(0) => break,
            Ok(n) => text.extend_from_slice(&buf[..n]),
            Err(Errno::EINTR) => {}
            Err(e) => {
                text.extend_from_slice(
                    format!("error cannot read the jail's status: {e}").as_bytes(),
                );
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&text);
    let mut vmm = None;
    let mut failed = None;
    let mut device = None;
    let mut checked = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("vmm ") {
            vmm = p.trim().parse().ok().map(Pid::from_raw);
        } else if let Some(c) = line.strip_prefix("checked ") {
            checked = Some(c.to_owned());
        } else if let Some(why) = line.strip_prefix("error ") {
            failed.get_or_insert_with(|| why.to_owned());
        } else if let Some(d) = line.strip_prefix("device ") {
            device = device.or_else(|| device_line(d));
        }
    }
    match (vmm, failed, device, checked) {
        (Some(vmm), None, None, Some(checked)) => Ok(Jailed {
            keeper,
            vmm,
            checked,
        }),
        (_, failed, device, checked) => {
            let failed = failed.or_else(|| {
                checked.is_none().then(|| {
                    err(
                        "start",
                        "the jail's check of its restrictions did not report",
                    )
                })
            });
            #[expect(
                clippy::disallowed_methods,
                reason = "the keeper K has said how the jail ended and leaves; the hostile chain's waits are bn-3s38"
            )]
            while waitpid(keeper, None) == Err(Errno::EINTR) {}
            Err(device.unwrap_or_else(|| {
                JailError::Jail(
                    failed.unwrap_or_else(|| err("start", "the jail ended before the program ran")),
                )
            }))
        }
    }
}

/// V's `device ERRNO PATH` line.
fn device_line(rest: &str) -> Option<JailError> {
    let (errno, path) = rest.split_once(' ')?;
    Some(JailError::Device {
        path: PathBuf::from(path),
        errno: Errno::from_raw(errno.parse().ok()?),
    })
}

impl Jailed {
    /// Waits for K: V's exit status, or 128 and the signal that ended it.
    ///
    /// # Errors
    /// When K cannot be waited for.
    #[expect(
        clippy::disallowed_methods,
        reason = "waits for K for as long as the VMM runs, by design; the hostile chain's waits are bn-3s38"
    )]
    pub fn wait(&self) -> Result<i32, String> {
        loop {
            match waitpid(self.keeper, None) {
                Ok(WaitStatus::Exited(_, code)) => return Ok(code),
                Ok(WaitStatus::Signaled(_, sig, _)) => return Ok(128 + sig as i32),
                Ok(_) | Err(Errno::EINTR) => {}
                Err(e) => return Err(err("wait for the jail", e)),
            }
        }
    }
}

/// K's descriptors for the leaf's `cgroup.procs` and `cgroup.kill`.
struct Leaf<'a> {
    procs: &'a OwnedFd,
    kill: &'a OwnedFd,
}

/// K: joins the leaf, unshares, forks V, reports V's PID and waits for it.
fn keeper(
    spec: &Spec<'_>,
    caller: Pid,
    leaf: &Leaf<'_>,
    status: OwnedFd,
    program: &CString,
    args: &[CString],
) -> i32 {
    let fail = |why: String| {
        write_line(&status, &format!("error {why}"));
        FAILED
    };
    if let Err(e) = keeper_dies_with_caller(caller, leaf.kill) {
        return fail(err("keeper", e));
    }
    // A crashing VMM must not hand guest memory to the host's core
    // handler; V inherits the limits, and cannot raise them.
    if let Err(e) = limit_core_dumps() {
        return fail(err("keeper", e));
    }
    // K keeps only what it uses; V closes `procs` and `kill` too.
    if let Err(e) = close_fds_except(&[
        0,
        1,
        2,
        status.as_raw_fd(),
        leaf.procs.as_raw_fd(),
        leaf.kill.as_raw_fd(),
    ]) {
        return fail(e);
    }
    if let Err(e) = nix::unistd::write(leaf.procs, b"0") {
        return fail(err(&format!("join the leaf {}", spec.leaf.display()), e));
    }
    if let Err(e) = unshare(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWPID) {
        return fail(err("unshare a mount and PID namespace", e));
    }
    // K holds the only write end of `alive` until it ends; V polls the read
    // end to learn whether K is still there (see `keeper_alive`).
    let (alive_r, alive_w) = match pipe2(OFlag::O_CLOEXEC) {
        Ok(p) => p,
        Err(e) => return fail(err("pipe", e)),
    };
    let vmm = match fork_checked() {
        Ok(ForkResult::Child) => {
            drop(alive_w);
            let Err(why) = vmm(spec, &status, &alive_r, program, args);
            write_line(&status, &format!("error {why}"));
            // SAFETY: V ends here without returning into K's code.
            unsafe { libc::_exit(FAILED) }
        }
        Ok(ForkResult::Parent { child }) => child,
        Err(e) => return fail(err("fork", e)),
    };
    drop(alive_r);
    write_line(&status, &format!("vmm {vmm}"));
    // The caller reads until V's exec closes the last copy.
    drop(status);
    #[expect(
        clippy::disallowed_methods,
        reason = "the keeper K waits for the VMM for as long as it runs, by design; the hostile chain's waits are bn-3s38"
    )]
    loop {
        match waitpid(vmm, None) {
            Ok(WaitStatus::Exited(_, code)) => return code,
            Ok(WaitStatus::Signaled(_, sig, _)) => return 128 + sig as i32,
            Ok(_) | Err(Errno::EINTR) => {}
            Err(_) => return FAILED,
        }
    }
}

/// V: the root, the identity, the restrictions, then the program. Returns
/// only what failed.
fn vmm(
    spec: &Spec<'_>,
    status: &OwnedFd,
    alive: &OwnedFd,
    program: &CString,
    args: &[CString],
) -> Result<std::convert::Infallible, String> {
    // K's handler is K's: V closes K's `cgroup.kill` descriptor, and must
    // not write "1" to whatever comes to have its number.
    let default = SigAction::new(SigHandler::SigDfl, SaFlags::empty(), SigSet::empty());
    // SAFETY: the default action has no handler to be safe in.
    unsafe { sigaction(Signal::SIGTERM, &default) }.map_err(|e| err("reset SIGTERM", e))?;
    build_root(spec.entries)?;
    // Nothing of the caller's reaches the VMM but its standard streams. V
    // ends in `exec` or `_exit`, and never again uses or drops what owned
    // these descriptors.
    close_fds_except(&[0, 1, 2, status.as_raw_fd(), alive.as_raw_fd()])?;
    // The caller-mapped VMM writes its maps after the pivot, where /proc
    // is gone: it keeps its /proc directory open until then, and closes it
    // before anything else runs.
    let proc_self = match spec.identity {
        Identity::Subordinate => None,
        Identity::CallerMapped => Some(
            open(
                "/proc/self",
                OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
                Mode::empty(),
            )
            .map_err(|e| err("open /proc/self", e))?,
        ),
    };
    enter_root()?;
    match proc_self {
        None => drop_identity(spec.uid, spec.gid)?,
        Some(dir) => caller_identity(spec.uid, spec.gid, dir)?,
    }
    #[cfg(feature = "test-plants")]
    test_pause(spec.test_pause);
    // After the credential change, which clears it. K may have ended
    // before it was armed, and then no signal comes: check after arming.
    prctl::set_pdeathsig(Signal::SIGKILL).map_err(|e| err("PR_SET_PDEATHSIG", e))?;
    if !keeper_alive(alive)? {
        return Err(err("start", "the keeper ended before the VMM ran"));
    }
    prctl::set_no_new_privs().map_err(|e| err("PR_SET_NO_NEW_PRIVS", e))?;
    let rules: Vec<(PathBuf, u64)> = spec
        .entries
        .iter()
        .map(|e| (e.target.clone(), e.access.rights()))
        .collect();
    #[cfg(not(feature = "test-plants"))]
    let filter = {
        crate::landlock::restrict_vmm(&rules).map_err(|e| err("Landlock", e))?;
        crate::seccomp::tunsetpersist_program()?
    };
    #[cfg(feature = "test-plants")]
    let filter = weakened_restrictions(spec.test_weaken, &rules)?;
    crate::seccomp::install(&filter).map_err(|e| err("seccomp", e))?;
    self_check(spec.entries, status)?;
    open_devices(spec.entries, status)?;
    let env: [CString; 0] = [];
    let e = nix::unistd::execve(program, args, &env).unwrap_err();
    Err(err(&format!("exec {}", program.to_string_lossy()), e))
}

/// A test build's pause in V after its credential change
/// ([`Spec::test_pause`]). Its own function, never inlined, so that its
/// name is in a build that holds it: build-release.sh refuses a release
/// that names it (bn-pnr3).
#[cfg(feature = "test-plants")]
#[inline(never)]
fn test_pause(pause: Option<std::time::Duration>) {
    if let Some(pause) = pause {
        std::thread::sleep(pause);
    }
}

/// A test build's V restrictions (bn-35mn): Landlock's domain, applied,
/// and the filter to install, each without what `weaken` names. With
/// `None`, what a release applies.
#[cfg(feature = "test-plants")]
fn weakened_restrictions(
    weaken: Option<Weaken>,
    rules: &[(PathBuf, u64)],
) -> Result<Vec<crate::seccomp::Insn>, String> {
    match weaken {
        Some(Weaken::NoLandlock) => {}
        Some(w @ (Weaken::NoNetworkRules | Weaken::NoUdpRules)) => {
            let (fs, net, scoped) = crate::landlock::VMM_HANDLED;
            let net = if w == Weaken::NoUdpRules {
                net & !crate::landlock::ACCESS_NET_UDP
            } else {
                0
            };
            crate::landlock::restrict_vmm_handling(rules, (fs, net, scoped))
                .map_err(|e| err("Landlock", e))?;
        }
        Some(Weaken::Filter(_)) | None => {
            crate::landlock::restrict_vmm(rules).map_err(|e| err("Landlock", e))?;
        }
    }
    let filter = crate::seccomp::tunsetpersist_program()?;
    match weaken {
        Some(Weaken::Filter(rule)) => crate::seccomp::without_rule(filter, rule),
        _ => Ok(filter),
    }
}

/// What the self-check makes in the vsock directory, if Landlock lets it.
const LANDLOCK_PROBE: &str = ".playpen-landlock-probe";

/// What [`self_check`] reports after `landlock …` when each other probe
/// was refused as it must be.
const PROBES: &str =
    "tcp-bind EACCES udp-connect EACCES tunsetpersist EPERM pdeathsig EPERM x32 ENOSYS";

/// [`Jailed::checked`] of a jail with a vsock directory whose
/// restrictions all held.
pub const CHECKED: &str = "landlock EACCES tcp-bind EACCES udp-connect EACCES tunsetpersist EPERM pdeathsig EPERM x32 ENOSYS";

/// V's check of its own restrictions, once both are in place and before
/// the program runs (bn-3ngg, Mythos F4; S16 C09 and C12; bn-35mn). Each
/// probe must be refused, with this errno:
///
/// - a regular file made in the vsock directory, which V's own IDs may
///   write to: Landlock's file rules (`EACCES`);
/// - a TCP socket bound to port 0, and a UDP socket connected to
///   192.0.2.1 port 9: Landlock's network rules (`EACCES`; the jail takes
///   ABI 10, which handles both, so a correct jail always refuses them).
///   Without the rules the bind succeeds and the connect gets
///   `ENETUNREACH` or succeeds; neither sends a packet;
/// - `ioctl(TUNSETPERSIST)` on the status pipe, which no TUN driver serves:
///   the filter (`EPERM`; without it the kernel answers `ENOTTY`);
/// - `prctl(PR_SET_PDEATHSIG, SIGKILL)`: the filter (`EPERM`; without it
///   the call sets the signal V already has);
/// - an x32 `getpid`: the filter's x32 rule (`ENOSYS`). A kernel without
///   x32 answers `ENOSYS` itself, so there the probe cannot see the rule,
///   and has nothing to miss.
///
/// None of them changes anything either way. Anything else, a file made
/// included (it is removed), refuses the VMM. Writes `checked …` for
/// [`started`], which takes no VMM without it.
fn self_check(entries: &[Entry], status: &OwnedFd) -> Result<(), String> {
    let landlock = match entries.iter().find(|e| e.access == Access::Sockets) {
        None => "none",
        Some(dir) => {
            let probe = dir.target.join(LANDLOCK_PROBE);
            match open(
                &probe,
                OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_WRONLY
                    | OFlag::O_CLOEXEC
                    | OFlag::O_NOFOLLOW,
                Mode::from_bits_truncate(0o600),
            ) {
                Err(Errno::EACCES) => "EACCES",
                Ok(fd) => {
                    drop(fd);
                    let _ = nix::unistd::unlink(&probe);
                    return Err(err(
                        "check the restrictions",
                        format!(
                            "a file could be made in the vsock directory {}: no Landlock domain holds the VMM",
                            dir.target.display()
                        ),
                    ));
                }
                Err(e) => {
                    return Err(err(
                        "check the restrictions",
                        format!(
                            "making a file in the vsock directory gave {e}, where Landlock refuses with EACCES"
                        ),
                    ));
                }
            }
        }
    };
    network_refused(
        "a TCP bind to port 0",
        SockType::Stream,
        SockaddrIn::new(0, 0, 0, 0, 0),
        true,
    )?;
    network_refused(
        "a UDP connect to 192.0.2.1 port 9",
        SockType::Datagram,
        SockaddrIn::new(192, 0, 2, 1, 9),
        false,
    )?;
    // SAFETY: an ioctl with an integer argument on a descriptor V owns.
    let r = unsafe { libc::ioctl(status.as_raw_fd(), libc::TUNSETPERSIST as _, 0) };
    filter_refused("TUNSETPERSIST", r.into(), Errno::last(), Errno::EPERM)?;
    // SAFETY: prctl with an int option and a signal number; V's signal is
    // SIGKILL already, so where it is not refused it changes nothing.
    let r = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
    filter_refused("PR_SET_PDEATHSIG", r.into(), Errno::last(), Errno::EPERM)?;
    x32_refused()?;
    write_line(status, &format!("checked landlock {landlock} {PROBES}"));
    Ok(())
}

/// The probe of Landlock's network rules: a socket of `ty`, bound to `to`
/// (`bind`) or connected to it, must get `EACCES`.
fn network_refused(what: &str, ty: SockType, to: SockaddrIn, bind: bool) -> Result<(), String> {
    let fd = socket(AddressFamily::Inet, ty, SockFlag::SOCK_CLOEXEC, None).map_err(|e| {
        err(
            "check the restrictions",
            format!("cannot make a socket for {what}: {e}"),
        )
    })?;
    let got = if bind {
        nix::sys::socket::bind(fd.as_raw_fd(), &to)
    } else {
        nix::sys::socket::connect(fd.as_raw_fd(), &to)
    };
    drop(fd);
    match got {
        Err(Errno::EACCES) => Ok(()),
        Ok(()) => Err(err(
            "check the restrictions",
            format!("{what} was allowed: no Landlock network rule holds the VMM"),
        )),
        Err(e) => Err(err(
            "check the restrictions",
            format!("{what} gave {e}, where Landlock refuses with EACCES"),
        )),
    }
}

/// A probe of the filter returned `r` with `e`; it must be refused with
/// `want`.
fn filter_refused(what: &str, r: i64, e: Errno, want: Errno) -> Result<(), String> {
    match (r, e) {
        (-1, e) if e == want => Ok(()),
        (-1, e) => Err(err(
            "check the restrictions",
            format!("{what} was not refused by the filter: it gave {e}, not {want:?}"),
        )),
        (r, _) => Err(err(
            "check the restrictions",
            format!("{what} was not refused by the filter: it returned {r}, not {want:?}"),
        )),
    }
}

/// The probe of the filter's x32 rule: an x32 `getpid` must get `ENOSYS`.
#[cfg(target_arch = "x86_64")]
fn x32_refused() -> Result<(), String> {
    const X32_BIT: libc::c_long = 0x4000_0000;
    // SAFETY: getpid takes no argument and changes nothing.
    let r = unsafe { libc::syscall(X32_BIT | libc::SYS_getpid) };
    filter_refused("an x32 getpid", r, Errno::last(), Errno::ENOSYS)
}

/// No x32 outside x86_64; the jail does not run there either
/// ([`crate::seccomp::tunsetpersist_program`]).
#[cfg(not(target_arch = "x86_64"))]
fn x32_refused() -> Result<(), String> {
    Ok(())
}

/// Opens each device entry for reading and writing, as the VMM will, and
/// closes it again; for the first that fails, writes `device ERRNO PATH`
/// for [`started`] and returns what failed.
fn open_devices(entries: &[Entry], status: &OwnedFd) -> Result<(), String> {
    for e in entries.iter().filter(|e| e.access == Access::Device) {
        match open(
            &e.target,
            OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOCTTY,
            Mode::empty(),
        ) {
            Ok(fd) => drop(fd),
            Err(errno) => {
                write_line(
                    status,
                    &format!("device {} {}", errno as i32, e.target.display()),
                );
                return Err(err(&format!("open {}", e.target.display()), errno));
            }
        }
    }
    Ok(())
}

/// Whether K is still there, from V. V is PID 1 of its namespace, so
/// `getppid` gives 0 whoever its parent is; instead, K holds the only write
/// end of `alive` and never writes, so the read end polls ready (end of
/// file) exactly when K has ended.
fn keeper_alive(alive: &OwnedFd) -> Result<bool, String> {
    let mut fds = [libc::pollfd {
        fd: alive.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }];
    loop {
        // SAFETY: one valid pollfd, timeout 0.
        match unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) } {
            0 => return Ok(true),
            n if n > 0 => return Ok(false),
            _ if Errno::last() == Errno::EINTR => {}
            _ => return Err(err("poll the keeper", Errno::last())),
        }
    }
}

/// Builds the root at [`STAGE`]: a tmpfs, and in it each entry bound from
/// the host with its flags, checked after the remount.
fn build_root(entries: &[Entry]) -> Result<(), String> {
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )
    .map_err(|e| err("make the mounts private", e))?;
    // Opened in this mount namespace (a bind takes only a mount of the
    // caller's own namespace), before the tmpfs covers STAGE.
    let held = entries
        .iter()
        .map(|e| {
            let f = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
                .open(&e.source)
                .map_err(|x| err(&format!("open {}", e.source.display()), x))?;
            let kind = f
                .metadata()
                .map_err(|x| err(&format!("stat {}", e.source.display()), x))?
                .file_type();
            if !e.access.fits(kind) {
                return Err(err(
                    &format!("source {}", e.source.display()),
                    format!("not the kind of file {:?} takes", e.access),
                ));
            }
            Ok((f, kind.is_dir()))
        })
        .collect::<Result<Vec<_>, String>>()?;
    mount(
        Some("tmpfs"),
        STAGE,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some("mode=0755,size=1m"),
    )
    .map_err(|e| err(&format!("tmpfs on {STAGE}"), e))?;
    for (e, (held, dir)) in entries.iter().zip(&held) {
        let rel = e.target.strip_prefix("/").map_err(|x| err("target", x))?;
        let at = Path::new(STAGE).join(rel);
        if let Some(parent) = at.parent() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o755)
                .create(parent)
                .map_err(|x| err(&format!("mkdir {}", parent.display()), x))?;
        }
        if *dir {
            fs::DirBuilder::new()
                .mode(0o755)
                .create(&at)
                .map_err(|x| err(&format!("mkdir {}", at.display()), x))?;
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&at)
                .map_err(|x| err(&format!("create {}", at.display()), x))?;
        }
        let from = format!("/proc/self/fd/{}", held.as_raw_fd());
        mount(
            Some(from.as_str()),
            &at,
            None::<&str>,
            MsFlags::MS_BIND,
            None::<&str>,
        )
        .map_err(|x| err(&format!("bind {}", e.source.display()), x))?;
        let at_str = at.to_str().ok_or_else(|| err("target", "not UTF-8"))?;
        let mut flags = MsFlags::MS_BIND
            | MsFlags::MS_REMOUNT
            | MsFlags::MS_NOSUID
            | crate::root::kept_flags(at_str)?;
        let mut need = FsFlags::ST_NOSUID;
        if !e.access.writable() {
            flags |= MsFlags::MS_RDONLY;
            need |= FsFlags::ST_RDONLY;
        }
        if e.access != Access::Device {
            flags |= MsFlags::MS_NODEV;
            need |= FsFlags::ST_NODEV;
        }
        mount(None::<&str>, &at, None::<&str>, flags, None::<&str>)
            .map_err(|x| err(&format!("remount {}", at.display()), x))?;
        let got = statvfs(&at)
            .map_err(|x| err(&format!("statvfs {}", at.display()), x))?
            .flags();
        if !got.contains(need) {
            return Err(err(
                &format!("{} after its remount", e.target.display()),
                format!("flags {got:?}, need {need:?}"),
            ));
        }
    }
    Ok(())
}

/// Enters the root at [`STAGE`], detaches the host's root and makes `/`
/// read-only.
fn enter_root() -> Result<(), String> {
    let old = Path::new(STAGE).join(OLD);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&old)
        .map_err(|e| err(&format!("mkdir {}", old.display()), e))?;
    nix::unistd::pivot_root(STAGE, &old).map_err(|e| err("pivot_root", e))?;
    nix::unistd::chdir("/").map_err(|e| err("chdir /", e))?;
    let old = Path::new("/").join(OLD);
    umount2(&old, MntFlags::MNT_DETACH).map_err(|e| err("detach the host's root", e))?;
    fs::remove_dir(&old).map_err(|e| err(&format!("rmdir {}", old.display()), e))?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REMOUNT
            | MsFlags::MS_BIND
            | MsFlags::MS_RDONLY
            | MsFlags::MS_NOSUID
            | MsFlags::MS_NODEV,
        None::<&str>,
    )
    .map_err(|e| err("remount / read-only", e))?;
    let got = statvfs("/").map_err(|e| err("statvfs /", e))?.flags();
    if !got.contains(FsFlags::ST_RDONLY) {
        return Err(err("/ after its remount", "not read-only"));
    }
    Ok(())
}

/// `struct __user_cap_header_struct`.
#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

/// `struct __user_cap_data_struct`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Every capability the kernel knows is in the bounding set, the
/// ambient set and the other three: what is set, as `capget` and `prctl`
/// read it.
fn capabilities_left() -> Result<Vec<String>, String> {
    let mut left = Vec::new();
    let mut header = CapHeader {
        version: 0x2008_0522,
        pid: 0,
    };
    let mut data = [CapData::default(); 2];
    // SAFETY: capget(2) with a version 3 header writes exactly two data
    // structs, both `repr(C)` with the kernel's layout and live for the call.
    let rc = unsafe { libc::syscall(libc::SYS_capget, &raw mut header, data.as_mut_ptr()) };
    if rc != 0 {
        return Err(err("capget", Errno::last()));
    }
    for d in data {
        if d.effective | d.permitted | d.inheritable != 0 {
            left.push(format!(
                "effective {:#x} permitted {:#x} inheritable {:#x}",
                d.effective, d.permitted, d.inheritable
            ));
        }
    }
    for cap in 0..64 {
        // SAFETY: plain prctl calls with integer arguments.
        let bounding = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
        if bounding < 0 {
            break;
        }
        // SAFETY: as above.
        let ambient =
            unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_IS_SET, cap, 0, 0) };
        if bounding != 0 {
            left.push(format!("bounding {cap}"));
        }
        if ambient != 0 {
            left.push(format!("ambient {cap}"));
        }
    }
    Ok(left)
}

/// Empties the bounding set.
fn drop_bounding() -> Result<(), String> {
    for cap in 0..64 {
        // SAFETY: a plain prctl call with integer arguments.
        if unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } != 0 {
            match Errno::last() {
                // Past the last capability this kernel knows.
                Errno::EINVAL => break,
                e => return Err(err("PR_CAPBSET_DROP", e)),
            }
        }
    }
    Ok(())
}

/// Sets the real, effective and saved IDs, clears the ambient set and then
/// every other capability set, and checks the IDs and that no capability
/// is left.
fn set_ids_and_clear(uid: u32, gid: u32) -> Result<(), String> {
    let (u, g) = (Uid::from_raw(uid), Gid::from_raw(gid));
    nix::unistd::setresgid(g, g, g).map_err(|e| err("setresgid", e))?;
    nix::unistd::setresuid(u, u, u).map_err(|e| err("setresuid", e))?;
    // SAFETY: a plain prctl call with integer arguments.
    if unsafe {
        libc::prctl(
            libc::PR_CAP_AMBIENT,
            libc::PR_CAP_AMBIENT_CLEAR_ALL,
            0,
            0,
            0,
        )
    } != 0
    {
        return Err(err("PR_CAP_AMBIENT_CLEAR_ALL", Errno::last()));
    }
    clear_capabilities().map_err(|e| err("drop the capabilities", e))?;
    let r = nix::unistd::getresuid().map_err(|e| err("getresuid", e))?;
    let s = nix::unistd::getresgid().map_err(|e| err("getresgid", e))?;
    if [r.real, r.effective, r.saved] != [u; 3] || [s.real, s.effective, s.saved] != [g; 3] {
        return Err(err("the identity check", format!("{r:?} {s:?}")));
    }
    let left = capabilities_left()?;
    if !left.is_empty() {
        return Err(err("the identity check", left.join(", ")));
    }
    Ok(())
}

/// Drops to the VMM's IDs with no groups and no capability, and checks it.
fn drop_identity(uid: u32, gid: u32) -> Result<(), String> {
    drop_bounding()?;
    nix::unistd::setgroups(&[]).map_err(|e| err("setgroups", e))?;
    set_ids_and_clear(uid, gid)?;
    let groups = nix::unistd::getgroups().map_err(|e| err("getgroups", e))?;
    if !groups.is_empty() {
        return Err(err(
            "the identity check",
            format!("groups {groups:?} remain"),
        ));
    }
    Ok(())
}

/// The caller-mapped VMM: enters a user namespace of its own whose only
/// IDs, `uid` and `gid`, map to its present effective IDs (the caller's,
/// as root of the run's user namespace), with `setgroups` denied there so
/// the caller's supplementary groups stay; then empties the bounding set,
/// takes those IDs and clears every capability, and checks that it kept
/// as many groups as it had. Its host IDs are the caller's by the map;
/// the tests read them from outside.
fn caller_identity(uid: u32, gid: u32, proc_self: OwnedFd) -> Result<(), String> {
    let outer = (nix::unistd::geteuid(), nix::unistd::getegid());
    let before = nix::unistd::getgroups().map_err(|e| err("getgroups", e))?;
    unshare(CloneFlags::CLONE_NEWUSER).map_err(|e| err("unshare a user namespace", e))?;
    for (file, text) in [
        ("setgroups", "deny".to_owned()),
        ("uid_map", format!("{uid} {} 1", outer.0)),
        ("gid_map", format!("{gid} {} 1", outer.1)),
    ] {
        let what = || format!("write {text:?} to /proc/self/{file}");
        let fd = nix::fcntl::openat(
            &proc_self,
            file,
            OFlag::O_WRONLY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| err(&what(), e))?;
        let n = nix::unistd::write(&fd, text.as_bytes()).map_err(|e| err(&what(), e))?;
        if n != text.len() {
            return Err(err(&what(), "a short write"));
        }
    }
    drop(proc_self);
    drop_bounding()?;
    set_ids_and_clear(uid, gid)?;
    let after = nix::unistd::getgroups().map_err(|e| err("getgroups", e))?;
    if after.len() != before.len() {
        return Err(err(
            "the identity check",
            format!("{} groups before, {} after", before.len(), after.len()),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt as _;

    use super::*;

    /// What a jail whose restrictions all held reports is the Landlock
    /// file probe and every other probe, in order (bn-35mn).
    #[test]
    fn an_entry_keeps_a_host_path_that_is_not_utf_8() {
        let entry = Entry {
            source: PathBuf::from(OsString::from_vec(b"/run/\xff/v".to_vec())),
            target: "/v".into(),
            access: Access::Sockets,
        };
        let sent = serde_json::to_vec(&entry).expect("sent");
        let got: Entry = serde_json::from_slice(&sent).expect("got");
        assert_eq!(got, entry);
    }

    #[test]
    fn the_check_of_a_full_jail_names_every_probe() {
        assert_eq!(CHECKED, format!("landlock EACCES {PROBES}"));
    }

    fn entry(source: &str, target: &str, access: Access) -> Entry {
        Entry {
            source: source.into(),
            target: target.into(),
            access,
        }
    }

    fn spec(entries: &[Entry]) -> Spec<'_> {
        Spec {
            leaf: Path::new("/sys/fs/cgroup"),
            uid: 65000,
            gid: 65000,
            identity: Identity::Subordinate,
            entries,
            #[cfg(feature = "test-plants")]
            test_pause: None,
            #[cfg(feature = "test-plants")]
            test_weaken: None,
        }
    }

    /// The host files these tests name exist everywhere playpen runs.
    #[test]
    fn a_jail_is_checked_before_it_runs() {
        let exe = std::env::current_exe().unwrap_or_else(|e| panic!("{e}"));
        let exe = exe.to_str().unwrap_or_else(|| panic!("exe path"));
        let good = [
            entry(exe, "/vmm", Access::Exec),
            entry("/etc/passwd", "/vm.json", Access::Read),
            entry("/dev/null", "/dev/null", Access::Device),
            entry("/tmp", "/run/vsock", Access::Sockets),
        ];
        assert_eq!(
            check(&spec(&good), Path::new("/vmm")).map(CString::into_bytes),
            Ok(b"/vmm".to_vec())
        );
        let refused =
            |entries: &[Entry], program: &str| check(&spec(entries), Path::new(program)).is_err();
        // The program must be an executable entry.
        assert!(refused(&good, "/vm.json"));
        assert!(refused(&good, "/other"));
        for bad in [
            "vmm2", "/", "/a/../b", "/./a", "/a/", "//a", "/.old", "/.old/x",
        ] {
            let mut e = good.to_vec();
            e.push(entry("/etc/passwd", bad, Access::Read));
            assert!(refused(&e, "/vmm"), "{bad}");
        }
        // Overlapping targets.
        for bad in ["/run", "/run/vsock/x", "/vmm"] {
            let mut e = good.to_vec();
            e.push(entry("/etc/passwd", bad, Access::Read));
            assert!(refused(&e, "/vmm"), "{bad}");
        }
        // A source of the wrong kind, or missing.
        for (source, access) in [
            ("/etc/passwd", Access::Device),
            ("/dev/null", Access::Read),
            ("/etc", Access::Exec),
            ("/etc/passwd", Access::Sockets),
            ("/nonexistent-playpen", Access::Read),
        ] {
            let mut e = good.to_vec();
            e.push(entry(source, "/extra", access));
            assert!(refused(&e, "/vmm"), "{source} {access:?}");
        }
        let mut root = spec(&good);
        root.uid = 0;
        assert!(check(&root, Path::new("/vmm")).is_err());
        let mut root = spec(&good);
        root.gid = 0;
        assert!(check(&root, Path::new("/vmm")).is_err());
    }
}
