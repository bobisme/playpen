//! Memory and task ceilings for `--profile native` (docs/sandbox-plan.md
//! 7.5, bn-3pl), from a cgroup the user's systemd manager delegates.
//!
//! P asks the user manager for a transient scope holding itself, with
//! `Delegate=yes`: one `StartTransientUnit` call through `busctl --user`
//! (an external tool, as `nft` and `pasta` are, rather than a D-Bus client
//! in playpen; the prototype measured the move at about 50 ms). A scope
//! of its own is needed: the same steps from the caller's terminal scope
//! fail with `EBUSY`, as other processes share that group.
//!
//! In the scope P makes two groups, as a group with processes cannot also
//! hand controllers to child groups: `sup`, where P and what it starts
//! itself (the witness, the pass broker) run, and `run`, where C puts
//! itself first thing and so every process of the sandbox runs. `run` gets
//! `memory.max`, `memory.swap.max` 0 and `pids.max`. At the memory
//! ceiling the kernel kills a process of the group, normally the one using
//! the most, not the whole group: so the run ends as usual and P reads why
//! (`memory.oom.group` was tried, and also killed C, S and I, which left P
//! no exit status to report).
//! After the run P reads `memory.events`, `memory.peak`, `pids.peak` and
//! `pids.events`, kills what is left with `cgroup.kill` and removes
//! `run`; the scope ends with P, which the user manager then collects.
//!
//! The ceilings bound the command, not the caller: the caller's own
//! session could raise them. Without a user manager to ask, or without the
//! memory and pids controllers delegated, the native profile is refused,
//! not run without them.

use std::fs;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The controllers the native profile needs.
pub const REQUIRED: [&str; 2] = ["memory", "pids"];

/// Default `--memory-max`: 8 GiB. The bones test suite, the profile's
/// acceptance run, peaked at about 1.2 GB besides its tmpfs.
pub const DEFAULT_MEMORY_MAX: u64 = 8 << 30;
/// Default `--tasks-max`. The bones suite peaked at 344 tasks.
pub const DEFAULT_TASKS_MAX: u64 = 4096;

/// The ceilings of one run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// `memory.max`, bytes.
    pub memory_max: u64,
    /// `pids.max`, tasks (processes and threads).
    pub tasks_max: u64,
}

/// What the run's group recorded, read after the run; in the report as
/// `resources`.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Usage {
    /// The controllers the scope had delegated.
    pub controllers: Vec<String>,
    /// The ceilings set.
    pub memory_max: u64,
    /// As set.
    pub tasks_max: u64,
    /// `memory.peak`, bytes.
    pub memory_peak: Option<u64>,
    /// `pids.peak`.
    pub tasks_peak: Option<u64>,
    /// `oom_kill` in `memory.events`: processes of the run the kernel
    /// killed for memory, whether at the run's ceiling or because the whole
    /// host ran short.
    pub oom_kills: Option<u64>,
    /// `oom` in `memory.events`: times the run reached its own memory
    /// ceiling and the kernel had to free memory by killing. A host-wide
    /// shortage does not count here (review cr-1bqx8p).
    pub ceiling_ooms: Option<u64>,
    /// `max` in `pids.events`: task creations refused at the ceiling.
    pub tasks_refused: Option<u64>,
    /// Why the group could not be removed, if it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cleanup: Option<String>,
}

impl Usage {
    /// `memory_max` as written for people (`256M`, `8G`).
    #[must_use]
    pub fn memory_text(&self) -> String {
        human(self.memory_max)
    }

    /// The line saying the run's cgroup was not removed, when it was not
    /// (review cr-1bqx8p: every outcome says so, and a run that otherwise
    /// succeeded exits 1).
    #[must_use]
    pub fn not_closed(&self) -> Option<String> {
        self.cleanup
            .as_ref()
            .map(|c| format!("the run's cgroup was not closed: {c}"))
    }

    /// The line saying the kernel killed processes of the command for
    /// memory, when it did. It names the ceiling only when the run's own
    /// `oom` count says the ceiling was reached, and then states the two
    /// counts side by side, as they cannot tie one kill to one cause;
    /// `oom_kill` alone also counts kills for a shortage outside the run,
    /// on the host or in a group above it (review cr-1bqx8p).
    #[must_use]
    pub fn out_of_memory(&self) -> Option<String> {
        let n = self.oom_kills.filter(|n| *n > 0)?;
        let ceiling = human(self.memory_max);
        Some(match self.ceiling_ooms {
            Some(c) if c > 0 => format!(
                "the command ran out of memory: it reached its ceiling of {ceiling} (--memory-max) {c} time(s), and the kernel killed {n} of its processes for memory"
            ),
            Some(_) => format!(
                "the kernel killed {n} of the command's processes for memory, though the command never reached its own ceiling of {ceiling} (--memory-max): the shortage was outside the run, on the host or in a group above it such as your session"
            ),
            None => format!(
                "the kernel killed {n} of the command's processes for memory; whether the command was at its own ceiling of {ceiling} (--memory-max) could not be read"
            ),
        })
    }
}

/// Bytes as a power-of-1024 size where it is one exactly.
#[must_use]
pub fn human(bytes: u64) -> String {
    for (shift, unit) in [(40, "T"), (30, "G"), (20, "M"), (10, "K")] {
        if bytes >= 1 << shift && bytes.is_multiple_of(1 << shift) {
            return format!("{}{unit}", bytes >> shift);
        }
    }
    format!("{bytes} bytes")
}

/// The run's group, made by [`setup`].
#[derive(Debug)]
pub struct RunGroup {
    /// The scope's directory under `/sys/fs/cgroup`.
    pub scope: PathBuf,
    /// The unit's name.
    pub unit: String,
    /// The delegated controllers.
    pub controllers: Vec<String>,
    /// The ceilings set.
    pub limits: Limits,
    /// `run/cgroup.procs`, open for writing: C writes `0` to it to join
    /// ([`join`]). Opened by P, so the write is checked against P's
    /// credentials.
    pub procs: OwnedFd,
    /// Whether the scope is a delegated cgroup this process held before
    /// the run ([`setup_observed`]), which [`RunGroup::finish`] leaves as
    /// it found it, rather than the user manager's transient scope.
    pub delegated: bool,
}

/// Parses a size: a number of bytes, or with a `K`, `M`, `G` or `T`
/// suffix (powers of 1024).
///
/// # Errors
/// On anything else, or zero.
pub fn parse_size(text: &str) -> Result<u64, String> {
    let t = text.trim();
    let (digits, shift) = match t.chars().last() {
        Some('K' | 'k') => (&t[..t.len() - 1], 10),
        Some('M' | 'm') => (&t[..t.len() - 1], 20),
        Some('G' | 'g') => (&t[..t.len() - 1], 30),
        Some('T' | 't') => (&t[..t.len() - 1], 40),
        _ => (t, 0),
    };
    let n: u64 = digits.parse().map_err(|_| {
        format!("{text:?} is not a size: give bytes, or a number with K, M, G or T")
    })?;
    let bytes = n
        .checked_mul(1u64 << shift)
        .ok_or_else(|| format!("{text:?} is too large"))?;
    if bytes == 0 {
        return Err("a size of zero would leave the command nothing".into());
    }
    Ok(bytes)
}

/// Whether the caller's user manager can give the native profile its ceilings.
///
/// Checked without starting a unit: `busctl` is there, the manager answers
/// a query for its version on the user bus (review cr-18ns08: a set but
/// stale bus address is not a manager), and its own cgroup has the memory
/// and pids controllers to delegate (bn-pej). The scope a run asks for is
/// checked again then.
///
/// # Errors
/// What is missing.
pub fn manager() -> Result<String, String> {
    bus()?;
    let busctl = crate::tools::find("PLAYPEN_BUSCTL", "busctl")?
        .ok_or("busctl (from systemd), to ask the user manager for a cgroup, is not found")?;
    let mut cmd = crate::sandbox::ToolCommand::new(&busctl);
    cmd.args([
        "--user",
        &busctl_timeout(),
        "get-property",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "Version",
    ]);
    let out = crate::sandbox::run_tool(&cmd, crate::sandbox::tool_wait::BUSCTL)
        .map_err(|e| format!("{} {e}", busctl.display()))?;
    if !out.status.success() {
        return Err(format!(
            "the user manager does not answer on the user bus ({}: {})",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let uid = nix::unistd::getuid().as_raw();
    let at =
        format!("/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers");
    let text = fs::read_to_string(&at)
        .map_err(|e| format!("your user manager's cgroup is not found ({at}: {e})"))?;
    delegates(&text)
}

/// busctl's own limit on its D-Bus call, under the runner's bound.
fn busctl_timeout() -> String {
    format!(
        "--timeout={}",
        crate::sandbox::tool_wait::BUSCTL_CALL.as_secs()
    )
}

/// Whether a `cgroup.controllers` text has the controllers the ceilings need.
fn delegates(text: &str) -> Result<String, String> {
    let have: Vec<&str> = text.split_whitespace().collect();
    let missing: Vec<&str> = REQUIRED
        .iter()
        .filter(|c| !have.contains(c))
        .copied()
        .collect();
    if missing.is_empty() {
        Ok(format!(
            "the user manager can delegate [{}]",
            have.join(" ")
        ))
    } else {
        Err(format!(
            "the user manager has the controllers [{}], without {}: the memory and task limits cannot be set",
            have.join(" "),
            missing.join(" and ")
        ))
    }
}

/// Where a user manager can be reached, or why none can.
fn bus() -> Result<(), String> {
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some() {
        return Ok(());
    }
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(dir) if Path::new(&dir).join("bus").exists() => Ok(()),
        _ => Err(
            "--profile native needs a systemd user manager to delegate a cgroup for its memory and task limits, and there is none to ask: neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR/bus is there (run it from a login session, or with systemd's user instance running)"
                .into(),
        ),
    }
}

/// This process's cgroup v2 path, from `/proc/self/cgroup`.
fn own_cgroup() -> Result<String, String> {
    let text = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("cannot read /proc/self/cgroup: {e}"))?;
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
        .ok_or_else(|| "this system has no cgroup v2 hierarchy".to_owned())
}

fn write(path: &Path, value: &str) -> Result<(), String> {
    fs::write(path, value).map_err(|e| format!("cannot write {value:?} to {}: {e}", path.display()))
}

/// Writes `value` to a control file and checks it reads back `expect`.
fn set(path: &Path, value: &str, expect: &str) -> Result<(), String> {
    write(path, value)?;
    let read = fs::read_to_string(path)
        .map_err(|e| format!("cannot read back {}: {e}", path.display()))?;
    if read.trim() == expect {
        Ok(())
    } else {
        Err(format!(
            "{} reads {:?} after playpen wrote {value:?}, not {expect:?}",
            path.display(),
            read.trim()
        ))
    }
}

/// Why the run cannot be kept out of swap: the run group has no
/// `memory.swap.max` (swap accounting off). Refused whether or not swap is
/// on now, as swap turned on during the run would have no ceiling (review
/// cr-1bqx8p).
fn no_swap_control(file: bool) -> Option<String> {
    (!file).then(|| {
        "--profile native cannot keep the command out of swap: this kernel gives the run's cgroup no memory.swap.max (swap accounting is off, as with swapaccount=0), so swap on now or later would have no ceiling; turn swap accounting on, or pass --without-limits to run without ceilings".to_owned()
    })
}

/// Gives the run group its ceilings, each read back so the command never
/// starts with one the kernel did not take (review cr-1bqx8p).
fn ceilings(run: &Path, limits: Limits) -> Result<(), String> {
    // memory.max holds whole pages.
    let page = nix::unistd::sysconf(nix::unistd::SysconfVar::PAGE_SIZE)
        .ok()
        .flatten()
        .and_then(|p| u64::try_from(p).ok())
        .unwrap_or(4096);
    let memory = limits.memory_max / page * page;
    if memory == 0 {
        return Err(format!(
            "--memory-max {} is less than one page of memory ({page} bytes)",
            limits.memory_max
        ));
    }
    set(
        &run.join("memory.max"),
        &limits.memory_max.to_string(),
        &memory.to_string(),
    )?;
    if let Some(why) = no_swap_control(run.join("memory.swap.max").exists()) {
        return Err(why);
    }
    set(&run.join("memory.swap.max"), "0", "0")?;
    set(
        &run.join("pids.max"),
        &limits.tasks_max.to_string(),
        &limits.tasks_max.to_string(),
    )?;
    Ok(())
}

/// Asks the user manager for a scope holding this process, moves it into
/// a `sup` group there, and makes the `run` group with `limits`.
///
/// # Errors
/// When there is no user manager, it gives no scope, the scope lacks a
/// required controller, or a step in the scope fails. The caller must not
/// run the command.
pub fn setup(limits: Limits) -> Result<RunGroup, String> {
    bus()?;
    let busctl = crate::tools::find("PLAYPEN_BUSCTL", "busctl")
        .map_err(|e| format!("--profile native {e}"))?
        .ok_or(
        "--profile native needs busctl (from systemd) to ask the user manager for a cgroup; set PLAYPEN_BUSCTL or install it",
    )?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let unit = format!("playpen-{pid}-{nanos:09}.scope");
    start_scope(&busctl, &unit, pid)?;
    // The manager moves this process once the job runs.
    let deadline = Instant::now() + Duration::from_secs(5);
    let path = loop {
        let path = own_cgroup()?;
        if path.ends_with(&format!("/{unit}")) {
            break path;
        }
        if Instant::now() > deadline {
            return Err(format!(
                "the user manager did not move playpen into {unit} within 5 s"
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let scope = PathBuf::from(format!("/sys/fs/cgroup{path}"));
    configure(scope, unit, limits, false)
}

/// Asks the user manager, through `busctl`, for the transient scope `unit`
/// holding `pid`, delegated; within [`crate::sandbox::tool_wait::BUSCTL`]
/// (bn-3cwg).
fn start_scope(busctl: &Path, unit: &str, pid: u32) -> Result<(), String> {
    let mut cmd = crate::sandbox::ToolCommand::new(busctl);
    cmd.args([
        "--user",
        &busctl_timeout(),
        "call",
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartTransientUnit",
        "ssa(sv)a(sa(sv))",
        unit,
        "fail",
        "2",
        "PIDs",
        "au",
        "1",
        &pid.to_string(),
        "Delegate",
        "b",
        "true",
        "0",
    ]);
    // Bounded from its start (bn-3cwg, bn-1nil): a busctl that does not
    // answer, or whose start stalls, costs at most `tool_wait::BUSCTL` and
    // is named.
    let out = crate::sandbox::run_tool(&cmd, crate::sandbox::tool_wait::BUSCTL).map_err(|e| {
        format!(
            "the user manager gave no cgroup scope for the memory and task limits: {} {e}",
            busctl.display()
        )
    })?;
    if !out.status.success() {
        return Err(format!(
            "the user manager gave no cgroup scope for the memory and task limits ({}: {})",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Makes the `sup` and `run` groups in `scope`, which holds this process
/// alone, moves this process into `sup`, and sets the ceilings on `run`.
/// With `vacated`, this process has been in `sup` since its start
/// ([`vacate_delegated`]), and only `run` is made.
fn configure(
    scope: PathBuf,
    unit: String,
    limits: Limits,
    delegated: bool,
) -> Result<RunGroup, String> {
    configure_from(scope, unit, limits, delegated, false)
}

fn configure_from(
    scope: PathBuf,
    unit: String,
    limits: Limits,
    delegated: bool,
    vacated: bool,
) -> Result<RunGroup, String> {
    let pid = std::process::id();
    let controllers: Vec<String> = fs::read_to_string(scope.join("cgroup.controllers"))
        .map_err(|e| format!("cannot read the scope's controllers: {e}"))?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let missing: Vec<&str> = REQUIRED
        .iter()
        .filter(|c| !controllers.iter().any(|d| d == *c))
        .copied()
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "the user manager delegates the controllers [{}], without {}: the memory and task limits of --profile native cannot be set",
            controllers.join(" "),
            missing.join(" and ")
        ));
    }
    let groups: &[&str] = if vacated { &["run"] } else { &["sup", "run"] };
    for g in groups {
        fs::create_dir(scope.join(g))
            .map_err(|e| format!("cannot make the {g} group in {}: {e}", scope.display()))?;
    }
    // Who made the run's group, so that a next launch can remove one this
    // launcher could not close (bn-1wqu, [`delegated_own`]), as for `sup`.
    if delegated && let Ok(me) = crate::slots::Launcher::me() {
        let _ = set_mark(&scope.join("run"), &me.mark());
    }
    if !vacated {
        write(&scope.join("sup/cgroup.procs"), &pid.to_string())?;
    }
    // No task may be in the scope itself (the no-internal-process rule).
    // One that has exited still is until it has last been switched out,
    // after its parent has reaped it or its thread has been joined
    // (bn-33b5: EBUSY here at random, after the launcher's own /proc
    // readers and cleanup process in a delegated cgroup), which is why an
    // observed-native launcher leaves the scope before it starts any.
    write(&scope.join("cgroup.subtree_control"), "+memory +pids")
        .map_err(|e| format!("{e}; {}", in_scope(&scope)))?;
    let run = scope.join("run");
    ceilings(&run, limits)?;
    let procs = fs::OpenOptions::new()
        .write(true)
        .open(run.join("cgroup.procs"))
        .map_err(|e| format!("cannot open the run group's cgroup.procs: {e}"))?;
    Ok(RunGroup {
        scope,
        unit,
        controllers,
        limits,
        procs: procs.into(),
        delegated,
    })
}

/// Under `--profile observed-native` (bn-1szh): the run's group, in a
/// delegated cgroup this process holds alone, or else from the manager.
///
/// Either way the launcher makes and configures the group from outside
/// the run, and passes its `cgroup.freeze` and `cgroup.kill` to the
/// observer service; [`setup`] asks the user manager.
///
/// The delegated cgroup is this process's own, when its directory,
/// `cgroup.procs` and `cgroup.subtree_control` are the caller's, it has no
/// child group (an empty `sup` a killed launcher left is removed first),
/// no controller on, and this process is the only one in it: what a system
/// manager's delegation to the caller gives (systemd's `Delegate=yes`, or
/// a test host's root). A login session's scope holds other processes, so
/// there the user manager is asked, as under `native`.
///
/// # Errors
/// As [`setup`].
pub fn setup_observed(limits: Limits) -> Result<RunGroup, String> {
    let vacated = vacated_scope().clone();
    if let Some(scope) = vacated {
        // Its `sup` has held this process since it started, so nothing of
        // this process's has ever been in the scope itself; another
        // process there is not playpen's.
        let others = listed(&scope, "cgroup.procs");
        if !others.is_empty() {
            return Err(format!(
                "{} holds processes other than playpen's ({}): the delegated cgroup must hold playpen alone",
                scope.display(),
                others.join(" ")
            ));
        }
        let group = configure_from(scope, String::new(), limits, true, true)?;
        // The run's group puts this process back when it finishes.
        vacated_scope().take();
        return Ok(group);
    }
    delegated_own()?.map_or_else(
        || setup(limits),
        |scope| configure(scope, String::new(), limits, true),
    )
}

/// The delegated cgroup an observed-native launcher left for its `sup`
/// group at its start ([`vacate_delegated`]), until [`setup_observed`]
/// configures it or [`put_back_vacated`] returns this process to it.
fn vacated_scope() -> std::sync::MutexGuard<'static, Option<PathBuf>> {
    static VACATED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
    VACATED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Under `--profile observed-native`: this process moves into a `sup`
/// group of its delegated cgroup before it starts anything.
///
/// First, while this process is single-threaded and has started no
/// process: when its cgroup is delegated to the caller and holds it alone
/// ([`setup_observed`]), it makes the `sup` group there and moves into
/// it, so that every thread and process it starts before the run's group
/// is set up is in `sup`. A task that has exited counts in its cgroup until it has last been
/// switched out, which can be after its parent reaped it or its thread
/// was joined; one left in the delegated cgroup itself made enabling the
/// run's controllers there fail with EBUSY (bn-33b5). When it cannot,
/// nothing is changed and the run's setup decides as before.
pub fn vacate_delegated() {
    let Ok(Some(scope)) = delegated_own() else {
        return;
    };
    let sup = scope.join("sup");
    if fs::create_dir(&sup).is_err() {
        return;
    }
    // Who made it, so that a next launch can tell a `sup` this launcher
    // leaves if it is killed before its run's setup from one it did not
    // make ([`delegated_own`]). Without the mark, as on a kernel whose
    // cgroups hold no user xattrs, such a `sup` is kept, and the next
    // launch asks the user manager.
    if let Ok(me) = crate::slots::Launcher::me() {
        let _ = set_mark(&sup, &me.mark());
    }
    if write(&sup.join("cgroup.procs"), &std::process::id().to_string()).is_err() {
        let _ = fs::remove_dir(&sup);
        return;
    }
    *vacated_scope() = Some(scope);
}

/// Puts back what [`vacate_delegated`] changed, unless the run's group
/// took it over; what could not be put back, if anything.
///
/// After a launch whose run's group was never set up (refused before it,
/// or its setup failed): this process back in its delegated cgroup and the groups it made there
/// removed, each waited for until empty, as a run's group's finish does.
#[must_use]
pub fn put_back_vacated() -> Option<String> {
    let scope = vacated_scope().take()?;
    let mut failed = Vec::new();
    // A setup that failed after it made the run's group or enabled the
    // controllers leaves them.
    if scope.join("run").exists()
        && let Err(e) = remove(&scope.join("run"))
    {
        failed.push(e);
    }
    let control = scope.join("cgroup.subtree_control");
    if fs::read_to_string(&control).is_ok_and(|c| !c.trim().is_empty())
        && let Err(e) = write(&control, "-memory -pids")
    {
        failed.push(e);
    }
    if let Err(e) = write(&scope.join("cgroup.procs"), &std::process::id().to_string())
        .and_then(|()| remove(&scope.join("sup")))
    {
        failed.push(e);
    }
    (!failed.is_empty()).then(|| {
        format!(
            "could not put {} back as it was: {}",
            scope.display(),
            failed.join("; ")
        )
    })
}

/// Whether a `cgroup.subtree_control` that reads `control` has no
/// controller on, read for certain ([`delegated_own`]).
fn no_controller_on(control: Option<&str>) -> bool {
    control.is_some_and(|c| c.trim().is_empty())
}

/// The entries of `cgroup`'s `file` (`cgroup.procs`, `cgroup.threads`).
fn listed(cgroup: &Path, file: &str) -> Vec<String> {
    fs::read_to_string(cgroup.join(file))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// What `scope` itself holds, for a refusal to enable its controllers: a
/// task that has exited and is not yet gone is in neither list, and the
/// message says so (bn-33b5).
fn in_scope(scope: &Path) -> String {
    let (procs, threads) = (
        listed(scope, "cgroup.procs"),
        listed(scope, "cgroup.threads"),
    );
    if procs.is_empty() && threads.is_empty() {
        format!(
            "{} lists no process or thread of its own (one that has exited and is not yet gone is not listed)",
            scope.display()
        )
    } else {
        format!(
            "{} holds processes [{}] and threads [{}] of its own",
            scope.display(),
            procs.join(" "),
            threads.join(" ")
        )
    }
}

/// This process's own cgroup, if it is delegated to the caller and holds
/// this process alone (see [`setup_observed`]).
fn delegated_own() -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::MetadataExt as _;
    let scope = PathBuf::from(format!("/sys/fs/cgroup{}", own_cgroup()?));
    let uid = nix::unistd::getuid().as_raw();
    let ours = |name: &str| fs::symlink_metadata(scope.join(name)).is_ok_and(|m| m.uid() == uid);
    if !(ours("") && ours("cgroup.procs") && ours("cgroup.subtree_control")) {
        return Ok(None);
    }
    let procs = fs::read_to_string(scope.join("cgroup.procs"))
        .map_err(|e| format!("cannot read {}: {e}", scope.display()))?;
    let alone = procs
        .split_whitespace()
        .eq([std::process::id().to_string()]);
    let children: Vec<_> = fs::read_dir(&scope)
        .map_err(|e| format!("cannot read {}: {e}", scope.display()))?
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name())
        .collect();
    // And no controller on for its children: what the setup turns on, the
    // run's finish (or [`put_back_vacated`]) turns off, so it must be
    // only what the setup turned on. Only the root cgroup can hold a
    // process with them on (review cr-2t0n0d); it is then not taken as
    // playpen's own, and the user manager is asked.
    let control = fs::read_to_string(scope.join("cgroup.subtree_control"));
    if !(alone && no_controller_on(control.as_deref().ok())) {
        return Ok(None);
    }
    // A `sup` left by a launcher that was killed between its early move
    // and its run's setup ([`vacate_delegated`]), or a `sup` and a `run`
    // left by one whose run's group did not empty in time (bn-1wqu: a
    // process SIGKILL could not end, [`RunGroup::finish`]): each marked by
    // that launcher, which has ended. One with no such mark, or whose
    // launcher still runs, is kept (review cr-2t0n0d), and the kernel
    // removes a group only if it holds no task and no group.
    //
    // A stale group that cannot be removed still holds a task (one that
    // SIGKILL did not end, in uninterruptible sleep): the launch is
    // refused, naming it, rather than taken elsewhere or into a group that
    // still holds another run's task (review findings 3 and 4 of bn-1wqu).
    let mut childless = true;
    for c in &children {
        let g = scope.join(c);
        if !((c == "sup" || c == "run") && stale(mark_of(&g).as_deref())) {
            childless = false;
            continue;
        }
        if let Err(e) = fs::remove_dir(&g) {
            return Err(format!(
                "{} holds {}, left by an earlier launch that has ended, which could not be removed ({e}){}; this launch does not use it",
                scope.display(),
                g.display(),
                still_in(&g)
            ));
        }
    }
    Ok(childless.then_some(scope))
}

/// The extended attribute in which [`vacate_delegated`] names the
/// launcher that made a `sup` group.
const SUP_MARK: &std::ffi::CStr = c"user.playpen.launcher";

/// Whether a `sup` whose mark reads `mark` was made by a launcher that
/// has ended ([`delegated_own`]).
fn stale(mark: Option<&str>) -> bool {
    mark.and_then(crate::slots::Launcher::from_mark)
        .is_some_and(|l| !l.alive())
}

/// Marks the group `dir` with `text` ([`SUP_MARK`]).
fn set_mark(dir: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    // SAFETY: NUL-terminated path and name, and a buffer of text.len() bytes.
    let r = unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            SUP_MARK.as_ptr(),
            text.as_ptr().cast(),
            text.len(),
            libc::XATTR_CREATE,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(format!(
            "cannot mark {}: {}",
            dir.display(),
            std::io::Error::last_os_error()
        ))
    }
}

/// What the group `dir` is marked with ([`SUP_MARK`]), if anything.
fn mark_of(dir: &Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt as _;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut buf = [0_u8; 64];
    // SAFETY: NUL-terminated path and name, and a buffer of buf.len() bytes.
    let n = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            SUP_MARK.as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    let n = usize::try_from(n).ok()?;
    std::str::from_utf8(buf.get(..n)?).ok().map(str::to_owned)
}

/// Moves the calling process (C) into the run's group through `procs`.
///
/// # Errors
/// When the kernel refuses.
pub fn join(procs: &OwnedFd) -> Result<(), String> {
    let mut f = fs::File::from(
        procs
            .try_clone()
            .map_err(|e| format!("cannot join the run's cgroup: {e}"))?,
    );
    f.write_all(b"0")
        .map_err(|e| format!("cannot join the run's cgroup: {e}"))
}

/// The value of `key` in a flat keyed file such as `memory.events`.
fn keyed(path: &Path, key: &str) -> Option<u64> {
    fs::read_to_string(path).ok()?.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == key).then(|| v.trim().parse().ok())?
    })
}

fn single(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

impl RunGroup {
    /// Reads what the run's group recorded, ends what is left in it and
    /// removes it.
    #[must_use]
    pub fn finish(self) -> Usage {
        let run = self.scope.join("run");
        let mut usage = Usage {
            controllers: self.controllers.clone(),
            memory_max: self.limits.memory_max,
            tasks_max: self.limits.tasks_max,
            memory_peak: single(&run.join("memory.peak")),
            tasks_peak: single(&run.join("pids.peak")),
            oom_kills: keyed(&run.join("memory.events"), "oom_kill"),
            ceiling_ooms: keyed(&run.join("memory.events"), "oom"),
            tasks_refused: keyed(&run.join("pids.events"), "max"),
            cleanup: None,
        };
        drop(self.procs);
        let left = remove(&run).err();
        if self.delegated {
            // Back to the delegated cgroup, with no group left in it but a
            // run's group that did not empty (bn-1wqu: a process SIGKILL
            // could not end): the controllers are turned off all the same
            // (its own subtree enables none, so the kernel allows it),
            // since with them on no process could join the delegated
            // cgroup again, and the next launch removes the group, marked
            // as this launcher's, once it is empty ([`delegated_own`]).
            let scope = &self.scope;
            // This process moves out of `sup` first; what it started there
            // may still be ending (pasta, signalled on its way out and not
            // waited for: bn-2e1v, a networked observed run's `sup` was
            // busy), and is ended and waited for as the run group's is.
            let back = write(&scope.join("cgroup.subtree_control"), "-memory -pids")
                .and_then(|()| write(&scope.join("cgroup.procs"), &std::process::id().to_string()))
                .and_then(|()| remove(&scope.join("sup")))
                .err();
            usage.cleanup = match (left, back) {
                (Some(l), Some(b)) => Some(format!("{l}; {b}")),
                (l, b) => l.or(b),
            };
        } else {
            usage.cleanup = left;
        }
        usage
    }
}

/// What is still in `group` after its kill, for the operator (bn-1wqu):
/// `: it still holds PID N (COMMAND, state D, waiting in WCHAN), ...`
/// and what ends it.
fn still_in(group: &Path) -> String {
    let procs = listed(group, "cgroup.procs");
    if procs.is_empty() {
        return String::new();
    }
    let each: Vec<(String, char)> = procs
        .iter()
        .map(|pid| {
            let read = |f: &str| {
                fs::read_to_string(format!("/proc/{pid}/{f}"))
                    .map_or_else(|_| String::new(), |s| s.trim().to_owned())
            };
            let stat = read("stat");
            let state = stat
                .rsplit_once(") ")
                .and_then(|(_, rest)| rest.chars().next())
                .unwrap_or('?');
            let wchan = read("wchan");
            let waiting = if wchan.is_empty() || wchan == "0" {
                String::new()
            } else {
                format!(", waiting in {wchan}")
            };
            (
                format!("PID {pid} ({}, state {state}{waiting})", read("comm")),
                state,
            )
        })
        .collect();
    still_text(&each)
}

/// [`still_in`]'s text from each process's description and state: what
/// ends a task in uninterruptible sleep only when one is in state D
/// (bn-2u0e).
fn still_text(each: &[(String, char)]) -> String {
    let named: Vec<&str> = each.iter().map(|(d, _)| d.as_str()).collect();
    format!(
        ": it still holds {}; {}the group can be removed once it is empty, and the next observed-native launch in the same delegated cgroup removes it then",
        named.join(", "),
        if each.iter().any(|(_, s)| *s == 'D') {
            "a task in uninterruptible sleep (state D) ends when that wait does; "
        } else {
            ""
        }
    )
}

/// Kills what is left in `group`, waits until it is empty, and removes it.
fn remove(group: &Path) -> Result<(), String> {
    let empty = || keyed(&group.join("cgroup.events"), "populated") == Some(0);
    if !empty() {
        write(&group.join("cgroup.kill"), "1")?;
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !empty() {
        if Instant::now() > deadline {
            return Err(format!(
                "{} did not empty within 5 s of cgroup.kill{}",
                group.display(),
                still_in(group)
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    fs::remove_dir(group).map_err(|e| format!("cannot remove {}: {e}", group.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// bn-3cwg: a busctl that does not answer the scope's call costs
    /// [`crate::sandbox::tool_wait::BUSCTL`], is killed, and is named.
    #[test]
    fn a_busctl_that_does_not_answer_is_killed_at_its_bound_and_named() {
        let dir = std::env::temp_dir().join(format!("bn3cwg-busctl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let busctl = dir.join("busctl");
        crate::sandbox::tests::write_script(&busctl, "exec sleep 600");
        let started = Instant::now();
        let e = start_scope(&busctl, "playpen-test.scope", 1)
            .err()
            .unwrap_or_default();
        let took = started.elapsed();
        let bound = crate::sandbox::tool_wait::BUSCTL;
        assert!(
            took >= bound && took < bound + Duration::from_secs(3),
            "{took:?}"
        );
        assert_eq!(
            e,
            format!(
                "the user manager gave no cgroup scope for the memory and task limits: {} did not finish in time and was killed",
                busctl.display()
            )
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// bn-2u0e: what ends a task in uninterruptible sleep is said only
    /// when one of the processes left is in state D.
    #[test]
    fn what_ends_a_sleeping_task_is_said_only_for_one_in_d() {
        let d = "a task in uninterruptible sleep (state D) ends when that wait does";
        let zombie = still_text(&[("PID 145 (playpen, state Z)".into(), 'Z')]);
        assert!(
            zombie.starts_with(": it still holds PID 145 (playpen, state Z); the group"),
            "{zombie}"
        );
        assert!(!zombie.contains(d), "{zombie}");
        let asleep = still_text(&[
            ("PID 145 (playpen, state Z)".into(), 'Z'),
            ("PID 146 (nft, state D, waiting in fsnotify)".into(), 'D'),
        ]);
        assert!(
            asleep.starts_with(&format!(
                ": it still holds PID 145 (playpen, state Z), PID 146 (nft, state D, waiting in fsnotify); {d}; the group"
            )),
            "{asleep}"
        );
    }

    #[test]
    fn a_cgroup_with_a_controller_on_is_not_taken_as_playpen_s_own() {
        // Review cr-2t0n0d: what a run's finish or the put back turns off
        // must be only what its setup turned on; the root cgroup may hold
        // this process with controllers on.
        assert!(no_controller_on(Some("")));
        assert!(no_controller_on(Some("\n")));
        assert!(!no_controller_on(Some("memory pids\n")));
        assert!(!no_controller_on(Some("cpu")));
        assert!(!no_controller_on(None));
    }

    #[test]
    fn only_a_sup_marked_by_a_launcher_that_ended_is_stale() {
        // Review cr-2t0n0d: a `sup` playpen did not make, or one whose
        // launcher still runs, is not removed.
        assert!(!stale(None));
        assert!(!stale(Some("")));
        assert!(!stale(Some("kept by the operator")));
        assert!(!stale(Some("1 2 3")));
        assert!(!stale(Some("-1 2")));
        let me = crate::slots::Launcher::me().expect("this process");
        assert!(!stale(Some(&me.mark())), "this process runs");
        let (pid, start) = me
            .mark()
            .split_once(' ')
            .map(|(p, s)| (p.to_owned(), s.to_owned()))
            .expect("a mark");
        let later: u64 = start.parse::<u64>().expect("start") + 1;
        assert!(
            stale(Some(&format!("{pid} {later}"))),
            "same ID, another start: ended"
        );
        assert!(
            stale(Some(&format!("{} {start}", u32::MAX))),
            "no such process"
        );
    }

    #[test]
    fn the_ceilings_need_memory_and_pids_from_the_manager() {
        assert!(delegates("cpu memory pids").is_ok());
        let e = delegates("cpu memory").err().unwrap_or_default();
        assert!(e.contains("without pids"), "{e}");
        let e = delegates("").err().unwrap_or_default();
        assert!(e.contains("without memory and pids"), "{e}");
    }

    #[test]
    fn sizes_take_binary_suffixes_and_refuse_nonsense() {
        assert_eq!(parse_size("256M"), Ok(256 << 20));
        assert_eq!(parse_size("8G"), Ok(8 << 30));
        assert_eq!(parse_size("1k"), Ok(1024));
        assert_eq!(parse_size("4096"), Ok(4096));
        assert!(parse_size("0").is_err());
        assert!(parse_size("12X").is_err());
        assert!(parse_size("").is_err());
        assert!(parse_size("99999999999T").is_err());
    }

    #[test]
    fn keyed_files_are_read_by_key() {
        let dir = std::env::temp_dir().join(format!("playpen-cg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let f = dir.join("memory.events");
        fs::write(
            &f,
            "low 0\nhigh 0\nmax 12\noom 1\noom_kill 1\noom_group_kill 1\n",
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(keyed(&f, "oom_kill"), Some(1));
        assert_eq!(keyed(&f, "max"), Some(12));
        assert_eq!(keyed(&f, "oom"), Some(1));
        assert_eq!(keyed(&f, "absent"), None);
        let _ = fs::remove_file(&f);
        let _ = fs::remove_dir(&dir);
    }

    /// A control file that does not read back what was asked refuses the
    /// run; one that does is taken.
    #[test]
    fn a_ceiling_that_does_not_read_back_is_refused() {
        let dir = std::env::temp_dir().join(format!("playpen-cg-set-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        let f = dir.join("memory.max");
        assert_eq!(set(&f, "8192", "8192"), Ok(()));
        let e = set(&f, "5000", "4096").err().unwrap_or_default();
        assert!(
            e.contains("reads \"5000\"") && e.contains("not \"4096\""),
            "{e}"
        );
        let _ = fs::remove_file(&f);
        let _ = fs::remove_dir(&dir);
    }

    /// Swap: closed where the control exists; refused without it, whether
    /// or not swap is on now.
    #[test]
    fn without_a_swap_control_the_run_is_refused() {
        assert_eq!(no_swap_control(true), None);
        let why = no_swap_control(false).unwrap_or_default();
        assert!(why.contains("swap accounting is off"), "{why}");
        assert!(why.contains("now or later"), "{why}");
    }

    /// A kill blames the ceiling only when the run's own `oom` count says
    /// the ceiling was reached; a kill without it was for a shortage
    /// outside the run, on the host or in a group above it.
    #[test]
    fn a_kill_blames_the_ceiling_only_when_the_ceiling_was_reached() {
        let at = |oom_kills, ceiling_ooms| {
            Usage {
                memory_max: 256 << 20,
                oom_kills,
                ceiling_ooms,
                ..Usage::default()
            }
            .out_of_memory()
        };
        let ceiling = at(Some(1), Some(1)).unwrap_or_default();
        assert!(ceiling.contains("reached its ceiling of 256M"), "{ceiling}");
        let outside = at(Some(2), Some(0)).unwrap_or_default();
        assert!(
            outside.contains("the shortage was outside the run"),
            "{outside}"
        );
        assert!(
            outside.contains("never reached its own ceiling"),
            "{outside}"
        );
        assert!(!outside.contains("ran out of memory"), "{outside}");
        let unknown = at(Some(2), None).unwrap_or_default();
        assert!(unknown.contains("could not be read"), "{unknown}");
        assert!(!unknown.contains("ran out of memory"), "{unknown}");
        assert!(!unknown.contains("outside the run"), "{unknown}");
        assert_eq!(at(Some(0), Some(3)), None);
        assert_eq!(at(None, None), None);
    }
}
