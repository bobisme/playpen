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
use std::process::{Command, Stdio};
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
    let busctl = crate::tools::find("PLAYPEN_BUSCTL", "busctl")
        .ok_or("busctl (from systemd), to ask the user manager for a cgroup, is not found")?;
    let out = Command::new(&busctl)
        .args([
            "--user",
            "get-property",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "Version",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", busctl.display()))?;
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
    let busctl = crate::tools::find("PLAYPEN_BUSCTL", "busctl").ok_or(
        "--profile native needs busctl (from systemd) to ask the user manager for a cgroup; set PLAYPEN_BUSCTL or install it",
    )?;
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let unit = format!("playpen-{pid}-{nanos:09}.scope");
    let out = Command::new(&busctl)
        .args([
            "--user",
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartTransientUnit",
            "ssa(sv)a(sa(sv))",
            &unit,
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
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", busctl.display()))?;
    if !out.status.success() {
        return Err(format!(
            "the user manager gave no cgroup scope for the memory and task limits ({}: {})",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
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

/// Makes the `sup` and `run` groups in `scope`, which holds this process
/// alone, moves this process into `sup`, and sets the ceilings on `run`.
fn configure(
    scope: PathBuf,
    unit: String,
    limits: Limits,
    delegated: bool,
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
    for g in ["sup", "run"] {
        fs::create_dir(scope.join(g))
            .map_err(|e| format!("cannot make the {g} group in {}: {e}", scope.display()))?;
    }
    write(&scope.join("sup/cgroup.procs"), &pid.to_string())?;
    write(&scope.join("cgroup.subtree_control"), "+memory +pids")?;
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
/// child group, and this process is the only one in it: what a system
/// manager's delegation to the caller gives (systemd's `Delegate=yes`, or
/// a test host's root). A login session's scope holds other processes, so
/// there the user manager is asked, as under `native`.
///
/// # Errors
/// As [`setup`].
pub fn setup_observed(limits: Limits) -> Result<RunGroup, String> {
    delegated_own()?.map_or_else(
        || setup(limits),
        |scope| configure(scope, String::new(), limits, true),
    )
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
    let childless = fs::read_dir(&scope)
        .map_err(|e| format!("cannot read {}: {e}", scope.display()))?
        .flatten()
        .all(|e| !e.file_type().is_ok_and(|t| t.is_dir()));
    Ok((alone && childless).then_some(scope))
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
        usage.cleanup = remove(&run).err();
        if self.delegated && usage.cleanup.is_none() {
            // Back to the delegated cgroup, with no group left in it.
            let scope = &self.scope;
            // This process moves out of `sup` first; what it started there
            // may still be ending (pasta, signalled on its way out and not
            // waited for: bn-2e1v, a networked observed run's `sup` was
            // busy), and is ended and waited for as the run group's is.
            usage.cleanup = write(&scope.join("cgroup.subtree_control"), "-memory -pids")
                .and_then(|()| write(&scope.join("cgroup.procs"), &std::process::id().to_string()))
                .and_then(|()| remove(&scope.join("sup")))
                .err();
        }
        usage
    }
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
            return Err(format!("{} did not empty within 5 s", group.display()));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    fs::remove_dir(group).map_err(|e| format!("cannot remove {}: {e}", group.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
