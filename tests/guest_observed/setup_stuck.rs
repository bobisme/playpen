//! bn-3cwg: a program the launcher runs while it sets a run up costs a
//! bounded wait and a refusal that names it, never a launcher that hangs.
//! Each case puts one tool (`newuidmap`, which C's mapping helper runs
//! before the command exists, or `pasta`, which P runs at setup) at a link
//! to this binary that blocks in uninterruptible sleep on a frozen btrfs,
//! where `SIGKILL` cannot end it.

use super::*;
use std::fmt::Write as _;

/// Where the cases put their tool: a link to this binary, which runs as
/// [`stuck_tool`] when called from here.
const DIR: &str = "/run/setup-hang";

/// How long a case waits for the launcher before it says it hung.
const HUNG: Duration = Duration::from_secs(150);

/// How long the launcher may take to refuse: the tool's bound and a
/// bounded reap, with room for a loaded guest.
const REFUSED_WITHIN: Duration = Duration::from_secs(30);

const FIFREEZE: libc::c_ulong = 0xC004_5877;
const FITHAW: libc::c_ulong = 0xC004_5878;

/// Returns only when `argv[0]` is not under [`DIR`].
pub fn modes() {
    let argv0 = std::env::args().next().unwrap_or_default();
    if Path::new(&argv0).parent() == Some(Path::new(DIR)) {
        stuck_tool();
    }
}

/// Opens a file on the frozen filesystem `DIR/frozen` names, which blocks
/// in uninterruptible sleep until the case thaws it; then exits 1.
fn stuck_tool() -> ! {
    let at = std::fs::read_to_string(Path::new(DIR).join("frozen")).unwrap_or_default();
    let name = Path::new(&std::env::args().next().unwrap_or_default())
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let _ =
        std::fs::File::create(Path::new(at.trim()).join(format!("{name}-{}", std::process::id())));
    std::process::exit(1);
}

struct Frozen {
    dir: Option<std::fs::File>,
}

impl Frozen {
    fn new(at: &Path) -> Self {
        let dir = std::fs::File::open(at).expect("open the mount");
        // SAFETY: an ioctl on a live descriptor with an int argument.
        let r = unsafe { libc::ioctl(dir.as_raw_fd(), FIFREEZE, 0) };
        assert_eq!(
            r,
            0,
            "FIFREEZE {}: {}",
            at.display(),
            io::Error::last_os_error()
        );
        Self { dir: Some(dir) }
    }

    fn thaw(&mut self) {
        if let Some(dir) = self.dir.take() {
            // SAFETY: as above.
            let r = unsafe { libc::ioctl(dir.as_raw_fd(), FITHAW, 0) };
            assert_eq!(r, 0, "FITHAW: {}", io::Error::last_os_error());
        }
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        self.thaw();
    }
}

/// What [`stuck_run`] saw.
struct StuckRun {
    code: Option<i32>,
    stderr: String,
    stdout: String,
    /// The stuck tool's processes when the launcher had exited.
    stuck: Vec<String>,
    took: Duration,
}

/// Runs `playpen run --profile PROFILE ARGS -- HELPER --up 1` as the
/// operator, with `tool` (its `PLAYPEN_*` variable `var`) a link that
/// blocks on a frozen btrfs; thaws once the launcher has exited (or after
/// [`HUNG`], when it says what each process waits on and fails).
fn stuck_run(name: &str, profile: &str, (var, tool): (&str, &str), args: &[&str]) -> StuckRun {
    let at = guest_btrfs(name);
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    std::fs::create_dir_all(DIR).expect("mkdir");
    let link = Path::new(DIR).join(tool);
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(HELPER, &link).expect("link the tool");
    write(&format!("{DIR}/frozen"), &at.display().to_string());
    let dir = PathBuf::from(format!("/run/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let out = dir.join("stdout");
    let err = dir.join("stderr");
    let mut frozen = Frozen::new(&at);
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["run", "--profile", profile])
        .args(args)
        .args(["--", HELPER, "--up", "1"])
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
        .env(var, &link)
        .current_dir("/tmp")
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(&out).expect("stdout"))
        .stderr(std::fs::File::create(&err).expect("stderr"));
    // SAFETY: pre_exec changes credentials before exec.
    unsafe {
        cmd.pre_exec(|| become_user(OPERATOR, OPERATOR));
    }
    let start = Instant::now();
    let mut c = cmd.spawn().expect("spawn playpen");
    let code = exited_within(&mut c, HUNG);
    let elapsed = start.elapsed();
    let argv0 = link.to_str().expect("path");
    let stuck = running(argv0);
    let stderr = std::fs::read_to_string(&err).unwrap_or_default();
    let stdout = std::fs::read_to_string(&out).unwrap_or_default();
    show(&format!(
        "{name}: playpen {} {} ms after the launch; {tool} left: {stuck:?}; stderr:\n{stderr}",
        code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
        elapsed.as_millis()
    ));
    if code.is_none() {
        show(&format!("{name}: what each process waits on:\n{}", waits()));
        frozen.thaw();
        let _ = c.kill();
        let _ = c.wait();
        panic!(
            "{name}: playpen did not exit within {HUNG:?} while {tool} was in uninterruptible sleep"
        );
    }
    frozen.thaw();
    let end = Instant::now() + Duration::from_secs(10);
    while !running(argv0).is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    StuckRun {
        code,
        stderr,
        stdout,
        stuck,
        took: elapsed,
    }
}

/// The checks both cases make: a refusal within [`REFUSED_WITHIN`], the
/// command never started, and `what` named with the tool in D.
fn refused_and_named(name: &str, r: &StuckRun, what: &str) {
    assert!(r.took < REFUSED_WITHIN, "{name}: took {:?}", r.took);
    assert!(r.code.is_some_and(|c| c != 0), "{name}: exit {:?}", r.code);
    assert!(
        !r.stdout.contains("up"),
        "{name}: the command ran: {:?}",
        r.stdout
    );
    assert_eq!(
        r.stuck.len(),
        1,
        "{name}: not one tool left in D: {:?}",
        r.stuck
    );
    assert!(r.stuck[0].ends_with("(D)"), "{name}: {:?}", r.stuck);
    assert!(
        r.stderr.contains(what),
        "{name}: {what:?} not on stderr: {}",
        r.stderr
    );
    assert!(
        r.stderr.contains("uninterruptible sleep (state D"),
        "{name}: the tool's state not said: {}",
        r.stderr
    );
}

/// `newuidmap` in D: C's mapping helper runs it before the command
/// exists; at b7bfac96 C waited for the helper's result without a bound.
pub fn mapper_case() {
    let r = stuck_run(
        "mapstuck",
        "native",
        ("PLAYPEN_NEWUIDMAP", "newuidmap"),
        // The guest has no systemd user manager to delegate a cgroup.
        &["--no-network", "--without-limits"],
    );
    refused_and_named("mapstuck", &r, &format!("{DIR}/newuidmap"));
}

/// `pasta` in D: P runs it at setup; at b7bfac96 P read its standard
/// error to its end without a bound.
pub fn pasta_case() {
    net_up();
    let r = stuck_run(
        "pastastuck",
        "default",
        ("PLAYPEN_PASTA", "pasta"),
        &["--allow", "192.0.2.1:443/tcp"],
    );
    refused_and_named("pastastuck", &r, &format!("{DIR}/pasta"));
}

/// Review th-yo7ojv of cr-cicu15: a native launch removes what a killed
/// run left, through `playpen cleanup` in a process group of its own, and
/// stops it after 5 s with its group. Here the cleanup's `newuidmap` takes
/// 2 s and its `newgidmap` then blocks in D, so the launch's kill comes
/// before the tool's own 5 s bound, and `SIGKILL` does not end it: the
/// launch goes on, and names the tool with its PID and state.
pub fn cleanup_mapper_case() {
    let name = "cleanstuck";
    let at = guest_btrfs(name);
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    std::fs::create_dir_all(DIR).expect("mkdir");
    let link = Path::new(DIR).join("newgidmap");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(HELPER, &link).expect("link the tool");
    write(&format!("{DIR}/frozen"), &at.display().to_string());
    let base = PathBuf::from(format!("/run/{name}"));
    make_dir(&base, OPERATOR, 0o755);
    let slow = base.join("slow-newuidmap");
    write(
        slow.to_str().expect("path"),
        &format!("#!/bin/sh\nsleep 2\nexec {OBS}/bin/newuidmap \"$@\"\n"),
    );
    std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let cache = base.join("cache");
    make_dir(&cache, OPERATOR, 0o755);
    let dead = dead_run(&cache);
    // The launch: the command runs as the caller, so the launch maps
    // nothing itself; only the cleanup runs the tools.
    let out = base.join("stdout");
    let err = base.join("stderr");
    let mut frozen = Frozen::new(&at);
    let mut cmd = Command::new(PLAYPEN);
    cmd.args([
        "run",
        "--profile",
        "native",
        "--identity",
        "caller",
        "--no-network",
        "--without-limits",
        "--",
        HELPER,
        "--up",
        "1",
    ])
    .stdout(std::fs::File::create(&out).expect("stdout"))
    .stderr(std::fs::File::create(&err).expect("stderr"));
    // After as_operator, which clears the environment.
    as_operator(&mut cmd, &cache);
    cmd.env("PLAYPEN_NEWUIDMAP", &slow)
        .env("PLAYPEN_NEWGIDMAP", &link);
    let start = Instant::now();
    let mut c = cmd.spawn().expect("spawn playpen");
    let code = exited_within(&mut c, HUNG);
    let took = start.elapsed();
    let argv0 = link.to_str().expect("path");
    let stuck = running(argv0);
    let stderr = std::fs::read_to_string(&err).unwrap_or_default();
    show(&format!(
        "{name}: playpen {} {} ms after the launch; newgidmap left: {stuck:?}; stderr:\n{stderr}",
        code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
        took.as_millis()
    ));
    if code.is_none() {
        show(&format!("{name}: what each process waits on:\n{}", waits()));
        frozen.thaw();
        let _ = c.kill();
        let _ = c.wait();
        panic!("{name}: playpen did not exit within {HUNG:?}");
    }
    frozen.thaw();
    let gone = Instant::now() + Duration::from_secs(10);
    while !running(argv0).is_empty() && Instant::now() < gone {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(code, Some(0), "{name}: {stderr}");
    assert!(
        dead.join("tree").exists(),
        "{name}: the dead run went although its removal stalled"
    );
    assert!(took < REFUSED_WITHIN, "{name}: took {took:?}");
    assert_eq!(stuck.len(), 1, "{name}: not one tool left: {stuck:?}");
    assert!(stuck[0].ends_with("(D)"), "{name}: {stuck:?}");
    let pid = stuck[0].split(' ').next().unwrap_or_default();
    assert!(
        stderr.contains("stopped removing what killed runs left after 5 s (it was left running: ")
            && stderr.contains(&format!("in its process group, PID {pid} "))
            && stderr.contains("uninterruptible sleep (state D"),
        "{name}: the cleanup's newgidmap {pid} not named in D: {stderr}"
    );
}

/// `cmd` as the operator, with `cache` as its cache and nothing else of
/// this case's environment.
fn as_operator(cmd: &mut Command, cache: &Path) {
    cmd.env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("XDG_CACHE_HOME", cache)
        .current_dir("/tmp")
        .stdin(Stdio::null());
    // SAFETY: pre_exec changes credentials before exec.
    unsafe {
        cmd.pre_exec(|| become_user(OPERATOR, OPERATOR));
    }
}

/// The operator's first subordinate ID, which owns a native run's copy.
const SUBORDINATE: u32 = 165_535;

/// What a killed `--workspace-copy` run leaves in `cache`, made directly
/// (this guest's kernel has no overlayfs, so no copy run can start here):
/// a `run-PID-STAMP` directory of the operator's, with a `lock` no one
/// holds and a `tree` owned by the subordinate ID, as `reap::dead` reads
/// a dead run. Returns that directory.
fn dead_run(cache: &Path) -> PathBuf {
    let runs = cache.join("playpen/runs");
    make_dir(&cache.join("playpen"), OPERATOR, 0o700);
    make_dir(&runs, OPERATOR, 0o700);
    // No process has this PID: the run's launcher is gone.
    let run = runs.join("run-4000000-1");
    make_dir(&run, OPERATOR, 0o700);
    let lock = run.join("lock");
    write(lock.to_str().expect("path"), "");
    std::os::unix::fs::chown(&lock, Some(OPERATOR), Some(OPERATOR)).expect("chown");
    let tree = run.join("tree");
    make_dir(&tree, SUBORDINATE, 0o755);
    let f = tree.join("f");
    write(f.to_str().expect("path"), "x");
    std::os::unix::fs::chown(&f, Some(SUBORDINATE), Some(SUBORDINATE)).expect("chown");
    run
}

/// Waits up to `limit` for `c`: its exit code, or `None` if it was still
/// running then.
pub fn exited_within(c: &mut Child, limit: Duration) -> Option<i32> {
    let end = Instant::now() + limit;
    loop {
        if let Some(st) = c.try_wait().expect("try_wait") {
            return Some(st.code().unwrap_or(-1));
        }
        if Instant::now() > end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The PIDs, with their state, of the processes whose `argv[0]` is `argv0`.
fn running(argv0: &str) -> Vec<String> {
    std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse::<u32>().ok()?;
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            cmd.split(|&b| b == 0)
                .next()
                .is_some_and(|a| a == argv0.as_bytes())
                .then(|| format!("{pid} ({})", state(pid)))
        })
        .collect()
}

/// For a launcher that hung: each user thread's PID, parent, name, state,
/// wait channel and kernel stack, so the failure says which wait it was.
pub fn waits() -> String {
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let mut out = String::new();
    for e in std::fs::read_dir("/proc").expect("/proc").flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let stat = read(&format!("/proc/{pid}/stat"));
        let parent = stat
            .rsplit(')')
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("?")
            .to_owned();
        if parent == "2" || pid == 2 || read(&format!("/proc/{pid}/cmdline")).is_empty() {
            continue;
        }
        let cmd: Vec<String> = read(&format!("/proc/{pid}/cmdline"))
            .split('\0')
            .take(3)
            .map(str::to_owned)
            .collect();
        for t in std::fs::read_dir(format!("/proc/{pid}/task"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let base = format!("/proc/{pid}/task/{}", t.file_name().to_string_lossy());
            let tstat = read(&format!("{base}/stat"));
            let st = tstat
                .rsplit(')')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .next()
                .unwrap_or("?")
                .to_owned();
            let _ = writeln!(
                out,
                "pid {pid} tid {} ppid {parent} comm {} state {st} wchan {} cmd {cmd:?}\n  stack: {}",
                t.file_name().to_string_lossy(),
                read(&format!("{base}/comm")).trim(),
                read(&format!("{base}/wchan")).trim(),
                read(&format!("{base}/stack"))
                    .lines()
                    .take(10)
                    .collect::<Vec<_>>()
                    .join(" | ")
            );
        }
    }
    out
}
