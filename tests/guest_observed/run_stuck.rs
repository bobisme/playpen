//! bn-1sbp: a task of the run that `SIGKILL` cannot end (in
//! uninterruptible sleep on a frozen filesystem) holds the run's PID
//! namespace open: its init cannot end until every task in it has. That
//! must cost the operator a bounded wait and a report that names the task,
//! never a launcher that hangs.

use super::*;
use std::io::{Read, Write};

/// How long a case waits for the launcher before it calls it hung.
const HUNG: Duration = Duration::from_secs(120);

/// The modes of this binary the cases here use as a command; returns only
/// when `argv` is none of them.
pub fn modes() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.get(1).map(String::as_str) != Some("--d-write") {
        return;
    }
    // `--d-write PATH self|child`: write to PATH (`-`: stdout), on a frozen
    // filesystem, which blocks in uninterruptible sleep; with `child`, in a
    // child, and exit 0 once the child is in that sleep.
    let path = argv.get(2).cloned().unwrap_or_default();
    // `gate`: write only once a byte has come on stdin (the case freezes
    // the filesystem first).
    if argv.get(4).map(String::as_str) == Some("gate") {
        let mut b = [0_u8; 1];
        let _ = io::stdin().read_exact(&mut b);
    }
    let write = move || {
        let mut f: Box<dyn Write> = if path == "-" {
            Box::new(io::stdout())
        } else {
            Box::new(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap_or_else(|e| panic!("open {path}: {e}")),
            )
        };
        let _ = f.write_all(b"written\n");
        let _ = f.flush();
    };
    if argv.get(3).map(String::as_str) == Some("child") {
        // SAFETY: the helper is single-threaded here; the child writes and
        // exits.
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            write();
            // SAFETY: ends the child without running the parent's handlers.
            unsafe { libc::_exit(0) };
        }
        let end = Instant::now() + Duration::from_secs(10);
        let pid = u32::try_from(pid).expect("fork");
        while super::state(pid) != 'D' && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        eprintln!("d-write: child {pid} in state {}", super::state(pid));
        std::process::exit(0);
    }
    eprintln!("d-write: writing");
    write();
    std::process::exit(0);
}

/// `FIFREEZE`, `FITHAW`: `_IOWR('X', 119, int)`, `_IOWR('X', 120, int)`.
const FIFREEZE: libc::c_ulong = 0xC004_5877;
const FITHAW: libc::c_ulong = 0xC004_5878;

/// A filesystem frozen with `FIFREEZE` until this is dropped (or
/// [`Frozen::thaw`]): a write to it blocks in uninterruptible sleep.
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
        if let Some(dir) = self.dir.take() {
            // SAFETY: as above.
            unsafe { libc::ioctl(dir.as_raw_fd(), FITHAW, 0) };
        }
    }
}

/// Waits up to `limit` for `c`: its exit code, or `None` if it was still
/// running then.
fn exited_within(c: &mut Child, limit: Duration) -> Option<i32> {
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

/// The `--d-write` processes, as `PID (STATE)`.
fn writers() -> Vec<String> {
    std::fs::read_dir("/proc")
        .expect("/proc")
        .flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_str()?.parse::<u32>().ok()?;
            let cmd = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
            let mut args = cmd.split(|&b| b == 0);
            (args.next() == Some(HELPER.as_bytes()) && args.next() == Some(b"--d-write"))
                .then(|| format!("{pid} ({})", super::state(pid)))
        })
        .collect()
}

/// An RFC 3339 time `secs` from now.
fn in_secs(secs: u64) -> String {
    (time::OffsetDateTime::now_utc() + Duration::from_secs(secs))
        .format(&time::format_description::well_known::Rfc3339)
        .expect("RFC 3339")
}

/// What [`stuck_run`] saw.
pub struct StuckRun {
    pub code: Option<i32>,
    pub took: Duration,
    /// The `--d-write` processes when the launcher had exited (or was
    /// given up on).
    pub left: Vec<String>,
    pub stderr: String,
    pub report: serde_json::Value,
    /// After the thaw: the launcher's exit, when it had hung.
    pub after_thaw: Option<i32>,
    /// Under observed-native, what was wrong with the run being held open
    /// while its task lived, and with the launches before and after.
    pub held: Vec<String>,
}

/// Which profile and shape [`stuck_run`] runs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// The command itself blocks; `--until` ends the run 6 s in.
    Command,
    /// The command exits 0 while a child of it blocks.
    Child,
}

/// Runs `HELPER --d-write ... SHAPE` under `profile` (`default` or
/// `observed-native`) with the filesystem it writes to frozen; waits up to
/// [`HUNG`] for the launcher, and thaws.
pub fn stuck_run(name: &str, profile: &str, shape: Shape) -> StuckRun {
    stuck_run_with(name, profile, shape, &[])
}

/// [`stuck_run`] with `env` added to a default-profile launch.
#[expect(clippy::too_many_lines, reason = "one arrangement")]
pub fn stuck_run_with(name: &str, profile: &str, shape: Shape, env: &[(&str, &str)]) -> StuckRun {
    // Under observed-native the command's stdout is the frozen file (the
    // profile shows no host path writable), and a stdout on btrfs is
    // refused there: the guest's ext4 at /tiny is frozen instead.
    let at = if profile == "observed-native" {
        PathBuf::from("/tiny")
    } else {
        guest_btrfs(name)
    };
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    let target = at.join(format!("{name}-target"));
    std::fs::write(&target, b"").expect("the target");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o666)).expect("chmod");
    let dir = PathBuf::from(format!("/run/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let rep = dir.join("report.json");
    let err = dir.join("stderr");
    let until = in_secs(6);
    let mut args: Vec<String> = vec!["--report".into(), rep.display().to_string()];
    if shape == Shape::Command {
        args.extend(["--until".into(), until]);
    }
    let how = if shape == Shape::Command {
        "self"
    } else {
        "child"
    };
    let mut frozen: Option<Frozen>;
    // The service, ended when this returns (dropped), not left running
    // with the test's output open.
    let service: Option<(Svc, Setup)>;
    let mut c = if profile == "observed-native" {
        let s = Setup::new(name);
        service = Some((start(&s), s));
        let s = &service.as_ref().expect("the service").1;
        // Opened before the freeze: an open for writing would block too.
        let out = OwnedFd::from(
            std::fs::OpenOptions::new()
                .append(true)
                .open(&target)
                .expect("open the target"),
        );
        let (gate_r, gate_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC).expect("pipe");
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        // The command's stdout is the frozen file: the profile shows no
        // host path writable.
        let c = launch_kept(
            &s.config,
            &a,
            &[HELPER, "--d-write", "-", how, "gate"],
            Io {
                stdout_fd: Some(out),
                stdin_fd: Some(gate_r),
                ..Io::default()
            },
            &err,
        );
        // Enrolled (the service has written its ADMIT line), then frozen,
        // then the command may write.
        let end = Instant::now() + Duration::from_secs(30);
        while !s
            .status_log()
            .lines()
            .any(|l| l.starts_with("ADMIT admitted="))
        {
            assert!(
                Instant::now() < end,
                "{name}: the run was not admitted in 30 s; stderr: {}",
                std::fs::read_to_string(&err).unwrap_or_default()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        frozen = Some(Frozen::new(&at));
        nix::unistd::write(&gate_w, b"g").expect("open the gate");
        c
    } else {
        service = None;
        frozen = Some(Frozen::new(&at));
        let mut cmd = Command::new(PLAYPEN);
        cmd.args(["run", "--no-network"])
            .args(&args)
            .args(["--", HELPER, "--d-write"])
            .arg(&target)
            .arg(how)
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("HOME", "/home/op")
            .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
            .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
            .envs(env.iter().copied())
            .current_dir("/tmp")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&err).expect("stderr"));
        // SAFETY: pre_exec changes credentials before exec.
        unsafe {
            cmd.pre_exec(|| become_user(OPERATOR, OPERATOR));
        }
        cmd.spawn().expect("spawn playpen")
    };
    let started = Instant::now();
    let code = exited_within(&mut c, HUNG);
    let took = started.elapsed();
    let left = writers();
    let stderr = std::fs::read_to_string(&err).unwrap_or_default();
    show(&format!(
        "{name}: playpen {} {} ms after the launch; writers left: {left:?}; stderr:\n{stderr}",
        code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
        took.as_millis()
    ));
    let report = std::fs::read_to_string(&rep)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(serde_json::Value::Null);
    show(&format!(
        "{name}: message {:?}",
        report["message"].as_str().unwrap_or_default()
    ));
    // Under observed-native: while the task lives the service holds the
    // run open, and a launch is refused, naming the group and the task.
    let mut held = Vec::new();
    let verdict = service.as_ref().filter(|_| code.is_some()).map(|(_, s)| {
        let run = run_of(&report);
        let v = admission::verdict_path(&s.state.join("reports"), run);
        if v.exists() {
            held.push(format!("{name}: run {run} closed while its task was in D"));
        }
        let pid = left
            .iter()
            .find(|p| p.ends_with("(D)"))
            .and_then(|p| p.split(' ').next())
            .unwrap_or("none");
        held.extend(super::teardown::launch_while_left(
            s,
            &format!("{name}-early"),
            "run",
            pid,
        ));
        v
    });
    if let Some(f) = frozen.as_mut() {
        f.thaw();
    }
    // Once thawed the task ends, the run closes, and a launch runs.
    if let (Some(v), Some((_, s))) = (verdict, service.as_ref()) {
        let end = Instant::now() + Duration::from_secs(60);
        while !v.exists() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        if !v.exists() {
            held.push(format!("{name}: the run did not close after the thaw"));
        }
        let (next, next_err) = super::teardown::next_launch(s, &format!("{name}-next"));
        show(&format!(
            "{name}: closed after the thaw: {}; the next launch exit {next}: {next_err}",
            v.exists()
        ));
        if next != 0 {
            held.push(format!("{name}: the next launch did not run: {next_err}"));
        }
    }
    let after_thaw = if code.is_none() {
        let after = exited_within(&mut c, Duration::from_secs(60));
        show(&format!(
            "{name}: after the thaw playpen {}",
            after.map_or_else(|| "still ran".to_owned(), |c| format!("exited {c}"))
        ));
        if after.is_none() {
            let _ = c.kill();
            let _ = c.wait();
        }
        after
    } else {
        None
    };
    let end = Instant::now() + Duration::from_secs(10);
    while !writers().is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(service);
    StuckRun {
        code,
        took,
        left,
        stderr,
        report,
        after_thaw,
        held,
    }
}

fn not_hung(name: &str, r: &StuckRun) {
    assert!(
        r.code.is_some(),
        "{name}: playpen did not exit within {HUNG:?} ({:?}) while a task of the run was in D ({:?}); after the thaw it {}; stderr {}; message {:?}",
        r.took,
        r.left,
        r.after_thaw
            .map_or_else(|| "still ran".to_owned(), |c| format!("exited {c}")),
        r.stderr,
        r.report["message"]
    );
}

/// The task in D is said by PID, on stderr and in the report's message,
/// within a bounded wait, and the run is an error.
fn said(name: &str, r: &StuckRun, limit: Duration) {
    not_hung(name, r);
    let in_d: Vec<&String> = r.left.iter().filter(|p| p.ends_with("(D)")).collect();
    assert_eq!(
        in_d.len(),
        1,
        "{name}: not one task of the run in D: {:?}",
        r.left
    );
    let pid = in_d[0].split(' ').next().unwrap_or("none");
    let want = format!(
        "a task of the run holds its PID namespace open and was left running: PID {pid} had not ended 5000 ms after SIGKILL: it is in uninterruptible sleep (state D"
    );
    assert!(
        r.stderr.contains(&format!("playpen: {want}")),
        "{name}: {want:?} not on stderr: {}",
        r.stderr
    );
    let message = r.report["message"].as_str().unwrap_or_default();
    assert!(
        message.contains(&want),
        "{name}: {want:?} not in {message:?}"
    );
    assert!(r.took < limit, "{name}: playpen took {:?}", r.took);
    assert!(r.code.is_some_and(|c| c != 0), "{name}: exit {:?}", r.code);
    assert!(r.held.is_empty(), "{:#?}", r.held);
}

/// The command itself in D, stopped at `--until` (6 s in): SIGKILL does
/// not end it, and I cannot end.
pub fn default_command_case() {
    let r = stuck_run("dcmd", "default", Shape::Command);
    said("dcmd", &r, Duration::from_secs(40));
}

/// Round 3 of review th-rng2tn of cr-2tm4la: the command is in D when P's
/// watch on I cannot be opened (`PLAYPEN_TEST_REFUSE_INIT_WATCH=1500`: P's
/// first look comes 1.5 s in, and every reading after fails). P says so at
/// once and stops the run; with no reading of I's end it takes I as held
/// once `GRACE` and `ZAP_WAIT` (8 s) have passed, names the task and goes on.
pub fn default_command_unwatched_case() {
    let r = stuck_run_with(
        "dunwatched",
        "default",
        Shape::Command,
        &[("PLAYPEN_TEST_REFUSE_INIT_WATCH", "1500")],
    );
    said("dunwatched", &r, Duration::from_secs(25));
    let want = "playpen: cannot watch the run's first process, PID ";
    assert!(
        r.stderr.contains(want),
        "{want:?} not on stderr: {}",
        r.stderr
    );
    assert!(
        r.stderr.contains("Too many open files (os error 24)): without it a task of the run that never ends could hold playpen without bound, so the command is stopped"),
        "{}",
        r.stderr
    );
    let message = r.report["message"].as_str().unwrap_or_default();
    assert!(
        message.starts_with("cannot watch the run's first process"),
        "{message:?}"
    );
    assert_eq!(r.code, Some(1), "the run is an error");
}

/// Review th-12fpil of cr-2tm4la: as [`default_command_unwatched_case`]
/// with the hook's largest delay, which P caps at `ZAP_WAIT`: the run still
/// ends within the cap and the 8 s bound, naming the task.
pub fn default_command_unwatched_long_delay_case() {
    let r = stuck_run_with(
        "dunwatchedmax",
        "default",
        Shape::Command,
        &[("PLAYPEN_TEST_REFUSE_INIT_WATCH", "18446744073709551615")],
    );
    said("dunwatchedmax", &r, Duration::from_secs(30));
    assert!(
        r.stderr
            .contains("playpen: cannot watch the run's first process, PID "),
        "{}",
        r.stderr
    );
    assert_eq!(r.code, Some(1), "the run is an error");
}

/// The command exits 0, a child of it in D: the run exits 1.
pub fn default_child_case() {
    let r = stuck_run("dchild", "default", Shape::Child);
    said("dchild", &r, Duration::from_secs(40));
    assert_eq!(
        r.code,
        Some(1),
        "a task left running is an error of the run"
    );
}

/// As [`default_child_case`] under observed-native: the service holds the
/// run open until the task ends, and a launch meanwhile is refused naming
/// the group and the task.
pub fn observed_child_case() {
    let r = stuck_run("ochild", "observed-native", Shape::Child);
    said("ochild", &r, Duration::from_secs(90));
    assert_eq!(
        r.code,
        Some(1),
        "a task left running is an error of the run"
    );
}
