//! bn-1wqu: the launcher's teardown is bounded. A pass broker that
//! `SIGKILL` cannot end (in uninterruptible sleep on a frozen filesystem),
//! an `nft` that does not answer, and a stage C that does not finish each
//! cost the operator a bounded wait and a report that says what is stuck
//! and what is left, never a launcher that hangs; what is left is finished
//! by the next launch.

use super::*;

/// Where [`nft_hang_case`] puts its `nft`: a link to this binary, which
/// runs as [`nft_wrapper`] when called by that name.
const NFT_DIR: &str = "/run/nft-hang";

/// The modes of this binary the cases here use as a command or a tool;
/// returns only when `argv` is none of them.
pub fn modes() {
    let argv: Vec<String> = std::env::args().collect();
    if argv.first().is_some_and(|a| {
        let a = Path::new(a);
        a.starts_with(NFT_DIR) && a.file_name() == Some("nft".as_ref())
    }) {
        nft_wrapper(&argv[1..]);
    }
    // `--up SECS [MS ADDR]`: says `up`, and with MS and ADDR sends one
    // datagram to ADDR MS ms later (bn-j5kv); exits SECS s after `up`.
    if argv.get(1).map(String::as_str) == Some("--up") {
        println!("up");
        let _ = io::stdout().flush();
        let start = Instant::now();
        let secs = argv.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
        if let (Some(ms), Some(addr)) = (argv.get(3).and_then(|s| s.parse().ok()), argv.get(4)) {
            std::thread::sleep(Duration::from_millis(ms));
            let sock = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind");
            let _ = sock.send_to(b"x", addr.as_str());
        }
        std::thread::sleep(Duration::from_secs(secs).saturating_sub(start.elapsed()));
        std::process::exit(0);
    }
    if argv.get(1).map(String::as_str) == Some("--sleep") {
        let secs = argv.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
        std::thread::sleep(Duration::from_secs(secs));
        std::process::exit(0);
    }
}

/// `nft` for [`nft_hang_case`]: the real one, but for a listing of the
/// table once `NFT_DIR/flag` exists. Then, by the flag's text, it sleeps
/// until killed (`sleep`), or opens a file on the frozen filesystem the
/// flag's second line names, which `SIGKILL` cannot interrupt (`frozen`).
fn nft_wrapper(args: &[String]) -> ! {
    // The child `fork-frozen-all` starts: block on the frozen filesystem.
    if args.first().map(String::as_str) == Some("--freeze-child") {
        let at = args.get(1).map_or("", String::as_str);
        let _ = std::fs::File::create(Path::new(at).join("child-was-here"));
        std::process::exit(1);
    }
    let any = args.iter().any(|a| a == "list");
    let listing = any && args.iter().any(|a| a == "table");
    let flag = std::fs::read_to_string(Path::new(NFT_DIR).join("flag")).unwrap_or_default();
    let mut lines = flag.lines();
    let mode = lines.next();
    // `frozen-all`: every listing, the counter's too, blocks.
    // `fork-frozen-all`: every listing starts a child, in its process group
    // and holding its stdout and stderr, that blocks in uninterruptible
    // sleep on the frozen filesystem, then is the real nft (review
    // th-3j3al0 of cr-1m4dwt).
    if mode == Some("fork-frozen-all") && any {
        let at = lines.next().unwrap_or_default();
        let me = Path::new(NFT_DIR).join("nft");
        if let Ok(c) = Command::new(&me).args(["--freeze-child", at]).spawn() {
            let end = Instant::now() + Duration::from_secs(2);
            while state(c.id()) != 'D' && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let e = Command::new("/usr/bin/nft").args(args).exec();
        eprintln!("cannot run /usr/bin/nft: {e}");
        std::process::exit(127);
    }
    // `escape-frozen-all`: every listing starts a child in a session of
    // its own (out of the group's `SIGKILL`), holding its stdout and
    // stderr, that blocks in uninterruptible sleep; the listing itself then
    // never answers, so the run reaches its deadline (review th-uqo8m7 of
    // cr-1m4dwt).
    if mode == Some("escape-frozen-all") && any {
        let at = lines.next().unwrap_or_default();
        let mut c = Command::new(Path::new(NFT_DIR).join("nft"));
        c.args(["--freeze-child", at]);
        // SAFETY: setsid is async-signal-safe.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        let _ = c.spawn();
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    // `cut-frozen`: the cut (`add element`) blocks on the frozen
    // filesystem (bn-j5kv).
    if mode == Some("cut-frozen")
        && args.iter().any(|a| a == "add")
        && args.iter().any(|a| a == "element")
    {
        let at = lines.next().unwrap_or_default();
        let _ = std::fs::File::create(Path::new(at).join("nft-was-here"));
        std::process::exit(1);
    }
    // `load-sleep`, `load-frozen`: the ruleset load (`-f`) sleeps until
    // killed, or blocks on the frozen filesystem (bn-2u0e).
    if args.iter().any(|a| a == "-f") {
        match mode {
            Some("load-sleep") => loop {
                std::thread::sleep(Duration::from_secs(60));
            },
            Some("load-frozen") => {
                let at = lines.next().unwrap_or_default();
                let _ = std::fs::File::create(Path::new(at).join("nft-was-here"));
                std::process::exit(1);
            }
            _ => {}
        }
    }
    // `sleep-counter`: every listing of the drop counter (each live
    // reading) sleeps until killed at its deadline (bn-2u0e).
    if mode == Some("sleep-counter") && any && args.iter().any(|a| a == "counter") {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let mode = if mode == Some("frozen-all") && any {
        Some("frozen")
    } else if listing {
        mode
    } else {
        None
    };
    {
        match mode {
            Some("sleep") => loop {
                std::thread::sleep(Duration::from_secs(60));
            },
            Some("frozen") => {
                let at = lines.next().unwrap_or_default();
                let _ = std::fs::File::create(Path::new(at).join("nft-was-here"));
                // Thawed: exit as nft would have.
                std::process::exit(1);
            }
            _ => {}
        }
    }
    let e = Command::new("/usr/bin/nft").args(args).exec();
    eprintln!("cannot run /usr/bin/nft: {e}");
    std::process::exit(127);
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

/// [`broker_files`] with the pass, and so its ledger, and the hallpass
/// state home in subvolumes of the btrfs at `at`, so that freezing it
/// stops the broker's writes there: its end line in the ledger's
/// directory as it ends ([`playpen::pass::ledger_probe`]) blocks.
fn broker_files_in(s: &Setup, name: &str, at: &Path) -> BrokerFiles {
    let mut files = broker_files(s, name);
    let home = btrfs_subvolume(at, "state-home");
    make_dir(&home, OPERATOR, 0o700);
    files.state_home = home;
    let dir = btrfs_subvolume(at, "pass");
    make_dir(&dir, OPERATOR, 0o700);
    let pass = dir.join("test.pass.toml");
    std::fs::copy(&files.pass, &pass).expect("copy the pass");
    chown(pass.to_str().expect("path"), OPERATOR, OPERATOR);
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    files.pass = pass;
    files
}

/// The `ADMIT admitted=` lines of `s`'s status log.
fn admitted(s: &Setup) -> usize {
    s.status_log()
        .lines()
        .filter(|l| l.starts_with("ADMIT admitted="))
        .count()
}

/// Waits up to 30 s for `s`'s status log to have more than `before`
/// `ADMIT` lines: the run is enrolled, so its ruleset has been loaded and
/// verified and its broker started.
fn wait_admitted(s: &Setup, before: usize, err: &Path) {
    let end = Instant::now() + Duration::from_secs(30);
    while admitted(s) <= before {
        assert!(
            Instant::now() < end,
            "the run was not admitted in 30 s; stderr: {}",
            std::fs::read_to_string(err).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(20));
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

/// The PIDs of the processes whose `/proc/PID/cmdline` starts with `argv0`.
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

/// A plain run in the delegated cgroup as the last launcher left it: what
/// it left must not stop the next launch.
pub fn next_launch(s: &Setup, name: &str) -> (i32, String) {
    let rep = s.op().join(format!("{name}.json"));
    let err = s.dir.join(format!("{name}.stderr"));
    let mut c = launch_kept(
        &s.config,
        &["--report", rep.to_str().expect("path")],
        &[HELPER, "--sleep", "0"],
        Io::default(),
        &err,
    );
    let code = wait(&mut c, Duration::from_secs(120));
    (code, std::fs::read_to_string(&err).unwrap_or_default())
}

/// Launches `HELPER --sleep 3` with the pass broker, its pass and state
/// home `files`, under `s`'s service.
fn launch_broker(s: &Setup, files: &BrokerFiles, rep: &Path, err: &Path) -> Child {
    let home: &'static str = Box::leak(
        files
            .state_home
            .to_str()
            .expect("path")
            .to_owned()
            .into_boxed_str(),
    );
    launch(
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
        &[HELPER, "--sleep", "3"],
        Io {
            env: vec![("XDG_STATE_HOME", home)],
            network: true,
            ..Io::default()
        },
        err,
    )
}

/// Review finding 3 of bn-1wqu: a launch while `group` (in the delegated
/// cgroup) still holds `pid`, left by the last launcher. It must not use
/// the delegated cgroup, must say why, naming the group and the PID, and
/// must leave the group as it was. What it got wrong.
pub fn launch_while_left(s: &Setup, name: &str, group: &str, pid: &str) -> Vec<String> {
    let (code, err) = next_launch(s, name);
    show(&format!(
        "{name}: a launch while {group} holds PID {pid}: exit {code}: {err}"
    ));
    let mut failures = Vec::new();
    if code == 0 || !err.contains("nothing was run") {
        failures.push(format!(
            "{name}: a launch was not refused while {group} still held PID {pid}"
        ));
    }
    let want = format!(
        "{OP_CGROUP} holds {OP_CGROUP}/{group}, left by an earlier launch that has ended, which could not be removed"
    );
    if !err.contains(&want) || !err.contains(&format!("it still holds PID {pid} (")) {
        failures.push(format!(
            "{name}: the refusal does not name {group} and PID {pid}: {err}"
        ));
    }
    let procs =
        std::fs::read_to_string(format!("{OP_CGROUP}/{group}/cgroup.procs")).unwrap_or_default();
    if !procs.split_whitespace().any(|p| p == pid) {
        failures.push(format!(
            "{name}: {group} no longer holds PID {pid}: {procs:?}"
        ));
    }
    failures
}

/// How long a launcher may take, from the command's end, before a case
/// here calls it hung: its own bounds and the 30 s verdict wait, with room.
const HUNG: Duration = Duration::from_secs(150);

/// bn-1wqu: the pass broker in uninterruptible sleep when the run ends.
///
/// The pass and the hallpass state home are on a btrfs the test freezes
/// once the run is admitted. The broker writes its end line in the
/// ledger's directory as it ends and blocks there, where `SIGKILL` cannot
/// end it. The launcher must not wait for it without bound: it must exit,
/// saying the broker (by PID) did not end and why, with `pass.broker.end_error`
/// set. Once thawed, the broker ends, the run the service held for it
/// closes with a verdict (the hold rules are unchanged), and the next
/// launch, in the delegated cgroup as this one left it, runs.
pub fn broker_stuck_case() {
    net_up();
    let at = guest_btrfs("bstuck");
    let s = Setup::new("bstuck");
    let svc = start(&s);
    let files = broker_files_in(&s, "bstuck", &at);
    let rep = s.op().join("bstuck.json");
    let err = s.dir.join("bstuck.stderr");
    let before = admitted(&s);
    let mut c = launch_broker(&s, &files, &rep, &err);
    wait_admitted(&s, before, &err);
    let mut frozen = Frozen::new(&at);
    let froze = Instant::now();
    let code = exited_within(&mut c, HUNG);
    let took = froze.elapsed();
    let left: Vec<String> = std::fs::read_to_string(format!("{OP_CGROUP}/sup/cgroup.procs"))
        .unwrap_or_default()
        .split_whitespace()
        .map(|p| format!("{p} ({})", p.parse().map_or('?', super::state)))
        .collect();
    let stderr = std::fs::read_to_string(&err).unwrap_or_default();
    show(&format!(
        "bstuck: playpen {} {} ms after the freeze; left in sup: {left:?}; stderr:\n{stderr}",
        code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
        took.as_millis()
    ));
    if code.is_none() {
        frozen.thaw();
        let after = exited_within(&mut c, Duration::from_secs(60));
        let _ = c.kill();
        let _ = c.wait();
        panic!(
            "playpen did not exit within {HUNG:?} while its broker could not end; after the thaw it {}",
            after.map_or_else(|| "still ran".to_owned(), |c| format!("exited {c}"))
        );
    }
    let r = report(&rep);
    let end_error = r["pass"]["broker"]["end_error"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let message = r["message"].as_str().unwrap_or_default().to_owned();
    show(&format!(
        "bstuck: end_error {end_error:?}; message {message:?}"
    ));
    let broker_pid = left
        .first()
        .and_then(|p| p.split(' ').next())
        .unwrap_or("none")
        .to_owned();
    let early = launch_while_left(&s, "bstuck-early", "sup", &broker_pid);
    frozen.thaw();
    // Once thawed the broker ends, and the run the service held closes.
    let run = run_of(&r);
    let verdict = admission::verdict_path(&s.state.join("reports"), run);
    let end = Instant::now() + Duration::from_secs(60);
    while !verdict.exists() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    let closed = verdict.exists();
    let (next, next_err) = next_launch(&s, "bstuck-next");
    show(&format!(
        "bstuck: run {run} closed after the thaw: {closed}; the next launch exit {next}: {next_err}"
    ));
    // The broker, by PID: the one process left in `sup`.
    let pid = left
        .first()
        .and_then(|p| p.split(' ').next())
        .unwrap_or("none");
    assert_eq!(left.len(), 1, "sup does not hold just the broker: {left:?}");
    assert_eq!(
        code,
        Some(1),
        "a broker left running is an error of the run"
    );
    for want in [
        format!("the pass broker did not end and was left running: PID {pid} had not ended"),
        "in uninterruptible sleep (state D".to_owned(),
        "HELPER-LIVE".to_owned(),
    ] {
        assert!(
            end_error.contains(&want),
            "{want:?} not in end_error {end_error:?}"
        );
        assert!(stderr.contains(&want), "{want:?} not on stderr");
        assert!(
            message.contains(&want),
            "{want:?} not in the message {message:?}"
        );
    }
    assert!(
        message.contains(&format!(
            "{OP_CGROUP}/sup did not empty within 5 s of cgroup.kill: it still holds PID {pid}"
        )),
        "the report's message does not name the group left: {message:?}"
    );
    assert!(
        closed,
        "run {run} did not close after the broker ended; service: {}",
        svc.stderr()
    );
    assert_eq!(next, 0, "the next launch did not run: {next_err}");
    assert!(early.is_empty(), "{early:#?}");
}

/// bn-1wqu: `nft` does not answer stage C's last listing of the table.
///
/// `PLAYPEN_NFT` is a wrapper around the real `nft` that, once the run is
/// admitted (its ruleset loaded and verified), does not answer a listing
/// of the table: first by sleeping until killed, then by blocking where
/// `SIGKILL` cannot end it, on a frozen btrfs. The launcher must exit in
/// a bounded time each way, with `dropped_error` saying that `nft` did not
/// answer; the sleeping `nft` must be gone; the blocked one is named as
/// left running, with the run's group that it holds; and once thawed, the
/// next launch in the delegated cgroup as this one left it runs.
pub fn nft_hang_case() {
    let at = guest_btrfs("nfthang");
    // nft runs as the operator's mapped root: let it reach the mount.
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    std::fs::create_dir_all(NFT_DIR).expect("mkdir");
    let nft = Path::new(NFT_DIR).join("nft");
    let _ = std::fs::remove_file(&nft);
    std::os::unix::fs::symlink(HELPER, &nft).expect("link the wrapper");
    let flag = Path::new(NFT_DIR).join("flag");
    let _ = std::fs::remove_file(&flag);
    let s = Setup::new("nfthang");
    let _svc = start(&s);
    let nft_env: &'static str = Box::leak(nft.to_str().expect("path").to_owned().into_boxed_str());
    let mut failures = Vec::new();
    for how in ["sleep", "frozen"] {
        let name = format!("nfthang-{how}");
        let rep = s.op().join(format!("{name}.json"));
        let err = s.dir.join(format!("{name}.stderr"));
        let _ = std::fs::remove_file(&flag);
        let before = admitted(&s);
        let mut c = launch_kept(
            &s.config,
            &["--report", rep.to_str().expect("path")],
            &[HELPER, "--sleep", "3"],
            Io {
                env: vec![("PLAYPEN_NFT", nft_env)],
                ..Io::default()
            },
            &err,
        );
        wait_admitted(&s, before, &err);
        let mut frozen = (how == "frozen").then(|| Frozen::new(&at));
        std::fs::write(&flag, format!("{how}\n{}\n", at.display())).expect("the flag");
        let start = Instant::now();
        let code = exited_within(&mut c, HUNG);
        let took = start.elapsed();
        let stuck = running(nft_env);
        let stderr = std::fs::read_to_string(&err).unwrap_or_default();
        show(&format!(
            "{name}: playpen {} {} ms after the flag; nft left: {stuck:?}; stderr:\n{stderr}",
            code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
            took.as_millis()
        ));
        let _ = std::fs::remove_file(&flag);
        if code.is_none() {
            if let Some(f) = frozen.as_mut() {
                f.thaw();
            }
            for p in &stuck {
                if let Some(pid) = p.split(' ').next().and_then(|p| p.parse().ok()) {
                    // SAFETY: kill with a PID and a signal.
                    unsafe { libc::kill(pid, libc::SIGKILL) };
                }
            }
            let after = exited_within(&mut c, Duration::from_secs(60));
            let _ = c.kill();
            let _ = c.wait();
            failures.push(format!(
                "{name}: playpen did not exit within {HUNG:?} while nft did not answer; once nft was killed it {}",
                after.map_or_else(|| "still ran".to_owned(), |c| format!("exited {c}"))
            ));
            continue;
        }
        let r = report(&rep);
        let dropped = r["dropped_error"].as_str().unwrap_or_default().to_owned();
        let message = r["message"].as_str().unwrap_or_default().to_owned();
        show(&format!(
            "{name}: dropped_error {dropped:?}; message {message:?}"
        ));
        if how == "frozen" {
            let pid = stuck
                .first()
                .and_then(|p| p.split(' ').next())
                .unwrap_or("none");
            failures.extend(launch_while_left(&s, &format!("{name}-early"), "run", pid));
        }
        if let Some(f) = frozen.as_mut() {
            f.thaw();
        }
        let end = Instant::now() + Duration::from_secs(10);
        while !running(nft_env).is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        let (next, next_err) = next_launch(&s, &format!("{name}-next"));
        show(&format!("{name}: the next launch exit {next}: {next_err}"));
        failures.extend(nft_failures(
            &name,
            how,
            code,
            &stuck,
            (&dropped, &message),
            (next, &next_err),
        ));
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// What [`nft_hang_case`]'s run `name` (`how`) got wrong: its exit `code`,
/// the nft processes `stuck` after it, its report's `dropped_error` and
/// `message`, and the next launch's exit and stderr.
fn nft_failures(
    name: &str,
    how: &str,
    code: Option<i32>,
    stuck: &[String],
    (dropped, message): (&str, &str),
    (next, next_err): (i32, &str),
) -> Vec<String> {
    let mut failures = Vec::new();
    if !dropped.contains("nft") || !dropped.contains("did not answer") {
        failures.push(format!(
            "{name}: dropped_error does not say nft did not answer: {dropped:?}"
        ));
    }
    if how == "sleep" && !stuck.is_empty() {
        failures.push(format!("{name}: nft was left running: {stuck:?}"));
    }
    // The nft left, by PID, in the error and in the group the message
    // says was not closed.
    let pid = stuck
        .first()
        .and_then(|p| p.split(' ').next())
        .unwrap_or("none");
    if how == "frozen"
        && !(dropped.contains(&format!("left running: PID {pid} had not ended"))
            && dropped.contains("uninterruptible sleep")
            && message.contains(&format!(
                "{OP_CGROUP}/run did not empty within 5 s of cgroup.kill: it still holds PID {pid} (nft, state D"
            )))
    {
        failures.push(format!(
            "{name}: the nft that could not be ended, or the group it holds, is not named: {dropped:?}; {message:?}"
        ));
    }
    // What was left is an error of the run, as a cgroup not closed is.
    if how == "frozen" && code != Some(1) {
        failures.push(format!("{name}: playpen exited {code:?}, not 1"));
    }
    if next != 0 {
        failures.push(format!("{name}: the next launch did not run: {next_err}"));
    }
    failures
}

/// What [`default_run`] saw.
struct DefaultRun {
    code: Option<i32>,
    /// The `nft` processes left when the launcher had exited.
    stuck: Vec<String>,
    stderr: String,
    dropped: String,
    message: String,
    stop_reason: String,
    /// From the flag to the launcher's exit.
    took: Duration,
}

/// Runs `playpen run --no-network ARGS -- HELPER --up SECS` under the
/// default profile, as the operator, with [`nft_wrapper`] as
/// `PLAYPEN_NFT`, set to `mode` on a frozen btrfs once the command is up
/// (after the ruleset's verification listing); thaws once the launcher
/// has exited, and waits for the `nft` processes to end.
fn default_run(name: &str, args: &[&str], secs: &str, mode: &str) -> DefaultRun {
    default_run_at(name, args, secs, mode, &Path::new(NFT_DIR).join("nft"))
}

/// [`default_run`] with the wrapper at `nft`, a path named `nft` under
/// `NFT_DIR`.
fn default_run_at(name: &str, args: &[&str], secs: &str, mode: &str, nft: &Path) -> DefaultRun {
    let at = guest_btrfs(name);
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
    std::fs::create_dir_all(nft.parent().expect("a parent")).expect("mkdir");
    let nft = nft.to_path_buf();
    let _ = std::fs::remove_file(&nft);
    std::os::unix::fs::symlink(HELPER, &nft).expect("link the wrapper");
    let flag = Path::new(NFT_DIR).join("flag");
    let _ = std::fs::remove_file(&flag);
    let dir = PathBuf::from(format!("/run/{name}"));
    make_dir(&dir, OPERATOR, 0o755);
    let rep = dir.join("report.json");
    let out = dir.join("stdout");
    let err = dir.join("stderr");
    let mut c = launch_default(&nft, args, secs, (&rep, &out, &err));
    let end = Instant::now() + Duration::from_secs(60);
    while !std::fs::read_to_string(&out)
        .unwrap_or_default()
        .contains("up")
    {
        if Instant::now() > end || c.try_wait().ok().flatten().is_some() {
            let _ = c.kill();
            let _ = c.wait();
            panic!(
                "{name}: the command did not come up; stderr: {}",
                std::fs::read_to_string(&err).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut frozen = Frozen::new(&at);
    std::fs::write(&flag, format!("{mode}\n{}\n", at.display())).expect("the flag");
    let start = Instant::now();
    let code = exited_within(&mut c, HUNG);
    let took = start.elapsed();
    let nft_env = nft.to_str().expect("path");
    let stuck = running(nft_env);
    let stderr = std::fs::read_to_string(&err).unwrap_or_default();
    let _ = std::fs::remove_file(&flag);
    show(&format!(
        "{name}: playpen {} {} ms after the flag; nft left: {stuck:?}; stderr:\n{stderr}",
        code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
        took.as_millis()
    ));
    if code.is_none() {
        frozen.thaw();
        let _ = c.kill();
        let _ = c.wait();
        panic!("{name}: playpen did not exit within {HUNG:?} while nft did not answer");
    }
    let r = report(&rep);
    let message = r["message"].as_str().unwrap_or_default().to_owned();
    let dropped = r["dropped_error"].as_str().unwrap_or_default().to_owned();
    let stop_reason = r["stop_reason"].as_str().unwrap_or_default().to_owned();
    show(&format!(
        "{name}: dropped_error {dropped:?}; message {message:?}; stop_reason {stop_reason:?}"
    ));
    frozen.thaw();
    let end = Instant::now() + Duration::from_secs(10);
    while !running(nft_env).is_empty() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    DefaultRun {
        code,
        stuck,
        stderr,
        dropped,
        message,
        stop_reason,
        took,
    }
}

/// Review finding 2 of bn-1wqu: under the default profile the run has no
/// cgroup of its own, so an `nft` left in uninterruptible sleep keeps no
/// group from closing: the launcher must still say it was left, by PID,
/// and exit 1. The last listing of the table is the one that blocks.
pub fn nft_default_profile_case() {
    let d = default_run("nftdef", &[], "3", "frozen");
    let pid = d
        .stuck
        .first()
        .and_then(|p| p.split(' ').next())
        .unwrap_or("none");
    assert_eq!(d.stuck.len(), 1, "not one nft left in D: {:?}", d.stuck);
    let want = format!(
        "PID {pid} had not ended 2000 ms after SIGKILL: it is in uninterruptible sleep (state D"
    );
    assert!(
        d.dropped.contains(&format!("left running: {want}")),
        "{want:?} not in dropped_error {:?}",
        d.dropped
    );
    assert!(
        d.message.contains(&want),
        "{want:?} not in the message {:?}",
        d.message
    );
    assert!(
        d.stderr.contains(&format!("playpen: {want}")),
        "{want:?} not on stderr"
    );
    assert!(
        !d.message.contains("cgroup was not closed"),
        "the run had a cgroup: {:?}",
        d.message
    );
    assert_eq!(
        d.code,
        Some(1),
        "an nft left running is an error of the run"
    );
}

/// Review th-3j3al0 of cr-1m4dwt: with `--live-drops` the counters are
/// read every 2 s while the command runs. An `nft` that blocks in
/// uninterruptible sleep at every listing (`frozen-all`) must leave one
/// process behind, not one per reading: after the first is left, no other
/// listing is started, and the drop count reads as not listed. The command
/// runs 40 s, past three readings' worth of 12 s timeouts.
pub fn nft_live_readings_case() {
    let d = default_run("nftlive", &["--live-drops"], "40", "frozen-all");
    assert_eq!(
        d.stuck.len(),
        1,
        "not exactly one nft left in D after 40 s of readings: {:?}",
        d.stuck
    );
    let pid = d.stuck[0].split(' ').next().unwrap_or("none");
    let want = format!(
        "PID {pid} had not ended 2000 ms after SIGKILL: it is in uninterruptible sleep (state D"
    );
    assert!(
        d.stderr.contains(&format!("playpen: {want}")),
        "{want:?} not on stderr"
    );
    assert!(
        d.message.contains(&want),
        "{want:?} not in the message {:?}",
        d.message
    );
    assert!(
        d.stderr.contains(
            "the drop counters can no longer be read (an nft listing of the drop counters was left running, and no other is started): dropped destinations are no longer reported while the command runs"
        ),
        "no notice that live drops stopped: {}",
        d.stderr
    );
    assert!(
        d.dropped
            .contains("was not listed: an earlier nft of this run was left running"),
        "the final listing was not refused: {:?}",
        d.dropped
    );
    assert_eq!(
        d.code,
        Some(1),
        "an nft left running is an error of the run"
    );
}

/// bn-2u0e (NIT 5 of the bn-1wqu review): an `nft -f` that does not
/// answer the ruleset load, first sleeping until killed, then blocked on a
/// frozen btrfs where `SIGKILL` cannot end it. Each way the run is refused
/// within the load's 10 s bound and before the setup's own 30 s, nothing
/// is run, and the refusal names nft; the sleeping nft is gone, and the
/// blocked one is said by PID as left running. At b282f3fb the setup's
/// deadline refused the run after 30 s without naming nft, and the
/// sleeping nft outlived playpen.
pub fn nft_load_case() {
    let mut failures = Vec::new();
    for how in ["load-sleep", "load-frozen"] {
        let name = format!("nftload-{}", how.trim_start_matches("load-"));
        let at = guest_btrfs(&name);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
        std::fs::create_dir_all(NFT_DIR).expect("mkdir");
        let nft = Path::new(NFT_DIR).join("nft");
        let _ = std::fs::remove_file(&nft);
        std::os::unix::fs::symlink(HELPER, &nft).expect("link the wrapper");
        let flag = Path::new(NFT_DIR).join("flag");
        let mut frozen = (how == "load-frozen").then(|| Frozen::new(&at));
        std::fs::write(&flag, format!("{how}\n{}\n", at.display())).expect("the flag");
        let dir = PathBuf::from(format!("/run/{name}"));
        make_dir(&dir, OPERATOR, 0o755);
        let rep = dir.join("report.json");
        let out = dir.join("stdout");
        let err = dir.join("stderr");
        let start = Instant::now();
        let mut c = launch_default(&nft, &[], "1", (&rep, &out, &err));
        let code = exited_within(&mut c, HUNG);
        let took = start.elapsed();
        let nft_env = nft.to_str().expect("path");
        let stuck = running(nft_env);
        let stderr = std::fs::read_to_string(&err).unwrap_or_default();
        let stdout = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&flag);
        show(&format!(
            "{name}: playpen {} {} ms after the launch; nft left: {stuck:?}; stdout {stdout:?}; stderr:\n{stderr}",
            code.map_or_else(|| "still running".to_owned(), |c| format!("exit {c}")),
            took.as_millis()
        ));
        if code.is_none() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(f) = frozen.as_mut() {
            f.thaw();
        }
        let end = Instant::now() + Duration::from_secs(10);
        while !running(nft_env).is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
        if code != Some(1) {
            failures.push(format!("{name}: playpen exited {code:?}, not 1"));
        }
        if took >= Duration::from_secs(25) {
            failures.push(format!(
                "{name}: the refusal took {took:?}, not within the load's bound"
            ));
        }
        if !stderr.contains("nothing was run") || stdout.contains("up") {
            failures.push(format!("{name}: the command was run"));
        }
        if !stderr.contains("did not load the ruleset within 10 s and was killed") {
            failures.push(format!(
                "{name}: the refusal does not name the load: {stderr}"
            ));
        }
        if how == "load-sleep" && !stuck.is_empty() {
            failures.push(format!("{name}: nft was left running: {stuck:?}"));
        }
        if how == "load-frozen" {
            let pid = stuck
                .first()
                .and_then(|p| p.split(' ').next())
                .unwrap_or("none");
            let want = format!(
                "it was left running: PID {pid} had not ended 2000 ms after SIGKILL: it is in uninterruptible sleep (state D"
            );
            if stuck.len() != 1 || !stderr.contains(&want) {
                failures.push(format!(
                    "{name}: the nft in D is not said by PID ({stuck:?}): {stderr}"
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// bn-2u0e (SHOULD 1 of the bn-1wqu review, round 2): with `--on-drop
/// stop`, an `nft` that sleeps at every live reading, killed at each
/// listing's 10 s deadline and so never left running, must still stop the
/// command: the readings have failed past their bound, so a drop could not
/// be seen. The command (60 s) does not run to its end, no nft is left, and
/// the run does not exit 0. At b282f3fb it ran its 60 s and exited 0.
pub fn nft_every_reading_sleeps_case() {
    let d = default_run("nftsleepall", &["--on-drop", "stop"], "60", "sleep-counter");
    let notice = "--on-drop stop cannot see a drop, so the command is stopped";
    assert!(
        d.stderr.contains(notice),
        "{notice:?} not on stderr: {}",
        d.stderr
    );
    assert!(
        d.stop_reason.starts_with(
            "the drop counters could no longer be read (the readings have failed for "
        ) && d
            .stop_reason
            .contains("did not answer a listing of the drop counter within 10 s and was killed")
            && d.stop_reason
                .ends_with("so a drop could not be seen (--on-drop stop)"),
        "stop_reason {:?}",
        d.stop_reason
    );
    assert!(
        d.took < Duration::from_secs(45),
        "the command was not stopped: playpen exited {:?} after the flag",
        d.took
    );
    assert!(d.stuck.is_empty(), "nft was left running: {:?}", d.stuck);
    assert!(d.code.is_some_and(|c| c != 0), "exit {:?}", d.code);
}

/// bn-j5kv (NIT 4 of the bn-2u0e review): stage C's cut is bounded and
/// what it leaves is named. With `--on-drop stop`, a dropped packet trips
/// the cut, and the nft adding it blocks where `SIGKILL` cannot end it, on
/// a frozen btrfs. Playpen kills the command without the grace, exits in a
/// bounded time, and names that nft, by PID and as the cut's, as left
/// running; the run does not exit 0. At 620e9695 C waited for it without
/// bound, its readings stopped, and it was not named.
pub fn nft_cut_frozen_case() {
    // A `PLAYPEN_NFT` path longer than the line that names what the cut
    // left: its middle is cut, never the PID (review th-1fsrow of
    // cr-1cf1an).
    let nft = Path::new(NFT_DIR)
        .join(
            std::iter::repeat_n("d".repeat(200), 6)
                .collect::<Vec<_>>()
                .join("/"),
        )
        .join("nft");
    let d = default_run_at(
        "nftcut",
        &["--lo-addr", "192.0.2.2", "--on-drop", "stop"],
        "40 1000 192.0.2.2:9581",
        "cut-frozen",
        &nft,
    );
    assert!(
        d.stderr
            .contains("egress could not be closed in the firewall ("),
        "the cut did not fail: {}",
        d.stderr
    );
    assert_eq!(d.stuck.len(), 1, "not one nft left in D: {:?}", d.stuck);
    let pid = d.stuck[0].split(' ').next().unwrap_or("none");
    let want = format!(
        "ddd/nft): PID {pid} had not ended 2000 ms after SIGKILL: it is in uninterruptible sleep (state D"
    );
    // The cut's line, from its start to the end of its WHY.
    let end = "it ends when that wait does";
    let line = d
        .message
        .find("the cut's nft (")
        .map(|i| &d.message[i..])
        .and_then(|l| l.find(end).map(|e| &l[..e + end.len()]))
        .unwrap_or_default();
    assert!(
        line.starts_with(&format!("the cut's nft ({NFT_DIR}/ddd"))
            && line.contains('…')
            && line.chars().count() <= 1024,
        "the cut's line not led by its shortened path: {:?}",
        d.message
    );
    assert!(
        d.message.contains(&want),
        "{want:?} not in the message {:?}",
        d.message
    );
    assert!(
        d.stderr.contains(&format!("playpen: {line}")),
        "{line:?} not on stderr: {}",
        d.stderr
    );
    assert!(d.took < Duration::from_secs(30), "{:?}", d.took);
    assert!(d.code.is_some_and(|c| c != 0), "exit {:?}", d.code);
}

/// `playpen run --no-network ARGS --report REP -- HELPER --up SECS` under
/// the default profile, as the operator, with `nft` as `PLAYPEN_NFT`.
fn launch_default(
    nft: &Path,
    args: &[&str],
    secs: &str,
    (rep, out, err): (&Path, &Path, &Path),
) -> Child {
    let mut cmd = Command::new(PLAYPEN);
    cmd.args(["run", "--no-network"])
        .args(args)
        .arg("--report")
        .arg(rep)
        .args(["--", HELPER, "--up"])
        .args(secs.split(' '))
        .env_clear()
        .env("PATH", "/usr/bin")
        .env("HOME", "/home/op")
        .env("PLAYPEN_NFT", nft)
        .env("PLAYPEN_NEWUIDMAP", format!("{OBS}/bin/newuidmap"))
        .env("PLAYPEN_NEWGIDMAP", format!("{OBS}/bin/newgidmap"))
        .current_dir("/tmp")
        .stdin(Stdio::null())
        .stdout(std::fs::File::create(out).expect("stdout"))
        .stderr(std::fs::File::create(err).expect("stderr"));
    // SAFETY: pre_exec changes credentials before exec.
    unsafe {
        cmd.pre_exec(|| become_user(OPERATOR, OPERATOR));
    }
    cmd.spawn().expect("spawn playpen")
}

/// bn-1wqu: `--on-drop stop` acts on a drop only by reading the counters.
/// Once no listing can be started (one was left running), it can no longer
/// see one: the run must not go on with `stop` silently off. Playpen stops
/// the command as at a drop, says so at that moment, and the report's
/// `stop_reason` says why; the command (40 s) does not run to its end.
pub fn nft_on_drop_stop_case() {
    let d = default_run("nftstop", &["--on-drop", "stop"], "40", "frozen-all");
    let notice = "--on-drop stop cannot see a drop, so the command is stopped";
    assert!(
        d.stderr.contains(notice),
        "{notice:?} not on stderr: {}",
        d.stderr
    );
    assert!(
        d.stop_reason
            .contains("the drop counters could no longer be read")
            && d.stop_reason
                .ends_with("so a drop could not be seen (--on-drop stop)"),
        "stop_reason {:?}",
        d.stop_reason
    );
    assert!(
        d.took < Duration::from_secs(30),
        "the command was not stopped: playpen exited {:?} after the flag",
        d.took
    );
    assert_eq!(d.stuck.len(), 1, "not one nft left in D: {:?}", d.stuck);
    assert!(d.code.is_some_and(|c| c != 0), "exit {:?}", d.code);
}

/// Review th-3j3al0 of cr-1m4dwt, round 3: a listing that forks a child
/// which blocks in uninterruptible sleep (in its process group, holding
/// its output), then answers and exits, must count as leaving that child:
/// it is said by PID, no other listing is started, and `--on-drop stop`,
/// blind from then on, stops the command. Without that, every 2 s reading
/// leaves one more child and the command runs its 40 s.
pub fn nft_forked_child_case() {
    let d = default_run("nftfork", &["--on-drop", "stop"], "40", "fork-frozen-all");
    assert_eq!(
        d.stuck.len(),
        1,
        "not exactly one child of a listing left in D: {:?}",
        d.stuck
    );
    assert!(d.stuck[0].ends_with("(D)"), "{:?}", d.stuck);
    let pid = d.stuck[0].split(' ').next().unwrap_or("none");
    let want = format!(
        "in its process group, PID {pid} had not ended 2000 ms after SIGKILL: it is in uninterruptible sleep (state D"
    );
    assert!(
        d.stderr.contains(&format!("playpen: {want}")),
        "{want:?} not on stderr: {}",
        d.stderr
    );
    assert!(d.message.contains(&want), "{want:?} not in {:?}", d.message);
    assert!(
        !d.message.contains("outside its process group"),
        "the child in the group was also said to be outside it: {:?}",
        d.message
    );
    let notice = "--on-drop stop cannot see a drop, so the command is stopped";
    assert!(d.stderr.contains(notice), "{notice:?} not on stderr");
    assert!(
        d.took < Duration::from_secs(30),
        "the command was not stopped: playpen exited {:?} after the flag",
        d.took
    );
    assert!(d.code.is_some_and(|c| c != 0), "exit {:?}", d.code);
}

/// Review th-uqo8m7 of cr-1m4dwt: a listing that reaches its deadline
/// while a child that left its process group blocks in uninterruptible
/// sleep holding its output must count as leaving that child: said by
/// PID, no other listing started, and `--on-drop stop` stops the command.
/// Without that, each reading leaves one more child.
pub fn nft_escaped_child_case() {
    let d = default_run("nftesc", &["--on-drop", "stop"], "60", "escape-frozen-all");
    let in_d: Vec<&String> = d.stuck.iter().filter(|p| p.ends_with("(D)")).collect();
    assert_eq!(
        in_d.len(),
        1,
        "not exactly one escaped child left in D: {:?}",
        d.stuck
    );
    let pid = in_d[0].split(' ').next().unwrap_or("none");
    let want = format!(
        "outside its process group, PID {pid} still held its output when the group was killed"
    );
    assert!(
        d.stderr.contains(&format!("playpen: {want}")),
        "{want:?} not on stderr: {}",
        d.stderr
    );
    assert!(d.message.contains(&want), "{want:?} not in {:?}", d.message);
    let notice = "--on-drop stop cannot see a drop, so the command is stopped";
    assert!(d.stderr.contains(notice), "{notice:?} not on stderr");
    assert!(
        d.took < Duration::from_secs(45),
        "the command was not stopped: playpen exited {:?} after the flag",
        d.took
    );
    assert!(d.code.is_some_and(|c| c != 0), "exit {:?}", d.code);
}
