//! Stop signals before and after a hostile run (bn-3car): whole runs.
//!
//! The start is held up by an mke2fs that waits ([`Held`]), which any build
//! runs, so those cases boot no guest. The end is held up by the plant
//! `slow-end`.

use std::os::unix::process::{CommandExt as _, ExitStatusExt as _};
use std::process::{Child, ExitStatus};

use nix::sys::signal::Signal;

use super::*;

/// The run's folders that are there now, by playpen's PID.
fn folders(pid: u32) -> Vec<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, Into::into);
    let mut found = Vec::new();
    for (dir, prefix) in [
        (cache_home().join("playpen/hostile"), format!("{pid}-")),
        (runtime.clone(), format!("playpen-hostile-{pid}-")),
        (runtime, format!("playpen-{pid}-")),
    ] {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if e.file_name().to_string_lossy().starts_with(&prefix) {
                found.push(e.path());
            }
        }
    }
    found
}

fn there(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

fn wait_for(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let until = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < until, "waited in vain: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// An mke2fs that says its PID and waits while `hold-mke2fs` is there, and a
/// tree for `--workspace-copy`.
struct Held {
    dir: PathBuf,
    mke2fs: PathBuf,
    tree: PathBuf,
}

impl Held {
    fn new(name: &str) -> Self {
        let dir = scratch(&format!("{name}-held"));
        let real = ["/usr/bin/mke2fs", "/usr/sbin/mke2fs", "/sbin/mke2fs"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .expect("mke2fs");
        let (mke2fs, d) = (dir.join("mke2fs"), dir.display());
        std::fs::write(
            &mke2fs,
            format!(
                "#!/bin/sh\nPATH=/usr/bin:/bin\necho $$ >'{d}/new'\nmv '{d}/new' '{d}/pid'\nwhile [ -e '{d}/hold-mke2fs' ]; do sleep 0.02; done\nexec {real} \"$@\"\n"
            ),
        )
        .expect("write");
        std::fs::set_permissions(&mke2fs, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::write(dir.join("hold-mke2fs"), "").expect("write");
        let tree = dir.join("tree");
        std::fs::create_dir(&tree).expect("mkdir");
        std::fs::write(tree.join("f"), "x").expect("write");
        Self { dir, mke2fs, tree }
    }

    /// Waits until it runs; its `/proc` directory.
    fn runs(&self) -> PathBuf {
        let file = self.dir.join("pid");
        wait_for("mke2fs", Duration::from_secs(30), || there(&file));
        let pid = std::fs::read_to_string(file).expect("its PID");
        Path::new("/proc").join(pid.trim())
    }

    fn release(&self) {
        std::fs::remove_file(self.dir.join("hold-mke2fs")).expect("remove");
    }
}

/// A run with a report, whose end this module looks at.
struct Run {
    dir: PathBuf,
    child: Child,
}

impl Run {
    /// Runs `python3 -c job`; `change` gets the command last.
    fn start(
        name: &str,
        plant: Option<&str>,
        args: &[&str],
        job: &str,
        change: impl FnOnce(&Path, &mut Command),
    ) -> Self {
        let dir = scratch(name);
        let file = dir.join("r.json");
        let mut all = vec![
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--report",
            file.to_str().expect("utf-8"),
        ];
        all.extend(args);
        all.extend(["--", "python3", "-c", job]);
        let mut cmd = playpen(&dir, &all, plant);
        cmd.stdout(std::fs::File::create(dir.join("out")).expect("create"))
            .stderr(std::fs::File::create(dir.join("err")).expect("create"));
        change(&dir, &mut cmd);
        let child = cmd.spawn().expect("playpen");
        Self { dir, child }
    }

    /// One held up in its start, and started with SIGUSR2 blocked.
    fn held(name: &str, held: &Held, args: &[&str]) -> Self {
        let mut all = vec!["--workspace-copy", held.tree.to_str().expect("utf-8")];
        all.extend(args);
        Self::start(name, None, &all, "raise SystemExit(7)", |_, cmd| {
            cmd.env("PLAYPEN_MKE2FS", &held.mke2fs);
            // SAFETY: sigprocmask(2) between fork and exec is
            // async-signal-safe.
            unsafe {
                cmd.pre_exec(|| {
                    let mut mask = nix::sys::signal::SigSet::empty();
                    mask.add(Signal::SIGUSR2);
                    mask.thread_block().map_err(Into::into)
                });
            }
        })
    }

    fn signal(&self, signal: Signal) {
        let pid = nix::unistd::Pid::from_raw(i32::try_from(self.child.id()).expect("pid"));
        nix::sys::signal::kill(pid, signal).expect("kill");
    }

    /// Waits for its end, within `limit`; also how long that took.
    fn ends(&mut self, limit: Duration) -> (ExitStatus, f64) {
        let from = Instant::now();
        loop {
            if let Some(s) = self.child.try_wait().expect("wait") {
                return (s, from.elapsed().as_secs_f64());
            }
            assert!(
                from.elapsed() < limit,
                "not ended after {limit:?}: {}",
                self.said("err")
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn said(&self, file: &str) -> String {
        std::fs::read_to_string(self.dir.join(file)).unwrap_or_default()
    }

    fn report(&self) -> Value {
        report(&self.dir.join("r.json"))
    }

    fn folders(&self) -> Vec<PathBuf> {
        folders(self.child.id())
    }

    /// Ended by a signal before its guest was started, and left nothing.
    fn assert_nothing_was_run(&self, status: ExitStatus, signal: Signal) -> Value {
        let (r, err) = (self.report(), self.said("err"));
        assert_eq!(status.code(), Some(1), "{status}: {err}");
        assert_eq!(r["outcome"], "not_started", "{r}");
        assert_eq!(r["stop_reason"], format!("playpen got {signal}"), "{r}");
        let said =
            format!("stopped: playpen got {signal} before the guest was started; nothing was run");
        assert!(
            err.contains(&said) && r["message"].to_string().contains(&said),
            "{err}\n{r}"
        );
        assert_eq!(self.folders(), Vec::<PathBuf>::new());
        r
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // Of a run that was killed or gave up, as those of this module are.
        for f in self.folders() {
            let _ = std::fs::remove_dir_all(f);
        }
    }
}

const SOON: Duration = Duration::from_secs(5);
const LONG: Duration = Duration::from_secs(60);

/// Whether the process of `/proc` directory `at` still runs.
fn alive(at: &Path) -> bool {
    std::fs::read_to_string(at.join("stat"))
        .is_ok_and(|s| !s.rsplit(')').next().unwrap_or("").starts_with(" Z"))
}

/// While playpen prepares a run, each stop signal ends it within a second,
/// mke2fs with it, and the report says that nothing was run. mke2fs has the
/// signal mask that playpen was started with.
#[test]
fn a_stop_signal_during_the_start_runs_nothing_and_leaves_nothing() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for signal in [
        Signal::SIGINT,
        Signal::SIGTERM,
        Signal::SIGHUP,
        Signal::SIGQUIT,
    ] {
        let held = Held::new("start");
        let mut run = Run::held("start", &held, &[]);
        let mke2fs = held.runs();
        assert!(!run.folders().is_empty(), "no folder to leave");
        let status = std::fs::read_to_string(mke2fs.join("status")).expect("status");
        let blocked = status
            .lines()
            .find_map(|l| l.strip_prefix("SigBlk:"))
            .and_then(|m| u64::from_str_radix(m.trim(), 16).ok())
            .expect("SigBlk");
        for s in [1, 2, 3, 15] {
            assert_eq!(blocked >> (s - 1) & 1, 0, "signal {s} blocked in mke2fs");
        }
        let usr2 = Signal::SIGUSR2 as i32 - 1;
        assert_eq!(
            blocked >> usr2 & 1,
            1,
            "not playpen's own mask: {blocked:x}"
        );
        run.signal(signal);
        let (status, took) = run.ends(SOON);
        println!("OBS start {signal}: {status} after {took:.2} s");
        run.assert_nothing_was_run(status, signal);
        assert!(took < 1.0, "{took:.2} s");
        assert!(!alive(&mke2fs), "mke2fs is left");
    }
}

/// A SIGTERM at any moment from playpen's start until the guest runs, some
/// counted from when the run's folder is there: either it comes before
/// playpen has touched the report file, or that file holds a whole report;
/// and no folder is left.
#[test]
fn a_sigterm_at_any_early_moment_leaves_a_whole_report_or_the_old_file() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let first = [1, 3, 6, 10, 20, 50, 200].map(|ms| (false, ms));
    let later = [0, 10, 30, 60, 100, 200, 500, 1000].map(|ms| (true, ms));
    for (folder, ms) in first.into_iter().chain(later) {
        let mut run = Run::start(
            "early",
            None,
            &[],
            "import time; time.sleep(60)",
            |dir, _| std::fs::write(dir.join("r.json"), "old").expect("write"),
        );
        if folder {
            wait_for("its folder", LONG, || !run.folders().is_empty());
        }
        std::thread::sleep(Duration::from_millis(ms));
        run.signal(Signal::SIGTERM);
        let (status, took) = run.ends(Duration::from_secs(20));
        let text = run.said("r.json");
        let by_default = status.signal() == Some(15);
        let r: Value = serde_json::from_str(&text).unwrap_or_default();
        println!(
            "OBS early {ms} ms (folder: {folder}): {status} after {took:.2} s; {}; {}",
            r["outcome"], r["stop_reason"]
        );
        assert_eq!(run.folders(), Vec::<PathBuf>::new(), "{ms} ms");
        if by_default {
            assert_eq!(text, "old", "{ms} ms");
        } else {
            assert_eq!(status.code(), Some(1), "{ms} ms: {}", run.said("err"));
            assert_eq!(r["stop_reason"], "playpen got SIGTERM", "{ms} ms: {text}");
        }
    }
}

/// The start's child waits in a read that SIGKILL cannot end: playpen
/// leaves and names it, and still ends within a second or so.
#[test]
fn a_stop_signal_while_the_start_is_stuck_in_a_read_names_what_it_left() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let tree = scratch("start-stuck-tree");
    std::fs::write(tree.join("f"), "").expect("write");
    let fuse = FusePass::mount(&tree.join("f"), "x");
    fuse.stall(|_| true);
    let mut run = Run::start(
        "start-stuck",
        None,
        &["--workspace-copy", tree.to_str().expect("utf-8")],
        "raise SystemExit(7)",
        |_, _| {},
    );
    fuse.playpen(run.child.id());
    wait_for("a held read", Duration::from_secs(30), || fuse.held() > 0);
    let reader = Path::new("/proc").join(fuse.asked().last().expect("one").tid.to_string());
    run.signal(Signal::SIGTERM);
    let (status, took) = run.ends(SOON);
    let left = alive(&reader);
    println!(
        "OBS stuck: {status} after {took:.2} s; the reader is left: {left}; {}",
        run.said("err").trim().replace('\n', " | ")
    );
    let r = run.assert_nothing_was_run(status, Signal::SIGTERM);
    assert!(took < 1.5, "{took:.2} s");
    assert!(left, "the read was not stuck");
    assert!(
        r["message"].to_string().contains("was left"),
        "not named: {r}"
    );
    fuse.end();
    wait_for("the reader's end", SOON, || !alive(&reader));
}

/// The mke2fs of a playpen that is killed dies with it, though it is in a
/// session that no Ctrl-C reaches.
#[test]
fn no_helper_outlives_a_playpen_killed_during_the_start() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let held = Held::new("start-killed");
    let mut run = Run::held("start-killed", &held, &[]);
    let mke2fs = held.runs();
    run.signal(Signal::SIGKILL);
    let (status, _) = run.ends(SOON);
    assert_eq!(status.signal(), Some(9));
    let from = Instant::now();
    wait_for("mke2fs's end", SOON, || !alive(&mke2fs));
    println!("OBS killed: mke2fs gone after {:?}", from.elapsed());
}

/// An approval that ends while the run is prepared: no guest is started.
#[test]
fn an_approval_that_ends_during_the_start_runs_nothing() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let end = (time::OffsetDateTime::now_utc() + Duration::from_secs(6))
        .replace_nanosecond(0)
        .expect("a time");
    let shown = end
        .format(&time::format_description::well_known::Rfc3339)
        .expect("a time");
    let held = Held::new("start-until");
    let mut run = Run::held("start-until", &held, &["--until", &shown]);
    held.runs();
    assert!(time::OffsetDateTime::now_utc() < end, "too slow to start");
    wait_for("the end", LONG, || time::OffsetDateTime::now_utc() >= end);
    held.release();
    let (status, took) = run.ends(LONG);
    let r = run.report();
    println!(
        "OBS until: {status}, {took:.2} s after its end; {}",
        r["message"]
    );
    assert_eq!(status.code(), Some(1), "{r}");
    assert_eq!(r["outcome"], "not_started", "{r}");
    assert_eq!(r["stopped_by_until"], true, "{r}");
    assert!(r["hostile"]["vmm_exit"].is_null(), "a VMM ran: {r}");
    assert_eq!(run.folders(), Vec::<PathBuf>::new());
}

/// A pass revoked while the run is prepared: no guest is started.
#[test]
fn a_pass_revoked_during_the_start_runs_nothing() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let held = Held::new("start-revoked");
    let mut run = PassRun::launch_with(
        "start-revoked",
        &With {
            env: &[("PLAYPEN_MKE2FS", &held.mke2fs)],
            args: &["--workspace-copy", held.tree.to_str().expect("utf-8")],
            ..With::default()
        },
        PassRun::connecting,
        |_, _| {},
    );
    held.runs();
    run.fuse.set(&PassRun::text(run.port, true));
    held.release();
    let r = run.failed(LONG);
    assert_eq!(r["outcome"], "not_started", "{r}");
    assert_eq!(r["stopped_by_pass"], true, "{r}");
    assert!(r["message"].to_string().contains("revoked"), "{r}");
    assert!(r["hostile"]["vmm_exit"].is_null(), "a VMM ran: {r}");
    assert_eq!(run.after(0.0).0, 0, "the guest connected");
    assert_eq!(folders(run.child.id()), Vec::<PathBuf>::new());
}

/// A signal that playpen was started to ignore, as `nohup` does, stays
/// ignored while the run is prepared.
#[test]
fn an_ignored_signal_does_not_stop_the_start() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let held = Held::new("start-ignored");
    let mut run = Run::start(
        "start-ignored",
        None,
        &["--workspace-copy", held.tree.to_str().expect("utf-8")],
        "raise SystemExit(7)",
        |_, cmd| {
            cmd.env("PLAYPEN_MKE2FS", &held.mke2fs);
            // SAFETY: signal(2) between fork and exec is async-signal-safe.
            unsafe {
                cmd.pre_exec(|| {
                    libc::signal(libc::SIGHUP, libc::SIG_IGN);
                    Ok(())
                });
            }
        },
    );
    held.runs();
    run.signal(Signal::SIGHUP);
    std::thread::sleep(Duration::from_millis(300));
    held.release();
    let (status, _) = run.ends(LONG);
    assert_eq!(status.code(), Some(7), "{}", run.said("err"));
    assert_eq!(run.report()["outcome"], "ran");
}

const ENDED: &str = "but the run has ended: its result stands";

/// A run held up at its end, in the step `file` names.
#[cfg(feature = "test-plants")]
fn at_the_end(name: &str, file: &str) -> Run {
    let run = Run::start(
        name,
        Some("slow-end"),
        &[],
        "print('done'); raise SystemExit(7)",
        |dir, _| std::fs::write(dir.join(file), "").expect("write"),
    );
    wait_for("the run's end", LONG, || run.said("end-held") == file);
    run
}

/// Once the run has ended, one stop signal, or two at once as from a closing
/// terminal, changes nothing of its result.
#[cfg(feature = "test-plants")]
#[test]
fn one_stop_signal_after_the_run_changes_nothing() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for (file, signals) in [
        ("hold-hash", &[Signal::SIGINT][..]),
        ("hold-hash", &[Signal::SIGHUP, Signal::SIGTERM]),
        ("hold-remove", &[Signal::SIGQUIT]),
    ] {
        let mut run = at_the_end("end-one", file);
        for s in signals {
            run.signal(*s);
        }
        std::thread::sleep(Duration::from_millis(800));
        let ended = run.child.try_wait().expect("wait");
        assert!(ended.is_none(), "{ended:?}: {}", run.said("err"));
        std::fs::remove_file(run.dir.join(file)).expect("remove");
        let (status, took) = run.ends(LONG);
        let (r, err) = (run.report(), run.said("err"));
        println!("OBS end {file} {signals:?}: {status}, {took:.2} s after its release");
        assert_eq!(status.code(), Some(7), "{err}");
        assert_eq!(r["outcome"], "ran", "{r}");
        assert_eq!(r["playpen_exit_status"], 7, "{r}");
        assert_eq!(r["stop_reason"], Value::Null, "{r}");
        assert_cleaned(&r);
        assert_eq!(err.matches(ENDED).count(), 1, "{err}");
        assert_eq!(run.said("out"), "done\n");
        assert_eq!(run.folders(), Vec::<PathBuf>::new());
    }
}

/// A second one gives up on what is left: playpen exits 1, with a whole
/// report that keeps the command's own status and names what was not done.
#[cfg(feature = "test-plants")]
#[test]
fn a_second_stop_signal_after_the_run_gives_up_and_names_what_is_left() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for file in ["hold-hash", "hold-remove"] {
        let mut run = at_the_end("end-two", file);
        run.signal(Signal::SIGTERM);
        std::thread::sleep(Duration::from_millis(700));
        run.signal(Signal::SIGINT);
        let (status, took) = run.ends(LONG);
        let (r, err) = (run.report(), run.said("err"));
        println!(
            "OBS end twice {file}: {status}, {took:.2} s after the second; {}",
            r["message"]
        );
        assert_eq!(status.code(), Some(1), "{err}");
        assert_eq!(r["hostile"]["exit_claimed"], "exit 7", "{r}");
        assert_eq!(r["playpen_exit_status"], 1, "{r}");
        let message = r["message"].to_string();
        assert!(
            message.contains("playpen got SIGINT again after the run had ended"),
            "{r}"
        );
        assert_eq!(run.said("out"), "done\n");
        let problems = r["hostile"]["teardown"]["problems"].to_string();
        let left = run.folders();
        if file == "hold-hash" {
            assert!(took < 1.0, "{took:.2} s");
            assert!(
                problems.contains("whether the images changed during the run was not checked"),
                "{problems}"
            );
            assert_eq!(left, Vec::<PathBuf>::new());
        } else {
            assert!((1.5..3.5).contains(&took), "{took:.2} s");
            assert!(!left.is_empty(), "nothing was left to name");
            for f in left {
                let f = f.display().to_string();
                assert!(problems.contains(&f) && err.contains(&f), "{f}: {err}");
            }
        }
    }
}

/// playpen waits for a reader of the command's output: one signal changes
/// nothing, a second ends it at once. That costs only the output: the report
/// is there already, whole. With the reader of its stderr gone slow, too.
#[test]
fn a_second_stop_signal_ends_a_playpen_whose_output_nobody_reads() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for (stream, twice) in [("stdout", false), ("stdout", true), ("stderr", true)] {
        let job = format!("import sys; sys.{stream}.write('x' * 300000)");
        let mut run = Run::start("unread", None, &[], &job, |_, cmd| {
            if stream == "stdout" {
                cmd.stdout(Stdio::piped());
            } else {
                cmd.stderr(Stdio::piped());
            }
        });
        wait_for("its folders", LONG, || !run.folders().is_empty());
        wait_for("their removal", LONG, || run.folders().is_empty());
        std::thread::sleep(Duration::from_millis(300));
        run.signal(Signal::SIGTERM);
        std::thread::sleep(Duration::from_millis(700));
        let ended = run.child.try_wait().expect("wait");
        assert!(ended.is_none(), "{ended:?}: {}", run.said("err"));
        if twice {
            run.signal(Signal::SIGTERM);
            let (status, took) = run.ends(SOON);
            println!("OBS unread {stream} twice: {status} after {took:.2} s");
            assert_eq!(status.code(), Some(1));
            assert!(took < 0.5, "{took:.2} s");
            let r = run.report();
            assert_eq!(r["outcome"], "ran", "{r}");
            assert_eq!(r["hostile"]["exit_claimed"], "exit 0", "{r}");
            assert_cleaned(&r);
            if stream == "stdout" {
                let err = run.said("err");
                assert!(
                    err.contains("the report is written, but the output may be cut off"),
                    "{err}"
                );
            }
            continue;
        }
        let mut out = String::new();
        let mut pipe = run.child.stdout.take().expect("a pipe");
        pipe.read_to_string(&mut out).expect("read");
        let (status, _) = run.ends(SOON);
        let (r, err) = (run.report(), run.said("err"));
        println!("OBS unread once: {status}; {} bytes", out.len());
        assert_eq!(status.code(), Some(0), "{err}");
        assert_eq!(out.len(), 300_000);
        assert_eq!(r["outcome"], "ran", "{r}");
        assert!(err.contains("there is no run to stop any more"), "{err}");
    }
}

/// A SIGTERM at any moment from when the guest's results are written until
/// playpen exits: the report is whole and has the command's own status,
/// also when playpen had not seen the run's end yet and so stopped it; and
/// no folder is left.
#[test]
fn a_sigterm_at_any_late_moment_keeps_the_commands_status() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for ms in [0, 2, 5, 10, 20, 40, 80, 200, 600, 1500] {
        let mut run = Run::start("late", None, &[], "raise SystemExit(7)", |_, _| {});
        wait_for("the results", LONG, || {
            run.folders().iter().any(|f| there(&f.join("channel.json")))
        });
        std::thread::sleep(Duration::from_millis(ms));
        run.signal(Signal::SIGTERM);
        let (status, took) = run.ends(LONG);
        let (r, err) = (run.report(), run.said("err"));
        println!(
            "OBS late {ms} ms: {status} after {took:.2} s; {}; {}",
            r["stop_reason"], r["hostile"]["exit_claimed"]
        );
        assert_eq!(r["hostile"]["exit_claimed"], "exit 7", "{ms} ms: {r}");
        if r["stop_reason"].is_null() {
            assert_eq!(status.code(), Some(7), "{ms} ms: {err}");
            assert_eq!(r["outcome"], "ran", "{ms} ms: {r}");
        } else {
            assert_eq!(status.code(), Some(1), "{ms} ms: {err}");
            assert_eq!(r["stop_reason"], "playpen got SIGTERM", "{ms} ms");
        }
        assert_cleaned(&r);
        assert_eq!(run.folders(), Vec::<PathBuf>::new(), "{ms} ms");
    }
}

/// A report to playpen's stdout comes after the command's output, which goes
/// there too.
#[test]
fn a_report_to_the_same_pipe_as_the_output_comes_after_it() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let dir = scratch("same-pipe");
    let mut args = vec!["--experimental-hostile-preview"];
    args.extend(["--allow", "198.51.100.7:80/tcp", "--report", "/dev/stdout"]);
    args.extend(["--", "python3", "-c", "print('done')"]);
    let out = playpen(&dir, &args, None).output().expect("playpen");
    assert_eq!(out.status.code(), Some(0), "{}", show(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    let r = text.strip_prefix("done\n").expect("the output first");
    let r: Value = serde_json::from_str(r).expect("then the report");
    assert_eq!(r["outcome"], "ran");
}

/// The report's own exit status counts after the output was shown too: one
/// whose file was moved away meanwhile, and one that cannot be written.
#[test]
fn a_report_gone_wrong_fails_the_run_and_the_output_is_shown() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = Run::start("moved", None, &[], "print('done')", |_, _| {});
    wait_for("its folders", LONG, || !run.folders().is_empty());
    let file = run.dir.join("r.json");
    std::fs::rename(&file, run.dir.join("away")).expect("rename");
    let (status, _) = run.ends(LONG);
    assert_eq!(status.code(), Some(1), "{}", run.said("err"));
    assert_eq!(run.said("out"), "done\n");
    assert_eq!(run.report()["playpen_exit_status"], 1);

    let dir = scratch("full");
    let mut args = vec!["--experimental-hostile-preview"];
    args.extend(["--allow", "198.51.100.7:80/tcp", "--report", "/dev/full"]);
    args.extend(["--", "python3", "-c", "print('done')"]);
    let out = playpen(&dir, &args, None).output().expect("playpen");
    let shown = show(&out);
    assert_eq!(out.status.code(), Some(1), "{shown}");
    assert_eq!(out.stdout, b"done\n", "{shown}");
    assert!(
        shown.contains("could not write the final report"),
        "{shown}"
    );
}

/// While the mounts are looked at, and several do not answer, a first signal
/// is answered at once, and a second ends the look.
#[test]
fn stop_signals_are_answered_while_the_mounts_are_looked_at() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let hung = scratch("scan-hung");
    let mounts: Vec<FusePass> = ["a", "b", "c"]
        .into_iter()
        .map(|n| {
            std::fs::write(hung.join(n), "").expect("write");
            FusePass::mount(&hung.join(n), "x")
        })
        .collect();
    let mut run = Run::start("scan", None, &[], "raise SystemExit(7)", |_, _| {});
    for m in &mounts {
        m.playpen(run.child.id());
        m.silence();
    }
    let held = || mounts.iter().map(FusePass::held).sum::<usize>();
    wait_for("a held look", LONG, || held() > 0);
    run.signal(Signal::SIGTERM);
    let from = Instant::now();
    wait_for("the answer", Duration::from_millis(400), || {
        run.said("err").contains(ENDED)
    });
    let answered = from.elapsed();
    std::thread::sleep(Duration::from_millis(600).saturating_sub(from.elapsed()));
    let looked = held();
    run.signal(Signal::SIGINT);
    let (status, took) = run.ends(LONG);
    let r = run.report();
    println!(
        "OBS scan: answered after {answered:?}; {looked} held; {status}, {took:.2} s after the second"
    );
    assert!(looked < 3, "all had been looked at");
    assert_eq!(status.code(), Some(1), "{r}");
    assert!(took < 1.2, "{took:.2} s");
    assert_eq!(r["hostile"]["exit_claimed"], "exit 7", "{r}");
    assert!(r["message"].to_string().contains("got SIGINT again"), "{r}");
}

/// The 0.5 s are counted from the first signal, also when the output has
/// begun to be shown since: a second one 0.6 s after it counts.
#[cfg(feature = "test-plants")]
#[test]
fn a_second_signal_counts_from_the_first_across_the_removal() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = Run::start(
        "across",
        Some("slow-end"),
        &[],
        "import sys; sys.stdout.write('x' * 300000)",
        |dir, cmd| {
            std::fs::write(dir.join("hold-remove"), "").expect("write");
            cmd.stdout(Stdio::piped());
        },
    );
    wait_for("the removal", LONG, || {
        run.said("end-held") == "hold-remove"
    });
    run.signal(Signal::SIGTERM);
    let first = Instant::now();
    wait_for("the answer", SOON, || run.said("err").contains(ENDED));
    std::thread::sleep(Duration::from_millis(450).saturating_sub(first.elapsed()));
    std::fs::remove_file(run.dir.join("hold-remove")).expect("remove");
    wait_for("the report", SOON, || {
        serde_json::from_str::<Value>(&run.said("r.json")).is_ok()
    });
    std::thread::sleep(Duration::from_millis(600).saturating_sub(first.elapsed()));
    let apart = first.elapsed();
    run.signal(Signal::SIGTERM);
    let (status, took) = run.ends(SOON);
    println!("OBS across: {apart:?} apart; {status} after {took:.2} s");
    assert!(apart < Duration::from_millis(900), "too slow: {apart:?}");
    assert_eq!(status.code(), Some(1));
}

/// A run refused for a reason of its own and then stopped, while its files
/// are removed: the report has both.
#[cfg(feature = "test-plants")]
#[test]
fn a_stop_after_a_refusal_keeps_the_refusals_reason() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let held = Held::new("refused");
    let mut run = Run::start(
        "refused",
        Some("slow-end"),
        &["--workspace-copy", held.tree.to_str().expect("utf-8")],
        "raise SystemExit(7)",
        |dir, cmd| {
            std::fs::write(dir.join("hold-remove"), "").expect("write");
            cmd.env("PLAYPEN_MKE2FS", "/bin/false");
        },
    );
    wait_for("the removal", LONG, || {
        run.said("end-held") == "hold-remove"
    });
    run.signal(Signal::SIGTERM);
    std::thread::sleep(Duration::from_millis(200));
    std::fs::remove_file(run.dir.join("hold-remove")).expect("remove");
    let (status, _) = run.ends(SOON);
    let r = run.assert_nothing_was_run(status, Signal::SIGTERM);
    println!("OBS refused: {}", r["message"]);
    let message = r["message"].to_string();
    assert!(
        message.contains("it had been refused already: ") && message.contains("mke2fs"),
        "{message}"
    );
}

/// No file of the run's is open in playpen when their removal begins: NFS
/// and sshfs would keep it under another name, and its directory with it.
#[cfg(feature = "test-plants")]
#[test]
fn nothing_of_the_run_is_open_when_its_files_are_removed() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = at_the_end("end-open", "hold-remove");
    let folders = run.folders();
    assert!(!folders.is_empty(), "no folder");
    let fds = format!("/proc/{}/fd", run.child.id());
    let open: Vec<PathBuf> = std::fs::read_dir(fds)
        .expect("its descriptors")
        .flatten()
        .filter_map(|e| std::fs::read_link(e.path()).ok())
        .collect();
    println!("OBS open: {open:?}");
    assert!(open.iter().any(|f| f.ends_with("r.json")), "{open:?}");
    for f in &folders {
        assert!(!open.iter().any(|o| o.starts_with(f)), "{f:?}: {open:?}");
    }
    std::fs::remove_file(run.dir.join("hold-remove")).expect("remove");
    let (status, _) = run.ends(LONG);
    assert_eq!(status.code(), Some(7), "{}", run.said("err"));
    assert_eq!(run.said("out"), "done\n");
}

/// Ctrl-C at a terminal reaches playpen's whole process group: at the start,
/// while the guest runs, and after the run it does what a signal to playpen
/// alone does.
#[cfg(feature = "test-plants")]
#[test]
fn ctrl_c_to_the_whole_group_does_the_same() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let ctrl_c = |run: &Run| {
        let group = nix::unistd::Pid::from_raw(i32::try_from(run.child.id()).expect("pid"));
        nix::sys::signal::killpg(group, Signal::SIGINT).expect("killpg");
    };
    let held = Held::new("group");
    let mut run = Run::start(
        "group-start",
        None,
        &["--workspace-copy", held.tree.to_str().expect("utf-8")],
        "raise SystemExit(7)",
        |_, cmd| {
            cmd.process_group(0).env("PLAYPEN_MKE2FS", &held.mke2fs);
        },
    );
    let mke2fs = held.runs();
    ctrl_c(&run);
    let (status, _) = run.ends(SOON);
    run.assert_nothing_was_run(status, Signal::SIGINT);
    assert!(!alive(&mke2fs), "mke2fs is left");

    let sleeps = "import time; time.sleep(60)";
    let mut run = Run::start("group-run", None, &[], sleeps, |_, cmd| {
        cmd.process_group(0);
    });
    wait_for("the VMM", LONG, || vmm_runs(run.child.id()));
    std::thread::sleep(Duration::from_secs(1));
    ctrl_c(&run);
    let (status, _) = run.ends(LONG);
    let r = run.report();
    assert_eq!(status.code(), Some(1), "{r}");
    assert_eq!(r["stop_reason"], "playpen got SIGINT", "{r}");
    assert_cleaned(&r);
    assert_eq!(run.folders(), Vec::<PathBuf>::new());

    let job = "print('done'); raise SystemExit(7)";
    let mut run = Run::start("group-end", Some("slow-end"), &[], job, |dir, cmd| {
        std::fs::write(dir.join("hold-hash"), "").expect("write");
        cmd.process_group(0);
    });
    wait_for("the end", LONG, || run.said("end-held") == "hold-hash");
    ctrl_c(&run);
    wait_for("the answer", SOON, || run.said("err").contains(ENDED));
    std::fs::remove_file(run.dir.join("hold-hash")).expect("remove");
    let (status, _) = run.ends(LONG);
    let r = run.report();
    assert_eq!(status.code(), Some(7), "{r}");
    assert_eq!(r["outcome"], "ran", "{r}");
    assert_cleaned(&r);
}

/// A report to the regular file that stdout or stderr is open on comes after
/// the output there: over its start with `>`, whose offset is another, and
/// alone with `>>` when the output is no longer than it.
#[test]
fn a_report_to_the_same_file_as_the_output_comes_after_it() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for stream in ["stdout", "stderr"] {
        for append in [false, true] {
            for size in [5, 20000] {
                let dir = scratch("same-file");
                let at = dir.join("both");
                let to = format!("/dev/{stream}");
                let job = format!("import sys; sys.{stream}.write('x' * {size})");
                let mut args = vec!["--experimental-hostile-preview"];
                args.extend(["--allow", "198.51.100.7:80/tcp", "--report", &to]);
                args.extend(["--", "python3", "-c", &job]);
                let mut cmd = playpen(&dir, &args, None);
                let mut both = std::fs::File::options();
                both.create(true).append(append).write(true);
                let both = both.open(&at).expect("open");
                cmd.stdout(Stdio::null()).stderr(Stdio::null());
                if stream == "stdout" {
                    cmd.stdout(both);
                } else {
                    cmd.stderr(both);
                }
                let status = cmd.status().expect("playpen");
                let text = std::fs::read_to_string(&at).expect("read");
                let what = format!("{stream}, append {append}, {size}");
                println!("OBS same file: {what}: {status}, {} bytes", text.len());
                assert_eq!(status.code(), Some(0), "{what}: {text}");
                // The first value in it; what a longer output leaves follows.
                let mut values = serde_json::Deserializer::from_str(&text).into_iter();
                let r: Value = values.next().expect("a value").expect("the report");
                assert_eq!(r["outcome"], "ran", "{what}");
                let rest = &text[values.byte_offset()..];
                assert_eq!(rest.trim().is_empty(), size == 5, "{what}: {rest}");
            }
        }
    }
}

/// The output's files must have what the receiver kept: one cut, one that
/// grew and one that is gone fail the run, and the message is not about the
/// clean-up.
#[cfg(feature = "test-plants")]
#[test]
fn an_output_that_is_not_what_was_received_fails_the_run() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    for (how, said) in [
        ("cut", "stdout: 5 bytes were received, but its file had 2"),
        ("grown", "stdout: 5 bytes were received, but its file had 9"),
        ("gone", "stdout: No such file or directory"),
    ] {
        let mut run = at_the_end(how, "hold-hash");
        let file = run
            .folders()
            .into_iter()
            .map(|f| f.join("out/stdout"))
            .find(|f| there(f))
            .expect("the output's file");
        match how {
            "cut" => std::fs::write(&file, "do"),
            "grown" => std::fs::write(&file, "done\nmore"),
            _ => std::fs::remove_file(&file),
        }
        .expect("change");
        std::fs::remove_file(run.dir.join("hold-hash")).expect("remove");
        let (status, _) = run.ends(LONG);
        let (r, err) = (run.report(), run.said("err"));
        println!("OBS output {how}: {status}; {}", r["message"]);
        assert_eq!(status.code(), Some(1), "{r}");
        assert_eq!(r["outcome"], "error", "{r}");
        let message = r["message"].as_str().expect("a message");
        assert!(
            message.starts_with("the command's output is not whole"),
            "{message}"
        );
        assert!(
            message.contains(said) && err.contains(said),
            "{message}\n{err}"
        );
        assert!(r["hostile"]["failures"].to_string().contains(said), "{r}");
        assert_cleaned(&r);
        assert_eq!(run.folders(), Vec::<PathBuf>::new());
    }
}

/// Relative paths in every option that names a file of the host's, in
/// $TMPDIR and for mke2fs: some are read by children that work in `/`. The
/// report has them as they were given.
#[test]
fn relative_paths_are_the_ones_that_are_read() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    // Below /tmp, so that TMPDIR=tmp seen from `/` would be a directory that
    // holds the workspace; and short, for the sockets below it.
    let dir = PathBuf::from(format!("/tmp/bn3car-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("mkdir");
    std::fs::create_dir(dir.join("tmp")).expect("mkdir");
    std::fs::create_dir(dir.join("tree")).expect("mkdir");
    std::fs::write(dir.join("tree/f"), "from the tree\n").expect("write");
    let pass = dir.join("p");
    std::fs::create_dir(&pass).expect("mkdir");
    std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    let file = pass.join("test.pass.toml");
    std::fs::write(&file, PassRun::text(80, false)).expect("write");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    // It writes to a relative path before it is mke2fs.
    let mke2fs = dir.join("mke2fs");
    let script =
        "#!/bin/sh\npwd >mke2fs-was-in\nPATH=/usr/bin:/usr/sbin:/sbin\nexec mke2fs \"$@\"\n";
    std::fs::write(&mke2fs, script).expect("write");
    std::fs::set_permissions(&mke2fs, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    // Long enough for some re-reads of the pass, each in a child.
    let job = "import time; time.sleep(1); print(open('f').read(), end='')";
    let mut args = vec!["--experimental-hostile-preview", "--pass-recheck-ms", "100"];
    args.extend(["--pass", "p/test.pass.toml", "--workspace-copy", "tree"]);
    args.extend(["--artifacts", "kept", "--report", "r.json"]);
    args.extend(["--", "python3", "-c", job]);
    let mut cmd = playpen(&dir, &args, None);
    // Without $XDG_RUNTIME_DIR the sockets are made in $TMPDIR, and the user
    // manager is found by its address.
    if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none() {
        let bus = std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");
        cmd.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus}/bus"));
    }
    cmd.env_remove("XDG_RUNTIME_DIR").env("TMPDIR", "tmp");
    let out = cmd
        .env("PLAYPEN_MKE2FS", "./mke2fs")
        .output()
        .expect("playpen");
    let shown = show(&out);
    assert_eq!(out.status.code(), Some(0), "{shown}");
    assert_eq!(out.stdout, b"from the tree\n", "{shown}");
    let kept = std::fs::read(dir.join("kept/stdout")).expect("kept");
    assert_eq!(kept, b"from the tree\n");
    let was_in = std::fs::read_to_string(dir.join("mke2fs-was-in")).expect("mke2fs's directory");
    assert_eq!(Path::new(was_in.trim_end()), dir);
    let r = report(&dir.join("r.json"));
    assert_eq!(r["outcome"], "ran", "{r}");
    assert_eq!(r["hostile"]["artifacts"], "kept", "{r}");
    assert!(r["hostile"]["timings"]["cold_start_s"].is_f64(), "{r}");
    let left = std::fs::read_dir(dir.join("tmp")).expect("tmp").count();
    assert_eq!(left, 0, "left in $TMPDIR");
    std::fs::remove_dir_all(&dir).expect("remove");
}

/// `--artifacts` holds something that has stopped answering when the run
/// ends: the first signal is answered at once, the second gives up, and the
/// report says that the mounts were not checked.
#[test]
fn stop_signals_are_answered_while_the_artifacts_do_not_answer() {
    if !fuse_or_skip() {
        return;
    }
    let _one = lock();
    let job = "import time; time.sleep(4); raise SystemExit(7)";
    let mut run = Run::start("artifacts", None, &["--artifacts", "kept"], job, |_, _| {});
    let kept = run.dir.join("kept");
    wait_for("the artifacts", LONG, || {
        there(&kept.join("exports")) && there(&kept.join("stdout"))
    });
    std::fs::write(kept.join("hung"), "").expect("write");
    let hung = FusePass::mount(&kept.join("hung"), "x");
    hung.playpen(run.child.id());
    hung.silence();
    wait_for("a held look", LONG, || hung.held() > 0);
    run.signal(Signal::SIGTERM);
    let from = Instant::now();
    // A few ms as a rule. The limit is far above what a loaded host adds, and
    // still tells: with the listing in playpen itself no answer comes at all,
    // as the filesystem never answers.
    wait_for("the answer", Duration::from_secs(10), || {
        run.said("err").contains(ENDED)
    });
    let answered = from.elapsed();
    std::thread::sleep(Duration::from_millis(700));
    assert!(
        run.child.try_wait().expect("wait").is_none(),
        "one ended it"
    );
    run.signal(Signal::SIGINT);
    let (status, took) = run.ends(LONG);
    let r = run.report();
    println!(
        "OBS artifacts: answered after {answered:?}; {status}, {took:.2} s after the second; {}",
        r["message"]
    );
    assert_eq!(status.code(), Some(1), "{r}");
    assert!(took < 3.0, "{took:.2} s");
    assert_eq!(r["hostile"]["exit_claimed"], "exit 7", "{r}");
    let message = r["message"].to_string();
    assert!(message.contains("got SIGINT again"), "{message}");
    assert!(
        message.contains("the mounts could not be checked"),
        "{message}"
    );
    assert_eq!(run.folders(), Vec::<PathBuf>::new());
}

/// Two signals while the VMM's ID is given back end that too; the ID is then
/// free for the next run.
#[cfg(feature = "test-plants")]
#[test]
fn stop_signals_are_answered_while_the_id_is_given_back() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let mut run = at_the_end("release", "hold-release");
    run.signal(Signal::SIGTERM);
    wait_for("the answer", SOON, || run.said("err").contains(ENDED));
    std::thread::sleep(Duration::from_millis(600));
    run.signal(Signal::SIGTERM);
    let (status, took) = run.ends(LONG);
    let r = run.report();
    println!(
        "OBS release: {status}, {took:.2} s after the second; {}",
        r["message"]
    );
    assert_eq!(status.code(), Some(1), "{r}");
    assert!(took < 3.0, "{took:.2} s");
    assert!(r["message"].to_string().contains("stays out of use"), "{r}");
    let id = r["workload_ids"]["uid"].clone();
    let mut next = Run::start("released", None, &[], "raise SystemExit(7)", |_, _| {});
    let (status, _) = next.ends(LONG);
    let r = next.report();
    assert_eq!(status.code(), Some(7), "{r}");
    assert_eq!(r["workload_ids"]["uid"], id, "{r}");
}

/// FIFOs in place of the kept files hold nothing up, and more in the
/// artifacts than a child's answer may take is a problem.
#[test]
fn artifacts_that_were_tampered_with_fail_the_run_and_do_not_hold_it_up() {
    if !images_or_skip() {
        return;
    }
    let _one = lock();
    let job = "import time; print('done', flush=True); time.sleep(8); raise SystemExit(7)";
    for how in ["fifo", "names"] {
        let args = ["--artifacts", "kept"];
        let mut run = Run::start(how, None, &args, job, |_, _| {});
        let kept = run.dir.join("kept");
        wait_for("the output", LONG, || run.said("kept/stdout") == "done\n");
        if how == "fifo" {
            for f in ["stdout", "serial.log"] {
                std::fs::remove_file(kept.join(f)).expect("remove");
                nix::unistd::mkfifo(&kept.join(f), nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
            }
        } else {
            // Each is named in the answer, as it has more than one link.
            std::fs::write(kept.join("one"), "").expect("write");
            for n in 0..5000 {
                let name = format!("{n:0>240}");
                std::fs::hard_link(kept.join("one"), kept.join(name)).expect("link");
            }
        }
        let (status, _) = run.ends(LONG);
        let r = run.report();
        println!("OBS tampered {how}: {status}; {}", r["message"]);
        assert_eq!(status.code(), Some(1), "{r}");
        let said = if how == "fifo" {
            "stdout: it is not a regular file any more"
        } else {
            "what is in them was not listed: its answer is too long"
        };
        assert!(r["message"].to_string().contains(said), "{r}");
        assert_eq!(run.folders(), Vec::<PathBuf>::new());
    }
}
