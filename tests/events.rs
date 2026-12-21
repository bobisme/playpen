#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]

use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::process::Command;

use nix::fcntl::OFlag;
use nix::unistd::{pipe2, write};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

fn stream_command(args: &[&str], full: bool) -> (std::process::Output, File) {
    let (r, w) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).expect("pipe");
    if full {
        let buf = [0_u8; libc::PIPE_BUF];
        while write(&w, &buf).is_ok() {}
    }
    let raw = w.as_raw_fd();
    let mut cmd = Command::new(BIN);
    cmd.args(["run", "--events-fd", "42"]).args(args);
    // SAFETY: dup2 and fcntl are async-signal-safe. w remains live until spawn.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 42) < 0 || libc::fcntl(42, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("CLI");
    drop(w);
    (out, File::from(r))
}

#[test]
fn event_refusal_is_private_and_terminal() {
    let (out, r) = stream_command(&["--allow", "INVALID_PRIVATE", "--", "true"], false);
    let mut data = String::new();
    BufReader::new(r)
        .read_to_string(&mut data)
        .expect("complete stream");
    let record: Value = serde_json::from_str(&data).expect("single record");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(record["event"], "terminal");
    assert_eq!(record["details"]["outcome"], "refused");
    assert!(!data.contains("INVALID_PRIVATE"));
}

#[test]
fn events_separate_child_status_and_survive_a_full_pipe() {
    let args = [
        "--no-network",
        "--",
        "sh",
        "-c",
        "test ! -e /proc/self/fd/42 || exit 77; printf child; printf diagnostic >&2; exit 2",
    ];
    let (out, r) = stream_command(&args, false);
    assert_eq!(out.stdout, b"child");
    assert!(String::from_utf8_lossy(&out.stderr).contains("diagnostic"));
    assert_eq!(out.status.code(), Some(2));
    let mut reader = BufReader::with_capacity(3, r);
    let mut records = Vec::new();
    let mut line = String::new();
    while reader.read_line(&mut line).expect("pipe") > 0 {
        records.push(serde_json::from_str::<Value>(&line).expect("complete JSON line"));
        line.clear();
    }
    assert_eq!(records.len(), 3);
    for (i, name) in ["validated", "starting", "terminal"].iter().enumerate() {
        assert_eq!(records[i]["event"], *name);
        assert_eq!(records[i]["seq"], i + 1);
    }
    assert_eq!(records[2]["details"]["child_exit"], 2);
    assert_eq!(records[2]["details"]["outcome"], "ran");
    let (full, _) = stream_command(&args, true);
    assert_eq!(full.stdout, b"child");
    assert_eq!(full.status.code(), Some(2));
}

#[test]
fn a_regular_file_is_refused_with_the_workaround() {
    let path = std::env::temp_dir().join(format!("playpen-events-{}.jsonl", std::process::id()));
    let file = File::create(&path).expect("file");
    let raw = file.as_raw_fd();
    let mut cmd = Command::new(BIN);
    cmd.args(["run", "--events-fd", "42", "--no-network", "--", "true"]);
    // SAFETY: dup2 and fcntl are async-signal-safe. file remains live until spawn.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 42) < 0 || libc::fcntl(42, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("CLI");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("requires the write end of a pipe"), "{err}");
    assert!(err.contains("42> >(cat > events.jsonl)"), "{err}");
    assert!(err.contains("nothing was run"), "{err}");
    assert_eq!(std::fs::metadata(&path).expect("stat").len(), 0);
    let _ = std::fs::remove_file(&path);
}

/// Starts `playpen run --events-fd 42 --no-network -- true` with `w` as the
/// events pipe and waits for it, for at most 60 s; returns the exit code
/// and how long it took.
fn timed_run(w: &std::os::fd::OwnedFd) -> (Option<i32>, std::time::Duration) {
    let raw = w.as_raw_fd();
    let mut cmd = Command::new(BIN);
    cmd.args(["run", "--events-fd", "42", "--no-network", "--", "true"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: dup2 and fcntl are async-signal-safe. w remains live until spawn.
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(raw, 42) < 0 || libc::fcntl(42, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let start = std::time::Instant::now();
    let mut child = cmd.spawn().expect("CLI");
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            return (status.code(), start.elapsed());
        }
        if start.elapsed() > std::time::Duration::from_secs(60) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("playpen did not exit within 60 s with a reader that takes nothing");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A reader that takes nothing cannot hold playpen past the end of the
/// run for more than 5 seconds (spec, "Supervisor lifecycle events"): the
/// records wait for it that long, then the stream is closed and playpen
/// exits. The reader then gets EOF, with no record and so no `terminal`.
#[test]
fn a_stuck_reader_holds_the_exit_for_5_seconds_at_most() {
    // The same run with a reader that keeps up, for its own duration.
    let (r, w) = pipe2(OFlag::O_CLOEXEC).expect("pipe");
    let reader = std::thread::spawn(move || {
        let mut data = String::new();
        File::from(r).read_to_string(&mut data).map(|_| data)
    });
    let (code, base) = timed_run(&w);
    drop(w);
    let data = reader.join().expect("reader").expect("read");
    assert_eq!(code, Some(0));
    let last: Value = serde_json::from_str(data.lines().last().unwrap_or_default()).expect("JSON");
    assert_eq!(last["event"], "terminal", "{data}");

    // A pipe already full, whose reader never reads while playpen runs.
    let (r, w) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK).expect("pipe");
    let buf = [0_u8; libc::PIPE_BUF];
    let mut filled = 0;
    while let Ok(n) = write(&w, &buf) {
        filled += n;
    }
    let (code, took) = timed_run(&w);
    drop(w);
    assert_eq!(code, Some(0));
    assert!(
        took >= std::time::Duration::from_millis(4900),
        "playpen did not wait for the reader: {took:?} (with a reader: {base:?})"
    );
    assert!(
        took < base + std::time::Duration::from_secs(8),
        "playpen waited longer than 5 s for the reader: {took:?} (with a reader: {base:?})"
    );
    let mut rest = Vec::new();
    File::from(r).read_to_end(&mut rest).expect("read to EOF");
    assert_eq!(rest.len(), filled, "a record got into the full pipe");
    assert!(rest.iter().all(|b| *b == 0));
}
