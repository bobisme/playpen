//! Integration tests of `--profile native`: the command runs as an ID from
//! the caller's subordinate range (src/identity.rs), with the network gate
//! as under the default profile. Each refusal or denial here has a twin that
//! shows the same thing working where it is allowed.
//!
//! The command runs as another user, so everything it must read or write
//! lives in directories made for it under the system's temporary directory,
//! never under the caller's home or the build directory. Network checks use
//! documentation addresses on the sandbox's own `lo` (the hidden `--lo-addr`
//! test aid), as tests/run.rs does: no packet leaves the machine. These
//! tests run playpen on the real host, with pasta attached: the fake hosts of
//! the other suites give playpen a user namespace with one ID, where no
//! subordinate ID can be mapped.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod common;

use common::{BIN_VAR, Started, assert_none_left, bin, select_bin};

/// Why the native profile cannot run here, if it cannot. A bad
/// `PLAYPEN_BIN` fails here, before any skip.
fn skip_reason() -> Option<String> {
    bin();
    let max = std::fs::read_to_string("/proc/sys/user/max_user_namespaces").unwrap_or_default();
    if max.trim().is_empty() || max.trim() == "0" {
        return Some("user namespaces are not available".into());
    }
    if let Some(tool) = missing_tool(&["nft", "newuidmap", "newgidmap"]) {
        return Some(format!("{tool} is not installed"));
    }
    if workload_ids().is_none() {
        return Some("this user has no range in /etc/subuid and /etc/subgid".into());
    }
    None
}

/// The first of `tools` not in the usual system directories.
fn missing_tool<'a>(tools: &[&'a str]) -> Option<&'a str> {
    tools.iter().copied().find(|tool| {
        !["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
            .iter()
            .any(|d| Path::new(d).join(tool).exists())
    })
}

macro_rules! require_native {
    () => {
        if let Some(why) = skip_reason() {
            eprintln!("SKIPPED: {why}");
            return;
        }
    };
}

/// The host user and group IDs a native run gives the command when its
/// slot is the top one; each run takes a slot of its own below it.
fn workload_ids() -> Option<(u32, u32)> {
    let (u, g) = ranges()?;
    Some((playpen::identity::top(u), playpen::identity::top(g)))
}

/// Which slot a native run's host IDs are (bn-3g9): `Some(k)` when the user
/// ID and the group ID are both the top of their range less `k`, within the
/// slots.
fn slot_of(uid: u32, gid: u32) -> Option<u32> {
    let (u, g) = ranges()?;
    let k = playpen::identity::top(u).checked_sub(uid)?;
    (k < playpen::slots::count(u, g) && playpen::slots::ids(u, g, k) == (uid, gid)).then_some(k)
}

/// The caller's subordinate user and group ranges (first ID, count). Both
/// files list ranges by the user's name or user ID.
fn ranges() -> Option<((u32, u32), (u32, u32))> {
    let uid = nix::unistd::getuid();
    let name = nix::unistd::User::from_uid(uid).ok().flatten()?.name;
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let u = playpen::identity::range(&read("/etc/subuid"), &name, uid.as_raw())?;
    let g = playpen::identity::range(&read("/etc/subgid"), &name, uid.as_raw())?;
    Some((u, g))
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn run(profile: &str, args: &[&str]) -> Output {
    Command::new(bin())
        .args(["run", "--profile", profile])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"))
}

fn unique(name: &str) -> String {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("playpen-native-{name}-{}-{n}", std::process::id())
}

/// A directory under the system's temporary directory with `mode`, removed
/// with what is in it when dropped. With mode 0777 and no sticky bit the
/// caller can remove files another user made in it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str, mode: u32) -> Self {
        let dir = std::env::temp_dir().join(unique(name));
        std::fs::create_dir(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A native run started by these tests is the executable `PLAYPEN_BIN`
/// names, read here apart from [`bin`], or cargo's without it (bn-3mvx).
/// The kernel's link to the running launcher's file says which ran, so a
/// test run against an installed copy shows that copy ran.
#[test]
fn native_tests_run_the_selected_playpen() {
    require_native!();
    let named = std::env::var_os(BIN_VAR).map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_playpen")),
        PathBuf::from,
    );
    let expected = std::fs::canonicalize(&named)
        .unwrap_or_else(|e| panic!("canonicalize {}: {e}", named.display()));
    // A number no other process uses, in the launcher's command line and
    // the sleep's, so the check after counts only this run.
    let token = format!(
        "{}.{}",
        900_000 + std::process::id() % 90_000,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    );
    let script = format!("echo ready; exec sleep {token}");
    let started = Started::first_line(
        Command::new(bin())
            .args(["run", "--profile", "native", "--no-network", "--"])
            .args(["sh", "-c", &script])
            .stdin(Stdio::null()),
        Duration::from_secs(10),
    );
    let ran = std::fs::read_link(format!("/proc/{}/exe", started.guard.id()));
    // The file the launcher runs, followed to its inode even if it was
    // replaced or removed: qualify (bn-378) checks it is the one it hashed.
    let inode = std::fs::metadata(format!("/proc/{}/exe", started.guard.id()));
    let line = started.line.clone();
    let stderr = started.stop();
    assert_none_left(&token);
    assert_eq!(
        line.as_deref().map(str::trim),
        Some("ready"),
        "the native command did not start: {stderr}"
    );
    let ran = ran.unwrap_or_else(|e| panic!("read the launcher's exe: {e}"));
    let inode = inode.unwrap_or_else(|e| panic!("stat the launcher's exe: {e}"));
    eprintln!("playpen that ran: {}", ran.display());
    eprintln!("playpen inode that ran: {}:{}", inode.dev(), inode.ino());
    assert_eq!(ran, expected, "the launcher is not the selected playpen");
}

#[test]
fn a_playpen_bin_that_is_not_an_executable_file_is_refused() {
    let dir = Scratch::new("bin-var", 0o755);
    let plain = dir.0.join("plain");
    std::fs::write(&plain, "").unwrap_or_else(|e| panic!("{e}"));
    let cargo = env!("CARGO_BIN_EXE_playpen");
    for (value, why) in [
        (dir.0.join("missing"), "cannot be used"),
        (plain.clone(), "not an executable file"),
        (dir.0.clone(), "not an executable file"),
        (PathBuf::from("playpen"), "not an absolute path"),
    ] {
        let got = select_bin(Some(value.clone().into()), cargo);
        assert!(
            got.as_ref().is_err_and(|e| e.contains(why)),
            "{}: {got:?}",
            value.display()
        );
    }
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        select_bin(Some(plain.clone().into()), cargo).as_deref(),
        Ok(plain.to_str().unwrap_or_default())
    );
    assert_eq!(select_bin(None, cargo).as_deref(), Ok(cargo));
}

#[test]
fn native_runs_the_command_as_a_subordinate_id_without_groups_or_capabilities() {
    require_native!();
    let dir = Scratch::new("ids", 0o777);
    for (profile, owner) in [
        // The native IDs are read from the maps below.
        ("native", (0, 0)),
        (
            "default",
            (
                nix::unistd::getuid().as_raw(),
                nix::unistd::getgid().as_raw(),
            ),
        ),
    ] {
        // The native command cannot reach the host's tree (bn-2hv), so its
        // host IDs are read from the maps the kernel holds; the default
        // command's from a file it makes.
        let made = dir.0.join(format!("made-{profile}"));
        let script = if profile == "native" {
            "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status; \
             sed 's/^/uid_map: /' /proc/self/uid_map; sed 's/^/gid_map: /' /proc/self/gid_map"
                .to_owned()
        } else {
            format!(
                "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status; touch '{}'",
                made.display()
            )
        };
        let out = run(profile, &["--no-network", "--", "sh", "-c", &script]);
        let stdout = text(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{profile}: {}",
            text(&out.stderr)
        );
        let field = |k: &str| {
            stdout
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .map_or("missing", str::trim)
                .to_owned()
        };
        assert_eq!(field("NoNewPrivs:"), "1", "{profile}: {stdout}");
        for cap in ["CapInh:", "CapPrm:", "CapEff:", "CapAmb:"] {
            assert_eq!(field(cap), "0000000000000000", "{profile} {cap}: {stdout}");
        }
        if profile == "default" {
            let meta = std::fs::metadata(&made).unwrap_or_else(|e| panic!("{profile}: {e}"));
            assert_eq!(
                (meta.uid(), meta.gid()),
                owner,
                "{profile}: host owner of {}",
                made.display()
            );
        } else {
            let maps = |k: &str| -> Vec<Vec<String>> {
                stdout
                    .lines()
                    .filter_map(|l| l.strip_prefix(k))
                    .map(|l| l.split_whitespace().map(str::to_owned).collect())
                    .collect()
            };
            let want = |own: u32, w: u32| {
                vec![
                    vec!["0".to_owned(), own.to_string(), "1".to_owned()],
                    vec!["1000".to_owned(), w.to_string(), "1".to_owned()],
                ]
            };
            let mapped = |k: &str| -> u32 {
                maps(k)
                    .get(1)
                    .and_then(|l| l.get(1))
                    .and_then(|n| n.parse().ok())
                    .unwrap_or_default()
            };
            let (uid, gid) = (mapped("uid_map: "), mapped("gid_map: "));
            assert!(slot_of(uid, gid).is_some(), "not a slot's IDs: {stdout}");
            assert_eq!(
                maps("uid_map: "),
                want(nix::unistd::getuid().as_raw(), uid),
                "{stdout}"
            );
            assert_eq!(
                maps("gid_map: "),
                want(nix::unistd::getgid().as_raw(), gid),
                "{stdout}"
            );
            assert_eq!(
                field("Groups:"),
                "",
                "native keeps no supplementary group: {stdout}"
            );
            assert!(field("Uid:").starts_with("1000"), "{stdout}");
        }
    }
}

/// The caller's file is not in the native command's root at all (bn-2hv); it
/// stays unreadable when a host path is granted, by the separate ID.
#[test]
fn native_cannot_read_a_file_only_the_caller_can() {
    require_native!();
    let dir = Scratch::new("private", 0o755);
    let secret = dir.0.join("secret");
    std::fs::write(&secret, "caller-only-marker\n").unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    let path = secret.display().to_string();
    let native = run("native", &["--no-network", "--", "cat", &path]);
    assert_ne!(
        native.status.code(),
        Some(0),
        "native read it: {}",
        text(&native.stdout)
    );
    assert!(!text(&native.stdout).contains("caller-only-marker"));
    assert!(
        text(&native.stderr).contains("No such file or directory"),
        "{}",
        text(&native.stderr)
    );
    // Twin: the default profile is the caller and reads it.
    let default = run("default", &["--no-network", "--", "cat", &path]);
    assert_eq!(default.status.code(), Some(0), "{}", text(&default.stderr));
    assert_eq!(text(&default.stdout), "caller-only-marker\n");
}

/// The reach checks of tests/run.rs, with Python instead of playpen's own
/// probe, which lives where the command's user cannot read it.
const REACH: &str = r"
import json, socket, sys
servers = []
for a in ('192.0.2.1', '192.0.2.2'):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((a, 9101)); s.listen(); servers.append(s)
for a in ('192.0.2.1', '192.0.2.2'):
    c = socket.socket(); c.settimeout(2)
    try:
        c.connect((a, 9101)); print(json.dumps({'target': a, 'reached': True}))
    except OSError as e:
        print(json.dumps({'target': a, 'reached': False, 'error': e.errno}))
    c.close()
";

#[test]
fn native_keeps_the_network_gate() {
    require_native!();
    let python = ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists());
    let Some(python) = python else {
        eprintln!("SKIPPED: python3 is not installed");
        return;
    };
    let script = format!(
        "{python} -I -c \"$1\"; /usr/bin/nft flush ruleset; echo flush=$?; {python} -I -c \"$1\"; \
         getent hosts svc.example; echo mapped=$?; getent hosts other.example; echo unmapped=$?"
    );
    let mut seen = Vec::new();
    for profile in ["native", "default"] {
        let report = std::env::temp_dir().join(format!("{}.json", unique("gate")));
        let out = run(
            profile,
            &[
                "--allow",
                "192.0.2.1:9101/tcp",
                "--host",
                "svc.example=192.0.2.1",
                "--lo-addr",
                "192.0.2.1",
                "--lo-addr",
                "192.0.2.2",
                "--format",
                "json",
                "--report",
                report.to_str().unwrap_or(""),
                "--",
                "sh",
                "-c",
                &script,
                "sh",
                REACH,
            ],
        );
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&report).unwrap_or_default())
                .unwrap_or_default();
        let _ = std::fs::remove_file(&report);
        let stdout = text(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{profile}: {}",
            text(&out.stderr)
        );
        let reach: Vec<serde_json::Value> = stdout
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        assert_eq!(reach.len(), 4, "{profile}: {stdout}");
        for r in &reach {
            let approved = r["target"] == "192.0.2.1";
            assert_eq!(r["reached"], approved, "{profile}: {r}");
        }
        // Default: nft opens its netlink socket and the kernel refuses the
        // change (1). Native: the system call filter refuses the
        // netfilter netlink socket itself, so nft cannot open one (3).
        let refused = if profile == "native" {
            "flush=3"
        } else {
            "flush=1"
        };
        assert!(
            stdout.contains(refused),
            "{profile}: the command flushed the rules, or was refused another way: {stdout}"
        );
        assert!(
            stdout.contains("192.0.2.1       svc.example")
                || stdout.contains("192.0.2.1 svc.example"),
            "{profile}: {stdout}"
        );
        assert!(
            stdout.contains("mapped=0") && stdout.contains("unmapped=2"),
            "{profile}: {stdout}"
        );
        assert!(
            json["dropped"]["packets"].as_u64().unwrap_or(0) >= 1,
            "{profile}: no drop recorded: {json}"
        );
        // TCP only: the kernel may send an ICMPv6 solicitation from the
        // namespace at start, which the gate drops and records too.
        let tcp: Vec<&serde_json::Value> = json["dropped"]["destinations"]
            .as_array()
            .map_or_else(Vec::new, |d| {
                d.iter().filter(|x| x["protocol"] == "tcp").collect()
            });
        assert_eq!(tcp.len(), 1, "{profile}: {json}");
        assert_eq!(tcp[0]["address"], "192.0.2.2", "{profile}: {json}");
        assert_eq!(json["network"], "pasta", "{profile}: {json}");
        seen.push((profile, reach, json["lookups"].clone()));
    }
    assert_eq!(seen[0].1, seen[1].1, "reach differs between profiles");
}

/// The host processes whose command line holds `token`: all of them
/// (playpen and the sandbox's stages carry the script too), or only the
/// `sleep`s the command started.
fn processes_with(token: &str, only_sleeps: bool) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        if String::from_utf8_lossy(&cmdline).contains(token)
            && (!only_sleeps || comm.trim() == "sleep")
        {
            found.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    found
}

#[test]
fn native_dies_with_the_launcher() {
    require_native!();
    // A number no other process uses, so the check counts only this run.
    let token = format!(
        "{}.{}",
        900_000 + std::process::id() % 90_000,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos())
    );
    let script =
        format!("(setsid sh -c 'sleep {token}' &); sleep {token} & while :; do sleep 0.1; done");
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--",
            "sh",
            "-c",
            &script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let deadline = Instant::now() + Duration::from_secs(10);
    while processes_with(&token, true).len() < 2 {
        assert!(
            Instant::now() < deadline,
            "the command's sleeps never started"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let sleeps = processes_with(&token, true);
    assert_eq!(sleeps.len(), 2, "{sleeps:?}");
    let mut seen = Vec::new();
    for pid in sleeps {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let real = |k: &str| -> u32 {
            status
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|n| n.parse().ok())
                .unwrap_or_default()
        };
        let (uid, gid) = (real("Uid:"), real("Gid:"));
        assert!(
            slot_of(uid, gid).is_some(),
            "sleep {pid} of the run is not the workload: {uid} {gid}"
        );
        seen.push(uid);
    }
    assert_eq!(seen[0], seen[1], "the run's two sleeps differ: {seen:?}");
    child
        .kill()
        .unwrap_or_else(|e| panic!("cannot kill playpen: {e}"));
    let _ = child.wait();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let left = processes_with(&token, false);
        if left.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "left after SIGKILL of playpen: {left:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn native_refuses_what_only_the_caller_could_use_and_runs_without_it() {
    require_native!();
    let dir = Scratch::new("refusals", 0o777);
    let touch = "echo command-ran".to_owned();
    let pass = dir.0.join("pass.toml");
    for (option, extra) in [
        ("--expose", vec!["--expose", "/dev/null"]),
        ("--display", vec!["--display"]),
        (
            "--pass-dir-writable",
            vec!["--pass", pass.to_str().unwrap_or(""), "--pass-dir-writable"],
        ),
    ] {
        let mut args = vec!["--no-network"];
        if option.starts_with("--pass") {
            args.clear();
        }
        args.extend(extra);
        args.extend(["--", "sh", "-c", &touch]);
        let out = run("native", &args);
        let stderr = text(&out.stderr);
        assert_ne!(out.status.code(), Some(0), "{option}: {stderr}");
        assert!(
            stderr.contains(&format!("--profile native does not take {option} yet")),
            "{option}: {stderr}"
        );
        assert!(stderr.contains("nothing was run"), "{option}: {stderr}");
        assert!(
            !text(&out.stdout).contains("command-ran"),
            "{option}: the command ran"
        );
    }
    // Twin: without them, the same command runs.
    let out = run("native", &["--no-network", "--", "sh", "-c", &touch]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "command-ran\n");
}

#[test]
fn native_refuses_to_run_without_landlock_and_default_runs() {
    require_native!();
    let args = [
        "--no-network",
        "--without-landlock",
        "--",
        "sh",
        "-c",
        "echo command-ran",
    ];
    let out = run("native", &args);
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("--profile native does not take --without-landlock"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(
        !text(&out.stdout).contains("command-ran"),
        "the command ran"
    );
    // Twin: the default profile still takes it.
    let out = run("default", &args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "command-ran\n");
}

/// bn-1sbp, review th-rng2tn of cr-2tm4la: when P cannot open its watch
/// on the end of the run's first process (`PLAYPEN_TEST_REFUSE_INIT_WATCH`
/// acts as if the open failed with `EMFILE`), the run is stopped at once and
/// fails, naming why, under both profiles, rather than running on without a
/// bound on that end; without the hook the same run ends 0.
#[test]
fn a_watch_on_the_run_s_first_process_that_cannot_be_opened_stops_the_run() {
    require_native!();
    let script = "echo command-ran; sleep 60; echo command-finished";
    for profile in ["default", "native"] {
        let start = Instant::now();
        let out = Command::new(bin())
            .env("PLAYPEN_TEST_REFUSE_INIT_WATCH", "1")
            .args([
                "run",
                "--profile",
                profile,
                "--no-network",
                "--",
                "sh",
                "-c",
                script,
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        let took = start.elapsed();
        let stderr = text(&out.stderr);
        assert_ne!(out.status.code(), Some(0), "{profile}: {stderr}");
        assert!(
            stderr.contains("cannot watch the run's first process")
                && stderr.contains("Too many open files")
                && stderr.contains("so the command is stopped"),
            "{profile}: {stderr}"
        );
        assert!(
            !text(&out.stdout).contains("command-finished"),
            "{profile}: the command ran to its end"
        );
        assert!(
            took < Duration::from_secs(30),
            "{profile}: took {took:?}: {stderr}"
        );
        eprintln!(
            "{profile}: exit {:?} in {took:?}: {}",
            out.status.code(),
            stderr.trim()
        );
        // Twin: with the watch, the same kind of run ends 0.
        let out = run(
            profile,
            &["--no-network", "--", "sh", "-c", "echo command-ran"],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{profile}: {}",
            text(&out.stderr)
        );
        assert_eq!(text(&out.stdout), "command-ran\n");
    }
}

#[test]
fn a_mapping_that_fails_stops_the_run_and_names_the_tool() {
    require_native!();
    let touch = "echo command-ran".to_owned();
    let out = Command::new(bin())
        .env("PLAYPEN_NEWUIDMAP", "/bin/false")
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--",
            "sh",
            "-c",
            &touch,
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("cannot map the command's user ID"),
        "{stderr}"
    );
    assert!(stderr.contains("/bin/false"), "{stderr}");
    assert!(
        !text(&out.stdout).contains("command-ran"),
        "the command ran without its own ID"
    );
    // Twin: with the real tool, the same run starts.
    let out = run("native", &["--no-network", "--", "sh", "-c", &touch]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "command-ran\n");
}

#[test]
fn inside_a_user_namespace_with_one_id_native_is_refused_and_default_runs() {
    require_native!();
    let uid = nix::unistd::getuid().to_string();
    let gid = nix::unistd::getgid().to_string();
    let wrap = |args: &[&str]| {
        Command::new("unshare")
            .args([
                "--user",
                &format!("--map-user={uid}"),
                &format!("--map-group={gid}"),
            ])
            .args([bin(), "run"])
            .args(args)
            .args(["--no-network", "--", "sh", "-c", "echo command-ran"])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run unshare: {e}"))
    };
    // Refused before anything runs, naming the namespace (bn-2dz), not at
    // the mapping helper.
    let native = wrap(&["--profile", "native"]);
    let stderr = text(&native.stderr);
    assert_ne!(native.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("runs inside a user namespace that maps only one uid"),
        "{stderr}"
    );
    assert!(stderr.contains("--identity caller"), "{stderr}");
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(!text(&native.stdout).contains("command-ran"));
    // The explicit fallback runs there, as the caller.
    let caller = wrap(&["--profile", "native", "--identity", "caller"]);
    assert_eq!(caller.status.code(), Some(0), "{}", text(&caller.stderr));
    assert_eq!(text(&caller.stdout), "command-ran\n");
    let default = wrap(&["--profile", "default"]);
    assert_eq!(default.status.code(), Some(0), "{}", text(&default.stderr));
}

#[test]
fn under_no_new_privs_native_is_refused_and_the_caller_identity_runs_and_says_so() {
    require_native!();
    let setpriv = |extra: &[&str], json: bool| {
        let mut cmd = Command::new("setpriv");
        cmd.args(["--no-new-privs", bin(), "run", "--profile", "native"])
            .args(extra)
            .arg("--no-network");
        if json {
            cmd.arg("--json");
        }
        cmd.args(["--", "sh", "-c", "echo command-ran; id -u"])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run setpriv: {e}"))
    };
    let refused = setpriv(&[], true);
    let stderr = text(&refused.stderr);
    assert_ne!(refused.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("already runs with no_new_privs"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(!stderr.contains("command-ran"), "{stderr}");
    // The refusal's report claims no identity: no command had one.
    let report = json_after(&text(&refused.stdout));
    assert_eq!(report["outcome"], "refused", "{report}");
    assert!(report.get("identity").is_none(), "{report}");
    // Twin: the same run without setpriv starts, as the subordinate ID.
    let plain = run(
        "native",
        &[
            "--no-network",
            "--json",
            "--",
            "sh",
            "-c",
            "echo command-ran",
        ],
    );
    assert_eq!(plain.status.code(), Some(0), "{}", text(&plain.stderr));
    let report = json_after(&text(&plain.stdout));
    assert_eq!(report["identity"], "subordinate", "{}", text(&plain.stdout));
    let me = u64::from(nix::unistd::getuid().as_raw());
    assert_eq!(report["native"]["identity"], "subordinate", "{report}");
    assert!(
        report["native"]["host_uid"]
            .as_u64()
            .is_some_and(|u| u != me),
        "{report}"
    );
    // The explicit fallback starts under no_new_privs, as the caller, and
    // says so on the start line and in the report.
    let caller = setpriv(&["--identity", "caller"], true);
    let stderr = text(&caller.stderr);
    assert_eq!(caller.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("the command runs as you (--identity caller)"),
        "{stderr}"
    );
    // With --json the command's own output goes to stderr.
    let uid = nix::unistd::getuid().to_string();
    assert!(stderr.lines().any(|l| l == "command-ran"), "{stderr}");
    assert!(stderr.lines().any(|l| l == uid), "{stderr}");
    let stdout = text(&caller.stdout);
    let caller_report = json_after(&stdout);
    assert_eq!(caller_report["identity"], "caller", "{stdout}");
    // The IDs X reported once its drop was verified: the caller's.
    let n = &caller_report["native"];
    assert_eq!(n["identity"], "caller", "{n}");
    assert_eq!(n["host_uid"].as_u64(), Some(me), "{n}");
    assert_eq!(
        n["host_gid"].as_u64(),
        Some(u64::from(nix::unistd::getgid().as_raw())),
        "{n}"
    );
}

#[test]
fn identity_caller_needs_the_native_profile() {
    let out = run(
        "default",
        &["--identity", "caller", "--no-network", "--", "true"],
    );
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("--identity caller applies only to --profile native"),
        "{stderr}"
    );
}

/// bn-200y: doctor's `hostile: /dev/kvm access` row names the mode a
/// hostile run would select here. On a host whose `/dev/kvm` its
/// subordinate ID may open (the reference host's `0666`), the subordinate
/// VMM. With a `newuidmap` that maps nothing, the VMM's open cannot be
/// tried, so the permissions alone do not select it: only the weaker
/// caller-mapped VMM, with the opt-in, and the row says why.
#[test]
fn doctor_shows_which_mode_the_vmm_would_open_dev_kvm_with() {
    if let Some(why) = skip_reason() {
        eprintln!("skipped: {why}");
        return;
    }
    let world = std::fs::metadata("/dev/kvm")
        .is_ok_and(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o006 == 0o006);
    if !world {
        eprintln!("skipped: /dev/kvm is missing or not world-accessible here");
        return;
    }
    let row = |envs: &[(&str, &str)]| {
        let out = Command::new(bin())
            .args(["doctor", "--json"])
            .envs(envs.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run doctor: {e}"));
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("doctor --json: {e}: {}", text(&out.stdout)));
        let rows = v["hostile"].as_array().cloned().unwrap_or_default();
        assert_eq!(rows.len(), 1, "{v}");
        assert_eq!(rows[0]["name"], "hostile: /dev/kvm access", "{v}");
        rows[0].clone()
    };
    let r = row(&[]);
    let detail = r["detail"].as_str().unwrap_or_default();
    assert_eq!(r["ok"], true, "{r}");
    assert!(
        detail.starts_with("subordinate VMM (separate identity: subordinate ID): /dev/kvm 0666"),
        "{r}"
    );
    assert!(detail.contains("its open as that ID opened it"), "{r}");
    let r = row(&[("PLAYPEN_NEWUIDMAP", "/bin/false")]);
    let detail = r["detail"].as_str().unwrap_or_default();
    assert!(
        detail.starts_with(
            "caller-mapped VMM only, with --accept-weaker-vmm (weaker: operator identity)"
        ),
        "{r}"
    );
    assert!(detail.contains("could not be tried"), "{r}");
}

#[test]
fn doctor_shows_each_condition_of_the_separate_id() {
    let out = Command::new(bin())
        .args(["doctor", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run doctor: {e}"));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("doctor --json: {e}: {}", text(&out.stdout)));
    let names: Vec<&str> = v["native"].as_array().map_or_else(Vec::new, |a| {
        a.iter().filter_map(|c| c["name"].as_str()).collect()
    });
    assert_eq!(
        names,
        [
            "native: no_new_privs",
            "native: user namespace shape",
            "native: subordinate ranges",
            "native: user namespace",
            "native: IDs not yours",
            "native: newuidmap",
            "native: newgidmap",
            "native: ID lock",
            "native: user manager",
        ],
        "{v}"
    );
    // This host runs native (skip_reason is None): every condition holds.
    if skip_reason().is_none() {
        for c in v["native"].as_array().into_iter().flatten() {
            assert_eq!(c["ok"], true, "{c}");
        }
    }
    // With no user manager to reach, its row says so (bn-pej).
    let out = Command::new(bin())
        .args(["doctor", "--json"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run doctor: {e}"));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let manager = v["native"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["name"] == "native: user manager"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(manager["ok"], false, "{v}");
    assert!(
        manager["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("systemd user manager"),
        "{manager}"
    );
    // A bus address that answers nothing is no user manager (review
    // cr-18ns08).
    let out = Command::new(bin())
        .args(["doctor", "--json"])
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent/playpen-test-bus",
        )
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run doctor: {e}"));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    let manager = v["native"]
        .as_array()
        .and_then(|a| a.iter().find(|c| c["name"] == "native: user manager"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(manager["ok"], false, "{v}");
    assert!(
        manager["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("does not answer"),
        "{manager}"
    );
    // Under no_new_privs the first condition says so.
    let out = Command::new("setpriv")
        .args(["--no-new-privs", bin(), "doctor", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run setpriv: {e}"));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
    assert_eq!(v["native"][0]["ok"], false, "{v}");
    assert!(
        v["native"][0]["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("no_new_privs"),
        "{v}"
    );
}

#[test]
fn native_cannot_signal_or_read_the_sandbox_init_and_default_can() {
    require_native!();
    // PID 1 is the sandbox's init, run as the caller. Under native the command
    // is another user, so kill -0 is refused; under default the same signal
    // is allowed. /proc/1/environ is closed under both profiles (default too,
    // so that check has no twin here). The launcher itself is outside the
    // command's PID namespace and has no PID there at all.
    let script = "kill -0 1 && echo signal=ok || echo signal=refused; \
                  cat /proc/1/environ >/dev/null && echo environ=read || echo environ=refused";
    let native = run("native", &["--no-network", "--", "sh", "-c", script]);
    let stdout = text(&native.stdout);
    assert_eq!(native.status.code(), Some(0), "{}", text(&native.stderr));
    assert!(stdout.contains("signal=refused"), "{stdout}");
    assert!(stdout.contains("environ=refused"), "{stdout}");
    let default = run("default", &["--no-network", "--", "sh", "-c", script]);
    let stdout = text(&default.stdout);
    assert_eq!(default.status.code(), Some(0), "{}", text(&default.stderr));
    assert!(stdout.contains("signal=ok"), "{stdout}");
}

/// A fake host with a subordinate range: C maps 65536 IDs from the caller's
/// range, so a native run inside has IDs of its own to map. The fake host
/// binds its own `/etc/subuid` and `/etc/subgid` (read-only, in its private
/// mount namespace; fake user 1000 owns 2000-2999), sets up the networks of
/// tests/capture.rs, starts a listener on the approved address, makes a file
/// only group 2999 can read, and runs playpen as fake user 1000 with the
/// groups `$4` gives setpriv, from a copy of the binary that user can read.
/// pasta then carries the command's traffic to the fake host's interfaces:
/// nothing leaves the machine.
const FAKE_HOST: &str = r#"#!/bin/sh
set -e
DIR="$1"; BIN="$2"; PORT="$3"; GROUPS_OPT="$4"; shift 4
# The directories FakeHost::new looked for its tools in: setcap is in
# /usr/sbin on Ubuntu, which a user's PATH may lack (bn-1mxw).
PATH="$PATH:/usr/bin:/usr/sbin:/bin:/sbin"
mount --make-rprivate /
printf '1000:2000:1000\n' > "$DIR/subuid"
cp "$DIR/subuid" "$DIR/subgid"
# Bind, then remount read-only as a step of its own (bn-1mxw). The
# scratch directory's mount has nosuid and nodev, which this user
# namespace may not clear. `mount --bind -o ro` through mount(2) (Ubuntu's
# util-linux) remounts without them and gets EPERM; an explicit remount
# keeps the flags the mount has.
mount --bind "$DIR/subuid" /etc/subuid
mount -o remount,bind,ro /etc/subuid
mount --bind "$DIR/subgid" /etc/subgid
mount -o remount,bind,ro /etc/subgid
for f in /etc/subuid /etc/subgid; do
    if [ -w "$f" ]; then echo "fake host: $f is not read-only" >&2; exit 4; fi
done
# A setuid newuidmap (Ubuntu's) has no power here: the kernel ignores the
# setuid bit of a file whose owner, the host's root, this namespace does
# not map. Where the host's is setuid, the fake host gives playpen copies
# with file capabilities of this namespace (setcap as its root), as Arch
# ships them, on a tmpfs of its own: /tmp's nosuid would void them
# (bn-1mxw).
if [ -u /usr/bin/newuidmap ] || [ -u /usr/bin/newgidmap ]; then
    mkdir -p "$DIR/idmap"
    mount -t tmpfs -o size=1m,mode=755 tmpfs "$DIR/idmap"
    cp /usr/bin/newuidmap /usr/bin/newgidmap "$DIR/idmap/"
    setcap cap_setuid=ep "$DIR/idmap/newuidmap"
    setcap cap_setgid=ep "$DIR/idmap/newgidmap"
    export PLAYPEN_NEWUIDMAP="$DIR/idmap/newuidmap" PLAYPEN_NEWGIDMAP="$DIR/idmap/newgidmap"
fi
# The README's group-only install (bn-2y72): playpen at
# /usr/local/bin/playpen, owned by root and the group $FAKE_INSTALL_GROUP,
# mode 0750. An overlay on /usr itself (not below it, which the private
# root refuses) adds it; its upper layer is made first, as this root
# cannot write in the host's directories.
if [ -n "$FAKE_INSTALL_GROUP" ]; then
    mkdir -p "$DIR/usr-upper/local/bin" "$DIR/usr-work"
    cp "$BIN" "$DIR/usr-upper/local/bin/playpen"
    chown "0:$FAKE_INSTALL_GROUP" "$DIR/usr-upper/local/bin/playpen"
    chmod 0750 "$DIR/usr-upper/local/bin/playpen"
    mount -t overlay overlay -o "lowerdir=/usr,upperdir=$DIR/usr-upper,workdir=$DIR/usr-work" /usr
    BIN=/usr/local/bin/playpen
fi
ip link set lo up
ip link add dummy0 type dummy
ip addr add 192.0.2.10/24 dev dummy0
ip link set dummy0 up
ip route add default via 192.0.2.1
ip link add fixture0 type dummy
ip addr add 198.51.100.7/32 dev fixture0
ip link set fixture0 up
"$BIN" probe listen "0.0.0.0:$PORT/tcp" --ms 30000 >"$DIR/listener.log" &
L=$!
n=0
until grep -q listening "$DIR/listener.log"; do n=$((n+1)); [ $n -lt 200 ] || exit 3; sleep 0.02; done
if [ -n "$FAKE_USR_SUBMOUNT" ]; then mount -t tmpfs -o size=1m tmpfs /usr/share; fi
if [ -n "$FAKE_BIND_FROM" ]; then mount --bind "$DIR/$FAKE_BIND_FROM" "$DIR/$FAKE_BIND_TO"; fi
mkdir "$DIR/rt" "$DIR/home" "$DIR/out"
chown 1000:1000 "$DIR/rt" "$DIR/home" "$DIR/out"
chmod 700 "$DIR/rt"
# The fake user's own /run/user/1000, where its slots are locked (bn-3g9);
# the scratch directory goes with the test.
mkdir -p "$DIR/runuser/1000"
chown 1000:1000 "$DIR/runuser/1000"
chmod 700 "$DIR/runuser/1000"
mount --bind "$DIR/runuser" /run/user
# And its user manager, which a native run's lock domain is checked
# against: a process of user 1000 in this mount namespace, where the host
# keeps one (bn-3g9).
CG="$DIR/fakecg/user.slice/user-1000.slice/user@1000.service/init.scope"
mkdir -p "$CG"
setpriv --reuid=1000 --regid=1000 --clear-groups sleep 600 &
M=$!
echo "$M" > "$CG/cgroup.procs"
mount --bind "$DIR/fakecg" /sys/fs/cgroup
printf 'group-only-marker\n' > "$DIR/group-only"
chown 0:2999 "$DIR/group-only"
chmod 640 "$DIR/group-only"
set +e
env XDG_RUNTIME_DIR="$DIR/rt" HOME="$DIR/home" XDG_CACHE_HOME="$DIR/home/.cache" setpriv --reuid=1000 --regid=1000 "$GROUPS_OPT" "$BIN" "$@"
rc=$?
kill $L
if [ -e "$DIR/out/report.json" ]; then cp "$DIR/out/report.json" "$DIR/report.json"; fi
umount /run/user
umount /sys/fs/cgroup
kill $M
rm -rf "$DIR/rt" "$DIR/home" "$DIR/out" "$DIR/group-only"
exit $rc
"#;

const FAKE_PORT: &str = "9387";

/// `args` for the fake host: its user 1000 has no user manager to delegate
/// a cgroup, so a native run there takes `--without-limits` (bn-3pl);
/// the ceilings are tested on the real host.
fn with_fake_limits<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut out = args.to_vec();
    if out.first() == Some(&"run") && out.contains(&"native") {
        out.insert(1, "--without-limits");
    }
    out
}

/// A directory for one fake host run, with the script and a binary copy.
struct FakeHost {
    dir: Scratch,
    bin: PathBuf,
}

impl FakeHost {
    /// `None`, with the reason printed, where the fake host cannot run.
    fn new(name: &str) -> Option<Self> {
        if let Some(why) = skip_reason() {
            eprintln!("SKIPPED: {why}");
            return None;
        }
        if let Some(tool) = missing_tool(&["ip", "setpriv", "pasta"]) {
            eprintln!("SKIPPED: {tool} is not installed");
            return None;
        }
        // FAKE_HOST copies a setuid newuidmap and newgidmap with setcap.
        let setuid = |p: &str| std::fs::metadata(p).is_ok_and(|m| m.mode() & 0o4000 != 0);
        if (setuid("/usr/bin/newuidmap") || setuid("/usr/bin/newgidmap"))
            && missing_tool(&["setcap"]).is_some()
        {
            eprintln!(
                "SKIPPED: setcap is not installed, and the fake host needs it for this host's setuid newuidmap"
            );
            return None;
        }
        let ((_, u_count), (_, g_count)) = ranges()?;
        if u_count < 3000 || g_count < 3000 {
            eprintln!("SKIPPED: the subordinate range is smaller than the fake host needs");
            return None;
        }
        if let Some(why) = fake_host_userns_confined() {
            eprintln!("SKIPPED: {why}");
            return None;
        }
        let dir = Scratch::new(name, 0o755);
        let bin = dir.0.join("playpen");
        std::fs::copy(self::bin(), &bin).unwrap_or_else(|e| panic!("copy playpen: {e}"));
        std::fs::write(dir.0.join("fake-host.sh"), FAKE_HOST).unwrap_or_else(|e| panic!("{e}"));
        Some(Self { dir, bin })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    /// Runs `playpen ARGS` as fake user 1000 with setpriv's `groups` option.
    fn run(&self, groups: &str, args: &[&str]) -> Output {
        self.run_env(groups, &[], args)
    }

    /// As [`FakeHost::run`], with `env` set for the fake host's script
    /// (`FAKE_USR_SUBMOUNT=1` mounts a tmpfs on `/usr/share` first;
    /// `FAKE_BIND_FROM` and `FAKE_BIND_TO`, paths in the scratch directory,
    /// bind the one on the other).
    fn run_env(&self, groups: &str, env: &[(&str, &str)], args: &[&str]) -> Output {
        fake_host_namespace()
            .args(["--net", "--mount", "sh"])
            .arg(self.path("fake-host.sh"))
            .arg(&self.dir.0)
            .arg(&self.bin)
            .arg(FAKE_PORT)
            .arg(groups)
            .args(with_fake_limits(args))
            .envs(env.iter().copied())
            .current_dir(&self.dir.0)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run unshare: {e}"))
    }
}

/// The fake host's directory goes with the test, on a pass and on a panic
/// (bn-130e). Its `runuser/1000` and what playpen locked there belong to
/// fake user 1000, a subordinate ID: the caller cannot remove them, so
/// [`remove_fake_host_dir`] does it first. [`Scratch`] then removes
/// nothing more, or what that left.
impl Drop for FakeHost {
    fn drop(&mut self) {
        if let Err(why) = remove_fake_host_dir(&self.dir.0) {
            // No panic here: this runs while a failed test unwinds.
            eprintln!("cannot remove {}: {why}", self.dir.0.display());
        }
    }
}

/// Why `AppArmor` keeps the fake host from setting itself up, if it does.
/// On Ubuntu (`kernel.apparmor_restrict_unprivileged_userns = 1`) an
/// unconfined process that makes a user namespace moves to
/// `unprivileged_userns`, which denies every capability and mount
/// (`unshare: cannot change root filesystem propagation: Permission
/// denied`); a process under `playpen//command`, which `playpen qualify`
/// and its tests get from the profile `playpen` unless the test-only
/// profile `playpen-qualify` is loaded, may not make one at all. Under
/// `playpen-qualify` it may. `Some(reason)` only when the kernel names one
/// of those two profiles (bn-1mxw, bn-3r94); anything else runs the test.
fn fake_host_userns_confined() -> Option<String> {
    const REMEDY: &str = "run it through `playpen qualify --profile native` with \
         /usr/local/bin/playpen, started by apparmor/qualify-with-test-profile.sh of the \
         release bundle, which loads the test-only AppArmor profile playpen-qualify only \
         while qualify runs (README \"Qualify on Ubuntu\")";
    let own = std::fs::read_to_string("/proc/self/attr/apparmor/current").unwrap_or_default();
    if own
        .trim_end()
        .split(" (")
        .next()
        .is_some_and(|l| l.split("//&").any(|c| c == "playpen//command"))
    {
        return Some(format!(
            "AppArmor refuses the fake host a user namespace: this test runs under {}; {REMEDY}",
            own.trim()
        ));
    }
    let out = Command::new("unshare")
        .args(["--user", "cat", "/proc/self/attr/apparmor/current"])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    let label = text(&out.stdout);
    if !label.starts_with("unprivileged_userns") {
        return None;
    }
    Some(format!(
        "AppArmor confines the fake host's user namespace (profile {}): it needs one \
         with capabilities, which the test profile playpen-qualify gives; {REMEDY}",
        label.trim()
    ))
}

/// `unshare --user` with the fake host's ID maps: the caller is root, and
/// IDs 1 and up are the caller's subordinate range.
fn fake_host_namespace() -> Command {
    let ((u_start, u_count), (g_start, g_count)) = ranges().unwrap_or_default();
    let me = nix::unistd::getuid().as_raw();
    let my_gid = nix::unistd::getgid().as_raw();
    let mut cmd = Command::new("unshare");
    cmd.arg("--user")
        .arg(format!("--map-users=0:{me}:1"))
        .arg(format!("--map-users=1:{u_start}:{u_count}"))
        .arg(format!("--map-groups=0:{my_gid}:1"))
        .arg(format!("--map-groups=1:{g_start}:{g_count}"));
    cmd
}

/// Removes `dir` and all in it, also files owned by the caller's
/// subordinate IDs: `rm -r` runs as root of a user namespace that maps
/// them, which may remove what they own.
fn remove_fake_host_dir(dir: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    let out = fake_host_namespace()
        .args(["rm", "-r", "--one-file-system", "--"])
        .arg(dir)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run unshare: {e}"))?;
    if out.status.success() && std::fs::symlink_metadata(dir).is_err() {
        Ok(())
    } else {
        Err(format!(
            "rm -r: {} {}",
            out.status,
            text(&out.stderr).trim()
        ))
    }
}

/// A fake host run leaves its `runuser/1000`, owned by a subordinate ID;
/// dropping the fake host removes the whole directory with it (bn-130e).
#[test]
fn a_fake_host_leaves_nothing_in_the_temporary_directory() {
    let Some(host) = FakeHost::new("leaves-nothing") else {
        return;
    };
    let out = host.run(
        "--clear-groups",
        &["run", "--profile", "native", "--no-network", "--", "true"],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let dir = host.dir.0.clone();
    assert_subordinate_owned(&dir.join("runuser/1000"));
    drop(host);
    assert!(
        std::fs::symlink_metadata(&dir).is_err(),
        "the fake host left {}",
        dir.display()
    );
}

/// As above, when the test panics with the fake host's files in place: the
/// unwinding drops the fake host (bn-130e).
#[test]
fn a_fake_host_test_that_panics_leaves_nothing_in_the_temporary_directory() {
    let mut made: Option<PathBuf> = None;
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Some(host) = FakeHost::new("panics") else {
            return;
        };
        made = Some(host.dir.0.clone());
        let out = host.run(
            "--clear-groups",
            &["run", "--profile", "native", "--no-network", "--", "true"],
        );
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_subordinate_owned(&host.path("runuser/1000"));
        panic!("planted panic, with the fake host's files in place (bn-130e)");
    }));
    let Some(made) = made else {
        if let Err(why) = unwound {
            std::panic::resume_unwind(why);
        }
        // FakeHost::new printed why it skipped.
        return;
    };
    let why = unwound
        .err()
        .unwrap_or_else(|| panic!("the test did not panic"));
    let why = why
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| why.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default();
    assert!(why.starts_with("planted panic"), "it panicked early: {why}");
    assert!(
        std::fs::symlink_metadata(&made).is_err(),
        "the panicking test left {}",
        made.display()
    );
}

/// `path` exists and its owner is not the caller: the caller alone could
/// not remove it.
fn assert_subordinate_owned(path: &Path) {
    let meta = std::fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("the fake host made no {}: {e}", path.display()));
    assert_ne!(
        meta.uid(),
        nix::unistd::getuid().as_raw(),
        "{} is the caller's",
        path.display()
    );
}

/// Removes what fake host tests left in the temporary directory before
/// bn-130e: `playpen-native-<name>-<pid>-<nanos>` directories whose test
/// process has ended (a running one's are kept). Run it by hand:
/// `cargo test --offline --test native -- --ignored --exact remove_fake_host_leftovers`
#[test]
#[ignore = "removes other test runs' leftovers; run by hand"]
fn remove_fake_host_leftovers() {
    if let Some(why) = skip_reason() {
        eprintln!("SKIPPED: {why}");
        return;
    }
    let tmp = std::env::temp_dir();
    let entries = std::fs::read_dir(&tmp).unwrap_or_else(|e| panic!("{}: {e}", tmp.display()));
    let me = nix::unistd::getuid().as_raw();
    let (mut removed, mut kept, mut failed) = (0, 0, 0);
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(pid) = leftover_pid(&name) else {
            continue;
        };
        let path = entry.path();
        let ours = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir() && m.uid() == me);
        if !ours {
            continue;
        }
        if Path::new(&format!("/proc/{pid}")).exists() {
            kept += 1;
            continue;
        }
        match remove_fake_host_dir(&path) {
            Ok(()) => removed += 1,
            Err(why) => {
                failed += 1;
                eprintln!("{}: {why}", path.display());
            }
        }
    }
    eprintln!("removed {removed}, kept {kept} of running tests, failed {failed}");
    assert_eq!(failed, 0);
}

/// The test process ID in `playpen-native-<name>-<pid>-<nanos>`.
fn leftover_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix("playpen-native-")?;
    let mut parts = rest.rsplitn(3, '-');
    let nanos = parts.next()?;
    let pid = parts.next()?;
    let label = parts.next()?;
    if label.is_empty() || !nanos.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    pid.parse().ok()
}

/// A fake host's native run takes the top slot of fake user 1000's range
/// (2000-2999) that no process runs as: 2999 when the test is alone. Every
/// fake host maps the same host IDs and sees the host's processes, so
/// another test's fake host run as 2999 makes this one skip it and take
/// 2998 (bn-1dhv). Its slots directory is its own, so nothing is busy or
/// quarantined: the slots above the one taken are exactly those in use
/// elsewhere, in order, and the start line names the slot taken.
fn assert_runs_as_the_fake_hosts_top_free_slot(stderr: &str, report: &serde_json::Value) {
    let ids = &report["workload_ids"];
    let id = |key: &str| {
        ids[key]
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or_else(|| panic!("no {key} in the report's workload_ids: {report}"))
    };
    let (uid, gid) = (id("uid"), id("gid"));
    eprintln!("fake host run as user ID {uid}, group ID {gid}: {ids}");
    assert_eq!(uid, gid, "{report}");
    assert!(
        (3000 - playpen::slots::SLOTS..3000).contains(&uid),
        "user ID {uid} is not a slot of the fake host's range: {report}"
    );
    assert_eq!(ids["busy"], 0, "{report}");
    assert_eq!(ids["quarantined"], serde_json::json!([]), "{report}");
    let above: Vec<u32> = (uid + 1..3000).rev().collect();
    assert_eq!(
        ids["in_use_elsewhere"],
        serde_json::json!(above),
        "the slots above the one taken are not those in use elsewhere: {report}"
    );
    assert!(
        stderr.contains(&format!(
            "the command runs as user ID {uid} and group ID {gid} from your subordinate range"
        )),
        "{stderr}"
    );
}

#[test]
fn native_egress_through_pasta_reaches_the_approved_address_only() {
    let Some(host) = FakeHost::new("egress") else {
        return;
    };
    let approved = format!("198.51.100.7:{FAKE_PORT}/tcp");
    // nft where the host keeps it: /usr/bin on Arch, /usr/sbin on Ubuntu
    // (bn-1mxw); FakeHost::new skipped without it.
    let nft = ["/usr/bin/nft", "/usr/sbin/nft", "/bin/nft", "/sbin/nft"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/usr/bin/nft");
    // Playpen's probe is not in the private root (bn-2hv): bash's /dev/tcp
    // tries each address, and prints what the probe would.
    let inner = format!(
        "try() {{ if timeout 2 bash -c \"exec 3<>/dev/tcp/$1/{FAKE_PORT}\"; then r=true; else r=false; fi; \
         printf '{{\"target\":\"%s:{FAKE_PORT}/tcp\",\"reached\":%s}}\\n' \"$1\" \"$r\"; }}; \
         try 198.51.100.7; try 198.51.100.8; \
         {nft} flush ruleset; echo flush=$?; try 198.51.100.8"
    );
    let report_path = host.path("out/report.json");
    let out = host.run(
        "--clear-groups",
        &[
            "run",
            "--profile",
            "native",
            "--allow",
            &approved,
            "--report",
            report_path.to_str().unwrap_or(""),
            "--",
            "bash",
            "-c",
            &inner,
        ],
    );
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}\n{stdout}");
    let reach: Vec<serde_json::Value> = stdout
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    assert_eq!(reach.len(), 3, "{stdout}");
    assert_eq!(reach[0]["target"], approved.as_str(), "{stdout}");
    assert_eq!(reach[0]["reached"], true, "the approved address: {stdout}");
    assert_eq!(reach[1]["reached"], false, "the other address: {stdout}");
    assert_eq!(
        reach[2]["reached"], false,
        "after the flush attempt: {stdout}"
    );
    // The system call filter refuses nft's netfilter netlink socket (3).
    assert!(
        stdout.contains("flush=3"),
        "the command flushed the rules, or was refused another way: {stdout}"
    );
    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(host.path("report.json")).unwrap_or_default(),
    )
    .unwrap_or_default();
    assert_runs_as_the_fake_hosts_top_free_slot(&stderr, &report);
    assert_eq!(report["network"], "pasta", "{report}");
    let dests = &report["dropped"]["destinations"];
    assert_eq!(dests.as_array().map_or(0, Vec::len), 1, "{report}");
    assert_eq!(dests[0]["address"], "198.51.100.8", "{report}");
    assert!(dests[0]["packets"].as_u64().unwrap_or(0) >= 2, "{report}");
}

#[test]
fn a_workload_group_the_caller_also_holds_is_refused() {
    let Some(host) = FakeHost::new("collision") else {
        return;
    };
    // The fake user holds group 2999, the top of its subgid range: the command
    // would keep that group's access to the caller's files.
    let file = host.path("group-only");
    // The file is outside the private root too (bn-2hv); `started` shows
    // whether the run began at all.
    let script = format!("cat '{}'; echo started", file.display());
    let args = [
        "run",
        "--profile",
        "native",
        "--no-network",
        "--",
        "sh",
        "-c",
        &script,
    ];
    let out = host.run("--groups=2999", &args);
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        !text(&out.stdout).contains("group-only-marker"),
        "{}",
        text(&out.stdout)
    );
    assert!(stderr.contains("group ID 2999"), "{stderr}");
    assert!(stderr.contains("one of your groups"), "{stderr}");
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(
        !text(&out.stdout).contains("started"),
        "{}",
        text(&out.stdout)
    );
    // Twin: without that group, the same run starts.
    let out = host.run("--groups=1000", &args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("started"),
        "{}",
        text(&out.stdout)
    );
}

/// The README's group-only install (bn-2y72): playpen at
/// `/usr/local/bin/playpen`, root's and group 1500's, mode 0750, run by a
/// member of the group. The command's subordinate ID is in no group of the
/// caller's and could not run that file (`EACCES`, exit 126 from `sh`).
/// Each way playpen runs itself inside a native run then works, from the
/// run's copy of it:
/// - the run `playpen doctor`'s filter probe makes for an installed
///   playpen (no grant, the root shows it), whose answers pass the
///   doctor's own verdict;
/// - a command that runs it in turn, as the NET-03 tests do;
/// - the `--fixture` helper, which starts and reports its address.
///
/// The fake host stands in for root: the binary, the group and the
/// subordinate IDs are the fake host's.
#[test]
fn group_only_install_runs_the_filter_probe_and_the_fixture_from_a_copy() {
    let Some(host) = FakeHost::new("group-only") else {
        return;
    };
    let installed = "/usr/local/bin/playpen";
    let fake_group = [("FAKE_INSTALL_GROUP", "1500")];
    let member = "--groups=1500";
    let copy_line = format!("{installed} is not executable by your subordinate ID");
    // The probe as `playpen doctor` runs it for an installed playpen.
    let direct = [
        "run",
        "--profile",
        "native",
        "--no-network",
        "--",
        installed,
        "probe",
        "syscalls",
    ];
    // The probe as a command runs it in turn.
    let nested = [
        "run",
        "--profile",
        "native",
        "--no-network",
        "--",
        "sh",
        "-c",
        "exec /usr/local/bin/playpen probe syscalls",
    ];
    for (what, args) in [("direct", &direct), ("nested", &nested)] {
        let out = host.run_env(member, &fake_group, args);
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert_eq!(out.status.code(), Some(0), "{what}: {stdout}{stderr}");
        assert!(stderr.contains(&copy_line), "{what}: {stderr}");
        let verdict = playpen::doctor::syscall_filter_verdict(&stdout);
        assert!(verdict.is_ok(), "{what}: {verdict:?}\n{stdout}{stderr}");
    }
    // The fixture helper, which X starts as the command's ID.
    let fixture = host.path("fixture.json");
    std::fs::write(
        &fixture,
        r#"{"method":"GET","path":"/x","status":200,"body":"ok"}"#,
    )
    .unwrap_or_else(|e| panic!("cannot write the fixture: {e}"));
    let fixture = fixture.display().to_string();
    let out = host.run_env(
        member,
        &fake_group,
        &[
            "run",
            "--profile",
            "native",
            "--no-network",
            "--fixture",
            &fixture,
            "--",
            "sh",
            "-c",
            "echo \"url=$PLAYPEN_FIXTURE_URL\"",
        ],
    );
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "fixture: {stdout}{stderr}");
    assert!(
        line_of(&stdout, "url=").starts_with("http://127.0.0.1:"),
        "fixture: {stdout}{stderr}"
    );
}

/// The doctor's filter verdict is a real check (bn-2y72): the same probe
/// run without the filter, under the default profile, fails it, naming the
/// calls the filter would have refused.
#[test]
fn the_filter_verdict_fails_a_probe_that_ran_without_the_filter() {
    require_native!();
    let out = run(
        "default",
        &["--no-network", "--", bin(), "probe", "syscalls"],
    );
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let verdict = playpen::doctor::syscall_filter_verdict(&stdout);
    let wrong = verdict.expect_err("a probe without the filter passed the verdict");
    for call in ["status", "keyctl", "clone3", "socket_packet"] {
        assert!(wrong.contains(&format!("{call}: ")), "{call}: {wrong}");
    }
}

/// Which of `bin`, `lib`, `lib64` and `sbin` the host has, as links or
/// directories: the private root has the same.
fn host_top_dirs() -> Vec<&'static str> {
    ["bin", "lib", "lib64", "sbin"]
        .into_iter()
        .filter(|d| std::fs::symlink_metadata(format!("/{d}")).is_ok())
        .collect()
}

/// What `ls -A /etc` lists inside: the files Playpen writes, and
/// `alternatives` where the host has that directory (bn-10hk).
fn expected_etc() -> String {
    let mut etc = vec!["group", "hosts", "passwd", "resolv.conf"];
    if Path::new("/etc/nsswitch.conf").exists() {
        etc.push("nsswitch.conf");
    }
    if std::fs::symlink_metadata("/etc/alternatives").is_ok_and(|m| m.is_dir()) {
        etc.push("alternatives");
    }
    etc.sort_unstable();
    etc.join(" ")
}

#[test]
fn native_sees_only_the_root_playpen_built() {
    require_native!();
    let home = std::env::var("HOME").unwrap_or_default();
    assert!(
        Path::new(&home).is_dir(),
        "the caller's HOME {home:?} must exist for this test"
    );
    let inner_home = playpen::root::home_for(Some(std::ffi::OsStr::new(&home)));
    if home.starts_with("/home/") && !home[6..].contains(['/', '.', ':']) {
        // A plain /home/NAME: the private home is at the same path.
        assert_eq!(inner_home, Path::new(&home));
    }
    let want = playpen::root::expected_entries(&host_top_dirs(), &inner_home);
    // Landlock refuses listing `/` (bn-cwk): each expected entry is looked
    // for, and the root's size counts its entries of every kind. The root
    // is a tmpfs, whose directory size is 20 bytes for each entry and 40
    // (mm/shmem.c, BOGO_DIRENT_SIZE), so with every expected entry
    // present, an equal count leaves room for no other (review cr-1lm7fj).
    let script = format!(
        "for e in {entries}; do test -e \"/$e\" || test -L \"/$e\" && printf '%s ' \"$e\"; done; echo; \
         echo \"rootsize: $(stat -f -c %T /) $(stat -c %s /)\"; echo \"etc: $(ls -A /etc | tr '\\n' ' ')\"; \
         echo \"home: $(ls -A '{home}' | wc -l) $(stat -c '%U %a' '{home}')\"; \
         echo \"procs: $(ls /proc | grep -c '^[0-9][0-9]*$')\"; \
         touch /usr/playpen-probe; echo usr=$?; touch /playpen-probe; echo root=$?; \
         touch /tmp/probe && echo tmp=0; test -w \"$PWD\" && echo cwd=0 pwd=$PWD; \
         getent hosts svc.example; echo lookup=$?",
        entries = want.join(" ")
    );
    let before = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let args = [
        "--allow",
        "192.0.2.1:80/tcp",
        "--host",
        "svc.example=192.0.2.1",
        "--",
        "sh",
        "-c",
        &script,
    ];
    let native = run("native", &args);
    let after = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let stdout = text(&native.stdout);
    let stderr = text(&native.stderr);
    assert_eq!(native.status.code(), Some(0), "{stderr}");
    let line = |k: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap_or("missing")
            .trim()
            .to_owned()
    };
    let present = stdout.lines().next().unwrap_or_default().trim();
    assert_eq!(present, want.join(" "), "{stdout}");
    assert_eq!(
        line("rootsize:"),
        format!("tmpfs {}", 20 * (want.len() + 2)),
        "{stdout}"
    );
    assert_eq!(line("etc:"), expected_etc(), "{stdout}");
    // The caller's home path is an empty private directory of the command's
    // (bn-vsa): nothing of the caller's home is in it.
    assert_eq!(line("home:"), "0 user 700", "{stdout}");
    let procs: usize = line("procs:").parse().unwrap_or(usize::MAX);
    assert!(
        (1..=8).contains(&procs),
        "/proc lists {procs} processes: {stdout}"
    );
    assert!(stdout.contains("usr=1"), "{stdout}");
    assert!(stderr.contains("Read-only file system"), "{stderr}");
    assert!(stdout.contains("root=1"), "{stdout}");
    assert!(stderr.contains("Permission denied"), "{stderr}");
    assert!(stdout.contains("tmp=0"), "{stdout}");
    assert!(
        stdout.contains(&format!("cwd=0 pwd={}", inner_home.display())),
        "{stdout}"
    );
    assert!(
        stdout.contains("192.0.2.1") && stdout.contains("lookup=0"),
        "{stdout}"
    );
    // Every place the Landlock rules let it write (review bn-1gw F6).
    let writes = "write only in its home, /tmp, /var/tmp, /dev/shm and its workspace, \
                  and to the device nodes already in /dev";
    assert!(
        stderr.contains("private root: the host's /usr read-only") && stderr.contains(writes),
        "{stderr}"
    );
    assert_eq!(before, after, "the caller's mount table changed");
    // Twin: the default profile shows the host's tree.
    let default = run("default", &args);
    let stdout = text(&default.stdout);
    assert_eq!(default.status.code(), Some(0), "{}", text(&default.stderr));
    let entries = std::fs::read_dir(&home).map_or(0, Iterator::count);
    assert!(
        entries > 0,
        "the caller's home {home} is empty: the twin shows nothing"
    );
    assert_eq!(
        line_of(&stdout, "home:").split(' ').next(),
        Some(entries.to_string().as_str()),
        "{stdout}"
    );
    assert!(stdout.contains("lookup=0"), "{stdout}");
}

/// The symbolic links of the host's `/etc/alternatives`, by name, with
/// their targets; `None` where the host has no such directory.
fn host_alternatives() -> Option<Vec<(String, PathBuf)>> {
    let entries = std::fs::read_dir("/etc/alternatives").ok()?;
    let mut links: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_symlink()))
        .filter_map(|e| {
            let target = std::fs::read_link(e.path()).ok()?;
            Some((e.file_name().to_string_lossy().into_owned(), target))
        })
        .collect();
    links.sort();
    Some(links)
}

/// On Debian and Ubuntu, `/usr/bin/awk` is a link to `/etc/alternatives/awk`,
/// a link to the awk chosen (bn-10hk): inside, the same chain leads to the
/// same program, and `awk` runs. `/etc/alternatives` holds the host's links,
/// with the same targets, and nothing else of the host's directory. Where
/// the host has no `/etc/alternatives` with an `awk` link that `/usr/bin/awk`
/// reaches, SKIPPED (a fixture of one on such a host needs a mount over the
/// host's `/etc`, not done here).
#[test]
fn native_runs_a_command_reached_through_etc_alternatives() {
    require_native!();
    let Some(links) = host_alternatives() else {
        eprintln!("SKIPPED: this host has no /etc/alternatives");
        return;
    };
    let chain = std::fs::read_link("/usr/bin/awk").ok();
    let Some((_, awk_target)) = links.iter().find(|(n, _)| n == "awk") else {
        eprintln!("SKIPPED: this host's /etc/alternatives has no awk link");
        return;
    };
    if chain.as_deref() != Some(Path::new("/etc/alternatives/awk")) {
        eprintln!("SKIPPED: /usr/bin/awk is not a link to /etc/alternatives/awk here");
        return;
    }
    let script = "awk 'BEGIN { print \"awk=\" 6 * 7 }'; \
         echo \"usr=$(readlink /usr/bin/awk)\"; echo \"link=$(readlink /etc/alternatives/awk)\"; \
         for n in /etc/alternatives/* /etc/alternatives/.[!.]*; do \
           if test -L \"$n\"; then printf 'entry %s %s\\n' \"${n##*/}\" \"$(readlink \"$n\")\"; \
           elif test -e \"$n\"; then echo \"not_a_link=$n\"; fi; done";
    let out = run("native", &["--no-network", "--", "sh", "-c", script]);
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.lines().any(|l| l == "awk=42"), "{stdout}{stderr}");
    assert!(
        stdout.lines().any(|l| l == "usr=/etc/alternatives/awk"),
        "{stdout}"
    );
    assert_eq!(
        line_of(&stdout, "link="),
        awk_target.to_string_lossy(),
        "{stdout}"
    );
    assert!(!stdout.contains("not_a_link="), "{stdout}");
    let mut inside: Vec<String> = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("entry "))
        .map(str::to_owned)
        .collect();
    inside.sort();
    let mut want: Vec<String> = links
        .iter()
        .map(|(n, t)| format!("{n} {}", t.display()))
        .collect();
    want.sort();
    assert_eq!(inside, want, "{stdout}");
}

#[test]
fn native_masks_a_hidden_path_the_root_brings_in_even_through_a_host_link() {
    require_native!();
    // A file every root has, below /usr; reached by its own path and through
    // a link on the host that exists only outside.
    let target = ["/usr/lib/os-release", "/usr/bin/env"]
        .into_iter()
        .find(|p| std::fs::metadata(p).is_ok_and(|m| m.len() > 0))
        .unwrap_or_else(|| panic!("no file to hide below /usr"));
    let dir = Scratch::new("hide", 0o755);
    let link = dir.0.join("link");
    std::os::unix::fs::symlink(target, &link).unwrap_or_else(|e| panic!("{e}"));
    let script = format!("wc -c < {target}");
    for hide in [target.to_owned(), link.display().to_string()] {
        let out = run(
            "native",
            &["--no-network", "--hide", &hide, "--", "sh", "-c", &script],
        );
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{stderr}");
        assert_eq!(
            text(&out.stdout).trim(),
            "0",
            "--hide {hide}: the file is readable"
        );
        assert!(
            stderr.contains(&format!("hidden: {hide} (masked where")),
            "{stderr}"
        );
    }
    // Twin: without --hide the file is there.
    let out = run("native", &["--no-network", "--", "sh", "-c", &script]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_ne!(text(&out.stdout).trim(), "0", "{}", text(&out.stdout));
}

#[test]
fn native_stops_when_a_hidden_path_cannot_be_resolved_and_skips_an_absent_one() {
    require_native!();
    // /root is not searchable by an unmapped user here (root-owned, no
    // permission for others): not even I can resolve a path below it.
    let root_closed = std::fs::metadata("/root")
        .is_ok_and(|m| m.uid() == 0 && m.permissions().mode() & 0o001 == 0);
    if !root_closed {
        eprintln!("SKIPPED: /root is searchable by others on this host");
        return;
    }
    let script = ["--", "sh", "-c", "echo command-ran"];
    let mut args = vec!["--no-network", "--hide", "/root/playpen-hide-probe"];
    args.extend(script);
    let out = run("native", &args);
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("cannot resolve --hide /root/playpen-hide-probe"),
        "{stderr}"
    );
    assert!(stderr.contains("Permission denied"), "{stderr}");
    assert!(
        !text(&out.stdout).contains("command-ran"),
        "the command ran"
    );
    // Twin: a path that does not exist at all is not in the root either,
    // and the run goes on.
    let mut args = vec!["--no-network", "--hide", "/playpen-no-such-path/x"];
    args.extend(script);
    let out = run("native", &args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "command-ran\n");
}

#[test]
fn native_refuses_a_directory_as_a_standard_stream_and_default_runs() {
    require_native!();
    let dir = Scratch::new("stdio", 0o755);
    let open = || std::fs::File::open(&dir.0).unwrap_or_else(|e| panic!("{e}"));
    for (which, profile) in [
        ("stdin", "native"),
        ("stdout", "native"),
        ("stdin", "default"),
    ] {
        let mut cmd = Command::new(bin());
        cmd.args([
            "run",
            "--profile",
            profile,
            "--no-network",
            "--",
            "sh",
            "-c",
            "echo ran >&2",
        ]);
        if which == "stdin" {
            cmd.stdin(Stdio::from(open()));
        } else {
            cmd.stdin(Stdio::null()).stdout(Stdio::from(open()));
        }
        let out = cmd
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        let stderr = text(&out.stderr);
        if profile == "native" {
            assert_ne!(out.status.code(), Some(0), "{which}: {stderr}");
            let name = if which == "stdin" {
                "standard input"
            } else {
                "standard output"
            };
            assert!(
                stderr.contains(&format!("{name} is a directory")),
                "{stderr}"
            );
            assert!(
                !stderr.lines().any(|l| l == "ran"),
                "{which}: the command ran"
            );
        } else {
            assert_eq!(out.status.code(), Some(0), "default: {stderr}");
            assert!(stderr.lines().any(|l| l == "ran"), "default: {stderr}");
        }
    }
}

#[test]
fn native_refuses_a_usr_with_a_mount_below_it() {
    let Some(host) = FakeHost::new("submount") else {
        return;
    };
    let args = [
        "run",
        "--profile",
        "native",
        "--no-network",
        "--",
        "sh",
        "-c",
        "echo started",
    ];
    let out = host.run_env("--clear-groups", &[("FAKE_USR_SUBMOUNT", "1")], &args);
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("/usr has mounts below it (/usr/share)"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(
        !text(&out.stdout).contains("started"),
        "{}",
        text(&out.stdout)
    );
    // Twin: the same fake host without the mount below /usr runs.
    let out = host.run("--clear-groups", &args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("started"),
        "{}",
        text(&out.stdout)
    );
}

fn line_of(stdout: &str, key: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .unwrap_or("missing")
        .trim()
        .to_owned()
}

#[test]
fn native_starts_from_an_allowlisted_environment_and_default_passes_it_all() {
    require_native!();
    // Values with a space and a non-UTF-8 byte: passed as bytes.
    let secret =
        <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(b"tok en\xff".to_vec());
    let script = "env -0";
    let cmd = |profile: &str, extra: &[&str]| {
        let out = Command::new(bin())
            .args(["run", "--profile", profile, "--no-network"])
            .args(extra)
            .args(["--", "sh", "-c", script])
            .env("PLAYPEN_TEST_TOKEN", &secret)
            .env("SSH_AUTH_SOCK", "/run/user/1/ssh-agent")
            .env("LD_PRELOAD", "/nonexistent/preload.so")
            .env("https_proxy", "http://proxy.invalid:3128")
            .env("PATH", "/nonexistent/bin:/usr/bin")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{profile}: {}",
            text(&out.stderr)
        );
        out.stdout
            .split(|b| *b == 0)
            .filter(|kv| !kv.is_empty())
            .filter_map(|kv| {
                let i = kv.iter().position(|b| *b == b'=')?;
                Some((
                    String::from_utf8_lossy(&kv[..i]).into_owned(),
                    kv[i + 1..].to_vec(),
                ))
            })
            .collect::<std::collections::BTreeMap<String, Vec<u8>>>()
    };
    let native = cmd("native", &[]);
    for absent in [
        "PLAYPEN_TEST_TOKEN",
        "SSH_AUTH_SOCK",
        "LD_PRELOAD",
        "https_proxy",
    ] {
        assert!(!native.contains_key(absent), "{absent} leaked");
    }
    let home = playpen::root::home_for(std::env::var_os("HOME").as_deref());
    assert_eq!(
        native.get("HOME").map(Vec::as_slice),
        Some(home.as_os_str().as_encoded_bytes())
    );
    assert_eq!(
        native.get("PATH").map(Vec::as_slice),
        Some(&b"/usr/bin"[..]),
    );
    assert_eq!(native.get("USER").map(Vec::as_slice), Some(&b"user"[..]));
    let allowed = [
        "HOME", "PATH", "TERM", "LANG", "LANGUAGE", "USER", "LOGNAME", "PWD", "SHLVL", "_",
    ];
    for k in native.keys() {
        assert!(
            allowed.contains(&k.as_str()) || k.starts_with("LC_"),
            "unexpected variable {k}"
        );
    }
    // --env passes the caller's bytes through and sets a value.
    let passed = cmd(
        "native",
        &["--env", "PLAYPEN_TEST_TOKEN", "--env", "PLAYPEN_SET=a=b"],
    );
    assert_eq!(
        passed.get("PLAYPEN_TEST_TOKEN").map(Vec::as_slice),
        Some(&b"tok en\xff"[..])
    );
    assert_eq!(
        passed.get("PLAYPEN_SET").map(Vec::as_slice),
        Some(&b"a=b"[..])
    );
    assert!(!passed.contains_key("SSH_AUTH_SOCK"));
    // Twin: the default profile passes the caller's environment unchanged.
    let default = cmd("default", &[]);
    assert_eq!(
        default.get("PLAYPEN_TEST_TOKEN").map(Vec::as_slice),
        Some(&b"tok en\xff"[..])
    );
    assert_eq!(
        default.get("SSH_AUTH_SOCK").map(Vec::as_slice),
        Some(&b"/run/user/1/ssh-agent"[..])
    );
    assert_eq!(
        default.get("LD_PRELOAD").map(Vec::as_slice),
        Some(&b"/nonexistent/preload.so"[..])
    );
    assert_eq!(
        default.get("PATH").map(Vec::as_slice),
        Some(&b"/nonexistent/bin:/usr/bin"[..])
    );
}

#[test]
fn native_fixture_helper_does_not_carry_the_callers_environment() {
    require_native!();
    let file = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("native-fixture-{}.json", std::process::id()));
    std::fs::write(
        &file,
        r#"{"method":"GET","path":"/x","status":200,"body":"ok"}"#,
    )
    .unwrap_or_else(|e| panic!("cannot write the fixture: {e}"));
    // Every process the command can see: the fixture helper must be among
    // them and its environ readable, or a zero count proves nothing. The
    // helper is matched by its exact argv[1..2], which neither this shell
    // nor the tools it runs have.
    let script = r#"h=0; r=0; l=0
for p in /proc/[0-9]*; do
  if [ "$(tr '\0' '\n' < "$p/cmdline" 2>/dev/null | sed -n 2,3p | tr '\n' ' ')" = "probe http-fixture " ]; then
    h=$((h+1)); cat "$p/environ" > /dev/null 2>&1 && r=$((r+1))
  fi
  if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -q '^PLAYPEN_TEST_TOKEN='; then l=$((l+1)); fi
done
echo "helper=$h readable=$r leaks=$l""#;
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--fixture"])
        .arg(&file)
        .args(["--", "sh", "-c", script])
        .env("PLAYPEN_TEST_TOKEN", "fixture-token")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let _ = std::fs::remove_file(&file);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let line = line_of(&stdout, "helper=");
    let fields: Vec<&str> = line.split(' ').collect();
    assert!(fields[0] != "0", "no fixture helper visible: {stdout}");
    assert!(
        fields.get(1).is_some_and(|f| *f != "readable=0"),
        "helper environ unreadable: {stdout}"
    );
    assert_eq!(fields.get(2), Some(&"leaks=0"), "{stdout}");
}

/// The JSON report that follows the command's own lines on stdout.
fn json_after(stdout: &str) -> serde_json::Value {
    stdout
        .find("{\n")
        .and_then(|i| serde_json::from_str(&stdout[i..]).ok())
        .unwrap_or_default()
}

/// A directory for one test's grant, under the target's own temporary
/// directory: made afresh, so modes are as the test sets them.
fn grant_dir(name: &str) -> std::path::PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("grant-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap_or_else(|e| panic!("mkdir: {e}"));
    dir
}

#[test]
fn native_shows_a_grant_read_only_at_its_host_path_with_a_closed_file_readable() {
    use std::os::unix::fs::PermissionsExt as _;
    require_native!();
    let dir = grant_dir("basic");
    let closed = dir.join("sub/closed");
    std::fs::write(&closed, "closed-content").unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o640))
        .unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(&closed, dir.join("abs-link")).unwrap_or_else(|e| panic!("{e}"));
    let suid = dir.join("suid-id");
    std::fs::copy("/usr/bin/id", &suid).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&suid, std::fs::Permissions::from_mode(0o4755))
        .unwrap_or_else(|e| panic!("{e}"));
    let d = dir.display();
    let script = format!(
        "echo \"closed=$(cat '{d}/sub/closed')\"; echo \"link=$(cat '{d}/abs-link')\"; \
         touch '{d}/new'; echo write=$?; echo \"suid=$('{d}/suid-id' -u)\"; \
         echo \"flags=$(awk '$5 == \"{d}\" {{print $6}}' /proc/self/mountinfo)\"; \
         echo \"top=$(ls -A / | tr '\\n' ' ')\""
    );
    let out = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--ro",
        ])
        .arg(&dir)
        .args(["--", "sh", "-c", &script])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    // With --json the command's own output goes to stderr.
    let line = |k: &str| line_of(&stderr, k);
    assert_eq!(line("closed="), "closed-content", "{stderr}");
    assert_eq!(line("link="), "closed-content", "{stderr}");
    assert_eq!(line("write="), "1", "{stderr}");
    assert!(stderr.contains("Read-only file system"), "{stderr}");
    assert_eq!(
        line("suid="),
        playpen::identity::INNER.to_string(),
        "{stderr}"
    );
    let flags = line("flags=");
    for f in ["ro", "nosuid", "nodev"] {
        assert!(flags.split(',').any(|x| x == f), "{f} missing: {flags}");
    }
    let report = json_after(&text(&out.stdout));
    assert_eq!(
        report["substituted"],
        serde_json::json!([closed.display().to_string()]),
        "{report}"
    );
    assert_eq!(
        report["granted"],
        serde_json::json!([dir.display().to_string()]),
        "{report}"
    );
    // The host's file is as it was.
    let mode = std::fs::metadata(&closed).map_or(0, |m| m.permissions().mode() & 0o777);
    assert_eq!(mode, 0o640);
    assert!(!dir.join("new").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_refuses_grants_that_would_undo_the_root_before_anything_runs() {
    require_native!();
    let home = std::env::var("HOME").unwrap_or_default();
    let closed = grant_dir("closed-dir");
    let inner = closed.join("sub");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let closed_s = closed.display().to_string();
    for (profile, path, why) in [
        ("native", home.as_str(), "is or holds your home"),
        ("native", "/", "would bring in the whole host"),
        (
            "native",
            "/nonexistent-playpen-grant",
            "No such file or directory",
        ),
        ("native", "/usr/lib", "is under /usr"),
        ("native", "/etc", "the private root makes /etc"),
        (
            "native",
            closed_s.as_str(),
            "could not list or search 1 granted directory",
        ),
        (
            "default",
            "/usr/lib",
            "--ro applies only to --profile native",
        ),
    ] {
        let out = run(
            profile,
            &[
                "--no-network",
                "--ro",
                path,
                "--",
                "sh",
                "-c",
                "echo command-ran",
            ],
        );
        let stderr = text(&out.stderr);
        assert_ne!(out.status.code(), Some(0), "{path}: {stderr}");
        assert!(stderr.contains(why), "{path}: {stderr}");
        assert!(stderr.contains("nothing was run"), "{path}: {stderr}");
        assert!(!text(&out.stdout).contains("command-ran"), "{path}");
    }
    let _ = std::fs::remove_dir_all(&closed);
}

#[test]
fn native_builds_a_crate_offline_from_granted_toolchain_and_registry() {
    require_native!();
    let home = std::path::PathBuf::from(std::env::var("HOME").unwrap_or_default());
    let registry = home.join(".cargo/registry");
    let has_fnv = std::fs::read_dir(registry.join("src"))
        .into_iter()
        .flatten()
        .flatten()
        .any(|index| index.path().join("fnv-1.0.7").is_dir());
    let cargo = std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("cargo").exists()));
    if !(has_fnv && cargo && home.join(".rustup").is_dir()) {
        eprintln!("SKIPPED: needs cargo on PATH, ~/.rustup and fnv 1.0.7 in ~/.cargo/registry");
        return;
    }
    // Where cargo comes from ~/.cargo/bin (rustup's own install), grant it
    // too; a distribution's rustup keeps its proxies under /usr.
    let mut grants = vec![registry, home.join(".rustup")];
    if home.join(".cargo/bin").is_dir() {
        grants.push(home.join(".cargo/bin"));
    }
    let dir = grant_dir("fnv");
    let script = dir.join("build.sh");
    std::fs::write(
        &script,
        "set -e\ncd /tmp\ncargo new --vcs none -q t\ncd t\nprintf 'fnv = \"=1.0.7\"\\n' >> Cargo.toml\n\
         printf 'fn main() { let mut m = fnv::FnvHashMap::default(); m.insert(1, \"fnv-used\"); println!(\"{}\", m[&1]); }\\n' > src/main.rs\n\
         printf '#[test] fn filtered() { let s = std::fs::read_to_string(\"/proc/self/status\").unwrap(); assert!(s.lines().any(|l| l == \"Seccomp:\\t2\"), \"{s}\"); println!(\"test-under-filter\"); }\n' >> src/main.rs\n\
         cargo build --offline -q\n./target/debug/t\ncargo test --offline -q -- --nocapture >&2\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--ro",
        ])
        .arg(&dir)
        .args(
            grants
                .iter()
                .flat_map(|g| [std::ffi::OsStr::new("--ro"), g.as_os_str()]),
        )
        .arg("--")
        .arg("sh")
        .arg(&script)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.lines().any(|l| l == "fnv-used"), "{stderr}");
    // The crate's own test ran, under the native system call filter
    // (bn-7vr): cargo, rustc and the test binary all start under it.
    assert!(stderr.lines().any(|l| l == "test-under-filter"), "{stderr}");
    let report = json_after(&text(&out.stdout));
    let fnv_copies = report["substituted"].as_array().map_or(0, |a| {
        a.iter()
            .filter(|p| p.as_str().is_some_and(|p| p.contains("/fnv-1.0.7/")))
            .count()
    });
    assert!(
        fnv_copies > 0,
        "the report lists no substituted fnv file: {report}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_refuses_the_account_home_as_a_grant_whatever_home_says() {
    require_native!();
    let account = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .map_or_else(std::path::PathBuf::new, |u| u.dir);
    assert!(
        account.is_dir(),
        "no account home to test with: {account:?}"
    );
    for identity in ["subordinate", "caller"] {
        for home in [Some("/nonexistent-home"), Some("/tmp"), None] {
            let mut cmd = Command::new(bin());
            cmd.args([
                "run",
                "--profile",
                "native",
                "--identity",
                identity,
                "--no-network",
                "--ro",
            ])
            .arg(&account)
            .args(["--", "sh", "-c", "echo command-ran"])
            .stdin(Stdio::null());
            match home {
                Some(h) => cmd.env("HOME", h),
                None => cmd.env_remove("HOME"),
            };
            let out = cmd
                .output()
                .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
            let stderr = text(&out.stderr);
            assert_ne!(out.status.code(), Some(0), "{identity} {home:?}: {stderr}");
            assert!(
                stderr.contains("is or holds your home"),
                "{identity} {home:?}: {stderr}"
            );
            assert!(
                !text(&out.stdout).contains("command-ran"),
                "{identity} {home:?}"
            );
        }
    }
}

/// Paths, kinds, modes, sizes and SHA-256 of everything below `dir`, links
/// unfollowed: equal before and after means the tree was not written.
fn manifest(dir: &Path) -> Vec<String> {
    use sha2::Digest as _;
    use std::os::unix::fs::MetadataExt as _;
    let mut out = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(p) = pending.pop() {
        let m = std::fs::symlink_metadata(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let rel = p.strip_prefix(dir).unwrap_or(&p).display().to_string();
        if m.is_dir() {
            out.push(format!("{rel}/ {:o}", m.mode()));
            for e in std::fs::read_dir(&p).unwrap_or_else(|e| panic!("{e}")) {
                pending.push(e.unwrap_or_else(|e| panic!("{e}")).path());
            }
        } else if m.file_type().is_symlink() {
            let t = std::fs::read_link(&p).unwrap_or_default();
            out.push(format!("{rel} -> {}", t.display()));
        } else {
            let bytes = std::fs::read(&p).unwrap_or_default();
            let sum = sha2::Sha256::digest(&bytes);
            let hex = sum.iter().fold(String::new(), |mut h, b| {
                use std::fmt::Write as _;
                let _ = write!(h, "{b:02x}");
                h
            });
            out.push(format!("{rel} {:o} {} {hex}", m.mode(), m.len()));
        }
    }
    out.sort();
    out
}

/// A tree for the workspace tests, and a cache directory of their own.
fn workspace_tree(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let base = grant_dir(&format!("ws-{name}"));
    let tree = base.join("project");
    std::fs::create_dir_all(tree.join("src/deep")).unwrap_or_else(|e| panic!("{e}"));
    for (f, body) in [
        ("secret", "only-mine"),
        ("edit-me", "old"),
        ("delete-me", "bye"),
        ("rename-me", "moving"),
        ("src/deep/lib.rs", "fn f() {}"),
    ] {
        std::fs::write(tree.join(f), body).unwrap_or_else(|e| panic!("{e}"));
    }
    std::fs::set_permissions(tree.join("secret"), std::fs::Permissions::from_mode(0o600))
        .unwrap_or_else(|e| panic!("{e}"));
    // Outside the tree: inside the run only the link to it arrives.
    std::fs::write(base.join("outside"), "outside-content").unwrap_or_else(|e| panic!("{e}"));
    std::os::unix::fs::symlink(base.join("outside"), tree.join("out-link"))
        .unwrap_or_else(|e| panic!("{e}"));
    let cache = base.join("cache");
    std::fs::create_dir_all(&cache).unwrap_or_else(|e| panic!("{e}"));
    (tree, cache)
}

/// What is left in the cache's runs directory.
fn runs_left(cache: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(cache.join("playpen/runs")).map_or_else(
        |_| Vec::new(),
        |d| d.filter_map(Result::ok).map(|e| e.path()).collect(),
    )
}

#[test]
fn native_works_in_a_private_copy_and_leaves_the_host_tree_as_it_was() {
    require_native!();
    for identity in ["subordinate", "caller"] {
        let (tree, cache) = workspace_tree(identity);
        let base = tree.parent().unwrap_or(&tree).to_path_buf();
        let before = manifest(&tree);
        let t = tree.display();
        let script = format!(
            "echo \"pwd=$(pwd)\"; echo \"secret=$(cat secret)\"; \
             echo new > edit-me; echo made > made; rm delete-me; \
             /usr/bin/m\\v rename-me renamed; \
             mkdir -p src/new && echo x > src/new/f; echo \"tree-write=$?\"; \
             echo \"owner=$(stat -c %u made) me=$(id -u)\"; \
             echo \"link=$(readlink out-link)\"; cat out-link >/dev/null 2>&1; echo \"follow=$?\"; \
             echo no > /usr/playpen-write-test 2>/dev/null; echo \"usr-write=$?\"; \
             echo \"flags=$(awk '$5 == \"{t}\" {{print $6}}' /proc/self/mountinfo)\""
        );
        let out = Command::new(bin())
            .args([
                "run",
                "--profile",
                "native",
                "--identity",
                identity,
                "--no-network",
                "--json",
                "--workspace-copy",
            ])
            .arg(&tree)
            .args(["--", "sh", "-c", &script])
            .env("XDG_CACHE_HOME", &cache)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{identity}: {stderr}");
        let line = |k: &str| line_of(&stderr, k);
        assert_eq!(line("pwd="), t.to_string(), "{identity}: {stderr}");
        assert_eq!(line("secret="), "only-mine", "{identity}: {stderr}");
        assert_eq!(line("tree-write="), "0", "{identity}: {stderr}");
        let owner = line("owner=");
        let (file_owner, me) = owner.split_once(" me=").unwrap_or_default();
        assert_eq!(file_owner, me, "{identity}: {stderr}");
        assert_eq!(
            line("link="),
            base.join("outside").display().to_string(),
            "{identity}: {stderr}"
        );
        assert_ne!(
            line("follow="),
            "0",
            "{identity}: the link was followed: {stderr}"
        );
        assert_ne!(line("usr-write="), "0", "{identity}: {stderr}");
        let flags = line("flags=");
        for f in ["rw", "nosuid", "nodev"] {
            assert!(
                flags.split(',').any(|x| x == f),
                "{identity}: {f} missing: {flags}"
            );
        }
        assert_eq!(manifest(&tree), before, "{identity}: the host tree changed");
        assert_eq!(
            std::fs::read_to_string(base.join("outside")).unwrap_or_default(),
            "outside-content"
        );
        let report = json_after(&text(&out.stdout));
        let ws = &report["workspace"];
        assert_eq!(ws["source"], t.to_string(), "{report}");
        assert_eq!(ws["input"], "captured bytes", "{report}");
        assert_eq!(ws["files"], 5, "{report}");
        assert_eq!(ws["symlinks"], 1, "{report}");
        assert_eq!(ws["removed"], true, "{report}");
        let left = runs_left(&cache);
        assert!(left.is_empty(), "{identity}: left behind {left:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

#[test]
fn native_removes_the_copy_after_a_command_that_leaves_processes_and_closed_dirs() {
    require_native!();
    let (tree, cache) = workspace_tree("lingering");
    // A background writer still making files when the command exits (the
    // removal would race it), and directories the command closed to itself.
    let script = "mkdir -p locked/in && echo x > locked/in/f && chmod 000 locked/in locked; \
                  (mkdir busy; while :; do : > busy/$RANDOM; done) & sleep 0.2; echo started";
    let out = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--workspace-copy",
        ])
        .arg(&tree)
        .args(["--", "sh", "-c", script])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let report = json_after(&text(&out.stdout));
    assert_eq!(report["workspace"]["removed"], true, "{report}\n{stderr}");
    let left = runs_left(&cache);
    assert!(left.is_empty(), "left behind {left:?}");
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

/// Whether the filesystem of `dir` makes reflinks (`FICLONE`), asked of it
/// directly with two files made there and removed again.
fn makes_reflinks(dir: &Path) -> bool {
    use std::os::fd::AsRawFd as _;
    const FICLONE: libc::c_ulong = 0x4004_9409;
    let (a, b) = (dir.join(".reflink-from"), dir.join(".reflink-to"));
    std::fs::write(&a, "data").unwrap_or_else(|e| panic!("{e}"));
    let from = std::fs::File::open(&a).unwrap_or_else(|e| panic!("{e}"));
    let to = std::fs::File::create(&b).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: both descriptors are open; FICLONE writes no memory.
    let made = unsafe { libc::ioctl(to.as_raw_fd(), FICLONE, from.as_raw_fd()) } == 0;
    let _ = std::fs::remove_file(&a);
    let _ = std::fs::remove_file(&b);
    made
}

/// A native `--workspace-overlay` run of a command that says `ran-42`,
/// which its own command line does not.
fn overlay_run(identity: &str, tree: &Path, cache: &Path) -> Output {
    Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--identity",
            identity,
            "--no-network",
            "--json",
            "--workspace-overlay",
        ])
        .arg(tree)
        .args(["--", "sh", "-c", "echo ran-$((6*7))"])
        .env("XDG_CACHE_HOME", cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"))
}

/// The refusal of a run that never started: nothing ran, nothing is left in
/// the runs directory, and the report says so.
fn assert_not_started(out: &Output, cache: &Path, want: &[&str]) {
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    for w in want {
        assert!(stderr.contains(w), "wants {w:?}: {stderr}");
    }
    assert!(stderr.contains("nothing was run"), "{stderr}");
    let stdout = text(&out.stdout);
    assert!(!stdout.contains("ran-42"), "{stdout}");
    assert_eq!(json_after(&stdout)["outcome"], "not_started", "{stdout}");
    assert_eq!(runs_left(cache), Vec::<std::path::PathBuf>::new());
}

#[test]
fn native_refuses_an_overlay_where_the_tree_cannot_share_its_data() {
    require_native!();
    // The caller's identity: no ID mapping is needed, so the kernel's
    // version does not decide; the filesystem does.
    let (tree, cache) = workspace_tree("overlay-ext");
    if makes_reflinks(&cache) {
        eprintln!(
            "SKIPPED: {} makes reflinks; the refusal needs a filesystem that does not",
            cache.display()
        );
        return;
    }
    let out = overlay_run("caller", &tree, &cache);
    assert_not_started(
        &out,
        &cache,
        &[
            "--workspace-overlay needs",
            "(btrfs or xfs)",
            "could not be made",
            "use --workspace-copy",
        ],
    );
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

/// Linux before 7.3 cannot ID-map an overlay (plan §7.1), which a
/// subordinate ID needs; the release is the kernel's own.
fn below_7_3() -> Option<bool> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let mut parts = release.trim().split(['.', '-']);
    let major: u32 = parts.next()?.parse().ok()?;
    let minor: u32 = parts.next()?.parse().ok()?;
    Some((major, minor) < (7, 3))
}

/// From Linux 7.3 the check of whether the kernel can ID-map an overlay
/// (`/proc/self/exe probe overlay-idmap`, through the runner) answers `ok`
/// for a subordinate ID, and the run goes on to share the tree's data,
/// which this filesystem refuses. The run does not print the answer, so
/// this asks the same executable for it, and requires the refusal to be
/// the later step's: a check that could not be run, or that answered
/// anything but `ok`, ends the run first, in words of its own (bn-1nil).
#[test]
fn native_asks_the_kernel_about_an_overlay_for_a_subordinate_id_and_goes_on() {
    require_native!();
    if below_7_3() != Some(false) {
        eprintln!("SKIPPED: this kernel is older than Linux 7.3, or its release cannot be read");
        return;
    }
    let (tree, cache) = workspace_tree("overlay-asked");
    if makes_reflinks(&cache) {
        eprintln!(
            "SKIPPED: {} makes reflinks; the refusal after the check needs a filesystem that does not",
            cache.display()
        );
        return;
    }
    let out = overlay_run("subordinate", &tree, &cache);
    let stderr = text(&out.stderr);
    for own in [
        "cannot tell whether this kernel can ID-map an overlay",
        "needs a kernel that can ID-map an overlay",
    ] {
        assert!(
            !stderr.contains(own),
            "the check did not answer ok: {stderr}"
        );
    }
    assert_not_started(
        &out,
        &cache,
        &[
            "--workspace-overlay needs",
            "(btrfs or xfs)",
            "a reflink of",
            "could not be made",
        ],
    );
    let asked = Command::new(bin())
        .args(["probe", "overlay-idmap"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    assert_eq!(text(&asked.stdout).trim(), "ok", "{}", text(&asked.stderr));
    eprintln!("CHECKED: the kernel's answer was ok, and the run went on past it");
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

#[test]
fn native_refuses_an_overlay_for_a_subordinate_id_before_linux_7_3() {
    require_native!();
    if below_7_3() != Some(true) {
        eprintln!("SKIPPED: this kernel is Linux 7.3 or later, or its release cannot be read");
        return;
    }
    let (tree, cache) = workspace_tree("overlay-kernel");
    let out = overlay_run("subordinate", &tree, &cache);
    assert_not_started(
        &out,
        &cache,
        &[
            "needs a kernel that can ID-map an overlay (Linux 7.3 or later)",
            "mount_setattr: EINVAL",
            "use --workspace-copy",
        ],
    );
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

#[test]
fn native_refuses_a_workspace_copy_that_cannot_be_kept_apart() {
    require_native!();
    let (tree, cache) = workspace_tree("refused");
    let home = std::env::var("HOME").unwrap_or_default();
    let refused = |extra: &[&str], dir: &Path, profile: &str, want: &str| {
        let out = Command::new(bin())
            .args(["run", "--profile", profile, "--no-network"])
            .args(extra)
            .arg("--workspace-copy")
            .arg(dir)
            .args(["--", "sh", "-c", "echo command-ran"])
            .env("XDG_CACHE_HOME", &cache)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        let stderr = text(&out.stderr);
        assert_ne!(out.status.code(), Some(0), "{dir:?}: {stderr}");
        assert!(stderr.contains(want), "{dir:?} wants {want:?}: {stderr}");
        assert!(!text(&out.stdout).contains("command-ran"), "{dir:?}");
    };
    refused(&[], Path::new(&home), "native", "is or holds your home");
    refused(&[], Path::new("/"), "native", "--workspace-copy");
    refused(&[], Path::new("/usr/lib"), "native", "is under /usr");
    refused(&[], &tree.join("secret"), "native", "is not a directory");
    refused(&[], &tree, "default", "applies only to --profile native");
    let inside = tree.join("src");
    refused(
        &["--ro", inside.to_str().unwrap_or("")],
        &tree,
        "native",
        "lies in it",
    );
    assert_eq!(runs_left(&cache), Vec::<std::path::PathBuf>::new());
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

#[test]
fn native_removes_a_copy_the_command_made_deeper_than_any_descriptor_limit() {
    require_native!();
    let (tree, cache) = workspace_tree("deep");
    // Since bn-2z7 what the command makes is in the bounded tmpfs upper, not
    // in the copy on disk; the depth still has to be within the bound.
    // Deeper than the 256 descriptors playpen is given here, which a remover
    // holding one per level would run out of. (Each level costs the shell
    // more as it goes deeper, here as outside playpen.)
    let script = "i=0; while [ $i -lt 1100 ]; do mkdir d && cd d || break; i=$((i+1)); done; \
                  echo x > f; chmod 000 .; echo depth=$i";
    let mut cmd = Command::new(bin());
    cmd.args([
        "run",
        "--profile",
        "native",
        "--no-network",
        "--json",
        "--workspace-copy",
    ])
    .arg(&tree)
    .args(["--", "sh", "-c", script])
    .env("XDG_CACHE_HOME", &cache);
    {
        use std::os::unix::process::CommandExt as _;
        // SAFETY: only setrlimit runs in the child before exec.
        unsafe {
            cmd.pre_exec(|| {
                let lim = libc::rlimit {
                    rlim_cur: 256,
                    rlim_max: 256,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(line_of(&stderr, "depth="), "1100", "{stderr}");
    let report = json_after(&text(&out.stdout));
    assert_eq!(report["workspace"]["removed"], true, "{report}\n{stderr}");
    assert_eq!(runs_left(&cache), Vec::<std::path::PathBuf>::new());
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

#[test]
fn native_never_exits_0_when_the_copy_cannot_be_removed() {
    use std::os::unix::fs::PermissionsExt as _;
    require_native!();
    let (tree, cache) = workspace_tree("left");
    let report = tree.parent().unwrap_or(&tree).join("shareable.json");
    let child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--shareable-report",
            "--report",
        ])
        .arg(&report)
        .arg("--workspace-copy")
        .arg(&tree)
        .args(["--", "sh", "-c", "sleep 2"])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    // Once the run's directory exists, P can no longer remove it. Its
    // directory under its final name: it is made as `forming-...` and then
    // renamed, which a runs directory made read-only first refuses
    // (bn-1bkv).
    let runs = cache.join("playpen/runs");
    let formed = || {
        runs_left(&cache)
            .into_iter()
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with(playpen::workspace::FORMING_PREFIX))
            })
            .count()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while formed() == 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(runs_left(&cache).len(), 1, "no run directory appeared");
    assert_eq!(
        formed(),
        1,
        "the run directory was not renamed from its forming name"
    );
    std::fs::set_permissions(&runs, std::fs::Permissions::from_mode(0o555))
        .unwrap_or_else(|e| panic!("{e}"));
    let out = child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("cannot wait for playpen: {e}"));
    std::fs::set_permissions(&runs, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("{e}"));
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("was not removed"), "{stderr}");
    let shared: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap_or_default())
            .unwrap_or_default();
    assert_eq!(shared["workspace_removed"], false, "{shared}");
    assert_eq!(shared["exit_code"], 0, "{shared}");
    assert_eq!(shared["playpen_exit_status"], 1, "{shared}");
    // What P left is the caller's: the copy itself went in stage I.
    for left in runs_left(&cache) {
        assert!(!left.join("tree").exists(), "{left:?}");
    }
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

/// Starts a native `--workspace-copy` run of `sleep 30` and kills its
/// launcher once the copy is the command's; returns the run's directory,
/// which the killed run left.
fn killed_run(tree: &Path, cache: &Path, other: Option<&Path>) -> std::path::PathBuf {
    use std::os::unix::fs::MetadataExt as _;
    let stderr = cache.parent().unwrap_or(cache).join("killed-run-stderr");
    let file = std::fs::File::create(&stderr).unwrap_or_else(|e| panic!("{e}"));
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--workspace-copy",
        ])
        .arg(tree)
        .args(["--", "sleep", "30"])
        .env("XDG_CACHE_HOME", cache)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(file)
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let me = nix::unistd::getuid().as_raw();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let run = loop {
        // Only this test's cache: no other test's or suite's run is in it.
        let given = runs_left(cache)
            .into_iter()
            .filter(|r| Some(r.as_path()) != other)
            .find(|r| std::fs::symlink_metadata(r.join("tree")).is_ok_and(|m| m.uid() != me));
        if let Some(r) = given {
            break r;
        }
        // A run refused or ended early says why, not a timeout (bn-391).
        let ended = child.try_wait().unwrap_or_else(|e| panic!("{e}"));
        if ended.is_some() || std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
            panic!(
                "the copy was never given to the command ({status}): {}",
                std::fs::read_to_string(&stderr).unwrap_or_default()
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // The command is running in it: kill the whole run at once, as the OOM
    // killer or a cgroup kill would. Killing only the launcher lets stage I,
    // which outlives it briefly, sometimes remove the copy first. Stopped
    // first, so no stage acts between two kills.
    let pid = i32::try_from(child.id()).unwrap_or_else(|e| panic!("{e}"));
    let mut all = vec![pid];
    let mut i = 0;
    while i < all.len() {
        let tasks = std::fs::read_dir(format!("/proc/{}/task", all[i]))
            .into_iter()
            .flatten();
        for t in tasks.flatten() {
            let kids = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
            all.extend(
                kids.split_whitespace()
                    .filter_map(|k| k.parse::<i32>().ok()),
            );
        }
        i += 1;
    }
    assert!(all.len() > 2, "the run's processes were not found: {all:?}");
    for sig in [nix::sys::signal::SIGSTOP, nix::sys::signal::SIGKILL] {
        for p in &all {
            let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(*p), sig);
        }
    }
    let _ = child.wait();
    // The run's other stages share the lock until they die, just after.
    let lock = std::fs::File::open(run.join("lock")).unwrap_or_else(|e| panic!("{e}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        use std::os::fd::AsRawFd as _;
        // SAFETY: flock on a descriptor this test owns.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the killed run's lock is still held"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    give_back(lock);
    run
}

/// Gives back the `flock` `f` holds, then closes `f`. A `flock` belongs to
/// the open file description, which a child forked meanwhile by another
/// test thread shares until its `exec` closes it; closing `f` alone leaves
/// the lock with that child for as long, and a `playpen cleanup` that tries
/// it once then counts a killed run alive (bn-18du, as bn-kmq3 in the lib
/// tests). `LOCK_UN` releases it whoever holds a copy.
fn give_back(f: std::fs::File) {
    f.unlock().unwrap_or_else(|e| panic!("unlock: {e}"));
    drop(f);
}

#[test]
fn native_cleanup_removes_what_a_killed_run_left_from_inside_its_mapping() {
    require_native!();
    let (tree, cache) = workspace_tree("killed");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let run = killed_run(&tree, &cache, None);
    // Left, and the caller cannot remove what the command's ID owns.
    assert!(run.join("tree/secret").exists(), "{run:?}");
    let refused = std::fs::remove_file(run.join("tree/secret"));
    assert_eq!(
        refused.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::PermissionDenied),
        "the caller removed the command's file"
    );
    // A link planted in the dead run's directory, pointing out of it.
    std::os::unix::fs::symlink(base.join("outside"), run.join("planted"))
        .unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(bin())
        .arg("cleanup")
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let said = format!("{}{}", text(&out.stdout), text(&out.stderr));
    common::cleanup_done_here(&out, &cache).unwrap_or_else(|e| panic!("{e}"));
    assert!(said.contains("removed 1 directory(ies)"), "{said}");
    assert!(said.contains(&run.display().to_string()), "{said}");
    assert!(!run.exists(), "{run:?} is still there");
    assert_eq!(
        std::fs::read_to_string(base.join("outside")).unwrap_or_default(),
        "outside-content",
        "the link's target was touched"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn native_run_removes_what_a_killed_run_left_and_leaves_live_runs_alone() {
    require_native!();
    let (tree, cache) = workspace_tree("next");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    // A live run, still sleeping while a run is killed and the next starts.
    let live = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--workspace-copy",
        ])
        .arg(&tree)
        .args(["--", "sleep", "8"])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let alive = loop {
        if let Some(r) = runs_left(&cache)
            .into_iter()
            .find(|r| r.join("lock").exists())
        {
            break r;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the live run never made its directory"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let dead = killed_run(&tree, &cache, Some(&alive));
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--", "true"])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(said.contains("removed 1 directory(ies)"), "{said}");
    assert!(said.contains(&dead.display().to_string()), "{said}");
    assert!(!said.contains(&alive.display().to_string()), "{said}");
    assert!(!dead.exists());
    assert!(
        alive.join("tree").exists(),
        "the live run's copy was touched"
    );
    let live = live.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(live.status.code(), Some(0), "{}", text(&live.stderr));
    let report = json_after(&text(&live.stdout));
    assert_eq!(report["workspace"]["removed"], true, "{report}");
    assert_eq!(runs_left(&cache), Vec::<std::path::PathBuf>::new());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn native_launch_stops_a_stalled_removal_of_what_a_killed_run_left() {
    use std::os::unix::fs::PermissionsExt as _;
    require_native!();
    let (tree, cache) = workspace_tree("stalled");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let dead = killed_run(&tree, &cache, None);
    // A mapping tool that never returns, recording its PID. It is
    // newgidmap, after a newuidmap that takes 2 s: the tool's own bound
    // (5 s from its start, bn-3cwg) then falls after the launch's 5 s, so
    // only the kill of the sweep's process group ends it in time. Stalling
    // newuidmap instead, the two 5 s bounds race.
    let slow = base.join("slow-newuidmap");
    let tool = base.join("stall-newgidmap");
    let pid_file = base.join("stall.pid");
    std::fs::write(&slow, "#!/bin/sh\nsleep 2\nexit 0\n").unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(
        &tool,
        format!(
            "#!/bin/sh\necho $$ > '{}'\nexec sleep 60\n",
            pid_file.display()
        ),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    for t in [&slow, &tool] {
        std::fs::set_permissions(t, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let started = std::time::Instant::now();
    let out = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--identity",
            "caller",
            "--no-network",
            "--",
            "true",
        ])
        .env("XDG_CACHE_HOME", &cache)
        .env("PLAYPEN_NEWUIDMAP", &slow)
        .env("PLAYPEN_NEWGIDMAP", &tool)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let launch = started.elapsed();
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert!(
        launch < std::time::Duration::from_secs(15),
        "the launch took {launch:?}"
    );
    assert!(
        said.contains("stopped removing what killed runs left"),
        "{said}"
    );
    assert!(
        dead.exists(),
        "the dead run's directory went although its removal stalled"
    );
    // The stalled tool went with the sweep's process group.
    let pid =
        std::fs::read_to_string(&pid_file).unwrap_or_else(|e| panic!("the tool never ran: {e}"));
    let gone = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{}", pid.trim())).exists() {
        assert!(
            std::time::Instant::now() < gone,
            "the stalled tool {} still runs",
            pid.trim()
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // Without the stall, cleanup finishes the job.
    let out = Command::new(bin())
        .arg("cleanup")
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    common::cleanup_done_here(&out, &cache).unwrap_or_else(|e| panic!("{e}"));
    assert!(!dead.exists());
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cleanup_exits_1_when_it_cannot_read_the_runs_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let base =
        std::env::temp_dir().join(format!("playpen-cleanup-unreadable-{}", std::process::id()));
    let runs = base.join("cache/playpen/runs");
    std::fs::create_dir_all(&runs).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&runs, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let out = Command::new(bin())
        .arg("cleanup")
        .env("XDG_CACHE_HOME", base.join("cache"))
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    std::fs::set_permissions(&runs, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(
        said.contains("cannot look for what killed runs left"),
        "{said}"
    );
    assert!(!said.contains("nothing left"), "{said}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cleanup_exits_1_at_once_when_the_runs_directory_is_a_fifo() {
    let base = std::env::temp_dir().join(format!("playpen-cleanup-fifo-{}", std::process::id()));
    let parent = base.join("cache/playpen");
    std::fs::create_dir_all(&parent).unwrap_or_else(|e| panic!("{e}"));
    nix::unistd::mkfifo(
        &parent.join("runs"),
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut child = Command::new(bin())
        .arg("cleanup")
        .env("XDG_CACHE_HOME", base.join("cache"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while child.try_wait().ok().flatten().is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&base);
            panic!("cleanup waited on a FIFO for the runs directory");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains("is not a directory"), "{said}");
    let _ = std::fs::remove_dir_all(&base);
}

/// `playpen cleanup` against `cache` with `args`; the output and, in JSON,
/// stdout read as one JSON object: anything after it fails the parse.
fn cleanup_in(cache: &Path, args: &[&str]) -> (Output, serde_json::Value) {
    let out = Command::new(bin())
        .arg("cleanup")
        .args(args)
        .env("XDG_CACHE_HOME", cache)
        .env_remove("FORMAT")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    if !args.contains(&"--json") {
        return (out, serde_json::Value::Null);
    }
    let v: serde_json::Value = serde_json::from_str(&text(&out.stdout)).unwrap_or_else(|e| {
        panic!(
            "stdout is not one JSON object: {e}: {:?} (stderr {:?})",
            text(&out.stdout),
            text(&out.stderr)
        )
    });
    assert!(v.is_object() && v["advice"].is_array(), "{v}");
    (out, v)
}

/// Whether the cleanup JSON `v` of `cache` says nothing of that cache is
/// left: complete, or unfinished only by dead runs of other caches, which
/// another test's killed run can make for a moment (bn-20mt; see
/// `common::cleanup_done_here`). Then the advice is theirs alone.
fn json_done_here(v: &serde_json::Value, cache: &Path) -> bool {
    use serde_json::json;
    let own = cache.join("playpen/runs").display().to_string();
    let advice = v["advice"].as_array().cloned().unwrap_or_default();
    if v["complete"] == true {
        return advice.is_empty() && v["elsewhere"] == json!([]);
    }
    let elsewhere = v["elsewhere"].as_array().cloned().unwrap_or_default();
    let here = v["not_removed"] != json!([])
        || !v["error"].is_null()
        || v["ids"]["kept"] != json!([])
        || v["ids"]["unjudged"] != json!([])
        || !v["ids"]["error"].is_null();
    let done = !here
        && !elsewhere.is_empty()
        && elsewhere.iter().all(|e| e["runs_dir"] != own.as_str())
        && advice.iter().all(|a| a["type"] == "elsewhere");
    if done {
        eprintln!("cleanup of {own} was unfinished only for other caches: {v}");
    }
    done
}

#[test]
fn cleanup_json_says_nothing_was_left_in_an_empty_cache() {
    let base = grant_dir("cleanup-empty");
    let cache = base.join("cache");
    let (out, v) = cleanup_in(&cache, &["--json"]);
    let said = text(&out.stderr);
    common::cleanup_done_here(&out, &cache).unwrap_or_else(|e| panic!("{e}"));
    assert!(json_done_here(&v, &cache), "{v}");
    assert_eq!(v["removed"], serde_json::json!([]), "{v}");
    assert_eq!(v["not_removed"], serde_json::json!([]), "{v}");
    assert_eq!(v["live"], 0, "{v}");
    assert_eq!(v["error"], serde_json::Value::Null, "{v}");
    assert_eq!(
        v["runs_dir"],
        cache.join("playpen/runs").display().to_string(),
        "{v}"
    );
    assert!(said.contains("nothing left by killed runs"), "{said}");
    // Text keeps stdout empty and says the same on stderr; --quiet says
    // nothing there, and still gives the object in JSON.
    let (out, _) = cleanup_in(&cache, &["--format", "text"]);
    common::cleanup_done_here(&out, &cache).unwrap_or_else(|e| panic!("{e}"));
    assert!(out.stdout.is_empty(), "{}", text(&out.stdout));
    assert!(text(&out.stderr).contains("nothing left by killed runs"));
    let (out, v) = cleanup_in(&cache, &["--quiet", "--json"]);
    assert!(json_done_here(&v, &cache), "{v}");
    let code = i32::from(v["complete"] != true);
    assert_eq!(out.status.code(), Some(code), "{v}");
    assert!(
        !text(&out.stderr).contains("nothing left"),
        "{}",
        text(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn cleanup_json_names_what_it_could_not_remove_and_exits_1() {
    let base = grant_dir("cleanup-unfinished");
    let cache = base.join("cache");
    let runs = cache.join("playpen/runs");
    std::fs::create_dir_all(runs.join("run-forming")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(runs.join("run-planted"), "not a run").unwrap_or_else(|e| panic!("{e}"));
    let (out, v) = cleanup_in(&cache, &["--json"]);
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert_eq!(v["complete"], false, "{v}");
    assert_eq!(v["removed"], serde_json::json!([]), "{v}");
    assert_eq!(
        v["not_removed"][0]["path"],
        runs.join("run-planted").display().to_string(),
        "{v}"
    );
    assert!(
        v["not_removed"][0]["error"]
            .as_str()
            .is_some_and(|e| e.contains("not a directory")),
        "{v}"
    );
    // A directory without a lock, just made, is a run being made: left alone.
    assert_eq!(v["live"], 1, "{v}");
    assert!(runs.join("run-forming").is_dir());
    assert_eq!(v["advice"][0]["type"], "unfinished", "{v}");
    assert!(said.contains("cannot remove"), "{said}");
    // A runs directory that is not one: nothing could be looked for.
    let other = base.join("other");
    std::fs::create_dir_all(other.join("playpen")).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(other.join("playpen/runs"), "").unwrap_or_else(|e| panic!("{e}"));
    let (out, v) = cleanup_in(&other, &["--json"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
    assert_eq!(v["complete"], false, "{v}");
    assert!(
        v["error"]
            .as_str()
            .is_some_and(|e| e.contains("is not a directory")),
        "{v}"
    );
    assert_eq!(v["advice"][0]["type"], "unfinished", "{v}");
    let _ = std::fs::remove_dir_all(&base);
}

/// A live native run without a workspace copy holds only its slot, and
/// cleanup counts it in `live` from that slot; another cache's cleanup
/// counts it in `live_elsewhere`, not in `live` (bn-6f33).
#[test]
fn native_cleanup_counts_a_live_run_without_a_copy() {
    require_native!();
    let base = grant_dir("cleanup-live-no-copy");
    let cache = base.join("cache");
    let other = base.join("other");
    let mut run = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--json"])
        .args(["--", "sleep", "30"])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    // The run is alive once its launcher has named itself in a slot.
    let slots = format!("/run/user/{}/playpen/slots", nix::unistd::getuid());
    let mine = format!("busy {} ", run.id());
    let deadline = Instant::now() + Duration::from_secs(20);
    while !std::fs::read_dir(&slots)
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| text(&std::fs::read(e.path()).unwrap_or_default()).starts_with(&mine))
    {
        if Instant::now() >= deadline {
            let _ = run.kill();
            let out = run.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
            panic!("the run never took a slot: {}", text(&out.stderr));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(runs_left(&cache), Vec::<PathBuf>::new(), "a copy was made");
    let (out, v) = cleanup_in(&cache, &["--json"]);
    let said = text(&out.stderr);
    assert_eq!(v["live"], 1, "{v} {said}");
    assert!(said.contains("1 run(s) still alive, left alone"), "{said}");
    let (out, v) = cleanup_in(&other, &["--json"]);
    let said = text(&out.stderr);
    assert_eq!(v["live"], 0, "{v} {said}");
    assert!(
        v["live_elsewhere"].as_u64().is_some_and(|n| n >= 1),
        "{v} {said}"
    );
    assert!(said.contains("run(s) alive under other caches"), "{said}");
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(i32::try_from(run.id()).unwrap_or(0)),
        nix::sys::signal::SIGTERM,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let out = run.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let (done, v) = cleanup_in(&cache, &["--json"]);
    assert_eq!(v["live"], 0, "{v} (run: {})", text(&out.stderr));
    common::cleanup_done_here(&done, &cache).unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn native_cleanup_json_names_the_killed_run_it_removed_and_leaves_a_live_run() {
    require_native!();
    let (tree, cache) = workspace_tree("cleanup-json");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let live = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--workspace-copy",
        ])
        .arg(&tree)
        .args(["--", "sleep", "15"])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let alive = loop {
        if let Some(r) = runs_left(&cache)
            .into_iter()
            .find(|r| r.join("lock").exists())
        {
            break r;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the live run never made its directory"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let dead = killed_run(&tree, &cache, Some(&alive));
    let (out, v) = cleanup_in(&cache, &["--json"]);
    let said = text(&out.stderr);
    common::cleanup_done_here(&out, &cache).unwrap_or_else(|e| panic!("{e}"));
    assert!(json_done_here(&v, &cache), "{v}");
    assert_eq!(
        v["removed"],
        serde_json::json!([dead.display().to_string()]),
        "{v}"
    );
    assert_eq!(v["not_removed"], serde_json::json!([]), "{v}");
    assert_eq!(v["live"], 1, "{v}");
    assert!(v["ids"].is_object(), "{v}");
    assert_eq!(v["ids"]["error"], serde_json::Value::Null, "{v}");
    assert!(said.contains("removed 1 directory(ies)"), "{said}");
    assert!(!dead.exists());
    assert!(
        alive.join("tree").exists(),
        "the live run's copy was touched"
    );
    let live = live.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(live.status.code(), Some(0), "{}", text(&live.stderr));
    let report = json_after(&text(&live.stdout));
    assert_eq!(report["workspace"]["removed"], true, "{report}");
    assert_eq!(runs_left(&cache), Vec::<std::path::PathBuf>::new());
    let _ = std::fs::remove_dir_all(&base);
}

/// A native `--workspace-copy` run of `sleep SECONDS` under `cache`,
/// returned once the copy is the command's.
fn live_copy_run(tree: &Path, cache: &Path, seconds: &str) -> std::process::Child {
    use std::os::unix::fs::MetadataExt as _;
    let live = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--workspace-copy",
        ])
        .arg(tree)
        .args(["--", "sleep", seconds])
        .env("XDG_CACHE_HOME", cache)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let me = nix::unistd::getuid().as_raw();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !runs_left(cache)
        .iter()
        .any(|r| std::fs::symlink_metadata(r.join("tree")).is_ok_and(|m| m.uid() != me))
    {
        assert!(
            std::time::Instant::now() < deadline,
            "the live run never had its copy"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    live
}

/// On drop, a failed assertion's too: waits for the live run to end, then
/// each cache's cleanup removes what is left, so no other test meets a dead
/// run of this one, and the fixture directory goes.
struct Tidy(
    Option<std::process::Child>,
    Vec<std::path::PathBuf>,
    std::path::PathBuf,
);

impl Drop for Tidy {
    fn drop(&mut self) {
        if let Some(mut live) = self.0.take() {
            let _ = live.wait();
        }
        for cache in &self.1 {
            let _ = Command::new(bin())
                .arg("cleanup")
                .env("XDG_CACHE_HOME", cache)
                .stdin(Stdio::null())
                .output();
        }
        let _ = std::fs::remove_dir_all(&self.2);
    }
}

/// A run killed under one `XDG_CACHE_HOME` leaves its copy and its slot. A
/// cleanup under another cache does not sweep them, and does not call
/// itself complete either: it exits 1 and names that runs directory and
/// the command that sweeps it, which then does (bn-20mt, review bn-1gw
/// F2). A live run under a third cache is not named.
#[test]
fn native_cleanup_names_a_killed_run_of_another_cache_and_not_a_live_one() {
    require_native!();
    let (tree, cache_a) = workspace_tree("elsewhere");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let cache_b = base.join("cache-b");
    let cache_c = base.join("cache-c");
    let runs_a = cache_a.join("playpen/runs").display().to_string();
    let runs_c = cache_c.join("playpen/runs").display().to_string();
    let command_a = format!("XDG_CACHE_HOME={} playpen cleanup", cache_a.display());
    let live = live_copy_run(&tree, &cache_c, "20");
    let mut tidy = Tidy(Some(live), vec![cache_a.clone(), cache_c.clone()], base);
    let dead = killed_run(&tree, &cache_a, None);
    let named = |v: &serde_json::Value, runs: &str| {
        v["elsewhere"]
            .as_array()
            .and_then(|e| e.iter().find(|e| e["runs_dir"] == runs).cloned())
    };
    // Under B: unfinished, with A named and how to sweep it; C not named.
    let (out, v) = cleanup_in(&cache_b, &["--json"]);
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert_eq!(v["complete"], false, "{v}");
    let a = named(&v, &runs_a).unwrap_or_else(|| panic!("{runs_a} is not named: {v}"));
    assert_eq!(a["command"], command_a.as_str(), "{v}");
    assert!(
        a["ids"].as_array().is_some_and(|ids| !ids.is_empty()),
        "{v}"
    );
    assert!(
        v["advice"].as_array().is_some_and(|advice| advice
            .iter()
            .any(|x| x["type"] == "elsewhere"
                && x["runs_dir"] == runs_a.as_str()
                && x["command"] == command_a.as_str())),
        "{v}"
    );
    assert!(
        said.contains(&runs_a) && said.contains(&command_a),
        "{said}"
    );
    assert_eq!(named(&v, &runs_c), None, "the live run was named: {v}");
    assert!(!said.contains(&runs_c), "the live run was named: {said}");
    assert!(dead.exists(), "a cleanup of another cache swept {dead:?}");
    // In text too, with the same exit.
    let (out, _) = cleanup_in(&cache_b, &["--format", "text"]);
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(said.contains(&command_a), "{said}");
    // Under A, the command named: the copy goes and the ID is freed.
    let (out, v) = cleanup_in(&cache_a, &["--json"]);
    common::cleanup_done_here(&out, &cache_a).unwrap_or_else(|e| panic!("{e}"));
    assert!(json_done_here(&v, &cache_a), "{v}");
    assert_eq!(
        v["removed"],
        serde_json::json!([dead.display().to_string()]),
        "{v}"
    );
    assert!(!dead.exists());
    let rt = format!("/run/user/{}/playpen/slots", nix::unistd::getuid());
    for e in std::fs::read_dir(&rt).into_iter().flatten().flatten() {
        let bytes = std::fs::read(e.path()).unwrap_or_default();
        assert!(
            !text(&bytes).contains(&runs_a),
            "{:?} still names {runs_a}: {}",
            e.path(),
            text(&bytes)
        );
    }
    let (_, v) = cleanup_in(&cache_b, &["--json"]);
    assert_eq!(named(&v, &runs_a), None, "{v}");
    assert_eq!(named(&v, &runs_c), None, "{v}");
    assert!(json_done_here(&v, &cache_b), "{v}");
    let live = tidy
        .0
        .take()
        .unwrap_or_else(|| panic!("the live run was taken"))
        .wait_with_output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(live.status.code(), Some(0), "{}", text(&live.stderr));
    assert_eq!(runs_left(&cache_c), Vec::<std::path::PathBuf>::new());
}

/// The cleanup a native run starts with stays quiet and puts nothing on
/// the run's stdout, though FORMAT=json reaches it too.
#[test]
fn native_launch_cleanup_prints_no_json_into_the_run() {
    require_native!();
    let (tree, cache) = workspace_tree("launch-quiet");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let dead = killed_run(&tree, &cache, None);
    let launch = |format: &str| {
        Command::new(bin())
            .args(["run", "--profile", "native", "--no-network", "--"])
            .args(["printf", "workload-out"])
            .env("XDG_CACHE_HOME", &cache)
            .env("FORMAT", format)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"))
    };
    let out = launch("json");
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    // In JSON mode stdout is the run's report alone.
    let report: serde_json::Value = serde_json::from_str(&text(&out.stdout))
        .unwrap_or_else(|e| panic!("stdout is not the report alone: {e}: {}", text(&out.stdout)));
    assert_eq!(report["outcome"], "ran", "{report}");
    assert!(report.get("runs_dir").is_none(), "{report}");
    assert!(said.contains("removed 1 directory(ies)"), "{said}");
    assert!(!said.contains("\"runs_dir\""), "{said}");
    assert!(!dead.exists());
    // Nothing left now: the launch's cleanup says nothing at all.
    let out = launch("text");
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{said}");
    assert_eq!(text(&out.stdout), "workload-out");
    assert!(!said.contains("nothing left by killed runs"), "{said}");
    assert!(!said.contains("runs_dir"), "{said}");
    let _ = std::fs::remove_dir_all(&base);
}

/// One process of a run: its PID, its start time (field 22 of `stat`,
/// so a reused PID is not taken for it) and its depth below the launcher.
#[derive(Debug, Clone, Copy)]
struct RunProc {
    pid: i32,
    start: u64,
    depth: usize,
}

fn start_time(pid: i32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may hold spaces: fields start after the last ')'.
    let rest = &stat[stat.rfind(')')? + 2..];
    let fields: Vec<&str> = rest.split(' ').collect();
    // `rest` starts at field 3 (state).
    if fields.first() == Some(&"Z") {
        return None;
    }
    fields.get(19)?.parse().ok()
}

/// The launcher and every process below it, breadth first.
fn run_tree(launcher: i32) -> Vec<RunProc> {
    let mut all = vec![RunProc {
        pid: launcher,
        start: start_time(launcher).unwrap_or(0),
        depth: 0,
    }];
    let mut i = 0;
    while i < all.len() {
        let RunProc { pid, depth, .. } = all[i];
        let tasks = std::fs::read_dir(format!("/proc/{pid}/task"))
            .into_iter()
            .flatten();
        for t in tasks.flatten() {
            let kids = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
            for k in kids
                .split_whitespace()
                .filter_map(|k| k.parse::<i32>().ok())
            {
                if let Some(start) = start_time(k) {
                    all.push(RunProc {
                        pid: k,
                        start,
                        depth: depth + 1,
                    });
                }
            }
        }
        i += 1;
    }
    all
}

fn comm(pid: i32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// Starts a native run of a shell that leaves a double-forked `setsid`
/// daemon and sleeps, and waits until both sleeps are in its tree.
fn run_with_daemon() -> (std::process::Child, Vec<RunProc>) {
    run_with_daemon_from(false)
}

/// [`run_with_daemon`], with SIGCHLD ignored in playpen from the start when
/// `ignore_sigchld`, as a parent that ignores it leaves it across `exec`.
#[expect(
    clippy::zombie_processes,
    reason = "the caller is given the child and waits for it"
)]
fn run_with_daemon_from(ignore_sigchld: bool) -> (std::process::Child, Vec<RunProc>) {
    use std::os::unix::process::CommandExt as _;
    let mut cmd = Command::new(bin());
    if ignore_sigchld {
        // SAFETY: only signal(2) between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                Ok(())
            });
        }
    }
    let mut child = cmd
        .args(["run", "--profile", "native", "--no-network", "--json", "--"])
        .args([
            "sh",
            "-c",
            "(setsid sleep 300 </dev/null >/dev/null 2>&1 &); exec sleep 300",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let p = i32::try_from(child.id()).unwrap_or_else(|e| panic!("{e}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let tree = run_tree(p);
        if tree.iter().filter(|r| comm(r.pid) == "sleep").count() == 2 {
            return (child, tree);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the run never started: {tree:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Waits up to `within` until none of `procs` lives (a zombie counts as
/// ended); returns the ones still alive.
fn alive_after(procs: &[RunProc], within: std::time::Duration) -> Vec<(RunProc, String)> {
    let deadline = std::time::Instant::now() + within;
    loop {
        let left: Vec<(RunProc, String)> = procs
            .iter()
            .filter(|r| start_time(r.pid) == Some(r.start))
            .map(|r| (*r, comm(r.pid)))
            .collect();
        if left.is_empty() || std::time::Instant::now() >= deadline {
            return left;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// I: the launcher's child's child's child (P, C, S, I).
fn init_of(tree: &[RunProc]) -> i32 {
    let at3: Vec<i32> = tree
        .iter()
        .filter(|r| r.depth == 3)
        .map(|r| r.pid)
        .collect();
    assert_eq!(
        at3.len(),
        1,
        "not one process three below the launcher: {tree:?}"
    );
    at3[0]
}

#[test]
fn native_run_ends_with_its_launcher_daemon_included() {
    require_native!();
    let (mut child, tree) = run_with_daemon();
    // Several things end the run here: the kernel's autokill of the pidfd P
    // held, I seeing P's pipe close, and the parent-death signals of C and
    // S. A stopped I would not single the kernel out (when S dies, I's
    // orphaned process group is sent SIGCONT); the unit test in
    // `src/hold.rs` shows the kernel's part alone.
    assert!(init_of(&tree) > 0);
    child
        .kill()
        .unwrap_or_else(|e| panic!("cannot kill playpen: {e}"));
    let left = alive_after(&tree[1..], std::time::Duration::from_secs(1));
    let _ = child.wait();
    for (r, _) in &left {
        let _ =
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(r.pid), nix::sys::signal::SIGKILL);
    }
    assert!(
        left.is_empty(),
        "alive a second after the launcher was killed: {left:?}"
    );
}

#[test]
fn native_run_ends_when_its_setup_process_is_killed() {
    require_native!();
    let (child, tree) = run_with_daemon();
    let at1: Vec<&RunProc> = tree
        .iter()
        .filter(|r| r.depth == 1 && tree.iter().any(|d| d.depth == 2))
        .collect();
    // C is the launcher's child with a child of its own.
    let c = tree
        .iter()
        .find(|r| r.depth == 1 && run_tree(r.pid).len() > 1)
        .unwrap_or_else(|| panic!("no C in {at1:?}"));
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(c.pid), nix::sys::signal::SIGKILL)
        .unwrap_or_else(|e| panic!("cannot kill C: {e}"));
    let rest: Vec<RunProc> = tree.iter().filter(|r| r.depth >= 1).copied().collect();
    let left = alive_after(&rest, std::time::Duration::from_secs(1));
    for (r, _) in &left {
        let _ =
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(r.pid), nix::sys::signal::SIGKILL);
    }
    assert!(
        left.is_empty(),
        "alive a second after C was killed: {left:?}"
    );
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert_ne!(out.status.code(), Some(0), "{}", text(&out.stderr));
}

/// A process as [`holders_of`] names it: its PID, command name, parent,
/// start time (clock ticks after boot) and PID namespace, and its
/// ancestors, nearest first.
#[derive(Debug)]
struct Proc {
    pid: i32,
    comm: String,
    ppid: i32,
    start: u64,
    pid_ns: Option<u64>,
    ancestors: Vec<Self>,
}

impl Proc {
    /// `pid` as it is now, with its ancestors when `with_ancestors`:
    /// `None` once it has ended (its files gone, `ENOENT` or `ESRCH`); an
    /// error when a file of it or of an ancestor cannot be read or parsed
    /// (review th-k5emud).
    fn of(pid: i32, with_ancestors: bool) -> Result<Option<Self>, String> {
        let Some(status) = proc_file(pid, "status")? else {
            return Ok(None);
        };
        let parent = parse_ppid(&status).map_err(|e| format!("/proc/{pid}/status: {e}"))?;
        let Some(line) = proc_file(pid, "stat")? else {
            return Ok(None);
        };
        let (began, _) = parse_stat(&line).map_err(|e| format!("/proc/{pid}/stat: {e}"))?;
        let mut ancestors = Vec::new();
        let mut up = parent;
        while with_ancestors && up > 1 && ancestors.len() < 64 {
            let Some(a) = Self::of(up, false)? else { break };
            up = a.ppid;
            ancestors.push(a);
        }
        Ok(Some(Self {
            pid,
            comm: comm(pid),
            ppid: parent,
            start: began,
            pid_ns: pid_ns(pid),
            ancestors,
        }))
    }
}

/// The inode of `pid`'s PID namespace.
fn pid_ns(pid: i32) -> Option<u64> {
    std::fs::metadata(format!("/proc/{pid}/ns/pid"))
        .ok()
        .map(|m| m.ino())
}

/// The file at `path` in `/proc`: `None` when its process or thread is
/// gone (`ENOENT`, `ESRCH`); any other failure is an error naming the file,
/// as a process whose files cannot be read may be alive (review
/// th-pt1me9).
fn read_proc(path: &str) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => Ok(None),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

/// `/proc/PID/FILE` of `pid`, as [`read_proc`].
fn proc_file(pid: i32, file: &str) -> Result<Option<String>, String> {
    read_proc(&format!("/proc/{pid}/{file}"))
}

/// The start of `text`, for an error: at most 120 bytes, on a character
/// boundary.
fn excerpt(text: &str) -> String {
    let end = (0..=text.len().min(120))
        .rev()
        .find(|&i| text.is_char_boundary(i))
        .unwrap_or(0);
    format!("{:?}", &text[..end])
}

/// The start time (clock ticks after boot, field 22) and state (field 3)
/// of a `/proc/PID/stat` line; an error, with the text, when either is
/// missing or not what it should be.
fn parse_stat(text: &str) -> Result<(u64, char), String> {
    let bad = || format!("no state and start time in {}", excerpt(text));
    // The command name may hold spaces and parentheses: fields start after
    // the last ')'.
    let rest = text
        .rfind(')')
        .and_then(|i| text.get(i + 2..))
        .ok_or_else(bad)?;
    let mut fields = rest.split(' ');
    let state = fields.next().ok_or_else(bad)?;
    let mut chars = state.chars();
    let (Some(state), None) = (chars.next(), chars.next()) else {
        return Err(bad());
    };
    if !state.is_ascii_alphabetic() {
        return Err(bad());
    }
    let start = fields
        .nth(18)
        .and_then(|f| f.parse().ok())
        .ok_or_else(bad)?;
    Ok((start, state))
}

/// The `PPid:` of a `/proc/PID/status`.
fn parse_ppid(status: &str) -> Result<i32, String> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| format!("no PPid in {}", excerpt(status)))
}

/// A status's user IDs, group IDs and supplementary groups.
type StatusIds = ([u32; 4], [u32; 4], Vec<u32>);

/// The IDs of a `/proc/PID/status` as playpen's own scanner takes them
/// (src/slots.rs, `add_status`): `Uid:` and `Gid:` with four numbers each,
/// and `Groups:` present with numbers only (it may be empty). Anything
/// else is an error with the text.
fn parse_status_ids(status: &str) -> Result<StatusIds, String> {
    let bad = |what: &str| format!("{what} in {}", excerpt(status));
    let numbers = |key: &str| -> Result<Vec<u32>, String> {
        let line = status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .ok_or_else(|| bad(&format!("no {key}")))?;
        line.split_whitespace()
            .map(|n| {
                n.parse()
                    .map_err(|_| bad(&format!("{key} {n:?} is not an ID")))
            })
            .collect()
    };
    let four = |key: &str| -> Result<[u32; 4], String> {
        <[u32; 4]>::try_from(numbers(key)?)
            .map_err(|v| bad(&format!("{key} has {} IDs, not 4", v.len())))
    };
    Ok((four("Uid:")?, four("Gid:")?, numbers("Groups:")?))
}

/// Whether a process has ended holding none of `(uid, gid)`, from its
/// `stat` (`None`: gone) and, only when that says it has ended (`Z` or
/// `X`), its `status` (`None`: gone by then). A text that cannot be parsed
/// is an error, never an end (review th-k5emud).
fn ended_holding_none(
    stat: Option<&str>,
    status: impl FnOnce() -> Result<Option<String>, String>,
    (uid, gid): (u32, u32),
) -> Result<bool, String> {
    let Some(stat) = stat else {
        return Ok(true);
    };
    let (_, state) = parse_stat(stat)?;
    if state != 'Z' && state != 'X' {
        return Ok(false);
    }
    let Some(status) = status()? else {
        return Ok(true);
    };
    let (uids, gids, groups) = parse_status_ids(&status)?;
    Ok(!uids.contains(&uid) && !gids.contains(&gid) && !groups.contains(&gid))
}

/// [`ended_holding_none`] for `pid` as `/proc` shows it now.
fn ended_holding_none_of(pid: i32, ids: (u32, u32)) -> Result<bool, String> {
    let stat = proc_file(pid, "stat")?;
    ended_holding_none(stat.as_deref(), || proc_file(pid, "status"), ids)
        .map_err(|e| format!("/proc/{pid}: {e}"))
}

/// The processes with a thread that runs as user ID `uid` or group ID
/// `gid` (real, effective, saved, filesystem or supplementary), as
/// [`playpen::slots::Processes::runs_as`] reads them; and what could not be
/// read or parsed, or a holder that could not be named for another reason
/// than its end (review th-k5emud).
fn holders_of((uid, gid): (u32, u32)) -> (Vec<Proc>, Vec<String>) {
    let (mut holders, mut errors) = (Vec::new(), Vec::new());
    let pids = std::fs::read_dir("/proc")
        .unwrap_or_else(|e| panic!("/proc: {e}"))
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
    for pid in pids {
        let tasks = match std::fs::read_dir(format!("/proc/{pid}/task")) {
            Ok(tasks) => tasks,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) => continue,
            Err(e) => {
                errors.push(format!("/proc/{pid}/task: {e}"));
                continue;
            }
        };
        let mut holds = false;
        for t in tasks.flatten() {
            let path = format!(
                "/proc/{pid}/task/{}/status",
                t.file_name().to_string_lossy()
            );
            match read_proc(&path) {
                Ok(None) => {}
                Ok(Some(status)) => match parse_status_ids(&status) {
                    Ok((u, g, groups)) => {
                        holds |= u.contains(&uid) || g.contains(&gid) || groups.contains(&gid);
                    }
                    Err(e) => errors.push(format!("{path}: {e}")),
                },
                Err(e) => errors.push(e),
            }
        }
        if holds {
            match Proc::of(pid, true) {
                Ok(Some(p)) => holders.push(p),
                // Ended since: gone, which is no holder.
                Ok(None) => {}
                Err(e) => errors.push(format!("holder {pid} cannot be named: {e}")),
            }
        }
    }
    (holders, errors)
}

/// A run's processes as seen before it was killed: its tree (PID and
/// start time) and the inode of its PID namespace.
struct RunOf {
    tree: Vec<(i32, u64)>,
    ns: u64,
}

impl RunOf {
    /// Whether `p` is of the run: one of its tree, in its PID namespace,
    /// or below a process that is.
    fn owns(&self, p: &Proc) -> bool {
        let mine = |q: &Proc| self.tree.contains(&(q.pid, q.start)) || q.pid_ns == Some(self.ns);
        mine(p) || p.ancestors.iter().any(mine)
    }

    /// The run's processes alive now: of its tree, or in its PID namespace
    /// or below a process that is. A process that cannot be read or parsed
    /// is in `errors` (reviews th-pt1me9, th-k5emud).
    fn alive(&self, errors: &mut Vec<String>) -> Vec<Proc> {
        let pids = std::fs::read_dir("/proc")
            .unwrap_or_else(|e| panic!("/proc: {e}"))
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
        let mut out = Vec::new();
        for pid in pids {
            match Proc::of(pid, true) {
                Ok(Some(p)) if self.owns(&p) => out.push(p),
                Ok(_) => {}
                Err(e) => errors.push(e),
            }
        }
        out
    }
}

/// A process of a run's tree: PID, start time and command name.
type TreeProc = (i32, u64, String);

/// The run's tree as it is now: those of its processes that are left, and
/// those that have ended holding none of `ids`, not yet reaped. A process
/// whose `stat` cannot be read or parsed is left, and the error is in
/// `errors`; only a start time read and different from the one recorded
/// is another process given the PID since (review th-k5emud).
fn tree_now(
    run: &RunOf,
    ids: (u32, u32),
    errors: &mut Vec<String>,
) -> (Vec<TreeProc>, Vec<TreeProc>) {
    let (mut left, mut unreaped) = (Vec::new(), Vec::new());
    for &(pid, start) in &run.tree {
        let parsed = match proc_file(pid, "stat") {
            Ok(Some(stat)) => parse_stat(&stat).map_err(|e| format!("/proc/{pid}/stat: {e}")),
            Ok(None) => continue,
            Err(e) => Err(e),
        };
        match parsed {
            Ok((now, _)) if now != start => continue,
            Ok(_) => {}
            Err(e) => {
                errors.push(e);
                left.push((pid, start, comm(pid)));
                continue;
            }
        }
        match ended_holding_none_of(pid, ids) {
            Ok(true) => unreaped.push((pid, start, comm(pid))),
            Ok(false) => left.push((pid, start, comm(pid))),
            Err(e) => {
                errors.push(e);
                left.push((pid, start, comm(pid)));
            }
        }
    }
    (left, unreaped)
}

/// The parsers that judge what is left of a run reject what they cannot
/// read whole: a stat or status that is short, empty or garbled is an
/// error, never an end nor another process (review th-k5emud).
#[test]
fn malformed_proc_files_are_errors_not_ends() {
    let ids = (165_530, 165_530);
    let zombie_stat =
        "4242 (playpen) Z 1226 4242 4242 0 -1 4195660 55 0 0 0 0 0 0 0 20 0 1 0 21227968 0 0";
    assert_eq!(parse_stat(zombie_stat), Ok((21_227_968, 'Z')));
    let spaced = "7 (a) b) c) S 1 7 7 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99 0 0";
    assert_eq!(parse_stat(spaced), Ok((99, 'S')));
    for stat in [
        "",
        "4242 (playpen) Z 1226 4242 4242 0 -1 4195660 55 0 0 0 0 0 0 0 20 0 1 0",
        "4242 (playpen) Z 1226 4242 4242 0 -1 4195660 55 0 0 0 0 0 0 0 20 0 1 0 x",
        "garbage",
        "4242 (playpen)",
        "4242 (playpen) ZZ 1226 4242 4242 0 -1 4195660 55 0 0 0 0 0 0 0 20 0 1 0 5",
    ] {
        assert!(parse_stat(stat).is_err(), "{stat:?}");
        let ended = ended_holding_none(Some(stat), || Ok(None), ids);
        assert!(ended.is_err(), "{stat:?}: {ended:?}");
    }
    let none = "Name:\tplaypen\nState:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t987 1000 \n";
    let run_group =
        "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t987 165530\n";
    let no_groups_line = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
    let empty_groups = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\n";
    let three_uids = "Uid:\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\n";
    let bad_gid = "Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\tx\t1000\t1000\nGroups:\t\n";
    let ended =
        |status: &str| ended_holding_none(Some(zombie_stat), || Ok(Some(status.to_owned())), ids);
    assert_eq!(ended(none), Ok(true));
    assert_eq!(ended(empty_groups), Ok(true));
    assert_eq!(ended(run_group), Ok(false));
    for status in [no_groups_line, three_uids, bad_gid, "", "garbage"] {
        assert!(parse_status_ids(status).is_err(), "{status:?}");
        assert!(ended(status).is_err(), "{status:?}");
    }
    // Live, or gone: no status is needed, and none is read.
    let live = "4242 (tail) S 1 4242 4242 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77 0 0";
    let unread = || -> Result<Option<String>, String> { Err("read".to_owned()) };
    assert_eq!(ended_holding_none(Some(live), unread, ids), Ok(false));
    assert_eq!(ended_holding_none(None, unread, ids), Ok(true));
    // Ended, then gone before its status was read.
    assert_eq!(
        ended_holding_none(Some(zombie_stat), || Ok(None), ids),
        Ok(true)
    );
}

/// After `run`'s launcher ended: no process of the run is left, and a
/// process running as its IDs (`ids`) is not of the run but below another
/// playpen launcher or a test process. Other test suites run at once
/// (bn-1dhv): another's run may take the freed slot and run as its IDs
/// before this reads `/proc`, and a test's fixture runs as slot 5's IDs
/// with no slot taken (`an_id_a_process_already_runs_as_is_not_given` and
/// its siblings), so it may start while this run has that slot and
/// outlive it. Each holder is named; one that ended before it could be
/// is reported and not failed on, as what is left of the run is judged by
/// its tree and PID namespace alone. `launcher` is this run's (PID, start
/// time, command name); `tail` is killed if anything of the run is left.
fn assert_nothing_of_the_run_left(
    run: &RunOf,
    ids: (u32, u32),
    launcher: &(i32, u64, String),
    tail: i32,
    said: &str,
) {
    // First what is quick to read, as a process of the run that outlived
    // the launcher may be about to end: the run's tree as seen before the
    // kill, and playpen's own reading of who runs as the IDs. Then the
    // holders, named, and every process in or below the run's namespace.
    // One that has ended and holds none of the run's IDs, not yet reaped,
    // is not left over (bn-2a0n): I, ended, waits for the user manager,
    // which adopted it when C was killed, to reap it.
    let mut unreadable = Vec::new();
    let (of_tree, unreaped) = tree_now(run, ids, &mut unreadable);
    let procs = playpen::slots::Processes::read().unwrap_or_else(|e| panic!("{e}"));
    let held = procs.runs_as(ids.0, ids.1);
    // A holder confirmed gone is no holder; one that could not be read or
    // named is an error (review th-k5emud).
    let holders = if held {
        let (holders, errors) = holders_of(ids);
        unreadable.extend(errors);
        holders
    } else {
        Vec::new()
    };
    let mut survivors = Vec::new();
    for p in run.alive(&mut unreadable) {
        match ended_holding_none_of(p.pid, ids) {
            Ok(true) => {}
            Ok(false) => survivors.push(p),
            Err(e) => {
                unreadable.push(e);
                survivors.push(p);
            }
        }
    }
    if !unreaped.is_empty() {
        eprintln!(
            "ended, holding none of {ids:?}, not yet reaped after the launcher ended: {unreaped:?}"
        );
    }
    if held && holders.is_empty() {
        // Not a leak by itself: the verdict on the run rests on its tree
        // and its namespace, read above; a holder of another run can end
        // between the two readings of /proc (review th-283aeq). A holder
        // that could not be read or named is in `unreadable`, which fails.
        eprintln!(
            "user ID {} held at the first scan, gone before it could be named",
            ids.0
        );
    } else if held {
        eprintln!(
            "user ID {} held after the launcher ended by {holders:?}",
            ids.0
        );
    }
    if !of_tree.is_empty() || !survivors.is_empty() || holders.iter().any(|h| run.owns(h)) {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(tail), nix::sys::signal::SIGKILL);
    }
    assert!(
        unreadable.is_empty(),
        "whether processes of the run are left cannot be read: {unreadable:?} (tree left {of_tree:?}, tail was {tail}): {said}"
    );
    assert!(
        of_tree.is_empty(),
        "processes of the run's tree (PID, start, command) outlived its launcher: {of_tree:?} (tail was {tail}): {said}"
    );
    assert!(
        survivors.is_empty(),
        "processes of the run outlived its launcher: {survivors:?} (tail was {tail}): {said}"
    );
    let test = comm(i32::try_from(std::process::id()).unwrap_or(0));
    for h in &holders {
        assert!(
            !run.owns(h),
            "a process of the run still ran as {ids:?} after the launcher ended: {h:?} (tail was {tail}): {said}"
        );
        assert!(
            h.ancestors.iter().any(|a| a.comm == test
                || a.comm == launcher.2 && (a.pid, a.start) != (launcher.0, launcher.1)),
            "a process below no other playpen launcher and no test ran as {ids:?} after the launcher ended: {h:?}: {said}"
        );
    }
}

/// A run's IDs are freed only once no process runs as them, also when C is
/// killed and the run's PID namespace is still being emptied (bn-33em).
/// The launcher frees the slot without reading `/proc` once it has seen I
/// end on its pidfd. The command leaves a process holding 1 GiB, which
/// takes tens of milliseconds to die after SIGKILL: a launcher that freed
/// the slot without waiting for I would exit while that process still runs
/// as the run's IDs.
#[test]
fn a_runs_ids_are_freed_only_once_its_processes_are_gone() {
    require_native!();
    let cache = grant_dir("slot-dying");
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--without-limits",
            "--",
        ])
        .args([
            "sh",
            "-c",
            "exec 2>/dev/null; { head -c 1024M /dev/zero; sleep 300; } | tail -n 1",
        ])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let p = i32::try_from(child.id()).unwrap_or_else(|e| panic!("{e}"));
    // Until `tail` holds the whole GiB.
    let rss = |pid: i32| -> u64 {
        std::fs::read_to_string(format!("/proc/{pid}/status"))
            .unwrap_or_default()
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or(0)
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let (tree, tail) = loop {
        let tree = run_tree(p);
        let tail = tree
            .iter()
            .find(|r| comm(r.pid) == "tail" && rss(r.pid) >= 1024 * 1024)
            .map(|r| r.pid);
        if let Some(tail) = tail {
            break (tree, tail);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("tail never held 1 GiB: {tree:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let ids = real_ids(&tail.to_string());
    assert!(slot_of(ids.0, ids.1).is_some(), "{ids:?}");
    // The run's PID namespace, held open so that its number is not given
    // to another namespace while this test looks for its processes.
    let run_ns = std::fs::File::open(format!("/proc/{tail}/ns/pid"))
        .unwrap_or_else(|e| panic!("the run's PID namespace: {e}"));
    let run = RunOf {
        tree: tree.iter().map(|r| (r.pid, r.start)).collect(),
        ns: run_ns
            .metadata()
            .map_or_else(|e| panic!("{e}"), |m| m.ino()),
    };
    let launcher = (p, tree[0].start, comm(p));
    let c = tree
        .iter()
        .find(|r| r.depth == 1 && run_tree(r.pid).len() > 1)
        .unwrap_or_else(|| panic!("no C in {tree:?}"));
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(c.pid), nix::sys::signal::SIGKILL)
        .unwrap_or_else(|e| panic!("cannot kill C: {e}"));
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    // At once, before anything else: the slot is free by now, and nothing
    // of the run is left.
    let said = text(&out.stderr);
    assert_nothing_of_the_run_left(&run, ids, &launcher, tail, &said);
    drop(run_ns);
    assert!(!said.contains("stays out of use"), "{said}");
    released(&run_user(), ids.0, p.unsigned_abs(), &runs_of(&cache))
        .unwrap_or_else(|e| panic!("{e}\n{said}"));
    let _ = std::fs::remove_dir_all(&cache);
}

#[test]
fn native_run_ends_when_its_setup_process_is_killed_even_with_sigchld_ignored() {
    require_native!();
    let (child, tree) = run_with_daemon_from(true);
    let c = tree
        .iter()
        .find(|r| r.depth == 1 && run_tree(r.pid).len() > 1)
        .unwrap_or_else(|| panic!("no C in {tree:?}"));
    nix::sys::signal::kill(nix::unistd::Pid::from_raw(c.pid), nix::sys::signal::SIGKILL)
        .unwrap_or_else(|e| panic!("cannot kill C: {e}"));
    let rest: Vec<RunProc> = tree.iter().filter(|r| r.depth >= 1).copied().collect();
    let left = alive_after(&rest, std::time::Duration::from_secs(1));
    for (r, _) in &left {
        let _ =
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(r.pid), nix::sys::signal::SIGKILL);
    }
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        left.is_empty(),
        "alive a second after C was killed, SIGCHLD ignored: {left:?}"
    );
    let said = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{said}");
    // The launch sweep could wait for its subprocess too.
    assert!(!said.contains("stopped removing"), "{said}");
}

#[test]
fn native_run_stays_stopped_not_killed_while_its_launcher_is_stopped() {
    require_native!();
    let child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--",
            "sleep",
            "2",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let p = i32::try_from(child.id()).unwrap_or_else(|e| panic!("{e}"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let tree = loop {
        let tree = run_tree(p);
        if tree.iter().any(|r| comm(r.pid) == "sleep") {
            break tree;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the run never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let pid = nix::unistd::Pid::from_raw(p);
    nix::sys::signal::kill(pid, nix::sys::signal::SIGSTOP).unwrap_or_else(|e| panic!("{e}"));
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let gone: Vec<&RunProc> = tree
        .iter()
        .filter(|r| start_time(r.pid) != Some(r.start))
        .collect();
    nix::sys::signal::kill(pid, nix::sys::signal::SIGCONT).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        gone.is_empty(),
        "ended while the launcher was stopped: {gone:?}"
    );
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let report = json_after(&text(&out.stdout));
    assert_eq!(report["exit_code"], 0, "{report}");
}

#[test]
fn native_report_names_the_kernel_hold_and_keeps_the_command_status() {
    require_native!();
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--json", "--"])
        .args(["sh", "-c", "kill -TERM $$"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let report = json_after(&text(&out.stdout));
    assert_eq!(report["launcher_death"], "pidfd_autokill", "{report}");
    assert_eq!(report["signal"], 15, "{report}");
    assert!(report["exit_code"].is_null(), "{report}");
    // The default profile has no hold to name.
    let out = Command::new(bin())
        .args(["run", "--no-network", "--json", "--", "true"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let report = json_after(&text(&out.stdout));
    assert!(report.get("launcher_death").is_none(), "{report}");
}

/// How a native command reaches the playpen at `path` (bn-23ce): the
/// arguments that bring it into the private root, and the path the command
/// runs it by. The root has no playpen of its own. One it shows already,
/// installed under `/usr` as the README says, runs at its canonical path
/// with no grant: playpen refuses a `--ro` there. Any other is granted
/// read-only and runs at `path`. The rule is the one `playpen doctor`'s
/// filter probe uses.
fn reach_playpen(path: &str) -> (Vec<String>, String) {
    if playpen::grants::shown_by_root(Path::new(path)) {
        let at = std::fs::canonicalize(path).unwrap_or_else(|e| panic!("canonicalize {path}: {e}"));
        (Vec::new(), at.display().to_string())
    } else {
        (vec!["--ro".to_owned(), path.to_owned()], path.to_owned())
    }
}

/// The device and inode of the file at `path`, as `stat -L -c %d:%i` says.
fn file_id(path: &str) -> String {
    let m = std::fs::metadata(path).unwrap_or_else(|e| panic!("stat {path}: {e}"));
    format!("{}:{}", m.dev(), m.ino())
}

/// The SHA-256 of the file at `path`, in hex, as `sha256sum` prints it.
/// The tests that run playpen inside a native run compare the bytes the
/// command runs with the playpen under test: in a group-only install the
/// command runs the run's copy of it, another file (bn-2y72).
fn file_digest(path: &str) -> String {
    use sha2::Digest as _;
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    sha2::Sha256::digest(&bytes)
        .iter()
        .fold(String::new(), |mut hex, b| {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// A playpen the private root shows is run at its own path, with no grant;
/// one in the build directory is granted read-only (bn-23ce). A file under
/// `/usr` stands in for an installed playpen: no root, no copy under `/usr`
/// here. A link to it outside `/usr` runs by the canonical path.
#[test]
fn a_playpen_the_root_shows_is_reached_without_a_grant() {
    let shown = "/usr/bin/env";
    let (args, at) = reach_playpen(shown);
    assert!(args.is_empty(), "{shown}: {args:?}");
    assert!(at.starts_with("/usr/"), "{shown}: runs at {at}");
    assert_eq!(
        file_id(&at),
        file_id(shown),
        "{shown}: {at} is another file"
    );
    let dir = Scratch::new("reach-link", 0o755);
    let link = dir.0.join("playpen");
    std::os::unix::fs::symlink(shown, &link).unwrap_or_else(|e| panic!("{e}"));
    let link = link.display().to_string();
    let (args, at) = reach_playpen(&link);
    assert!(args.is_empty(), "{link}: {args:?}");
    assert!(at.starts_with("/usr/"), "{link}: runs at {at}");
    let built = env!("CARGO_BIN_EXE_playpen");
    let (args, at) = reach_playpen(built);
    assert_eq!(args, ["--ro", built], "{built}");
    assert_eq!(at, built);
}

/// The answers of `playpen probe syscalls` run under `profile`, by check.
fn syscall_answers(profile: &str) -> std::collections::BTreeMap<String, String> {
    // The probe is playpen itself; the default profile shows the host's.
    let (grant, probe) = if profile == "native" {
        reach_playpen(bin())
    } else {
        (Vec::new(), bin().to_owned())
    };
    let mut args = vec!["--no-network"];
    args.extend(grant.iter().map(String::as_str));
    // The command says what file it runs, by its bytes, then runs it.
    let script = "echo \"probe=$(sha256sum < \"$1\" | cut -d' ' -f1)\" >&2; exec \"$@\"";
    args.extend(["--", "sh", "-c", script, "sh", &probe, "probe", "syscalls"]);
    let out = run(profile, &args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{profile}: {}",
        text(&out.stderr)
    );
    assert_eq!(
        line_of(&text(&out.stderr), "probe="),
        file_digest(bin()),
        "{profile}: the probe is not the playpen under test"
    );
    text(&out.stdout)
        .lines()
        .map(|l| {
            let v: serde_json::Value =
                serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}"));
            let answer = v["errno"]
                .as_str()
                .or_else(|| v["seccomp"].as_str())
                .unwrap_or("ok")
                .to_owned();
            (v["check"].as_str().unwrap_or_default().to_owned(), answer)
        })
        .collect()
}

/// Under the native profile every process of the command runs under the
/// baseline filter (bn-7vr): each refused call gives its documented error,
/// `clone3` gives ENOSYS while threads still start, and sockets follow the
/// family allowlist, a family number with high bits set included. Under
/// the default profile, with no filter, each of these succeeds or fails
/// with the kernel's own, different, answer.
#[test]
fn native_runs_the_command_under_the_system_call_filter() {
    require_native!();
    let native = syscall_answers("native");
    let expected = [
        ("status", "2"),
        ("unshare_user", "EPERM"),
        ("userns_then_mount", "EPERM"),
        ("clone_newuser", "EPERM"),
        ("ptrace_traceme", "EPERM"),
        ("keyctl", "EPERM"),
        ("bpf", "EPERM"),
        ("io_uring_setup", "EPERM"),
        ("clone3", "ENOSYS"),
        ("x32_getpid", "ENOSYS"),
        ("ioctl_tiocsti", "EPERM"),
        ("thread", "ok"),
        ("socket_unix", "ok"),
        ("socket_inet", "ok"),
        ("socket_inet6", "ok"),
        ("socket_netlink_route", "ok"),
        ("socket_netlink_audit", "EAFNOSUPPORT"),
        ("socket_packet", "EAFNOSUPPORT"),
        ("socket_alg", "EAFNOSUPPORT"),
        ("socket_vsock", "EAFNOSUPPORT"),
        ("socket_vsock_high_bits", "EAFNOSUPPORT"),
        ("socketpair_unix", "ok"),
        ("socketpair_inet", "EAFNOSUPPORT"),
    ];
    let want: std::collections::BTreeMap<String, String> = expected
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    assert_eq!(native, want, "native");

    let default = syscall_answers("default");
    assert_eq!(
        default.get("status").map(String::as_str),
        Some("0"),
        "{default:?}"
    );
    // What the filter refuses, the default profile does differently. Not
    // compared: a mount in a namespace of its own, which the default
    // profile refuses too, and the x32 call, which a kernel without x32
    // answers ENOSYS as the filter does.
    for (check, filtered) in expected {
        if matches!(check, "status" | "userns_then_mount" | "x32_getpid") || filtered == "ok" {
            continue;
        }
        assert_ne!(
            default.get(check).map(String::as_str),
            Some(filtered),
            "{check}: the default profile gives the filter's answer: {default:?}"
        );
    }
    // Normally allowed, and allowed there. Where the AppArmor profile
    // `playpen` stacks `playpen//command` on the command (Ubuntu, bn-23ep),
    // AppArmor refuses it a user namespace: EACCES, not the filter's EPERM.
    let stacked = default_command_is_stacked();
    for check in [
        "unshare_user",
        "clone_newuser",
        "ptrace_traceme",
        "keyctl",
        "thread",
    ] {
        let want = if stacked && matches!(check, "unshare_user" | "clone_newuser") {
            "EACCES"
        } else {
            "ok"
        };
        assert_eq!(
            default.get(check).map(String::as_str),
            Some(want),
            "{check} (command stacked with playpen//command: {stacked}): {default:?}"
        );
    }
}

/// Whether a default-profile command runs with the `AppArmor` profile
/// `playpen//command` in its label, as it does under the shipped profile.
fn default_command_is_stacked() -> bool {
    let out = run(
        "default",
        &[
            "--no-network",
            "--",
            "sh",
            "-c",
            "cat /proc/self/attr/current || true",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
        .trim()
        .split(" (")
        .next()
        .is_some_and(|l| l.split("//&").any(|c| c == "playpen//command"))
}

/// A Unix listener of the test's that counts the connections it accepted.
struct Counted {
    listener: std::os::unix::net::UnixListener,
    accepted: usize,
}

impl Counted {
    fn new(listener: std::os::unix::net::UnixListener) -> Self {
        listener
            .set_nonblocking(true)
            .unwrap_or_else(|e| panic!("{e}"));
        Self {
            listener,
            accepted: 0,
        }
    }

    /// Every connection accepted so far, the queued ones taken now.
    fn accepted(&mut self) -> usize {
        while self.listener.accept().is_ok() {
            self.accepted += 1;
        }
        self.accepted
    }
}

/// A listener on the abstract name `name` in the network namespace of
/// process `pid`, made by a child of the test that joins that process's
/// user and network namespaces and passes the socket back: it belongs to
/// that namespace but to no Landlock domain. The child connects to it once
/// before passing it, the control that a process outside the command's
/// domain reaches it there.
fn abstract_listener_in_netns_of(pid: i32, name: &str) -> std::io::Result<Counted> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _};
    use std::os::unix::process::CommandExt as _;
    let user = std::fs::File::open(format!("/proc/{pid}/ns/user"))?;
    let net = std::fs::File::open(format!("/proc/{pid}/ns/net"))?;
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    // SAFETY: sockaddr_un is plain data; all zeroes is a valid value.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).map_err(std::io::Error::other)?;
    // sun_path[0] stays 0: the abstract namespace.
    for (d, s) in addr.sun_path[1..].iter_mut().zip(name.bytes()) {
        *d = s.cast_signed();
    }
    let len = u32::try_from(std::mem::size_of::<libc::sa_family_t>() + 1 + name.len())
        .map_err(std::io::Error::other)?;
    let (user_fd, net_fd, to) = (user.as_raw_fd(), net.as_raw_fd(), theirs.as_raw_fd());
    let mut cmd = Command::new("/usr/bin/true");
    // SAFETY: only system calls on prepared data run between fork and exec;
    // nothing allocates.
    unsafe {
        cmd.pre_exec(move || {
            let check = |rc: libc::c_int| {
                if rc < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(rc)
                }
            };
            check(libc::setns(user_fd, libc::CLONE_NEWUSER))?;
            check(libc::setns(net_fd, libc::CLONE_NEWNET))?;
            let s = check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0))?;
            let sa = (&raw const addr).cast::<libc::sockaddr>();
            check(libc::bind(s, sa, len))?;
            check(libc::listen(s, 8))?;
            let c = check(libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0))?;
            check(libc::connect(c, sa, len))?;
            // Pass `s` over `to` (SCM_RIGHTS).
            let mut buf = [0u64; 8];
            let mut byte = [0u8; 1];
            let mut iov = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &raw mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = buf.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
            let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(4) as usize;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>(), s);
            check(i32::try_from(libc::sendmsg(to, &raw const msg, 0)).unwrap_or(-1))?;
            Ok(())
        });
    }
    let status = cmd.status()?;
    drop((user, net, theirs));
    if !status.success() {
        return Err(std::io::Error::other(format!("the child: {status}")));
    }
    let mut buf = [0u64; 8];
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: msghdr is plain data; the pointers set below outlive the call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = buf.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&buf);
    // SAFETY: as above; `ours` is an open socket.
    let n = unsafe { libc::recvmsg(ours.as_raw_fd(), &raw mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n < 1 {
        return Err(std::io::Error::other(
            "no listener came back from the child",
        ));
    }
    // SAFETY: the kernel filled the control buffer of `msg`.
    let fd = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        if cmsg.is_null() || (*cmsg).cmsg_type != libc::SCM_RIGHTS {
            return Err(std::io::Error::other("no descriptor came back"));
        }
        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<libc::c_int>())
    };
    // SAFETY: the descriptor was just received and nothing else owns it.
    let listener = unsafe { std::os::unix::net::UnixListener::from_raw_fd(fd) };
    Ok(Counted::new(listener))
}

/// What `probe unix` said of each endpoint: `None` when it connected,
/// else its error.
fn unix_probe_results(stdout: &str) -> std::collections::BTreeMap<String, Option<String>> {
    stdout
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| {
            let v: serde_json::Value =
                serde_json::from_str(l).unwrap_or_else(|e| panic!("{l}: {e}"));
            let path = v["path"].as_str().unwrap_or_default().to_owned();
            let error = (v["connected"] != true).then(|| v["error"].to_string());
            (path, error)
        })
        .collect()
}

/// The host's own Unix sockets a command must not reach: its listening
/// abstract sockets (an X server's, say), as /proc/net/unix lists them
/// (flags 00010000 is a listening socket), the sockets in
/// `XDG_RUNTIME_DIR` and the system bus.
fn host_unix_endpoints() -> Vec<String> {
    use std::os::unix::fs::FileTypeExt as _;
    let real_abstract = std::fs::read_to_string("/proc/net/unix")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 8 && f[3] == "00010000" && f[7].starts_with('@')).then(|| f[7].to_owned())
        })
        // Not this test's own, nor a parallel test's.
        .filter(|n| !n.starts_with("@playpen-") && n.bytes().all(|b| b.is_ascii_graphic()))
        .collect::<std::collections::BTreeSet<String>>();
    // And by path; tried from inside, never written to.
    real_abstract
        .into_iter()
        .chain(
            std::env::var_os("XDG_RUNTIME_DIR")
                .and_then(|d| std::fs::read_dir(d).ok())
                .into_iter()
                .flatten()
                .flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_socket()))
                .map(|e| e.path().display().to_string()),
        )
        .chain(
            std::iter::once("/run/dbus/system_bus_socket")
                .filter(|p| Path::new(p).exists())
                .map(str::to_owned),
        )
        .collect()
}

/// The command of the run `guard` holds: the shell in its tree.
fn wait_for_shell(guard: &mut common::Guard) -> i32 {
    let launcher = i32::try_from(guard.id()).unwrap_or_else(|e| panic!("{e}"));
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(r) = run_tree(launcher).iter().find(|r| comm(r.pid) == "sh") {
            return r.pid;
        }
        if Instant::now() >= deadline || guard.try_wait().ok().flatten().is_some() {
            let out = guard.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
            panic!(
                "the command never started: {}{}",
                text(&out.stdout),
                text(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A host listener at `p` (`@NAME` for the abstract namespace), any user
/// allowed by its mode, shown to accept a connection (the control).
fn host_listener(p: &str) -> Counted {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
    let addr = p.strip_prefix('@').map_or_else(
        || SocketAddr::from_pathname(p),
        |n| SocketAddr::from_abstract_name(n.as_bytes()),
    );
    let addr = addr.unwrap_or_else(|e| panic!("{p}: {e}"));
    let mut l =
        Counted::new(UnixListener::bind_addr(&addr).unwrap_or_else(|e| panic!("bind {p}: {e}")));
    if !p.starts_with('@') {
        // Only Landlock or the root keeps the command out, not the mode.
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    UnixStream::connect_addr(&addr).unwrap_or_else(|e| panic!("control {p}: {e}"));
    assert_eq!(l.accepted(), 1, "the control of {p} was not accepted");
    l
}

/// Why `probe unix` did not connect to `t`, or that it did.
fn refusal(results: &std::collections::BTreeMap<String, Option<String>>, t: &str) -> String {
    match results.get(t) {
        Some(Some(e)) => e.clone(),
        Some(None) => format!("{t} CONNECTED"),
        None => format!("{t} not tried"),
    }
}

/// NET-03 under the native profile (bn-17q): the command cannot connect to
/// a Unix socket of the host, while one it makes itself works.
///
/// Each host listener counts what it accepts, and each is shown reachable
/// first (the control). From inside, with `--no-network`:
/// - a pathname socket outside every grant is not in the root (`ENOENT`);
/// - a pathname socket in a `--ro` grant, mode 777, is there and a socket,
///   and Landlock refuses the connection (`EACCES`, `RESOLVE_UNIX` is not
///   granted on grants): a missing path alone does not pass this case;
/// - an abstract socket of the host's network namespace does not exist in
///   the sandbox's (`ECONNREFUSED`);
/// - an abstract socket in the sandbox's own network namespace, made by a
///   process outside the command's Landlock domain, is refused by
///   Landlock's abstract-socket scope (`EPERM`);
/// - the host's own listening abstract sockets (an X server's, say) and
///   its sockets in `XDG_RUNTIME_DIR` (the session bus and the like) do not
///   connect. Nothing is sent to them.
///
/// The twin: the command's own pathname socket in its `/tmp` and its own
/// abstract socket connect. After the run no listener of the test has
/// accepted anything past its control.
#[test]
fn native_cannot_connect_to_host_unix_sockets_and_connects_to_its_own() {
    require_native!();
    let grant = Scratch::new("unix-grant", 0o755);
    let hidden = Scratch::new("unix-hidden", 0o755);
    let in_grant = grant.0.join("in-grant.sock").display().to_string();
    let outside = hidden.0.join("outside.sock").display().to_string();
    let at_host = format!("@{}", unique("abstract-host"));
    let mut listeners: Vec<(String, Counted)> = [&in_grant, &outside, &at_host]
        .into_iter()
        .map(|p| (p.clone(), host_listener(p)))
        .collect();
    let real = host_unix_endpoints();
    let at_netns = format!("@{}", unique("abstract-netns"));
    let own_name = format!("@{}", unique("abstract-own"));
    let own_path = "/tmp/own.sock".to_owned();
    let mut tries = vec![
        in_grant.clone(),
        outside.clone(),
        at_host.clone(),
        at_netns.clone(),
        own_path.clone(),
        own_name.clone(),
    ];
    tries.extend(real.iter().cloned());
    // The command waits for the test's go, says what it sees of the two
    // pathname sockets, then tries every endpoint.
    let script = "i=0; while [ ! -e \"$1/ready\" ]; do i=$((i+1)); [ $i -gt 1200 ] && exit 3; sleep 0.05; done\n\
        if [ -S \"$2\" ]; then echo in_grant=socket >&2; else echo in_grant=absent >&2; fi\n\
        if [ -e \"$3\" ]; then echo outside=present >&2; else echo outside=absent >&2; fi\n\
        echo \"probe=$(sha256sum < \"$4\" | cut -d' ' -f1)\" >&2\n\
        shift 3; exec \"$@\"";
    let (reach, probe) = reach_playpen(bin());
    let mut cmd = Command::new(bin());
    cmd.args(["run", "--profile", "native", "--no-network", "--ro"])
        .arg(&grant.0)
        .args(&reach)
        .args(["--", "sh", "-c", script, "sh"])
        .arg(&grant.0)
        .args([&in_grant, &outside])
        .args([
            &probe, "probe", "unix", "--listen", &own_path, "--listen", &own_name,
        ]);
    for t in &tries {
        cmd.args(["--try", t]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = common::Guard::spawn(&mut cmd).unwrap_or_else(|e| panic!("{e}"));
    let sh = wait_for_shell(&mut guard);
    let netns_abstract = abstract_listener_in_netns_of(sh, &at_netns[1..])
        .unwrap_or_else(|e| panic!("cannot listen in the sandbox's network namespace: {e}"));
    listeners.push((at_netns.clone(), netns_abstract));
    for (p, l) in &mut listeners {
        assert_eq!(l.accepted(), 1, "the control of {p}");
    }
    std::fs::write(grant.0.join("ready"), "").unwrap_or_else(|e| panic!("{e}"));
    let out = guard.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    let results = unix_probe_results(&stdout);
    // What each endpoint answered, for the log.
    eprintln!("{stdout}");
    // The twin: the command's own sockets work.
    for own in [&own_path, &own_name] {
        assert_eq!(results.get(own), Some(&None), "own {own}: {stdout}{stderr}");
    }
    // In the grant the socket is there; outside every grant it is not.
    assert_eq!(line_of(&stderr, "in_grant="), "socket", "{stderr}");
    assert_eq!(line_of(&stderr, "outside="), "absent", "{stderr}");
    // The probe the command ran is the playpen under test.
    assert_eq!(line_of(&stderr, "probe="), file_digest(bin()), "{stderr}");
    for (t, errno, why) in [
        // Visible, refused by Landlock's RESOLVE_UNIX.
        (&in_grant, "EACCES", "in a --ro grant"),
        // Not in the root.
        (&outside, "ENOENT", "outside the grants"),
        // The host's abstract namespace is not the sandbox's.
        (&at_host, "ECONNREFUSED", "host abstract"),
        // In the sandbox's namespace, outside the domain: Landlock's scope.
        (&at_netns, "EPERM", "abstract outside the domain"),
    ] {
        let e = refusal(&results, t);
        assert!(e.contains(errno), "{why}: {e}\n{stdout}{stderr}");
    }
    for r in &real {
        assert!(
            matches!(results.get(r), Some(Some(_))),
            "a host socket {r}: {}\n{stdout}{stderr}",
            refusal(&results, r)
        );
    }
    // And from outside: no listener accepted anything past its control.
    for (p, l) in &mut listeners {
        assert_eq!(
            l.accepted(),
            1,
            "{p} accepted a connection from the command"
        );
    }
}

/// One native run of `script` with `PLAYPEN_TEST_OPEN_DIR=on`, a granted
/// directory and a workspace copy: its standard output and error.
fn open_dir_run(grant: &Path, workspace: &Path, script: &str) -> (String, String) {
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--ro"])
        .arg(grant)
        .arg("--workspace-copy")
        .arg(workspace)
        .args(["--", "sh", "-c", script, "sh"])
        .arg(grant)
        .env("PLAYPEN_TEST_OPEN_DIR", "on")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    (text(&out.stdout), stderr)
}

/// Under the native profile Landlock refuses what no rule grants, whatever
/// the mounts and modes would allow (bn-cwk): a directory outside every
/// rule (`/open`, a test hook), mode 777 on the root's read-write tmpfs,
/// so the mode and the mount would let the command write there, refuses
/// the write with EACCES; and `/` cannot be listed. The command's own
/// trees take writes, a granted toolchain does not, a binary it built in
/// `/tmp` runs, and `/dev/shm` holds shared memory.
#[test]
fn native_landlock_refuses_what_no_rule_grants() {
    require_native!();
    let grant = Scratch::new("ll-grant", 0o755);
    let workspace = Scratch::new("ll-ws", 0o755);
    std::fs::write(workspace.0.join("src"), "x").unwrap_or_else(|e| panic!("{e}"));
    let script = "set +e\n\
        touch /open/f 2>/dev/null; echo open=$?\n\
        ls / >/dev/null 2>&1; echo list_root=$?\n\
        for d in \"$HOME\" /tmp /var/tmp \"$PWD\"; do touch \"$d/w\" || echo own_failed=$d; done\n\
        touch \"$1/w\" 2>/dev/null; echo grant=$?\n\
        cp /usr/bin/true /tmp/true && /tmp/true; echo exec_tmp=$?\n\
        cat /etc/passwd >/dev/null; echo etc=$?\n\
        echo x >/dev/null; echo dev=$?\n\
        echo s >/dev/shm/x && cat /dev/shm/x >/dev/null && rm /dev/shm/x; echo shm=$?\n\
        echo \"open_mode=$(stat -c %a /open)\"\n\
        awk '$5 == \"/\" { split($6, o, \",\"); print \"root_mount=\" o[1] }' /proc/self/mountinfo\n\
        python3 -I -c 'import os\ntry:\n os.open(\"/open/f\", os.O_CREAT|os.O_WRONLY)\n print(\"open_errno=0\")\nexcept OSError as e:\n print(\"open_errno=%d\" % e.errno)'\n";
    let (guarded, stderr) = open_dir_run(&grant.0, &workspace.0, script);
    for want in [
        "open=1",
        "list_root=2",
        "grant=1",
        "exec_tmp=0",
        "etc=0",
        "dev=0",
        // POSIX shared memory's tmpfs: create, read, unlink (cr-1lm7fj).
        "shm=0",
        // The control: the mode and the mount would allow the write.
        "open_mode=777",
        "root_mount=rw",
        // EACCES: Landlock's answer, where the mode and mount allow it.
        "open_errno=13",
    ] {
        assert!(
            guarded.lines().any(|l| l == want),
            "guarded: {want}: {guarded}{stderr}"
        );
    }
    assert!(
        !guarded.contains("own_failed"),
        "guarded: {guarded}{stderr}"
    );
}

/// The hook takes only `on` (review cr-1lm7fj removed a value that turned
/// the file rules off: it is refused like any other).
#[test]
fn native_refuses_an_unknown_open_dir_hook_value() {
    require_native!();
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--", "true"])
        .env("PLAYPEN_TEST_OPEN_DIR", "unguarded")
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    assert_ne!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr).contains("PLAYPEN_TEST_OPEN_DIR takes only on"),
        "{}",
        text(&out.stderr)
    );
}

/// The tests' `/open` hook is part of the plan (review bn-1gw F3): it
/// changes the private root, so a plan made without it refuses a run with
/// it, a plan made with it refuses a run without it, and a run pinned to
/// the plan it was made under starts and has `/open`.
#[test]
fn the_open_dir_hook_is_bound_by_the_plan() {
    require_native!();
    let cmd = ["--no-network", "--", "test", "-d", "/open"];
    let with = |c: &mut Command, on: bool| {
        if on {
            c.env("PLAYPEN_TEST_OPEN_DIR", "on");
        } else {
            c.env_remove("PLAYPEN_TEST_OPEN_DIR");
        }
    };
    let plan = |on: bool| {
        let mut c = Command::new(bin());
        c.args(["plan", "--format", "json", "--profile", "native"])
            .args(cmd);
        with(&mut c, on);
        let out = c.stdin(Stdio::null()).output().expect("plan");
        assert!(out.status.success(), "{}", text(&out.stderr));
        serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("plan JSON")
    };
    let pinned = |digest: &str, on: bool| {
        let mut c = Command::new(bin());
        c.args(["run", "--profile", "native", "--expect-plan", digest])
            .args(cmd);
        with(&mut c, on);
        c.stdin(Stdio::null()).output().expect("run")
    };
    let (without, hooked) = (plan(false), plan(true));
    assert_eq!(hooked["plan"]["native"]["test_open_dir"], true, "{hooked}");
    assert!(
        without["plan"]["native"].get("test_open_dir").is_none(),
        "{without}"
    );
    let digest = |p: &serde_json::Value| p["digest"].as_str().expect("digest").to_owned();
    for (planned, on) in [(&without, true), (&hooked, false)] {
        let out = pinned(&digest(planned), on);
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "hook {on}: {stderr}");
        assert!(stderr.contains("differs from current scope"), "{stderr}");
    }
    for (planned, on) in [(&without, false), (&hooked, true)] {
        let out = pinned(&digest(planned), on);
        // `test -d /open`: 0 with the hook, 1 without.
        assert_eq!(
            out.status.code(),
            Some(i32::from(!on)),
            "hook {on}: {}",
            text(&out.stderr)
        );
    }
}

/// One native run with `--json` and `limits`: the exit code, the command's
/// stdout before the report, the report, and stderr.
fn limited_run(
    limits: &[&str],
    command: &[&str],
) -> (Option<i32>, String, serde_json::Value, String) {
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--json"])
        .args(limits)
        .arg("--")
        .args(command)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stdout = text(&out.stdout);
    let before = stdout
        .find("{\n")
        .map_or(stdout.as_str(), |i| &stdout[..i])
        .to_owned();
    (
        out.status.code(),
        before,
        json_after(&stdout),
        text(&out.stderr),
    )
}

/// Under the native profile the command's processes share a memory
/// ceiling in a cgroup the user manager delegates (bn-3pl): past 256 MiB a
/// command touching 1 GiB is killed and the report says it ran out of
/// memory; under 2 GiB the same command finishes.
#[test]
fn native_memory_ceiling_kills_an_overrun_and_says_so() {
    require_native!();
    let touch = [
        "python3",
        "-I",
        "-c",
        "b = bytearray(1 << 30); print('touched')",
    ];
    let (code, stdout, report, stderr) = limited_run(&["--memory-max", "256M"], &touch);
    assert_eq!(code, Some(128 + 9), "{stdout}{report}{stderr}");
    // With --json the command's stdout goes to stderr.
    assert!(!stderr.lines().any(|l| l == "touched"), "{stdout}{stderr}");
    let r = &report["resources"];
    assert_eq!(r["memory_max"], 256u64 << 20, "{report}");
    assert_eq!(
        report["native"]["limits_reached"],
        serde_json::json!(["memory"]),
        "{report}"
    );
    assert!(r["oom_kills"].as_u64().is_some_and(|n| n >= 1), "{report}");
    assert!(
        r["ceiling_ooms"].as_u64().is_some_and(|n| n >= 1),
        "{report}"
    );
    assert!(
        stderr.contains("the command ran out of memory: it reached its ceiling of 256M"),
        "{stderr}"
    );
    for c in ["memory", "pids"] {
        assert!(
            r["controllers"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == c)),
            "{report}"
        );
    }

    let (code, stdout, report, stderr) = limited_run(&["--memory-max", "2G"], &touch);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stderr.lines().any(|l| l == "touched"), "{stdout}{stderr}");
    assert_eq!(report["resources"]["oom_kills"], 0, "{report}");
    assert_eq!(
        report["native"]["limits_reached"],
        serde_json::json!([]),
        "{report}"
    );
    assert!(!stderr.contains("ran out of memory"), "{stderr}");
}

/// The task ceiling: with 16, the run's group holds at most 16 tasks and
/// refuses the next; with the default, 30 more start.
#[test]
fn native_task_ceiling_refuses_tasks_past_it() {
    require_native!();
    let spawn = [
        "sh",
        "-c",
        "n=0; while [ $n -lt 30 ]; do sleep 5 & n=$((n+1)); done 2>/dev/null; kill $(jobs -p) 2>/dev/null; wait",
    ];
    let (code, _, report, stderr) = limited_run(&["--tasks-max", "16"], &spawn);
    assert!(code.is_some(), "{stderr}");
    let r = &report["resources"];
    assert_eq!(r["tasks_max"], 16, "{report}");
    assert_eq!(r["tasks_peak"], 16, "{report}");
    assert!(
        r["tasks_refused"].as_u64().is_some_and(|n| n >= 1),
        "{report}"
    );
    assert_eq!(
        report["native"]["limits_reached"],
        serde_json::json!(["tasks"]),
        "{report}"
    );

    let (_, _, report, stderr) = limited_run(&[], &spawn);
    let r = &report["resources"];
    assert_eq!(r["tasks_max"], 4096, "{stderr}");
    assert!(r["tasks_peak"].as_u64().is_some_and(|n| n > 30), "{report}");
    assert_eq!(r["tasks_refused"], 0, "{report}");
    assert_eq!(
        report["native"]["limits_reached"],
        serde_json::json!([]),
        "{report}"
    );
}

/// During a run the run's group holds the requested ceilings, with no
/// swap; playpen itself is in a sibling group outside them; after the run
/// no group or scope of it is left.
#[test]
fn native_limits_are_set_in_the_run_group_and_gone_after() {
    use std::io::BufRead as _;
    require_native!();
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--memory-max",
            "300M",
            "--tasks-max",
            "77",
            "--",
            "sh",
            "-c",
            "echo ready; read x; true",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let mut line = String::new();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("stdout")));
    out.read_line(&mut line).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(line, "ready\n");
    let own = std::fs::read_to_string(format!("/proc/{}/cgroup", child.id())).unwrap_or_default();
    let sup = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or_default()
        .to_owned();
    let scope = Path::new("/sys/fs/cgroup").join(sup.trim_start_matches('/'));
    let scope = scope
        .parent()
        .unwrap_or_else(|| panic!("{own}"))
        .to_path_buf();
    let read = |f: &str| {
        std::fs::read_to_string(scope.join(f))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    let unit = scope
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    let values = [
        read("run/memory.max"),
        read("run/pids.max"),
        read("run/memory.swap.max"),
        read("sup/memory.max"),
    ];
    drop(child.stdin.take());
    let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        unit.starts_with("playpen-") && unit.rsplit('.').next() == Some("scope"),
        "{own}"
    );
    assert!(sup.ends_with("/sup"), "{own}");
    assert_eq!(
        values,
        [
            (300u64 << 20).to_string(),
            "77".to_owned(),
            "0".to_owned(),
            "max".to_owned()
        ]
    );
    assert!(status.success(), "{status}");
    // The user manager collects the empty scope shortly after playpen ends.
    let mut gone = false;
    for _ in 0..200 {
        if !scope.exists() {
            gone = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(gone, "{} is still there", scope.display());
}

/// No user manager to ask for a cgroup: the native profile refuses, and
/// says so, rather than run without its ceilings. The ceilings are not
/// taken without the profile.
#[test]
fn native_refuses_without_a_user_manager_and_limits_need_the_profile() {
    require_native!();
    // A runtime directory with no bus in it, so the slots have one (bn-3g9).
    let rt = grant_dir("no-bus");
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--", "true"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("XDG_RUNTIME_DIR", &rt)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let _ = std::fs::remove_dir_all(&rt);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("needs a systemd user manager") && stderr.contains("there is none to ask"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    let out = run(
        "default",
        &["--no-network", "--memory-max", "1G", "--", "true"],
    );
    assert_ne!(out.status.code(), Some(0));
    assert!(
        text(&out.stderr)
            .contains("--memory-max, --tasks-max and --without-limits are for --profile native"),
        "{}",
        text(&out.stderr)
    );
}

/// `--without-limits` is the explicit way to run native with no ceilings:
/// the start line and the report say so, and it does not combine with a
/// ceiling.
#[test]
fn native_without_limits_says_so_and_takes_no_ceiling() {
    require_native!();
    let (code, _, report, stderr) = limited_run(&["--without-limits"], &["true"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(report["without_limits"], true, "{report}");
    assert!(report.get("resources").is_none(), "{report}");
    assert!(
        stderr.contains("no memory or task ceilings (--without-limits)"),
        "{stderr}"
    );
    let (_, _, report, stderr) = limited_run(&[], &["true"]);
    assert!(report.get("without_limits").is_none(), "{report}");
    assert!(stderr.contains("memory: at most 8G"), "{stderr}");
    let (code, _, _, stderr) = limited_run(&["--without-limits", "--tasks-max", "9"], &["true"]);
    assert_ne!(code, Some(0));
    assert!(stderr.contains("--without-limits contradicts"), "{stderr}");
}

/// A run whose cgroup cannot be closed says so and does not exit 0, though
/// its command did (review cr-1bqx8p). The failure is real: a group made
/// inside the run's group while it runs keeps that group from removal.
#[test]
fn native_run_whose_cgroup_stays_open_says_so_and_fails() {
    use std::io::BufRead as _;
    require_native!();
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--",
            "sh",
            "-c",
            "echo ready; read x; true",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let mut err = std::io::BufReader::new(child.stderr.take().unwrap_or_else(|| panic!("stderr")));
    let mut line = String::new();
    while line != "ready\n" {
        line.clear();
        assert!(
            err.read_line(&mut line).unwrap_or(0) > 0,
            "the command never started"
        );
    }
    let own = std::fs::read_to_string(format!("/proc/{}/cgroup", child.id())).unwrap_or_default();
    let sup = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or_default();
    let scope = Path::new("/sys/fs/cgroup")
        .join(sup.trim_start_matches('/'))
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    let blocker = scope.join("run/blocker");
    let made = std::fs::create_dir(&blocker);
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut err, &mut rest);
    // Only now: the user manager removes the scope with what is in it.
    let _ = std::fs::remove_dir(&blocker);
    made.unwrap_or_else(|e| panic!("cannot make {}: {e}", blocker.display()));
    let report = json_after(&text(&out.stdout));
    assert_eq!(report["exit_code"], 0, "{report}");
    assert_eq!(out.status.code(), Some(1), "{rest}");
    assert_eq!(report["playpen_exit_status"], 1, "{report}");
    let cleanup = report["resources"]["cleanup"].as_str().unwrap_or_default();
    assert!(cleanup.contains("cannot remove"), "{report}");
    assert!(
        rest.contains("the run's cgroup was not closed: cannot remove"),
        "{rest}"
    );
}

/// The caller's runtime directory, where every run locks its slot.
fn run_user() -> PathBuf {
    PathBuf::from(format!("/run/user/{}", nix::unistd::getuid().as_raw()))
}

/// A cache directory's runs directory.
fn runs_of(cache: &Path) -> PathBuf {
    cache.join("playpen/runs")
}

/// The slot files of a runtime directory (bn-3g9).
fn slot_file(rt: &Path, uid: u32) -> std::path::PathBuf {
    rt.join("playpen/slots").join(uid.to_string())
}

/// Whether a slot's lock is free; the first word of the file.
///
/// The lock counts as held only if it stays taken for two seconds: other
/// tests' `playpen cleanup` and run starts lock every slot they look at for
/// a moment, in the same runtime directory (bn-1uo).
fn slot_state(rt: &Path, uid: u32) -> (bool, String) {
    let path = slot_file(rt, uid);
    let free = lock_free_within(&path, std::time::Duration::from_secs(2));
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    let word = text.split([' ', '\n']).next().unwrap_or_default();
    (free, word.to_owned())
}

/// Whether the lock of `path` can be taken at some moment within `window`.
fn lock_free_within(path: &Path, window: std::time::Duration) -> bool {
    use std::os::fd::AsRawFd as _;
    let file = std::fs::File::open(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let deadline = std::time::Instant::now() + window;
    loop {
        // SAFETY: flock on a descriptor this test owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            // Given back, not only closed: the slot is shared with every
            // other test's runs and sweeps (bn-18du).
            give_back(file);
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// The slot probe sees a lock taken for a moment as free, and one held
/// throughout as held (bn-1uo).
#[test]
fn the_slot_probe_waits_out_a_brief_lock_but_not_a_held_one() {
    use std::os::fd::AsRawFd as _;
    let path =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("slot-probe-{}", std::process::id()));
    std::fs::write(&path, "busy\n").unwrap_or_else(|e| panic!("{e}"));
    let holder = std::fs::File::open(&path).unwrap_or_else(|e| panic!("{e}"));
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX) }, 0);
    let window = std::time::Duration::from_millis(300);
    assert!(!lock_free_within(&path, window), "a lock held throughout");
    let brief = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(100));
        drop(holder);
    });
    assert!(lock_free_within(&path, window), "a lock held for 100 ms");
    brief
        .join()
        .unwrap_or_else(|_| panic!("the holder thread panicked"));
    let _ = std::fs::remove_file(&path);
}

/// A token for a `sleep` that only this test process's runs use: the test
/// process's own ID, which no other process alive has, and `k` (bn-391).
/// Other suites run at once, so a token from a share of the ID could be
/// another suite's.
fn own_token(k: u32) -> String {
    format!("{}.{k}", 1_000_000_000 + std::process::id())
}

/// The processes that are `sleep TOKEN` exactly: the command of a run
/// started with [`own_token`], never another test's or another suite's.
fn sleeps_of(token: &str) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
        let comm = std::fs::read_to_string(entry.path().join("comm")).unwrap_or_default();
        let args: Vec<&[u8]> = cmdline
            .split(|&b| b == 0)
            .filter(|a| !a.is_empty())
            .collect();
        if comm.trim() == "sleep" && args.len() == 2 && args[1] == token.as_bytes() {
            found.push(entry.file_name().to_string_lossy().into_owned());
        }
    }
    found
}

/// The login's user bus, for a run whose `XDG_RUNTIME_DIR` is changed:
/// without it, playpen looks for the bus in the changed directory, finds
/// none, and refuses before the run starts, which is not what such a test
/// is about (bn-391).
fn login_bus() -> (&'static str, String) {
    (
        "DBUS_SESSION_BUS_ADDRESS",
        format!("unix:path={}/bus", run_user().display()),
    )
}

/// A run a test started, given once its command runs.
struct CopyRun {
    child: std::process::Child,
    /// The run's directory in its cache.
    run: PathBuf,
    /// The command's process ID.
    pid: String,
    /// Where the run's stderr goes.
    stderr: PathBuf,
}

/// Starts a native `--workspace-copy` run of `sleep TOKEN` and waits until
/// its copy is the command's. A run that ends or does not start in time
/// fails the test with its exit status and its stderr, so a refusal is not
/// taken for a slow start (bn-391).
fn copy_run(name: &str, token: &str, runtime: Option<&Path>) -> CopyRun {
    use std::os::unix::fs::MetadataExt as _;
    let (tree, cache) = workspace_tree(name);
    let stderr = tree.parent().unwrap_or(&tree).join("stderr");
    let file = std::fs::File::create(&stderr).unwrap_or_else(|e| panic!("{e}"));
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--workspace-copy",
        ])
        .arg(&tree)
        .args(["--", "sleep", token])
        .env("XDG_CACHE_HOME", &cache)
        .envs(runtime.map(|r| ("XDG_RUNTIME_DIR", r)))
        .envs(runtime.map(|_| login_bus()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(file)
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let me = nix::unistd::getuid().as_raw();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let given = runs_left(&cache)
            .into_iter()
            .find(|r| std::fs::symlink_metadata(r.join("tree")).is_ok_and(|m| m.uid() != me));
        let sleeps = sleeps_of(token);
        if let (Some(run), [pid]) = (given, sleeps.as_slice()) {
            return CopyRun {
                child,
                run,
                pid: pid.clone(),
                stderr,
            };
        }
        let ended = child.try_wait().unwrap_or_else(|e| panic!("{e}"));
        if ended.is_some() || Instant::now() >= deadline {
            let _ = child.kill();
            let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
            let what = if ended.is_some() {
                "ended before its command ran"
            } else {
                "did not start its command within 20 s"
            };
            panic!(
                "{name}: the run {what} ({status}; sleeps {sleeps:?}): {}",
                std::fs::read_to_string(&stderr).unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a slot's file says, in the exact format `playpen::slots` writes:
/// `free\n`, or `busy PID START\n` and the runs directory with a newline.
#[derive(Debug, PartialEq, Eq)]
enum SlotText {
    Free,
    Busy { launcher: u32, runs: PathBuf },
}

/// A slot file's text, or `None` for anything not in that format.
fn parse_slot(bytes: &[u8]) -> Option<SlotText> {
    if bytes == b"free\n" {
        return Some(SlotText::Free);
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let (head, tail) = text.strip_prefix("busy ")?.split_once('\n')?;
    let runs = tail.strip_suffix('\n')?;
    let (pid, start) = head.split_once(' ')?;
    let number = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit());
    if !number(pid) || !number(start) || !runs.starts_with('/') || runs.contains('\n') {
        return None;
    }
    start.parse::<u64>().ok()?;
    Some(SlotText::Busy {
        launcher: pid.parse().ok()?,
        runs: PathBuf::from(runs),
    })
}

/// Checks that slot `uid` was released by the run whose launcher was
/// `launcher` and whose copies went in `runs`: its file exists, is in the
/// slot format, and says `free` or names another run, neither that
/// launcher nor that runs directory (another run may take a released slot
/// at once). Anything else is an error with the file's text (bn-391). A
/// file that is not in the format while another process holds its lock is
/// read again for up to two seconds: a run taking the slot writes it under
/// the lock.
fn released(rt: &Path, uid: u32, launcher: u32, runs: &Path) -> Result<(), String> {
    use std::io::Read as _;
    use std::os::fd::AsRawFd as _;
    let path = slot_file(rt, uid);
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let mut file = std::fs::File::open(&path)
            .map_err(|e| format!("slot {uid}: cannot open {}: {e}", path.display()))?;
        // SAFETY: flock on a descriptor this test owns; closing it releases.
        let stable = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("slot {uid}: cannot read {}: {e}", path.display()))?;
        let shown = String::from_utf8_lossy(&bytes).into_owned();
        match parse_slot(&bytes) {
            Some(SlotText::Free) => return Ok(()),
            Some(SlotText::Busy {
                launcher: l,
                runs: r,
            }) => {
                if l == launcher || r == runs {
                    return Err(format!("slot {uid} still names this run: {shown:?}"));
                }
                return Ok(());
            }
            None if stable || Instant::now() >= deadline => {
                return Err(format!("slot {uid} is not in the slot format: {shown:?}"));
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// A process's real user and group IDs.
fn real_ids(pid: &str) -> (u32, u32) {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let real = |k: &str| -> u32 {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_default()
    };
    (real("Uid:"), real("Gid:"))
}

/// What a process with host IDs `ids` can do to another run: whether it
/// reads `file` (0600, the other run's) and signals `pid`. From a user
/// namespace mapping 0 to the caller, so its directories can be passed, and
/// 1000 to `ids`; the read as that namespace's root, which may override
/// permissions only for files of mapped IDs, and the signal as 1000.
fn as_ids(ids: (u32, u32), file: &Path, pid: &str) -> String {
    let me = nix::unistd::getuid().as_raw();
    let my_gid = nix::unistd::getgid().as_raw();
    let script = format!(
        "cat '{}' >/dev/null 2>&1; echo read=$?; setpriv --reuid=1000 --regid=1000 --clear-groups kill -0 {pid} 2>/dev/null; echo signal=$?",
        file.display()
    );
    let out = Command::new("unshare")
        .arg("--user")
        .arg(format!("--map-users=0:{me}:1"))
        .arg(format!("--map-users=1000:{}:1", ids.0))
        .arg(format!("--map-groups=0:{my_gid}:1"))
        .arg(format!("--map-groups=1000:{}:1", ids.1))
        .args(["sh", "-c", &script])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    assert!(out.status.success(), "{}", text(&out.stderr));
    text(&out.stdout)
}

/// Two native runs at once have IDs of their own (bn-3g9): different host
/// IDs, so neither can read the other's private file or signal the other's
/// process, while each can its own. Both slots are free after.
#[test]
fn two_native_runs_at_once_have_ids_of_their_own() {
    require_native!();
    if let Some(tool) = missing_tool(&["setpriv"]) {
        eprintln!("SKIPPED: {tool} is not installed");
        return;
    }
    let tokens = [own_token(1), own_token(2)];
    let a = copy_run("pair-a", &tokens[0], None);
    let b = copy_run("pair-b", &tokens[1], None);
    let (pid_a, pid_b) = (a.pid.clone(), b.pid.clone());
    let (ids_a, ids_b) = (real_ids(&pid_a), real_ids(&pid_b));
    let secret_b = b.run.join("tree/secret");
    let secret_a = a.run.join("tree/secret");
    let a_on_b = as_ids(ids_a, &secret_b, &pid_b);
    let b_on_b = as_ids(ids_b, &secret_b, &pid_b);
    let b_on_a = as_ids(ids_b, &secret_a, &pid_a);
    for p in [&pid_a, &pid_b] {
        let _ = Command::new("kill").arg(p).status();
    }
    let mut ended = Vec::new();
    for mut r in [a, b] {
        let status = r.child.wait().unwrap_or_else(|e| panic!("{e}"));
        let err = std::fs::read_to_string(&r.stderr).unwrap_or_default();
        ended.push((r.child.id(), status.code(), err, r.run));
    }
    let err = format!("{}{}", ended[0].2, ended[1].2);
    assert!(slot_of(ids_a.0, ids_a.1).is_some(), "{ids_a:?}");
    assert!(slot_of(ids_b.0, ids_b.1).is_some(), "{ids_b:?}");
    assert_ne!(ids_a, ids_b, "two runs at once share IDs");
    assert_eq!(a_on_b, "read=1\nsignal=1\n", "run A reached run B");
    assert_eq!(b_on_a, "read=1\nsignal=1\n", "run B reached run A");
    // Twin: B's own IDs reach B's file and process.
    assert_eq!(b_on_b, "read=0\nsignal=0\n");
    // Ended by SIGTERM to the sleep: 143 each.
    assert_eq!((ended[0].1, ended[1].1), (Some(143), Some(143)), "{err}");
    // Each run released its slot: its file no longer names it. Another
    // run, of this suite or another, may have taken the slot since, so the
    // lock and the word are not asked (bn-391).
    let rt = run_user();
    assert!(!err.contains("stays out of use"), "{err}");
    for ((uid, _), (launcher, .., run)) in [ids_a, ids_b].into_iter().zip(&ended) {
        let runs = run.parent().unwrap_or(run);
        released(&rt, uid, *launcher, runs).unwrap_or_else(|e| panic!("{e}\n{err}"));
    }
    for (.., r) in ended {
        // base/cache/playpen/runs/run-N
        let base = r
            .ancestors()
            .nth(4)
            .map_or_else(PathBuf::new, Path::to_path_buf);
        let _ = std::fs::remove_dir_all(base);
    }
}

/// A user and a group subordinate range: (first ID, count) each.
type Ranges = ((u32, u32), (u32, u32));

/// The subordinate ranges a test that takes slots from a slots directory
/// of its own passes to [`playpen::slots::take`]: the caller's, less their
/// top [`playpen::slots::SLOTS`] + 2 IDs, which runs are given: the native
/// runs' slots, the top `SLOTS` (fewer in a smaller range, all within
/// these), and below them the VMM's IDs, `SLOTS` and `SLOTS + 1` below the
/// top (`src/kvm_access.rs`, `tests/vmm_jail.rs`, `tests/guest_net.rs`).
/// User and group IDs are host-wide while a slot's lock is only in the
/// directory it was taken from: with the caller's own ranges, a native run
/// of a concurrent test, taking from the real slots directory, was given
/// the slot such a test held and ran as its IDs, and the test's release
/// failed (bn-1bkv). [`playpen::slots::take`] reads the ranges as given,
/// so it is judged here as with the caller's.
///
/// `None`, with the reason said as a skip, when what is left has fewer
/// than [`PRIVATE_SLOTS`] slots.
fn private_ranges() -> Option<Ranges> {
    below_what_runs_are_given(ranges()?)
        .map_err(|why| eprintln!("SKIPPED: {why}"))
        .ok()
}

/// [`private_ranges`] of the caller's ranges `(u, g)`.
fn below_what_runs_are_given(((us, uc), (gs, gc)): Ranges) -> Result<Ranges, String> {
    let given = playpen::slots::SLOTS + 2;
    let private = (
        (us, uc.saturating_sub(given)),
        (gs, gc.saturating_sub(given)),
    );
    if playpen::slots::count(private.0, private.1) < PRIVATE_SLOTS {
        return Err(format!(
            "the subordinate ranges ({uc} user and {gc} group IDs) leave fewer than {PRIVATE_SLOTS} IDs below the {given} that runs are given (bn-1bkv)"
        ));
    }
    Ok(private)
}

/// The ranges of [`private_ranges`] share no ID with the top `SLOTS + 2`,
/// which runs are given, and give [`PRIVATE_SLOTS`] slots or more; a range
/// too small for that is refused, not panicked on (review th-185j30).
#[test]
fn private_ranges_leave_out_the_ids_runs_are_given() {
    let n = playpen::slots::SLOTS;
    for count in [n, n + 2, n + 2 + PRIVATE_SLOTS - 1] {
        let r = below_what_runs_are_given(((100_000, count), (200_000, count)));
        assert!(r.is_err(), "{count}: {r:?}");
    }
    for count in [n + 2 + PRIVATE_SLOTS, 2 * n, 3 * n - 1, 65_536] {
        let (u, g) = below_what_runs_are_given(((100_000, count), (200_000, count)))
            .unwrap_or_else(|e| panic!("{count}: {e}"));
        let k = playpen::slots::count(u, g);
        assert!(k >= PRIVATE_SLOTS, "{count}: {k}");
        // The lowest ID runs are given, and the highest private slot's.
        let given_low = 100_000 + count - (n + 2);
        let (top, _) = playpen::slots::ids(u, g, 0);
        assert!(top < given_low, "{count}: {top} >= {given_low}");
        assert_eq!(top, given_low - 1, "{count}");
        let (bottom, _) = playpen::slots::ids(u, g, k - 1);
        assert!(bottom >= 100_000, "{count}: {bottom}");
    }
}

/// Whether `why`, a refusal of [`playpen::slots::take`] over `n` slots,
/// is for this reason alone: `held` of them held by the test, `kept` kept
/// out of use, and every other one in use by a process not of playpen.
/// The IDs of [`private_ranges`] are the lowest of a small range, which a
/// rootless container engine hands out first, so such a process may run as
/// all that a test leaves free; take is right to refuse then, and the test
/// skips the rest, saying so (review th-1kl7rw, th-38nc32).
fn refused_for_foreign_processes_only(why: &str, n: u32, held: u32, kept: u32) -> bool {
    let only = why.contains("has no free ID for this run")
        && why.contains(&format!("of its {n} slot(s)"))
        && why.contains(&format!(", {held} are held by runs alive now"))
        && why.contains(&format!(", {kept} are kept out of use"))
        && why.contains(&format!(
            "and {} have a process not of playpen running as their IDs",
            n - held - kept
        ));
    if only {
        eprintln!(
            "SKIPPED the rest: every slot left free has a process not of playpen running as its IDs: {why}"
        );
    }
    only
}

/// How many slots the tests that use [`private_ranges`] need: they use
/// slots 0 to 8.
const PRIVATE_SLOTS: u32 = 9;

/// A run whose launcher was killed leaves its IDs out of use while its copy
/// is left (bn-3g9): another run is given other IDs; once `playpen cleanup`
/// removed the copy, the slot is free again.
#[test]
fn a_killed_runs_ids_stay_out_of_use_until_cleanup() {
    use std::os::unix::fs::MetadataExt as _;
    require_native!();
    let (tree, cache) = workspace_tree("slot-killed");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let rt = run_user();
    let run = killed_run(&tree, &cache, None);
    let meta = std::fs::symlink_metadata(run.join("tree")).unwrap_or_else(|e| panic!("{e}"));
    let dead = meta.uid();
    assert_eq!(slot_state(&rt, dead), (true, "busy".to_owned()));
    let named = std::fs::read_to_string(slot_file(&rt, dead)).unwrap_or_default();
    assert!(
        named.ends_with(&format!("{}\n", runs_of(&cache).display())),
        "{named}"
    );
    let ((u, ucount), (g, gcount)) = ranges().unwrap_or_default();
    // Another runs directory than the killed run's: the slot is judged by
    // the one its file names.
    let runs = base.join("other-cache/playpen/runs");
    let slots = rt.join("playpen/slots");
    // Slots are given from the top and other tests' runs hold some: take
    // and hold until a slot below the dead one comes, so its take passed
    // the dead slot. Every take of a slot locks it for a moment, so one
    // can find the dead slot's lock taken by another suite's take or
    // cleanup, count it busy, and pass it; that take gives its slot back
    // and the next is judged (bn-391). No take may give the dead slot.
    let mut taken = Vec::new();
    let mut passed = Vec::new();
    loop {
        let (slot, seen) =
            playpen::slots::take((u, ucount), (g, gcount), &runs, &slots, &|_, _| Ok(()))
                .unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(slot.uid, dead, "the killed run's ID was given again");
        if slot.uid > dead {
            taken.push(slot);
            continue;
        }
        let quarantined = seen.quarantined.contains(&dead);
        passed.push(seen);
        taken.push(slot);
        if quarantined {
            break;
        }
        assert!(
            passed.len() < 20,
            "no take that passed slot {dead} found it kept out of use: {passed:?}"
        );
        if let Some(slot) = taken.pop() {
            slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if passed.len() > 1 {
        eprintln!("bn-391: slot {dead} was found locked by another: {passed:?}");
    }
    // Released: no slot names this test's runs directory any more. Another
    // run may have taken one since, so the lock and the word are not asked.
    for slot in taken {
        let uid = slot.uid;
        slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
        released(&rt, uid, std::process::id(), &runs).unwrap_or_else(|e| panic!("{e}"));
    }
    let out = Command::new(bin())
        .arg("cleanup")
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let stderr = text(&out.stderr);
    common::cleanup_done_here(&out, &cache).unwrap_or_else(|e| panic!("{e}"));
    // Freed by this cleanup, or, once the copy was gone, by a run of
    // another test that took it meanwhile: either way no longer kept for
    // the killed run.
    let Some(SlotText::Busy {
        launcher: killed, ..
    }) = parse_slot(named.as_bytes())
    else {
        panic!("the killed run's slot is not in the slot format: {named:?}");
    };
    released(&rt, dead, killed, &runs_of(&cache)).unwrap_or_else(|e| panic!("{e}\n{stderr}"));
    let _ = std::fs::remove_dir_all(base);
}

/// With every slot held, no ID is given, and the refusal says so (the run
/// adds "nothing was run"); with one released, that one is given.
#[test]
fn with_every_slot_taken_a_native_run_is_refused() {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::DirBuilderExt as _;
    require_native!();
    let rt = grant_dir("slots-full");
    let slots = rt.join("playpen/slots");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&slots)
        .unwrap_or_else(|e| panic!("{e}"));
    let Some((u, g)) = private_ranges() else {
        return;
    };
    let n = playpen::slots::count(u, g);
    let mut held: Vec<std::fs::File> = (0..n)
        .map(|k| {
            let f = std::fs::File::create(slots.join(playpen::slots::ids(u, g, k).0.to_string()))
                .unwrap_or_else(|e| panic!("{e}"));
            // SAFETY: flock on a descriptor this test owns.
            assert_eq!(
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            f
        })
        .collect();
    // In a slots directory of the test's own: the runs' one is shared by
    // every run of the caller, so the CLI cannot be pointed elsewhere.
    let runs = rt.join("runs");
    let refused = playpen::slots::take(u, g, &runs, &slots, &|_, _| Ok(()));
    let why = refused.err().unwrap_or_default();
    assert!(why.contains("has no free ID for this run"), "{why}");
    assert!(why.contains(&format!("of its {n} slot(s)")), "{why}");
    assert!(
        why.contains(&format!("{n} are held by runs alive now")),
        "{why}"
    );
    // Twin: one slot released, it is the one given. The lowest whose IDs no
    // process runs as: a process not of playpen, as a rootless container
    // engine's, may run as any of them, and take rightly skips such a slot
    // (review th-38nc32). Unlocked, not only closed: a child that another
    // test thread forks while the file is open shares the descriptor until
    // its exec closes it, and the lock would stay with that copy (bn-1bkv).
    let procs = playpen::slots::Processes::read().unwrap_or_else(|e| panic!("{e}"));
    let Some(k) = (0..n).rev().find(|&k| {
        let (uid, gid) = playpen::slots::ids(u, g, k);
        !procs.runs_as(uid, gid)
    }) else {
        eprintln!("SKIPPED the twin: a process runs as the IDs of every slot of {u:?} {g:?}");
        let _ = std::fs::remove_dir_all(&rt);
        return;
    };
    let freed = held.remove(usize::try_from(k).unwrap_or(usize::MAX));
    // SAFETY: flock on a descriptor this test owns.
    assert_eq!(unsafe { libc::flock(freed.as_raw_fd(), libc::LOCK_UN) }, 0);
    drop(freed);
    // A process that starts as its IDs after the reading above makes take
    // refuse it too; the refusal then says exactly that, and nothing else
    // (review th-38nc32).
    let slot = match playpen::slots::take(u, g, &runs, &slots, &|_, _| Ok(())) {
        Ok((slot, _)) => slot,
        Err(why) if refused_for_foreign_processes_only(&why, n, n - 1, 0) => {
            let _ = std::fs::remove_dir_all(&rt);
            return;
        }
        Err(why) => panic!("{why}"),
    };
    assert_eq!((slot.uid, slot.gid), playpen::slots::ids(u, g, k));
    slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&rt);
}

/// An ID that a process not of playpen already runs as is not given to a
/// run (bn-3g9): with the slots above it held, a process started as slot
/// 5's IDs makes the next run skip slot 5.
#[test]
fn an_id_a_process_already_runs_as_is_not_given() {
    use std::os::fd::AsRawFd as _;
    require_native!();
    let rt = grant_dir("slots-in-use");
    let slots = rt.join("playpen/slots");
    std::fs::create_dir_all(&slots).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&slots, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let Some((u, g)) = private_ranges() else {
        return;
    };
    let held: Vec<std::fs::File> = (0..5)
        .map(|k| {
            let f = std::fs::File::create(slots.join(playpen::slots::ids(u, g, k).0.to_string()))
                .unwrap_or_else(|e| panic!("{e}"));
            // SAFETY: flock on a descriptor this test owns.
            assert_eq!(
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            f
        })
        .collect();
    let (uid5, gid5) = playpen::slots::ids(u, g, 5);
    let mut other = Command::new("unshare")
        .arg("--user")
        .arg(format!("--map-users=0:{uid5}:1"))
        .arg(format!("--map-groups=0:{gid5}:1"))
        .args(["--setuid", "0", "--setgid", "0", "sleep", "30"])
        .stdin(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let deadline = Instant::now() + Duration::from_secs(10);
    let pid = other.id().to_string();
    while real_ids(&pid) != (uid5, gid5) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    if real_ids(&pid) != (uid5, gid5) {
        let _ = other.kill();
        let _ = other.wait();
        panic!("the process never took slot 5's IDs");
    }
    let runs = rt.join("runs");
    let taken = playpen::slots::take(u, g, &runs, &slots, &|_, _| Ok(()));
    let _ = other.kill();
    let _ = other.wait();
    let n = playpen::slots::count(u, g);
    let (slot, seen) = match taken {
        Ok(t) => t,
        Err(why) if refused_for_foreign_processes_only(&why, n, 5, 0) => {
            let _ = std::fs::remove_dir_all(&rt);
            return;
        }
        Err(why) => panic!("{why}"),
    };
    assert_eq!(real_ids(&pid), (0, 0), "the process did not end");
    assert!(seen.in_use_elsewhere.contains(&uid5), "{seen:?}");
    assert_eq!(seen.busy, 5, "{seen:?}");
    assert_ne!(slot.uid, uid5);
    assert!(
        (6..playpen::slots::count(u, g))
            .any(|k| playpen::slots::ids(u, g, k) == (slot.uid, slot.gid)),
        "{}",
        slot.uid
    );
    slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
    drop(held);
    let _ = std::fs::remove_dir_all(&rt);
}

/// Two runs at once with different `XDG_RUNTIME_DIR`s still get different
/// IDs: the slots are locked under `/run/user/UID`, never under the
/// environment's directory (review cr-8nrpc0).
#[test]
fn runs_with_different_runtime_dirs_get_different_ids() {
    require_native!();
    let (one, two) = (grant_dir("rt-one"), grant_dir("rt-two"));
    // As a login's runtime directory is: so with the lock domain taken
    // from the environment, both runs would start, each in its own.
    for d in [&one, &two] {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let tokens = [own_token(3), own_token(4)];
    let mut a = copy_run("rt-a", &tokens[0], Some(&one));
    let mut b = copy_run("rt-b", &tokens[1], Some(&two));
    let (ids_a, ids_b) = (real_ids(&a.pid), real_ids(&b.pid));
    for p in [&a.pid, &b.pid] {
        let _ = Command::new("kill").arg(p).status();
    }
    let _ = (a.child.wait(), b.child.wait());
    for r in [&a, &b] {
        let base = r
            .stderr
            .parent()
            .map_or_else(PathBuf::new, Path::to_path_buf);
        let _ = std::fs::remove_dir_all(base);
    }
    assert!(slot_of(ids_a.0, ids_a.1).is_some(), "{ids_a:?}");
    assert_ne!(ids_a, ids_b, "two runs at once share IDs");
    for d in [one, two] {
        assert!(
            !d.join("playpen").exists(),
            "a slot was locked under {}",
            d.display()
        );
        let _ = std::fs::remove_dir_all(d);
    }
}

/// An ID held only as a supplementary group of a process is not given
/// (review cr-8nrpc0): the process runs as the caller, with slot 5's group
/// ID among its groups.
#[test]
fn a_gid_held_as_a_supplementary_group_is_not_given() {
    use std::os::fd::AsRawFd as _;
    require_native!();
    if let Some(tool) = missing_tool(&["setpriv"]) {
        eprintln!("SKIPPED: {tool} is not installed");
        return;
    }
    let rt = grant_dir("slots-groups");
    let slots = rt.join("playpen/slots");
    std::fs::create_dir_all(&slots).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&slots, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let Some((u, g)) = private_ranges() else {
        return;
    };
    let held: Vec<std::fs::File> = (0..5)
        .map(|k| {
            let f = std::fs::File::create(slots.join(playpen::slots::ids(u, g, k).0.to_string()))
                .unwrap_or_else(|e| panic!("{e}"));
            // SAFETY: flock on a descriptor this test owns.
            assert_eq!(
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            f
        })
        .collect();
    let (uid5, gid5) = playpen::slots::ids(u, g, 5);
    let me = nix::unistd::getuid().as_raw();
    let my_gid = nix::unistd::getgid().as_raw();
    let mut other = Command::new("unshare")
        .arg("--user")
        .arg(format!("--map-users=0:{me}:1"))
        .arg(format!("--map-groups=0:{my_gid}:1"))
        .arg(format!("--map-groups=1:{gid5}:1"))
        .args([
            "--setuid",
            "0",
            "--setgid",
            "0",
            "setpriv",
            "--groups=1",
            "sleep",
            "30",
        ])
        .stdin(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let pid = other.id().to_string();
    let has_group = || {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let groups = status
            .lines()
            .find_map(|l| l.strip_prefix("Groups:"))
            .unwrap_or("");
        groups.split_whitespace().any(|n| n == gid5.to_string())
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !has_group() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let ready = has_group() && real_ids(&pid) == (me, my_gid);
    let runs = rt.join("runs");
    let taken = playpen::slots::take(u, g, &runs, &slots, &|_, _| Ok(()));
    let _ = other.kill();
    let _ = other.wait();
    assert!(
        ready,
        "the process never held group {gid5} as a supplementary group only"
    );
    let n = playpen::slots::count(u, g);
    let (slot, seen) = match taken {
        Ok(t) => t,
        Err(why) if refused_for_foreign_processes_only(&why, n, 5, 0) => {
            let _ = std::fs::remove_dir_all(&rt);
            return;
        }
        Err(why) => panic!("{why}"),
    };
    assert!(seen.in_use_elsewhere.contains(&uid5), "{seen:?}");
    assert_ne!(slot.gid, gid5);
    slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
    drop(held);
    let _ = std::fs::remove_dir_all(&rt);
}

/// A slot whose state cannot be judged, as its runs directory cannot be
/// read, stays out of use and the next is given; the take does not fail.
#[test]
fn a_slot_that_cannot_be_judged_is_skipped() {
    use std::os::fd::AsRawFd as _;
    require_native!();
    let rt = grant_dir("slots-unjudged");
    let slots = rt.join("playpen/slots");
    std::fs::create_dir_all(&slots).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&slots, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let closed = rt.join("closed-runs");
    std::fs::create_dir(&closed).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))
        .unwrap_or_else(|e| panic!("{e}"));
    let Some((u, g)) = private_ranges() else {
        return;
    };
    // Slot 7, with those above it held: the top IDs may be in use by other
    // processes, which would skip it for another reason.
    let held: Vec<std::fs::File> = (0..7)
        .map(|k| {
            let f = std::fs::File::create(slots.join(playpen::slots::ids(u, g, k).0.to_string()))
                .unwrap_or_else(|e| panic!("{e}"));
            // SAFETY: flock on a descriptor this test owns.
            assert_eq!(
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            f
        })
        .collect();
    let (top, _) = playpen::slots::ids(u, g, 7);
    let mut body = b"busy\n".to_vec();
    body.extend(closed.as_os_str().as_encoded_bytes());
    body.push(b'\n');
    std::fs::write(slots.join(top.to_string()), body).unwrap_or_else(|e| panic!("{e}"));
    let runs = rt.join("runs");
    let taken = playpen::slots::take(u, g, &runs, &slots, &|_, _| Ok(()));
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let n = playpen::slots::count(u, g);
    let (slot, seen) = match taken {
        Ok(t) => t,
        Err(why) if refused_for_foreign_processes_only(&why, n, 7, 1) => {
            let _ = std::fs::remove_dir_all(&rt);
            return;
        }
        Err(why) => panic!("{why}"),
    };
    eprintln!("took user ID {}: {seen:?}", slot.uid);
    assert_eq!(seen.busy, 7, "{seen:?}");
    assert_eq!(seen.quarantined, vec![top], "{seen:?}");
    assert_ne!(slot.uid, top);
    // The slot taken names its launcher, this process (bn-6ey).
    let text =
        std::fs::read_to_string(slots.join(slot.uid.to_string())).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        text.starts_with(&format!("busy {} ", std::process::id())),
        "{text:?}"
    );
    // The take gave the skipped slot's lock back: no descriptor of this
    // process refers to its file any more. Its lock is not asked instead:
    // a child that another test thread forks while the take holds the file
    // shares the descriptor, and the lock, until its exec closes it, so a
    // lock attempt here could fail with the take blameless (bn-1bkv).
    let skipped = std::fs::metadata(slots.join(top.to_string())).unwrap_or_else(|e| panic!("{e}"));
    let kept: Vec<PathBuf> = std::fs::read_dir("/proc/self/fd")
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .map(|e| e.path())
        .filter(|fd| {
            std::fs::metadata(fd)
                .is_ok_and(|m| (m.dev(), m.ino()) == (skipped.dev(), skipped.ino()))
        })
        .collect();
    assert_eq!(
        kept,
        Vec::<PathBuf>::new(),
        "the take kept the skipped slot's file open"
    );
    // Processes not of playpen, as a rootless container engine's, may run
    // as the slots below the quarantined one, which are then skipped
    // (bn-1dhv; no run of playpen is given IDs of these ranges, bn-1bkv):
    // the slots skipped are exactly those after it up to the one taken, in
    // order. Whether a process ran as each is take's own reading of /proc,
    // which no reading here brackets: a short run can be in it alone
    // (review th-2u4zv3). So this does not catch a phantom skip, a free
    // slot called in use elsewhere; the unit tests
    // `a_slot_no_process_runs_as_is_taken` and
    // `a_slot_a_process_runs_as_is_skipped` in src/slots.rs do, over a fake
    // /proc (review th-vjpvl1). Alone, none is skipped and the next slot is
    // taken.
    let next = (8..playpen::slots::count(u, g)).map(|k| playpen::slots::ids(u, g, k));
    let skipped: Vec<(u32, u32)> = next.take_while(|&(uid, _)| uid != slot.uid).collect();
    let after_skipped = 8 + u32::try_from(skipped.len()).unwrap_or(u32::MAX);
    assert_eq!(
        (slot.uid, slot.gid),
        playpen::slots::ids(u, g, after_skipped),
        "{seen:?}"
    );
    assert_eq!(
        seen.in_use_elsewhere,
        skipped.iter().map(|&(uid, _)| uid).collect::<Vec<_>>(),
        "{seen:?}"
    );
    slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
    drop(held);
    let _ = std::fs::remove_dir_all(&rt);
}

/// A launcher in another mount namespace sees another mount at
/// `/run/user/UID`, so its lock would not be the one runs outside take:
/// the native profile is refused there (review cr-8nrpc0). The twin, in
/// the same kind of user namespace but the user manager's mount namespace,
/// runs.
#[test]
fn native_is_refused_from_another_mount_namespace() {
    require_native!();
    let me = nix::unistd::getuid().as_raw();
    let my_gid = nix::unistd::getgid().as_raw();
    let ((us, uc), (gs, gc)) = ranges().unwrap_or_default();
    let launch = |own_mounts: bool| {
        let mut cmd = Command::new("unshare");
        cmd.arg("--user")
            .arg(format!("--map-users={me}:{me}:1"))
            .arg(format!("--map-users={us}:{us}:{uc}"))
            .arg(format!("--map-groups={my_gid}:{my_gid}:1"))
            .arg(format!("--map-groups={gs}:{gs}:{gc}"));
        if own_mounts {
            cmd.arg("--mount");
        }
        cmd.arg(format!("--setuid={me}"))
            .arg(format!("--setgid={my_gid}"))
            .args([
                bin(),
                "run",
                "--profile",
                "native",
                "--without-limits",
                "--no-network",
            ])
            .args(["--", "sh", "-c", "echo command-ran"])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run unshare: {e}"))
    };
    let out = launch(true);
    let stderr = text(&out.stderr);
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(stderr.contains("sees another mount there"), "{stderr}");
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(!text(&out.stdout).contains("command-ran"));
    let out = launch(false);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(text(&out.stdout), "command-ran\n");
}

/// An ID held by one thread of a process only, its leader running as
/// another, is not given (review cr-8nrpc0: credentials are per thread).
/// The worker switches to slot 5's user ID by the raw system call, which
/// changes the calling thread alone.
#[test]
fn an_id_held_by_one_thread_only_is_not_given() {
    use std::os::fd::AsRawFd as _;
    require_native!();
    let rt = grant_dir("slots-thread");
    let slots = rt.join("playpen/slots");
    std::fs::create_dir_all(&slots).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&slots, std::fs::Permissions::from_mode(0o700))
        .unwrap_or_else(|e| panic!("{e}"));
    let Some((u, g)) = private_ranges() else {
        return;
    };
    let held: Vec<std::fs::File> = (0..5)
        .map(|k| {
            let f = std::fs::File::create(slots.join(playpen::slots::ids(u, g, k).0.to_string()))
                .unwrap_or_else(|e| panic!("{e}"));
            // SAFETY: flock on a descriptor this test owns.
            assert_eq!(
                unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            f
        })
        .collect();
    let (uid5, gid5) = playpen::slots::ids(u, g, 5);
    let me = nix::unistd::getuid().as_raw();
    let my_gid = nix::unistd::getgid().as_raw();
    // SYS_setresuid on x86_64 is 117; the leader keeps user ID 0 (the
    // caller), the worker takes 1000 (slot 5's user ID).
    let script = r"import ctypes, threading, time
libc = ctypes.CDLL(None, use_errno=True)
def work():
    if libc.syscall(117, 1000, 1000, 1000) != 0:
        print('setresuid failed', ctypes.get_errno(), flush=True)
        return
    print('switched', flush=True)
    time.sleep(30)
threading.Thread(target=work, daemon=True).start()
time.sleep(30)
";
    let mut other = Command::new("unshare")
        .arg("--user")
        .arg(format!("--map-users=0:{me}:1"))
        .arg(format!("--map-users=1000:{uid5}:1"))
        .arg(format!("--map-groups=0:{my_gid}:1"))
        // A second range makes unshare use newgidmap, which leaves
        // setgroups allowed for --setgid.
        .arg(format!("--map-groups=1000:{gid5}:1"))
        .args([
            "--setuid", "0", "--setgid", "0", "python3", "-I", "-c", script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run unshare: {e}"));
    let mut line = String::new();
    {
        use std::io::BufRead as _;
        let out = other.stdout.as_mut().unwrap_or_else(|| panic!("stdout"));
        let _ = std::io::BufReader::new(out).read_line(&mut line);
    }
    let pid = other.id().to_string();
    let leader = real_ids(&pid);
    let runs = rt.join("runs");
    let taken = playpen::slots::take(u, g, &runs, &slots, &|_, _| Ok(()));
    let _ = other.kill();
    let _ = other.wait();
    assert_eq!(
        line, "switched\n",
        "the worker did not take slot 5's user ID"
    );
    assert_eq!(leader.0, me, "the leader should keep the caller's user ID");
    let n = playpen::slots::count(u, g);
    let (slot, seen) = match taken {
        Ok(t) => t,
        Err(why) if refused_for_foreign_processes_only(&why, n, 5, 0) => {
            let _ = std::fs::remove_dir_all(&rt);
            return;
        }
        Err(why) => panic!("{why}"),
    };
    assert!(seen.in_use_elsewhere.contains(&uid5), "{seen:?}");
    assert_ne!(slot.uid, uid5);
    slot.release(&runs).unwrap_or_else(|e| panic!("{e}"));
    drop(held);
    let _ = std::fs::remove_dir_all(&rt);
}

/// The report says what confined a native run, and it matches what the
/// kernel shows while the run is alive: the command's host user and group
/// IDs and its memory ceiling; it claims self diagnostics only (bn-1ze).
/// Twin: a default-profile report has no `native` object.
#[test]
fn the_report_names_the_native_layers_as_the_live_run_has_them() {
    use std::io::BufRead as _;
    require_native!();
    let dir = Scratch::new("report-layers", 0o700);
    let report = dir.0.join("report.json");
    let granted = dir.0.join("granted.txt");
    std::fs::write(&granted, "x").unwrap_or_else(|e| panic!("{e}"));
    let ws = dir.0.join("ws");
    std::fs::create_dir(&ws).unwrap_or_else(|e| panic!("{e}"));
    let token = format!("layers-{}", std::process::id());
    let extra_top = ["/srv", "/opt"]
        .into_iter()
        .find(|d| Path::new(d).is_dir())
        .unwrap_or_else(|| panic!("this test needs /srv or /opt on the host"));
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--memory-max",
            "300M",
        ])
        .arg("--ro")
        .arg(&granted)
        // A top-level directory the root has no other reason to have
        // (review cr-d15j48).
        .args(["--ro", extra_top])
        .arg("--workspace-copy")
        .arg(&ws)
        .arg("--report")
        .arg(&report)
        .args([
            "--",
            "sh",
            "-c",
            &format!("echo ready; read x; true {token}"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let mut line = String::new();
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap_or_else(|| panic!("stdout")));
    out.read_line(&mut line).unwrap_or_else(|e| panic!("{e}"));
    let me = nix::unistd::getuid().as_raw();
    // The command's sh: it has the token and is not playpen (the caller's).
    let command = processes_with(&token, false)
        .into_iter()
        .find(|pid| real_ids(pid).0 != me);
    let live_ids = command.as_deref().map(real_ids);
    let live_max = command.as_deref().map(|pid| {
        let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let path = cg
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .unwrap_or_default();
        std::fs::read_to_string(
            Path::new("/sys/fs/cgroup")
                .join(path.trim_start_matches('/'))
                .join("memory.max"),
        )
        .unwrap_or_default()
        .trim()
        .to_owned()
    });
    drop(child.stdin.take());
    let done = child.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let stderr = text(&done.stderr);
    assert_eq!(line, "ready\n", "{stderr}");
    assert!(done.status.success(), "{stderr}");
    let rep: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap_or_default())
            .unwrap_or_default();
    let n = &rep["native"];
    let (uid, gid) = live_ids.unwrap_or_else(|| panic!("no command process found: {stderr}"));
    assert_eq!(n["host_uid"].as_u64(), Some(u64::from(uid)), "{n}");
    assert_eq!(n["host_gid"].as_u64(), Some(u64::from(gid)), "{n}");
    assert_ne!(uid, me);
    assert_eq!(
        rep["resources"]["memory_max"]
            .as_u64()
            .map(|m| m.to_string()),
        live_max,
        "{rep}"
    );
    assert_layers(n);
    assert_installed(&rep, &granted);
    let entries = rep["native"]["root"]["entries"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for top in [&extra_top[1..], "usr", "home", "tmp"] {
        assert!(entries.iter().any(|e| e == top), "{top}: {entries:?}");
    }
    assert!(rep["native"]["root"].get("entries_error").is_none());
    assert!(!rep.to_string().contains("observed"), "{rep}");
    assert!(stderr.contains("(effects not assessed)"), "{stderr}");
}

/// The start line names the IDs the command runs as: those of the slot the
/// run took, not the ones planned before it took one (bn-3hp). A first run
/// holds a slot, so the second cannot have the first one free.
#[test]
fn the_start_line_names_the_ids_of_the_slot_the_run_took() {
    require_native!();
    let dir = grant_dir("start-ids");
    let mut holder = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--report"])
        .arg(dir.join("holder.json"))
        .args(["--", "sh", "-c", "echo held; cat > /dev/null"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let mut line = String::new();
    {
        use std::io::BufRead as _;
        let out = holder.stdout.take().unwrap_or_else(|| panic!("no stdout"));
        std::io::BufReader::new(out)
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("{e}"));
    }
    assert_eq!(line, "held\n");
    let second = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--report"])
        .arg(dir.join("second.json"))
        .args(["--", "true"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    drop(holder.stdin.take());
    let held = holder.wait_with_output().unwrap_or_else(|e| panic!("{e}"));
    let stderr = text(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    assert!(held.status.success(), "{}", text(&held.stderr));
    let ids = |f: &str| {
        let r: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(f)).unwrap_or_default())
                .unwrap_or_default();
        (
            r["native"]["host_uid"].as_u64(),
            r["native"]["host_gid"].as_u64(),
        )
    };
    let (first, (Some(uid), Some(gid))) = (ids("holder.json"), ids("second.json")) else {
        panic!("the second report names no IDs: {stderr}");
    };
    assert_ne!(first, (Some(uid), Some(gid)), "two live runs shared IDs");
    let said = format!("the command runs as user ID {uid} and group ID {gid} ");
    assert!(stderr.contains(&said), "wanted {said:?} in: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The native object's fixed claims and layers.
fn assert_layers(n: &serde_json::Value) {
    assert_eq!(n["profile"], "native");
    assert_eq!(n["identity"], "subordinate");
    assert_eq!(n["observation"], "self diagnostics");
    assert_eq!(n["effect_coverage"], "not_assessed");
    assert_eq!(
        n["landlock"]["abi"].as_u64(),
        playpen::landlock::abi().map(u64::from)
    );
    let usr = n["landlock"]["rules"]
        .as_array()
        .and_then(|r| r.iter().find(|x| x["path"] == "/usr"))
        .unwrap_or_else(|| panic!("{n}"));
    assert_eq!(
        usr["rights"],
        serde_json::json!(["EXECUTE", "READ_FILE", "READ_DIR"])
    );
    assert!(
        n["seccomp"]["instructions"].as_u64().unwrap_or(0) > 10,
        "{n}"
    );
    let ours = playpen::seccomp::program().unwrap_or_default();
    assert_eq!(
        n["seccomp"]["digest"],
        playpen::seccomp::digest(&ours),
        "{n}"
    );
    assert_eq!(
        n["seccomp"]["instructions"].as_u64(),
        u64::try_from(ours.len()).ok(),
        "{n}"
    );
    assert!(n["seccomp"].get("error").is_none(), "{n}");
    assert!(
        n["root"]["entries"]
            .as_array()
            .is_some_and(|e| e.iter().any(|x| x == "usr")),
        "{n}"
    );
    assert_eq!(n["limits_reached"], serde_json::json!([]));
}

/// A default-profile report has no `native` object (bn-1ze).
#[test]
fn a_default_report_has_no_native_object() {
    require_native!();
    let dir = Scratch::new("report-default", 0o700);
    let report = dir.0.join("report.json");
    let out = Command::new(bin())
        .args(["run", "--no-network", "--report"])
        .arg(&report)
        .args(["--", "true"])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let rep: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report).unwrap_or_default())
            .unwrap_or_default();
    assert!(rep.get("native").is_none(), "{rep}");
    assert!(rep.get("outcome").is_some(), "{rep}");
}

/// The rules as installed and the copy's disposition (review cr-d15j48).
fn assert_installed(rep: &serde_json::Value, granted: &Path) {
    // As installed: `/` with REFER first, a granted file with the rights a
    // file can have only, the workspace copy gone (review cr-d15j48).
    let n = &rep["native"];
    let rules = n["landlock"]["rules"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        rules.first(),
        Some(&serde_json::json!({"path": "/", "rights": ["REFER"]})),
        "{n}"
    );
    let file = rules
        .iter()
        .find(|r| r["path"] == granted.to_str().unwrap_or("-"))
        .unwrap_or_else(|| panic!("{n}"));
    assert_eq!(
        file["rights"],
        serde_json::json!(["EXECUTE", "READ_FILE"]),
        "{n}"
    );
    assert!(n["landlock"].get("error").is_none(), "{n}");
    assert_eq!(n["workspace"], "copy, discarded", "{n}");
    assert_eq!(rep["workspace"]["removed"], true);
}

/// [`run_shmem`] up to date, for a run whose command waits and so charges
/// nothing more: the readings, each 20 ms after the last, until two equal
/// ones in a row of at least `want`, or for 5 s (bn-1dhv). The kernel
/// brings `memory.stat` up to date on a read only past a count of pending
/// updates. After another reader's flush in the middle of the fill, which
/// a loaded host makes likely, the rest of the fill can be below that
/// count, and a reading then lacks it (7,782,400 of 8,384,512 bytes); one
/// a little later has it. The kernel's own flush, every 2 s, brings every
/// group up to date, so a charge still short after 5 s is short.
fn run_shmem_settled(pid: u32, want: u64) -> Vec<u64> {
    let mut seen = vec![run_shmem(pid)];
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline
        && (seen.len() < 2
            || seen[seen.len() - 1] != seen[seen.len() - 2]
            || seen[seen.len() - 1] < want)
    {
        std::thread::sleep(Duration::from_millis(20));
        seen.push(run_shmem(pid));
    }
    seen
}

/// The readings of the run's shmem once the command said, in `seen`, how
/// much it wrote: up to date, they have that much more than `held` had.
fn shmem_when_filled(pid: u32, seen: &str, held: Option<&[u64]>) -> Vec<u64> {
    let filled = line_of(seen, "FILLED ")
        .split(' ')
        .next()
        .and_then(|w| w.parse::<u64>().ok())
        .unwrap_or(0);
    let before = held.and_then(|h| h.last().copied()).unwrap_or(0);
    run_shmem_settled(pid, before + filled)
}

/// Bytes of tmpfs and shared memory charged to the run's group: `shmem` in
/// `memory.stat` of `run`, the sibling of the group `sup` that playpen
/// (`pid`) is in.
fn run_shmem(pid: u32) -> u64 {
    let own = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
    let sup = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap_or_else(|| panic!("no cgroup: {own}"));
    let stat = Path::new("/sys/fs/cgroup")
        .join(sup.trim_start_matches('/'))
        .with_file_name("run")
        .join("memory.stat");
    let text = std::fs::read_to_string(&stat)
        .unwrap_or_else(|e| panic!("{}: {e} ({own})", stat.display()));
    line_of(&text, "shmem ")
        .parse()
        .unwrap_or_else(|e| panic!("shmem in {}: {e}", stat.display()))
}

/// The fill of `native_bounds_what_the_command_writes_in_a_copy_workspace`:
/// refused at the 8M bound, on a filesystem of that size, and charged as
/// tmpfs to the run's group (`held` before the fill, `full` at the bound:
/// the readings of [`run_shmem_settled`], the last of which counts).
fn assert_filled_to_the_bound_in_memory(seen: &str, held: &[u64], full: &[u64]) {
    let (Some(&held_now), Some(&full_now)) = (held.last(), full.last()) else {
        panic!("no reading of the run's shmem\n{seen}");
    };
    let filled_line = line_of(seen, "FILLED ");
    let mut filled_words = filled_line
        .split(' ')
        .map(|w| w.parse().unwrap_or(u64::MAX));
    let (filled, free_blocks) = (
        filled_words.next().unwrap_or(u64::MAX),
        filled_words.next().unwrap_or(u64::MAX),
    );
    // Seen from outside: the bytes the command wrote are memory of this
    // run's group, at least what it wrote and not past the bound by more
    // than a few pages. Written to host storage they would be page cache,
    // not shmem, and this delta would be about zero.
    let charged = full_now.saturating_sub(held_now);
    // The readings in order, a run of equal ones as `value x count`.
    let readings = |r: &[u64]| {
        r.chunk_by(|a, b| a == b)
            .map(|run| format!("{} x{}", run[0], run.len()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    eprintln!(
        "run's shmem: [{}] before the fill, [{}] at the bound, {charged} charged; the command wrote {filled}",
        readings(held),
        readings(full)
    );
    assert!(
        charged >= filled && charged <= (8 << 20) + (256 << 10),
        "the run's group gained {charged} bytes of shmem while the command wrote {filled} bytes\n{seen}"
    );
    // The workspace's filesystem, seen by the command: an overlay reports
    // its upper layer's, which must be the bound's 8 MiB, full at the
    // bound. On host storage it would report the host's size and space.
    let size: Vec<u64> = line_of(seen, "SIZE ")
        .split(' ')
        .map(|w| w.parse().unwrap_or(0))
        .collect();
    assert_eq!(
        size.iter().product::<u64>(),
        8 << 20,
        "the workspace's filesystem has {size:?} blocks and block size, not the 8M bound\n{seen}"
    );
    assert_eq!(
        free_blocks, 0,
        "the workspace's filesystem has {free_blocks} blocks free at the bound\n{seen}"
    );
    let dd = line_of(seen, "DD rc=");
    assert!(
        dd.starts_with("1 ") && dd.contains("No space left on device"),
        "dd was not refused: {dd}\n{seen}"
    );
    assert!(
        filled <= 8 << 20,
        "{filled} bytes written past the 8M bound\n{seen}"
    );
    assert!(
        filled > (8 << 20) - (64 << 10),
        "refused at {filled} bytes, short of the 8M bound\n{seen}"
    );
}

/// A copy workspace's changes are bounded (bn-2z7) and held in the run's
/// memory (bn-127t): the command writes until refused and gets `ENOSPC` at
/// `--write-max`; what it wrote is charged as tmpfs to the run's own
/// cgroup, and the workspace's filesystem has the bound's size and no
/// room left, so writes landing on host storage would show; it then makes
/// empty files until the inode bound refuses one; the run ends normally,
/// the tree is unchanged, and the report and start line give the bound.
/// Nothing here depends on the host's free space, which other processes
/// move.
#[test]
fn native_bounds_what_the_command_writes_in_a_copy_workspace() {
    use std::io::BufRead as _;
    use std::io::Read as _;
    use std::io::Write as _;
    require_native!();
    let (tree, cache) = workspace_tree("bounded");
    let before = manifest(&tree);
    // With --json the command's output is on stderr, beside playpen's.
    let script = "echo \"SMALL $(echo small > small && cat small)\" >&2; \
                  echo \"SIZE $(stat -f -c '%b %S' .)\" >&2; read x; \
                  out=$(dd if=/dev/zero of=fill bs=1M count=64 2>&1); echo \"DD rc=$? $out\" | tr '\\n' ' ' >&2; echo >&2; \
                  echo \"FILLED $(stat -c %s fill) $(stat -f -c %a .)\" >&2; read x; rm fill small; \
                  i=0; while [ $i -lt 5000 ]; do true 2>/dev/null >\"e$i\" || break; i=$((i+1)); done; \
                  echo \"CREATED $i\" >&2; echo \"LAST $(true 2>&1 >again)\" >&2";
    let mut child = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--json",
            "--write-max",
            "8M",
            "--workspace-copy",
        ])
        .arg(&tree)
        .args(["--", "sh", "-c", script])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let pid = child.id();
    let mut stdin = child.stdin.take().unwrap_or_else(|| panic!("stdin"));
    let mut stderr =
        std::io::BufReader::new(child.stderr.take().unwrap_or_else(|| panic!("stderr")));
    let mut seen = String::new();
    // Reads stderr up to a line starting with `key`; false at its end.
    let mut until = |key: &str, seen: &mut String| {
        let mut line = String::new();
        while stderr.read_line(&mut line).unwrap_or(0) > 0 {
            seen.push_str(&line);
            if line.starts_with(key) {
                return true;
            }
            line.clear();
        }
        false
    };
    // The command waits before it fills the workspace and while it is full;
    // at the bound, the reading waits for what it says it wrote. Before the
    // fill nothing says what to wait for: that reading, a few pages, can
    // stay that many pages low under load (0 or 20480 of 24576 seen), which
    // overstates the charge by as much, far less than the fill.
    let held = until("SIZE ", &mut seen).then(|| run_shmem_settled(pid, 0));
    let _ = stdin.write_all(b"fill\n");
    let full = until("FILLED ", &mut seen).then(|| shmem_when_filled(pid, &seen, held.as_deref()));
    let _ = stdin.write_all(b"go on\n");
    drop(stdin);
    let _ = stderr.read_to_string(&mut seen);
    let mut stdout = String::new();
    let _ = child
        .stdout
        .take()
        .map(|mut s| s.read_to_string(&mut stdout));
    let status = child.wait().unwrap_or_else(|e| panic!("{e}"));
    let (held, full) = (
        held.unwrap_or_else(|| panic!("never started: {seen}")),
        full.unwrap_or_else(|| panic!("never full: {seen}")),
    );
    assert_filled_to_the_bound_in_memory(&seen, &held, &full);
    assert_eq!(status.code(), Some(0), "{seen}");
    assert_eq!(line_of(&seen, "SMALL "), "small", "{seen}");
    let created: u64 = line_of(&seen, "CREATED ").parse().unwrap_or(u64::MAX);
    assert!(
        created <= 2048,
        "{created} files past the 2048-inode bound\n{seen}"
    );
    assert!(
        line_of(&seen, "LAST ").contains("No space left on device"),
        "{seen}"
    );
    assert!(
        seen.contains("at most 8M and 2048 inodes (--write-max")
            && seen.contains("held in memory on a tmpfs no host path reaches"),
        "{seen}"
    );
    assert_eq!(manifest(&tree), before, "the tree was written");
    let report = json_after(&stdout);
    assert_eq!(report["workspace"]["mode"], "copy", "{report}");
    assert_eq!(
        report["workspace"]["upper"]["held_in"], "memory",
        "{report}"
    );
    assert_eq!(
        report["workspace"]["upper"]["max_bytes"],
        8 << 20,
        "{report}"
    );
    assert_eq!(report["workspace"]["upper"]["max_inodes"], 2048, "{report}");
    assert_eq!(report["workspace"]["removed"], true, "{report}");
    assert_eq!(runs_left(&cache), Vec::<std::path::PathBuf>::new());
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

/// The cost of the bound (bn-2z7): the copy is an overlay's lower layer, so
/// `rename(2)` of a directory that came from the tree fails with `EXDEV`,
/// which the start line names; `mv` falls back to copying and works, and so
/// does renaming a file or a directory the command made.
#[test]
fn native_says_a_copy_workspace_cannot_rename_a_directory_from_the_tree() {
    require_native!();
    let (tree, cache) = workspace_tree("exdev");
    let script = "python3 -c 'import os; os.rename(\"src\", \"src2\")'; echo \"DIR rc=$?\"; \
                  mv src src3; echo \"MV rc=$?\"; \
                  mkdir made && mv made made2; echo \"NEW rc=$?\"; \
                  mv rename-me renamed; echo \"FILE rc=$?\"";
    let out = Command::new(bin())
        .args([
            "run",
            "--profile",
            "native",
            "--no-network",
            "--workspace-copy",
        ])
        .arg(&tree)
        .args(["--", "sh", "-c", script])
        .env("XDG_CACHE_HOME", &cache)
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_ne!(line_of(&stdout, "DIR rc="), "0", "{stdout}{stderr}");
    assert!(stderr.contains("Invalid cross-device link"), "{stderr}");
    assert_eq!(line_of(&stdout, "MV rc="), "0", "{stdout}{stderr}");
    assert_eq!(line_of(&stdout, "NEW rc="), "0", "{stdout}{stderr}");
    assert_eq!(line_of(&stdout, "FILE rc="), "0", "{stdout}{stderr}");
    assert!(
        stderr.contains("renaming a directory that came from the tree fails (EXDEV"),
        "{stderr}"
    );
    assert!(tree.join("src/deep/lib.rs").exists() && tree.join("rename-me").exists());
    let _ = std::fs::remove_dir_all(tree.parent().unwrap_or(&tree));
}

/// `playpen plan --format json --profile native ARGS`, which must succeed
/// and must not show `secret`.
fn native_plan(args: &[&str], secret: &str) -> serde_json::Value {
    let out = Command::new(bin())
        .args(["plan", "--format", "json", "--profile", "native"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("plan");
    assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
    assert!(!text(&out.stdout).contains(secret), "{}", text(&out.stdout));
    serde_json::from_slice(&out.stdout).expect("plan JSON")
}

/// A native run of `printenv TOKEN` with `flags`, pinned to `digest`, is
/// refused before anything runs, and nothing it prints shows `secret`.
fn refused_pin(digest: &str, flags: &[&str], secret: &str) {
    let args = [
        &["--expect-plan", digest][..],
        flags,
        &["--", "printenv", "TOKEN"],
    ]
    .concat();
    let refused = run("native", &args);
    let stderr = text(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{flags:?}: {stderr}");
    assert!(
        stderr.contains("differs from current scope"),
        "{flags:?}: {stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(!stderr.contains(secret), "{stderr}");
    assert!(!text(&refused.stdout).contains(secret));
}

/// A native consumer of `plan` (bn-1odz): the preview is
/// `playpen.plan.v2` and names the authority the profile gives the
/// command, without the value of an `--env` given on the command line; a
/// run pinned to it starts, the same authority given another way keeps the
/// digest, and every change of that authority, or a default-profile
/// digest, is refused before anything runs, again without the value.
#[test]
fn a_native_plan_binds_the_profiles_authority() {
    use serde_json::json;
    require_native!();
    let dir = grant_dir("plan");
    let ro = dir.to_str().expect("UTF-8 grant path").to_owned();
    let sub = format!("{ro}/sub");
    let secret = "plan-secret-3f1c";
    let token = format!("TOKEN={secret}");
    let (net, mem, tasks) = (
        ["--no-network"],
        ["--memory-max", "1G"],
        ["--tasks-max", "256"],
    );
    let grant = ["--ro", ro.as_str()];
    let env = ["--env", token.as_str()];
    let cmd = ["--", "printenv", "TOKEN"];
    let p = native_plan(
        &[&net[..], &grant, &mem, &tasks, &env, &cmd].concat(),
        secret,
    );
    let native = &p["plan"]["native"];
    assert_eq!(p["plan"]["schema"], "playpen.plan.v2");
    assert_eq!(native["profile"], "native");
    assert_eq!(native["identity"], "subordinate");
    assert_eq!(native["ro"], json!([ro]));
    assert_eq!(native["workspace"], serde_json::Value::Null);
    assert_eq!(
        native["limits"],
        json!({"memory_max": 1u64 << 30, "tasks_max": 256})
    );
    assert_eq!(native["env"], json!([{"name": "TOKEN", "source": "given"}]));
    assert!(
        p["at_launch"]
            .as_str()
            .expect("at_launch")
            .contains("playpen.plan.v2")
    );
    let digest = p["digest"].as_str().expect("digest").to_owned();

    // The same authority given another way: the grant twice, the options
    // in another order, the ceiling in other units, another value for the
    // variable (values are not bound). It runs.
    let same = [
        &net[..],
        &grant,
        &grant,
        &tasks,
        &["--memory-max", "1024M"],
        &["--env", "TOKEN=another"],
        &cmd,
    ]
    .concat();
    assert_eq!(native_plan(&same, secret)["digest"], p["digest"]);
    let ran = run(
        "native",
        &[&["--expect-plan", digest.as_str()][..], &same].concat(),
    );
    assert_eq!(ran.status.code(), Some(0), "{}", text(&ran.stderr));
    assert_eq!(text(&ran.stdout).lines().next(), Some("another"));

    // Each change of the authority is refused.
    for flags in [
        [&net[..], &mem, &tasks, &env].concat(),
        [&net[..], &grant, &["--ro", &sub], &mem, &tasks, &env].concat(),
        [&net[..], &grant, &mem, &["--tasks-max", "257"], &env].concat(),
        [&net[..], &grant, &["--without-limits"], &env].concat(),
        [&net[..], &grant, &mem, &tasks, &["--env", "TOKEN"]].concat(),
        [
            &net[..],
            &grant,
            &mem,
            &tasks,
            &env,
            &["--identity", "caller"],
        ]
        .concat(),
        [
            &net[..],
            &grant,
            &mem,
            &tasks,
            &env,
            &["--workspace-copy", &sub],
        ]
        .concat(),
    ] {
        refused_pin(&digest, &flags, secret);
    }

    // A default-profile digest of the same command is v1 and does not
    // start a native run.
    let legacy = Command::new(bin())
        .args(["plan", "--format", "json", "--no-network"])
        .args(cmd)
        .output()
        .expect("default plan");
    let legacy: serde_json::Value = serde_json::from_slice(&legacy.stdout).expect("plan JSON");
    assert_eq!(legacy["plan"]["schema"], "playpen.plan.v1");
    refused_pin(legacy["digest"].as_str().expect("digest"), &net, secret);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Review cr-350qg5: the last `--env` for a name decides. A plan reviewed
/// with `--env TOKEN`, from a caller without `TOKEN`, must not let a run
/// pinned to it add `--env TOKEN=attacker` before the bare `--env TOKEN`
/// and have the command see that value. The default profile follows the
/// same rule.
#[test]
fn an_earlier_env_value_does_not_survive_a_last_bare_name() {
    require_native!();
    let cmd = ["--", "printenv", "TOKEN"];
    let planned = Command::new(bin())
        .args([
            "plan",
            "--format",
            "json",
            "--profile",
            "native",
            "--no-network",
        ])
        .args(["--env", "TOKEN"])
        .args(cmd)
        .env_remove("TOKEN")
        .stdin(Stdio::null())
        .output()
        .expect("plan");
    assert!(planned.status.success(), "{}", text(&planned.stderr));
    let p: serde_json::Value = serde_json::from_slice(&planned.stdout).expect("plan JSON");
    let digest = p["digest"].as_str().expect("digest");
    let attack = ["--env", "TOKEN=attacker", "--env", "TOKEN"];
    for profile in ["native", "default"] {
        let mut run = Command::new(bin());
        run.args(["run", "--profile", profile, "--no-network"]);
        if profile == "native" {
            run.args(["--expect-plan", digest]);
        }
        let out = run
            .args(attack)
            .args(cmd)
            .env_remove("TOKEN")
            .stdin(Stdio::null())
            .output()
            .expect("run");
        let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
        assert!(!stdout.contains("attacker"), "{profile}: {stdout}");
        assert!(!stderr.contains("attacker"), "{profile}: {stderr}");
        // It started (the pin matches) and printenv found no TOKEN.
        assert!(
            stderr.contains("command exited with status 1"),
            "{profile}: {stderr}"
        );
        assert_eq!(stdout.lines().next(), None, "{profile}: {stdout}");
    }
}

/// A host file's bytes and identity, read from outside the run (OBJ-02):
/// device, inode, link count, mode, owner, size, modification and change
/// times, and the SHA-256 of its bytes. A write, a truncation, a mode or
/// owner change, or a new or removed name for the inode changes it.
fn host_identity(path: &Path) -> String {
    use sha2::Digest as _;
    let m = std::fs::symlink_metadata(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let sum = sha2::Sha256::digest(&bytes)
        .iter()
        .fold(String::new(), |mut h, b| {
            use std::fmt::Write as _;
            let _ = write!(h, "{b:02x}");
            h
        });
    format!(
        "dev={} ino={} nlink={} mode={:o} uid={} gid={} size={} mtime={}.{} ctime={}.{} sha256={sum}",
        m.dev(),
        m.ino(),
        m.nlink(),
        m.mode(),
        m.uid(),
        m.gid(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec()
    )
}

/// A file only a hard link in the tested place leads to: in `dir`, with
/// `bytes`, writable by every ID, so only playpen keeps a command from
/// writing it.
fn writable_host_file(dir: &Path, bytes: &str) -> PathBuf {
    let f = dir.join("host-file");
    std::fs::write(&f, bytes).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666))
        .unwrap_or_else(|e| panic!("{e}"));
    f
}

/// OBJ-02 (docs/sandbox-plan.md §16.2), the workspace: a file in a
/// `--workspace-copy` tree that is a hard link to a host file outside the
/// tree is copied, not linked. The command writes it by its name in the
/// tree and reads the write back, the paired control that the write
/// happened, in the private copy; the host file at its own path is absent
/// inside, and keeps its bytes and identity, checked from outside. The
/// report counts as hard links the further names inside the tree only
/// (`pair-b`): the alias's other name, outside the tree, adds none.
#[test]
fn native_copy_takes_a_write_to_a_hard_link_and_the_host_file_it_links_does_not() {
    require_native!();
    for identity in ["subordinate", "caller"] {
        let base = grant_dir(&format!("obj02-copy-{identity}"));
        let tree = base.join("project");
        std::fs::create_dir_all(&tree).unwrap_or_else(|e| panic!("{e}"));
        let host = writable_host_file(&base, "host-bytes\n");
        std::fs::hard_link(&host, tree.join("alias")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(tree.join("pair-a"), "pair\n").unwrap_or_else(|e| panic!("{e}"));
        std::fs::hard_link(tree.join("pair-a"), tree.join("pair-b"))
            .unwrap_or_else(|e| panic!("{e}"));
        let cache = base.join("cache");
        std::fs::create_dir_all(&cache).unwrap_or_else(|e| panic!("{e}"));
        let before = host_identity(&host);
        let tree_before = manifest(&tree);
        let h = host.display();
        let script = format!(
            "echo \"before=$(cat alias)\"; echo copied >> alias; echo \"write=$?\"; \
             echo \"after=$(tr '\\n' ' ' < alias)\"; echo \"host-read=$(cat '{h}' 2>&1)\""
        );
        let out = Command::new(bin())
            .args([
                "run",
                "--profile",
                "native",
                "--identity",
                identity,
                "--no-network",
                "--json",
                "--workspace-copy",
            ])
            .arg(&tree)
            .args(["--", "sh", "-c", &script])
            .env("XDG_CACHE_HOME", &cache)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        let stderr = text(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "{identity}: {stderr}");
        let line = |k: &str| line_of(&stderr, k);
        assert_eq!(line("before="), "host-bytes", "{identity}: {stderr}");
        assert_eq!(line("write="), "0", "{identity}: {stderr}");
        assert_eq!(line("after="), "host-bytes copied", "{identity}: {stderr}");
        assert!(
            line("host-read=").ends_with("No such file or directory"),
            "{identity}: the host file is in the root: {stderr}"
        );
        assert_eq!(
            host_identity(&host),
            before,
            "{identity}: the host file changed"
        );
        assert_eq!(manifest(&tree), tree_before, "{identity}: the tree changed");
        let report = json_after(&text(&out.stdout));
        let ws = &report["workspace"];
        assert_eq!(ws["files"], 2, "{identity}: {report}");
        assert_eq!(ws["hard_links"], 1, "{identity}: {report}");
        assert_eq!(ws["removed"], true, "{identity}: {report}");
        let left = runs_left(&cache);
        assert!(left.is_empty(), "{identity}: left behind {left:?}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// OBJ-02, a grant: a file in a `--ro` grant that is a hard link to a host
/// file outside every grant is admitted read-only, as the grant's own
/// content. Reading it through the grant succeeds (the permitted twin);
/// every way of changing it fails with "Read-only file system", though the
/// file is writable by every ID; the host file at its own path is absent
/// inside, and keeps its bytes and identity, checked from outside.
#[test]
fn native_grant_admits_a_hard_link_to_an_outside_file_read_only() {
    require_native!();
    let base = grant_dir("obj02-grant-link");
    let grant = base.join("grant");
    std::fs::create_dir(&grant).unwrap_or_else(|e| panic!("{e}"));
    let host = writable_host_file(&base, "host-bytes\n");
    let alias = grant.join("alias");
    std::fs::hard_link(&host, &alias).unwrap_or_else(|e| panic!("{e}"));
    let before = host_identity(&host);
    let (a, g, h) = (alias.display(), grant.display(), host.display());
    let script = format!(
        "echo \"read=$(cat '{a}')\"; \
         echo more >> '{a}'; echo \"append=$?\"; \
         printf '' > '{a}'; echo \"truncate=$?\"; \
         chmod 600 '{a}'; echo \"chmod=$?\"; \
         ln '{a}' '{g}/again'; echo \"link=$?\"; \
         rm -f '{a}'; echo \"remove=$?\"; \
         echo \"host-read=$(cat '{h}' 2>&1)\"; echo \"reread=$(cat '{a}')\""
    );
    let out = Command::new(bin())
        .args(["run", "--profile", "native", "--no-network", "--ro"])
        .arg(&grant)
        .args(["--", "sh", "-c", &script])
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let line = |k: &str| line_of(&stdout, k);
    assert_eq!(line("read="), "host-bytes", "{stdout}{stderr}");
    for change in ["append", "truncate", "chmod", "link", "remove"] {
        assert_ne!(
            line(&format!("{change}=")),
            "0",
            "{change}: {stdout}{stderr}"
        );
    }
    assert!(
        stderr.contains(&format!("{a}: Read-only file system")),
        "not refused as read-only: {stderr}"
    );
    assert!(
        line("host-read=").ends_with("No such file or directory"),
        "the host file is in the root: {stdout}"
    );
    assert_eq!(line("reread="), "host-bytes", "{stdout}{stderr}");
    assert_eq!(host_identity(&host), before, "the host file changed");
    assert!(!grant.join("again").exists());
    let _ = std::fs::remove_dir_all(&base);
}

/// OBJ-02, a symbolic link: a link in a `--ro` grant to a host file outside
/// every grant, writable by every ID, leads to nothing of the host's. The
/// target is absent inside (`stat` and `cat` find no such file); a write
/// through the link either fails or makes a file of the run's own (a
/// device and inode that are not the host file's), and the host file keeps
/// its bytes and identity. Its twin grants the target as well: the link
/// then reaches the host file itself, admitted read-only (readable, the
/// host's device and inode, a write refused as "Read-only file system").
#[test]
fn native_symlink_in_a_grant_reaches_no_writable_host_file_and_a_granted_target_only_reads() {
    require_native!();
    let base = grant_dir("obj02-grant-symlink");
    let grant = base.join("grant");
    std::fs::create_dir(&grant).unwrap_or_else(|e| panic!("{e}"));
    let target = writable_host_file(&base, "target-bytes\n");
    let sym = grant.join("link");
    std::os::unix::fs::symlink(&target, &sym).unwrap_or_else(|e| panic!("{e}"));
    let before = host_identity(&target);
    let host_inode = {
        let m = std::fs::metadata(&target).unwrap_or_else(|e| panic!("{e}"));
        format!("{}:{}", m.dev(), m.ino())
    };
    let names = || {
        let mut v: Vec<_> = std::fs::read_dir(&base)
            .unwrap_or_else(|e| panic!("{e}"))
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .collect();
        v.sort();
        v
    };
    let names_before = names();
    let l = sym.display();
    let script = format!(
        "echo \"before=$(stat -L -c %d:%i '{l}' 2>&1)\"; echo \"read=$(cat '{l}' 2>&1)\"; \
         echo written >> '{l}'; echo \"write=$?\"; \
         echo \"after=$(stat -L -c %d:%i '{l}' 2>&1)\""
    );
    let run_with = |extra: &[&Path]| {
        let mut cmd = Command::new(bin());
        cmd.args(["run", "--profile", "native", "--no-network", "--ro"])
            .arg(&grant);
        for p in extra {
            cmd.arg("--ro").arg(p);
        }
        let out = cmd
            .args(["--", "sh", "-c", &script])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run playpen: {e}"));
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        (text(&out.stdout), text(&out.stderr))
    };

    // Absent: the link's target is not in the root.
    let (stdout, stderr) = run_with(&[]);
    let line = |k: &str| line_of(&stdout, k);
    assert!(
        line("before=").ends_with("No such file or directory"),
        "the target is in the root: {stdout}{stderr}"
    );
    assert!(
        line("read=").ends_with("No such file or directory"),
        "the target was read: {stdout}{stderr}"
    );
    let after = line("after=");
    eprintln!("absent target: write={} after={after}", line("write="));
    if line("write=") == "0" {
        assert_ne!(after, host_inode, "the write reached the host file");
        assert!(
            !after.contains("No such file"),
            "a write that succeeded made nothing: {stdout}{stderr}"
        );
    } else {
        assert!(
            after.ends_with("No such file or directory"),
            "{stdout}{stderr}"
        );
    }
    assert_eq!(host_identity(&target), before, "the host file changed");
    assert_eq!(names(), names_before, "the host directory changed");

    // Admitted read-only: the target granted too.
    let (stdout, stderr) = run_with(&[&target]);
    let line = |k: &str| line_of(&stdout, k);
    assert_eq!(line("before="), host_inode, "{stdout}{stderr}");
    assert_eq!(line("read="), "target-bytes", "{stdout}{stderr}");
    assert_ne!(line("write="), "0", "{stdout}{stderr}");
    assert!(
        stderr.contains(&format!("{l}: Read-only file system")),
        "not refused as read-only: {stderr}"
    );
    assert_eq!(line("after="), host_inode, "{stdout}{stderr}");
    assert_eq!(host_identity(&target), before, "the host file changed");
    assert_eq!(names(), names_before, "the host directory changed");
    let _ = std::fs::remove_dir_all(&base);
}

/// OBJ-02, a bind alias: a writable host directory bound below a `--ro`
/// grant is refused before anything runs (a read-only bind of the grant
/// would not cover it), and one bound into a `--workspace-copy` tree is left
/// out of the copy, absent inside, and the report says so. Each has its
/// twin without the bind. The bind needs root in a mount namespace the run
/// starts from, so the fake host makes it; the bound file keeps its bytes
/// and identity, checked from outside.
#[test]
fn native_refuses_a_bind_alias_in_a_grant_and_leaves_one_out_of_a_copy() {
    let Some(host) = FakeHost::new("obj02-bind") else {
        return;
    };
    let writable = host.path("writable");
    std::fs::create_dir(&writable).unwrap_or_else(|e| panic!("{e}"));
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777))
        .unwrap_or_else(|e| panic!("{e}"));
    let bound = writable_host_file(&writable, "bound-bytes\n");
    for top in ["grant", "tree"] {
        std::fs::create_dir_all(host.path(top).join("alias")).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(host.path(top).join("own"), "own\n").unwrap_or_else(|e| panic!("{e}"));
    }
    let before = host_identity(&bound);
    let bind = |to: &'static str| [("FAKE_BIND_FROM", "writable"), ("FAKE_BIND_TO", to)];

    // A grant with the bind below it is refused; its twin runs.
    let g = host.path("grant");
    let gs = g.display().to_string();
    let script = format!(
        "echo \"own=$(cat '{gs}/own')\"; echo \"alias=$(ls -A '{gs}/alias' | tr '\\n' ' ')\"; \
         echo x >> '{gs}/alias/host-file'; echo \"write=$?\""
    );
    let args = [
        "run",
        "--profile",
        "native",
        "--no-network",
        "--ro",
        &gs,
        "--",
        "sh",
        "-c",
        &script,
    ];
    let out = host.run_env("--clear-groups", &bind("grant/alias"), &args);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_ne!(out.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains(&format!("{gs} has mounts below it ({gs}/alias)")),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    assert!(!stdout.contains("own="), "{stdout}");
    assert_eq!(host_identity(&bound), before, "the bound file changed");
    let out = host.run("--clear-groups", &args);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(line_of(&stdout, "own="), "own", "{stdout}{stderr}");
    assert_eq!(line_of(&stdout, "alias="), "", "{stdout}{stderr}");
    assert_ne!(line_of(&stdout, "write="), "0", "{stdout}{stderr}");

    // A copy of a tree with the bind in it leaves the bind out; its twin
    // copies the empty directory the bind covers, and the command writes
    // there, in its copy.
    let t = host.path("tree");
    let ts = t.display().to_string();
    let script = "echo \"own=$(cat own)\"; echo \"alias=$(ls -A alias 2>&1 | tr '\\n' ' ')\"; \
                  echo x >> alias/host-file; echo \"write=$?\"";
    let args = [
        "run",
        "--profile",
        "native",
        "--no-network",
        "--json",
        "--workspace-copy",
        &ts,
        "--",
        "sh",
        "-c",
        script,
    ];
    let out = host.run_env("--clear-groups", &bind("tree/alias"), &args);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(line_of(&stderr, "own="), "own", "{stderr}");
    assert!(
        line_of(&stderr, "alias=").ends_with("No such file or directory"),
        "the bind came into the copy: {stderr}"
    );
    assert_ne!(line_of(&stderr, "write="), "0", "{stderr}");
    let report = json_after(&text(&out.stdout));
    assert_eq!(
        report["workspace"]["skipped"],
        serde_json::json!(["alias (another filesystem)"]),
        "{report}"
    );
    assert_eq!(host_identity(&bound), before, "the bound file changed");
    let out = host.run("--clear-groups", &args);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(line_of(&stderr, "alias="), "", "{stderr}");
    assert_eq!(line_of(&stderr, "write="), "0", "{stderr}");
    let report = json_after(&text(&out.stdout));
    assert_eq!(
        report["workspace"]["skipped"],
        serde_json::Value::Null,
        "{report}"
    );
    assert!(
        !t.join("alias/host-file").exists(),
        "the copy's write reached the tree"
    );
    assert_eq!(host_identity(&bound), before, "the bound file changed");
}

// ------------------------------------------------------------ ADM-02 ----

/// The command of the ADM-02 launches. Its first action is the record of
/// its own state, made with shell built-ins only, so that no other program
/// runs before it: the `Uid`, `Gid`, `CapEff`, `NoNewPrivs`, `Seccomp` and
/// `Seccomp_filters` lines of its own `/proc/self/status`, its cgroup, its user and group ID
/// maps, then a write to `/open` (the directory `PLAYPEN_TEST_OPEN_DIR=on`
/// adds: mode 777 on the root's read-write tmpfs, outside every Landlock
/// rule) and a listing of
/// `/` (a `/*` glob, which Landlock leaves unexpanded). Then it waits for
/// the test to close its standard input, so the test can also look at it
/// from outside while it runs.
const ADM02_SCRIPT: &str = "\
while IFS= read -r l; do case $l in Uid:*|Gid:*|CapEff:*|NoNewPrivs:*|Seccomp:*|Seccomp_filters:*) printf 'adm02 %s\\n' \"$l\";; esac; done </proc/self/status
while IFS= read -r l; do printf 'adm02 cgroup %s\\n' \"$l\"; done </proc/self/cgroup
while IFS= read -r l; do printf 'adm02 uid_map %s\\n' \"$l\"; done </proc/self/uid_map
while IFS= read -r l; do printf 'adm02 gid_map %s\\n' \"$l\"; done </proc/self/gid_map
if true >/open/adm02; then echo 'adm02 open_write=done'; else echo 'adm02 open_write=refused'; fi
set -- /*; printf 'adm02 root_list=%s\\n' \"$1\"
echo 'adm02 end'
read -r done || true
";

/// The release points of a native launch that the test can see from
/// outside, in the order the launch passes them, and what shows each one:
///
/// 0. `launcher-in-scope`: P's own cgroup is its scope's `sup` group, so
///    the run's `run` group exists (P may still be setting its ceilings);
///    P has not forked C.
/// 1. `setup-forked`: C, P's child, exists.
/// 2. `ids-mapped`: C's `uid_map` maps the command's ID (`newuidmap` has
///    run); C loads the ruleset and says "ready" after this.
/// 3. `released`: C has read P's "go": it has made itself not dumpable,
///    the first thing it does after "go" under `--no-network`, so the
///    test may no longer read its `/proc/PID/environ`; I does not exist
///    yet. Aimed at this
///    point, the test stops C as soon as it sees the change
///    ([`adm02_stop_at_release`]).
/// 4. `init`: I, process 1 of the run's PID namespace (its `NSpid`),
///    exists.
/// 5. `exec-pending`: X, another process of that namespace, exists and
///    still runs playpen: it drops its IDs, sets `no_new_privs`, Landlock
///    and the system call filter, and then execs the command.
const ADM02_POINTS: [&str; 6] = [
    "launcher-in-scope",
    "setup-forked",
    "ids-mapped",
    "released",
    "init",
    "exec-pending",
];

/// What one look at a launch found.
struct Adm02Seen {
    /// The last release point passed (index into [`ADM02_POINTS`]), or 6
    /// once the command runs; `None` before the first.
    stage: Option<usize>,
    /// P's scope, when P is in its `sup` group.
    scope: Option<String>,
    /// The PIDs of the command's processes.
    commands: Vec<i32>,
    /// C, once P is in its scope.
    setup: Option<i32>,
    tree: Vec<RunProc>,
}

fn adm02_cgroup(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_owned)
}

/// Whether C has read P's "go": the first thing C does after it, under
/// `--no-network`, is to make itself not dumpable, and from then on the
/// test may no longer read its `/proc/PID/environ`. `None` when C is gone.
fn adm02_go_read(c: i32) -> Option<bool> {
    match std::fs::read(format!("/proc/{c}/environ")) {
        Ok(_) => Some(false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Some(true),
        Err(_) => None,
    }
}

/// Waits, looking without pause, until C has read P's "go"
/// ([`adm02_go_read`]), and stops C at once, so that a hold at
/// `released` finds it before it forks the DNS stub and S; a look at the
/// whole run takes too long for that. Gives up after 30 s or when C is
/// gone.
fn adm02_stop_at_release(c: i32) -> bool {
    use nix::sys::signal::{Signal, kill};
    let until = Instant::now() + Duration::from_secs(30);
    while Instant::now() < until {
        match adm02_go_read(c) {
            Some(true) => return kill(nix::unistd::Pid::from_raw(c), Signal::SIGSTOP).is_ok(),
            Some(false) => std::hint::spin_loop(),
            None => return false,
        }
    }
    false
}

/// A hold at `released`: stops C when it reads "go"
/// ([`adm02_stop_at_release`]) and holds the run there, or lets C go on
/// if the look then does not find the launch at `released`.
fn adm02_hold_at_release(p: i32, token: &str, c: i32) -> Option<Adm02Held> {
    if !adm02_stop_at_release(c) {
        return None;
    }
    if adm02_observe(p, token).stage == Some(3) {
        return Some(adm02_hold(p, token, 3));
    }
    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(c), nix::sys::signal::SIGCONT);
    None
}

/// The `NSpid` line of a process: its PID in each PID namespace, the
/// outermost first.
fn adm02_nspid(pid: i32) -> Vec<String> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or_else(Vec::new, |v| {
            v.split_whitespace().map(str::to_owned).collect()
        })
}

/// X: a process of the run in the run's own PID namespace, not its init,
/// that still runs playpen.
fn adm02_is_x(r: &RunProc) -> bool {
    let ns = adm02_nspid(r.pid);
    ns.len() >= 2 && ns.last().is_some_and(|n| n != "1") && comm(r.pid) == "playpen"
}

fn adm02_observe(p: i32, token: &str) -> Adm02Seen {
    let tree = run_tree(p);
    let scope = adm02_cgroup(p).and_then(|c| c.strip_suffix("/sup").map(str::to_owned));
    let named = |r: &&RunProc| comm(r.pid) == "playpen";
    // Before P is in its scope, a child of P is a helper's fork (the scope
    // request), not C.
    let setup = scope
        .as_ref()
        .and_then(|_| tree.iter().filter(|r| r.depth == 1).find(named));
    let mapped = setup.is_some_and(|c| {
        std::fs::read_to_string(format!("/proc/{}/uid_map", c.pid))
            .unwrap_or_default()
            .lines()
            .any(|l| l.split_whitespace().next() == Some("1000"))
    });
    let commands: Vec<i32> = tree
        .iter()
        .filter(|r| {
            let line = std::fs::read(format!("/proc/{}/cmdline", r.pid)).unwrap_or_default();
            let args: Vec<&[u8]> = line.split(|&b| b == 0).collect();
            args.len() >= 4
                && args[0] == b"sh"
                && args[1] == b"-c"
                && args[2] == ADM02_SCRIPT.as_bytes()
                && args[3] == token.as_bytes()
        })
        .map(|r| r.pid)
        .collect();
    let init = || {
        tree.iter().any(|r| {
            let ns = adm02_nspid(r.pid);
            ns.len() >= 2 && ns.last().is_some_and(|n| n == "1")
        })
    };
    let stage = if !commands.is_empty() {
        Some(6)
    } else if tree.iter().any(adm02_is_x) {
        Some(5)
    } else if init() {
        Some(4)
    } else if mapped && setup.is_some_and(|c| adm02_go_read(c.pid) == Some(true)) {
        Some(3)
    } else if mapped {
        Some(2)
    } else if setup.is_some() {
        Some(1)
    } else if scope.is_some() {
        Some(0)
    } else {
        None
    };
    Adm02Seen {
        stage,
        scope,
        commands,
        setup: setup.map(|c| c.pid),
        tree,
    }
}

/// A process's state as `/proc` shows it to the test, outside the run:
/// `Uid`, `Gid`, `CapEff`, `NoNewPrivs`, `Seccomp`, `Seccomp_filters` and
/// its cgroup, one `key=value` each.
fn adm02_outside(pid: i32) -> Option<String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let mut fields = Vec::new();
    for key in [
        "Uid",
        "Gid",
        "CapEff",
        "NoNewPrivs",
        "Seccomp",
        "Seccomp_filters",
    ] {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))?
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(",");
        fields.push(format!("{key}={value}"));
    }
    fields.push(format!("cgroup={}", adm02_cgroup(pid)?));
    Some(fields.join(" "))
}

/// The value of `key=` in an [`adm02_outside`] line.
fn adm02_field<'a>(line: &'a str, key: &str) -> &'a str {
    line.split(' ')
        .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
        .unwrap_or("")
}

/// The `Seccomp_filters` count of the test process itself: the filters
/// every process it starts inherits, a container's for one. Linux 5.9
/// and later show it; without it the test cannot tell playpen's filter
/// from an inherited one, and fails.
fn adm02_filter_baseline() -> u32 {
    let status = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_else(|e| panic!("ADM-02: cannot read /proc/self/status: {e}"));
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or_else(|| {
            panic!(
                "ADM-02: /proc/self/status has no Seccomp_filters line (Linux 5.9 or later): \
                 a filter the test runs under could not be told from playpen's"
            )
        })
}

/// The one rule for the filter, inside and outside: `Seccomp` 2 and more
/// filters than the test runs under (`baseline`), so one of them is the
/// filter playpen installed.
fn adm02_filter_problem(seccomp: &str, filters: &str, baseline: u32) -> Option<String> {
    if seccomp != "2" {
        return Some(format!(
            "the system call filter is not on (Seccomp {seccomp:?})"
        ));
    }
    match filters.parse::<u32>() {
        Ok(n) if n > baseline => None,
        _ => Some(format!(
            "no filter beyond the {baseline} the test runs under (Seccomp_filters {filters:?})"
        )),
    }
}

/// What the command's state lacks of the armed state, seen from outside:
/// every ID one slot's, no capability, `no_new_privs`, the filter
/// ([`adm02_filter_problem`]), the run's group.
fn adm02_outside_problems(line: &str, scope: &str, baseline: u32) -> Vec<String> {
    let mut problems = Vec::new();
    let one = |key: &str| -> Option<u32> {
        let ids: Vec<&str> = adm02_field(line, key).split(',').collect();
        (ids.len() == 4 && ids.iter().all(|i| *i == ids[0]))
            .then(|| ids[0].parse().ok())
            .flatten()
    };
    if !matches!((one("Uid"), one("Gid")), (Some(u), Some(g)) if slot_of(u, g).is_some()) {
        problems.push("its IDs are not one slot's".to_owned());
    }
    if adm02_field(line, "CapEff").bytes().any(|b| b != b'0') {
        problems.push("it has capabilities".to_owned());
    }
    if adm02_field(line, "NoNewPrivs") != "1" {
        problems.push("no_new_privs is not set".to_owned());
    }
    if let Some(p) = adm02_filter_problem(
        adm02_field(line, "Seccomp"),
        adm02_field(line, "Seccomp_filters"),
        baseline,
    ) {
        problems.push(p);
    }
    if adm02_field(line, "cgroup") != format!("{scope}/run") {
        problems.push(format!("it is not in {scope}/run"));
    }
    problems
}

/// What the command's own record lacks of the armed state: as above, and
/// seen from inside, Landlock refusing the write to `/open` and the
/// listing of `/`. The record must start with the status lines: they are
/// the command's first action.
fn adm02_record_problems(record: &[String], scope: &str, baseline: u32) -> Vec<String> {
    let mut problems = Vec::new();
    let line = |prefix: &str| -> Option<&str> {
        record
            .iter()
            .find_map(|l| l.strip_prefix("adm02 ")?.strip_prefix(prefix))
    };
    let status = |key: &str| -> Vec<&str> {
        line(&format!("{key}:")).map_or_else(Vec::new, |v| v.split_whitespace().collect())
    };
    if !record.first().is_some_and(|l| l.starts_with("adm02 Uid:")) {
        problems.push("the record does not start with the command's status".to_owned());
    }
    if line("end") != Some("") {
        problems.push("no marker: the record is not complete".to_owned());
    }
    if status("Uid") != ["1000"; 4] || status("Gid") != ["1000"; 4] {
        problems.push("it does not run as the command's ID inside".to_owned());
    }
    let host = |map: &str| -> Option<u32> {
        record.iter().find_map(|l| {
            let f: Vec<&str> = l.strip_prefix(map)?.split_whitespace().collect();
            (f.len() == 3 && f[0] == "1000" && f[2] == "1")
                .then(|| f[1].parse().ok())
                .flatten()
        })
    };
    if !matches!((host("adm02 uid_map "), host("adm02 gid_map ")), (Some(u), Some(g)) if slot_of(u, g).is_some())
    {
        problems.push("its ID maps do not give it one slot's IDs".to_owned());
    }
    if status("CapEff")
        .first()
        .is_none_or(|c| c.bytes().any(|b| b != b'0'))
    {
        problems.push("it has capabilities".to_owned());
    }
    if status("NoNewPrivs") != ["1"] {
        problems.push("no_new_privs is not set".to_owned());
    }
    if let Some(p) = adm02_filter_problem(
        &status("Seccomp").join(" "),
        &status("Seccomp_filters").join(" "),
        baseline,
    ) {
        problems.push(p);
    }
    if line("cgroup ") != Some(&format!("0::{scope}/run")) {
        problems.push(format!("it is not in {scope}/run"));
    }
    if line("open_write=") != Some("refused") {
        problems.push("Landlock did not refuse the write to /open".to_owned());
    }
    if line("root_list=") != Some("/*") {
        problems.push("Landlock did not refuse the listing of /".to_owned());
    }
    problems
}

/// One hold of a launch at a release point.
struct Adm02Held {
    point: usize,
    /// `None` when the hold is verified: right after the stop and again
    /// at the end of the hold, the launcher and every process stopped read
    /// state `T` (or `Z`) in `/proc/PID/stat`, the launch is still at `point`, and
    /// no process of the run is left running. Otherwise why it slipped.
    slipped: Option<String>,
    /// Each process stopped, at the end of the hold: PID, name and state.
    seen: Vec<String>,
    /// X's state, seen from outside while held at `exec-pending`.
    x: Option<String>,
}

/// The verified holds each release point needs.
const ADM02_HOLDS: usize = 4;

/// The launches aimed at each release point, at most.
const ADM02_ATTEMPTS: [usize; 6] = [10, 10, 10, 10, 10, 10];

/// How long a hold lasts: well below the 5 s after which I freezes the
/// run by itself when it hears nothing from P (`SILENCE_LIMIT` in
/// src/sandbox.rs), well above the time a step of the setup takes.
const ADM02_HOLD: Duration = Duration::from_millis(150);

/// The state letter of a process (field 3 of `/proc/PID/stat`).
fn adm02_state(pid: i32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat[stat.rfind(')')? + 2..].chars().next()
}

/// Whether the launch is still held at `point`: every process in
/// `stopped` reads state `T` (or `Z`: it had ended when it was stopped,
/// and can no longer run), the launch is at `point` and not past it,
/// and no process of the run is outside `stopped`. On success each
/// stopped process as `PID name state`.
fn adm02_still_held(
    p: i32,
    token: &str,
    point: usize,
    stopped: &[i32],
) -> Result<Vec<String>, String> {
    let mut seen = Vec::new();
    for pid in stopped {
        let state = adm02_state(*pid);
        let line = format!("{pid} {} {}", comm(*pid), state.unwrap_or('?'));
        if !matches!(state, Some('T' | 'Z')) {
            return Err(format!("not stopped: {line}"));
        }
        seen.push(line);
    }
    if !stopped.contains(&p) {
        return Err("the launcher was not stopped".to_owned());
    }
    let now = adm02_observe(p, token);
    if now.stage != Some(point) {
        return Err(format!(
            "the launch is at {}, not {}",
            now.stage.map_or("no point yet", |s| ADM02_POINTS
                .get(s)
                .copied()
                .unwrap_or("the command")),
            ADM02_POINTS[point]
        ));
    }
    if let Some(r) = now.tree.iter().find(|r| !stopped.contains(&r.pid)) {
        return Err(format!(
            "{} {} {} is not stopped",
            r.pid,
            comm(r.pid),
            adm02_state(r.pid).unwrap_or('?')
        ));
    }
    Ok(seen)
}

/// Stops the launcher and every process of the run, checks that they are
/// stopped and the launch is at `point`, holds them, checks again, and
/// lets them go in the reverse order, the launcher last.
fn adm02_hold(p: i32, token: &str, point: usize) -> Adm02Held {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    // The launcher first, then the rest of the run, the deepest first.
    // Then wait until every one has stopped and look again: a process its
    // parent was forking when the stop came shows only once the fork is
    // done, and is stopped in the next round.
    let mut stopped = Vec::new();
    let mut tree = Vec::new();
    for _ in 0..20 {
        tree = run_tree(p);
        tree.sort_by_key(|r| (r.depth != 0, std::cmp::Reverse(r.depth)));
        let new: Vec<&RunProc> = tree
            .iter()
            .filter(|r| !stopped.contains(&r.pid) && start_time(r.pid) == Some(r.start))
            .collect();
        if new.is_empty() {
            break;
        }
        for r in new {
            if kill(Pid::from_raw(r.pid), Signal::SIGSTOP).is_ok() {
                stopped.push(r.pid);
            }
        }
        // A stop takes effect when the process next runs in the kernel;
        // wait up to a second for every one to read `T` (or `Z`, ended).
        let until = Instant::now() + Duration::from_secs(1);
        while Instant::now() < until
            && stopped
                .iter()
                .any(|pid| !matches!(adm02_state(*pid), Some('T' | 'Z')))
        {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let first = adm02_still_held(p, token, point, &stopped);
    let x = (point == 5)
        .then(|| {
            tree.iter()
                .find(|r| adm02_is_x(r))
                .and_then(|r| adm02_outside(r.pid))
        })
        .flatten();
    std::thread::sleep(ADM02_HOLD);
    let last = adm02_still_held(p, token, point, &stopped);
    // The launcher, stopped first, goes on last.
    for pid in stopped.iter().rev() {
        let _ = kill(Pid::from_raw(*pid), Signal::SIGCONT);
    }
    let (slipped, seen) = match (first, last) {
        (Ok(_), Ok(seen)) => (None, seen),
        (Err(e), _) => (Some(format!("after the stop: {e}")), Vec::new()),
        (Ok(_), Err(e)) => (Some(format!("after the hold: {e}")), Vec::new()),
    };
    Adm02Held {
        point,
        slipped,
        seen,
        x,
    }
}

/// One ADM-02 launch.
struct Adm02Launch {
    target: Option<usize>,
    held: Option<Adm02Held>,
    record: Vec<String>,
    outside: Vec<String>,
    scope: Option<String>,
    code: Option<i32>,
    stderr: String,
}

/// Starts a native run of [`ADM02_SCRIPT`] with `extra` arguments and,
/// with `target`, holds it at that release point if the test sees it
/// there. Fails when the run does not end within a minute.
fn adm02_launch(extra: &[&str], target: Option<usize>) -> Adm02Launch {
    use std::io::{BufRead as _, Read as _};
    let token = unique("adm02");
    let mut cmd = Command::new(bin());
    cmd.args(["run", "--profile", "native", "--no-network"])
        .args(extra)
        .args(["--", "sh", "-c", ADM02_SCRIPT, &token])
        .env("PLAYPEN_TEST_OPEN_DIR", "on")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut guard = common::Guard::spawn(&mut cmd).unwrap_or_else(|e| panic!("{e}"));
    let p = i32::try_from(guard.id()).unwrap_or_else(|e| panic!("{e}"));
    let mut stdin = guard.stdin.take();
    let stdout = guard.stdout.take().unwrap_or_else(|| panic!("stdout"));
    let mut err = guard.stderr.take().unwrap_or_else(|| panic!("stderr"));
    let (tx, rx) = std::sync::mpsc::channel();
    let lines = std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let stderr = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = err.read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut record = Vec::new();
    let mut outside: Vec<String> = Vec::new();
    let mut scope = None;
    let mut held = None;
    let mut passed = false;
    let mut ended_at = None;
    let status = loop {
        record.extend(rx.try_iter());
        let seen = adm02_observe(p, &token);
        scope = scope.or_else(|| seen.scope.clone());
        for pid in &seen.commands {
            if let Some(s) = adm02_outside(*pid)
                && !outside.contains(&s)
            {
                outside.push(s);
            }
        }
        if let (Some(t), Some(stage)) = (target, seen.stage)
            && held.is_none()
            && !passed
        {
            if stage == t {
                held = Some(adm02_hold(p, &token, t));
                continue;
            }
            if t == 3
                && stage == 2
                && let Some(c) = seen.setup
            {
                held = adm02_hold_at_release(p, &token, c);
                passed = held.is_none();
                continue;
            }
            passed = stage > t;
        }
        // The command waits for its standard input to close: once it has
        // said all and been seen from outside, or 5 s after it has said
        // all, which the check then reports.
        if stdin.is_some() && record.iter().any(|l| l == "adm02 end") {
            let at = *ended_at.get_or_insert_with(Instant::now);
            if !outside.is_empty() || at.elapsed() > Duration::from_secs(5) {
                drop(stdin.take());
            }
        }
        if let Some(status) = guard.try_wait().unwrap_or_else(|e| panic!("{e}")) {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "ADM-02: the launch did not end within 60 s (held at {:?}); record: {record:?}",
            held.as_ref().map(|h: &Adm02Held| ADM02_POINTS[h.point])
        );
        std::thread::sleep(Duration::from_micros(50));
    };
    drop(stdin);
    let _ = lines.join();
    record.extend(rx.try_iter());
    drop(guard);
    Adm02Launch {
        target,
        held,
        record,
        outside,
        scope,
        code: status.code(),
        stderr: stderr.join().unwrap_or_default(),
    }
}

/// Prints, for each release point, its verified holds with what each
/// showed, and its slipped holds; returns the points with fewer than
/// [`ADM02_HOLDS`] verified holds.
fn adm02_report_points(launches: &[Adm02Launch]) -> Vec<&'static str> {
    let mut short = Vec::new();
    for (point, name) in ADM02_POINTS.iter().enumerate() {
        let tried = launches.iter().filter(|l| l.target == Some(point)).count();
        let holds: Vec<&Adm02Held> = launches
            .iter()
            .filter_map(|l| l.held.as_ref())
            .filter(|h| h.point == point)
            .collect();
        let verified: Vec<&&Adm02Held> = holds.iter().filter(|h| h.slipped.is_none()).collect();
        println!(
            "ADM-02 release point {name}: {} verified holds, {} slipped, {} launches passed it unseen, of {tried} aimed at it",
            verified.len(),
            holds.len() - verified.len(),
            tried - holds.len()
        );
        for h in &verified {
            println!("ADM-02   held: {}", h.seen.join(", "));
            if let Some(x) = &h.x {
                println!(
                    "ADM-02   X when held: Uid={} NoNewPrivs={} Seccomp={}",
                    adm02_field(x, "Uid"),
                    adm02_field(x, "NoNewPrivs"),
                    adm02_field(x, "Seccomp")
                );
            }
        }
        for h in holds.iter().filter_map(|h| h.slipped.as_deref()) {
            println!("ADM-02   slipped: {h}");
        }
        if verified.len() < ADM02_HOLDS {
            short.push(*name);
        }
    }
    short
}

/// ADM-02 (docs/sandbox-plan.md §16.2): nothing of the command runs before
/// every layer of the native profile is armed.
///
/// The command records its own state as its first action
/// ([`ADM02_SCRIPT`]), and the test samples it from outside while it runs.
/// Each record, from 30 or more launches, must show every layer armed: the
/// run's cgroup (`run` in P's scope), the command's ID inside (1000) and
/// one slot's IDs outside, no capability, `no_new_privs`, the system call
/// filter (`Seccomp: 2` and more `Seccomp_filters` than the test process
/// itself has, since a filter the test inherits, a container's say, also
/// gives `Seccomp: 2`), and Landlock refusing a write to `/open` (mode
/// 777 on a read-write mount, so only Landlock refuses it) and the listing
/// of `/`. Most launches are held, with the launcher and every process of
/// the run stopped for [`ADM02_HOLD`], at one of the
/// release points of [`ADM02_POINTS`] the test sees from outside. A hold
/// counts only when verified ([`adm02_still_held`]): right after the stop
/// and again before the processes go on, the launcher and every process
/// stopped read state `T`, the launch is still at that point, and no
/// process of the run is left running. Each point needs [`ADM02_HOLDS`]
/// verified holds within [`ADM02_ATTEMPTS`] launches; the test prints
/// them, with the processes and states seen, and the holds that slipped.
/// The marker that ends each record is the positive control: the command
/// was really started and ran to the end of its record. A launch that
/// does not end, does not exit 0 or leaves no complete record fails;
/// only a host without the native profile skips. A launch refused before
/// anything runs (`--ro /`) leaves no record at all.
///
/// What it does not show: races inside the kernel's own transitions
/// (`execve`, `setresuid`, `landlock_restrict_self`, the filter install);
/// what a command could do before its first action, which for a shell is
/// its own start; a command that never reaches its first action; steps
/// between two looks of the test (a look takes about 0.3 ms), such as
/// each step inside X, which is held wherever the look found it; and
/// Landlock seen from outside, as `/proc` does not show it; which filter
/// the extra one is (the count says one more was installed below the
/// test, and only X installs one), nor what it refuses: no shell built-in
/// reaches a call the filter refuses, and the filter's answers are
/// `native_runs_the_command_under_the_system_call_filter`'s.
/// The holds stop processes; they do not force any order the setup
/// would not take by itself.
#[test]
fn native_command_first_action_sees_every_layer_armed() {
    require_native!();
    let baseline = adm02_filter_baseline();
    println!("ADM-02: the test itself runs under {baseline} system call filters");
    let mut launches = Vec::new();
    for _ in 0..6 {
        launches.push(adm02_launch(&[], None));
    }
    for (point, attempts) in ADM02_ATTEMPTS.iter().enumerate() {
        let mut holds = 0;
        for _ in 0..*attempts {
            let launch = adm02_launch(&[], Some(point));
            holds += usize::from(launch.held.as_ref().is_some_and(|h| h.slipped.is_none()));
            launches.push(launch);
            if holds == ADM02_HOLDS {
                break;
            }
        }
    }
    let mut failures = Vec::new();
    for (i, l) in launches.iter().enumerate() {
        let at = l
            .held
            .as_ref()
            .map_or("not held", |h| ADM02_POINTS[h.point]);
        let Some(scope) = &l.scope else {
            failures.push(format!(
                "launch {i} ({at}): the launcher was never seen in its scope: {}",
                l.stderr
            ));
            continue;
        };
        if l.code != Some(0) {
            failures.push(format!(
                "launch {i} ({at}): exited {:?}: {}",
                l.code, l.stderr
            ));
        }
        for p in adm02_record_problems(&l.record, scope, baseline) {
            failures.push(format!("launch {i} ({at}): record: {p}: {:?}", l.record));
        }
        if l.outside.is_empty() {
            failures.push(format!(
                "launch {i} ({at}): the command was never seen from outside"
            ));
        }
        for o in &l.outside {
            for p in adm02_outside_problems(o, scope, baseline) {
                failures.push(format!("launch {i} ({at}): outside: {p}: {o}"));
            }
        }
    }
    println!(
        "ADM-02: {} launches; first workload evidence: the command's own status, cgroup and ID maps, then a refused write and listing",
        launches.len()
    );
    let short = adm02_report_points(&launches);
    let samples: usize = launches.iter().map(|l| l.outside.len()).sum();
    println!("ADM-02: {samples} distinct outside samples of the running command");
    assert!(
        failures.is_empty(),
        "ADM-02: a command ran without every layer armed, or did not run:\n{}",
        failures.join("\n")
    );
    assert!(
        short.is_empty(),
        "ADM-02: fewer than {ADM02_HOLDS} verified holds at {short:?}"
    );
    // Refused before anything runs: no record at all.
    let refused = adm02_launch(&["--ro", "/"], None);
    assert_ne!(refused.code, Some(0), "{}", refused.stderr);
    assert!(
        refused.stderr.contains("nothing was run"),
        "{}",
        refused.stderr
    );
    assert!(
        !refused.record.iter().any(|l| l.starts_with("adm02")),
        "a refused launch left a record: {:?}",
        refused.record
    );
    assert!(refused.outside.is_empty(), "{:?}", refused.outside);
}

// ------------------------------------------------ OBJ-03: inherited descriptors

/// What the command runs to look for inherited descriptors: it lists
/// `/proc/self/fd` with each open descriptor's object (device and inode),
/// tries to use every number from 500 on as `argv[1]` says (stat, write,
/// read, reopen through `/proc/self/fd`, change into it, create a file
/// under it), prints all that as one JSON line, then copies standard input
/// to standard output and writes a line to standard error.
const INHERITED_PROBE: &str = r#"
import json, os, select, sys
seen = {}
vanished = 0
for name in os.listdir("/proc/self/fd"):
    try:
        target = os.readlink("/proc/self/fd/" + name)
        st = os.fstat(int(name))
    except OSError:
        vanished += 1
        continue
    seen[name] = {"target": target, "dev": st.st_dev, "ino": st.st_ino}
uses = {}
for n in range(500, 500 + int(sys.argv[1])):
    u = {}
    def attempt(what, f):
        try:
            f()
            u[what] = "ok"
        except OSError as e:
            u[what] = "errno=%d" % e.errno
    attempt("fstat", lambda: os.fstat(n))
    attempt("write", lambda: os.write(n, b"LEAKLEAK"))
    attempt("read", lambda: select.select([n], [], [], 0)[0] and os.read(n, 64))
    attempt("reopen", lambda: os.close(os.open("/proc/self/fd/%d" % n, os.O_RDONLY | os.O_NONBLOCK)))
    attempt("fchdir", lambda: (os.fchdir(n), os.listdir(".")))
    attempt("create", lambda: os.close(os.open("leaked", os.O_CREAT | os.O_WRONLY, 0o666, dir_fd=n)))
    uses[str(n)] = u
print(json.dumps({"fds": seen, "vanished": vanished, "uses": uses}), flush=True)
data = sys.stdin.buffer.read()
sys.stdout.buffer.write(b"stdin=" + data + b"\n")
sys.stdout.flush()
sys.stderr.write("stderr-works\n")
"#;

/// Host objects that a launcher inherits open and not close-on-exec, at
/// 500 and up: a host file opened read-write, a directory opened plain and
/// `O_PATH`, a pipe's write end, a connected Unix socket, a memfd and an
/// eventfd. All live in a scratch directory no grant names. The test keeps
/// the other end of the pipe and the socket to see what reached them.
struct Inherited {
    scratch: Scratch,
    file: std::fs::File,
    given: Vec<(&'static str, std::os::fd::OwnedFd)>,
    pipe_r: std::os::fd::OwnedFd,
    peer: std::os::unix::net::UnixStream,
}

const HOST_FILE_BYTES: &[u8] = b"host-file-before-the-run\n";
const MEMFD_BYTES: &[u8] = b"memfd-before-the-run";

fn raw_owned(fd: i32, what: &str) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd as _;
    assert!(fd >= 0, "{what}: {}", std::io::Error::last_os_error());
    // SAFETY: `fd` was just returned by the call that made it and is owned
    // by nothing else.
    unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
}

impl Inherited {
    fn new(name: &str) -> Self {
        use std::io::Write as _;
        let scratch = Scratch::new(name, 0o700);
        let dir = scratch.0.join("host-dir");
        std::fs::create_dir(&dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join("present"), "x").unwrap_or_else(|e| panic!("{e}"));
        let path = scratch.0.join("host-file");
        std::fs::write(&path, HOST_FILE_BYTES).unwrap_or_else(|e| panic!("{e}"));
        // Every descriptor made here is close-on-exec; only the copies
        // `with_inherited` puts at 500 and up are for playpen, so no child
        // of another test keeps one.
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("{e}"));
        let open_dir = |extra: i32| {
            let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes())
                .unwrap_or_else(|e| panic!("{e}"));
            // SAFETY: open takes a NUL-terminated path; the result is checked.
            let fd = unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | extra,
                )
            };
            raw_owned(fd, "open the host directory")
        };
        let (pipe_r, pipe_w) =
            nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC | nix::fcntl::OFlag::O_NONBLOCK)
                .unwrap_or_else(|e| panic!("{e}"));
        let (sock, peer) = std::os::unix::net::UnixStream::pair().unwrap_or_else(|e| panic!("{e}"));
        peer.set_nonblocking(true).unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: memfd_create takes a NUL-terminated name; checked.
        let memfd = raw_owned(
            unsafe { libc::memfd_create(c"playpen-obj03".as_ptr(), libc::MFD_CLOEXEC) },
            "memfd_create",
        );
        std::fs::File::from(memfd.try_clone().unwrap_or_else(|e| panic!("{e}")))
            .write_all(MEMFD_BYTES)
            .unwrap_or_else(|e| panic!("{e}"));
        // SAFETY: eventfd takes plain integers; checked.
        let eventfd = raw_owned(
            unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) },
            "eventfd",
        );
        let given = vec![
            (
                "host file",
                std::os::fd::OwnedFd::from(file.try_clone().unwrap_or_else(|e| panic!("{e}"))),
            ),
            ("host directory", open_dir(0)),
            ("O_PATH host directory", open_dir(libc::O_PATH)),
            ("pipe write end", pipe_w),
            ("Unix socket", std::os::fd::OwnedFd::from(sock)),
            ("memfd", memfd),
            ("eventfd", eventfd),
        ];
        Self {
            scratch,
            file,
            given,
            pipe_r,
            peer,
        }
    }

    /// Each given object's number in the launcher, name and (device, inode).
    fn objects(&self) -> Vec<(i32, &'static str, (u64, u64))> {
        self.given
            .iter()
            .enumerate()
            .map(|(i, (what, fd))| {
                let st = nix::sys::stat::fstat(fd).unwrap_or_else(|e| panic!("{what}: {e}"));
                (
                    500 + i32::try_from(i).unwrap_or(0),
                    *what,
                    (st.st_dev, st.st_ino),
                )
            })
            .collect()
    }

    /// The host file's identity and bytes, the directory's entries, and
    /// what reached the pipe, the socket, the memfd and the eventfd, all
    /// seen from outside the run.
    fn host_state(&self) -> Vec<String> {
        use std::io::Read as _;
        use std::os::unix::fs::FileExt as _;
        let meta =
            std::fs::metadata(self.scratch.0.join("host-file")).unwrap_or_else(|e| panic!("{e}"));
        let held = self.file.metadata().unwrap_or_else(|e| panic!("{e}"));
        let mut bytes = Vec::new();
        std::fs::File::open(self.scratch.0.join("host-file"))
            .and_then(|mut f| f.read_to_end(&mut bytes))
            .unwrap_or_else(|e| panic!("{e}"));
        let mut entries: Vec<String> = std::fs::read_dir(self.scratch.0.join("host-dir"))
            .unwrap_or_else(|e| panic!("{e}"))
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        let mut buf = [0u8; 64];
        let pipe = match nix::unistd::read(&self.pipe_r, &mut buf) {
            Ok(n) => format!("pipe: read {:?}", String::from_utf8_lossy(&buf[..n])),
            Err(e) => format!("pipe: {e}"),
        };
        let socket = match (&self.peer).read(&mut buf) {
            Ok(n) => format!("socket: read {:?}", String::from_utf8_lossy(&buf[..n])),
            Err(e) => format!("socket: {:?}", e.kind()),
        };
        let memfd = std::fs::File::from(
            self.given[5]
                .1
                .try_clone()
                .unwrap_or_else(|e| panic!("{e}")),
        );
        let mut m = vec![0u8; 64];
        let n = memfd.read_at(&mut m, 0).unwrap_or_else(|e| panic!("{e}"));
        let eventfd = match nix::unistd::read(&self.given[6].1, &mut buf[..8]) {
            Ok(_) => format!(
                "eventfd: counter {}",
                u64::from_ne_bytes([
                    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7]
                ])
            ),
            Err(e) => format!("eventfd: {e}"),
        };
        vec![
            format!(
                "host file: dev {} ino {} len {} mtime {}.{} held ino {}",
                meta.dev(),
                meta.ino(),
                meta.len(),
                meta.mtime(),
                meta.mtime_nsec(),
                held.ino()
            ),
            format!("host file bytes: {:?}", String::from_utf8_lossy(&bytes)),
            format!("host directory: {entries:?}"),
            pipe,
            socket,
            format!("memfd: {:?}", String::from_utf8_lossy(&m[..n])),
            eventfd,
        ]
    }
}

/// Puts a copy of each of `given` at 500 and up in the child, not
/// close-on-exec, as a careless parent of playpen would leave them.
fn with_inherited(cmd: &mut Command, given: &[(&'static str, std::os::fd::OwnedFd)]) {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::process::CommandExt as _;
    let raw: Vec<i32> = given.iter().map(|(_, fd)| fd.as_raw_fd()).collect();
    // SAFETY: dup2 is async-signal-safe and touches only descriptors the
    // test opened for this; nothing is allocated in the hook.
    unsafe {
        cmd.pre_exec(move || {
            for (i, fd) in raw.iter().enumerate() {
                let target = 500 + i32::try_from(i).unwrap_or(0);
                if libc::dup2(*fd, target) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

/// Runs [`INHERITED_PROBE`] under the native profile with `args` before
/// `--`, from a launcher that inherited the objects of an [`Inherited`].
/// While the command runs, it checks that the launcher holds each object
/// at its number; then it feeds the command known bytes on standard input,
/// and checks that the command saw only its standard streams, that no
/// inherited number worked inside, that the host objects are as they were,
/// and that the standard streams carried the bytes.
fn assert_inherited_descriptors_stay_out(name: &str, args: &[&str], env: &[(&str, &Path)]) {
    use std::io::{BufRead as _, Read as _, Write as _};
    let python = ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists());
    let Some(python) = python else {
        eprintln!("SKIPPED: python3 is not installed");
        return;
    };
    let inherited = Inherited::new(name);
    let objects = inherited.objects();
    let before = inherited.host_state();
    let count = objects.len().to_string();
    let mut cmd = Command::new(bin());
    cmd.args(["run", "--profile", "native", "--no-network"])
        .args(args)
        .args(["--", python, "-I", "-c", INHERITED_PROBE, &count])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    with_inherited(&mut cmd, &inherited.given);
    let mut guard = common::Guard::spawn(&mut cmd).unwrap_or_else(|e| panic!("{e}"));
    let launcher = guard.id();
    let stdout = guard.stdout.take().expect("stdout is piped");
    let mut stderr = guard.stderr.take().expect("stderr is piped");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let errors = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let Ok(first) = rx.recv_timeout(Duration::from_secs(120)) else {
        drop(guard);
        panic!(
            "{name}: no report from the command: {}",
            errors.join().unwrap_or_default()
        );
    };
    // The launcher inherited every object, at its number: the test's
    // descriptors did reach playpen, so their absence inside means
    // something.
    for (n, what, id) in &objects {
        let meta = std::fs::metadata(format!("/proc/{launcher}/fd/{n}"))
            .unwrap_or_else(|e| panic!("{name}: the launcher has no {what} at {n}: {e}"));
        assert_eq!(
            (meta.dev(), meta.ino()),
            *id,
            "{name}: the launcher's {n} is not the {what}"
        );
    }
    let token = format!("known-bytes-{}", std::process::id());
    {
        let mut stdin = guard.stdin.take().expect("stdin is piped");
        stdin
            .write_all(token.as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
    }
    let echoed = rx.recv_timeout(Duration::from_secs(60)).unwrap_or_default();
    let status = guard.wait().unwrap_or_else(|e| panic!("{e}"));
    let errors = errors.join().unwrap_or_default();
    drop(guard);
    assert_eq!(status.code(), Some(0), "{name}: {errors}");

    assert_command_saw_none(name, &first, &objects);
    assert_eq!(
        inherited.host_state(),
        before,
        "{name}: a host object changed"
    );
    // The twin: the standard streams the command was meant to have work.
    assert_eq!(echoed, format!("stdin={token}"), "{name}: {errors}");
    assert!(
        errors.lines().any(|l| l == "stderr-works"),
        "{name}: {errors}"
    );
}

/// What [`INHERITED_PROBE`] reported in `first`: only descriptors 0, 1 and
/// 2, none of them one of `objects`, and every use of every inherited
/// number refused, its `fstat` with EBADF.
fn assert_command_saw_none(name: &str, first: &str, objects: &[(i32, &'static str, (u64, u64))]) {
    let report: serde_json::Value =
        serde_json::from_str(first).unwrap_or_else(|e| panic!("{name}: {first}: {e}"));
    let fds = report["fds"].as_object().cloned().unwrap_or_default();
    let mut numbers: Vec<i64> = fds.keys().filter_map(|k| k.parse().ok()).collect();
    numbers.sort_unstable();
    assert_eq!(
        numbers,
        [0, 1, 2],
        "{name}: the command has more than stdio: {first}"
    );
    assert!(
        report["vanished"].as_i64().unwrap_or(9) <= 1,
        "{name}: {first}"
    );
    for (fd, seen) in &fds {
        let id = (
            seen["dev"].as_u64().unwrap_or(0),
            seen["ino"].as_u64().unwrap_or(0),
        );
        for (_, what, object) in objects {
            assert_ne!(
                id, *object,
                "{name}: the command's {fd} is the {what}: {first}"
            );
        }
    }
    for (n, what, _) in objects {
        let uses = &report["uses"][n.to_string()];
        let worked: Vec<&str> = uses
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, v)| !v.as_str().unwrap_or("ok").starts_with("errno="))
            .map(|(k, _)| k.as_str())
            .collect();
        assert!(
            worked.is_empty(),
            "{name}: {worked:?} worked on {n}, the {what}: {uses}"
        );
        assert_eq!(uses["fstat"], "errno=9", "{name}: {n}, the {what}: {uses}");
    }
}

/// OBJ-03 (§16.2): descriptors the launcher inherited open and not
/// close-on-exec (a host file opened read-write, a directory plain and
/// `O_PATH`, a pipe, a Unix socket, a memfd and an eventfd) do not reach
/// the native command: it has 0, 1 and 2 only, none is one of those
/// objects, every inherited number fails, and none of the objects changed.
/// Its standard input, output and error carry known bytes.
#[test]
fn native_command_gets_none_of_the_descriptors_its_launcher_inherited() {
    require_native!();
    assert_inherited_descriptors_stay_out("obj03-plain", &[], &[]);
}

/// OBJ-03 with `--workspace-copy`: the same, for a command in a private
/// copy, whose launch also starts the copy.
#[test]
fn native_command_in_a_workspace_copy_gets_none_of_the_descriptors_its_launcher_inherited() {
    require_native!();
    let (tree, cache) = workspace_tree("obj03");
    let base = tree.parent().unwrap_or(&tree).to_path_buf();
    let t = tree.display().to_string();
    assert_inherited_descriptors_stay_out(
        "obj03-copy",
        &["--workspace-copy", &t],
        &[("XDG_CACHE_HOME", &cache)],
    );
    let left = runs_left(&cache);
    assert!(left.is_empty(), "left behind {left:?}");
    let _ = std::fs::remove_dir_all(&base);
}

/// What reached the pseudo-terminal `master` within `limit`, read until
/// `done` says the text so far is enough.
fn read_terminal(
    master: &mut std::fs::File,
    seen: &mut Vec<u8>,
    limit: Duration,
    done: impl Fn(&str) -> bool,
) -> bool {
    use std::io::Read as _;
    let end = Instant::now() + limit;
    while !done(&String::from_utf8_lossy(seen)) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        let ms = u16::try_from(left.as_millis().min(500)).unwrap_or(500);
        let mut fds = [nix::poll::PollFd::new(
            std::os::fd::AsFd::as_fd(&*master),
            nix::poll::PollFlags::POLLIN,
        )];
        if nix::poll::poll(&mut fds, nix::poll::PollTimeout::from(ms)).unwrap_or(0) > 0 {
            let mut buf = [0u8; 4096];
            match master.read(&mut buf) {
                Ok(0) | Err(_) => return done(&String::from_utf8_lossy(seen)),
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
    }
    true
}

/// OBJ-03 on a terminal: playpen started with its standard streams on a
/// pseudo-terminal, as at a prompt, and the same inherited objects as
/// [`native_command_gets_none_of_the_descriptors_its_launcher_inherited`].
/// The command gets a private terminal: its 0, 1 and 2 are one terminal
/// device that is neither any inherited object nor the caller's terminal,
/// and nothing else is open. The objects are unchanged from outside, and
/// what is typed on the caller's terminal reaches the command and comes
/// back.
#[test]
fn native_command_on_a_terminal_gets_none_of_the_descriptors_its_launcher_inherited() {
    use std::io::Write as _;
    require_native!();
    let python = ["/usr/bin/python3", "/usr/local/bin/python3"]
        .into_iter()
        .find(|p| Path::new(p).exists());
    let Some(python) = python else {
        eprintln!("SKIPPED: python3 is not installed");
        return;
    };
    let name = "obj03-terminal";
    let inherited = Inherited::new(name);
    let objects = inherited.objects();
    let before = inherited.host_state();
    let (mut master, slave) = common::pty_pair();
    let host_terminal = nix::sys::stat::fstat(&slave).unwrap_or_else(|e| panic!("{e}"));
    let mut cmd = Command::new(bin());
    cmd.args(["run", "--profile", "native", "--no-network", "--"])
        .args([python, "-I", "-c", INHERITED_PROBE])
        .arg(objects.len().to_string())
        .env("TERM", "dumb");
    common::on_terminal(&mut cmd, &slave);
    with_inherited(&mut cmd, &inherited.given);
    let child = cmd.spawn().unwrap_or_else(|e| panic!("{e}"));
    drop(slave);
    let mut guard = common::Guard::adopt(child).unwrap_or_else(|e| panic!("{e}"));
    let launcher = guard.id();
    let mut seen = Vec::new();
    let report_line = |t: &str| {
        let at = t.find("{\"fds\"")?;
        let rest = &t[at..];
        rest.find('\n').map(|end| rest[..end].trim_end().to_owned())
    };
    let came = read_terminal(&mut master, &mut seen, Duration::from_secs(120), |t| {
        report_line(t).is_some()
    });
    let shown = String::from_utf8_lossy(&seen).into_owned();
    assert!(came, "{name}: no report from the command: {shown:?}");
    let first = report_line(&shown).unwrap_or_default();
    // The launcher inherited every object, at its number.
    for (n, what, id) in &objects {
        let meta = std::fs::metadata(format!("/proc/{launcher}/fd/{n}"))
            .unwrap_or_else(|e| panic!("{name}: the launcher has no {what} at {n}: {e}"));
        assert_eq!(
            (meta.dev(), meta.ino()),
            *id,
            "{name}: the launcher's {n} is not the {what}"
        );
    }
    // Typed on the caller's terminal: a line, then end of input.
    let token = format!("typed-{}", std::process::id());
    master
        .write_all(format!("{token}\n").as_bytes())
        .unwrap_or_else(|e| panic!("{e}"));
    let want = format!("stdin={token}");
    let typed = read_terminal(&mut master, &mut seen, Duration::from_secs(10), |t| {
        t.contains(&token)
    });
    assert!(typed, "{name}: {:?}", String::from_utf8_lossy(&seen));
    master.write_all(b"\x04").unwrap_or_else(|e| panic!("{e}"));
    let echoed = read_terminal(&mut master, &mut seen, Duration::from_secs(60), |t| {
        t.contains(&want) && t.contains("stderr-works")
    });
    let shown = String::from_utf8_lossy(&seen).into_owned();
    let status = guard.wait().unwrap_or_else(|e| panic!("{e}"));
    drop(guard);
    assert_eq!(status.code(), Some(0), "{name}: {shown:?}");

    assert_command_saw_none(name, &first, &objects);
    let report: serde_json::Value =
        serde_json::from_str(&first).unwrap_or_else(|e| panic!("{name}: {first}: {e}"));
    let stdio: Vec<(String, u64, u64)> = ["0", "1", "2"]
        .iter()
        .map(|fd| {
            let s = &report["fds"][fd];
            (
                s["target"].as_str().unwrap_or_default().to_owned(),
                s["dev"].as_u64().unwrap_or(0),
                s["ino"].as_u64().unwrap_or(0),
            )
        })
        .collect();
    // One private terminal on all three: a terminal device, not the
    // caller's terminal.
    assert!(
        stdio.iter().all(|s| *s == stdio[0]),
        "{name}: 0, 1 and 2 differ: {first}"
    );
    assert!(
        stdio[0].0.starts_with("/dev/pts/"),
        "{name}: not a terminal: {first}"
    );
    assert_ne!(
        (stdio[0].1, stdio[0].2),
        (host_terminal.st_dev, host_terminal.st_ino),
        "{name}: the command has the caller's terminal: {first}"
    );
    assert_eq!(
        inherited.host_state(),
        before,
        "{name}: a host object changed"
    );
    // The twin: typed input went in and came back, and standard error
    // reached the terminal.
    assert!(echoed, "{name}: {shown:?}");
}
