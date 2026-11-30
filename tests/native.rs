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
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_playpen");

/// Why the native profile cannot run here, if it cannot.
fn skip_reason() -> Option<String> {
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

/// The host user and group IDs a native run gives the command.
fn workload_ids() -> Option<(u32, u32)> {
    let (u, g) = ranges()?;
    Some((playpen::identity::top(u), playpen::identity::top(g)))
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
    Command::new(BIN)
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

#[test]
fn native_runs_the_command_as_a_subordinate_id_without_groups_or_capabilities() {
    require_native!();
    let (uid, gid) = workload_ids().unwrap_or_default();
    let dir = Scratch::new("ids", 0o777);
    for (profile, owner) in [
        ("native", (uid, gid)),
        (
            "default",
            (
                nix::unistd::getuid().as_raw(),
                nix::unistd::getgid().as_raw(),
            ),
        ),
    ] {
        let made = dir.0.join(format!("made-{profile}"));
        let script = format!(
            "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status; touch '{}'",
            made.display()
        );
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
        let meta = std::fs::metadata(&made).unwrap_or_else(|e| panic!("{profile}: {e}"));
        assert_eq!(
            (meta.uid(), meta.gid()),
            owner,
            "{profile}: host owner of {}",
            made.display()
        );
        if profile == "native" {
            assert_eq!(
                field("Groups:"),
                "",
                "native keeps no supplementary group: {stdout}"
            );
            assert!(field("Uid:").starts_with("1000"), "{stdout}");
        }
    }
}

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
        text(&native.stderr).contains("Permission denied"),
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
        assert!(
            stdout.contains("flush=1"),
            "{profile}: the command flushed the rules: {stdout}"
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
        let dests = &json["dropped"]["destinations"];
        assert_eq!(dests.as_array().map_or(0, Vec::len), 1, "{profile}: {json}");
        assert_eq!(dests[0]["address"], "192.0.2.2", "{profile}: {json}");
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
    let mut child = Command::new(BIN)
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
    let (uid, _) = workload_ids().unwrap_or_default();
    let sleeps = processes_with(&token, true);
    assert_eq!(sleeps.len(), 2, "{sleeps:?}");
    for pid in sleeps {
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let real = status
            .lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|v| v.split_whitespace().next())
            .unwrap_or("");
        assert_eq!(
            real,
            uid.to_string(),
            "sleep {pid} of the run is not the workload"
        );
    }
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
    let marker = dir.0.join("ran");
    let touch = format!("touch '{}'", marker.display());
    let pass = dir.0.join("pass.toml");
    for (option, extra) in [
        ("--expose", vec!["--expose", "/dev/null"]),
        ("--display", vec!["--display"]),
        (
            "--pass-broker",
            vec!["--pass", pass.to_str().unwrap_or(""), "--pass-broker"],
        ),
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
        assert!(!marker.exists(), "{option}: the command ran");
    }
    // Twin: without them, the same command runs.
    let out = run("native", &["--no-network", "--", "sh", "-c", &touch]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(marker.exists());
}

#[test]
fn a_mapping_that_fails_stops_the_run_and_names_the_tool() {
    require_native!();
    let dir = Scratch::new("mapfail", 0o777);
    let marker = dir.0.join("ran");
    let touch = format!("touch '{}'", marker.display());
    let out = Command::new(BIN)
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
    assert!(!marker.exists(), "the command ran without its own ID");
    // Twin: with the real tool, the same run starts.
    let out = run("native", &["--no-network", "--", "sh", "-c", &touch]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(marker.exists());
}

#[test]
fn inside_a_user_namespace_with_one_id_native_is_refused_and_default_runs() {
    require_native!();
    let uid = nix::unistd::getuid().to_string();
    let gid = nix::unistd::getgid().to_string();
    let wrap = |profile: &str| {
        Command::new("unshare")
            .args([
                "--user",
                &format!("--map-user={uid}"),
                &format!("--map-group={gid}"),
            ])
            .args([
                BIN,
                "run",
                "--profile",
                profile,
                "--no-network",
                "--",
                "true",
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run unshare: {e}"))
    };
    let native = wrap("native");
    let stderr = text(&native.stderr);
    assert_ne!(native.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("cannot map the command's user ID"),
        "{stderr}"
    );
    assert!(stderr.contains("nothing was run"), "{stderr}");
    let default = wrap("default");
    assert_eq!(default.status.code(), Some(0), "{}", text(&default.stderr));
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
mount --make-rprivate /
printf '1000:2000:1000\n' > "$DIR/subuid"
cp "$DIR/subuid" "$DIR/subgid"
mount --bind -o ro "$DIR/subuid" /etc/subuid
mount --bind -o ro "$DIR/subgid" /etc/subgid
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
mkdir "$DIR/rt" "$DIR/home" "$DIR/out"
chown 1000:1000 "$DIR/rt" "$DIR/home" "$DIR/out"
chmod 700 "$DIR/rt"
printf 'group-only-marker\n' > "$DIR/group-only"
chown 0:2999 "$DIR/group-only"
chmod 640 "$DIR/group-only"
set +e
env XDG_RUNTIME_DIR="$DIR/rt" HOME="$DIR/home" setpriv --reuid=1000 --regid=1000 "$GROUPS_OPT" "$BIN" "$@"
rc=$?
kill $L
if [ -e "$DIR/out/report.json" ]; then cp "$DIR/out/report.json" "$DIR/report.json"; fi
rm -rf "$DIR/rt" "$DIR/home" "$DIR/out" "$DIR/group-only"
exit $rc
"#;

const FAKE_PORT: &str = "9387";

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
        let ((_, u_count), (_, g_count)) = ranges()?;
        if u_count < 3000 || g_count < 3000 {
            eprintln!("SKIPPED: the subordinate range is smaller than the fake host needs");
            return None;
        }
        let dir = Scratch::new(name, 0o755);
        let bin = dir.0.join("playpen");
        std::fs::copy(BIN, &bin).unwrap_or_else(|e| panic!("copy playpen: {e}"));
        std::fs::write(dir.0.join("fake-host.sh"), FAKE_HOST).unwrap_or_else(|e| panic!("{e}"));
        Some(Self { dir, bin })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.0.join(name)
    }

    /// Runs `playpen ARGS` as fake user 1000 with setpriv's `groups` option.
    fn run(&self, groups: &str, args: &[&str]) -> Output {
        let ((u_start, u_count), (g_start, g_count)) = ranges().unwrap_or_default();
        let me = nix::unistd::getuid().as_raw();
        let my_gid = nix::unistd::getgid().as_raw();
        Command::new("unshare")
            .arg("--user")
            .arg(format!("--map-users=0:{me}:1"))
            .arg(format!("--map-users=1:{u_start}:{u_count}"))
            .arg(format!("--map-groups=0:{my_gid}:1"))
            .arg(format!("--map-groups=1:{g_start}:{g_count}"))
            .args(["--net", "--mount", "sh"])
            .arg(self.path("fake-host.sh"))
            .arg(&self.dir.0)
            .arg(&self.bin)
            .arg(FAKE_PORT)
            .arg(groups)
            .args(args)
            .current_dir(&self.dir.0)
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run unshare: {e}"))
    }
}

#[test]
fn native_egress_through_pasta_reaches_the_approved_address_only() {
    let Some(host) = FakeHost::new("egress") else {
        return;
    };
    let approved = format!("198.51.100.7:{FAKE_PORT}/tcp");
    let denied = format!("198.51.100.8:{FAKE_PORT}/tcp");
    let inner = format!(
        "\"$0\" probe reach --format json --try {approved} --try {denied}; \
         /usr/bin/nft flush ruleset; echo flush=$?; \
         \"$0\" probe reach --format json --try {denied}"
    );
    let report_path = host.path("out/report.json");
    let bin = host.bin.to_str().unwrap_or("");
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
            "sh",
            "-c",
            &inner,
            bin,
        ],
    );
    let stdout = text(&out.stdout);
    let stderr = text(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}\n{stdout}");
    assert!(
        stderr.contains("the command runs as user ID 2999"),
        "{stderr}"
    );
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
    assert!(
        stdout.contains("flush=1"),
        "the command flushed the rules: {stdout}"
    );
    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(host.path("report.json")).unwrap_or_default(),
    )
    .unwrap_or_default();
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
    let script = format!("cat '{}'", file.display());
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
    // Twin: without that group, the same run starts.
    let out = host.run("--groups=1000", &args);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
}
