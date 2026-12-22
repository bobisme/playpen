//! The guest's TAP, uplink and forward gate (`src/guest_net.rs`; bn-9bo1),
//! without root.
//!
//! Each case runs S16's arrangement, as `tests/vmm_jail.rs` does: a
//! transient user scope with delegation; in it a user namespace that maps
//! 0 to the caller and [`VMM_ID`] to one subordinate ID, with its own
//! network namespace; and in that, as its root, the supervisor stage,
//! which is this program again (`supervisor`). The driver, outside the
//! user namespace as a launcher's parent is, starts pasta for the
//! supervisor's namespace once the supervisor has made the TAP.
//!
//! What the module reports is checked against what the test reads by
//! other means: `ip -d -j link` for the TAP's owner, group and carrier,
//! `sysctl` for forwarding, `nft` for the gate, and `/proc/sys` of the
//! driver's own namespace for forwarding outside the run.
//!
//! The VMM is the static probe of `tests/fixtures/vmm_probe.rs` in the
//! real jail (`attach=tap0`: it attaches to the TAP as Firecracker does and
//! holds it until its standard input ends).
//!
//! The supervisor must be single-threaded to start the jail, and libtest
//! runs each test on a thread of its own, so this target has no libtest
//! harness: `main` runs the cases, and takes test names as filters.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::ffi::OsString;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use playpen::approval::{Approval, parse_allow};
use playpen::guest_net::{Tap, TapSpec, check_tap};
use playpen::ruleset::IfName;
use playpen::vmm_jail::{Access, Entry, Spec};
use serde_json::Value;

/// The VMM's user and group ID in the run's user namespace (S16's).
const VMM_ID: u32 = 65000;
/// How long one case may take.
const LIMIT: Duration = Duration::from_secs(60);
/// The approval of every case: one IPv4 grant and one IPv6 grant, which
/// the gate withholds.
const ALLOW: [&str; 2] = ["198.51.100.7:443/tcp", "[2001:db8::7]:443/tcp"];

type Case = fn(&Host) -> Result<(), String>;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("supervisor") {
        std::process::exit(supervisor(&args[1..]));
    }
    let cases: [(&str, Case); 3] = [
        (
            "the_tap_is_the_vmms_forwarding_is_local_the_gate_reads_back_and_teardown_removes_it",
            full_run,
        ),
        ("a_tap_owned_by_the_operator_is_refused", operator_tap),
        ("the_gate_after_the_vmm_started_is_refused", vmm_first),
    ];
    if args.iter().any(|a| a == "--list") {
        for (name, _) in cases {
            println!("{name}: test");
        }
        return;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let chosen: Vec<_> = cases
        .iter()
        .filter(|(name, _)| filters.is_empty() || filters.iter().any(|f| name.contains(f.as_str())))
        .collect();
    println!("\nrunning {} tests", chosen.len());
    if chosen.is_empty() {
        return;
    }
    let host = match Host::find() {
        Ok(h) => h,
        Err(why) => {
            for (name, _) in &chosen {
                println!("test {name} ... SKIPPED: {why}");
            }
            println!(
                "\ntest result: ok-with-skips. 0 passed; 0 failed; {} skipped",
                chosen.len()
            );
            return;
        }
    };
    let mut failed = 0;
    for (name, case) in &chosen {
        match case(&host) {
            Ok(()) => println!("test {name} ... ok"),
            Err(why) => {
                failed += 1;
                println!("test {name} ... FAILED\n{why}\n");
            }
        }
    }
    let _ = std::fs::remove_dir_all(&host.dir);
    println!(
        "\ntest result: {}. {} passed; {failed} failed; 0 skipped",
        if failed > 0 { "FAILED" } else { "ok" },
        chosen.len() - failed
    );
    if failed > 0 {
        std::process::exit(101);
    }
}

// ------------------------------------------------------------- driver ----

struct Host {
    uid: u32,
    gid: u32,
    /// The VMM's IDs on the host: one below those of `tests/vmm_jail.rs`, so
    /// the two suites can run at once.
    vmm_uid: u32,
    vmm_gid: u32,
    probe: PathBuf,
    dir: PathBuf,
}

fn tool(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
}

impl Host {
    fn find() -> Result<Self, String> {
        let abi = playpen::landlock::abi().unwrap_or(0);
        if abi < playpen::landlock::RESOLVE_UNIX_ABI {
            return Err(format!("Landlock ABI {abi} is below 9"));
        }
        for t in [
            "newuidmap",
            "newgidmap",
            "unshare",
            "systemd-run",
            "pasta",
            "nft",
            "ip",
            "sysctl",
        ] {
            if tool(t).is_none() {
                return Err(format!("{t} is not installed"));
            }
        }
        if !Path::new("/dev/net/tun").exists() {
            return Err("/dev/net/tun is missing".into());
        }
        playpen::cgroup::manager()?;
        let ((us, uc), (gs, gc)) = playpen::identity::caller_ranges()?;
        let slots = playpen::slots::SLOTS;
        if uc <= slots + 2 || gc <= slots + 2 {
            return Err("the subordinate ranges are too small".into());
        }
        let musl = Command::new("rustc")
            .args([
                "--print",
                "target-libdir",
                "--target",
                "x86_64-unknown-linux-musl",
            ])
            .output()
            .map_err(|e| format!("cannot run rustc: {e}"))?;
        let libdir = String::from_utf8_lossy(&musl.stdout).trim().to_owned();
        if !musl.status.success() || !Path::new(&libdir).join("self-contained").is_dir() {
            return Err("the x86_64-unknown-linux-musl target is not installed".into());
        }
        let dir = std::env::temp_dir().join(format!("playpen-guest-net-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&dir)
            .map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        let probe = dir.join("probe");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/vmm_probe.rs");
        let out = Command::new("rustc")
            .args(["--edition", "2024", "--target", "x86_64-unknown-linux-musl"])
            .args(["-C", "target-feature=+crt-static", "-o"])
            .arg(&probe)
            .arg(source)
            .output()
            .map_err(|e| format!("cannot run rustc: {e}"))?;
        assert!(
            out.status.success(),
            "the probe did not compile: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod {}: {e}", probe.display()))?;
        Ok(Self {
            uid: nix::unistd::getuid().as_raw(),
            gid: nix::unistd::getgid().as_raw(),
            vmm_uid: us + uc - 2 - slots,
            vmm_gid: gs + gc - 2 - slots,
            probe,
            dir,
        })
    }
}

/// IPv4 forwarding of the driver's own network namespace.
fn host_forwarding() -> Result<String, String> {
    std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
        .map(|s| s.trim().to_owned())
        .map_err(|e| format!("read ip_forward: {e}"))
}

/// One run of the supervisor.
struct Run {
    child: std::process::Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
    stderr: std::thread::JoinHandle<String>,
    pasta: Option<playpen::pasta::Pasta>,
}

impl Run {
    fn launch(host: &Host, mode: &str) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = Command::new("systemd-run");
        cmd.args([
            "--user",
            "--scope",
            "--quiet",
            "-p",
            "Delegate=yes",
            "--",
            "unshare",
        ])
        .arg(format!("--map-users=0:{}:1", host.uid))
        .arg(format!("--map-users={VMM_ID}:{}:1", host.vmm_uid))
        .arg(format!("--map-groups=0:{}:1", host.gid))
        .arg(format!("--map-groups={VMM_ID}:{}:1", host.vmm_gid))
        .args(["--setgroups=allow", "--net", "--"])
        .arg(exe)
        .arg("supervisor")
        .arg(mode)
        .arg(&host.probe)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        for var in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            if let Some(v) = std::env::var_os(var) {
                cmd.env(var, v);
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("cannot run systemd-run: {e}"))?;
        let out = child.stdout.take().ok_or("no stdout")?;
        let mut err = child.stderr.take().ok_or("no stderr")?;
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let stderr = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = err.read_to_string(&mut s);
            s
        });
        Ok(Self {
            child,
            lines,
            seen: Vec::new(),
            stderr,
            pasta: None,
        })
    }

    /// Waits for a line that starts with `prefix`; returns its rest.
    fn wait_for(&mut self, prefix: &str) -> Result<String, String> {
        let deadline = Instant::now() + LIMIT;
        loop {
            if let Some(v) = self.value(prefix) {
                return Ok(v.to_owned());
            }
            if let Some(e) = self.value("SUP error ") {
                return Err(format!(
                    "the supervisor failed: {e}\n{}",
                    self.seen.join("\n")
                ));
            }
            let wait = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(wait) {
                Ok(line) => self.seen.push(line),
                Err(_) => return Err(format!("no {prefix:?}\n{}", self.seen.join("\n"))),
            }
        }
    }

    fn value(&self, prefix: &str) -> Option<&str> {
        self.seen.iter().find_map(|l| l.strip_prefix(prefix))
    }

    /// Starts pasta for the supervisor's namespaces from out here, then
    /// tells the supervisor to go on.
    fn uplink(&mut self) -> Result<(), String> {
        let pid: i32 = self
            .wait_for("SUP pid ")?
            .trim()
            .parse()
            .map_err(|e| format!("pid: {e}"))?;
        let pasta = tool("pasta").ok_or("no pasta")?;
        self.pasta = Some(playpen::pasta::start(
            &pasta,
            nix::unistd::Pid::from_raw(pid),
            None,
        )?);
        self.say("go")
    }

    fn say(&mut self, line: &str) -> Result<(), String> {
        let stdin = self.child.stdin.as_mut().ok_or("no stdin")?;
        writeln!(stdin, "{line}").map_err(|e| format!("write to the supervisor: {e}"))
    }

    /// Closes the supervisor's standard input (the probe ends) and reads
    /// the rest.
    fn finish(mut self) -> Result<Vec<String>, String> {
        drop(self.child.stdin.take());
        let deadline = Instant::now() + LIMIT;
        loop {
            let wait = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(wait) {
                Ok(line) => self.seen.push(line),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    return Err(format!(
                        "the supervisor did not end\n{}",
                        self.seen.join("\n")
                    ));
                }
            }
        }
        let status = self.child.wait().map_err(|e| e.to_string())?;
        let stderr = self.stderr.join().unwrap_or_default();
        if let Some(p) = self.pasta.take() {
            p.stop();
        }
        if !status.success() {
            return Err(format!(
                "the supervisor ended with {status}\n{}\nstderr: {stderr}",
                self.seen.join("\n")
            ));
        }
        Ok(self.seen)
    }
}

fn expect(ok: bool, what: impl FnOnce() -> String) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what()) }
}

fn value<'a>(seen: &'a [String], prefix: &str) -> Option<&'a str> {
    seen.iter().find_map(|l| l.strip_prefix(prefix))
}

/// The TAP's owner and group as `ip -d -j link show` printed them, and
/// whether its flags had `LOWER_UP` (a queue attached, with the link up).
fn ip_view(json: &str) -> Result<(u64, u64, bool), String> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("ip -j: {e}: {json}"))?;
    let link = &v[0];
    let data = &link["linkinfo"]["info_data"];
    // iproute2 prints a name where the namespace has one: only 0, `root`.
    let id = |v: &Value| match v {
        Value::String(s) if s == "root" => Some(0),
        v => v.as_u64(),
    };
    let user = id(&data["user"]).ok_or_else(|| format!("no user: {json}"))?;
    let group = id(&data["group"]).ok_or_else(|| format!("no group: {json}"))?;
    let lower_up = link["flags"]
        .as_array()
        .is_some_and(|f| f.iter().any(|x| x == "LOWER_UP"));
    Ok((user, group, lower_up))
}

/// `carrier_changes` wherever `ip -s -s -d -j link` printed it.
fn carrier_changes(json: &str) -> Option<u64> {
    fn find(v: &Value) -> Option<u64> {
        match v {
            Value::Object(m) => m
                .get("carrier_changes")
                .and_then(Value::as_u64)
                .or_else(|| m.values().find_map(find)),
            Value::Array(a) => a.iter().find_map(find),
            _ => None,
        }
    }
    find(&serde_json::from_str(json).ok()?)
}

/// Whether the link's flags in `ip -j` output include `flag`.
fn has_flag(json: &str, flag: &str) -> bool {
    serde_json::from_str::<Value>(json).is_ok_and(|v| {
        v[0]["flags"]
            .as_array()
            .is_some_and(|f| f.iter().any(|x| x == flag))
    })
}

/// The addresses `ip -j addr show` lists for the link.
fn addresses(json: &str) -> Vec<String> {
    serde_json::from_str::<Value>(json)
        .ok()
        .and_then(|v| v[0]["addr_info"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|a| a["local"].as_str().map(str::to_owned))
        .collect()
}

/// The positive run: the TAP, the uplink, the gate, the VMM through
/// `Gated::start_vmm`, teardown.
fn full_run(host: &Host) -> Result<(), String> {
    let before = host_forwarding()?;
    let mut run = Run::launch(host, "full")?;
    run.uplink()?;
    // The probe ends when its standard input does: not before the
    // supervisor has looked at the attached TAP.
    run.wait_for("SUP second_start ")?;
    let seen = run.finish()?;
    let all = || seen.join("\n");
    let line = |p: &str| value(&seen, p).ok_or_else(|| format!("no {p:?}\n{}", all()));
    // The TAP, read back by iproute2: owned by the VMM's ID, not attached.
    let (user, group, lower) = ip_view(line("SUP ip_tap ")?)?;
    expect(
        user == u64::from(VMM_ID) && group == u64::from(VMM_ID) && !lower,
        || format!("the TAP is {user}:{group}, attached {lower}\n{}", all()),
    )?;
    // Down, without an address and with IPv6 off until the gate.
    expect(!has_flag(line("SUP ip_tap ")?, "UP"), || {
        format!("the TAP is up before the gate\n{}", all())
    })?;
    let before_gate = addresses(line("SUP addr_before_gate ")?);
    expect(before_gate.is_empty(), || {
        format!("the TAP has {before_gate:?} before the gate\n{}", all())
    })?;
    expect(line("SUP ipv6_off ")? == "1", || {
        format!("IPv6 is on on the TAP\n{}", all())
    })?;
    let after_gate = addresses(line("SUP addr_after_gate ")?);
    expect(after_gate == ["192.0.2.1"], || {
        format!("the TAP has {after_gate:?} after the gate\n{}", all())
    })?;
    // Forwarding: off until the gate is read back, then on, in the run's
    // namespace only.
    expect(line("SUP forward_after_tap ")? == "0", || {
        format!("forwarding before the gate\n{}", all())
    })?;
    expect(line("SUP forward_after_gate ")? == "1", || {
        format!("forwarding not on after the gate\n{}", all())
    })?;
    let after = host_forwarding()?;
    expect(before == after, || {
        format!("the driver's namespace forwarding went from {before} to {after}")
    })?;
    // The uplink is pasta's interface, and the gate reads back.
    let uplink = line("SUP uplink ")?;
    expect(!uplink.is_empty() && uplink != "tap0", || {
        format!("uplink {uplink:?}\n{}", all())
    })?;
    expect(
        line("SUP readback ")?
            == r#"{"ipv4":"assessed","ipv6":"not_assessed","grants":[0],"withheld":[1]}"#,
        || format!("readback\n{}", all()),
    )?;
    let chain = line("SUP nft_forward ")?;
    expect(
        chain.contains("hook forward priority filter; policy drop;")
            && chain.contains(&format!("oifname \\\"{uplink}\\\""))
            && chain.contains("iifname \\\"tap0\\\""),
        || format!("the forward chain nft lists\n{}", all()),
    )?;
    // The VMM's ID attached to the TAP, after the gate.
    expect(seen.iter().any(|l| l == "PROBE attach ok"), || {
        format!("the probe did not attach\n{}", all())
    })?;
    let (_, _, lower) = ip_view(line("SUP ip_attached ")?)?;
    expect(lower, || format!("no carrier while attached\n{}", all()))?;
    // A second start, with the TAP attached, is refused.
    expect(
        line("SUP second_start ")?.contains("must not start before the gate"),
        || format!("a second start was not refused\n{}", all()),
    )?;
    // Teardown: the TAP is gone, by the module's check and by iproute2.
    expect(line("SUP teardown ")? == "ok", || {
        format!("teardown\n{}", all())
    })?;
    expect(line("SUP ip_after ")? == "absent", || {
        format!("the TAP is still there\n{}", all())
    })
}

/// Plant: a TAP the operator (0) owns. The module's check, reading the
/// owner from the kernel, refuses it, and `Tap::create` does not adopt it.
fn operator_tap(host: &Host) -> Result<(), String> {
    let run = Run::launch(host, "operator")?;
    let seen = run.finish()?;
    let all = || seen.join("\n");
    let line = |p: &str| value(&seen, p).ok_or_else(|| format!("no {p:?}\n{}", all()));
    let (user, group, _) = ip_view(line("SUP ip_tap ")?)?;
    expect(user == 0 && group == 0, || {
        format!("the planted TAP is not the operator's\n{}", all())
    })?;
    expect(
        line("SUP check ")?.contains("owner: the kernel reports Some(0), not the VMM's ID 65000"),
        || format!("the operator's TAP was not refused\n{}", all()),
    )?;
    expect(line("SUP create ")?.contains("exists already"), || {
        format!("create adopted the operator's TAP\n{}", all())
    })?;
    let (user, _, _) = ip_view(line("SUP ip_after ")?)?;
    expect(user == 0, || format!("the planted TAP changed\n{}", all()))
}

/// Plant: the VMM started (straight through `vmm_jail::spawn`) before the
/// gate. Loading the gate is refused, nothing is loaded, forwarding stays
/// off.
fn vmm_first(host: &Host) -> Result<(), String> {
    let mut run = Run::launch(host, "vmmfirst")?;
    run.uplink()?;
    run.wait_for("SUP forward_end ")?;
    let seen = run.finish()?;
    let all = || seen.join("\n");
    let line = |p: &str| value(&seen, p).ok_or_else(|| format!("no {p:?}\n{}", all()));
    expect(seen.iter().any(|l| l == "PROBE send started"), || {
        format!("the VMM did not attach first\n{}", all())
    })?;
    // Nothing the early VMM wrote reached the supervisor's sockets.
    for when in ["SUP received_before_gate ", "SUP received_by_refusal "] {
        expect(line(when)? == "tap=0 any4=0 any6=0", || {
            format!("the early VMM reached the supervisor\n{}", all())
        })?;
    }
    // The kernel took none of its frames: the TAP was down.
    let sent = line("PROBE sent ")?;
    expect(
        sent.starts_with("ok=0 ") && sent.ends_with(" errno=5"),
        || format!("the TAP took the early VMM's frames: {sent}\n{}", all()),
    )?;
    expect(
        line("SUP load_gate ")?.contains("must not start before the gate"),
        || format!("the gate loaded after the VMM\n{}", all()),
    )?;
    expect(line("SUP nft_tables ")?.is_empty(), || {
        format!("a table was loaded\n{}", all())
    })?;
    expect(line("SUP forward_end ")? == "0", || {
        format!("forwarding went on\n{}", all())
    })?;
    expect(line("SUP tap_after_refusal ")? == "absent", || {
        format!("the TAP outlived the refused gate\n{}", all())
    })
}

// --------------------------------------------------------- supervisor ----

fn supervisor(args: &[String]) -> i32 {
    match supervise(args) {
        Ok(()) => 0,
        Err(e) => {
            println!("SUP error {e}");
            1
        }
    }
}

fn say(line: &str) {
    println!("{line}");
    let _ = std::io::stdout().flush();
}

/// Runs `program` with `args`; its standard output, trimmed, or what
/// failed.
fn run_tool(program: &str, args: &[&str]) -> String {
    match Command::new(program).args(args).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
        Ok(o) => format!(
            "failed {}: {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => format!("cannot run {program}: {e}"),
    }
}

fn forward_now() -> String {
    run_tool("sysctl", &["-n", "net.ipv4.ip_forward"])
}

fn ip_tap() -> String {
    run_tool("ip", &["-s", "-s", "-d", "-j", "link", "show", "tap0"])
}

fn ip_addr() -> String {
    run_tool("ip", &["-j", "addr", "show", "tap0"])
}

fn tap_absent() -> &'static str {
    let ok = Command::new("ip")
        .args(["link", "show", "tap0"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if ok { "present" } else { "absent" }
}

/// Reads one line from standard input a byte at a time, so nothing after
/// it is taken from the pipe the probe reads next.
fn read_line() -> Result<String, String> {
    let mut line = Vec::new();
    let mut byte = [0u8];
    loop {
        match nix::unistd::read(std::io::stdin(), &mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => line.push(byte[0]),
            Ok(_) => return Err("standard input ended".into()),
            Err(nix::errno::Errno::EINTR) => {}
            Err(e) => return Err(format!("read: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Waits up to 10 s until iproute2 shows the TAP attached: its carrier
/// when it is up, a carrier change after `before` (read before the VMM
/// started) when it is down.
fn wait_attached(before: Option<u64>) -> Result<String, String> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let json = ip_tap();
        // Up: the carrier itself. Down: its count of changes.
        if ip_view(&json).is_ok_and(|(_, _, lower)| lower)
            || carrier_changes(&json)
                .zip(before)
                .is_some_and(|(n, b)| n > b)
        {
            return Ok(json);
        }
        if Instant::now() >= end {
            return Err(format!("the TAP never showed attached: {json}"));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn spec() -> Result<TapSpec, String> {
    Ok(TapSpec {
        name: IfName::new("tap0").map_err(|e| e.to_string())?,
        identity: playpen::vmm_jail::Identity::Subordinate,
        uid: VMM_ID,
        gid: VMM_ID,
        address: Ipv4Addr::new(192, 0, 2, 1),
        prefix: 30,
    })
}

fn approval() -> Result<Approval, String> {
    let rules = ALLOW
        .iter()
        .map(|s| parse_allow(s).map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Approval::new(rules, None))
}

fn write(path: &Path, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| format!("write {value} to {}: {e}", path.display()))
}

/// The leaves `sup`, where the supervisor moves, and `vmm`; returns the
/// scope's directory.
fn make_leaves() -> Result<PathBuf, String> {
    let own = std::fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
    let own = own
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .ok_or("no cgroup v2 line")?
        .to_owned();
    let cg = PathBuf::from(format!("/sys/fs/cgroup{own}"));
    for leaf in ["sup", "vmm"] {
        std::fs::create_dir(cg.join(leaf)).map_err(|e| format!("mkdir {leaf}: {e}"))?;
    }
    write(&cg.join("sup/cgroup.procs"), "0")?;
    write(&cg.join("cgroup.subtree_control"), "+pids")?;
    write(&cg.join("vmm/pids.max"), "64")?;
    Ok(cg)
}

/// The probe's jail: the probe and `/dev/net/tun`.
fn entries(probe: &Path) -> Vec<Entry> {
    vec![
        Entry {
            source: probe.to_path_buf(),
            target: "/probe".into(),
            access: Access::Exec,
        },
        Entry {
            source: "/dev/net/tun".into(),
            target: "/dev/net/tun".into(),
            access: Access::Device,
        },
    ]
}

/// Waits for K, then for the leaf to empty (up to 10 s), and removes it.
fn end_vmm(jailed: &playpen::vmm_jail::Jailed, leaf: &Path) -> Result<(), String> {
    let code = jailed.wait()?;
    say(&format!("SUP vmm_exit {code}"));
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let events =
            std::fs::read_to_string(leaf.join("cgroup.events")).map_err(|e| e.to_string())?;
        if events.lines().any(|l| l == "populated 0") {
            break;
        }
        if Instant::now() >= end {
            return Err("the VMM's leaf never emptied".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::remove_dir(leaf).map_err(|e| format!("rmdir leaf: {e}"))
}

fn supervise(args: &[String]) -> Result<(), String> {
    let [mode, probe] = args else {
        return Err("usage: supervisor full|operator|vmmfirst PROBE".into());
    };
    let probe = Path::new(probe);
    let nft = tool("nft").ok_or("no nft")?;
    match mode.as_str() {
        "full" => full(probe, &nft),
        "operator" => operator(),
        "vmmfirst" => vmmfirst(probe, &nft),
        other => Err(format!("unknown mode {other}")),
    }
}

/// The positive run, through `Gated::start_vmm`.
fn full(probe: &Path, nft: &Path) -> Result<(), String> {
    let cg = make_leaves()?;
    let leaf = cg.join("vmm");
    let tap = Tap::create(&spec()?)?;
    say(&format!("SUP ip_tap {}", ip_tap()));
    say(&format!("SUP addr_before_gate {}", ip_addr()));
    say(&format!(
        "SUP ipv6_off {}",
        run_tool("sysctl", &["-n", "net.ipv6.conf.tap0.disable_ipv6"])
    ));
    say(&format!("SUP forward_after_tap {}", forward_now()));
    say(&format!("SUP pid {}", std::process::id()));
    let go = read_line()?;
    if go != "go" {
        return Err(format!("the driver said {go:?}"));
    }
    let up = tap.uplink(Duration::from_secs(10))?;
    say(&format!("SUP uplink {}", up.links().uplink().as_str()));
    let gated = up.load_gate(nft, &approval()?, false)?;
    say(&format!(
        "SUP readback {}",
        serde_json::to_string(gated.readback()).map_err(|e| e.to_string())?
    ));
    say(&format!("SUP forward_after_gate {}", forward_now()));
    say(&format!("SUP addr_after_gate {}", ip_addr()));
    say(&format!(
        "SUP nft_forward {}",
        serde_json::to_string(&run_tool(
            "nft",
            &["list", "chain", "inet", "playpen", "forward"]
        ))
        .map_err(|e| e.to_string())?
    ));
    let entries = entries(probe);
    let jail = Spec {
        leaf: &leaf,
        identity: playpen::vmm_jail::Identity::Subordinate,
        uid: VMM_ID,
        gid: VMM_ID,
        entries: &entries,
        #[cfg(feature = "test-plants")]
        test_pause: None,
        #[cfg(feature = "test-plants")]
        test_weaken: None,
    };
    let command = [OsString::from("/probe"), OsString::from("attach=tap0")];
    let changes = carrier_changes(&ip_tap());
    let jailed = gated.start_vmm(&jail, Path::new("/probe"), &command)?;
    say(&format!("SUP vmm {}", jailed.vmm));
    say(&format!("SUP ip_attached {}", wait_attached(changes)?));
    match gated.start_vmm(&jail, Path::new("/probe"), &command) {
        Ok(_) => say("SUP second_start started"),
        Err(e) => say(&format!("SUP second_start {e}")),
    }
    end_vmm(&jailed, &leaf)?;
    match gated.teardown() {
        Ok(()) => say("SUP teardown ok"),
        Err(e) => say(&format!("SUP teardown {e}")),
    }
    say(&format!("SUP ip_after {}", tap_absent()));
    Ok(())
}

/// The operator's TAP, made by hand.
fn operator() -> Result<(), String> {
    make_tap(0, 0)?;
    say(&format!("SUP ip_tap {}", ip_tap()));
    let link = playpen::netlink::get_link("tap0").map_err(|e| e.to_string())?;
    match check_tap(&link, VMM_ID, VMM_ID) {
        Ok(()) => say("SUP check passed"),
        Err(e) => say(&format!("SUP check {e}")),
    }
    match Tap::create(&spec()?) {
        Ok(_) => say("SUP create made"),
        Err(e) => say(&format!("SUP create {e}")),
    }
    say(&format!("SUP ip_after {}", ip_tap()));
    Ok(())
}

/// The VMM started straight through the jail, before the gate.
fn vmmfirst(probe: &Path, nft: &Path) -> Result<(), String> {
    let cg = make_leaves()?;
    let leaf = cg.join("vmm");
    let tap = Tap::create(&spec()?)?;
    say(&format!("SUP pid {}", std::process::id()));
    let go = read_line()?;
    if go != "go" {
        return Err(format!("the driver said {go:?}"));
    }
    let up = tap.uplink(Duration::from_secs(10))?;
    // A launcher that starts the VMM before the gate.
    let entries = entries(probe);
    let jail = Spec {
        leaf: &leaf,
        identity: playpen::vmm_jail::Identity::Subordinate,
        uid: VMM_ID,
        gid: VMM_ID,
        entries: &entries,
        #[cfg(feature = "test-plants")]
        test_pause: None,
        #[cfg(feature = "test-plants")]
        test_weaken: None,
    };
    let listeners = Listeners::open()?;
    let command = [OsString::from("/probe"), OsString::from("send=tap0")];
    let changes = carrier_changes(&ip_tap());
    let jailed = playpen::vmm_jail::spawn(&jail, Path::new("/probe"), &command)?;
    say(&format!("SUP ip_attached {}", wait_attached(changes)?));
    // The probe writes every 20 ms: time for a good many frames.
    std::thread::sleep(Duration::from_millis(500));
    say(&format!("SUP received_before_gate {}", listeners.drain()));
    match up.load_gate(nft, &approval()?, false) {
        Ok(gated) => {
            say("SUP load_gate loaded");
            let _ = gated.teardown();
        }
        Err(e) => say(&format!("SUP load_gate {e}")),
    }
    say(&format!(
        "SUP nft_tables {}",
        run_tool("nft", &["list", "tables"])
    ));
    say(&format!("SUP forward_end {}", forward_now()));
    say(&format!("SUP received_by_refusal {}", listeners.drain()));
    // The refused gate tore the TAP down.
    say(&format!("SUP tap_after_refusal {}", tap_absent()));
    // The VMM ends when the driver closes standard input.
    end_vmm(&jailed, &leaf)?;
    Ok(())
}

/// UDP listeners in the supervisor's namespace for what the probe's
/// `send=` writes: on the TAP's address (bound before it has it), on
/// every IPv4 address, and on every IPv6 address.
struct Listeners {
    v4_tap: std::net::UdpSocket,
    v4_any: std::net::UdpSocket,
    v6_any: std::net::UdpSocket,
}

impl Listeners {
    fn open() -> Result<Self, String> {
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        // SAFETY: plain socket call.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(format!("socket: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: just made, owned here.
        let v4_tap = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        let one: libc::c_int = 1;
        // SAFETY: an int option.
        let rc = unsafe {
            libc::setsockopt(
                v4_tap.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_FREEBIND,
                (&raw const one).cast(),
                4,
            )
        };
        if rc != 0 {
            return Err(format!("IP_FREEBIND: {}", std::io::Error::last_os_error()));
        }
        let sa = nix::sys::socket::SockaddrIn::new(192, 0, 2, 1, 5001);
        nix::sys::socket::bind(v4_tap.as_raw_fd(), &sa).map_err(|e| format!("bind 5001: {e}"))?;
        let v4_any =
            std::net::UdpSocket::bind("0.0.0.0:5002").map_err(|e| format!("bind 5002: {e}"))?;
        let v6_any =
            std::net::UdpSocket::bind("[::]:5003").map_err(|e| format!("bind 5003: {e}"))?;
        for s in [&v4_tap, &v4_any, &v6_any] {
            s.set_nonblocking(true).map_err(|e| e.to_string())?;
        }
        Ok(Self {
            v4_tap,
            v4_any,
            v6_any,
        })
    }

    /// How many datagrams each has queued: `tap=N any4=N any6=N`.
    fn drain(&self) -> String {
        let count = |s: &std::net::UdpSocket| {
            let mut n = 0;
            let mut buf = [0u8; 64];
            while s.recv(&mut buf).is_ok() {
                n += 1;
            }
            n
        };
        format!(
            "tap={} any4={} any6={}",
            count(&self.v4_tap),
            count(&self.v4_any),
            count(&self.v6_any)
        )
    }
}

/// A persistent TAP `tap0` owned by `uid` and `gid`, made by hand.
fn make_tap(uid: u32, gid: u32) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|e| format!("open /dev/net/tun: {e}"))?;
    let mut ifr = [0u8; 40];
    ifr[..4].copy_from_slice(b"tap0");
    let flags: u16 = 0x0002 | 0x1000;
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    let fd = f.as_raw_fd();
    // SAFETY: a 40-byte ifreq for the kernel to read and write.
    if unsafe { libc::ioctl(fd, libc::TUNSETIFF, ifr.as_mut_ptr()) } != 0 {
        return Err(format!("TUNSETIFF: {}", std::io::Error::last_os_error()));
    }
    for (req, arg, what) in [
        (libc::TUNSETOWNER, u64::from(uid), "TUNSETOWNER"),
        (libc::TUNSETGROUP, u64::from(gid), "TUNSETGROUP"),
        (libc::TUNSETPERSIST, 1, "TUNSETPERSIST"),
    ] {
        // SAFETY: these take an integer argument.
        if unsafe { libc::ioctl(fd, req, arg) } != 0 {
            return Err(format!("{what}: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}
