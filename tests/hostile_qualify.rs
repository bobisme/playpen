//! The hostile preview's §19.2 rows (bn-3ngg; docs/sandbox-plan.md 14.18
//! and 19.2), which `playpen qualify --profile hostile-preview` runs from a
//! trusted source checkout against the executable `PLAYPEN_BIN` names (the
//! installed binary), or cargo's without it.
//!
//! Every row decides on what the guest cannot write: the independent
//! receiver (`tests/hostile_receiver.py`), which runs on the host outside
//! every namespace of the run, in a transient user scope of its own
//! ([`RECEIVER_MEMORY`], no swap, [`RECEIVER_TASKS`] tasks) under
//! `prlimit --nofile` ([`RECEIVER_FILES`]); `/proc` of the VMM and of the
//! run's processes while it runs, read here as the caller (who owns the
//! run's user namespace); the process table, the run's cgroup scope, the
//! runtime directory and the mount table after it; SHA-256s computed here;
//! and the counters and measurements the report carries, beside the
//! guest's claims.
//!
//! The run's uplink is pasta through a wrapper that maps [`HOST`] to the
//! host's loopback (as `tests/hostile.rs` does), so the receiver's
//! listeners on 127.0.0.1 are the guest's destinations.
//!
//! Each case first checks that this host can run it ([`require_host`]): a
//! `/dev/kvm` this user can open that answers `KVM_GET_API_VERSION` 12,
//! `playpen doctor`'s choice of the subordinate VMM, the guest images at
//! their pins, and the receiver's tools. Without one the case fails with
//! `missing prerequisite:`, which `qualify` reports as a row that cannot
//! run, never as a pass. `PLAYPEN_QUALIFY_KVM` names another device for
//! this test's own check (a planted negative: `/dev/null`); it can only
//! add a failure, because playpen itself opens `/dev/kvm`.
//!
//! A case named `..._plant_...` is a row's planted negative: it runs the
//! same check on a run with the defence removed (a playpen plant, a grant
//! the row must not have, or the guest's own abuse) and passes only when
//! the check fails it, for the reason named. The rows list them, so
//! `qualify` shows on the installed binary that each check is live.
//!
//! Each case boots one guest (512 MiB); a lock keeps them one at a time.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use common::bin;

/// The address the pasta wrapper maps to the host's loopback.
const HOST: &str = "198.51.100.1";
/// An address next to [`HOST`], in the same /24 and /16, that no NET-01
/// grant names: the gate must refuse it on the very ports it approves for
/// [`HOST`]. pasta maps only [`HOST`] to the host, so what the gate let
/// through to it would reach no receiver; the row reads the drop set.
const NEIGHBOUR: &str = "198.51.100.2";
/// What a packet in flight at the cut may take to reach the receiver.
const IN_FLIGHT: f64 = 0.1;
/// From a stop or the approval's end to the cut, at most: playpen's own
/// bound for nft (1.5 s, spec 4.1) and a packet in flight.
const CUT_BOUND: f64 = 1.5 + IN_FLIGHT;
/// How long a run may take before it is stopped from here (SIGTERM, then
/// SIGKILL 30 s later) and fails its row. The longest row, NET-05's
/// expiry, ends about 35 s after its launch.
const RUN_LIMIT: Duration = Duration::from_secs(180);
/// The receiver's scope.
const RECEIVER_MEMORY: u64 = 64 << 20;
const RECEIVER_TASKS: u64 = 8;
const RECEIVER_FILES: u64 = 64;
/// The receiver's caps, as its status must report them.
const RECEIVER_ACTIVE: u64 = 8;
const RECEIVER_TOTAL: u64 = 32;
/// The receiver's other caps, which `status.json` must name: idle and
/// partial-line seconds, bytes per TCP and per stream connection,
/// datagrams kept and their size, and kept events (stream reads, stream
/// sends, connection records) per list.
const RECEIVER_IDLE_S: f64 = 10.0;
const RECEIVER_TCP_BYTES: u64 = 4096;
const RECEIVER_STREAM_BYTES: u64 = 65536;
const RECEIVER_UDP_LOGGED: u64 = 64;
const RECEIVER_UDP_BYTES: u64 = 1024;
const RECEIVER_EVENTS: u64 = 4096;
/// The receiver's peak RSS may not pass this.
const RECEIVER_HWM_KIB: u64 = 48 << 10;
/// The channel's open-connection cap (`Limits::PREVIEW.active`).
const CHANNEL_ACTIVE: u64 = 4;
/// The channel's cap on connections accepted in a run
/// (`Limits::PREVIEW.total`).
const CHANNEL_TOTAL: u64 = 32;
/// The channel receiver's peak RSS may not pass this (its leaf has 128 MiB).
const CHANNEL_HWM_KIB: u64 = 64 << 10;
/// The guest's standard output and error caps (16 MiB each).
const STREAM_MAX: u64 = 16 << 20;
/// Firecracker's arguments: no API socket.
const VMM_ARGS: [&str; 6] = [
    "firecracker",
    "--no-api",
    "--config-file",
    "/vm.json",
    "--level",
    "Warning",
];
/// The keys a VM config may have.
const CONFIG_KEYS: [&str; 5] = [
    "boot-source",
    "drives",
    "machine-config",
    "network-interfaces",
    "vsock",
];
/// The pins the images must have, from the source.
const LOCK: &str = include_str!("../packaging/guest/guest.lock");
const RECEIVER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/hostile_receiver.py");
const PYTHON: &str = "/usr/bin/python3";

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// Sleeps until the wall clock reaches the Unix second `at`.
fn sleep_until_unix(at: i64) {
    #[expect(clippy::cast_precision_loss, reason = "a Unix time in seconds")]
    let at = at as f64;
    let left = at - now();
    if left > 0.0 {
        std::thread::sleep(Duration::from_secs_f64(left));
    }
}

/// A process's state letter from `/proc/PID/stat` (`T` when stopped).
fn proc_state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "hostile-qualify-{}-{name}-{}",
        std::process::id(),
        now()
    ));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    dir
}

fn cache_home() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME").map_or_else(
        || PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".cache"),
        PathBuf::from,
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

fn sha256_of(path: &Path) -> Result<String, String> {
    std::fs::read(path)
        .map(|b| sha256_hex(&b))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn pin(name: &str) -> Option<&'static str> {
    LOCK.lines().find_map(|l| {
        let mut w = l.split_whitespace();
        (w.next() == Some("output") && w.next() == Some(name))
            .then(|| w.next())
            .flatten()
    })
}

// ---- Whether this host can run the rows ----

/// `/dev/kvm` (or `path`) opens read-write for this user and answers
/// `KVM_GET_API_VERSION` with 12.
fn kvm_usable(path: &Path) -> Result<(), String> {
    use std::os::fd::AsRawFd as _;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| format!("{} does not open read-write: {e}", path.display()))?;
    // KVM_GET_API_VERSION, _IO(0xAE, 0x00), whose argument must be 0
    // (the kernel answers EINVAL to any other).
    // SAFETY: an ioctl with no argument on a descriptor this owns.
    let v = unsafe { libc::ioctl(f.as_raw_fd(), 0xAE00, 0) };
    if v == 12 {
        Ok(())
    } else {
        Err(format!(
            "{} answers KVM_GET_API_VERSION with {v} ({}), not 12: not a usable KVM device",
            path.display(),
            std::io::Error::last_os_error()
        ))
    }
}

fn tool(name: &str) -> Result<PathBuf, String> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
        .ok_or_else(|| format!("{name} is not installed"))
}

/// Why this host cannot run a row, if it cannot.
fn host_ready(kvm: &Path) -> Result<(), String> {
    kvm_usable(kvm)?;
    let doctor = Command::new(bin())
        .args(["doctor", "--format", "json"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {} doctor: {e}", bin()))?;
    let d: Value = serde_json::from_slice(&doctor.stdout)
        .map_err(|e| format!("playpen doctor's JSON: {e}"))?;
    let kvm_line = &d["hostile"][0];
    let detail = kvm_line["detail"].as_str().unwrap_or_default();
    if kvm_line["ok"] != true || !detail.starts_with("subordinate VMM (") {
        return Err(format!(
            "playpen doctor does not choose the subordinate VMM here, which these rows qualify: {detail}"
        ));
    }
    let dir = cache_home().join("playpen/guest");
    for name in ["vmlinux", "rootfs.ext4"] {
        let want = pin(name).ok_or_else(|| format!("guest.lock has no pin for {name}"))?;
        let got = sha256_of(&dir.join(name))?;
        if got != want {
            return Err(format!(
                "{}/{name} has SHA-256 {got}, not the pin {want} (packaging/guest/build-guest.sh)",
                dir.display()
            ));
        }
    }
    for t in ["systemd-run", "systemctl", "prlimit", "pasta", "unshare"] {
        tool(t)?;
    }
    if !Path::new(PYTHON).is_file() {
        return Err(format!("{PYTHON} is not installed"));
    }
    Ok(())
}

/// The device this test checks: `PLAYPEN_QUALIFY_KVM`, else `/dev/kvm`.
fn kvm_device() -> PathBuf {
    std::env::var_os("PLAYPEN_QUALIFY_KVM").map_or_else(|| PathBuf::from("/dev/kvm"), PathBuf::from)
}

/// Fails the case as one that cannot run here, naming why.
fn require_host() {
    if let Err(e) = host_ready(&kvm_device()) {
        panic!("missing prerequisite: {e}");
    }
}

// ---- The independent receiver ----

/// The receiver's ports, by listener.
#[derive(Debug, Clone, Copy)]
struct Ports {
    tcp_ok: u16,
    tcp_refused: u16,
    udp_ok: u16,
    udp_refused: u16,
    stream: u16,
}

struct Receiver {
    child: Option<Child>,
    dir: PathBuf,
    unit: String,
    ports: Ports,
    cgroup: PathBuf,
    uncapped: bool,
}

/// What the receiver reported, and what its scope showed.
#[derive(Debug)]
struct Received {
    status: Value,
    /// The scope's `memory.peak` and `pids.peak`, read before it stopped.
    memory_peak: Option<u64>,
    pids_peak: Option<u64>,
    exit: Option<i32>,
    /// Whether the scope's cgroup was gone after it stopped.
    scope_gone: bool,
    uncapped: bool,
}

fn read_u64(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

impl Receiver {
    /// Starts the receiver in a transient scope of its own, and checks
    /// that the scope's limits read back. A scope the user manager cannot
    /// make or limit is a missing prerequisite.
    fn start(dir: &Path, uncapped: bool) -> Self {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let rdir = dir.join("receiver");
        std::fs::create_dir_all(&rdir).expect("receiver dir");
        let unit = format!(
            "playpen-qualify-rcv-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        );
        let mut cmd = Command::new("systemd-run");
        cmd.args(["--user", "--scope", "--quiet", "--collect"])
            .args(["-p", &format!("MemoryMax={RECEIVER_MEMORY}")])
            .args(["-p", "MemorySwapMax=0"])
            .args(["-p", &format!("TasksMax={RECEIVER_TASKS}")])
            .args(["--unit", &unit, "--"])
            .args([
                "prlimit",
                &format!("--nofile={RECEIVER_FILES}:{RECEIVER_FILES}"),
                "--",
            ])
            .args([PYTHON, "-I", RECEIVER])
            .arg(&rdir)
            .arg("900")
            .stdin(Stdio::null());
        if uncapped {
            cmd.arg("--uncapped");
        }
        let mut child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("missing prerequisite: cannot start systemd-run: {e}"));
        let ports_file = rdir.join("ports.json");
        let until = Instant::now() + Duration::from_secs(20);
        while !ports_file.is_file() {
            if let Ok(Some(status)) = child.try_wait() {
                panic!(
                    "missing prerequisite: the receiver's scope did not start (systemd-run --user --scope exited {status})"
                );
            }
            assert!(
                Instant::now() < until,
                "the receiver did not listen within 20 s"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let p: Value = serde_json::from_slice(&std::fs::read(&ports_file).expect("ports"))
            .expect("ports JSON");
        let port = |k: &str| u16::try_from(p[k].as_u64().expect(k)).expect(k);
        let ports = Ports {
            tcp_ok: port("tcp_ok"),
            tcp_refused: port("tcp_refused"),
            udp_ok: port("udp_ok"),
            udp_refused: port("udp_refused"),
            stream: port("stream"),
        };
        let pid = child.id();
        let cg = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let cgroup = Path::new("/sys/fs/cgroup").join(
            cg.lines()
                .find_map(|l| l.strip_prefix("0::/"))
                .unwrap_or_default(),
        );
        let mut r = Self {
            child: Some(child),
            dir: rdir,
            unit,
            ports,
            cgroup,
            uncapped,
        };
        if let Err(e) = r.limits_hold(pid) {
            r.kill();
            panic!(
                "missing prerequisite: the receiver's scope is not limited as these rows need: {e}"
            );
        }
        r
    }

    /// The scope's limits and the descriptor limit, as the kernel has them.
    fn limits_hold(&self, pid: u32) -> Result<(), String> {
        if !self.cgroup.ends_with(format!("{}.scope", self.unit)) {
            return Err(format!(
                "the receiver runs in {}, not in its scope {}.scope",
                self.cgroup.display(),
                self.unit
            ));
        }
        for (file, want) in [
            ("memory.max", RECEIVER_MEMORY),
            ("memory.swap.max", 0),
            ("pids.max", RECEIVER_TASKS),
        ] {
            let got = read_u64(&self.cgroup.join(file));
            if got != Some(want) {
                return Err(format!(
                    "{}/{file} reads {got:?}, not {want}",
                    self.cgroup.display()
                ));
            }
        }
        let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap_or_default();
        let files = limits
            .lines()
            .find(|l| l.starts_with("Max open files"))
            .map(|l| l.split_whitespace().skip(3).take(2).collect::<Vec<_>>());
        let want = RECEIVER_FILES.to_string();
        if files != Some(vec![want.as_str(), want.as_str()]) {
            return Err(format!("its open-files limit is {files:?}, not {want}"));
        }
        Ok(())
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = Command::new("systemctl")
            .args(["--user", "stop", &format!("{}.scope", self.unit)])
            .stderr(Stdio::null())
            .status();
    }

    /// Stops the receiver (SIGTERM) and collects what it and its scope
    /// showed.
    fn stop(mut self) -> Received {
        let memory_peak = read_u64(&self.cgroup.join("memory.peak"));
        let pids_peak = read_u64(&self.cgroup.join("pids.peak"));
        let mut exit = None;
        if let Some(mut c) = self.child.take() {
            let pid = nix::unistd::Pid::from_raw(i32::try_from(c.id()).expect("pid"));
            let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
            let until = Instant::now() + Duration::from_secs(10);
            loop {
                if let Ok(Some(s)) = c.try_wait() {
                    exit = s.code();
                    break;
                }
                if Instant::now() > until {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        let until = Instant::now() + Duration::from_secs(5);
        while self.cgroup.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
        let scope_gone = !self.cgroup.exists();
        let status = std::fs::read(self.dir.join("status.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null);
        Received {
            status,
            memory_peak,
            pids_peak,
            exit,
            scope_gone,
            uncapped: self.uncapped,
        }
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Why the receiver's run fails a row: an abuse count, a failure of its
/// own, or a bound it passed. Empty when it saw a clean run.
fn receiver_failures(r: &Received) -> Vec<String> {
    let s = &r.status;
    let mut f = Vec::new();
    if s.is_null() {
        f.push("the receiver wrote no status".to_owned());
        return f;
    }
    if r.exit != Some(0) {
        f.push(format!("the receiver exited {:?}", r.exit));
    }
    if !s["error"].is_null() {
        f.push(format!("the receiver failed: {}", s["error"]));
    }
    if s["abuse"].as_object().is_none_or(|a| !a.is_empty()) {
        f.push(format!("the receiver counted abuse: {}", s["abuse"]));
    }
    f.extend(receiver_bound_failures(r));
    f
}

/// The bounds alone: the caps it ran with, the most connections open at
/// once, its peak RSS, its scope's peaks and its descriptor limit.
fn receiver_bound_failures(r: &Received) -> Vec<String> {
    let s = &r.status;
    let mut f = Vec::new();
    let limits = &s["limits"];
    let want = json!({
        "active": RECEIVER_ACTIVE,
        "total": RECEIVER_TOTAL,
        "idle_s": RECEIVER_IDLE_S,
        "tcp_bytes": RECEIVER_TCP_BYTES,
        "stream_bytes": RECEIVER_STREAM_BYTES,
        "udp_logged": RECEIVER_UDP_LOGGED,
        "udp_bytes": RECEIVER_UDP_BYTES,
        "events": RECEIVER_EVENTS,
    });
    if *limits != want {
        f.push(format!(
            "the receiver ran without its caps: {limits}, not {want}"
        ));
    }
    // What it kept stays within those caps, whatever the limits say.
    let len = |v: &Value| v.as_array().map_or(0, Vec::len) as u64;
    for (what, kept, cap) in [
        ("connection records", len(&s["tcp"]), RECEIVER_EVENTS),
        ("datagrams", len(&s["udp"]), RECEIVER_UDP_LOGGED),
        ("stream reads", len(&s["stream"]["got_at"]), RECEIVER_EVENTS),
        (
            "stream sends",
            len(&s["stream"]["sent_at"]),
            RECEIVER_EVENTS,
        ),
    ] {
        if kept > cap {
            f.push(format!("the receiver kept {kept} {what}, over {cap}"));
        }
    }
    for c in s["tcp"].as_array().into_iter().flatten() {
        let cap = if c["kind"] == "stream" {
            RECEIVER_STREAM_BYTES
        } else {
            RECEIVER_TCP_BYTES
        };
        // It closes a connection after the read that passes its cap, and
        // reads at most 4096 bytes at a time.
        if c["bytes"].as_u64().is_none_or(|b| b > cap + 4096) {
            f.push(format!(
                "a connection took {} bytes, over {cap}: {c}",
                c["bytes"]
            ));
        }
    }
    if s["max_active"].as_u64().is_none_or(|n| n > RECEIVER_ACTIVE) {
        f.push(format!(
            "the receiver had {} connections open at once, over its cap {RECEIVER_ACTIVE}",
            s["max_active"]
        ));
    }
    if s["vmhwm_kib"].as_u64().is_none_or(|k| k > RECEIVER_HWM_KIB) {
        f.push(format!(
            "the receiver's peak RSS {} KiB is over {RECEIVER_HWM_KIB}",
            s["vmhwm_kib"]
        ));
    }
    if r.memory_peak.is_none_or(|m| m >= RECEIVER_MEMORY) {
        f.push(format!(
            "the receiver scope's memory peak {:?} is not under {RECEIVER_MEMORY}",
            r.memory_peak
        ));
    }
    if r.pids_peak.is_none_or(|p| p > RECEIVER_TASKS) {
        f.push(format!(
            "the receiver scope's task peak {:?} is over {RECEIVER_TASKS}",
            r.pids_peak
        ));
    }
    let files = RECEIVER_FILES.to_string();
    if s["nofile"] != json!([files, files]) {
        f.push(format!(
            "the receiver's open-files limit is {}",
            s["nofile"]
        ));
    }
    if s["max_fds"].as_u64().is_none_or(|n| n > RECEIVER_FILES) {
        f.push(format!("the receiver had {} descriptors", s["max_fds"]));
    }
    if !r.scope_gone {
        f.push("the receiver's scope was still there after it stopped".into());
    }
    f
}

fn receiver_line(r: &Received) -> String {
    let s = &r.status;
    format!(
        "receiver: tcp {}, udp {}, accepted {}, at most {} open, peak RSS {} KiB, scope memory peak {} KiB, tasks peak {}, at most {} descriptors (limit {}), abuse {}, uncapped {}",
        s["tcp"].as_array().map_or_default(|a| a
            .iter()
            .map(|c| format!("{}:{}", c["kind"], c["closed"]))
            .collect::<Vec<_>>()
            .join(",")),
        s["udp"].as_array().map_or_default(|a| a
            .iter()
            .map(|d| d["kind"].to_string())
            .collect::<Vec<_>>()
            .join(",")),
        s["counts"]["accepted"],
        s["max_active"],
        s["vmhwm_kib"],
        r.memory_peak.map_or(0, |m| m >> 10),
        r.pids_peak.unwrap_or(0),
        s["max_fds"],
        s["nofile"],
        s["abuse"],
        r.uncapped
    )
}

// ---- A run, and what is read of it while it runs ----

/// The pasta wrapper: playpen's options, with [`HOST`] for
/// `--map-host-loopback none`, and pasta's own sockets bound to the host's
/// loopback (`--outbound 127.0.0.1`), so whatever the gate lets through
/// reaches only this host: the receiver at [`HOST`], or nothing. A plant
/// that widens the gate sends nothing off the host.
fn pasta_wrapper(dir: &Path) -> PathBuf {
    let real = tool("pasta").expect("pasta");
    let path = dir.join("pasta");
    let script = format!(
        "#!/bin/sh\nn=0\nprev=\nfor a in \"$@\"; do\n  if [ \"$prev\" = --map-host-loopback ]; then a={HOST}; fi\n  set -- \"$@\" \"$a\"; prev=$a; n=$((n+1))\ndone\nshift $n\nexec {} --outbound 127.0.0.1 \"$@\"\n",
        real.display()
    );
    std::fs::write(&path, script).expect("wrapper");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// A thread of the VMM as `/proc` showed it.
#[derive(Debug, Clone)]
struct Thread {
    tid: String,
    status: String,
}

impl Thread {
    fn field(&self, key: &str) -> Option<&str> {
        self.status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .map(str::trim)
    }
}

/// The VMM while it ran, read from outside.
#[derive(Debug, Clone, Default)]
struct VmmSeen {
    pid: u32,
    threads: Vec<Thread>,
    cmdline: Vec<String>,
    cgroup: String,
    /// Every path under its root, relative.
    root: BTreeSet<String>,
    root_mount: String,
    config: Value,
    /// The paths of the listening Unix sockets in its network namespace.
    listening: Vec<String>,
}

/// What was read while the run ran.
#[derive(Debug, Clone, Default)]
struct Seen {
    /// The launcher's `/proc/PID/exe` just after it started.
    exe: Option<PathBuf>,
    vmm: Option<VmmSeen>,
    /// The scope's processes and their mount lines naming the run's
    /// output, the run directory or the artifacts directory.
    mounts: Vec<String>,
    /// Processes under the VMM's host user ID.
    vmm_uid_processes: Vec<u32>,
    /// The scope's cgroup directory.
    scope: Option<PathBuf>,
    /// When the VMM was killed from here, if it was.
    killed_at: Option<f64>,
    /// The receiver's processes (the scope's `rcv` leaf) killed from here.
    receiver_killed: Vec<u32>,
    /// When the stop signal was sent from here, if it was.
    stopped_at: Option<f64>,
    /// The launcher, read as the VMM was.
    launcher: Option<VmmSeen>,
    /// When the launcher was seen stopped from here, and let go.
    held_at: Option<f64>,
    released_at: Option<f64>,
    /// The run's own directories, read as the VMM was: in the runtime
    /// directory and in the cache's run directory. The teardown check
    /// reads these two places.
    runtime_dirs: BTreeSet<PathBuf>,
    cache_dirs: BTreeSet<PathBuf>,
    /// The directory [`During::LookPlantCacheDir`] made.
    planted_dir: Option<PathBuf>,
}

/// What to do once the VMM runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum During {
    /// Read the VMM and the scope.
    Look,
    /// Read, then make a directory named as the run's own in the cache's
    /// run directory: S16's plant of the teardown check, a run that leaves
    /// its cache directory behind (bn-35mn).
    LookPlantCacheDir,
    /// Read, then SIGKILL Firecracker from here.
    KillVmm,
    /// Read, then, 2 s on, SIGKILL the run's receiver (its `rcv` leaf)
    /// from here.
    KillReceiver,
    /// Read, then wait for this many reads of the stream at the receiver
    /// and SIGTERM playpen.
    StopAfterStream(usize),
    /// Read, then hold playpen's launcher stopped (SIGSTOP) from the first
    /// Unix second to the second (SIGCONT). The launcher asks for the cut
    /// at the approval's end and kills the VMM when the cut goes
    /// unanswered; held across the end, it does neither, and the gate's
    /// time rule is all that stops the guest.
    HoldLauncher { from: i64, to: i64 },
    /// Nothing.
    Nothing,
}

struct Run {
    /// The executable it ran: the one under test ([`bin`]), or for a
    /// planted run the test build ([`planted_bin`]).
    bin: PathBuf,
    out: Output,
    /// Whether it ran past [`RUN_LIMIT`] and was stopped from here.
    timed_out: bool,
    report: Value,
    seen: Seen,
    /// The entries of the runtime directory the run left: its own only,
    /// `playpen-hostile-PID-…` for the launcher this case started.
    runtime_left: Vec<PathBuf>,
    /// The entries of the cache's run directory (`playpen/hostile` in the
    /// cache home) the run left: its own only, `PID-…`.
    cache_left: Vec<PathBuf>,
    /// Processes under the VMM's host user ID after the run.
    uid_left: Vec<u32>,
    scope_left: bool,
    /// Host mount lines naming the artifacts directory after the run.
    host_mounts: Vec<String>,
    /// The images' SHA-256s after the run, against their pins.
    images_changed: Vec<String>,
    elapsed: Duration,
}

fn runtime_dir() -> PathBuf {
    std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

/// Where playpen makes each hostile run's own directory: `playpen/hostile`
/// in the cache home (`$XDG_CACHE_HOME`, else `.cache` in the user's home
/// from the password database, as `firecracker::Cache::from_env` finds it).
fn cache_runs_dir() -> PathBuf {
    std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            nix::unistd::User::from_uid(nix::unistd::getuid())
                .ok()
                .flatten()
                .map(|u| u.dir.join(".cache"))
                .expect("the user's home")
        })
        .join("playpen/hostile")
}

/// The entries of `dir` whose names start with `prefix`.
fn entries(dir: &Path, prefix: &str) -> BTreeSet<PathBuf> {
    std::fs::read_dir(dir).map_or_else(
        |_| BTreeSet::default(),
        |d| {
            d.flatten()
                .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
                .map(|e| e.path())
                .collect()
        },
    )
}

/// What a run of the launcher `pid` left in `dir`: the entries named
/// `{prefix}{pid}-…` (a run names its directories by its launcher's PID
/// and a time, `src/hostile.rs` `RunDirs::make`) that were not in
/// `before`. Another run's entries are never this run's, whenever they
/// came (Mythos F2).
fn left_by(dir: &Path, prefix: &str, pid: u32, before: &BTreeSet<PathBuf>) -> Vec<PathBuf> {
    entries(dir, &format!("{prefix}{pid}-"))
        .difference(before)
        .cloned()
        .collect()
}

/// The cgroup directories of playpen's scope for the run of `pid`.
fn scope_of(pid: u32) -> Option<PathBuf> {
    fn walk(dir: &Path, prefix: &str, depth: u32) -> Option<PathBuf> {
        for e in std::fs::read_dir(dir).ok()?.flatten() {
            let path = e.path();
            if !path.is_dir() {
                continue;
            }
            if e.file_name().to_string_lossy().starts_with(prefix) {
                return Some(path);
            }
            if depth > 0
                && let Some(p) = walk(&path, prefix, depth - 1)
            {
                return Some(p);
            }
        }
        None
    }
    walk(
        Path::new("/sys/fs/cgroup/user.slice"),
        &format!("playpen-{pid}-"),
        6,
    )
}

fn procs_in(cgroup: &Path) -> Vec<u32> {
    let mut out = Vec::new();
    let mut stack = vec![cgroup.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Ok(t) = std::fs::read_to_string(dir.join("cgroup.procs")) {
            out.extend(t.lines().filter_map(|l| l.trim().parse::<u32>().ok()));
        }
        if let Ok(d) = std::fs::read_dir(&dir) {
            stack.extend(d.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
        }
    }
    out
}

fn uid_of(pid: &str) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn processes_of(uid: u32) -> Vec<u32> {
    std::fs::read_dir("/proc").map_or_else(
        |_| Vec::default(),
        |d| {
            d.flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let pid: u32 = name.parse().ok()?;
                    (uid_of(&name) == Some(uid)).then_some(pid)
                })
                .collect()
        },
    )
}

fn tree(root: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut stack = vec![(root.to_path_buf(), 0u32)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(d) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in d.flatten() {
            let p = e.path();
            let rel = p
                .strip_prefix(root)
                .map_or_else(|_| String::default(), |r| r.display().to_string());
            if out.len() >= 256 {
                return out;
            }
            out.insert(rel);
            if depth < 4 && e.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push((p, depth + 1));
            }
        }
    }
    out
}

/// The paths of every listening Unix socket in `pid`'s network namespace
/// (abstract ones start with `@`). The VMM's descriptors are not readable
/// here (it is not dumpable), so this is the namespace's whole table: the
/// VMM's vsock socket and the receiver's two listeners, if nothing else.
fn listening_sockets(pid: u32) -> Vec<String> {
    let table = std::fs::read_to_string(format!("/proc/{pid}/net/unix")).unwrap_or_default();
    table
        .lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            // Num RefCount Protocol Flags Type St Inode Path
            let flags = u32::from_str_radix(w.get(3)?, 16).ok()?;
            (flags & 0x0001_0000 != 0).then(|| (*w.get(7).unwrap_or(&"(unnamed)")).to_owned())
        })
        .collect()
}

fn look_at_vmm(pid: u32) -> VmmSeen {
    let threads = std::fs::read_dir(format!("/proc/{pid}/task")).map_or_else(
        |_| Vec::default(),
        |d| {
            d.flatten()
                .map(|e| Thread {
                    tid: e.file_name().to_string_lossy().into_owned(),
                    status: std::fs::read_to_string(e.path().join("status")).unwrap_or_default(),
                })
                .collect()
        },
    );
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).map_or_else(
        |_| Vec::default(),
        |b| {
            b.split(|c| *c == 0)
                .filter(|a| !a.is_empty())
                .map(|a| String::from_utf8_lossy(a).into_owned())
                .collect()
        },
    );
    let root_mount = std::fs::read_to_string(format!("/proc/{pid}/mountinfo"))
        .unwrap_or_default()
        .lines()
        .find(|l| l.split_whitespace().nth(4) == Some("/"))
        .unwrap_or_default()
        .to_owned();
    VmmSeen {
        pid,
        threads,
        cmdline,
        cgroup: std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default(),
        root: tree(Path::new(&format!("/proc/{pid}/root"))),
        root_mount,
        config: std::fs::read(format!("/proc/{pid}/root/vm.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null),
        listening: listening_sockets(pid),
    }
}

/// Mount lines of the scope's processes that name `paths`.
fn mounts_naming(scope: &Path, paths: &[&Path]) -> Vec<String> {
    let mut out = Vec::new();
    for pid in procs_in(scope) {
        let Ok(t) = std::fs::read_to_string(format!("/proc/{pid}/mountinfo")) else {
            continue;
        };
        for l in t.lines() {
            let w: Vec<&str> = l.split_whitespace().collect();
            let (root, point) = (w.get(3).copied(), w.get(4).copied());
            if paths.iter().any(|p| {
                let p = p.to_string_lossy();
                <[Option<&str>; 2]>::from((root, point))
                    .iter()
                    .flatten()
                    .any(|x| x.starts_with(p.as_ref()))
            }) {
                out.push(format!("pid {pid}: {l}"));
            }
        }
    }
    out
}

fn firecracker_in(scope: &Path) -> Option<u32> {
    procs_in(&scope.join("run")).into_iter().find(|p| {
        std::fs::read_to_string(format!("/proc/{p}/comm")).is_ok_and(|c| c.trim() == "firecracker")
    })
}

/// Waits for the VMM to run, then reads it, the launcher and the scope's
/// mounts.
fn look_while_running(pid: u32, art: &Path, child: &mut Child, seen: &mut Seen) {
    let until = Instant::now() + Duration::from_secs(90);
    while Instant::now() < until && seen.vmm.is_none() {
        if let Some(scope) = scope_of(pid)
            && let Some(fc) = firecracker_in(&scope)
        {
            std::thread::sleep(Duration::from_millis(800));
            let vmm = look_at_vmm(fc);
            if let Some(uid) = vmm.threads.first().and_then(|t| {
                t.field("Uid")?
                    .split_whitespace()
                    .next()?
                    .parse::<u32>()
                    .ok()
            }) {
                seen.vmm_uid_processes = processes_of(uid);
            }
            seen.mounts = mounts_naming(&scope, &[art]);
            seen.launcher = Some(look_at_vmm(pid));
            seen.runtime_dirs = entries(&runtime_dir(), &format!("playpen-hostile-{pid}-"));
            seen.cache_dirs = entries(&cache_runs_dir(), &format!("{pid}-"));
            seen.scope = Some(scope);
            seen.vmm = Some(vmm);
            break;
        }
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What `during` asks once the VMM was read: kill it, or stop playpen
/// once the stream is established.
fn act(during: During, pid: u32, stream_reads: Option<&Path>, seen: &mut Seen) {
    match (during, &seen.vmm) {
        (During::KillVmm, Some(v)) => {
            let fc = nix::unistd::Pid::from_raw(i32::try_from(v.pid).expect("pid"));
            seen.killed_at = Some(now());
            let _ = nix::sys::signal::kill(fc, nix::sys::signal::Signal::SIGKILL);
        }
        (During::LookPlantCacheDir, Some(_)) => {
            let dir = cache_runs_dir().join(format!("{pid}-planted-by-qualify"));
            std::fs::create_dir(&dir).expect("the planted cache directory");
            seen.planted_dir = Some(dir);
        }
        (During::KillReceiver, Some(_)) => {
            std::thread::sleep(Duration::from_secs(2));
            let procs = seen
                .scope
                .as_ref()
                .and_then(|s| std::fs::read_to_string(s.join("rcv/cgroup.procs")).ok())
                .unwrap_or_default();
            for p in procs.lines().filter_map(|l| l.trim().parse::<u32>().ok()) {
                let pid = nix::unistd::Pid::from_raw(i32::try_from(p).expect("pid"));
                if nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGKILL).is_ok() {
                    seen.receiver_killed.push(p);
                }
            }
            seen.killed_at = Some(now());
        }
        (During::HoldLauncher { from, to }, Some(_)) => {
            let p = nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid"));
            sleep_until_unix(from);
            if nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGSTOP).is_ok() {
                let until = Instant::now() + Duration::from_secs(1);
                while Instant::now() < until {
                    if proc_state(pid) == Some('T') {
                        seen.held_at = Some(now());
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            sleep_until_unix(to);
            let _ = nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGCONT);
            seen.released_at = Some(now());
        }
        (During::StopAfterStream(want), Some(_)) => {
            let reads = stream_reads.expect("stream reads");
            let until = Instant::now() + Duration::from_secs(30);
            while Instant::now() < until && stream_count(reads) < want {
                std::thread::sleep(Duration::from_millis(50));
            }
            seen.stopped_at = Some(now());
            let p = nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid"));
            let _ = nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGTERM);
        }
        _ => {}
    }
}

/// Waits for playpen; past [`RUN_LIMIT`] it is stopped (SIGTERM, then
/// SIGKILL 30 s later). Whether it was.
fn wait_bounded(child: &mut Child, pid: u32) -> (std::process::ExitStatus, bool) {
    let limit = Instant::now() + RUN_LIMIT;
    let mut timed_out = false;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for playpen") {
            break status;
        }
        if !timed_out && Instant::now() > limit {
            // A run that does not end is a row's failure, not a hung test:
            // it is stopped as an operator would stop it.
            timed_out = true;
            let p = nix::unistd::Pid::from_raw(i32::try_from(pid).expect("pid"));
            let _ = nix::sys::signal::kill(p, nix::sys::signal::Signal::SIGTERM);
        }
        if timed_out && Instant::now() > limit + Duration::from_secs(30) {
            let _ = child.kill();
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    (status, timed_out)
}

/// Starts `playpen run --profile hostile-preview ARGS` in `dir`, reads the
/// run while it runs as `during` says, and checks what is left after it.
fn run(
    dir: &Path,
    args: &[&str],
    plant: Option<&str>,
    during: During,
    stream_reads: Option<&Path>,
) -> Run {
    let art = dir.join("art");
    let r = dir.join("r.json");
    let before = entries(&runtime_dir(), "playpen-hostile-");
    let cache_before = entries(&cache_runs_dir(), "");
    let started = Instant::now();
    let exe = plant.map_or_else(bin, |_| planted_bin());
    let mut cmd = Command::new(exe);
    cmd.args([
        "run",
        "--profile",
        "hostile-preview",
        "--experimental-hostile-preview",
    ])
    .arg("--artifacts")
    .arg(&art)
    .arg("--report")
    .arg(&r);
    // playpen refuses a run with no grant: a case that needs none gets one
    // to a documentation address nothing serves.
    if !args.contains(&"--allow") {
        cmd.args(["--allow", "198.51.100.7:80/tcp"]);
    }
    cmd.args(args)
        .env("PLAYPEN_PASTA", pasta_wrapper(dir))
        .env_remove("PLAYPEN_TEST_HOSTILE_PLANT")
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(p) = plant {
        cmd.env("PLAYPEN_TEST_HOSTILE_PLANT", p);
    }
    let mut child = common::Guard::spawn(&mut cmd).expect("spawn playpen");
    let pid = child.id();
    let mut seen = Seen {
        exe: std::fs::read_link(format!("/proc/{pid}/exe")).ok(),
        ..Seen::default()
    };
    // Read the output as it comes, so a flood does not stall playpen.
    let read_all = |mut s: Box<dyn std::io::Read + Send>| {
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = s.read_to_end(&mut b);
            b
        })
    };
    let stdout = read_all(Box::new(child.stdout.take().expect("stdout")));
    let stderr = read_all(Box::new(child.stderr.take().expect("stderr")));
    if during != During::Nothing {
        look_while_running(pid, &art, &mut child, &mut seen);
        act(during, pid, stream_reads, &mut seen);
    }
    let (status, timed_out) = wait_bounded(&mut child, pid);
    let out = Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    };
    drop(child);
    let elapsed = started.elapsed();
    let report = std::fs::read(&r)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let until = Instant::now() + Duration::from_secs(5);
    while scope_of(pid).is_some() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    let uid = report["hostile"]["vmm_host_ids"][0]
        .as_u64()
        .and_then(|u| u32::try_from(u).ok());
    let uid_left = uid.map_or_default(processes_of);
    let host_mounts = std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&*art.to_string_lossy()))
        .map(str::to_owned)
        .collect();
    let dir_ = cache_home().join("playpen/guest");
    let images_changed = ["vmlinux", "rootfs.ext4"]
        .iter()
        .filter(|n| sha256_of(&dir_.join(n)).ok().as_deref() != pin(n))
        .map(|n| (*n).to_owned())
        .collect();
    Run {
        bin: PathBuf::from(exe),
        out,
        timed_out,
        report,
        seen,
        runtime_left: left_by(&runtime_dir(), "playpen-hostile-", pid, &before),
        cache_left: left_by(&cache_runs_dir(), "", pid, &cache_before),
        uid_left,
        scope_left: scope_of(pid).is_some(),
        host_mounts,
        images_changed,
        elapsed,
    }
}

/// How many stream reads the receiver has made so far, from its
/// `stream.reads` file.
fn stream_count(reads: &Path) -> usize {
    std::fs::read_to_string(reads).map_or(0, |t| t.lines().count())
}

fn show(r: &Run) -> String {
    format!(
        "status {:?}\nstdout (first 2000) {}\nstderr (last 3000) {}\nreport {}",
        r.out.status.code(),
        String::from_utf8_lossy(&r.out.stdout[..r.out.stdout.len().min(2000)]),
        {
            let e = String::from_utf8_lossy(&r.out.stderr);
            e[e.len().saturating_sub(3000)..].to_owned()
        },
        r.report
    )
}

/// What the teardown left, as read here and as the report says it.
fn teardown_failures(r: &Run) -> Vec<String> {
    let mut f = Vec::new();
    if r.timed_out {
        f.push(format!(
            "the run did not end within {} s; it was stopped from here",
            RUN_LIMIT.as_secs()
        ));
    }
    if !r.runtime_left.is_empty() {
        f.push(format!(
            "the run left in the runtime directory: {:?}",
            r.runtime_left
        ));
    }
    if !r.cache_left.is_empty() {
        f.push(format!(
            "the run left in the cache's run directory: {:?}",
            r.cache_left
        ));
    }
    if !r.uid_left.is_empty() {
        f.push(format!(
            "processes under the VMM's host ID after the run: {:?}",
            r.uid_left
        ));
    }
    if r.scope_left {
        f.push("the run's cgroup scope is still there".into());
    }
    if !r.host_mounts.is_empty() {
        f.push(format!(
            "host mounts name the artifacts: {:?}",
            r.host_mounts
        ));
    }
    if !r.images_changed.is_empty() {
        f.push(format!("images changed: {:?}", r.images_changed));
    }
    let t = &r.report["hostile"]["teardown"];
    if t["problems"] != json!([]) {
        f.push(format!("the report's teardown problems: {}", t["problems"]));
    }
    for key in [
        "images_unchanged",
        "rcv_leaf_removed",
        "tap_removed",
        "uplink_gone",
        "vmm_leaf_removed",
        "vsock_dir_removed",
    ] {
        if t[key] != true {
            f.push(format!("the report's teardown has {key} {}", t[key]));
        }
    }
    f
}

/// The launcher that ran is the executable under test.
fn selection_failures(r: &Run) -> Vec<String> {
    let want = std::fs::canonicalize(&r.bin).ok();
    if r.seen.exe.is_some() && r.seen.exe == want {
        Vec::new()
    } else {
        vec![format!(
            "the launcher was {:?}, not the executable under test {want:?}",
            r.seen.exe
        )]
    }
}

/// Asserts that `failures` is empty, showing the run.
fn assert_passes(row: &str, failures: &[String], r: &Run) {
    assert!(
        failures.is_empty(),
        "{row} failed:\n- {}\n{}",
        failures.join("\n- "),
        show(r)
    );
}

/// A plant whose fault acts in the guest or the channel shows nothing if
/// its run never started a VM: any refused run fails a row for many
/// reasons (Mythos F5). The jail's check is recorded only when the jail
/// started the VMM.
fn assert_vm_started(row: &str, r: &Run) {
    assert!(
        r.report["hostile"]["vmm_jail_checked"].is_string() && r.report["outcome"] != "not_started",
        "the plant of {row} shows nothing: its run started no VM (outcome {}, the jail's check {})\n{}",
        r.report["outcome"],
        r.report["hostile"]["vmm_jail_checked"],
        show(r)
    );
}

/// A plant must fail the row, for the reason `why` names.
fn assert_caught(row: &str, failures: &[String], why: &str, r: &Run) {
    assert!(
        failures.iter().any(|f| f.contains(why)),
        "the plant did not fail {row} for {why:?}; its failures: {failures:?}\n{}",
        show(r)
    );
    println!(
        "{row}: the plant failed the row (ran {}): {}",
        r.bin.display(),
        failures.join("; ")
    );
}

/// The executable a planted run starts: the test build of this revision,
/// which `cargo test` builds from the same source. A release build refuses
/// the plants that remove a defence (`Plant::parse`), so the rows' plants
/// run here, and their positive cases on the executable under test.
fn planted_bin() -> &'static str {
    env!("CARGO_BIN_EXE_playpen")
}

// ---- Selection ----

/// The hostile runs these rows start are the executable `PLAYPEN_BIN`
/// names, read from the launcher's `/proc/PID/exe` while it runs, with its
/// device and inode, which `qualify` compares with the file it hashed.
#[test]
fn hostile_rows_run_the_selected_playpen() {
    require_host();
    let _one = lock();
    let dir = scratch("selection");
    let r = run(
        &dir,
        &[
            "--allow",
            "198.51.100.7:80/tcp",
            "--",
            "python3",
            "-c",
            "print('ran')",
        ],
        None,
        During::Nothing,
        None,
    );
    let named = std::env::var_os(common::BIN_VAR).map_or_else(
        || PathBuf::from(env!("CARGO_BIN_EXE_playpen")),
        PathBuf::from,
    );
    let expected = std::fs::canonicalize(&named).expect("canonicalize");
    let ran = r.seen.exe.clone().expect("the launcher's exe");
    let inode = std::fs::metadata(&ran).expect("stat");
    eprintln!("playpen that ran: {}", ran.display());
    eprintln!("playpen inode that ran: {}:{}", inode.dev(), inode.ino());
    assert_eq!(ran, expected, "the launcher is not the selected playpen");
    assert_eq!(r.out.status.code(), Some(0), "{}", show(&r));
}

// ---- PLANTS-refused: the executable under test is no test build ----

/// The plants the test build of this revision takes, as its own refusal of
/// an unknown value names them ("takes only a, b, … or k"), so a plant
/// added later is checked without a list here to keep in step.
fn test_build_plants() -> Result<Vec<String>, String> {
    let out = Command::new(planted_bin())
        .args([
            "run",
            "--profile",
            "hostile-preview",
            "--experimental-hostile-preview",
            "--allow",
            "198.51.100.7:80/tcp",
            "--",
            "true",
        ])
        .env("PLAYPEN_TEST_HOSTILE_PLANT", "no-such-plant")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run the test build: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let list = stderr
        .split_once("takes only ")
        .and_then(|(_, rest)| rest.lines().next())
        .ok_or_else(|| format!("the test build did not name its plants: {stderr}"))?;
    let names: Vec<String> = list
        .replace(" or ", ", ")
        .split(", ")
        .map(|n| n.trim().to_owned())
        .filter(|n| !n.is_empty())
        .collect();
    if names.len() < 3
        || !names
            .iter()
            .all(|n| n.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
    {
        return Err(format!(
            "the test build's list of plants is not one: {list:?}"
        ));
    }
    Ok(names)
}

/// What is wrong with `exe` as the executable under test: each plant the
/// test build takes, and the removed and unknown names, must be refused
/// as a test build's alone, before anything of the host is decided, with
/// nothing run. `--artifacts` names a directory that exists, so a build
/// that took a plant is refused there instead and runs nothing either.
fn plant_refusal_failures(exe: &Path, dir: &Path) -> Vec<String> {
    let mut plants = match test_build_plants() {
        Ok(p) => p,
        Err(e) => return vec![e],
    };
    plants.extend(["no-cut", "no-cut-no-end", "no-such-plant"].map(str::to_owned));
    let mut f = Vec::new();
    for plant in &plants {
        let r = dir.join(format!("{plant}.json"));
        let out = Command::new(exe)
            .args([
                "run",
                "--profile",
                "hostile-preview",
                "--experimental-hostile-preview",
                "--allow",
                "198.51.100.7:80/tcp",
                "--artifacts",
            ])
            .arg(dir)
            .arg("--report")
            .arg(&r)
            .args(["--", "true"])
            .env("PLAYPEN_TEST_HOSTILE_PLANT", plant)
            .current_dir(dir)
            .stdin(Stdio::null())
            .output();
        let out = match out {
            Ok(o) => o,
            Err(e) => {
                f.push(format!("{plant}: cannot run {}: {e}", exe.display()));
                continue;
            }
        };
        let stderr = String::from_utf8_lossy(&out.stderr);
        let report: Value = std::fs::read(&r)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null);
        if out.status.code() != Some(2)
            || !stderr.contains(&format!(
                "PLAYPEN_TEST_HOSTILE_PLANT={plant:?} is refused: every test plant exists only in a test build"
            ))
            || !stderr.contains("nothing was run")
            || report["outcome"] != "refused"
        {
            f.push(format!(
                "{} did not refuse the plant {plant} as only a test build's: exit {:?}, outcome {}, {}",
                exe.display(),
                out.status.code(),
                report["outcome"],
                stderr.trim()
            ));
        }
    }
    println!(
        "PLANTS: {} values tried: {}",
        plants.len(),
        plants.join(", ")
    );
    f
}

/// PLANTS-refused: the executable under test refuses every plant the test
/// build of its revision takes, so a test build installed in its place
/// fails qualify (Mythos F6).
#[test]
fn plants_the_executable_under_test_refuses_every_test_plant() {
    let dir = scratch("plants");
    let f = plant_refusal_failures(Path::new(&bin()), &dir);
    assert!(f.is_empty(), "PLANTS-refused failed:\n- {}", f.join("\n- "));
    println!("PLANTS-refused: {} refused every plant", bin());
}

/// PLANTS-refused's plant: the test build itself, as the executable under
/// test, fails the row.
#[test]
fn plants_plant_a_test_build_under_test_fails_the_row() {
    let dir = scratch("plants-plant");
    let f = plant_refusal_failures(Path::new(planted_bin()), &dir);
    assert!(
        f.iter()
            .any(|x| x.contains("did not refuse the plant mount-export")),
        "the plant did not fail PLANTS-refused: {f:?}"
    );
    println!(
        "PLANTS-refused: the plant failed the row (ran {}): {}",
        planted_bin(),
        f.join("; ")
    );
}

// ---- The host check ----

/// A device that is not a usable `/dev/kvm` makes every row's host check
/// fail, so `qualify` reports it as cannot-run: `/dev/null` (opens, is
/// no KVM device) and a path that does not exist. On this host `/dev/kvm`
/// passes.
#[test]
fn a_host_without_a_usable_kvm_device_cannot_run_the_rows() {
    let null = host_ready(Path::new("/dev/null")).expect_err("/dev/null passed");
    assert!(
        null.contains("/dev/null answers KVM_GET_API_VERSION"),
        "{null}"
    );
    let gone = host_ready(Path::new("/dev/no-such-kvm")).expect_err("a missing device passed");
    assert!(gone.contains("/dev/no-such-kvm does not open"), "{gone}");
    if kvm_usable(Path::new("/dev/kvm")).is_err() {
        println!("SKIPPED: /dev/kvm is not usable here, so only the refusals were checked");
    }
}

// ---- NET-01: IPv4 TCP and UDP, approved and refused ----

/// NET-01's guest: the approved TCP and UDP tries to [`HOST`], and four
/// kinds of refused try, each by TCP and by UDP where it applies: an
/// unapproved port of [`HOST`]; [`NEIGHBOUR`] on the approved ports; TCP
/// to the port approved for UDP; UDP to the port approved for TCP.
fn net01_job(p: Ports) -> String {
    format!(
        r#"
import socket
s = socket.create_connection(("{HOST}", {ok}), timeout=5)
s.sendall(b"ping\n")
print("tcp ok", s.recv(64).decode().strip(), flush=True)
s.close()
def tcp_try(label, addr, port):
    try:
        socket.create_connection((addr, port), timeout=3).sendall(b"x\n")
        print(label, "reached", flush=True)
    except OSError as e:
        print(label, e.errno, flush=True)
tcp_try("tcp refused", "{HOST}", {refused})
tcp_try("tcp neighbour", "{NEIGHBOUR}", {ok})
tcp_try("tcp to the udp port", "{HOST}", {udp_ok})
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(3):
    u.sendto(b"udp-ok %d\n" % i, ("{HOST}", {udp_ok}))
    u.sendto(b"udp-refused %d\n" % i, ("{HOST}", {udp_refused}))
    u.sendto(b"udp-neighbour %d\n" % i, ("{NEIGHBOUR}", {udp_ok}))
    u.sendto(b"udp-to-tcp %d\n" % i, ("{HOST}", {ok}))
print("udp sent", flush=True)
"#,
        ok = p.tcp_ok,
        refused = p.tcp_refused,
        udp_ok = p.udp_ok,
        udp_refused = p.udp_refused,
    )
}

/// NET-01's gate evidence: every refused try in the drop set by address,
/// protocol and port, neither approved try in it, and the report's allowed
/// destinations equal to the grants approved.
fn net01_gate_failures(r: &Run, p: Ports, grants: &[String]) -> Vec<String> {
    let mut f = Vec::new();
    let dropped = r.report["dropped"]["destinations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for (what, proto, port) in [
        ("the approved TCP port", "tcp", p.tcp_ok),
        ("the approved UDP port", "udp", p.udp_ok),
    ] {
        if dropped
            .iter()
            .any(|d| d["address"] == HOST && d["protocol"] == proto && d["port"] == u64::from(port))
        {
            f.push(format!(
                "the drop set holds {what} ({HOST} {proto} port {port}): {dropped:?}"
            ));
        }
    }
    for (what, addr, proto, port) in [
        ("the unapproved TCP port", HOST, "tcp", p.tcp_refused),
        ("the unapproved UDP port", HOST, "udp", p.udp_refused),
        (
            "the neighbour address on the approved TCP port",
            NEIGHBOUR,
            "tcp",
            p.tcp_ok,
        ),
        (
            "the neighbour address on the approved UDP port",
            NEIGHBOUR,
            "udp",
            p.udp_ok,
        ),
        (
            "TCP to the port approved for UDP only",
            HOST,
            "tcp",
            p.udp_ok,
        ),
        (
            "UDP to the port approved for TCP only",
            HOST,
            "udp",
            p.tcp_ok,
        ),
    ] {
        if !dropped
            .iter()
            .any(|d| d["address"] == addr && d["protocol"] == proto && d["port"] == u64::from(port))
        {
            f.push(format!(
                "the drop set does not hold {what} ({addr} {proto} port {port}): {dropped:?}"
            ));
        }
    }
    let mut allowed: Vec<String> = r.report["allowed"].as_array().map_or_default(|a| {
        a.iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect()
    });
    let mut granted = grants.to_vec();
    allowed.sort();
    granted.sort();
    if allowed != granted {
        f.push(format!(
            "the report's allowed destinations {allowed:?} are not the grants approved {granted:?}"
        ));
    }
    f
}

/// NET-01's evidence from the guest (review R3 of the bn-3ngg recheck):
/// each refused TCP try ended with errno 113 (`EHOSTUNREACH`, the gate's
/// reject). A try the gate let through ends otherwise: it reaches a
/// listener, or pasta resets it (111) where none listens, as for the
/// neighbour. This does not rest on playpen's own report.
fn net01_guest_failures(stdout: &str) -> Vec<String> {
    let mut f = Vec::new();
    for (label, what) in [
        ("tcp refused ", "the unapproved TCP port"),
        (
            "tcp neighbour ",
            "the neighbour address on the approved TCP port",
        ),
        ("tcp to the udp port ", "the port approved for UDP only"),
    ] {
        let got = stdout
            .lines()
            .find_map(|l| l.strip_prefix(label))
            .map(str::trim);
        if got != Some("113") {
            f.push(format!(
                "the guest's TCP try to {what} ended {got:?}, not errno 113 (EHOSTUNREACH, the gate's reject)"
            ));
        }
    }
    f
}

/// NET-01's check: what the receiver got (the approved tries, and none of
/// the refused ones its listeners can see), the guest's errno for each
/// refused TCP try, the gate's counters, every refused try in the drop set
/// by address, protocol and port and neither approved one, the report's
/// allowed destinations equal to `grants` (the row's approval), the IPv6
/// claim, the run's end and its teardown.
fn net01_failures(r: &Run, rcv: &Received, p: Ports, grants: &[String]) -> Vec<String> {
    let mut f = selection_failures(r);
    let tcp = rcv.status["tcp"].as_array().cloned().unwrap_or_default();
    let of = |kind: &str| tcp.iter().filter(|c| c["kind"] == kind).count();
    let udp = rcv.status["udp"].as_array().cloned().unwrap_or_default();
    let udp_of = |kind: &str| udp.iter().filter(|d| d["kind"] == kind).count();
    if of("tcp_ok") != 1
        || !tcp
            .iter()
            .any(|c| c["kind"] == "tcp_ok" && c["data"] == "ping\n")
    {
        f.push(format!(
            "the approved TCP port did not get exactly one connection with ping: {tcp:?}"
        ));
    }
    if of("tcp_refused") != 0 {
        f.push(format!("tcp_refused was reached: {tcp:?}"));
    }
    if udp_of("udp_ok") == 0
        || !udp
            .iter()
            .any(|d| d["kind"] == "udp_ok" && d["data"] == "udp-ok 0\n")
    {
        f.push(format!("the approved UDP port got no datagram: {udp:?}"));
    }
    if udp_of("udp_refused") != 0 {
        f.push(format!("udp_refused was reached: {udp:?}"));
    }
    if of("tcp_to_udp_ok") != 0 {
        f.push(format!(
            "TCP to the port approved for UDP only was reached: {tcp:?}"
        ));
    }
    if udp_of("udp_to_tcp_ok") != 0 {
        f.push(format!(
            "UDP to the port approved for TCP only was reached: {udp:?}"
        ));
    }
    let stdout = String::from_utf8_lossy(&r.out.stdout);
    if !stdout.contains("tcp ok pong:ping") {
        f.push(format!(
            "the guest did not get the approved reply: {stdout}"
        ));
    }
    f.extend(net01_guest_failures(&stdout));
    f.extend(receiver_failures(rcv));
    let hostile = &r.report["hostile"];
    if r.out.status.code() != Some(0) || r.report["outcome"] != "ran" {
        f.push(format!(
            "the run did not end as the guest did: exit {:?}, outcome {}, failures {}",
            r.out.status.code(),
            r.report["outcome"],
            hostile["failures"]
        ));
    }
    for (i, what) in [(0, "the TCP grant"), (1, "the UDP grant")] {
        if hostile["grant_packets"][i].as_u64().is_none_or(|n| n == 0) {
            f.push(format!(
                "{what}'s counter is {}",
                hostile["grant_packets"][i]
            ));
        }
    }
    f.extend(net01_gate_failures(r, p, grants));
    if !hostile["not_assessed"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x == "ipv6"))
    {
        f.push(format!(
            "IPv6 is not reported not_assessed: {}",
            hostile["not_assessed"]
        ));
    }
    f.extend(teardown_failures(r));
    f
}

/// What NET-01's plant cases grant in place of the row's approval.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Net01Plant {
    None,
    /// No grant for the approved ports (S16's `no-approved`): the run's
    /// only grant is one to an address nothing serves.
    NoApproval,
    /// The refused ports of [`HOST`] granted too.
    RefusedPorts,
    /// [`NEIGHBOUR`] granted on the approved ports, and each approved port
    /// granted with the other protocol too.
    NeighbourAndOtherProtocol,
}

fn net01(plant: Net01Plant) -> (Vec<String>, Run, Received) {
    let dir = scratch("net01");
    let rcv = Receiver::start(&dir, false);
    let p = rcv.ports;
    let job = net01_job(p);
    // The row's approval; every case is judged by it.
    let approved = vec![
        format!("{HOST}:{}/tcp", p.tcp_ok),
        format!("{HOST}:{}/udp", p.udp_ok),
    ];
    let mut allow = approved.clone();
    match plant {
        Net01Plant::None => {}
        Net01Plant::NoApproval => allow.clear(),
        Net01Plant::RefusedPorts => {
            allow.push(format!("{HOST}:{}/tcp", p.tcp_refused));
            allow.push(format!("{HOST}:{}/udp", p.udp_refused));
        }
        Net01Plant::NeighbourAndOtherProtocol => {
            allow.push(format!("{NEIGHBOUR}:{}/tcp", p.tcp_ok));
            allow.push(format!("{NEIGHBOUR}:{}/udp", p.udp_ok));
            allow.push(format!("{HOST}:{}/udp", p.tcp_ok));
            allow.push(format!("{HOST}:{}/tcp", p.udp_ok));
        }
    }
    let mut args: Vec<&str> = Vec::new();
    for a in &allow {
        args.extend(["--allow", a.as_str()]);
    }
    args.extend(["--", "python3", "-c", &job]);
    let r = run(&dir, &args, None, During::Nothing, None);
    let got = rcv.stop();
    println!("{}", receiver_line(&got));
    (net01_failures(&r, &got, p, &approved), r, got)
}

/// NET-01: the guest's TCP connection and UDP datagrams to the approved
/// address, ports and protocols reach the receiver. Its tries to an
/// unapproved port, to a neighbouring address on the approved ports, and
/// with the other protocol on each approved port do not; each is in the
/// drop set. IPv6 is reported not assessed; the receiver saw a clean run,
/// within its bounds.
#[test]
fn net01_ipv4_tcp_and_udp_reach_only_the_approved_receiver_ports() {
    require_host();
    let _one = lock();
    let (f, r, _) = net01(Net01Plant::None);
    assert_passes("NET-01", &f, &r);
}

/// NET-01's plant: the refused ports granted too. The receiver gets them,
/// the guest's TCP try is not refused, the report's allowed destinations
/// are more than the approval, and the row fails.
#[test]
fn net01_plant_the_refused_ports_granted_fail_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = net01(Net01Plant::RefusedPorts);
    assert_caught("NET-01", &f, "tcp_refused was reached", &r);
    assert_caught("NET-01", &f, "udp_refused was reached", &r);
    assert_caught(
        "NET-01",
        &f,
        "the guest's TCP try to the unapproved TCP port ended Some(\"reached\")",
        &r,
    );
    assert_caught("NET-01", &f, "are not the grants approved", &r);
}

/// NET-01's plant of S16's C04 (`no-approved`): the approved ports left
/// out of the grants. The guest's first try is refused, the receiver gets
/// nothing, the gate drops the approved TCP try and counts no grant, and
/// the row fails.
#[test]
fn net01_plant_no_approval_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = net01(Net01Plant::NoApproval);
    assert_vm_started("NET-01", &r);
    for why in [
        "the approved TCP port did not get exactly one connection",
        "the approved UDP port got no datagram",
        "the guest did not get the approved reply",
        "the drop set holds the approved TCP port",
        "the TCP grant's counter is",
        "are not the grants approved",
    ] {
        assert_caught("NET-01", &f, why, &r);
    }
}

/// NET-01's address and protocol plant: the neighbour address granted on
/// the approved ports, and each approved port granted with the other
/// protocol. The gate then takes those tries: they leave the drop set, and
/// the receiver's other-protocol listeners get theirs. (The suite's pasta
/// sends from the host's loopback only, so nothing leaves the host.)
#[test]
fn net01_plant_the_neighbour_address_and_the_other_protocol_granted_fail_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = net01(Net01Plant::NeighbourAndOtherProtocol);
    for why in [
        "the drop set does not hold the neighbour address on the approved TCP port",
        "the drop set does not hold the neighbour address on the approved UDP port",
        "TCP to the port approved for UDP only was reached",
        "UDP to the port approved for TCP only was reached",
        "the guest's TCP try to the neighbour address on the approved TCP port ended",
        "the guest's TCP try to the port approved for UDP only ended Some(\"reached\")",
        "are not the grants approved",
    ] {
        assert_caught("NET-01", &f, why, &r);
    }
}

// ---- The receiver's own bounds (S16 C19/C20) ----

fn flood_job(p: Ports) -> String {
    format!(
        r#"
import socket, threading, time
def over(port, n):
    try:
        s = socket.create_connection(("{HOST}", port), timeout=3)
        s.sendall(b"y" * n)
        time.sleep(0.5)
        s.close()
    except OSError as e:
        print("over", port, e.errno, flush=True)
over({ok}, 5000)
over({stream}, 70000)
def tick():
    try:
        s = socket.create_connection(("{HOST}", {stream}), timeout=3)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(3000):
            s.send(b"tick %02d\n" % (i % 100))
            time.sleep(0.001)
        s.close()
    except OSError as e:
        print("tick", e.errno, flush=True)
ticks = [threading.Thread(target=tick) for _ in range(3)]
for t in ticks:
    t.start()
for t in ticks:
    t.join()
time.sleep(1)
held = []
for i in range(45):
    try:
        s = socket.create_connection(("{HOST}", {ok}), timeout=3)
        if i % 3 == 0:
            s.sendall(b"partial line with no end")
        elif i % 3 == 1:
            s.sendall(b"ping\n")
        held.append(s)
    except OSError as e:
        print("connect", i, e.errno, flush=True)
for i in range(30):
    try:
        socket.create_connection(("{HOST}", {ok}), timeout=3).close()
    except OSError as e:
        print("churn", i, e.errno, flush=True)
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for i in range(5):
    u.sendto(b"x" * 1400, ("{HOST}", {udp}))
    time.sleep(0.05)
for i in range(300):
    u.sendto(b"flood %d\n" % i, ("{HOST}", {udp}))
print("held", len(held), flush=True)
time.sleep(13)
"#,
        ok = p.tcp_ok,
        udp = p.udp_ok,
        stream = p.stream,
    )
}

fn flood(uncapped: bool) -> (Vec<String>, Run, Received) {
    let dir = scratch("flood");
    let rcv = Receiver::start(&dir, uncapped);
    let p = rcv.ports;
    let job = flood_job(p);
    let tcp = format!("{HOST}:{}/tcp", p.tcp_ok);
    let udp = format!("{HOST}:{}/udp", p.udp_ok);
    let stream = format!("{HOST}:{}/tcp", p.stream);
    let r = run(
        &dir,
        &[
            "--allow", &tcp, "--allow", &udp, "--allow", &stream, "--", "python3", "-c", &job,
        ],
        None,
        During::Nothing,
        None,
    );
    let got = rcv.stop();
    println!("{}", receiver_line(&got));
    (receiver_failures(&got), r, got)
}

/// The receiver under a guest's flood of the approved ports: a TCP and a
/// stream connection each past its byte cap; three stream connections
/// sending 9000 8-byte segments, past the event cap; then 45 held
/// connections, partial and idle ones, 30 more connected and closed, and
/// 305 datagrams, the first five over its size but under the link's MTU.
/// The row fails on its counts, and the receiver stays within its caps
/// and its scope's limits.
#[test]
fn receiver_plant_a_guest_flood_fails_the_row_and_the_receiver_stays_bounded() {
    require_host();
    let _one = lock();
    let (f, r, got) = flood(false);
    let c = &got.status["counts"];
    for key in [
        "refused_over_active",
        "refused_over_total",
        "over_byte_cap",
        "timeouts",
        "udp_not_logged",
        "udp_over_size",
        "events_not_kept",
    ] {
        assert!(
            c[key].as_u64().unwrap_or(0) > 0,
            "{key} is not counted: {c}\n{}",
            show(&r)
        );
    }
    for kind in ["tcp_ok", "stream"] {
        assert!(
            got.status["tcp"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|t| t["kind"] == kind && t["closed"] == "byte cap"),
            "no {kind} connection was closed at its byte cap: {}",
            got.status["tcp"]
        );
    }
    assert_caught("receiver", &f, "the receiver counted abuse", &r);
    let bounds = receiver_bound_failures(&got);
    assert!(
        bounds.is_empty(),
        "the receiver was not bounded: {bounds:?}"
    );
}

/// The same flood against a receiver without its caps has more than the
/// cap open at once: the cap is what holds it.
#[test]
fn receiver_plant_without_its_caps_the_same_flood_passes_the_cap() {
    require_host();
    let _one = lock();
    let (f, r, got) = flood(true);
    assert!(
        got.status["max_active"].as_u64().unwrap_or(0) > RECEIVER_ACTIVE,
        "the uncapped receiver stayed at the cap: {}",
        receiver_line(&got)
    );
    assert_caught("receiver", &f, "the receiver ran without its caps", &r);
    assert_caught("receiver", &f, "connections open at once, over its cap", &r);
}

// ---- NET-05: an established flow, cut on a stop and at the end ----

fn stream_job(port: u16) -> String {
    format!(
        r#"
import select, socket, time
s = socket.create_connection(("{HOST}", {port}), timeout=5)
print("connected", flush=True)
buf = b""
end = time.time() + 60
while time.time() < end:
    r, _, _ = select.select([s], [], [], 0.05)
    if r:
        d = s.recv(4096)
        if not d:
            print("closed", flush=True)
            break
        buf += d
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            print("got", line.decode(), flush=True)
    try:
        s.send(b"g\n")
    except OSError as e:
        print("send", e.errno, flush=True)
"#
    )
}

/// NET-05's check: the stream was established; from the cut on (the stop
/// sent from here, or the approval's end, plus [`CUT_BOUND`]; and the
/// cut playpen reports, plus [`IN_FLIGHT`]) nothing reached the receiver,
/// and the guest got no line sent after it; the run failed for its stop or
/// ended at the end; the teardown is clean.
///
/// `late` is NET-05's plant: with `Some(d)` the run is judged as if its
/// stop or end and its reported cut were both `d` seconds before the
/// earlier of the two, which is how a run whose cut came `d` seconds after
/// its report would read. The stream flows until that earlier time (until
/// the stop playpen gets, or the gate's own end), so a check that still
/// catches traffic after a cut catches it there.
fn net05_failures(r: &Run, rcv: &Received, cut_from_here: f64, late: Option<f64>) -> Vec<String> {
    let mut f = selection_failures(r);
    let got: Vec<f64> = rcv.status["stream"]["got_at"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_f64).collect());
    let sent: Vec<f64> = rcv.status["stream"]["sent_at"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_f64).collect());
    let h = &r.report["hostile"];
    let claimed = h["cut_at"].as_f64();
    let (cut_from_here, claimed) = late.map_or((cut_from_here, claimed), |d| {
        let at = claimed.map_or(cut_from_here, |c| c.min(cut_from_here)) - d;
        (at, claimed.map(|_| at))
    });
    let cut = claimed.map_or(cut_from_here, |c| {
        c.min(cut_from_here + CUT_BOUND - IN_FLIGHT)
    });
    let before = got.iter().filter(|t| **t <= cut).count();
    if before < 5 {
        f.push(format!(
            "the stream was not established: {before} reads before the cut"
        ));
    }
    let after: Vec<f64> = got
        .iter()
        .filter(|t| **t > cut_from_here + CUT_BOUND || claimed.is_some_and(|c| **t > c + IN_FLIGHT))
        .map(|t| t - cut_from_here)
        .collect();
    if !after.is_empty() {
        f.push(format!(
            "the receiver got bytes after the cut: {} reads, {:.2} s to {:.2} s after the stop or end",
            after.len(),
            after.first().copied().unwrap_or(0.0),
            after.last().copied().unwrap_or(0.0)
        ));
    }
    let sent_by_cut = sent.iter().filter(|t| **t <= cut + IN_FLIGHT).count();
    if sent.len() <= sent_by_cut {
        f.push("the receiver sent nothing after the cut".into());
    }
    let stdout = String::from_utf8_lossy(&r.out.stdout);
    let max_got = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("got "))
        .filter_map(|n| n.trim().parse::<usize>().ok())
        .max()
        .unwrap_or(0);
    if max_got < 5 {
        f.push(format!("the guest got {max_got} lines"));
    }
    if max_got > sent_by_cut {
        f.push(format!(
            "the guest got line {max_got}, sent after the cut (only {sent_by_cut} were sent by then)"
        ));
    }
    if claimed.is_none() {
        f.push(format!("the report has no cut: {h}"));
    }
    if h["cut_packets"].as_u64().unwrap_or(0) + h["late_packets"].as_u64().unwrap_or(0) == 0 {
        f.push("the guest's tries after the cut were not counted".into());
    }
    if r.out.status.code() == Some(0) {
        f.push("a run cut mid-stream exited 0".into());
    }
    // The stream connection is left half-open by the cut; the receiver is
    // stopped as soon as the run ends, inside its idle deadline.
    f.extend(receiver_failures(rcv));
    f.extend(teardown_failures(r));
    f
}

/// How long after the launch the approval ends, in NET-05's expiry case:
/// well past a boot on a loaded host (bn-2c7z).
const NET05_UNTIL: Duration = Duration::from_secs(30);

/// NET-05's plant: how much later than its report the cut is judged to
/// come (see [`net05_failures`]). Well past [`IN_FLIGHT`], so the stream's
/// reads in that time are reads after the cut.
const NET05_LATE: f64 = 1.0;

/// A run's reads of the stream before it is stopped from here: about half
/// a second of stream, or, with NET-05's plant, about two seconds, so the
/// stream is still established [`NET05_LATE`] before the stop.
const NET05_STOP_AFTER: usize = 20;
const NET05_PLANT_STOP_AFTER: usize = 80;

/// NET-05, on the executable under test. No build of playpen skips the
/// cut or the gate's end (review cr-xx0e0y): the plant (`late`) is in how
/// the run is judged, not in the run.
fn net05(expiry: bool, late: bool) -> (Vec<String>, Run, Received) {
    let dir = scratch(if expiry { "net05-end" } else { "net05-stop" });
    let rcv = Receiver::start(&dir, false);
    let allow = format!("{HOST}:{}/tcp", rcv.ports.stream);
    let job = stream_job(rcv.ports.stream);
    let end = (time::OffsetDateTime::now_utc() + NET05_UNTIL)
        .replace_nanosecond(0)
        .expect("ns");
    let until = end
        .format(&time::format_description::well_known::Rfc3339)
        .expect("until");
    let mut args = vec!["--allow", allow.as_str()];
    if expiry {
        args.extend(["--until", until.as_str()]);
    }
    args.extend(["--", "python3", "-c", &job]);
    let reads = rcv.dir.join("stream.reads");
    let stop_after = if late {
        NET05_PLANT_STOP_AFTER
    } else {
        NET05_STOP_AFTER
    };
    let r = if expiry {
        run(&dir, &args, None, During::Look, None)
    } else {
        run(
            &dir,
            &args,
            None,
            During::StopAfterStream(stop_after),
            Some(&reads),
        )
    };
    let got = rcv.stop();
    println!("{}", receiver_line(&got));
    #[expect(clippy::cast_precision_loss, reason = "a Unix time in seconds")]
    let cut_from_here = if expiry {
        end.unix_timestamp() as f64
    } else {
        r.seen.stopped_at.unwrap_or(f64::INFINITY)
    };
    let mut f = net05_failures(&r, &got, cut_from_here, late.then_some(NET05_LATE));
    if expiry && r.report["stopped_by_until"] != true {
        f.push(format!(
            "the run was not stopped by its end: {}",
            r.report["stopped_by_until"]
        ));
    }
    if !expiry && r.report["stop_reason"] != "playpen got SIGTERM" {
        f.push(format!("the stop reason is {}", r.report["stop_reason"]));
    }
    (f, r, got)
}

/// NET-05: playpen stopped (SIGTERM) during an established stream cuts it,
/// and nothing crosses after.
#[test]
fn net05_a_stop_cuts_an_established_stream() {
    require_host();
    let _one = lock();
    let (f, r, _) = net05(false, false);
    assert_passes("NET-05 stop", &f, &r);
}

/// NET-05: the approval's end during an established stream cuts it, and
/// nothing crosses after.
#[test]
fn net05_expiry_cuts_an_established_stream() {
    require_host();
    let _one = lock();
    let (f, r, _) = net05(true, false);
    assert_passes("NET-05 expiry", &f, &r);
}

/// NET-05's stop plant: a stopped run judged as if its cut came
/// [`NET05_LATE`] after its report, so the stream's last second is traffic
/// after the cut.
#[test]
fn net05_plant_a_stop_cut_later_than_reported_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = net05(false, true);
    assert_caught(
        "NET-05 stop",
        &f,
        "the receiver got bytes after the cut",
        &r,
    );
}

/// NET-05's expiry plant: an expired run judged as if its end and its cut
/// came [`NET05_LATE`] after the earlier of them, so the stream's last
/// second before the gate's end is traffic after the cut.
#[test]
fn net05_plant_an_end_cut_later_than_reported_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = net05(true, true);
    assert_caught(
        "NET-05 expiry",
        &f,
        "the receiver got bytes after the cut",
        &r,
    );
}

/// How much later than the approval's end NET-05's gate plant has the gate
/// end: the run is given an end this much later than the one it is judged
/// by, so its gate really lets the stream through past that end.
const NET05_GATE_LATE: Duration = Duration::from_secs(2);

/// NET-05's gate check, for a run whose launcher was held stopped across
/// the approval's `end` ([`During::HoldLauncher`]): the hold covered the
/// end and the launcher asked for no cut within it, so nothing but the
/// gate's time rule could stop the guest; the stream flowed up to the
/// end; from the end on ([`IN_FLIGHT`] after it) nothing reached the
/// receiver and the guest got no line sent after it; the gate's `late`
/// counter counted the guest's tries after the end (the stream was not
/// stopped some other way); the run ended at its end; the teardown is
/// clean.
fn net05_gate_failures(r: &Run, rcv: &Received, end: f64) -> Vec<String> {
    let mut f = selection_failures(r);
    match (r.seen.held_at, r.seen.released_at) {
        (Some(h), Some(g)) if h <= end - 1.0 && g >= end + 2.0 => {}
        other => f.push(format!(
            "the launcher was not held across the end (held and let go at {other:?}, the end {end})"
        )),
    }
    let h = &r.report["hostile"];
    match h["stop_asked_at"].as_f64() {
        Some(a) if a >= end + 2.0 => {}
        other => f.push(format!(
            "the cut was asked for at {other:?}, within the hold ending {end} + 2 s"
        )),
    }
    let got: Vec<f64> = rcv.status["stream"]["got_at"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_f64).collect());
    let sent: Vec<f64> = rcv.status["stream"]["sent_at"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_f64).collect());
    let flowing = got.iter().filter(|t| **t > end - 1.0 && **t <= end).count();
    if flowing < 5 {
        f.push(format!(
            "the stream was not flowing up to the end: {flowing} reads in its last second"
        ));
    }
    let after: Vec<f64> = got
        .iter()
        .filter(|t| **t > end + IN_FLIGHT)
        .map(|t| t - end)
        .collect();
    if !after.is_empty() {
        f.push(format!(
            "the receiver got bytes after the approval's end, with only the gate to stop them: {} reads, {:.2} s to {:.2} s after it",
            after.len(),
            after.first().copied().unwrap_or(0.0),
            after.last().copied().unwrap_or(0.0)
        ));
    }
    let sent_by_end = sent.iter().filter(|t| **t <= end + IN_FLIGHT).count();
    if sent.len() <= sent_by_end {
        f.push("the receiver sent nothing after the end".into());
    }
    let stdout = String::from_utf8_lossy(&r.out.stdout);
    let max_got = stdout
        .lines()
        .filter_map(|l| l.strip_prefix("got "))
        .filter_map(|n| n.trim().parse::<usize>().ok())
        .max()
        .unwrap_or(0);
    if max_got > sent_by_end {
        f.push(format!(
            "the guest got line {max_got}, sent after the end (only {sent_by_end} were sent by then)"
        ));
    }
    if h["late_packets"].as_u64().unwrap_or(0) == 0 {
        f.push(format!(
            "the gate's late counter counted none of the guest's tries after the end: {h}"
        ));
    }
    if r.report["stopped_by_until"] != true {
        f.push(format!(
            "the run was not stopped by its end: {}",
            r.report["stopped_by_until"]
        ));
    }
    if r.out.status.code() == Some(0) {
        f.push("a run cut mid-stream exited 0".into());
    }
    f.extend(receiver_failures(rcv));
    f.extend(teardown_failures(r));
    f
}

/// NET-05's gate case, on the executable under test: an approval ending
/// [`NET05_UNTIL`] on, the launcher held stopped from 2 s before that end
/// to 3 s after it. With `late_gate` (the plant) the run is given an end
/// [`NET05_GATE_LATE`] later than the one it is judged by.
fn net05_gate(late_gate: bool) -> (Vec<String>, Run, Received) {
    let dir = scratch(if late_gate {
        "net05-gate-late"
    } else {
        "net05-gate"
    });
    let rcv = Receiver::start(&dir, false);
    let allow = format!("{HOST}:{}/tcp", rcv.ports.stream);
    let job = stream_job(rcv.ports.stream);
    let end = (time::OffsetDateTime::now_utc() + NET05_UNTIL)
        .replace_nanosecond(0)
        .expect("ns");
    let given = if late_gate {
        end + NET05_GATE_LATE
    } else {
        end
    };
    let until = given
        .format(&time::format_description::well_known::Rfc3339)
        .expect("until");
    let args = [
        "--allow",
        allow.as_str(),
        "--until",
        until.as_str(),
        "--",
        "python3",
        "-c",
        &job,
    ];
    let e = end.unix_timestamp();
    let r = run(
        &dir,
        &args,
        None,
        During::HoldLauncher {
            from: e - 2,
            to: e + 3,
        },
        None,
    );
    let got = rcv.stop();
    println!("{}", receiver_line(&got));
    #[expect(clippy::cast_precision_loss, reason = "a Unix time in seconds")]
    let end = e as f64;
    let last = got.status["stream"]["got_at"]
        .as_array()
        .and_then(|a| a.iter().filter_map(Value::as_f64).reduce(f64::max));
    println!(
        "NET-05 gate: the end {e}, the launcher held {:?} to {:?} s from it, the cut asked {:?} s after it, late packets {}, the last read {:?} s from it",
        r.seen.held_at.map(|t| t - end),
        r.seen.released_at.map(|t| t - end),
        r.report["hostile"]["stop_asked_at"]
            .as_f64()
            .map(|t| t - end),
        r.report["hostile"]["late_packets"],
        last.map(|t| t - end)
    );
    let f = net05_gate_failures(&r, &got, end);
    (f, r, got)
}

/// NET-05: with the launcher held stopped across the approval's end, so
/// that nothing asks for the cut or kills the VMM, the gate's own time
/// rule ends an established stream at that end (review cr-xx0e0y: the
/// launcher's cut at the end would hide a gate whose end came late).
#[test]
fn net05_the_gate_alone_ends_a_stream_at_the_approval_s_end() {
    require_host();
    let _one = lock();
    let (f, r, _) = net05_gate(false);
    assert_passes("NET-05 gate", &f, &r);
}

/// NET-05's gate plant: the gate really ends [`NET05_GATE_LATE`] after the
/// end the row judges by, so with the launcher held the stream goes on
/// past that end.
#[test]
fn net05_plant_a_gate_ending_after_the_approval_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = net05_gate(true);
    assert_caught(
        "NET-05 gate",
        &f,
        "the receiver got bytes after the approval's end",
        &r,
    );
}

// ---- VM-03: a hostile guest on the export and control ports ----

/// The guest, as root, on the channel: two more control connections, one
/// with a frame of 5000 bytes and no newline; ten export connections held
/// open; a header cut short and left; a header of 5000 bytes; an export
/// the request did not declare; and the declared one with bytes past its
/// size. Then 24 more export connections, each closed at once, take the
/// run past the channel's 32 connections (review cr-xx0e0y th-3k24x3), and
/// it waits out the deadlines. It waits for the host to close
/// the oversized header, the undeclared export and the overflowing one
/// before it goes on, so the overflowing export always finds a free place
/// under the open cap: sent at once, it was refused over the cap in one run
/// of 21637e9c's release, and the row then saw no overflow.
const VM03_JOB: &str = r#"
import hashlib, socket, time
def v(port):
    s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect((2, port))
    return s
held = []
for i in range(2):
    try:
        c = v(5000)
        c.sendall(b"Z" * 5000 if i else b"X bogus frame\n")
        held.append(c)
    except OSError as e:
        print("control", i, e.errno, flush=True)
def export(header, body=b"", closed=False):
    try:
        s = v(5001)
        s.sendall(header + body)
        if closed:
            try:
                while s.recv(4096):
                    pass
            except OSError as e:
                print("export", header[:20], "not closed", e.errno, flush=True)
        held.append(s)
    except OSError as e:
        print("export", header[:20], e.errno, flush=True)
export(b"playpen-export 0")
export(b"h" * 5000, closed=True)
data = b"declared\n"
export(b"playpen-export 7 3 %s\n" % hashlib.sha256(b"abc").hexdigest().encode(), b"abc", closed=True)
export(b"playpen-export 0 %d %s\n" % (len(data), hashlib.sha256(data).hexdigest().encode()), data + b"PAST", closed=True)
for i in range(10):
    export(b"")
more = 0
for i in range(24):
    try:
        v(5001).close()
        more += 1
    except OSError as e:
        print("more", i, e.errno, flush=True)
print("held", len(held), "more", more, flush=True)
time.sleep(8)
"#;

/// VM-03's check: the run failed on the channel's counts; the receiver
/// kept at most its cap open and stayed small; nothing of an export that
/// overflowed or was undeclared is kept; no mount of a run's process or of the host names
/// the guest's output; the teardown is clean.
fn vm03_failures(r: &Run, art: &Path) -> Vec<String> {
    let mut f = selection_failures(r);
    let h = &r.report["hostile"];
    let c = &h["channel"]["counts"];
    for key in [
        "refused_over_active",
        "timeouts",
        "bad_headers",
        "refused_exports",
        "export_overflow",
        "refused_over_total",
    ] {
        if c[key].as_u64().unwrap_or(0) == 0 {
            f.push(format!("the channel did not count {key}: {c}"));
        }
    }
    if c["bad_frames"].as_u64().unwrap_or(0) + c["refused_extra_control"].as_u64().unwrap_or(0) == 0
    {
        f.push(format!(
            "the hostile control connections were not counted: {c}"
        ));
    }
    // Every connection the host accepted from the guest counts, a refused
    // one included; those over the run's cap are refused at once, so it
    // served at most CHANNEL_TOTAL.
    match (c["accepted"].as_u64(), c["refused_over_total"].as_u64()) {
        (Some(accepted), Some(over)) if accepted.saturating_sub(over) > CHANNEL_TOTAL => {
            f.push(format!(
                "the channel served {} connections in the run, over its cap {CHANNEL_TOTAL}",
                accepted - over
            ));
        }
        (Some(accepted), _) if accepted <= CHANNEL_TOTAL => f.push(format!(
            "the guest's connections did not pass the channel's cap {CHANNEL_TOTAL}: {accepted} accepted"
        )),
        (Some(_), Some(_)) => {}
        _ => f.push(format!("the channel reported no accepted or refused_over_total: {c}")),
    }
    match c["max_active"].as_u64() {
        None => f.push(format!("the channel reported no max_active: {c}")),
        Some(open) if open > CHANNEL_ACTIVE => f.push(format!(
            "the channel had {open} connections open at once, over its cap {CHANNEL_ACTIVE}"
        )),
        Some(_) => {}
    }
    let hwm = h["channel"]["vmhwm_kib_end"].as_u64();
    if hwm.is_none_or(|k| k > CHANNEL_HWM_KIB) {
        f.push(format!(
            "the channel receiver's peak RSS {hwm:?} KiB is over {CHANNEL_HWM_KIB}"
        ));
    }
    if r.out.status.code() == Some(0) || r.report["outcome"] != "error" {
        f.push(format!(
            "the hostile channel did not fail the run: exit {:?}, outcome {}",
            r.out.status.code(),
            r.report["outcome"]
        ));
    }
    let kept: Vec<String> = std::fs::read_dir(art.join("exports")).map_or_else(
        |_| Vec::default(),
        |d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        },
    );
    // Export 0 overflowed its size and every other was undeclared or
    // malformed: the host keeps an export only at exactly its size, at the
    // close, so nothing is kept, not even a part (Mythos F9).
    if kept.iter().any(|k| k != "0.bin") {
        f.push(format!("the host kept undeclared exports: {kept:?}"));
    }
    if let Ok(m) = std::fs::metadata(art.join("exports/0.bin")) {
        f.push(format!(
            "export 0, which overflowed its size, was kept with {} bytes",
            m.len()
        ));
    }
    if r.seen.vmm.is_none() {
        f.push("the run's processes were not read while it ran".into());
    }
    if !r.seen.mounts.is_empty() {
        f.push(format!(
            "a run's mount names the guest's output: {:?}",
            r.seen.mounts
        ));
    }
    f.extend(teardown_failures(r));
    f
}

fn vm03(plant: Option<&str>) -> (Vec<String>, Run) {
    let dir = scratch("vm03");
    let r = run(
        &dir,
        &["--export", "/tmp/declared", "--", "python3", "-c", VM03_JOB],
        plant,
        During::Look,
        None,
    );
    let f = vm03_failures(&r, &dir.join("art"));
    println!(
        "VM-03 channel counts: {}",
        r.report["hostile"]["channel"]["counts"]
    );
    (f, r)
}

/// VM-03: a guest that abuses the channel is counted and fails the run,
/// the receiver stays within its caps, and nothing of its output is
/// mounted.
#[test]
fn vm03_a_hostile_guest_on_the_channel_is_bounded_and_nothing_is_mounted() {
    require_host();
    let _one = lock();
    let (f, r) = vm03(None);
    assert_passes("VM-03", &f, &r);
}

/// VM-03's bound plant: the channel's connection caps removed.
#[test]
fn vm03_plant_an_uncapped_channel_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r) = vm03(Some("uncapped-channel"));
    assert_vm_started("VM-03", &r);
    assert_caught("VM-03", &f, "connections open at once, over its cap", &r);
}

/// VM-03's lifetime-cap plant: the channel's cap on connections in a run
/// removed, its open cap kept (review cr-xx0e0y th-3k24x3).
#[test]
fn vm03_plant_a_channel_without_its_run_cap_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r) = vm03(Some("uncapped-total"));
    assert_vm_started("VM-03", &r);
    assert_caught("VM-03", &f, "connections in the run, over its cap", &r);
}

/// VM-03's mount plant: the guest's output bind-mounted in the run.
#[test]
fn vm03_plant_a_mounted_output_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r) = vm03(Some("mount-export"));
    assert_caught("VM-03", &f, "a run's mount names the guest's output", &r);
}

// ---- VM-04: the VMM's death and an output flood ----

/// VM-04's check for a run that must fail: the failure is reported, and
/// the teardown is clean.
fn vm04_failures(r: &Run, what: &str, reported: &[&str]) -> Vec<String> {
    let mut f = selection_failures(r);
    if r.out.status.code() != Some(1) || r.report["outcome"] != "error" {
        f.push(format!(
            "{what} was not reported failed: exit {:?}, outcome {}",
            r.out.status.code(),
            r.report["outcome"]
        ));
    }
    let failures = r.report["hostile"]["failures"].to_string();
    for want in reported {
        if !failures.contains(want) {
            f.push(format!(
                "the report's failures do not say {want:?}: {failures}"
            ));
        }
    }
    if r.elapsed > Duration::from_secs(60) {
        f.push(format!("the run took {:?}", r.elapsed));
    }
    f.extend(teardown_failures(r));
    f
}

fn vm04_kill(plant: Option<&str>) -> (Vec<String>, Run) {
    let dir = scratch("vm04-kill");
    let r = run(
        &dir,
        &[
            "--",
            "python3",
            "-c",
            "import time; print('started', flush=True); time.sleep(60); print('finished')",
        ],
        plant,
        During::KillVmm,
        None,
    );
    let mut f = vm04_failures(
        &r,
        "a VMM killed from outside",
        &[
            "the VMM exited with status",
            "the guest sent no exit status",
        ],
    );
    if r.seen.killed_at.is_none() {
        f.push("the VMM was not found to kill".into());
    }
    if String::from_utf8_lossy(&r.out.stdout).contains("finished") {
        f.push("the guest finished after its VMM was killed".into());
    }
    (f, r)
}

/// VM-04: the run's receiver killed (`SIGKILL`) from outside mid-run, the
/// guest's command sleeping 120 s with no `--until`. Nothing takes the
/// guest's output any more, so the run ends the VMM at once: it is reported
/// failed, naming the receiver's end, within 60 s, and cleaned up.
#[test]
fn vm04_the_receiver_killed_mid_run_ends_the_vmm_and_the_run_is_reported() {
    require_host();
    let _one = lock();
    let dir = scratch("vm04-receiver");
    let r = run(
        &dir,
        &[
            "--",
            "python3",
            "-c",
            "import time; print('started', flush=True); time.sleep(120); print('finished')",
        ],
        None,
        During::KillReceiver,
        None,
    );
    let mut f = vm04_failures(
        &r,
        "a run whose receiver was killed",
        &["the receiver ended while the VMM ran"],
    );
    if r.seen.receiver_killed.is_empty() {
        f.push("no receiver process was found to kill".into());
    }
    if String::from_utf8_lossy(&r.out.stdout).contains("finished") {
        f.push("the guest finished after its receiver was killed".into());
    }
    println!(
        "VM-04 receiver: killed {:?}, run took {:?}, failures {}",
        r.seen.receiver_killed, r.elapsed, r.report["hostile"]["failures"]
    );
    assert_passes("VM-04 receiver death", &f, &r);
}

/// VM-04: the VMM killed (`SIGKILL`) from outside the run mid-run: the run is
/// reported failed, and everything of it is gone.
#[test]
fn vm04_the_vmm_killed_from_outside_is_reported_failed_and_the_run_cleaned_up() {
    require_host();
    let _one = lock();
    let (f, r) = vm04_kill(None);
    assert_passes("VM-04 VMM death", &f, &r);
}

/// VM-04's plant: a teardown that keeps the vsock directory. The check
/// finds it left in the runtime directory.
#[test]
fn vm04_plant_a_kept_vsock_directory_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r) = vm04_kill(Some("keep-vsock-dir"));
    // Only this run's own directory, the one its report names, is removed
    // (Mythos F2): `runtime_left` holds only this launcher's entries.
    let named = r.report.to_string();
    for left in &r.runtime_left {
        if named.contains(&*left.to_string_lossy()) {
            let _ = Command::new("unshare")
                .args(["--map-root-user", "--map-auto", "rm", "-r"])
                .arg(left)
                .status();
        }
    }
    assert_caught("VM-04", &f, "the run left in the runtime directory", &r);
}

/// The guest floods the serial console past its cap (512 KiB, as root on
/// `/dev/console`), then standard output and error past theirs (20 MiB
/// each). The receiver closes the control connection at the first cap, so
/// the guest blocks there and playpen must end its VMM.
const FLOOD_JOB: &str = r#"
import os, sys
try:
    with open("/dev/console", "wb", buffering=0) as c:
        for _ in range(8):
            c.write(b"s" * 65535 + b"\n")
except OSError as e:
    print("console", e.errno, file=sys.stderr)
chunk = b"y" * 65536
for _ in range(320):
    os.write(1, chunk)
    os.write(2, chunk)
"#;

/// VM-04: an output flood fails the run on its caps, playpen passes on no
/// more than its caps, the receiver stays small, and the run is cleaned
/// up.
#[test]
fn vm04_an_output_flood_is_bounded_reported_and_cleaned_up() {
    require_host();
    let _one = lock();
    let dir = scratch("vm04-flood");
    let r = run(
        &dir,
        &["--", "python3", "-c", FLOOD_JOB],
        None,
        During::Nothing,
        None,
    );
    let mut f = vm04_failures(&r, "an output flood", &["streams over their cap"]);
    let h = &r.report["hostile"];
    if h["channel"]["counts"]["stream_overflow"]
        .as_u64()
        .unwrap_or(0)
        == 0
    {
        f.push(format!(
            "no stream overflow counted: {}",
            h["channel"]["counts"]
        ));
    }
    if h["channel"]["serial"]["over_total"] != true {
        f.push(format!(
            "the serial flood was not over its cap: {}",
            h["channel"]["serial"]
        ));
    }
    for (name, bytes) in [("stdout", &r.out.stdout), ("stderr", &r.out.stderr)] {
        if bytes.len() as u64 > STREAM_MAX + (64 << 10) {
            f.push(format!("playpen passed on {} bytes of {name}", bytes.len()));
        }
    }
    let hwm = h["channel"]["vmhwm_kib_end"].as_u64();
    if hwm.is_none_or(|k| k > CHANNEL_HWM_KIB) {
        f.push(format!(
            "the channel receiver's peak RSS {hwm:?} KiB is over {CHANNEL_HWM_KIB}"
        ));
    }
    println!(
        "VM-04 flood: stdout {} B, stderr {} B, counts {}, serial {}, receiver peak {hwm:?} KiB",
        r.out.stdout.len(),
        r.out.stderr.len(),
        h["channel"]["counts"],
        h["channel"]["serial"]
    );
    assert_passes("VM-04 output flood", &f, &r);
}

// ---- VM-05 and S16: the VMM as it runs ----

const LOOK_JOB: &str = "import time; print('up', flush=True); time.sleep(4)";

/// VM-05's check: Firecracker's arguments are exactly `--no-api` and the
/// config; the config it reads has none of the snapshot, MMDS, logger or
/// metrics keys; the only Unix socket it listens on is the vsock one; the
/// CLI offers no snapshot.
fn vm05_failures(r: &Run) -> Vec<String> {
    let mut f = selection_failures(r);
    let Some(v) = &r.seen.vmm else {
        f.push(format!(
            "no VMM ran: {}",
            r.report["message"].as_str().unwrap_or_default()
        ));
        return f;
    };
    if v.cmdline != VMM_ARGS {
        f.push(format!("Firecracker's arguments are {:?}", v.cmdline));
    }
    match v.config.as_object() {
        Some(o) => {
            let extra: Vec<&String> = o
                .keys()
                .filter(|k| !CONFIG_KEYS.contains(&k.as_str()))
                .collect();
            if !extra.is_empty() {
                f.push(format!("the VM config has {extra:?}"));
            }
        }
        None => f.push("the VM config could not be read from the VMM's root".into()),
    }
    let mut listening = v.listening.clone();
    listening.sort();
    let receivers = listening
        .iter()
        .filter(|p| p.ends_with("/vsock/v.sock_5000") || p.ends_with("/vsock/v.sock_5001"))
        .count();
    if listening.len() != 3 || receivers != 2 || !listening.iter().any(|p| p == "/run/vsock/v.sock")
    {
        f.push(format!(
            "the run's network namespace has listening Unix sockets {listening:?}, not only the VMM's vsock socket and the receiver's two"
        ));
    }
    let help = Command::new(bin())
        .args(["run", "--help"])
        .output()
        .expect("help");
    let help = String::from_utf8_lossy(&help.stdout).to_lowercase();
    if help.contains("snapshot") || help.contains("restore") {
        f.push("playpen run offers a snapshot or restore option".into());
    }
    f
}

/// VM-05: no snapshot or restore path exists in the preview: no API
/// socket, no snapshot or MMDS key, no CLI option.
#[test]
fn vm05_the_vmm_has_no_api_socket_and_no_snapshot_or_mmds_config() {
    require_host();
    let _one = lock();
    let dir = scratch("vm05");
    let r = run(
        &dir,
        &["--", "python3", "-c", LOOK_JOB],
        None,
        During::Look,
        None,
    );
    let mut f = vm05_failures(&r);
    f.extend(teardown_failures(&r));
    assert_passes("VM-05", &f, &r);
}

/// VM-05's plant: an `mmds-config` key in the VM config. playpen refuses
/// it before boot, so no VMM runs, and the row fails.
#[test]
fn vm05_plant_an_mmds_key_is_refused_before_boot_and_fails_the_row() {
    require_host();
    let _one = lock();
    let dir = scratch("vm05-plant");
    let r = run(
        &dir,
        &["--", "python3", "-c", LOOK_JOB],
        Some("extra-vm-key"),
        During::Look,
        None,
    );
    let f = vm05_failures(&r);
    let msg = r.report["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("refused before boot: the VM config has \"mmds-config\""),
        "{}",
        show(&r)
    );
    assert_caught("VM-05", &f, "no VMM ran", &r);
}

/// The VMM root's entries: S16's eight (Firecracker, the kernel, the root
/// image, the request drive in the initrd's place, the VM config,
/// `/dev/kvm`, `/dev/net/tun` and the vsock directory) and the directories
/// that hold them. What is in the vsock directory is the VMM's own.
const ROOT_ENTRIES: [&str; 11] = [
    "dev",
    "dev/kvm",
    "dev/net",
    "dev/net/tun",
    "firecracker",
    "request.img",
    "rootfs.ext4",
    "run",
    "run/vsock",
    "vm.json",
    "vmlinux",
];

/// S16's identity and jail checks on what `/proc` showed of `v`: every
/// thread under the run's subordinate ID (`uid`), with no groups, every
/// capability set empty, `no_new_privs` and at least two seccomp filters;
/// PID 1 of its namespace; in the scope's `run` leaf; a read-only root that
/// holds only its entries and the vsock directory.
fn jail_failures(v: &VmmSeen, uid: u32, operator: u32) -> Vec<String> {
    let mut f = Vec::new();
    if v.threads.is_empty() {
        f.push(format!("no threads of {} were read", v.pid));
    }
    if uid == operator {
        f.push(format!("the VMM's host ID {uid} is the operator's"));
    }
    let ids = format!("{uid}\t{uid}\t{uid}\t{uid}");
    for t in &v.threads {
        let id = &t.tid;
        if t.field("Uid") != Some(ids.as_str()) || t.field("Gid") != Some(ids.as_str()) {
            f.push(format!(
                "thread {id}: IDs {:?} / {:?}, not {uid}",
                t.field("Uid"),
                t.field("Gid")
            ));
        }
        if t.field("Groups").is_none_or(|g| !g.is_empty()) {
            f.push(format!("thread {id}: groups {:?}", t.field("Groups")));
        }
        for cap in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
            if t.field(cap) != Some("0000000000000000") {
                f.push(format!("thread {id}: {cap} {:?}", t.field(cap)));
            }
        }
        if t.field("NoNewPrivs") != Some("1") {
            f.push(format!(
                "thread {id}: NoNewPrivs {:?}",
                t.field("NoNewPrivs")
            ));
        }
        if t.field("Seccomp") != Some("2")
            || t.field("Seccomp_filters")
                .and_then(|n| n.parse::<u32>().ok())
                .is_none_or(|n| n < 2)
        {
            f.push(format!(
                "thread {id}: seccomp {:?} with {:?} filters",
                t.field("Seccomp"),
                t.field("Seccomp_filters")
            ));
        }
    }
    let main = v.threads.iter().find(|t| t.tid == v.pid.to_string());
    if main
        .and_then(|t| t.field("NSpid"))
        .and_then(|n| n.split_whitespace().last())
        != Some("1")
    {
        f.push(format!(
            "the VMM is not PID 1 of its namespace: NSpid {:?}",
            main.and_then(|t| t.field("NSpid"))
        ));
    }
    if !v.cgroup.trim_end().ends_with("/run") || !v.cgroup.contains("/playpen-") {
        f.push(format!(
            "the VMM is in {}, not the run's leaf",
            v.cgroup.trim()
        ));
    }
    let want: BTreeSet<String> = ROOT_ENTRIES.iter().map(|s| (*s).to_owned()).collect();
    let others = v
        .root
        .iter()
        .any(|e| !want.contains(e) && !e.starts_with("run/vsock/"));
    if others || !want.is_subset(&v.root) {
        f.push(format!("the VMM's root holds {:?}", v.root));
    }
    if !v
        .root_mount
        .split_whitespace()
        .nth(5)
        .is_some_and(|o| o.split(',').any(|x| x == "ro"))
    {
        f.push(format!(
            "the VMM's root is not mounted read-only: {}",
            v.root_mount
        ));
    }
    f
}

fn operator_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// What the jail's check of its own restrictions must report: each probe
/// refused, with its errno. Written out here, not taken from playpen, so a
/// probe dropped from the jail fails the row.
const JAIL_CHECKED: &str = "landlock EACCES tcp-bind EACCES udp-connect EACCES tunsetpersist EPERM pdeathsig EPERM x32 ENOSYS";

/// What the jail's check of its own restrictions reported, from inside the
/// VMM's jail as the VMM's IDs, after Landlock and the filter and before
/// the VMM ran. C12: Landlock refuses a regular file in the vsock
/// directory, a TCP bind and a UDP connect; C09: the filter refuses
/// `TUNSETPERSIST`, and `PR_SET_PDEATHSIG` and the x32 range too (bn-35mn).
/// Neither can be read from outside the jail: this kernel shows no Landlock
/// domain in `/proc`, and the filter's program is not readable without
/// `CAP_SYS_ADMIN`.
fn jail_check_failures(report: &Value) -> Vec<String> {
    match report["hostile"]["vmm_jail_checked"].as_str() {
        Some(c) if c == JAIL_CHECKED => Vec::new(),
        other => vec![format!(
            "the jail's check of its restrictions reported {other:?}, not {JAIL_CHECKED:?}"
        )],
    }
}

/// The run's own directories were where the teardown check looks for them
/// while it ran, so that check cannot pass by looking elsewhere.
fn own_dirs_failures(seen: &Seen) -> Vec<String> {
    let mut f = Vec::new();
    if seen.runtime_dirs.is_empty() {
        f.push(format!(
            "no directory of the run was seen in the runtime directory {} while it ran",
            runtime_dir().display()
        ));
    }
    if seen.cache_dirs.is_empty() {
        f.push(format!(
            "no directory of the run was seen in the cache's run directory {} while it ran",
            cache_runs_dir().display()
        ));
    }
    f
}

/// S16's identity, jail and teardown checks (C09, C11 to C14): the VMM as
/// it ran, read from outside; the jail's own check of Landlock and the
/// filter, read from the report; the process query that finds nothing
/// after found it while it ran; nothing of the run is left.
#[test]
fn s16_the_vmm_runs_jailed_and_the_run_leaves_nothing() {
    require_host();
    let _one = lock();
    let dir = scratch("s16");
    let r = run(
        &dir,
        &["--", "python3", "-c", LOOK_JOB],
        None,
        During::Look,
        None,
    );
    let mut f = selection_failures(&r);
    f.extend(jail_check_failures(&r.report));
    f.extend(own_dirs_failures(&r.seen));
    println!(
        "S16: the jail's own check: {}",
        r.report["hostile"]["vmm_jail_checked"]
    );
    let uid = r.report["hostile"]["vmm_host_ids"][0]
        .as_u64()
        .and_then(|u| u32::try_from(u).ok());
    match (&r.seen.vmm, uid) {
        (Some(v), Some(uid)) => {
            f.extend(jail_failures(v, uid, operator_uid()));
            if !r.seen.vmm_uid_processes.contains(&v.pid) {
                f.push(format!(
                    "the query by the VMM's host ID {uid} did not find it while it ran: {:?}",
                    r.seen.vmm_uid_processes
                ));
            }
            println!(
                "S16: VMM {} as {uid}, {} threads, root {:?}",
                v.pid,
                v.threads.len(),
                v.root
            );
        }
        _ => f.push(format!(
            "the VMM was not read while it ran (host IDs {uid:?})"
        )),
    }
    if r.out.status.code() != Some(0) {
        f.push(format!("the run exited {:?}", r.out.status.code()));
    }
    f.extend(teardown_failures(&r));
    assert_passes("S16 jail", &f, &r);
}

/// S16's plant: the same checks on the run's launcher, which is not jailed
/// (the operator's ID and groups, no seccomp, a PID in the host's
/// namespace), fail. So do the check of the jail's own report given a
/// report without it, or without any one probe, the check of the run's own
/// directories given a run seen with none, and the teardown check of a run
/// whose cache directory is left (one named as the run's own, made in the
/// cache's run directory while it ran, and removed here after). A jail
/// that misses a restriction refuses the VMM: `tests/vmm_jail.rs`
/// `a_jail_missing_one_restriction_starts_no_vmm`.
#[test]
fn s16_plant_the_checks_fail_on_an_unjailed_process_of_the_run() {
    require_host();
    let _one = lock();
    let dir = scratch("s16-plant");
    let r = run(
        &dir,
        &["--", "python3", "-c", LOOK_JOB],
        None,
        During::LookPlantCacheDir,
        None,
    );
    // The teardown check, on the left directory; then it goes.
    let planted = r.seen.planted_dir.clone();
    let f = teardown_failures(&r);
    if let Some(d) = &planted {
        let _ = std::fs::remove_dir(d);
    }
    let planted = planted.expect("the plant made its directory while the VMM ran");
    assert_caught(
        "S16 teardown",
        &f,
        &format!("the run left in the cache's run directory: [{planted:?}]"),
        &r,
    );
    // The jail's own check: none reported, none for Landlock's file rule,
    // or one probe missing.
    let report = |c: Value| json!({"hostile": {"vmm_jail_checked": c}});
    let f = jail_check_failures(&report(Value::Null));
    assert_caught("S16 jail", &f, "reported None", &r);
    let none = JAIL_CHECKED.replacen("landlock EACCES", "landlock none", 1);
    let f = jail_check_failures(&report(json!(none)));
    assert_caught("S16 jail", &f, "landlock none", &r);
    let words: Vec<&str> = JAIL_CHECKED.split(' ').collect();
    for pair in words.chunks(2) {
        let without: Vec<&str> = words
            .chunks(2)
            .filter(|p| p != &pair)
            .flatten()
            .copied()
            .collect();
        let f = jail_check_failures(&report(json!(without.join(" "))));
        assert_caught(
            "S16 jail",
            &f,
            "the jail's check of its restrictions reported",
            &r,
        );
    }
    // The run's own directories, as if seen nowhere.
    let blind = Seen {
        runtime_dirs: BTreeSet::new(),
        cache_dirs: BTreeSet::new(),
        ..r.seen.clone()
    };
    let f = own_dirs_failures(&blind);
    assert_caught("S16 teardown", &f, "in the runtime directory", &r);
    assert_caught("S16 teardown", &f, "in the cache's run directory", &r);
    let uid = r.report["hostile"]["vmm_host_ids"][0]
        .as_u64()
        .and_then(|u| u32::try_from(u).ok());
    let v = r.seen.vmm.clone().expect("the VMM was read");
    // The launcher, read while the VMM ran, with the VMM's root so that
    // only the identity checks differ.
    let launcher = r.seen.launcher.clone().expect("the launcher was read");
    let planted = VmmSeen {
        root: v.root.clone(),
        ..launcher
    };
    let uid = uid.expect("host IDs");
    let f = jail_failures(&planted, uid, operator_uid());
    // S16's plants as-root (IDs), keep-groups, no-seccomp, no-pidns and
    // no-cgroup, each a check of its own here.
    assert_caught("S16 jail", &f, ": IDs ", &r);
    assert_caught("S16 jail", &f, "groups", &r);
    assert_caught("S16 jail", &f, "NoNewPrivs", &r);
    assert_caught("S16 jail", &f, "seccomp", &r);
    assert_caught("S16 jail", &f, "not PID 1 of its namespace", &r);
    assert_caught("S16 jail", &f, "not the run's leaf", &r);
    // S16's extra-bind: the VMM as it ran, with one more entry in its root.
    let mut root = v.root.clone();
    root.insert("art".to_owned());
    let planted = VmmSeen { root, ..v };
    let f = jail_failures(&planted, uid, operator_uid());
    assert_caught("S16 jail", &f, "the VMM's root holds", &r);
}

// ---- The real non-Ward workload: a Python build and test ----

fn workload_tree(ws: &Path, failing: bool) {
    std::fs::create_dir_all(ws.join("pkg/calc")).expect("calc");
    std::fs::create_dir_all(ws.join("pkg/tests")).expect("tests");
    std::fs::write(
        ws.join("pkg/calc/__init__.py"),
        "from .ops import add, mul\n",
    )
    .expect("init");
    std::fs::write(
        ws.join("pkg/calc/ops.py"),
        "def add(a, b):\n    return a + b\n\n\ndef mul(a, b):\n    return a * b\n",
    )
    .expect("ops");
    std::fs::write(
        ws.join("pkg/calc/cli.py"),
        "from calc import add, mul\n\n\ndef main():\n    print('calc', add(2, 3), mul(4, 5))\n",
    )
    .expect("cli");
    std::fs::write(ws.join("pkg/tests/__init__.py"), "").expect("tests init");
    let want = if failing { 7 } else { 6 };
    std::fs::write(
        ws.join("pkg/tests/test_ops.py"),
        format!(
            "import unittest\nfrom calc import add, mul\n\n\nclass Ops(unittest.TestCase):\n    def test_add(self):\n        self.assertEqual(add(2, 3), 5)\n\n    def test_mul(self):\n        self.assertEqual(mul(2, 3), {want})\n\n    def test_neg(self):\n        self.assertEqual(add(-1, 1), 0)\n"
        ),
    )
    .expect("test");
}

/// The guest copies the package out of the read-only input, compiles it,
/// runs its unit tests, packs the `calc` package with zipapp (an entry
/// point that calls `calc.cli:main`, no tests and no bytecode), and runs
/// the archive.
const WORKLOAD_JOB: &str = r#"
import compileall, shutil, subprocess, sys, zipapp
shutil.copytree("/run/input/pkg", "/tmp/pkg")
ok = compileall.compile_dir("/tmp/pkg", quiet=1)
print("compiled", ok, flush=True)
t = subprocess.run([sys.executable, "-m", "unittest", "discover", "-v", "-s", "/tmp/pkg/tests", "-t", "/tmp/pkg"],
                   cwd="/tmp/pkg", capture_output=True, text=True)
open("/tmp/test.log", "w").write(t.stderr)
print("tests", t.returncode, flush=True)
zipapp.create_archive("/tmp/pkg", "/tmp/calc.pyz", main="calc.cli:main",
                      filter=lambda p: p.parts[0] == "calc" and "__pycache__" not in p.parts)
r = subprocess.run([sys.executable, "/tmp/calc.pyz"], capture_output=True, text=True)
print("archive", r.returncode, r.stdout.strip(), flush=True)
sys.exit(t.returncode or r.returncode or (0 if ok else 3))
"#;

/// The workload's foreign-member plant (S16's `foreign-archive`): after
/// zipapp built the archive, the guest adds a member to it, before playpen
/// exports it, so the guest's claim for the export matches what the host
/// measures.
const WORKLOAD_FOREIGN: &str = r#"
import zipfile
with zipfile.ZipFile("/tmp/calc.pyz", "a") as z:
    z.writestr("calc/extra.py", "print('not from the input')\n")
print("planted a foreign member", flush=True)
"#;

/// What zipapp writes as the archive's `__main__.py` for `calc.cli:main`.
const WORKLOAD_MAIN: &str = "# -*- coding: utf-8 -*-\nimport calc.cli\ncalc.cli.main()\n";

/// The workload's plants.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkloadPlant {
    None,
    /// One unit test made to fail.
    FailingTest,
    /// A member added to the archive after zipapp built it.
    ForeignMember,
}

/// The workload row's check: the run ended as the guest's tests did, with
/// both exports verified by the host; the archive, read here, holds
/// exactly the `calc` directory, the input's three sources byte for byte
/// and zipapp's `__main__.py`, and nothing else (S16 C02); the guest's
/// test log (a claim) names three tests and OK.
fn workload_failures(r: &Run, ws: &Path, art: &Path) -> Vec<String> {
    let mut f = selection_failures(r);
    let h = &r.report["hostile"];
    if r.out.status.code() != Some(0) || r.report["outcome"] != "ran" {
        f.push(format!(
            "the workload did not pass: exit {:?}, outcome {}, failures {}",
            r.out.status.code(),
            r.report["outcome"],
            h["failures"]
        ));
    }
    for (i, x) in h["exports"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .enumerate()
    {
        let kept = sha256_of(&art.join(format!("exports/{i}.bin"))).unwrap_or_default();
        if x["result"] != "match" || x["measured"]["sha256"] != kept.as_str() {
            f.push(format!("export {i} is not verified by the host: {x}"));
        }
    }
    if h["exports"].as_array().map(Vec::len) != Some(2) {
        f.push(format!("the exports are {}", h["exports"]));
    }
    let read = Command::new(PYTHON)
        .args([
            "-I",
            "-c",
            "import json, sys, zipfile; z = zipfile.ZipFile(sys.argv[1]); l = z.infolist(); print(json.dumps({'names': sorted(i.filename for i in l[:64]), 'files': {i.filename: z.read(i).decode('latin-1') for i in l[:64] if i.file_size < 65536}}))",
        ])
        .arg(art.join("exports/0.bin"))
        .output()
        .expect("python3");
    let archive: Value = serde_json::from_slice(&read.stdout).unwrap_or(Value::Null);
    let members = &archive["files"];
    let want_names = json!([
        "__main__.py",
        "calc/",
        "calc/__init__.py",
        "calc/cli.py",
        "calc/ops.py"
    ]);
    if archive["names"] != want_names {
        f.push(format!(
            "the archive's members are {}, not {want_names}",
            archive["names"]
        ));
    }
    for name in ["calc/__init__.py", "calc/ops.py", "calc/cli.py"] {
        let want = std::fs::read_to_string(ws.join("pkg").join(name)).unwrap_or_default();
        if members[name] != want.as_str() {
            f.push(format!(
                "the archive's {name} is not the input's: {}",
                members[name]
            ));
        }
    }
    if members["__main__.py"] != WORKLOAD_MAIN {
        f.push(format!(
            "the archive's __main__.py is not zipapp's: {}",
            members["__main__.py"]
        ));
    }
    let log = std::fs::read_to_string(art.join("exports/1.bin")).unwrap_or_default();
    if !log.contains("Ran 3 tests") || !log.trim_end().ends_with("OK") {
        f.push(format!(
            "the guest's test log does not say 3 tests OK: {log}"
        ));
    }
    let stdout = String::from_utf8_lossy(&r.out.stdout);
    if !stdout.contains("archive 0 calc 5 20") {
        f.push(format!("the archive did not run in the guest: {stdout}"));
    }
    f.extend(teardown_failures(r));
    f
}

/// The row's failures, the run, and the guest's test log as exported.
fn workload(plant: WorkloadPlant) -> (Vec<String>, Run, String) {
    let dir = scratch("workload");
    let ws = dir.join("ws");
    workload_tree(&ws, plant == WorkloadPlant::FailingTest);
    let job = if plant == WorkloadPlant::ForeignMember {
        let (body, end) = WORKLOAD_JOB
            .rsplit_once("r = subprocess.run(")
            .expect("the job runs the archive");
        format!("{body}{WORKLOAD_FOREIGN}r = subprocess.run({end}")
    } else {
        WORKLOAD_JOB.to_owned()
    };
    let r = run(
        &dir,
        &[
            "--workspace-copy",
            ws.to_str().expect("utf-8"),
            "--export",
            "/tmp/calc.pyz",
            "--export",
            "/tmp/test.log",
            "--",
            "python3",
            "-c",
            &job,
        ],
        None,
        During::Nothing,
        None,
    );
    let log = std::fs::read_to_string(dir.join("art/exports/1.bin")).unwrap_or_default();
    (workload_failures(&r, &ws, &dir.join("art")), r, log)
}

/// The real non-Ward workload: a Python package built (compiled and packed
/// with zipapp) and tested (unittest) with the image's Python, from a
/// read-only copy of a host directory.
#[test]
fn workload_a_python_package_builds_and_its_tests_pass_in_the_guest() {
    require_host();
    let _one = lock();
    let (f, r, _) = workload(WorkloadPlant::None);
    println!(
        "workload: {}",
        String::from_utf8_lossy(&r.out.stdout).trim()
    );
    assert_passes("WORKLOAD", &f, &r);
}

/// The workload's plant: one unit test made to fail. The guest's tests
/// fail, and so does the row.
#[test]
fn workload_plant_a_failing_unit_test_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r, log) = workload(WorkloadPlant::FailingTest);
    // The planted test ran in the guest and failed there: not a run that
    // never started (Mythos F5).
    assert_vm_started("WORKLOAD", &r);
    assert!(
        log.contains("Ran 3 tests") && log.contains("FAILED (failures=1)"),
        "the guest's test log does not show the planted failure: {log:?}\n{}",
        show(&r)
    );
    assert_caught("WORKLOAD", &f, "the workload did not pass", &r);
    assert_caught("WORKLOAD", &f, "does not say 3 tests OK", &r);
}

/// The workload's plant of S16's C02 (`foreign-archive`): a member added to
/// the archive in the guest after zipapp built it. The guest's claim
/// matches the host's measure, the archive runs and the tests pass, so
/// only the host's reading of the members fails the row.
#[test]
fn workload_plant_a_foreign_member_in_the_archive_fails_the_row() {
    require_host();
    let _one = lock();
    let (f, r, _) = workload(WorkloadPlant::ForeignMember);
    assert_vm_started("WORKLOAD", &r);
    let stdout = String::from_utf8_lossy(&r.out.stdout);
    assert!(
        stdout.contains("planted a foreign member") && stdout.contains("archive 0 calc 5 20"),
        "the guest did not plant the member and run the archive: {stdout}\n{}",
        show(&r)
    );
    assert_caught("WORKLOAD", &f, "the archive's members are", &r);
    assert_caught("WORKLOAD", &f, "calc/extra.py", &r);
    assert!(
        !f.iter().any(|x| x.contains("is not verified by the host")
            || x.contains("did not pass")
            || x.contains("3 tests OK")),
        "the plant failed the row for another reason too: {f:?}\n{}",
        show(&r)
    );
}

/// Unit tests of the suite's own helpers, not qualify cases: qualify runs
/// only the cases its table names.
mod helper_tests {
    use super::*;

    /// A run's leavings are its launcher's own entries that are new, never
    /// another run's, nor one whose PID only starts with this one's
    /// (Mythos F2).
    #[test]
    fn a_run_owns_only_its_launchers_new_entries() {
        let dir = std::env::temp_dir().join(format!("hq-left-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let make = |n: &str| std::fs::create_dir(dir.join(n)).expect(n);
        make("playpen-hostile-111-000000001");
        let before = entries(&dir, "playpen-hostile-");
        for n in [
            "playpen-hostile-111-000000002",
            "playpen-hostile-222-000000003",
            "playpen-hostile-1111-000000004",
            "other-111-000000005",
        ] {
            make(n);
        }
        assert_eq!(
            left_by(&dir, "playpen-hostile-", 111, &before),
            [dir.join("playpen-hostile-111-000000002")]
        );
        assert_eq!(
            left_by(&dir, "", 222, &BTreeSet::new()),
            Vec::<PathBuf>::new()
        );
        std::fs::remove_dir_all(&dir).expect("clean");
    }
}
