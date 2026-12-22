//! The installed observer service starts as root and drops to its own UID
//! (bn-2mgw; docs/sandbox-plan.md 14.15, 14.17). Run as root in a
//! disposable KVM guest booted with `bpf` in its LSM list:
//! `tests/guest/run.sh guest_service`. Its staging script
//! (`tests/guest/stage/guest_service.sh`) puts the static release binary
//! in the guest, so build it first: `cargo build --offline --release
//! --target x86_64-unknown-linux-musl`.
//!
//! This is S09's C5: the running service, read from outside through
//! `/proc/PID/status`, has the service UID and GID in every slot, no
//! supplementary group, every capability set empty (the bounding set too)
//! and `NoNewPrivs` 1. The descriptors it kept still work: after the drop
//! it enrolled, collected and closed a run of its own (the probe), whose
//! journal the test reads from disk, owned by the service UID, and checks
//! against the file the run wrote. The tests also start a second service,
//! with the same and with another configuration, while one runs, and
//! services whose configuration names root or an operator as the service.
//!
//! A socket the test binds stands in for systemd's `NOTIFY_SOCKET`: the
//! service sends `READY=1` once, and only after its probe's journal closed
//! complete; a refused start, and one that fails after the drop, send
//! nothing (review cr-3qyvmx, th-38nm3d).
//! A journal failure while the service serves ends its collection loop at
//! once (th-y6cnbx).
//!
//! Green does not prove that a workload cannot reach the service: the
//! guard and the tamper suite do that.
//!
//! Every test here is `#[ignore]`d, so a plain `cargo test` on the host
//! lists them as ignored. The tests take turns: they share the pin
//! directory and the single-instance lock.

#![allow(
    clippy::disallowed_methods,
    reason = "test code waits on the programs it starts itself (bn-3cwg)"
)]
#![allow(
    clippy::disallowed_macros,
    reason = "test code may print with the std macros"
)]

use std::io::{BufRead as _, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use playpen::observer::collect::SensorRecord;
use playpen::observer::journal::{self, Kind};
use playpen::observer::load::PIN_DIR;
use playpen::observer::service::{LOCK, PROBE_RUN, PROBE_TARGET, PROBE_WRITES};

/// The debug binary cargo built with the tests.
const PLAYPEN: &str = env!("CARGO_BIN_EXE_playpen");

/// The static release binary the staging script put in the guest.
const RELEASE: &str = "/etc/guest/playpen-release";

const SERVICE_UID: u32 = 990;
const SERVICE_GID: u32 = 991;
const OPERATOR_UID: u32 = 1000;

/// `K_VFS_WRITE`.
const K_VFS_WRITE: u16 = 1;

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn show(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

fn in_guest() {
    assert!(
        nix::unistd::geteuid().is_root() && std::env::var("PLAYPEN_GUEST").as_deref() == Ok("1"),
        "a guest test; run it with tests/guest/run.sh guest_service"
    );
}

fn turn() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One test service's configuration and the paths it names.
struct Setup {
    config: PathBuf,
    state: PathBuf,
    status: PathBuf,
    runtime: PathBuf,
}

/// Writes `/run/svc-NAME/observer.conf` (root's, `mode`) with the IDs in
/// `ids` and the test's paths: the state on `/out` and the status logs on
/// `/tiny` (two ext4 disks), the runtime directory in `/run`.
fn setup(name: &str, ids: &str, mode: u32) -> Setup {
    let dir = PathBuf::from(format!("/run/svc-{name}"));
    std::fs::create_dir(&dir).expect("make the configuration's directory");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let s = Setup {
        config: dir.join("observer.conf"),
        state: PathBuf::from(format!("/out/svc-{name}/state")),
        status: PathBuf::from(format!("/tiny/svc-{name}/status")),
        runtime: dir.join("rt"),
    };
    let text = format!(
        "{ids}state_dir={}\nstatus_dir={}\nruntime_dir={}\n",
        s.state.display(),
        s.status.display(),
        s.runtime.display()
    );
    std::fs::write(&s.config, text).expect("write the configuration");
    std::fs::set_permissions(&s.config, std::fs::Permissions::from_mode(mode)).expect("chmod");
    s
}

fn ids() -> String {
    format!("service_uid={SERVICE_UID}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR_UID}\n")
}

/// A running service, its stdout lines on a channel and its stderr
/// collected.
/// A service a failed test leaves running is killed, and its pins
/// removed, when the value drops.
struct Service {
    child: Option<Child>,
    pid: u32,
    lines: Receiver<String>,
    stderr: Option<std::thread::JoinHandle<String>>,
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
            remove_pins();
        }
    }
}

/// A stand-in for the service manager's notification socket. Each
/// datagram is recorded with whether, when it arrived, the probe's journal
/// on disk (`journal`) had closed complete: read at once on arrival, so a
/// `READY=1` sent before the probe is seen without it.
struct Listener {
    /// What `NOTIFY_SOCKET` is set to.
    addr: String,
    got: std::sync::Arc<Mutex<Vec<(String, bool)>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    path: Option<PathBuf>,
}

/// The probe's journal under `state` has closed complete.
fn probe_complete(state: &Path) -> bool {
    let p = state
        .join("probe")
        .join(format!("run-{:016x}.journal", PROBE_RUN.0));
    journal::read_journal(&p, PROBE_RUN).is_ok_and(|scan| {
        scan.defect.is_none()
            && scan
                .records
                .last()
                .and_then(journal::Record::close)
                .is_some_and(|c| c.complete)
    })
}

/// Binds a notification socket: at `/run/svc-NAME/notify`, or, with
/// `abstract_name`, at the abstract name `playpen-test-NAME` (`@` form).
fn listen(name: &str, abstract_name: bool, state: &Path) -> Listener {
    use std::os::linux::net::SocketAddrExt as _;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let (sock, addr, path) = if abstract_name {
        let n = format!("playpen-test-{name}");
        let a = SocketAddr::from_abstract_name(n.as_bytes()).expect("abstract name");
        (
            UnixDatagram::bind_addr(&a).expect("bind the abstract notification socket"),
            format!("@{n}"),
            None,
        )
    } else {
        let p = PathBuf::from(format!("/run/svc-{name}/notify"));
        (
            UnixDatagram::bind(&p).expect("bind the notification socket"),
            p.display().to_string(),
            Some(p),
        )
    };
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .expect("timeout");
    let got = std::sync::Arc::new(Mutex::new(Vec::new()));
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (g, st, state) = (got.clone(), stop.clone(), state.to_owned());
    let thread = std::thread::spawn(move || {
        let mut buf = [0_u8; 4096];
        while !st.load(std::sync::atomic::Ordering::Relaxed) {
            if let Ok(n) = sock.recv(&mut buf) {
                let complete = probe_complete(&state);
                let msg = String::from_utf8_lossy(&buf[..n]).into_owned();
                g.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push((msg, complete));
            }
        }
    });
    Listener {
        addr,
        got,
        stop,
        thread: Some(thread),
        path,
    }
}

impl Listener {
    /// The notifications so far, each with whether the probe's journal was
    /// complete when it came.
    fn got(&self) -> Vec<(String, bool)> {
        self.got
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(p) = &self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn spawn(
    bin: &str,
    config: &Path,
    notify: &Listener,
) -> (Child, Receiver<String>, std::thread::JoinHandle<String>) {
    let mut child = Command::new(bin)
        .args(["observer", "serve", "--config"])
        .arg(config)
        .env("NOTIFY_SOCKET", &notify.addr)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn {bin}: {e}"));
    let out = child.stdout.take().expect("stdout");
    let mut err = child.stderr.take().expect("stderr");
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines() {
            let Ok(line) = line else { break };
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
    (child, rx, stderr)
}

/// Starts the service and waits for its `ready` line.
fn start(bin: &str, config: &Path, notify: &Listener) -> (Service, String) {
    let (mut child, lines, stderr) = spawn(bin, config, notify);
    let pid = child.id();
    let began = Instant::now();
    let end = began + Duration::from_secs(120);
    loop {
        match lines.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                show(&format!("service: {line}"));
                if line.starts_with("playpen observer: ready ") {
                    show(&format!("ready after {} ms", began.elapsed().as_millis()));
                    return (
                        Service {
                            child: Some(child),
                            pid,
                            lines,
                            stderr: Some(stderr),
                        },
                        line,
                    );
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let st = child.wait().expect("wait");
                let err = stderr.join().unwrap_or_default();
                // A start that failed after its load leaves the pins (it
                // cannot remove them once it dropped); the next test loads.
                remove_pins();
                panic!("the service exited ({st}) before it was ready: {err}");
            }
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            remove_pins();
            panic!(
                "the service was not ready within 120 s: {}",
                stderr.join().unwrap_or_default()
            );
        }
    }
}

/// Stops the service with `SIGTERM`; it must exit 0 within 30 s. What it
/// said on stderr.
fn stop(s: Service) -> String {
    stop_by(s, libc::SIGTERM)
}

/// Stops the service with signal `sig`, sent by the raw `kill` system call
/// (the C libraries refuse their own real-time signals); it must take it
/// as a stop, say so, and exit 0 within 30 s. What it said on stderr.
fn stop_by(mut s: Service, sig: libc::c_int) -> String {
    let pid = libc::pid_t::try_from(s.pid).expect("pid");
    // SAFETY: kill sends `sig` to the service's PID, our own child.
    let r = unsafe { libc::syscall(libc::SYS_kill, pid, sig) };
    assert_eq!(r, 0, "kill {sig}: {}", std::io::Error::last_os_error());
    let mut child = s.child.take().expect("a running service");
    let st = wait_within(&mut child, Duration::from_secs(30));
    while let Ok(line) = s.lines.try_recv() {
        show(&format!("service: {line}"));
    }
    let err = s
        .stderr
        .take()
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    assert_eq!(
        st.code(),
        Some(0),
        "the service's exit on signal {sig}: {st}; stderr: {err}"
    );
    let said = format!("playpen observer: signal {sig}: stopping");
    assert!(err.contains(&said), "want {said:?} in {err:?}");
    err
}

fn wait_within(child: &mut Child, limit: Duration) -> std::process::ExitStatus {
    let end = Instant::now() + limit;
    loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            return st;
        }
        if Instant::now() > end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the process did not exit within {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Runs a service start that must end by itself; its exit code and
/// stderr.
fn run_to_end(bin: &str, config: &Path, notify: &Listener) -> (Option<i32>, String) {
    let (mut child, lines, stderr) = spawn(bin, config, notify);
    let end = Instant::now() + Duration::from_secs(60);
    let st = loop {
        if let Some(st) = child.try_wait().expect("try_wait") {
            break st;
        }
        if Instant::now() > end {
            // It went ahead as a service: stop it, and remove what it
            // loaded, so the next test can load.
            let _ = child.kill();
            let _ = child.wait();
            remove_pins();
            panic!(
                "a start that must be refused ran for 60 s: {}",
                stderr.join().unwrap_or_default()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    while let Ok(line) = lines.try_recv() {
        show(&format!("refused start: {line}"));
    }
    let err = stderr.join().unwrap_or_default();
    show(&format!(
        "refused start: exit {st}; stderr: {}",
        err.trim_end()
    ));
    (st.code(), err)
}

/// Removes the sensor's pins once the service is gone, so the next test
/// can load.
fn remove_pins() {
    if let Ok(entries) = std::fs::read_dir(PIN_DIR) {
        for e in entries.flatten() {
            let _ = std::fs::remove_file(e.path());
        }
    }
    let _ = std::fs::remove_dir(PIN_DIR);
}

/// The value of `field` in `/proc/PID/status`, read here independently of
/// the service's own check.
fn field<'a>(status: &'a str, name: &str) -> &'a str {
    status
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:")))
        .map_or_else(|| panic!("no {name} line in {status}"), str::trim)
}

fn assert_dir(path: &Path, uid: u32, gid: u32, mode: u32) {
    let m = std::fs::symlink_metadata(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(
        m.file_type().is_dir(),
        "{} is not a directory",
        path.display()
    );
    assert_eq!(
        (m.uid(), m.gid(), m.mode() & 0o7777),
        (uid, gid, mode),
        "{}: owner, group and mode",
        path.display()
    );
}

/// The descriptors `pid` holds, by what they link to (`anon_inode:bpf-map`
/// and so on), counted.
fn fd_kinds(pid: u32) -> std::collections::BTreeMap<String, usize> {
    let mut kinds = std::collections::BTreeMap::new();
    for e in std::fs::read_dir(format!("/proc/{pid}/fd")).expect("list the service's descriptors") {
        let e = e.expect("an entry");
        let Ok(target) = std::fs::read_link(e.path()) else {
            continue;
        };
        let t = target.display().to_string();
        let kind = if t.starts_with("anon_inode:") {
            t
        } else if t.starts_with('/') {
            "file".to_owned()
        } else {
            t.split(':').next().unwrap_or_default().to_owned()
        };
        *kinds.entry(kind).or_insert(0) += 1;
    }
    kinds
}

/// S09 C5, read from outside: the service UID and GID, no capability,
/// `no_new_privs`.
fn assert_dropped(pid: u32, name: &str) {
    // S09 C5: the service UID, no capability, no_new_privs.
    let status =
        std::fs::read_to_string(format!("/proc/{pid}/status")).expect("read the service's status");
    for line in status.lines().filter(|l| {
        ["Uid:", "Gid:", "Groups:", "NoNewPrivs:", "Cap"]
            .iter()
            .any(|p| l.starts_with(p))
    }) {
        show(&format!("{name} /proc/{pid}/status: {line}"));
    }
    let four = |id: u32| vec![id.to_string(); 4];
    let words = |f: &str| -> Vec<String> {
        field(&status, f)
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(words("Uid"), four(SERVICE_UID), "Uid");
    assert_eq!(words("Gid"), four(SERVICE_GID), "Gid");
    assert_eq!(field(&status, "Groups"), "", "Groups");
    for cap in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert_eq!(field(&status, cap), "0000000000000000", "{cap}");
    }
    assert_eq!(field(&status, "NoNewPrivs"), "1", "NoNewPrivs");
}

/// The descriptors and pins the service kept after the drop.
fn assert_kept(pid: u32, name: &str) {
    // The descriptors it kept: maps (the ring and the enrollment maps) and
    // the programs of the loaded object. Each link is held by its pin
    // (load.rs pins it and closes its descriptor).
    let kinds = fd_kinds(pid);
    show(&format!("{name}: descriptors {kinds:?}"));
    for k in ["anon_inode:bpf-map", "anon_inode:bpf-prog"] {
        assert!(
            kinds.get(k).copied().unwrap_or(0) > 0,
            "no {k} descriptor: {kinds:?}"
        );
    }

    // The pins: in a directory only root can enter.
    assert_dir(Path::new(PIN_DIR), 0, 0, 0o700);
    let pins: Vec<String> = std::fs::read_dir(PIN_DIR)
        .expect("list the pins")
        .map(|e| e.expect("a pin").file_name().to_string_lossy().into_owned())
        .collect();
    for want in [
        "map-rb",
        "map-origin",
        "map-rc",
        "map-runs",
        "link-task_alloc",
    ] {
        assert!(
            pins.iter().any(|p| p == want),
            "{want} not pinned: {pins:?}"
        );
    }
}

/// The service tree, as 14.15 lists it.
fn assert_tree(s: &Setup) {
    // The tree, as 14.15 lists it.
    assert_dir(&s.state, 0, 0, 0o755);
    assert_dir(&s.state.join("journal"), SERVICE_UID, SERVICE_GID, 0o700);
    assert_dir(&s.state.join("probe"), SERVICE_UID, SERVICE_GID, 0o700);
    assert_dir(&s.state.join("reports"), SERVICE_UID, SERVICE_GID, 0o755);
    assert_dir(&s.status, SERVICE_UID, SERVICE_GID, 0o700);
    assert_dir(&s.runtime, 0, 0, 0o755);
    assert_dir(&s.runtime.join("shared"), SERVICE_UID, SERVICE_GID, 0o755);
    assert_dir(&s.runtime.join("operator"), 0, 0, 0o755);
    assert_dir(
        &s.runtime.join("operator").join(OPERATOR_UID.to_string()),
        OPERATOR_UID,
        0,
        0o700,
    );
}

/// The probe run, collected after the drop.
fn assert_probe(s: &Setup, pid: u32, name: &str) {
    // The probe: written by the service UID after the drop, through the
    // descriptors it kept. The truth is the file its workload wrote.
    let target = s.state.join("probe").join(PROBE_TARGET);
    let t = std::fs::metadata(&target).expect("the probe's file");
    assert_eq!(
        (t.uid(), t.len()),
        (SERVICE_UID, PROBE_WRITES),
        "the probe's file: owner and size"
    );
    assert_eq!(
        std::fs::read(&target).expect("read the probe's file"),
        vec![b'x'; usize::try_from(PROBE_WRITES).expect("count")]
    );
    let jpath = s
        .state
        .join("probe")
        .join(format!("run-{:016x}.journal", PROBE_RUN.0));
    let j = std::fs::metadata(&jpath).expect("the probe's journal");
    assert_eq!(
        (j.uid(), j.mode() & 0o777),
        (SERVICE_UID, 0o600),
        "the probe's journal was made by the service UID"
    );
    let scan = journal::read_journal(&jpath, PROBE_RUN).expect("read the probe's journal");
    assert_eq!(scan.defect, None, "a bad record in the probe's journal");
    let kinds: Vec<Kind> = scan.records.iter().map(|r| r.kind).collect();
    assert_eq!(kinds.first(), Some(&Kind::Open), "{kinds:?}");
    assert!(
        !kinds
            .iter()
            .any(|k| matches!(k, Kind::Gap | Kind::Reject | Kind::Isolate)),
        "{kinds:?}"
    );
    let close = scan
        .records
        .last()
        .and_then(journal::Record::close)
        .expect("the probe's journal ends with CLOSE");
    assert!(close.complete, "the probe run closed incomplete");
    let writes: Vec<SensorRecord> = scan
        .records
        .iter()
        .filter(|r| r.kind == Kind::Event)
        .map(|r| SensorRecord::decode(&r.payload).expect("an event decodes"))
        .filter(|e| e.kind == K_VFS_WRITE && e.ino == t.ino())
        .collect();
    assert_eq!(
        writes.len() as u64,
        PROBE_WRITES,
        "the probe's writes in its journal"
    );
    for w in &writes {
        assert_eq!(w.ret, 1, "{w:?}");
        assert_ne!(w.tgid, pid, "a probe write by the service itself: {w:?}");
    }
    show(&format!(
        "{name}: probe journal {} records, {} writes of inode {}, CLOSE complete",
        scan.records.len(),
        writes.len(),
        t.ino()
    ));
}

/// th-38nm3d: the service manager hears `READY=1` once, and only when the
/// probe's journal had closed complete.
fn assert_ready_after_probe(notify: &Listener, name: &str) {
    let end = Instant::now() + Duration::from_secs(5);
    let got = loop {
        let got = notify.got();
        if !got.is_empty() || Instant::now() > end {
            break got;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    show(&format!(
        "{name}: notifications (message, probe journal complete on arrival): {got:?}"
    ));
    assert_eq!(
        got,
        vec![("READY=1".to_owned(), true)],
        "{name}: READY=1 once, after the probe closed complete"
    );
}

/// Starts `bin` as the service and checks, from outside, its identity, the
/// descriptors and pins it kept, its tree, and the probe run it collected
/// after the drop; then stops it by `stop_sig`.
fn the_service_drops_and_collects(
    bin: &str,
    name: &str,
    abstract_name: bool,
    stop_sig: libc::c_int,
) {
    let s = setup(name, &ids(), 0o644);
    let notify = listen(name, abstract_name, &s.state);
    let (svc, ready) = start(bin, &s.config, &notify);
    assert!(
        ready.contains(&format!(
            " pid={} uid={SERVICE_UID} gid={SERVICE_GID} ",
            svc.pid
        )),
        "{ready}"
    );

    assert_dropped(svc.pid, name);
    assert_kept(svc.pid, name);
    assert_tree(&s);
    assert_probe(&s, svc.pid, name);
    assert_ready_after_probe(&notify, name);
    stop_by(svc, stop_sig);
    std::thread::sleep(Duration::from_millis(200));
    let got = notify.got();
    assert_eq!(
        got.last().map(|(m, _)| m.as_str()),
        Some("STOPPING=1"),
        "{name}: {got:?}"
    );
    remove_pins();
}

#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn the_service_drops_to_its_uid_and_still_collects_through_what_it_kept() {
    in_guest();
    let _turn = turn();
    // Signal 33, glibc's own (review R1 of the recheck of bn-3aka).
    the_service_drops_and_collects(PLAYPEN, "debug", false, 33);
}

/// bn-n9dq's comment: the release binary holds the sensor object and loads
/// it once the service calls the loader.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn the_static_release_binary_holds_and_loads_the_sensor() {
    in_guest();
    let _turn = turn();
    let bytes = std::fs::read(RELEASE).expect("the staged release binary");
    assert_eq!(&bytes[..4], b"\x7fELF");
    let needle = b"tp_btf/cgroup_attach_task";
    assert!(
        bytes.windows(needle.len()).any(|w| w == needle),
        "the release binary holds no sensor section names"
    );
    let version = Command::new(RELEASE)
        .arg("version")
        .output()
        .expect("run version");
    show(&format!(
        "release: {}",
        String::from_utf8_lossy(&version.stdout).trim_end()
    ));
    assert!(
        version.status.success(),
        "{RELEASE} version: {}",
        version.status
    );
    // Signal 34, musl's own (review R1 of the recheck of bn-3aka): the
    // shipped binary takes it as a stop.
    the_service_drops_and_collects(RELEASE, "release", true, 34);
}

/// One collector per host (14.17): while a service runs, a second start
/// is refused, with the same configuration or another, before it makes
/// anything; the first runs on as it was.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn a_second_start_is_refused_by_the_single_instance_lock() {
    in_guest();
    let _turn = turn();
    let a = setup("lock-a", &ids(), 0o644);
    let notify_a = listen("lock-a", false, &a.state);
    let (svc, _) = start(PLAYPEN, &a.config, &notify_a);
    let before = std::fs::read_to_string(format!("/proc/{}/status", svc.pid)).expect("status");
    let pins_before: Vec<_> = std::fs::read_dir(PIN_DIR)
        .expect("pins")
        .map(|e| e.expect("pin").file_name())
        .collect();
    let b = setup("lock-b", &ids(), 0o644);
    let notify_b = listen("lock-b", false, &b.state);
    for cfg in [&b, &a] {
        let (code, err) = run_to_end(PLAYPEN, &cfg.config, &notify_b);
        assert_eq!(code, Some(2), "{err}");
        let want = format!(
            "another observer service holds the single-instance lock {LOCK} (PID {})",
            svc.pid
        );
        assert!(err.contains(&want), "want {want:?} in {err:?}");
    }
    for p in [&b.state, &b.status, &b.runtime] {
        assert!(!p.exists(), "the refused start made {}", p.display());
    }
    let after = std::fs::read_to_string(format!("/proc/{}/status", svc.pid)).expect("status");
    for f in ["Uid", "Gid", "CapEff", "CapBnd", "NoNewPrivs"] {
        assert_eq!(field(&before, f), field(&after, f), "{f}");
    }
    let pins_after: Vec<_> = std::fs::read_dir(PIN_DIR)
        .expect("pins")
        .map(|e| e.expect("pin").file_name())
        .collect();
    assert_eq!(pins_before, pins_after);
    assert_eq!(notify_b.got(), Vec::new(), "a refused start told readiness");
    stop(svc);
    remove_pins();
}

/// The access control list of `path` (`system.posix_acl_access`), if it
/// has one.
fn acl_of(path: &Path) -> Option<Vec<u8>> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("path");
    let mut buf = [0_u8; 256];
    // SAFETY: NUL-terminated names and a buffer of buf.len() bytes.
    let n = unsafe {
        libc::lgetxattr(
            c.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            buf.as_mut_ptr().cast(),
            buf.len(),
        )
    };
    usize::try_from(n).ok().map(|n| buf[..n].to_vec())
}

/// Gives `path` an access control list that lets UID 2000 read, write and
/// search it, by the kernel's own format (no setfacl in the guest): a
/// version and entries of tag, permissions and ID, with the mask rwx.
fn grant_acl(path: &Path) {
    let mut v = 2_u32.to_le_bytes().to_vec();
    let undefined = u32::MAX;
    for (tag, perm, id) in [
        (0x01_u16, 7_u16, undefined), // ACL_USER_OBJ
        (0x02, 7, 2000),              // ACL_USER
        (0x04, 0, undefined),         // ACL_GROUP_OBJ
        (0x10, 7, undefined),         // ACL_MASK
        (0x20, 0, undefined),         // ACL_OTHER
    ] {
        v.extend_from_slice(&tag.to_le_bytes());
        v.extend_from_slice(&perm.to_le_bytes());
        v.extend_from_slice(&id.to_le_bytes());
    }
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).expect("path");
    // SAFETY: NUL-terminated names and a buffer of v.len() bytes.
    let r = unsafe {
        libc::lsetxattr(
            c.as_ptr(),
            c"system.posix_acl_access".as_ptr(),
            v.as_ptr().cast(),
            v.len(),
            0,
        )
    };
    assert_eq!(r, 0, "setxattr: {}", std::io::Error::last_os_error());
}

/// An operator's directory whose operator changed its group, its mode or
/// its access control list is set back at the next start, which goes on
/// (review: N4 of bn-24co): its owner can chmod and chgrp it, and a start
/// that refused it would let the operator stop every later start. What it
/// holds is kept as it is, and the start says what it set back. One that
/// is another UID's is still refused.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn an_operator_directory_its_operator_changed_is_set_back_at_start() {
    in_guest();
    let _turn = turn();
    let s = setup("opdir", &ids(), 0o644);
    let notify = listen("opdir", false, &s.state);
    let (svc, _) = start(PLAYPEN, &s.config, &notify);
    let err = stop(svc);
    remove_pins();
    assert!(
        !err.contains("set back"),
        "a directory as made was set back: {err}"
    );
    let op = s.runtime.join("operator").join(OPERATOR_UID.to_string());
    let held = op.join("held");
    std::fs::write(&held, b"the operator's").expect("write");
    std::os::unix::fs::lchown(&held, Some(OPERATOR_UID), Some(OPERATOR_UID)).expect("chown");
    std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o644)).expect("chmod");
    for (gid, mode, acl) in [
        (OPERATOR_UID, 0o700, false),
        (0, 0o2755, false),
        (0, 0o700, true),
    ] {
        std::os::unix::fs::lchown(&op, None, Some(gid)).expect("chgrp");
        std::fs::set_permissions(&op, std::fs::Permissions::from_mode(mode)).expect("chmod");
        if acl {
            grant_acl(&op);
            assert!(acl_of(&op).is_some(), "the ACL was not set");
        }
        let (svc, _) = start(PLAYPEN, &s.config, &notify);
        let err = stop(svc);
        remove_pins();
        let said = format!(
            "playpen observer: {} was GID {gid} mode {:04o}{}; set back to GID 0 mode 0700",
            op.display(),
            if acl { 0o770 } else { mode },
            if acl {
                " with an access control list"
            } else {
                ""
            }
        );
        assert!(err.contains(&said), "want {said:?} in {err:?}");
        assert_dir(&op, OPERATOR_UID, 0, 0o700);
        assert_eq!(acl_of(&op), None, "the ACL was kept");
        let m = std::fs::symlink_metadata(&held).expect("held");
        assert_eq!(
            (m.uid(), m.gid(), m.mode() & 0o7777),
            (OPERATOR_UID, OPERATOR_UID, 0o644),
            "the start changed what the directory holds"
        );
        assert_eq!(std::fs::read(&held).expect("read"), b"the operator's");
        // Set back, it is left as it is by the next start.
        let (svc, _) = start(PLAYPEN, &s.config, &notify);
        let err = stop(svc);
        remove_pins();
        assert!(
            !err.contains("set back"),
            "a directory set back was set back again: {err}"
        );
    }
    // Another UID's directory in its place: refused, and not changed.
    std::os::unix::fs::lchown(&op, Some(2000), Some(2000)).expect("chown");
    std::fs::set_permissions(&op, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let (code, err) = run_to_end(PLAYPEN, &s.config, &notify);
    assert_eq!(code, Some(1), "{err}");
    let want = format!("{} is UID 2000 GID 2000 mode 0755", op.display());
    assert!(err.contains(&want), "want {want:?} in {err:?}");
    assert_dir(&op, 2000, 2000, 0o755);
    remove_pins();
}

/// A symbolic link at an operator's directory, to a directory the operator
/// owns elsewhere, is not followed by the repair at start: the directory
/// the link names keeps its group and mode, and the start fails and names
/// the link (review: F4 of bn-mjx1; Mythos's probe, adopted). Only root
/// can put a link there (the directory above is root's, mode 0755): this
/// is the second line of defence.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn a_link_at_an_operator_directory_is_not_followed() {
    in_guest();
    let _turn = turn();
    let s = setup("oplink", &ids(), 0o644);
    let notify = listen("oplink", false, &s.state);
    let (svc, _) = start(PLAYPEN, &s.config, &notify);
    let _ = stop(svc);
    remove_pins();
    let op = s.runtime.join("operator").join(OPERATOR_UID.to_string());
    let away = PathBuf::from("/run/svc-oplink/away");
    let target = PathBuf::from("/run/svc-oplink/target");
    std::fs::create_dir(&target).expect("mkdir");
    std::os::unix::fs::lchown(&target, Some(OPERATOR_UID), Some(OPERATOR_UID)).expect("chown");
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    std::fs::rename(&op, &away).expect("move the operator's directory away");
    std::os::unix::fs::symlink(&target, &op).expect("symlink");
    std::os::unix::fs::lchown(&op, Some(OPERATOR_UID), Some(OPERATOR_UID)).expect("chown the link");
    let (code, err) = run_to_end(PLAYPEN, &s.config, &notify);
    show(&format!(
        "a start with a link at {}: exit {code:?}: {err}",
        op.display()
    ));
    std::fs::remove_file(&op).expect("remove the link");
    std::fs::rename(&away, &op).expect("move the operator's directory back");
    remove_pins();
    assert_dir(&target, OPERATOR_UID, OPERATOR_UID, 0o755);
    assert!(
        code.is_some() && code != Some(0),
        "the start went on: {err}"
    );
    assert!(err.contains(&op.display().to_string()), "{err}");
}

/// Whether the single-instance lock is free now.
fn lock_free() -> bool {
    let Ok(f) = std::fs::File::open(LOCK) else {
        return true;
    };
    // SAFETY: flock on a descriptor this test owns; released by the close.
    let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    r == 0
}

/// A configuration naming an operator's UID or root as the service, or one
/// that others can write, is refused before anything is made.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn a_service_uid_of_an_operator_or_root_is_refused() {
    in_guest();
    let _turn = turn();
    for (name, ids, mode, want) in [
        (
            "opuid",
            format!(
                "service_uid={OPERATOR_UID}\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR_UID}\n"
            ),
            0o644,
            format!("service_uid {OPERATOR_UID} is also an operator_uid"),
        ),
        (
            "rootuid",
            format!("service_uid=0\nservice_gid={SERVICE_GID}\noperator_uid={OPERATOR_UID}\n"),
            0o644,
            "service_uid is 0".to_owned(),
        ),
        (
            "rootgid",
            format!("service_uid={SERVICE_UID}\nservice_gid=0\noperator_uid={OPERATOR_UID}\n"),
            0o644,
            "service_gid is 0".to_owned(),
        ),
        (
            "writable",
            ids(),
            0o666,
            "must be a regular file of root's that no one else can write".to_owned(),
        ),
    ] {
        let s = setup(name, &ids, mode);
        let notify = listen(name, false, &s.state);
        let (code, err) = run_to_end(PLAYPEN, &s.config, &notify);
        // A start that went ahead (and was killed) leaves nothing loaded
        // for the next.
        remove_pins();
        assert_eq!(code, Some(2), "{name}: {err}");
        assert!(err.contains(&want), "{name}: want {want:?} in {err:?}");
        for p in [&s.state, &s.status, &s.runtime] {
            assert!(
                !p.exists(),
                "{name}: the refused start made {}",
                p.display()
            );
        }
        assert!(lock_free(), "{name}: the refused start holds the lock");
        assert_eq!(
            notify.got(),
            Vec::new(),
            "{name}: a refused start told readiness"
        );
    }
}

/// th-38nm3d: a start that fails after the sensor load and the drop (the
/// probe's journals refuse a status log on the journals' filesystem)
/// exits non-zero and never tells readiness.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn a_start_that_fails_after_the_drop_tells_no_readiness() {
    in_guest();
    let _turn = turn();
    let s = setup("late", &ids(), 0o644);
    let text = std::fs::read_to_string(&s.config).expect("read the configuration");
    let same_fs = PathBuf::from("/out/svc-late/status");
    std::fs::write(
        &s.config,
        text.replace(
            &format!("status_dir={}", s.status.display()),
            &format!("status_dir={}", same_fs.display()),
        ),
    )
    .expect("rewrite the configuration");
    let notify = listen("late", false, &s.state);
    let (code, err) = run_to_end(PLAYPEN, &s.config, &notify);
    remove_pins();
    assert_eq!(code, Some(1), "{err}");
    assert!(
        err.contains("the probe run after the drop") && err.contains("filesystem"),
        "{err}"
    );
    // It got as far as the drop: the tree is there, the probe never ran.
    assert_dir(&s.state.join("probe"), SERVICE_UID, SERVICE_GID, 0o700);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(notify.got(), Vec::new(), "a failed start told readiness");
}

/// Forks a child that waits for a byte on its go pipe, then makes `n`
/// one-byte writes to `file` and exits; its PID, pidfd and go pipe.
fn park_writer(
    file: &std::fs::File,
    n: u64,
) -> (libc::pid_t, std::os::fd::OwnedFd, std::os::fd::OwnedFd) {
    use std::os::fd::FromRawFd as _;
    let mut p = [0_i32; 2];
    // SAFETY: pipe2 fills the two-element array.
    assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let fd = file.as_raw_fd();
    // SAFETY: the child uses only async-signal-safe calls and ends with _exit.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork");
    if pid == 0 {
        let mut pfd = libc::pollfd {
            fd: p[0],
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: polling one live pollfd, then writing from a live array.
        unsafe {
            if libc::poll(&raw mut pfd, 1, -1) != 1 {
                libc::_exit(2);
            }
            for _ in 0..n {
                if libc::write(fd, b"x".as_ptr().cast(), 1) != 1 {
                    libc::_exit(1);
                }
            }
            libc::_exit(0);
        }
    }
    // SAFETY: closing the child's end; the other is ours.
    unsafe { libc::close(p[0]) };
    // SAFETY: pidfd_open on our own child.
    let r = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
    assert!(r >= 0, "pidfd_open");
    // SAFETY: new descriptors this process owns.
    unsafe {
        (
            pid,
            std::os::fd::OwnedFd::from_raw_fd(i32::try_from(r).expect("fd")),
            std::os::fd::OwnedFd::from_raw_fd(p[1]),
        )
    }
}

/// th-y6cnbx: once the service is serving, a journal that cannot be
/// written ends its collection loop at once, so it exits non-zero then.
///
/// This drives the service's own loop,
/// [`collect_until`], in this process over a loaded sensor and a run whose
/// journal is on `/tiny` (4 MiB of ext4): the run's writes fill the disk,
/// and the loop must return the `ENOSPC` failure within 30 s of the run's
/// release, long before its own stop at 90 s. The mapping of that return
/// to the exit status is `serve_ready`'s; `tests/guest_admission.rs`
/// checks it end to end, with a run admitted to the running service.
#[test]
#[ignore = "needs root in a disposable guest: tests/guest/run.sh guest_service"]
fn a_journal_failure_while_serving_ends_the_collection_loop() {
    use playpen::observer::collect::{self, Collector, Live, Role};
    use playpen::observer::journal::{Journals, RunId};
    use playpen::observer::load::Sensor;
    use playpen::observer::origin::Origins;
    use playpen::observer::service::collect_until;
    use std::os::fd::AsFd as _;
    in_guest();
    let _turn = turn();
    let pins = PathBuf::from("/sys/fs/bpf/playpen-svc-fail");
    let jdir = PathBuf::from("/tiny/svc-fail");
    let sdir = PathBuf::from("/out/svc-fail-status");
    for d in [&jdir, &sdir] {
        std::fs::create_dir(d).expect("mkdir");
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    let sensor = Sensor::load(&pins).unwrap_or_else(|e| panic!("{e}"));
    let origins = Origins::of(&sensor).expect("origins");
    let mut src = Live::open(&sensor, &origins).expect("the ring");
    let journals = Journals::start(journal::Config::new(jdir.clone(), sdir.join("status.log")))
        .expect("start the journals");
    let misses = sensor.recursion_misses().expect("misses");
    let mut c = Collector::new(
        sensor.epoch(),
        journals,
        collect::Config::default(),
        &misses,
    )
    .expect("collector");
    let file = std::fs::File::create("/run/svc-fail-target").expect("the run's file");
    let (pid, pidfd, go) = park_writer(&file, 200_000);
    let enrolled = origins.enroll(2, pidfd.as_fd()).expect("enroll");
    c.register(
        2,
        RunId(0x5eed),
        Role::Run,
        enrolled.origin().pidfs,
        enrolled.counters(),
        &mut src,
        Instant::now(),
    )
    .expect("register");
    assert_eq!(nix::unistd::write(&go, b"g"), Ok(1));
    let released = Instant::now();
    let stop_at = released + Duration::from_secs(90);
    let failure = collect_until(&mut c, &mut src, |_, _| {
        std::thread::sleep(Duration::from_millis(10));
        Instant::now() > stop_at
    });
    let took = released.elapsed();
    show(&format!(
        "journal failure while serving: {failure:?} after {took:?}"
    ));
    // SAFETY: killing and reaping our own child, not reaped yet.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    let _ = c.finish();
    drop(src);
    drop(origins);
    drop(sensor);
    playpen::observer::load::remove_pins(&pins);
    let _ = std::fs::remove_dir_all(&jdir);
    let _ = std::fs::remove_file("/run/svc-fail-target");
    let f = failure.expect("the loop ran on to its stop with the journal failing");
    assert_eq!(f.errno, libc::ENOSPC, "{f:?}");
    assert!(
        took < Duration::from_secs(30),
        "the loop ended after {took:?}"
    );
}
